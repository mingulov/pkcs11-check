"""Operation-state use-after-free: ``C_DestroyObject`` mid-operation.

After ``C_DestroyObject`` on a key with an active operation, the operation's
stored key reference may point to freed memory if the module holds a raw pointer
rather than copying key material at ``*Init`` time.  The next completion call
then dereferences freed memory → heap-use-after-free.

For pre-bound multipart operations, conformant behaviour is either refusal of
the destroy while the operation is active, a clean completion error, or
successful completion because key material was copied at ``*Init`` time.  The
digest and derive probes are direct-handle operations instead: ``C_DigestInit``
binds no key and ``C_DigestKey`` first receives the handle after destruction,
while ``C_DeriveKey`` is atomic.  After a successful destroy, those probes
must return ``CKR_KEY_HANDLE_INVALID``; successful use is a lifecycle
self-contradiction and another clean rejection is a nonspec deviation.

An operation that completes must give the right result: the output is compared with
that of the live key (or of the known key value), an ECDSA signature is verified, and
a wrong signature or tag must not be accepted.  A crash is a finding in every probe.

Fifteen probes (single-threaded, no race required):

- Sign (HMAC)             — ``CKM_SHA256_HMAC`` key destroyed between
  ``C_SignInit`` and ``C_Sign``.
- Encrypt/Decrypt (AES)   — parametrized family over ECB / CBC / CTR / GCM
  (8 test cases): AES key destroyed between ``C_EncryptInit``/``C_DecryptInit``
  and the completion call.
- Digest                  — ``C_DigestInit(CKM_SHA256)`` then ``C_DigestKey``
  on the already-destroyed key handle.
- Verify                  — ``CKM_SHA256_HMAC`` key destroyed between
  ``C_VerifyInit`` and ``C_Verify``.
- Derive                  — EC private key destroyed before ``C_DeriveKey``; the
  module must reject the stale handle cleanly, not dereference freed memory.
- Cross-session           — token HMAC key sign-inited from session A, destroyed
  from session B, then ``C_Sign`` completed in session A; CWE-416 across session
  boundaries. (Token object cleaned up; test skips if token creation fails.)
- Sign (ECDSA)            — EC private key destroyed between
  ``C_SignInit(CKM_ECDSA)`` and ``C_Sign``; asymmetric scalar operation on
  possibly-freed key material.
- Decrypt (RSA)           — RSA private key destroyed between
  ``C_DecryptInit(CKM_RSA_PKCS)`` and ``C_Decrypt``.
"""

from __future__ import annotations

# ruff: noqa: I001 - retain imports required by the focused source contracts

import ctypes
import json
import re
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes

from pkcs11_check import classification as C  # noqa: N812 - classification alias convention
from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.core.process_observation import termination_from_returncode
from pkcs11_check.raw.rv import (
    ckr_name,
    is_standard_ckr,
    is_undefined_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CKM_RSA_PKCS,
    CKR_ACTION_PROHIBITED,
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_KEY_HANDLE_INVALID,
    CKR_OK,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases._ec_export import (
    MalformedSignature,
    nist_curve,
    parse_provider_ec_point,
)
from pkcs11_check.testcases._further_session import check_probe_refusal
from pkcs11_check.testcases._local_verify import ecdsa_local_prehashed
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import SUBPROCESS_TIMEOUT_MARKER, pin_from_config
from pkcs11_check.testcases._subprocess_result import (
    PROCESS_DISPOSITION_REASONS,
    assert_subprocess_completed,
)
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    classify_refusal,
    skip_if_token_write_protected,
)
from pkcs11_check.testcases.security.conftest import (
    assert_subprocess_no_crash,
    judge_refused_setup,
    skip_if_probe_start_refused,
)

pytestmark = [pytest.mark.security, pytest.mark.subprocess]

# CKRs accepted as a "clean" completion after the key handle was destroyed.
# allow_ok=True is also passed so snapshot-based modules (which copied key
# material at *Init time) can return CKR_OK without being flagged.
_COMPLETION_REJECT_RVS = (
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_KEY_HANDLE_INVALID,
    CKR_FUNCTION_FAILED,
)

# Without a readable public key the RSA decrypt probe has no genuine ciphertext and
# sends 256 zero bytes.  A module that copied the key at *Init time may then reject
# them with one of these spec-defined codes.  They call a genuine ciphertext invalid.
_RSA_DECRYPT_REJECT_RVS = _COMPLETION_REJECT_RVS + (
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
)

# For the AES-GCM decrypt probe the 16-byte input is a 0-byte ciphertext plus
# a 16-byte authentication tag.  A conformant module that copied the key at
# *Init time may proceed to decrypt and reject the bad tag with one of these
# spec-defined codes — both are conformant, not findings.  (ECB/CBC/CTR are
# unaffected: they complete with CKR_OK on the valid 16-byte block.)
_AES_DECRYPT_REJECT_RVS = _COMPLETION_REJECT_RVS + (
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
)


#: Without the right HMAC, a finished C_Verify may only say that the 32 zero bytes are no signature.
_VERIFY_REJECT_RVS = _COMPLETION_REJECT_RVS + (CKR_SIGNATURE_INVALID,)

# Only GCM of these modes authenticates.
_AES_GCM_DECRYPT_REJECT_RVS = _AES_DECRYPT_REJECT_RVS + (CKR_AEAD_DECRYPT_FAILED,)


def _parse_rv(output: str, prefix: str) -> int | None:
    """Return the integer rv printed as ``<prefix>0x…`` or ``None`` if absent."""
    for line in output.splitlines():
        if line.startswith(prefix):
            return int(line.removeprefix(prefix), 0)
    return None


def _parse_line(output: str, prefix: str) -> str | None:
    """Return the value printed as ``<prefix><value>`` or ``None`` if absent."""
    for line in output.splitlines():
        if line.startswith(prefix):
            return line.removeprefix(prefix)
    return None


_DESTROY_LABEL = "C_DestroyObject on the key of an active operation"


def _destroy_answer(out: str) -> int | None:
    """What C_DestroyObject returned. An undefined code fails before all other checks."""
    rv = _parse_rv(out, "DESTROY_RV:")
    if rv is not None and is_undefined_ckr(rv):
        classify_refusal(rv, label=_DESTROY_LABEL, operation="C_DestroyObject")
    return rv


def _judge_refused_destroy(rv: int | None) -> None:
    """A module may keep a key that is in use. An error of the module is no such refusal."""
    if rv is not None and rv != CKR_OK:
        classify_refusal(
            rv, (CKR_ACTION_PROHIBITED,), label=_DESTROY_LABEL, operation="C_DestroyObject"
        )


def _fail_wrong_output(label: str, wrong: str, operation: str, mechanism: str) -> None:
    fail_as(
        "self_contradiction",
        kind="crypto",
        label=f"{label} finished after C_DestroyObject with {wrong}",
        operation=operation,
        mechanism=mechanism,
        actual=CKR_OK,
    )


def _check_output(out: str, prefix: str, *, label: str, operation: str, mechanism: str) -> None:
    """An operation that finishes after the destroy must give what the live key gives."""
    expected, output = _parse_line(out, "EXPECTED:"), _parse_line(out, prefix)
    if expected is not None and output is not None and expected != output:
        live = _parse_line(out, "EXPECTED_FROM:") == "live key"
        wrong = "an output that differs from that of the live key"
        if not live:
            wrong = "a wrong output; the module was not asked for it with the live key"
        _fail_wrong_output(label, wrong, operation, mechanism)


def _check_ecdsa_signature(out: str) -> None:
    """Verify the signature that C_Sign gave after the destroy with the public key."""
    signature, point = _parse_line(out, "SIGN_OUT:"), _parse_line(out, "EC_POINT:")
    if signature is None or point is None:
        return
    label = "ECDSA C_Sign"
    curve = nist_curve(_parse_line(out, "EC_CURVE:") or "secp256r1")
    try:
        public_key = parse_provider_ec_point(
            bytes.fromhex(point), curve.host, label=label
        ).public_key
    except ValueError:
        xfail_as(
            "not_operational",
            label=f"{label}: public key for the check of the signature",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=(
                f"{label}: C_Sign finished after the destroy, but CKA_EC_POINT gives no public "
                "key, so the signature is not checked"
            ),
        )
    try:
        valid = ecdsa_local_prehashed(
            public_key, bytes(range(32)), bytes.fromhex(signature), hashes.SHA256(), curve.size
        )
    except MalformedSignature:
        valid = False
    if not valid:
        wrong = "a wrong signature; the module was not asked for one with the live key"
        _fail_wrong_output(label, wrong, "C_Sign", "CKM_ECDSA")


# ---------------------------------------------------------------------------
# Sign probe (CKM_SHA256_HMAC)
# ---------------------------------------------------------------------------


class TestSignOperationStateUAF:
    """``C_Sign`` after ``C_DestroyObject`` on the active key must not crash."""

    def test_sign_after_destroy_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Destroying the HMAC key mid-sign must not cause a use-after-free crash.

        After ``C_DestroyObject`` on the active key, the operation's stored key
        reference may point to freed memory.  A conformant module either refuses
        the destroy while the operation is active, invalidates the operation so
        ``C_Sign`` returns a clean error, or (snapshot-based) completes normally.
        A crash is the finding.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_HMAC"):
            pytest.skip("CKM_SHA256_HMAC not supported")

        result = run_probe(
            "operation_state_uaf",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "sign",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rc, out, err = result.returncode, result.stdout, result.stderr
        assert_subprocess_no_crash(
            rc,
            out,
            err,
            context="C_Sign after C_DestroyObject (operation-state UAF)",
        )
        destroy_rv = _destroy_answer(out)
        sign_rv = _parse_rv(out, "SIGN_RV:")
        if sign_rv is not None:
            classify_negative_rv(
                sign_rv,
                _COMPLETION_REJECT_RVS,
                label="C_Sign after destroy of active HMAC key",
                allow_ok=True,
            )
        sign_rv2 = _parse_rv(out, "SIGN_RV2:")
        if sign_rv2 is not None:
            classify_negative_rv(
                sign_rv2,
                _COMPLETION_REJECT_RVS,
                label="C_Sign(2nd pass) after destroy of active HMAC key",
                allow_ok=True,
            )
        _check_output(
            out,
            "SIGN_OUT:",
            label="HMAC C_Sign",
            operation="C_Sign",
            mechanism="CKM_SHA256_HMAC",
        )
        _judge_refused_destroy(destroy_rv)


# ---------------------------------------------------------------------------
# AES destroy-mid-operation UAF (ECB / CBC / CTR / GCM) — parametrized family
# ---------------------------------------------------------------------------

# (label, has_mechanism_name, ckm_const_name)
_AES_UAF_CASES = [
    ("AES-ECB", "AES_ECB", "CKM_AES_ECB"),
    ("AES-CBC", "AES_CBC", "CKM_AES_CBC"),
    ("AES-CTR", "AES_CTR", "CKM_AES_CTR"),
    ("AES-GCM", "AES_GCM", "CKM_AES_GCM"),
]


@pytest.mark.parametrize("label,mech_name,ckm", _AES_UAF_CASES)
class TestAesEncryptDestroyUAF:
    """Parametrized AES ``C_Encrypt`` after ``C_DestroyObject`` — ECB/CBC/CTR/GCM."""

    def test_encrypt_after_destroy_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
        label: str,
        mech_name: str,
        ckm: str,
    ) -> None:
        """Destroying the AES key mid-encrypt must not cause a use-after-free crash.

        After ``C_DestroyObject`` on the active key, the operation's stored key
        reference may point to freed memory.  The probe covers ECB, CBC, CTR, and
        GCM mechanism variants to exercise different parameter-carrying code paths.
        An encrypt oracle captures the expected ciphertext before the destroy; if the
        post-destroy ``C_Encrypt`` also completes, the outputs are compared for a
        crypto self-contradiction (use-after-free corrupting the key material).
        A crash is the primary finding.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not supported")
        if not rs.has_mechanism(mech_name):
            pytest.skip(f"CKM_{mech_name} not supported")

        result = run_probe(
            "operation_state_uaf",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "aes_encrypt",
                "ckm": ckm,
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rc, out, err = result.returncode, result.stdout, result.stderr
        assert_subprocess_no_crash(
            rc,
            out,
            err,
            context=f"C_Encrypt({ckm}) after C_DestroyObject (operation-state UAF)",
        )
        destroy_rv = _destroy_answer(out)
        enc_rv = _parse_rv(out, "ENCRYPT_RV:")
        if enc_rv is not None:
            classify_negative_rv(
                enc_rv,
                _COMPLETION_REJECT_RVS,
                label=f"C_Encrypt({label}) after destroy of active AES key",
                allow_ok=True,
            )
        enc_rv2 = _parse_rv(out, "ENCRYPT_RV2:")
        if enc_rv2 is not None:
            classify_negative_rv(
                enc_rv2,
                _COMPLETION_REJECT_RVS,
                label=f"C_Encrypt({label}, 2nd pass) after destroy of active AES key",
                allow_ok=True,
            )
        _check_output(
            out, "ENCRYPT_CT:", label=f"{label} C_Encrypt", operation="C_Encrypt", mechanism=ckm
        )
        _judge_refused_destroy(destroy_rv)


@pytest.mark.parametrize("label,mech_name,ckm", _AES_UAF_CASES)
class TestAesDecryptDestroyUAF:
    """Parametrized AES ``C_Decrypt`` after ``C_DestroyObject`` — ECB/CBC/CTR/GCM."""

    def test_decrypt_after_destroy_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
        label: str,
        mech_name: str,
        ckm: str,
    ) -> None:
        """Destroying the AES key mid-decrypt must not cause a use-after-free crash.

        After ``C_DestroyObject`` on the active key, the operation's stored key
        reference may point to freed memory.  The probe covers ECB, CBC, CTR, and
        GCM mechanism variants.  A crash is the primary finding; a clean error or
        (snapshot-based) success are both conformant.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not supported")
        if not rs.has_mechanism(mech_name):
            pytest.skip(f"CKM_{mech_name} not supported")

        result = run_probe(
            "operation_state_uaf",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "aes_decrypt",
                "ckm": ckm,
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rc, out, err = result.returncode, result.stdout, result.stderr
        assert_subprocess_no_crash(
            rc,
            out,
            err,
            context=f"C_Decrypt({ckm}) after C_DestroyObject (operation-state UAF)",
        )
        destroy_rv = _destroy_answer(out)
        reject_rvs = (
            _AES_GCM_DECRYPT_REJECT_RVS if mech_name == "AES_GCM" else _AES_DECRYPT_REJECT_RVS
        )
        dec_rv = _parse_rv(out, "DECRYPT_RV:")
        if dec_rv is not None:
            classify_negative_rv(
                dec_rv,
                reject_rvs,
                label=f"C_Decrypt({label}) after destroy of active AES key",
                allow_ok=True,
            )
        dec_rv2 = _parse_rv(out, "DECRYPT_RV2:")
        if dec_rv2 is not None:
            classify_negative_rv(
                dec_rv2,
                reject_rvs,
                label=f"C_Decrypt({label}, 2nd pass) after destroy of active AES key",
                # The input of the GCM case is a wrong tag.
                allow_ok=mech_name != "AES_GCM",
                kind="crypto",
                operation="C_Decrypt",
                mechanism=ckm,
            )
        _check_output(
            out, "DECRYPT_OUT:", label=f"{label} C_Decrypt", operation="C_Decrypt", mechanism=ckm
        )
        _judge_refused_destroy(destroy_rv)


# ---------------------------------------------------------------------------
# Digest probe (CKM_SHA256 + C_DigestKey on destroyed handle)
# ---------------------------------------------------------------------------


class TestDigestOperationStateUAF:
    """``C_DigestKey`` on a destroyed handle must not cause a use-after-free crash."""

    def test_digest_key_after_destroy_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Using a destroyed key handle in ``C_DigestKey`` must not UAF.

        ``C_DigestInit(CKM_SHA256)`` binds no key: ``C_DigestKey`` first receives
        the key handle after ``C_DestroyObject``.  There is therefore no
        snapshot-success path.  A crash is the finding.  If destruction is
        refused, the stale-handle premise is not established; after successful
        destruction, the exact conformant result is ``CKR_KEY_HANDLE_INVALID``.
        Other standard/vendor rejections are reported as nonspec deviations,
        while ``CKR_OK`` is a lifecycle self-contradiction.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256"):
            pytest.skip("CKM_SHA256 not supported")

        result = run_probe(
            "operation_state_uaf",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "digest",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rc, out, err = result.returncode, result.stdout, result.stderr
        _check_digest_probe(
            rc,
            out,
            err,
            context="C_DigestKey on destroyed key handle (use-after-destroy)",
        )


# ---------------------------------------------------------------------------
# Verify probe (CKM_SHA256_HMAC)
# ---------------------------------------------------------------------------


class TestVerifyOperationStateUAF:
    """``C_Verify`` after ``C_DestroyObject`` on the active key must not crash."""

    def test_verify_after_destroy_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Destroying the HMAC key mid-verify must not cause a use-after-free crash.

        After ``C_DestroyObject`` on the active key, ``C_Verify`` may dereference
        the operation's stored key reference, which now points to freed memory
        (CWE-416).  A conformant module either refuses the destroy while the
        operation is active, invalidates the operation so ``C_Verify`` returns a
        clean error, or (snapshot-based) completes normally.  A crash is the
        finding.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_HMAC"):
            pytest.skip("CKM_SHA256_HMAC not supported")

        result = run_probe(
            "operation_state_uaf",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "verify",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rc, out, err = result.returncode, result.stdout, result.stderr
        assert_subprocess_no_crash(
            rc,
            out,
            err,
            context="C_Verify after C_DestroyObject (operation-state UAF)",
        )
        destroy_rv = _destroy_answer(out)
        verify_rv = _parse_rv(out, "VERIFY_RV:")
        if verify_rv is not None and _parse_line(out, "VERIFY_INPUT:") == "right":
            label = "C_Verify of the right HMAC after destroy of the active key"
            if verify_rv in (CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE):
                fail_as(
                    "self_contradiction",
                    kind="crypto",
                    label=label,
                    operation="C_Verify",
                    mechanism="CKM_SHA256_HMAC",
                    expected=(CKR_OK, *_COMPLETION_REJECT_RVS),
                    actual=verify_rv,
                    summary=(
                        f"{label}: {ckr_name(verify_rv)}, so the module neither refused to go "
                        "on nor used the key of the operation"
                    ),
                )
            classify_negative_rv(
                verify_rv,
                (CKR_OK, *_COMPLETION_REJECT_RVS),
                label=label,
                kind="crypto",
                allow_ok=True,
                operation="C_Verify",
                mechanism="CKM_SHA256_HMAC",
            )
        elif verify_rv is not None:
            classify_negative_rv(
                verify_rv,
                _VERIFY_REJECT_RVS,
                label="C_Verify of 32 zero bytes after destroy of active HMAC verify key",
                kind="crypto",
                operation="C_Verify",
                mechanism="CKM_SHA256_HMAC",
            )
        _judge_refused_destroy(destroy_rv)


# ---------------------------------------------------------------------------
# Derive probe (CKM_ECDH1_DERIVE — use-after-destroy of the base private key)
# ---------------------------------------------------------------------------
#
# C_DeriveKey is atomic (no Init/complete split), so the UAF pattern is
# modelled as a use-after-destroy of the base key handle: generate an EC
# keypair, destroy the private key, then call C_DeriveKey with the stale
# handle.  Unlike the other probes in this file, there is no Init-bound key
# reference that could snapshot key material.  A conformant module must reject
# the stale handle with a clean CKR (normally CKR_KEY_HANDLE_INVALID) without
# dereferencing freed memory.


_UAF_FACT_MAX_BYTES = 1024
_UAF_STRING_MAX_CHARS = 256
_UAF_RV_RE = re.compile(rf"0x[0-9a-f]{{8,{2 * ctypes.sizeof(ctypes.c_ulong)}}}")
_UAF_FACT_COMMON_KEYS = frozenset({"schema", "probe", "event", "attribute", "state"})
_UAF_FACT_ATTRIBUTE = {"name": "CKA_EC_POINT", "id": 385}
_UAF_FACT_STATES = frozenset(
    {"missing", "unusable", "read_error", "malformed_encoding", "invalid_point"}
)
_UAF_RV_MAX = (1 << (8 * ctypes.sizeof(ctypes.c_ulong))) - 1


def _json_no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Decode one JSON object while rejecting duplicate keys."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> object:
    raise ValueError(f"non-standard JSON constant {value!r}")


def _parse_uaf_fact(line: str) -> dict[str, object]:
    """Parse and validate one strict terminal derive setup fact."""
    payload = line.removeprefix("UAF:")
    if len(payload.encode("utf-8")) > _UAF_FACT_MAX_BYTES:
        raise ValueError("UAF fact exceeds bounded JSON size")
    value = json.loads(
        payload,
        object_pairs_hook=_json_no_duplicate_keys,
        parse_constant=_reject_json_constant,
    )
    if not isinstance(value, dict):
        raise ValueError("UAF fact must be a JSON object")
    if type(value.get("schema")) is not int or value["schema"] != 1:
        raise ValueError("UAF fact has an invalid schema")
    if value.get("probe") != "derive" or value.get("event") != "SETUP_ATTRIBUTE":
        raise ValueError("UAF fact has an invalid probe or event")
    attribute = value.get("attribute")
    if not isinstance(attribute, dict) or attribute != _UAF_FACT_ATTRIBUTE:
        raise ValueError("UAF fact has an invalid CKA_EC_POINT descriptor")
    if type(attribute.get("id")) is not int:
        raise ValueError("UAF fact uses a boolean where an integer is required")
    state = value.get("state")
    if not isinstance(state, str) or state not in _UAF_FACT_STATES:
        raise ValueError("UAF fact has an invalid setup state")

    expected_keys = {
        "missing": _UAF_FACT_COMMON_KEYS | {"value_type", "value_len"},
        "unusable": _UAF_FACT_COMMON_KEYS | {"value_type", "value_len"},
        "read_error": _UAF_FACT_COMMON_KEYS | {"operation", "rv"},
        "malformed_encoding": _UAF_FACT_COMMON_KEYS | {"diagnostic"},
        "invalid_point": _UAF_FACT_COMMON_KEYS | {"diagnostic"},
    }[state]
    if set(value) != expected_keys:
        raise ValueError("UAF fact has unknown or missing fields")

    if state == "missing":
        if value["value_type"] is not None or value["value_len"] is not None:
            raise ValueError("missing UAF fact must retain null legacy fields")
    elif state == "unusable":
        value_type = value["value_type"]
        value_len = value["value_len"]
        if not isinstance(value_type, str) or not value_type or len(value_type) > 64:
            raise ValueError("unusable UAF fact has an invalid value_type")
        if value_len is not None and (type(value_len) is not int or value_len < 0):
            raise ValueError("unusable UAF fact has an invalid value_len")
    elif state == "read_error":
        if value["operation"] != "C_GetAttributeValue":
            raise ValueError("read-error UAF fact has an invalid operation")
        rv = value["rv"]
        if type(rv) is not int or rv <= 0 or rv > _UAF_RV_MAX:
            raise ValueError("read-error UAF fact has an invalid CK_RV")
    else:
        diagnostic = value["diagnostic"]
        if (
            not isinstance(diagnostic, str)
            or not diagnostic
            or len(diagnostic) > _UAF_STRING_MAX_CHARS
        ):
            raise ValueError("point UAF fact has an invalid diagnostic")
    return value


def _parse_uaf_rv(line: str, prefix: str) -> int:
    """Parse a child CK_RV marker in its bounded, canonical form."""
    payload = line.removeprefix(prefix)
    if _UAF_RV_RE.fullmatch(payload) is None:
        raise ValueError(f"malformed {prefix[:-1]} marker")
    rv = int(payload, 16)
    if f"0x{rv:08x}" != payload:
        raise ValueError(f"non-canonical {prefix[:-1]} marker")
    return rv


def _uaf_protocol_error(context: str, errors: list[str]) -> C.Classification:
    return C.record_as(
        "harness_error",
        label=context,
        summary=f"{context}: malformed UAF protocol: {'; '.join(errors)}",
        detail={"protocol": "UAF", "errors": list(errors)},
    )


def _uaf_record_missing_fact(context: str, fact: dict[str, object]) -> C.Classification:
    """Record the legacy missing peer point as metadata unavailability."""
    return C.record_as(
        "not_operational",
        kind="metadata",
        label=context,
        operation="C_GetAttributeValue",
        mechanism=None,
        inherit_mechanism=False,
        actual=None,
        summary=(
            f"{context}: CKA_EC_POINT is unavailable; C_DeriveKey dependency could not be exercised"
        ),
        detail={"protocol": "UAF", "dependency": "C_DeriveKey", **fact},
    )


def _uaf_record_setup_fact(context: str, fact: dict[str, object]) -> C.Classification:
    """Record a validated terminal peer-point setup fact without leaking point data."""
    state = fact["state"]
    detail = {"protocol": "UAF", "dependency": "C_DeriveKey", **fact}
    if state == "missing":
        return _uaf_record_missing_fact(context, fact)
    if state in {"unusable", "malformed_encoding"}:
        description = (
            "CKA_EC_POINT is unusable"
            if state == "unusable"
            else "CKA_EC_POINT has malformed encoding"
        )
        return C.record_as(
            "not_operational",
            kind="metadata",
            label=context,
            operation="C_GetAttributeValue",
            mechanism=None,
            inherit_mechanism=False,
            actual=None,
            summary=f"{context}: {description}; C_DeriveKey dependency could not be exercised",
            detail=detail,
        )
    if state == "invalid_point":
        return C.record_as(
            "wrong_result",
            kind="crypto",
            label=context,
            operation="C_GetAttributeValue",
            mechanism=None,
            inherit_mechanism=False,
            actual=None,
            summary=f"{context}: invalid point returned in CKA_EC_POINT",
            detail=detail,
        )
    if state == "read_error":
        rv = fact["rv"]
        if type(rv) is not int:
            raise AssertionError("validated read-error fact must carry an integer CK_RV")
        if is_standard_ckr(rv) or is_vendor_defined_ckr(rv):
            return C.record_as(
                "not_operational",
                kind="metadata",
                label=context,
                operation="C_GetAttributeValue",
                mechanism=None,
                inherit_mechanism=False,
                actual=rv,
                summary=(
                    f"{context}: C_GetAttributeValue rejected CKA_EC_POINT with {ckr_name(rv)}"
                ),
                detail=detail,
            )
        return C.record_as(
            "self_contradiction",
            kind="metadata",
            label=context,
            operation="C_GetAttributeValue",
            mechanism=None,
            inherit_mechanism=False,
            actual=rv,
            summary=f"{context}: C_GetAttributeValue returned undefined CK_RV {ckr_name(rv)}",
            detail={**detail, "undefined_rv": rv},
        )
    raise AssertionError(f"unknown validated UAF setup fact state: {state!r}")


def _uaf_record_destroy_refusal(
    context: str,
    destroy_rv: int,
    target_rv: int | None,
    *,
    target_key: str,
    destroy_description: str,
) -> C.Classification:
    return C.record_as(
        "not_operational",
        label=context,
        operation="C_DestroyObject",
        actual=destroy_rv,
        summary=(
            f"{context}: C_DestroyObject refused destruction of the {destroy_description} "
            f"({ckr_name(destroy_rv)})"
        ),
        detail={
            "protocol": "UAF",
            "destroy_rv": destroy_rv,
            target_key: target_rv,
        },
    )


def _uaf_record_undefined_rv(
    context: str,
    *,
    operation: str,
    rv: int,
    destroy_rv: int | None = None,
    target_rv: int | None = None,
    target_key: str,
    mechanism: str | None,
) -> C.Classification:
    return C.record_as(
        "self_contradiction",
        kind="metadata",
        label=context,
        operation=operation,
        mechanism=mechanism,
        actual=rv,
        summary=f"{context}: {operation} returned undefined CK_RV {ckr_name(rv)}",
        detail={
            "protocol": "UAF",
            "destroy_rv": destroy_rv,
            target_key: target_rv,
            "undefined_rv": rv,
        },
    )


def _uaf_record_target_refusal(
    context: str,
    destroy_rv: int,
    target_rv: int,
    *,
    target_key: str,
    target_operation: str,
    target_mechanism: str,
    expected_rv: int,
    target_description: str,
) -> C.Classification:
    return C.record_as(
        "nonspec_reject",
        label=context,
        operation=target_operation,
        mechanism=target_mechanism,
        expected=(expected_rv,),
        actual=target_rv,
        summary=(
            f"{context}: {target_operation} rejected the destroyed {target_description} "
            f"with {ckr_name(target_rv)}, expected {ckr_name(expected_rv)}"
        ),
        detail={
            "protocol": "UAF",
            "destroy_rv": destroy_rv,
            target_key: target_rv,
        },
    )


def _check_direct_handle_probe(
    rc: int,
    stdout: str,
    stderr: str,
    *,
    context: str,
    target_marker: str,
    target_key: str,
    target_operation: str,
    target_mechanism: str,
    target_description: str,
    destroy_description: str,
    allow_missing_fact: bool,
) -> None:
    """Classify a synchronous stale-handle probe's protocol and process disposition."""
    termination = termination_from_returncode(
        rc,
        timed_out=SUBPROCESS_TIMEOUT_MARKER in stderr,
        stderr=stderr,
    )
    interrupted = str(termination["kind"]) in {"signal", "external-kill", "exception", "timeout"}
    normal_completion = rc == 0 and not interrupted
    if normal_completion:
        judge_refused_setup(stdout, context=context)
    errors: list[str] = []
    marker_order: list[str] = []
    marker_validity: list[bool] = []
    setup_payloads: list[str] = []
    facts: list[dict[str, object]] = []
    destroy_rvs: list[int] = []
    target_rvs: list[int] = []

    for line in stdout.splitlines():
        if line.startswith("SETUP_XFAIL:"):
            marker_order.append("setup")
            payload = line.removeprefix("SETUP_XFAIL:").strip()
            if not payload:
                errors.append("empty SETUP_XFAIL marker")
                marker_validity.append(False)
            else:
                setup_payloads.append(payload)
                marker_validity.append(True)
            continue
        if line.startswith("UAF:"):
            marker_order.append("fact")
            if allow_missing_fact:
                try:
                    facts.append(_parse_uaf_fact(line))
                except (ValueError, TypeError, json.JSONDecodeError) as exc:
                    errors.append(f"malformed UAF fact: {exc}")
                    marker_validity.append(False)
                else:
                    marker_validity.append(True)
            else:
                errors.append("malformed UAF protocol marker")
                marker_validity.append(False)
            continue
        if line.startswith("DESTROY_RV:"):
            marker_order.append("destroy")
            try:
                destroy_rvs.append(_parse_uaf_rv(line, "DESTROY_RV:"))
            except ValueError as exc:
                errors.append(str(exc))
                marker_validity.append(False)
            else:
                marker_validity.append(True)
            continue
        if line.startswith(f"{target_marker}:"):
            marker_order.append("target")
            try:
                target_rvs.append(_parse_uaf_rv(line, f"{target_marker}:"))
            except ValueError as exc:
                errors.append(str(exc))
                marker_validity.append(False)
            else:
                marker_validity.append(True)
            continue
        reserved_marker = "DIGEST_KEY_RV" if target_marker == "DERIVE_RV" else "DERIVE_RV"
        if line.startswith(reserved_marker):
            marker_order.append("reserved")
            marker_validity.append(False)
            errors.append(f"reserved UAF protocol marker: {reserved_marker}")
            continue
        if line.startswith(("SETUP_XFAIL", "UAF", "DESTROY_RV", target_marker)):
            marker = line.split(":", 1)[0]
            marker_order.append(
                "setup"
                if marker == "SETUP_XFAIL"
                else "fact"
                if marker == "UAF"
                else "destroy"
                if marker == "DESTROY_RV"
                else "target"
            )
            marker_validity.append(False)
            errors.append("malformed UAF protocol marker")

    if len(setup_payloads) > 1:
        errors.append("duplicate SETUP_XFAIL markers")
    if len(facts) > 1:
        errors.append("duplicate UAF missing-point facts")
    if len(destroy_rvs) > 1:
        errors.append("duplicate DESTROY_RV markers")
    if len(target_rvs) > 1:
        errors.append(f"duplicate {target_marker} markers")

    if normal_completion:
        valid_setup = len(setup_payloads) == 1 and marker_order == ["setup"]
        valid_missing = allow_missing_fact and len(facts) == 1 and marker_order == ["fact"]
        valid_target = (
            len(destroy_rvs) == 1 and len(target_rvs) == 1 and marker_order == ["destroy", "target"]
        )
        if not (valid_setup or valid_missing or valid_target):
            errors.append("normal completion does not contain one valid terminal branch")
    elif marker_order:
        if len(setup_payloads) == 1 and marker_order != ["setup"]:
            errors.append("SETUP_XFAIL is mixed with another UAF branch")
        if len(facts) == 1 and marker_order != ["fact"]:
            errors.append("missing UAF fact is mixed with target RV markers")
        if (
            not setup_payloads
            and not facts
            and marker_order
            not in (
                ["destroy"],
                ["destroy", "target"],
            )
        ):
            errors.append("UAF markers are not a valid interrupted prefix")

    semantic: list[C.Classification] = []
    first_valid_marker = next(
        (marker_order[index] for index, valid in enumerate(marker_validity) if valid),
        None,
    )
    if first_valid_marker == "setup" and setup_payloads:
        semantic.append(
            C.record_as(
                "not_operational",
                label=context,
                summary=f"{context}: {setup_payloads[0]}",
                detail={"protocol": "UAF", "protocol_marker": "SETUP_XFAIL"},
            )
        )
    if first_valid_marker == "fact" and facts:
        semantic.append(_uaf_record_setup_fact(context, facts[0]))

    # Keep the longest valid target prefix independently of later protocol
    # corruption.  A valid DESTROY_RV/target-RV pair followed by a late marker
    # still proves its provider outcome; the trailing marker is a separate
    # harness defect and must not erase that evidence.
    target_prefix_len = 0
    for expected in ("destroy", "target"):
        index = target_prefix_len
        if (
            index >= len(marker_order)
            or marker_order[index] != expected
            or not marker_validity[index]
        ):
            break
        target_prefix_len += 1

    if target_prefix_len:
        destroy_rv = destroy_rvs[0]
        target_rv = target_rvs[0] if target_prefix_len == 2 else None
        destroy_defined = is_standard_ckr(destroy_rv) or is_vendor_defined_ckr(destroy_rv)
        target_defined = (
            target_rv is None or is_standard_ckr(target_rv) or is_vendor_defined_ckr(target_rv)
        )
        if not destroy_defined:
            semantic.append(
                _uaf_record_undefined_rv(
                    context,
                    operation="C_DestroyObject",
                    rv=destroy_rv,
                    destroy_rv=destroy_rv,
                    target_rv=target_rv,
                    target_key=target_key,
                    mechanism=None,
                )
            )
        if target_rv is not None and not target_defined:
            semantic.append(
                _uaf_record_undefined_rv(
                    context,
                    operation=target_operation,
                    rv=target_rv,
                    destroy_rv=destroy_rv,
                    target_rv=target_rv,
                    target_key=target_key,
                    mechanism=target_mechanism,
                )
            )
        if destroy_defined and destroy_rv != int(CKR_OK):
            semantic.append(
                _uaf_record_destroy_refusal(
                    context,
                    destroy_rv,
                    target_rv,
                    target_key=target_key,
                    destroy_description=destroy_description,
                )
            )
        elif (
            destroy_defined
            and destroy_rv == int(CKR_OK)
            and target_rv is not None
            and target_defined
        ):
            if target_rv == int(CKR_KEY_HANDLE_INVALID):
                pass
            elif target_rv == int(CKR_OK):
                semantic.append(
                    C.record_as(
                        "self_contradiction",
                        kind="lifecycle",
                        label=context,
                        operation=target_operation,
                        mechanism=target_mechanism,
                        expected=(CKR_KEY_HANDLE_INVALID,),
                        actual=target_rv,
                        summary=(
                            f"{context}: {target_operation} accepted a destroyed "
                            f"{target_description} handle after C_DestroyObject"
                        ),
                        detail={
                            "protocol": "UAF",
                            "destroy_rv": destroy_rv,
                            target_key: target_rv,
                        },
                    )
                )
            else:
                semantic.append(
                    _uaf_record_target_refusal(
                        context,
                        destroy_rv,
                        target_rv,
                        target_key=target_key,
                        target_operation=target_operation,
                        target_mechanism=target_mechanism,
                        expected_rv=int(CKR_KEY_HANDLE_INVALID),
                        target_description=target_description,
                    )
                )

    protocol_record = _uaf_protocol_error(context, errors) if errors else None

    before_process = len(C.get_records())
    explicit_harness = False
    capability_skip: BaseException | None = None
    try:
        _, explicit_harness = assert_subprocess_completed(rc, stdout, stderr, context=context)
    except BaseException as exc:
        process_records = C.get_records()[before_process:]
        crash = next((item for item in reversed(process_records) if item.reason == "crash"), None)
        if crash is not None:
            crash.detail = {
                **(crash.detail or {}),
                "parsed_measurement": {
                    "destroy_rv": destroy_rvs[0] if destroy_rvs else None,
                    target_key: target_rvs[0] if target_rvs else None,
                },
            }
            # Crash/timeout is authoritative after preserving the parsed provider
            # prefix in the crash record.
            raise
        process_harness = next(
            (
                item
                for item in reversed(process_records)
                if item.reason in PROCESS_DISPOSITION_REASONS
            ),
            None,
        )
        if process_harness is None:
            if isinstance(exc, pytest.skip.Exception):
                capability_skip = exc
            else:
                raise
        # Positive child exits are deferred until provider hard/protocol evidence
        # has taken precedence over this process-level harness defect.
        explicit_harness = True
    process_records = C.get_records()[before_process:]
    process_harness = next(
        (item for item in reversed(process_records) if item.reason in PROCESS_DISPOSITION_REASONS),
        None,
    )

    hard = next((item for item in semantic if item.outcome == "fail"), None)
    if hard is not None:
        C.raise_for_record(hard)
    if protocol_record is not None:
        C.raise_for_record(protocol_record)
    if explicit_harness and process_harness is not None:
        C.raise_for_record(process_harness)
    provider = next((item for item in semantic if item.outcome == "xfail"), None)
    if provider is not None:
        C.raise_for_record(provider)
    if capability_skip is not None:
        raise capability_skip
    if not interrupted and rc != 0 and process_harness is not None:
        C.raise_for_record(process_harness)


def _check_derive_probe(
    rc: int,
    stdout: str,
    stderr: str,
    *,
    context: str,
) -> None:
    """Classify the derive probe's bounded protocol and process disposition."""
    _check_direct_handle_probe(
        rc,
        stdout,
        stderr,
        context=context,
        target_marker="DERIVE_RV",
        target_key="derive_rv",
        target_operation="C_DeriveKey",
        target_mechanism="CKM_ECDH1_DERIVE",
        target_description="EC private key",
        destroy_description="derive base object",
        allow_missing_fact=True,
    )


def _check_digest_probe(
    rc: int,
    stdout: str,
    stderr: str,
    *,
    context: str,
) -> None:
    """Classify the digest stale-handle probe's protocol and process disposition."""
    _check_direct_handle_probe(
        rc,
        stdout,
        stderr,
        context=context,
        target_marker="DIGEST_KEY_RV",
        target_key="digest_key_rv",
        target_operation="C_DigestKey",
        target_mechanism="CKM_SHA256",
        target_description="digest key",
        destroy_description="digest key",
        allow_missing_fact=False,
    )


class TestDeriveOperationStateUAF:
    """``C_DeriveKey`` with a destroyed base-key handle must not cause a UAF crash."""

    def test_derive_after_destroy_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Using a destroyed private-key handle in ``C_DeriveKey`` must not UAF.

        ``C_DeriveKey`` is atomic (no Init/complete split), so the use-after-free
        pattern is modelled as a use-after-destroy of the base key: the EC private
        key is destroyed immediately before ``C_DeriveKey`` is called with the stale
        handle.  There is no key-binding Init phase and therefore no snapshot-based
        success path: a conformant module must reject the stale handle with a clean
        error (CWE-416) rather than dereferencing freed memory.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("EC_KEY_PAIR_GEN"):
            pytest.skip("CKM_EC_KEY_PAIR_GEN not supported")
        if not rs.has_mechanism("ECDH1_DERIVE"):
            pytest.skip("CKM_ECDH1_DERIVE not supported")

        result = run_probe(
            "operation_state_uaf",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "derive",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rc, out, err = result.returncode, result.stdout, result.stderr
        _check_derive_probe(
            rc,
            out,
            err,
            context="C_DeriveKey with destroyed base-key handle (use-after-destroy)",
        )


# ---------------------------------------------------------------------------
# Cross-session probe: token key sign-inited in session A, destroyed from B
# ---------------------------------------------------------------------------
#
# Token objects are shared across sessions on the same slot.  If the module
# tracks the key reference by raw pointer and a second session frees the
# object store entry, the first session's pending C_Sign may dereference freed
# memory.  The probe exercises this path single-threadedly, sequentially:
#   Session A: C_SignInit(token_key)
#   Session B: C_DestroyObject(token_key)
#   Session A: C_Sign(...)
# A crash is the only finding; completion and clean rejection are both
# conformant (CWE-416, PKCS#11 object-lifecycle / session-sharing semantics).


class TestCrossSessionOperationStateUAF:
    """Cross-session UAF: token key destroyed from session B during active sign in A."""

    def test_cross_session_sign_after_destroy_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Destroying a token key from session B while session A has it sign-inited.

        Token objects are visible across all sessions on the same slot.  If the
        module tracks the active operation's key by raw pointer and another session
        frees the backing object, the pending ``C_Sign`` in session A may dereference
        freed memory (CWE-416).  Conformant outcomes: the destroy is refused while
        the operation is active, the operation is invalidated so ``C_Sign`` returns a
        clean error, or (snapshot-based) the sign completes normally.  A crash is the
        finding.  The token object is cleaned up before the probe exits so no
        persistent mutation is left on the token.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("SHA256_HMAC"):
            pytest.skip("CKM_SHA256_HMAC not supported")
        skip_if_token_write_protected(rs.raw, rs.slot_id)

        result = run_probe(
            "operation_state_uaf",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "cross_session",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rc, out, err = result.returncode, result.stdout, result.stderr
        assert_subprocess_no_crash(
            rc,
            out,
            err,
            context="C_Sign in session A after C_DestroyObject from session B (cross-session UAF)",
        )
        destroy_rv = _destroy_answer(out)
        check_probe_refusal(rs, out)
        xsession_rv = _parse_rv(out, "XSESSION_SIGN_RV:")
        if xsession_rv is not None:
            classify_negative_rv(
                xsession_rv,
                _COMPLETION_REJECT_RVS,
                label="C_Sign(session A) after cross-session destroy of active token key",
                allow_ok=True,
            )
        xsession_rv2 = _parse_rv(out, "XSESSION_SIGN_RV2:")
        if xsession_rv2 is not None:
            classify_negative_rv(
                xsession_rv2,
                _COMPLETION_REJECT_RVS,
                label="C_Sign(session A, 2nd pass) after cross-session destroy of active token key",
                allow_ok=True,
            )
        _check_output(
            out,
            "SIGN_OUT:",
            label="HMAC C_Sign (key destroyed by another session)",
            operation="C_Sign",
            mechanism="CKM_SHA256_HMAC",
        )
        _judge_refused_destroy(destroy_rv)


# ---------------------------------------------------------------------------
# ECDSA sign probe — asymmetric destroy-mid-sign
# ---------------------------------------------------------------------------
#
# C_SignInit(CKM_ECDSA, priv) → C_DestroyObject(priv) → C_Sign on the stale
# operation state.  ECDSA modular arithmetic dereferences the private-key scalar;
# if the module holds a raw pointer to the key's CKA_VALUE field and the object
# store entry is freed by C_DestroyObject, the subsequent C_Sign walks freed
# memory (CWE-416).  The probe is single-threaded and sequential.


class TestSignEcdsaOperationStateUAF:
    """``C_Sign`` (ECDSA) after ``C_DestroyObject`` on the private key must not crash."""

    def test_ecdsa_sign_after_destroy_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Destroying the EC private key mid-ECDSA-sign must not cause a UAF crash.

        After ``C_DestroyObject`` on the active EC private key, the operation's stored
        key reference may point to freed memory (CWE-416).  A conformant module either
        refuses the destroy while the operation is active, invalidates the operation so
        ``C_Sign`` returns a clean error, or (snapshot-based) completes normally.  A
        crash is the finding.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("EC_KEY_PAIR_GEN"):
            pytest.skip("CKM_EC_KEY_PAIR_GEN not supported")
        if not rs.has_mechanism("ECDSA"):
            pytest.skip("CKM_ECDSA not supported")

        result = run_probe(
            "operation_state_uaf",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "ecdsa_sign",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rc, out, err = result.returncode, result.stdout, result.stderr
        assert_subprocess_no_crash(
            rc,
            out,
            err,
            context="C_Sign(ECDSA) after C_DestroyObject (operation-state UAF)",
        )
        destroy_rv = _destroy_answer(out)
        sign_rv = _parse_rv(out, "SIGN_RV:")
        if sign_rv is not None:
            classify_negative_rv(
                sign_rv,
                _COMPLETION_REJECT_RVS,
                label="C_Sign(ECDSA) after destroy of active EC private key",
                allow_ok=True,
            )
        sign_rv2 = _parse_rv(out, "SIGN_RV2:")
        if sign_rv2 is not None:
            classify_negative_rv(
                sign_rv2,
                _COMPLETION_REJECT_RVS,
                label="C_Sign(ECDSA, 2nd pass) after destroy of active EC private key",
                allow_ok=True,
            )
        _check_ecdsa_signature(out)
        _judge_refused_destroy(destroy_rv)


# ---------------------------------------------------------------------------
# RSA decrypt probe — asymmetric destroy-mid-decrypt
# ---------------------------------------------------------------------------
#
# C_DecryptInit(CKM_RSA_PKCS, priv) → C_DestroyObject(priv) → C_Decrypt.
# RSA PKCS#1 v1.5 decryption uses the CRT values of the private key; if the module
# holds raw pointers into the object store entry freed by C_DestroyObject, the
# subsequent C_Decrypt walks freed memory (CWE-416).  The ciphertext is made with
# the public key, so a plaintext with CKR_OK can be checked.


class TestDecryptRsaOperationStateUAF:
    """``C_Decrypt`` (RSA_PKCS) after ``C_DestroyObject`` on the active key must not crash."""

    def test_rsa_decrypt_after_destroy_does_not_crash(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """Destroying the RSA private key mid-decrypt must not cause a UAF crash.

        After ``C_DestroyObject`` on the active RSA private key, the operation's stored
        key reference may point to freed memory (CWE-416).  A conformant module either
        refuses the destroy while the operation is active, invalidates the operation so
        ``C_Decrypt`` returns a clean error, or (snapshot-based) decrypts correctly.
        A crash and a wrong plaintext with ``CKR_OK`` are findings.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported")
        if not rs.has_mechanism("RSA_PKCS"):
            pytest.skip("CKM_RSA_PKCS not supported")

        result = run_probe(
            "operation_state_uaf",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "probe": "rsa_decrypt",
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        rc, out, err = result.returncode, result.stdout, result.stderr
        context = "C_Decrypt(RSA_PKCS) after C_DestroyObject (operation-state UAF)"
        init_rv = _parse_rv(out, "DECRYPT_INIT_RV:")
        if init_rv is not None:
            skip_if_probe_start_refused(
                rs, result, init_rv, "C_DecryptInit", int(CKM_RSA_PKCS), context=context
            )
        assert_subprocess_no_crash(rc, out, err, context=context)
        destroy_rv = _destroy_answer(out)
        genuine = _parse_line(out, "EXPECTED:") is not None
        reject_rvs = _COMPLETION_REJECT_RVS if genuine else _RSA_DECRYPT_REJECT_RVS
        dec_rv = _parse_rv(out, "DECRYPT_RV:")
        if dec_rv is not None:
            classify_negative_rv(
                dec_rv,
                reject_rvs,
                label="C_Decrypt(RSA_PKCS) after destroy of active RSA private key",
                allow_ok=True,
            )
        dec_rv2 = _parse_rv(out, "DECRYPT_RV2:")
        if dec_rv2 is not None:
            classify_negative_rv(
                dec_rv2,
                reject_rvs,
                label="C_Decrypt(RSA_PKCS, 2nd pass) after destroy of active RSA private key",
                allow_ok=True,
            )
        _check_output(
            out,
            "DECRYPT_OUT:",
            label="RSA_PKCS C_Decrypt",
            operation="C_Decrypt",
            mechanism="CKM_RSA_PKCS",
        )
        _judge_refused_destroy(destroy_rv)
