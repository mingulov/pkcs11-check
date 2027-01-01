"""Mechanism-driven sign/verify tests.

Parametrized by mech_sign_entry -- tests every sign mechanism advertised by the
module that also has a registry config.

Key types covered:
- HMAC (SHA-1/224/256/384/512, SHA3, BLAKE2b, RIPEMD): generic secret key
- AES-MAC / AES-CMAC / AES-GMAC: AES key
- RSA-PKCS, RSA-PSS, RSA-X9.31, SHA*-RSA-PKCS, SHA*-RSA-PKCS-PSS: RSA keypair
- ECDSA, ECDSA-SHA*, EdDSA: EC keypair
- ML-DSA, SLH-DSA: PQC keypair
- DSA: keypair of published domain parameters
- GOSTR/KEA: require domain parameters -- skipped

The tampered-data test verifies that C_Verify returns False (CKR_SIGNATURE_INVALID
or CKR_SIGNATURE_LEN_RANGE) when the data does not match the signature.
"""

from __future__ import annotations

import hashlib
from typing import Any, Literal

import pytest

from pkcs11_check.classification import (
    Classification,
    classify,
    raise_strongest,
    record_as,
)
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.pack_mechanisms import mech_eddsa
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    sign_single,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKF_SIGN,
    CKM,
    CKM_EDDSA,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._announced_sizes import NOT_ANNOUNCED, outside
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._ec_signature_answers import ED448, judge_signature, key_type_of
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._operability import not_operational_reason
from pkcs11_check.testcases._provisioning import (
    provision_ec_private_key,
    provision_rsa_private_key,
)
from pkcs11_check.testcases._signature_policy import (
    require_rejected,
    signature_rejected_or_xfail,
)
from pkcs11_check.testcases._unjudged_refusal import (
    MissingCall,
    missing_call_behind,
    skip_missing,
)
from pkcs11_check.testcases._x931 import x931_sign_input
from pkcs11_check.testcases.conftest import (
    assert_correct,
    import_rsa_public_key_negotiated,
    import_secret_key_negotiated,
    is_known_error,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    build_params_from_vector,
    generate_key_for_sign,
    make_mech_param_or_skip,
)
from pkcs11_check.testcases.mechanism_registry import MechConfig

# KAT key-import reject classification (import-skip audit A9). The merged tuple is
# SPLIT (Batch 3b) the way Batch 2 split the EC public-key tuples: a
# genuine-capability-absence branch (the specific curve is not supported) stays a
# skip; the broad import-failure codes are "advertised but not operational" ->
# xfail (KEY_SIZE_RANGE and TEMPLATE_INCOMPLETE/INCONSISTENT count as broad per
# the Batch 2 verdict). The generic xfail helper gates on the broad set; the EC
# private site filters curve-absence to skip first; the EC private key is now
# routed through provision_ec_private_key (unwrap injection on no-create modules).
_KAT_EC_CURVE_UNSUPPORTED_RVS = (
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
)

_KAT_IMPORT_CAPABILITY_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

pytestmark = [pytest.mark.mechanism_coverage, pytest.mark.sign]

_MAC_GENERAL_STYLES = frozenset({"mac_general", "rc2_mac_general", "rc5_mac_general"})
_KAT_POLICY_REFUSAL = "validation policy (CKR_OPERATION_NOT_VALIDATED)"
_KAT_CREATE_UNAVAILABLE = "Module does not implement C_CreateObject"
_DEFERRED_KAT_INIT_RVS = (
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_PARAM_INVALID,
)


def _record_kat_call_refusal(
    exc: CkrAssertionError,
    label: str,
    source: str | None,
    vector_id: str,
) -> Classification:
    return record_as(
        "not_operational",
        label=label,
        actual=exc.rv,
        operation=exc.operation,
        source=source,
        vector_id=vector_id,
        summary=not_operational_reason(label, ckr_name(exc.rv)),
    )


def _defer_kat_mismatch(
    exc: BaseException, findings: list[Classification], *, operation: str, vector_id: str | None
) -> None:
    # Only the typed failure emitted by this row's own assert_correct is
    # eligible for deferment. An unrelated exception is not a comparison.
    finding = getattr(exc, "_pkcs11_check_classification", None)
    if (
        not isinstance(finding, Classification)
        or finding.reason != "wrong_result"
        or finding.operation != operation
        or finding.vector_id != vector_id
    ):
        raise exc
    findings.append(finding)


def _retain_grouped_kat_setup_refusal(
    exc: BaseException, *, source: str | None, vector_id: str
) -> Classification:
    # Retain the existing import verdict. It is evidence about setup,
    # not an answer, and must not outrank a completed wrong result.
    finding = getattr(exc, "_pkcs11_check_classification", None)
    if (
        not isinstance(finding, Classification)
        or finding.reason != "not_operational"
        or finding.operation != "C_CreateObject"
    ):
        raise exc
    finding.source = source
    finding.vector_id = vector_id
    return finding


def _judge_changed_mac(
    rs: RawSession, entry: MechEntry, key: int, message: bytes, mac: bytes, params: Any
) -> Classification | None:
    """The finding about a published MAC with one bit changed, or None if it is refused."""
    changed = bytes([mac[0] ^ 1]) + mac[1:]
    try:
        try:
            accepted = verify_single(
                rs.raw, rs.sh, key, CKM(entry.mech_id), message, changed, mech_param=params
            )
        except AssertionError as exc:
            accepted = signature_rejected_or_xfail(exc, f"{entry.mech_name}:kat-verify")
        require_rejected(accepted, what="a changed MAC", mechanism=f"CKM_{entry.mech_name}")
    except (pytest.fail.Exception, pytest.xfail.Exception) as judged:
        finding = getattr(judged, "_pkcs11_check_classification", None)
        if not isinstance(finding, Classification):
            raise
        return finding
    return None


def _expected_mac_general_len(config: object) -> int | None:
    param_recipe = getattr(config, "param_recipe", None)
    if param_recipe is None or param_recipe.style not in _MAC_GENERAL_STYLES:
        return None
    mac_len = param_recipe.defaults.get("mac_len")
    if mac_len is None:
        return None
    return int(mac_len)


def _ckr_name_from_exception(exc: AssertionError) -> str:
    rv = getattr(exc, "rv", None)
    if rv is not None:
        return ckr_name(rv)
    return str(exc)


def _xfail_ec_kat_import_not_operational(
    exc: AssertionError,
    entry: MechEntry,
    object_label: str,
) -> None:
    """Classify an EC-private KAT key-import reject (import-skip audit A9 EC leg).

    Curve-genuine-absence CKRs (CKR_CURVE_NOT_SUPPORTED / CKR_DOMAIN_PARAMS_INVALID)
    keep the capability skip -- the specific curve is genuinely absent. A broad
    import-failure CKR, on a sign mechanism the module ADVERTISES (the
    ``mech_sign_entry`` registry parametrization is advertised-by-construction),
    is "advertised but not operational" -> xfail. The EC private key is now routed
    through ``provision_ec_private_key`` (create path on normal modules; unwrap
    injection on no-create modules). Non-CKR AssertionErrors propagate
    (harness/coding bug). This routes the EC leg to the same
    ``not_operational_reason`` wording as the RSA/secret legs, closing the
    setup/op asymmetry on the EC family.
    """
    if is_known_error(exc, _KAT_EC_CURVE_UNSUPPORTED_RVS):
        # Genuine capability absence: this specific curve is not supported
        # (CKR_CURVE_NOT_SUPPORTED / CKR_DOMAIN_PARAMS_INVALID). Skip stays.
        pytest.skip(
            f"{entry.mech_name}: cannot import {object_label} for KAT setup: "
            f"{_ckr_name_from_exception(exc)}"
        )
    # Broad import-failure CKR -> xfail (may include curve-capability rejects
    # expressed as generic CKRs -- recorded as xfail, not hidden).
    _xfail_kat_import_not_operational(exc, entry, object_label)


def _xfail_rsa_kat_import_not_operational(
    exc: AssertionError,
    entry: MechEntry,
    object_label: str,
) -> None:
    """Classify RSA KAT key-import rejects (import-skip audit A9 RSA).

    The RSA key is provisioned through ``provision_rsa_private_key`` /
    ``import_rsa_public_key_negotiated``; a clean broad import-failure CKR after
    negotiation exhaustion on a sign mechanism the module ADVERTISES (the
    ``mech_sign_entry`` registry parametrization is advertised-by-construction)
    is advertised-but-not-operational -> xfail, never skip. This matches the
    op-stage ``claim_refusal_passes`` routing so the setup/op asymmetry on the
    RSA family is closed. Non-CKR AssertionErrors propagate (harness/coding bug).
    """
    _xfail_kat_import_not_operational(exc, entry, object_label)


def _xfail_kat_import_not_operational(
    exc: AssertionError,
    entry: MechEntry,
    object_label: str,
) -> None:
    """Classify negotiated KAT key-import rejects for any mechanism family.

    A clean broad import-failure CKR after negotiation exhaustion on a sign
    mechanism the module ADVERTISES is advertised-but-not-operational -> xfail,
    never skip.  Non-CKR AssertionErrors propagate (harness/coding bug).

    Probe key: ``{entry.mech_name}:key-import`` -- consistent with the RSA and
    symmetric-MAC call sites.
    """
    if is_known_error(exc, _KAT_IMPORT_CAPABILITY_REJECT_RVS):
        classify(
            "not_operational",
            kind="crypto",
            label=f"{entry.mech_name}:key-import",
            operation="C_CreateObject",
            mechanism=entry.mech_name,
            actual=getattr(exc, "rv", None),
            summary=not_operational_reason(
                f"{entry.mech_name}:key-import",
                f"{object_label}: {_ckr_name_from_exception(exc)}"
                if isinstance(exc, CkrAssertionError)
                else f"{object_label}: {exc}",
            ),
        )
    raise exc


def _skip_otp(entry: MechEntry) -> None:
    """C_Sign gives a structure with the one-time password in it, and data is not signed."""
    recipe = entry.config.param_recipe if entry.config is not None else None
    if recipe is not None and recipe.style == "otp":
        pytest.skip(f"{entry.mech_name}: one-time passwords have their own tests (test_otp.py)")


def _data_to_sign(config: MechConfig, message: bytes) -> bytes:
    """What the mechanism takes for ``message``: some take only a digest or mu of it."""
    if config.input_constraint == "prehash":
        return hashlib.sha256(message).digest()
    if config.input_constraint == "x931":
        return x931_sign_input(message, "sha256")
    if config.input_constraint == "mu":
        return hashlib.sha512(message).digest()  # any 64 bytes can be a mu
    return message


class TestMechSignRoundtrip:
    """Sign then verify roundtrip for every advertised sign mechanism."""

    def test_roundtrip(self, p11_module_session: RawSession, mech_sign_entry: MechEntry) -> None:
        """Sign data then verify -- must return True."""
        rs = p11_module_session
        entry = mech_sign_entry
        config = entry.config
        assert config is not None
        _skip_otp(entry)

        sign_key, verify_key = generate_key_for_sign(rs, entry, config)
        verify_key_handle = verify_key if verify_key is not None else sign_key

        try:
            data = _data_to_sign(config, b"hello pkcs11 sign test" * 2)
            mech_param = make_mech_param_or_skip(entry)

            try:
                sig = sign_single(
                    rs.raw, rs.sh, sign_key, CKM(entry.mech_id), data, mech_param=mech_param
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:sign"):
                    return
            expected_mac_len = _expected_mac_general_len(config)
            if expected_mac_len is not None:
                assert len(sig) == expected_mac_len, (
                    f"{entry.mech_name}: MAC length mismatch: "
                    f"got {len(sig)}, expected {expected_mac_len}"
                )
            try:
                ok = verify_single(
                    rs.raw,
                    rs.sh,
                    verify_key_handle,
                    CKM(entry.mech_id),
                    data,
                    sig,
                    mech_param=mech_param,
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:verify"):
                    return
            require_verified(ok, mechanism=entry.mech_id, detail={"signature": sig.hex()})
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None:
                destroy_quietly(rs.raw, rs.sh, verify_key)

    def test_tampered_data_fails_verify(
        self, p11_module_session: RawSession, mech_sign_entry: MechEntry
    ) -> None:
        """Sign data A, verify with data B -- must return False."""
        rs = p11_module_session
        entry = mech_sign_entry
        config = entry.config
        assert config is not None
        _skip_otp(entry)

        sign_key, verify_key = generate_key_for_sign(rs, entry, config)
        verify_key_handle = verify_key if verify_key is not None else sign_key

        try:
            data_a = _data_to_sign(config, b"original data for signing")
            data_b = _data_to_sign(config, b"tampered data XXXXXXXXXXX")
            mech_param = make_mech_param_or_skip(entry)

            try:
                sig = sign_single(
                    rs.raw, rs.sh, sign_key, CKM(entry.mech_id), data_a, mech_param=mech_param
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:sign"):
                    return
            expected_mac_len = _expected_mac_general_len(config)
            if expected_mac_len is not None:
                assert len(sig) == expected_mac_len, (
                    f"{entry.mech_name}: MAC length mismatch: "
                    f"got {len(sig)}, expected {expected_mac_len}"
                )
            try:
                ok = verify_single(
                    rs.raw,
                    rs.sh,
                    verify_key_handle,
                    CKM(entry.mech_id),
                    data_b,
                    sig,
                    mech_param=mech_param,
                )
            except AssertionError as exc:
                if signature_rejected_or_xfail(exc, entry.mech_name) is False:
                    return
                raise
            require_rejected(
                ok,
                what="a signature over changed data",
                mechanism=f"CKM_{entry.mech_name}",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, sign_key)
            if verify_key is not None:
                destroy_quietly(rs.raw, rs.sh, verify_key)


def _run_asymmetric_sign_kat(
    rs: RawSession,
    entry: MechEntry,
    config: object,
    vec: dict,  # type: ignore[type-arg]
    p11_config: object = None,
    *,
    deferred: list[Classification] | None = None,
) -> (
    MissingCall
    | Literal[
        True,
        "compared",
        "not_checked",
        "policy_refused_init",
        "policy_refused_unknown",
        "setup_refused",
        "setup_unavailable",
        "init_refused",
        "terminal_refused",
        "mismatch",
    ]
):
    """Import an RSA key from a KAT vector and sign/verify.

    RSA PKCS#1 v1.5 (verify_only=False): sign with private key, compare bytes.
    RSA-PSS (verify_only=True): verify the stored sig with the imported
      public key (n, e available in vector).
    EC/Edwards: see `_run_ec_sign_kat`.
    Public Verify notes a refused Init separately from a terminal refusal whose
    session cleanup was only best-effort.

    The signing path returns True on a sanctioned policy refusal, without
    certifying an answer or the operation's phase. Other results distinguish a
    comparison and a row for which a comparison could not run.
    """
    from pkcs11_check.testcases.mechanism_helpers import build_params_from_vector

    param_recipe = getattr(config, "param_recipe", None)
    if param_recipe is None:
        pytest.skip(f"No param_recipe configured for {entry.mech_name}")
    mech_param = build_params_from_vector(entry.mech_id, param_recipe, vec)
    if mech_param == "SKIP":
        return "not_checked"

    input_data = bytes.fromhex(vec["input_hex"])
    verify_only: bool = bool(vec.get("verify_only", False))

    if "n_hex" in vec and verify_only:
        try:
            pub_key = import_rsa_public_key_negotiated(
                rs,
                n=bytes.fromhex(vec["n_hex"]),
                e=bytes.fromhex(vec["e_hex"]),
                attrs={CKA_VERIFY: True},
            )
        except pytest.skip.Exception as unavailable:
            if deferred is None or str(unavailable) != _KAT_CREATE_UNAVAILABLE:
                raise
            return missing_call_behind(unavailable) or "setup_unavailable"
        except AssertionError as exc:
            try:
                _xfail_rsa_kat_import_not_operational(exc, entry, "RSA public key")
            except pytest.xfail.Exception as refusal:
                if deferred is None:
                    raise
                deferred.append(
                    _retain_grouped_kat_setup_refusal(
                        refusal,
                        source=getattr(config, "vector_file", None),
                        vector_id=str(vec.get("id", "?")),
                    )
                )
                return "setup_refused"
            raise
        try:
            stored_sig = bytes.fromhex(vec["signature_hex"])
            try:
                ok = verify_single(
                    rs.raw,
                    rs.sh,
                    pub_key,
                    CKM(entry.mech_id),
                    input_data,
                    stored_sig,
                    mech_param=mech_param,
                )
            except CkrAssertionError as exc:
                exc.may_be_wrong = False  # it is a published signature
                label = f"{entry.mech_name}:kat-verify"
                source = getattr(config, "vector_file", None)
                if exc.rv == CKR_OPERATION_NOT_VALIDATED or deferred is None:
                    claim_refusal_passes(
                        exc, rs, probe_key=label, source=source, vector_id=vec.get("id")
                    )
                    return (
                        "policy_refused_init"
                        if exc.operation == "C_VerifyInit"
                        else "policy_refused_unknown"
                    )
                deferred.append(
                    _record_kat_call_refusal(exc, label, source, str(vec.get("id", "?")))
                )
                return (
                    "init_refused"
                    if exc.operation == "C_VerifyInit" and exc.rv in _DEFERRED_KAT_INIT_RVS
                    else "terminal_refused"
                )
            vector_id = vec.get("id")
            try:
                assert_correct(
                    actual=ok,
                    expected=True,
                    label=f"KAT verify failed for {vec.get('id', '?')}",
                    operation="C_Verify",
                    mechanism=f"CKM_{entry.mech_name}",
                    source=getattr(config, "vector_file", None),
                    vector_id=vector_id,
                )
            except pytest.fail.Exception as exc:
                if deferred is None:
                    raise
                _defer_kat_mismatch(exc, deferred, operation="C_Verify", vector_id=vector_id)
                return "mismatch"
        finally:
            destroy_quietly(rs.raw, rs.sh, pub_key)
        return "compared"

    if "n_hex" in vec:
        # Deterministic RSA signing needs a private key; stored public verification does not.
        try:
            priv_key = provision_rsa_private_key(
                rs,
                p11_config,
                n=bytes.fromhex(vec["n_hex"]),
                e=bytes.fromhex(vec["e_hex"]),
                d=bytes.fromhex(vec["d_hex"]),
                p=bytes.fromhex(vec["p_hex"]),
                q=bytes.fromhex(vec["q_hex"]),
                dmp1=bytes.fromhex(vec["dmp1_hex"]),
                dmq1=bytes.fromhex(vec["dmq1_hex"]),
                iqmp=bytes.fromhex(vec["iqmp_hex"]),
                attrs={CKA_SIGN: True, CKA_TOKEN: False},
                label="mech-sign RSA KAT",
            )
        except AssertionError as exc:
            _xfail_rsa_kat_import_not_operational(exc, entry, "RSA private key")
            raise
        try:
            try:
                sig = sign_single(
                    rs.raw,
                    rs.sh,
                    priv_key,
                    CKM(entry.mech_id),
                    input_data,
                    mech_param=mech_param,
                )
            except AssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:kat-sign"):
                    return True
                raise
            expected = bytes.fromhex(vec["signature_hex"])
            assert_correct(
                actual=sig,
                expected=expected,
                label=f"{entry.mech_name}:KAT deterministic sign",
                operation="C_Sign",
                mechanism=f"CKM_{entry.mech_name}",
                vector_id=str(vec.get("id", "?")),
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, priv_key)
        return "compared"

    # Unrecognised vector schema: no known answer was compared.
    return "not_checked"


def _sign_with_ec_kat_key(
    rs: RawSession, entry: MechEntry, key: int, ec_params: bytes, data: bytes, mech_param: Any
) -> bytes:
    """Sign, for Ed448 with the parameter that the standard requires.

    PKCS#11 v3.2, table "Mapping to RFC 8032 Signature Schemes": Ed448 needs CK_EDDSA_PARAMS. A
    curve that is named as in RFC 8410 gives the scheme alone, so a module may want no parameter.
    """
    forms = [mech_param]
    if ec_params == ED448:
        forms = [mech_eddsa(CKM_EDDSA), None]
    refused: CkrAssertionError | None = None
    for form in forms:
        try:
            return sign_single(rs.raw, rs.sh, key, CKM(entry.mech_id), data, mech_param=form)
        except CkrAssertionError as exc:
            about_parameter = exc.rv in (CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD)
            if exc.operation != "C_SignInit" or not about_parameter:
                raise
            refused = refused or exc
    assert refused is not None
    raise refused


def _run_ec_sign_kat(
    rs: RawSession,
    entry: MechEntry,
    config: MechConfig,
    vec: dict[str, Any],
    p11_config: Any,
    curves: dict[bytes, AssertionError | None],
) -> Literal[True, "compared", "not_checked", "no_curve", "host_cannot_check"]:
    """Sign with the private key of a vector and check the signature here.

    ``curves`` has the refusal of each curve that the module does not have, and None for one that
    it took. A module that took one can import EC keys. If it then calls another curve an invalid
    value, only that curve is missing, which is no fault. Returns True for a refusal by the policy
    of the token.
    """
    if config.param_recipe is None:
        pytest.skip(f"No param_recipe configured for {entry.mech_name}")
    mech_param = build_params_from_vector(entry.mech_id, config.param_recipe, vec)
    if mech_param == "SKIP":
        return "not_checked"
    ec_params = bytes.fromhex(vec["ec_params_hex"])
    if curves.get(ec_params) is not None:
        return "no_curve"
    try:
        key = provision_ec_private_key(
            rs,
            p11_config,
            ec_params=ec_params,
            value=bytes.fromhex(vec["ec_private_scalar_hex"]),
            key_type=key_type_of(ec_params),
            attrs={CKA_SIGN: True, CKA_TOKEN: False},
            label="mech-sign EC KAT",
        )
    except AssertionError as exc:
        no_curve: tuple[int, ...] = _KAT_EC_CURVE_UNSUPPORTED_RVS
        if None in curves.values() and ec_params not in curves:
            no_curve = (*no_curve, CKR_ATTRIBUTE_VALUE_INVALID)
        if is_known_error(exc, no_curve):
            curves[ec_params] = exc
            return "no_curve"
        _xfail_ec_kat_import_not_operational(exc, entry, "EC private key")
        raise
    curves[ec_params] = None
    try:
        data = bytes.fromhex(vec["input_hex"])
        signature = _sign_with_ec_kat_key(rs, entry, key, ec_params, data, mech_param)
    except AssertionError as exc:
        return claim_refusal_passes(exc, rs, probe_key=f"{entry.mech_name}:kat-sign")
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    checked = judge_signature(
        vec,
        signature,
        mechanism=int(entry.mech_id),
        label=f"{entry.mech_name}:KAT sign",
        source=config.vector_file,
    )
    return "compared" if checked else "host_cannot_check"


class TestMechSignKAT:
    """Known-answer sign/MAC tests from pre-generated vectors."""

    def test_kat_vector(
        self,
        p11_module_session: RawSession,
        mech_sign_entry: MechEntry,
        p11_config: Any,
    ) -> None:
        """Compare a known-answer signing or stored public verification vector.

        A curve that the module does not have is left out, if another one was compared.
        """
        rs = p11_module_session
        entry = mech_sign_entry
        config = entry.config
        if config is None or not config.vector_file:
            pytest.skip("No KAT vectors for this mechanism")

        from pkcs11_check.testcases.mechanism_vectors import (
            is_rsa_public_verify_vector,
            load_positive_vectors,
            vector_row_matches_mechanism,
        )

        vectors = load_positive_vectors(config.vector_file)
        if not vectors:
            pytest.skip(f"No positive vectors in {config.vector_file}")

        selected = 0
        oracle_rows = 0
        host_cannot_check = 0
        curves: dict[bytes, AssertionError | None] = {}
        # A token may offer a MAC for C_Verify only: then that function gets the answer.
        signs = bool(int(entry.flags) & int(CKF_SIGN))
        starts, checks = ("C_SignInit", "C_Sign") if signs else ("C_VerifyInit", "C_Verify")
        # Apply the same numeric identity and independent CKF_VERIFY
        # admission to both the execution and its incomplete-case ledger.
        rows = [
            vec
            for vec in vectors
            if vector_row_matches_mechanism(vec, int(entry.mech_id))
            and (signs or vec.get("mac_hex") or is_rsa_public_verify_vector(vec))
        ]
        public_rows = {
            i: (str(vec.get("id", "?")), "not run")
            for i, vec in enumerate(rows)
            if is_rsa_public_verify_vector(vec)
        }
        mac_rows = {
            i: (str(vec.get("id", "?")), "not run")
            for i, vec in enumerate(rows)
            if vec.get("key_type") != "asymmetric"
            and vec.get("key_hex")
            and vec.get("mac_hex")
            and config.key_type is not None
        }
        findings: list[Classification] = []
        missing: MissingCall | None = None
        for i, vec in enumerate(rows):
            if vec.get("key_type") == "asymmetric" and (
                "n_hex" in vec or "ec_private_scalar_hex" in vec
            ):
                selected += 1
            if vec.get("key_type") == "asymmetric":
                outcome = (
                    _run_ec_sign_kat(rs, entry, config, vec, p11_config, curves)
                    if "ec_private_scalar_hex" in vec
                    else _run_asymmetric_sign_kat(
                        rs, entry, config, vec, p11_config, deferred=findings
                    )
                    if i in public_rows
                    else _run_asymmetric_sign_kat(rs, entry, config, vec, p11_config)
                )
                if outcome is True:
                    # The signing helper did not certify the operation
                    # stage or an answer for this row. Do not claim full coverage.
                    remaining = ", ".join(str(row.get("id", "?")) for row in rows[i + 1 :])
                    suffix = f"; not run: {remaining}" if remaining else ""
                    pytest.skip(
                        f"{entry.mech_name} known answer not checked: {_KAT_POLICY_REFUSAL}{suffix}"
                    )
                if i in public_rows:
                    vector_id = public_rows[i][0]
                    if outcome in ("policy_refused_init", "policy_refused_unknown"):
                        public_rows[i] = (vector_id, _KAT_POLICY_REFUSAL)
                        if outcome == "policy_refused_unknown":
                            break
                        continue
                    if isinstance(outcome, MissingCall):
                        missing, outcome = outcome, "setup_unavailable"
                    if outcome in ("setup_refused", "setup_unavailable"):
                        public_rows[i] = (
                            vector_id,
                            "key import refused"
                            if outcome == "setup_refused"
                            else _KAT_CREATE_UNAVAILABLE,
                        )
                        break
                    if outcome in ("init_refused", "terminal_refused"):
                        public_rows[i] = vector_id, "operation refused"
                        if outcome == "terminal_refused":
                            break
                        continue
                    if outcome == "mismatch":
                        public_rows[i] = vector_id, "wrong verification verdict"
                        continue
                    public_rows[i] = (
                        vector_id,
                        "checked" if outcome == "compared" else "unusable parameters or fixture",
                    )
                if outcome == "host_cannot_check":
                    host_cannot_check += 1
                elif outcome == "compared":
                    oracle_rows += 1
                continue

            key_hex = vec.get("key_hex")
            mac_hex = vec.get("mac_hex")
            if not key_hex or not mac_hex:
                continue
            if config.key_type is None:
                continue
            selected += 1
            key_bytes = bytes.fromhex(key_hex)
            vector_id = mac_rows[i][0]
            try:
                key = import_secret_key_negotiated(
                    rs,
                    int(config.key_type),
                    key_bytes,
                    attrs={CKA_SIGN if signs else CKA_VERIFY: True, CKA_TOKEN: False},
                )
            except pytest.skip.Exception as unavailable:
                if str(unavailable) != _KAT_CREATE_UNAVAILABLE:
                    raise
                mac_rows[i] = vector_id, _KAT_CREATE_UNAVAILABLE
                missing = missing_call_behind(unavailable)
                break
            except AssertionError as exc:
                if outside(rs, exc, entry.mech_name) is not None:
                    mac_rows[i] = vector_id, NOT_ANNOUNCED
                    continue
                try:
                    _xfail_kat_import_not_operational(exc, entry, "secret key")
                except pytest.xfail.Exception as refusal:
                    findings.append(
                        _retain_grouped_kat_setup_refusal(
                            refusal, source=config.vector_file, vector_id=vector_id
                        )
                    )
                    mac_rows[i] = vector_id, "key import refused"
                    break
            try:
                params = build_params_from_vector(entry.mech_id, config.param_recipe, vec)
                if params == "SKIP":
                    mac_rows[i] = vector_id, "unusable parameters or fixture"
                    continue
                message, right = bytes.fromhex(vec["input_hex"]), bytes.fromhex(mac_hex)
                mechanism, answer = CKM(entry.mech_id), (right if signs else True)
                actual: bytes | bool
                try:
                    if signs:
                        actual = sign_single(
                            rs.raw, rs.sh, key, mechanism, message, mech_param=params
                        )
                    else:
                        actual = verify_single(
                            rs.raw, rs.sh, key, mechanism, message, right, mech_param=params
                        )
                except CkrAssertionError as exc:
                    if not signs:
                        exc.may_be_wrong = False  # it is a published MAC
                    if exc.operation == starts and outside(rs, exc) is not None:
                        mac_rows[i] = vector_id, NOT_ANNOUNCED
                        continue
                    label = f"{entry.mech_name}:kat-{'sign' if signs else 'verify'}"
                    if exc.rv == CKR_OPERATION_NOT_VALIDATED:
                        claim_refusal_passes(
                            exc, rs, probe_key=label, source=config.vector_file, vector_id=vector_id
                        )
                        mac_rows[i] = vector_id, _KAT_POLICY_REFUSAL
                        if exc.operation == starts:
                            continue
                    else:
                        findings.append(
                            _record_kat_call_refusal(exc, label, config.vector_file, vector_id)
                        )
                        mac_rows[i] = vector_id, "operation refused"
                        if exc.operation == starts and exc.rv in _DEFERRED_KAT_INIT_RVS:
                            continue
                    break
                try:
                    assert_correct(
                        actual=actual,
                        expected=answer,
                        label=f"{entry.mech_name}:KAT MAC",
                        operation=checks,
                        mechanism=f"CKM_{entry.mech_name}",
                        source=config.vector_file,
                        vector_id=vector_id,
                    )
                except pytest.fail.Exception as exc:
                    _defer_kat_mismatch(exc, findings, operation=checks, vector_id=vector_id)
                    state = "wrong MAC" if signs else "wrong verification verdict"
                    mac_rows[i] = vector_id, state
                else:
                    if not signs:
                        finding = _judge_changed_mac(rs, entry, key, message, right, params)
                        if finding is not None:
                            finding.source, finding.vector_id = config.vector_file, vector_id
                            findings.append(finding)
                            mac_rows[i] = vector_id, "changed MAC not refused"
                            continue
                    mac_rows[i] = vector_id, "checked"
                    oracle_rows += 1
            finally:
                destroy_quietly(rs.raw, rs.sh, key)

        if selected == 0:
            pytest.skip(
                f"{entry.mech_name}: no eligible positive vector rows selected "
                f"from {config.vector_file} (0 of {len(vectors)}); "
                "declared KAT file selects nothing for this mechanism"
            )

        partial_rows: dict[str, list[str]] = {}
        for vector_id, state in (*public_rows.values(), *mac_rows.values()):
            partial_rows.setdefault(state, []).append(vector_id)
        disposition = "; ".join(f"{state}: {', '.join(ids)}" for state, ids in partial_rows.items())
        if findings:
            for finding in findings:
                finding.summary = f"{finding.summary}; {disposition}"
            raise_strongest(findings)
        if oracle_rows == 0 and partial_rows.keys() == {"unusable parameters or fixture"}:
            pytest.skip(
                f"{entry.mech_name}: no comparison executed with usable KAT parameters "
                f"or fixtures (file {config.vector_file}); {disposition}"
            )
        if partial_rows.keys() - {"checked"}:
            text = f"{entry.mech_name} known answer not checked for every vector; {disposition}"
            if missing is not None:
                skip_missing(text, missing)
            pytest.skip(text)
        if host_cannot_check and oracle_rows == 0:
            pytest.skip(
                f"{entry.mech_name}: this computer cannot check the {host_cannot_check} signatures "
                f"that were made (file {config.vector_file})"
            )
        refused_curves = [refusal for refusal in curves.values() if refusal is not None]
        if refused_curves and oracle_rows == 0:
            _xfail_ec_kat_import_not_operational(refused_curves[0], entry, "EC private key")
        if oracle_rows == 0:
            pytest.skip(
                f"{entry.mech_name}: no comparison executed with usable KAT parameters "
                f"or fixtures (file {config.vector_file})"
            )
