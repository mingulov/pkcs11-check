"""A small result into an output buffer that is declared with its real size of 64 MiB.

An application may pass any buffer that it has. The module has to write the result and its
length. A module that clears, allocates or sends the declared size gets into trouble when a few
callers do that at the same time, so it is noted: the standard does not forbid it, because the
memory belongs to the output buffer.
"""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from pkcs11_check.classification import classify, fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.rv import refusal_name
from pkcs11_check.raw.types_std import (
    CKF_DIGEST,
    CKF_GENERATE,
    CKF_GENERATE_KEY_PAIR,
    CKF_SIGN,
    CKM_AES_KEY_GEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDSA,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS,
    CKR_OK,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._ec_export import MalformedSignature, parse_provider_ec_point
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._host_digest import require_digest
from pkcs11_check.testcases._local_verify import ecdsa_local_prehashed
from pkcs11_check.testcases._probes.large_output_buffer import DIGESTED, SIGNED
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.conftest import skip_unless_mechanism_flag
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

pytestmark = [pytest.mark.security, pytest.mark.subprocess]

#: A result takes one page, or two if it lies across a border. The rest is for the module's own
#: look at the memory.
_USUAL_PAGES = 16
#: The call is called slow if it takes so much longer than with a small buffer.
_SLOWER = 0.02
_TIMES_SLOWER = 5


def _judge(output: str, *, function: str) -> None:
    """The verdict on the lines of the probe `large_output_buffer`."""
    told = dict(line.split(":", 1) for line in output.splitlines() if ":" in line)
    label = f"{function} with an output buffer of 64 MiB"
    if "TARGET_RV" not in told:
        fail_as("probe_incomplete", label=label, summary=f"{label}: the probe has no result")
    rv = int(told["TARGET_RV"], 16)
    if rv != CKR_OK:
        summary = (
            f"{label} returned {refusal_name(rv)}. The same call with a buffer of 1024 bytes "
            "worked just before"
        )
        fields = {"label": label, "operation": function, "actual": rv, "summary": summary}
        if rv in NO_ROOM_RVS:
            xfail_as("not_operational", **fields)
        fail_as("self_contradiction", kind="crypto", **fields)
    small, large = (int(each) for each in told["LENGTH"].split("/"))
    if small != large or told["SAME"] != "1":
        what = f"the length {large}, not {small}" if small != large else "another result"
        classify(
            "wrong_result",
            kind="crypto",
            label=label,
            operation=function,
            actual=rv,
            summary=f"{label} gave {what} than with a buffer of 1024 bytes",
        )
        return
    if "RESULT" in told:
        require_digest(bytes.fromhex(told["RESULT"]), DIGESTED)
    if told.get("EC_POINT"):
        _judge_signatures(output, bytes.fromhex(told["EC_POINT"]), label)
    for remark in _remarks(told):
        note(f"{label}: {remark}", ComplianceLevel.EXTENDED, test_id=function)


def _judge_signatures(output: str, point: bytes, label: str) -> None:
    """A signature is another one each time, so the public key has to verify all of them."""
    try:
        public_key = parse_provider_ec_point(point, ec.SECP256R1(), label=label).public_key
    except ValueError:
        told = f"{label}: CKA_EC_POINT gives no public key, so the signatures are not checked"
        note(told, ComplianceLevel.STANDARD, test_id="C_Sign")
        return
    for line in output.splitlines():
        if not line.startswith("SIGNATURE:"):
            continue
        signature = bytes.fromhex(line.partition(":")[2])
        try:
            valid = ecdsa_local_prehashed(public_key, SIGNED, signature, hashes.SHA256(), 32)
        except MalformedSignature:
            valid = False
        if not valid:
            fail_as(
                "wrong_result",
                kind="crypto",
                label=label,
                operation="C_Sign",
                mechanism="CKM_ECDSA",
                actual=signature.hex(),
                summary=f"{label}, or with the small one before it, gave a signature that the "
                "public key does not verify",
            )


def _remarks(told: dict[str, str]) -> list[str]:
    """What the module did with the rest of the buffer, in words."""
    remarks = []
    if int(told["BEHIND"]):
        remarks.append(f"{told['BEHIND']} bytes behind the result were changed")
    if "PAGES" in told:
        used, of_all = (int(each) for each in told["PAGES"].split("/"))
        if used > _USUAL_PAGES:
            remarks.append(f"the module touched {used} of {of_all} pages for a small result")
    if "SECONDS" in told:
        usual, taken = (float(each) for each in told["SECONDS"].split("/"))
        if taken > usual + _SLOWER and taken > usual * _TIMES_SLOWER:
            remarks.append("the call takes much longer than with a small buffer")
    return remarks


def _run(p11_config: Any, which: str, function: str) -> None:
    result = run_probe(
        "large_output_buffer",
        {"module_path": str(p11_config.module), "slot_id": p11_config.slot, "which": which},
        pin=pin_from_config(p11_config),
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    assert_subprocess_no_crash(
        result.returncode,
        result.stdout,
        result.stderr,
        context=f"{function} with an output buffer of 64 MiB",
        observation=result.observation,
    )
    _judge(result.stdout, function=function)


class TestLargeOutputBuffer:
    """The declared size of an output buffer is a limit and no order."""

    def test_digest(self, p11_config: Any, p11_raw_session: Any) -> None:
        skip_unless_mechanism_flag(p11_raw_session, CKM_SHA256, int(CKF_DIGEST))
        _run(p11_config, "digest", "C_Digest")

    def test_sign(self, p11_config: Any, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        rsa = rs.has_mechanism("SHA256_RSA_PKCS") and rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN")
        generation, mechanism = (
            (CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_SHA256_RSA_PKCS)
            if rsa
            else (CKM_EC_KEY_PAIR_GEN, CKM_ECDSA)
        )
        skip_unless_mechanism_flag(rs, generation, int(CKF_GENERATE_KEY_PAIR))
        skip_unless_mechanism_flag(rs, mechanism, int(CKF_SIGN))
        _run(p11_config, "sign_rsa" if rsa else "sign_ec", "C_Sign")

    def test_encrypt(self, p11_config: Any, p11_raw_session: Any) -> None:
        skip_unless_mechanism_flag(p11_raw_session, CKM_AES_KEY_GEN, int(CKF_GENERATE))
        block_cipher_or_skip(p11_raw_session)
        _run(p11_config, "encrypt", "C_Encrypt")

    def test_get_attribute_value(self, p11_config: Any) -> None:
        _run(p11_config, "attribute", "C_GetAttributeValue")
