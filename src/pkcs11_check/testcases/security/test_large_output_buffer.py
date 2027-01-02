"""A small result into an output buffer that is much larger, declared with its real size.

An application may pass any buffer that it has. The module has to write the result and its
length. A module that clears, allocates or sends the declared size gets into trouble when a few
callers do that at the same time, so it is noted: the standard does not forbid it, because the
memory belongs to the output buffer.

A size of 4 GiB and 8 bytes does not fit in 32 bits. A module that keeps it in such a number
sees 8 bytes and refuses a buffer that is large enough. With 65536 bytes more than 4 GiB the same
module has room by chance, so these two results together tell what it does.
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
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._ec_export import MalformedSignature, parse_provider_ec_point
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._host_digest import require_digest
from pkcs11_check.testcases._local_verify import ecdsa_local_prehashed
from pkcs11_check.testcases._probes.large_output_buffer import DIGESTED, LARGE, SIGNED
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.conftest import skip_unless_mechanism_flag
from pkcs11_check.testcases.security._boundary_values import requires_64bit_ck_ulong
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

pytestmark = [pytest.mark.security, pytest.mark.subprocess]

#: A result takes one page, or two if it lies across a border. The rest is for the module's own
#: look at the memory.
_USUAL_PAGES = 16
#: The call is called slow if it takes so much longer than with a small buffer.
_SLOWER = 0.02
_TIMES_SLOWER = 5


def _in_words(size: int) -> str:
    """``64 MiB``, or ``4 GiB and 8 bytes``."""
    if size < 1 << 31:
        return f"{size >> 20} MiB"
    return f"{size >> 30} GiB and {size % (1 << 30)} bytes"


def _judge(output: str, *, function: str, size: int = LARGE) -> None:
    """The verdict on the lines of the probe `large_output_buffer`."""
    told = dict(line.split(":", 1) for line in output.splitlines() if ":" in line)
    label = f"{function} with an output buffer of {_in_words(size)}"
    if "TARGET_RV" not in told:
        fail_as("probe_incomplete", label=label, summary=f"{label}: the probe has no result")
    rv = int(told["TARGET_RV"], 16)
    if rv != CKR_OK:
        summary = (
            f"{label} returned {refusal_name(rv)}. The same call with a buffer of 1024 bytes "
            "worked just before"
        )
        if rv == CKR_BUFFER_TOO_SMALL and size > LARGE:
            summary += ". Maybe the size is cut to 32 bits"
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


def _run(p11_config: Any, which: str, function: str, size: int = LARGE) -> None:
    result = run_probe(
        "large_output_buffer",
        {
            "module_path": str(p11_config.module),
            "slot_id": p11_config.slot,
            "which": which,
            "size": size,
        },
        pin=pin_from_config(p11_config),
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    assert_subprocess_no_crash(
        result.returncode,
        result.stdout,
        result.stderr,
        context=f"{function} with an output buffer of {_in_words(size)}",
        observation=result.observation,
    )
    _judge(result.stdout, function=function, size=size)


def _digest(p11_config: Any, rs: Any, size: int = LARGE) -> None:
    skip_unless_mechanism_flag(rs, CKM_SHA256, int(CKF_DIGEST))
    _run(p11_config, "digest", "C_Digest", size)


def _sign(p11_config: Any, rs: Any, size: int = LARGE) -> None:
    rsa = rs.has_mechanism("SHA256_RSA_PKCS") and rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN")
    generation, mechanism = (
        (CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_SHA256_RSA_PKCS)
        if rsa
        else (CKM_EC_KEY_PAIR_GEN, CKM_ECDSA)
    )
    skip_unless_mechanism_flag(rs, generation, int(CKF_GENERATE_KEY_PAIR))
    skip_unless_mechanism_flag(rs, mechanism, int(CKF_SIGN))
    _run(p11_config, "sign_rsa" if rsa else "sign_ec", "C_Sign", size)


def _encrypt(p11_config: Any, rs: Any, size: int = LARGE) -> None:
    skip_unless_mechanism_flag(rs, CKM_AES_KEY_GEN, int(CKF_GENERATE))
    block_cipher_or_skip(rs)
    _run(p11_config, "encrypt", "C_Encrypt", size)


class TestLargeOutputBuffer:
    """The declared size of an output buffer is a limit and no order."""

    def test_digest(self, p11_config: Any, p11_raw_session: Any) -> None:
        _digest(p11_config, p11_raw_session)

    def test_sign(self, p11_config: Any, p11_raw_session: Any) -> None:
        _sign(p11_config, p11_raw_session)

    def test_encrypt(self, p11_config: Any, p11_raw_session: Any) -> None:
        _encrypt(p11_config, p11_raw_session)

    def test_get_attribute_value(self, p11_config: Any) -> None:
        _run(p11_config, "attribute", "C_GetAttributeValue")


@requires_64bit_ck_ulong
@pytest.mark.parametrize(
    "size",
    [
        pytest.param((1 << 31) + 8, id="2GiB+8"),
        pytest.param((1 << 32) + 8, id="4GiB+8"),
        pytest.param((1 << 32) + 65536, id="4GiB+65536"),
    ],
)
class TestOutputBufferOverThirtyTwoBits:
    """The size of a buffer is a CK_ULONG, and here that has 64 bits."""

    def test_digest(self, p11_config: Any, p11_raw_session: Any, size: int) -> None:
        _digest(p11_config, p11_raw_session, size)

    def test_sign(self, p11_config: Any, p11_raw_session: Any, size: int) -> None:
        _sign(p11_config, p11_raw_session, size)

    def test_encrypt(self, p11_config: Any, p11_raw_session: Any, size: int) -> None:
        _encrypt(p11_config, p11_raw_session, size)

    def test_get_attribute_value(self, p11_config: Any, size: int) -> None:
        _run(p11_config, "attribute", "C_GetAttributeValue", size)
