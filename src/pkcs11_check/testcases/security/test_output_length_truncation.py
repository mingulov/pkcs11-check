"""C_Encrypt and C_Decrypt of more than 4 GiB in one call: all of the output has to be there.

A provider that casts a 64-bit length to 32 bits writes only the low-32 amount and returns
``CKR_OK`` while the caller declared a far larger size -- a silent, dangerous under-fill.
Only the output shows it: the probe puts a pattern at an offset PAST the 32-bit boundary and
at the end of the output buffer, and looks at both after a call that returned ``CKR_OK``.

- The pattern still stands there, or only zeros: the provider did not write all of the output.
- The end of the output is compared with what the key gives (``_probes/output_length.py``):
  for AES-CTR, ChaCha20 and the decryption with AES-CFB the bytes are computed for that place.
  With AES-OFB, and the encryption with AES-CFB, each block depends on the one before it, so
  the test only checks that the last bytes follow from the bytes before them. Data that is
  missing in the middle is not seen there, and the report says so.
- If the module neither gives nor takes the value of a key, the end must be written.

Oracle precondition -- where this oracle applies (and where it does NOT)
-----------------------------------------------------------------------
The random-length oracle works because for ``C_GenerateRandom`` the *requested*
length IS the *written* length: truncating ``ulRandomLen`` directly shrinks the
write, so a far-offset place that nothing was written to proves the under-fill.  Generalising
to other ops requires the same equivalence: there must be a caller-supplied input
length that (a) the caller sets to the oversize 64-bit value and (b) determines
how many output bytes are written.

- ``C_Encrypt`` / ``C_Decrypt`` SATISFY this with a 1:1 (no-padding) stream
  mechanism (AES-CTR): the ciphertext/plaintext length equals the input length,
  so an oversize *input* (``ulDataLen`` / ``ulEncryptedDataLen``) drives an
  oversize *write*.  A truncating provider casts the input length to 32 bits,
  processes only the low-32 amount, and writes only that many output bytes; the
  pattern at 1 MiB stays -> truncation proven.  These ARE the
  oracle-amenable output-writing ops, implemented below.

- ``C_WrapKey`` does NOT satisfy it.  Its written length is governed by the size
  of the *key object* being wrapped, not by any caller-supplied input length.
  The only 64-bit caller length is the output *capacity* (``*pulWrappedKeyLen``);
  truncating that to 32 bits makes the wrapped size exceed the (truncated)
  capacity, so the provider returns ``CKR_BUFFER_TOO_SMALL`` and writes nothing --
  a clean return-code signal, never a silent under-fill the demand-zero probe can
  observe.  C_WrapKey is therefore NOT a Family-B target (it belongs with the
  Family-A input-length / capacity-truncation probes); writing a demand-zero
  output probe for it would only false-fail every compliant provider.

- ``C_GenerateKey`` likewise does NOT satisfy it: the key value is written into the
  token, not into a caller output buffer whose fill size the caller can inflate.
  ``CKA_VALUE_LEN`` truncation is covered by the Family-A ``accepted_invalid``
  probe, not by this output oracle.

Safety: input and output have a mapping of their full length, so no access is out of bounds.
The input is demand-zero memory that is only read, and the output region maps the same few MiB
again and again (``_probes/honeypot.py``), so a provider that honors the full length does not
take 4 GiB of the machine. Where a system cannot do that, only the pages that are written take
memory.
"""

from __future__ import annotations

from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    destroy_returned_handles,
    gen_aes_key_or_xfail,
)
from pkcs11_check.testcases.security._boundary_values import (
    OVERSIZE_WRITE_LEN,
    PROBE_OFFSET,
    requires_64bit_ck_ulong,
)
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash

pytestmark = [
    pytest.mark.security,
    pytest.mark.subprocess,
    pytest.mark.slow,
    pytest.mark.timeout(stretched(240)),
    requires_64bit_ck_ulong,
]

# CKRs that constitute a conformant rejection of an oversized 64-bit data length.
# Memory-pressure codes are included: a provider that *attempts* the full 4 GiB+
# input and runs out of memory rejected honestly (no truncation).
_OUTPUT_LENGTH_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)

_DECRYPT_LENGTH_REJECT_RVS = _OUTPUT_LENGTH_REJECT_RVS + (CKR_ENCRYPTED_DATA_LEN_RANGE,)

# Timeout: a truncating provider finishes near-instantly; a fully-honoring provider
# could spend significant time encrypting/decrypting a 4 GiB+ buffer.  180 s mirrors
# the random-length oracle and keeps slow CI bounded.
_HONORING_TIMEOUT_S = stretched(180)


def _parse_prefixed_int(output: str, prefix: str) -> int:
    for line in output.splitlines():
        if line.startswith(prefix):
            return int(line.removeprefix(prefix), 0)
    raise AssertionError(f"Missing {prefix!r} line in subprocess output: {output[-400:]}")


def _parse_prefixed_int_optional(output: str, prefix: str) -> int | None:
    for line in output.splitlines():
        if line.startswith(prefix):
            return int(line.removeprefix(prefix), 0)
    return None


#: What the probe says about the end of the output if it is not right.
_BAD_ENDS = {
    "unwritten": "nothing or only zeros written at offset 0x{at:x}",
    "wrong": "at offset 0x{at:x} another byte than the key gives",
}
#: What it checked if the end is right.
_GOOD_ENDS = {
    "right": "the end of the output is what the key gives for this place",
    "follows": (
        "the last bytes of the output follow from the bytes before them (whether something is "
        "missing in the middle was not checked: only a computation of all 4 GiB shows that)"
    ),
    "written": (
        "the end of the output is written (its value was not checked, because the value of the "
        "key is not known here)"
    ),
}


def _parse_end(output: str) -> tuple[str, int] | None:
    for line in output.splitlines():
        if line.startswith("END:"):
            state, at = line.removeprefix("END:").split()
            return state, int(at, 0)
    return None


def _classify_oracle(
    stdout: str,
    *,
    reject_rvs: tuple[Any, ...],
    op_name: str,
    operation: str,
    mechanism: str,
    test_id: str,
) -> None:
    """Shared oracle verdict: reject -> classify; CKR_OK with a wrong output -> wrong_result.

    CKR_OK with the right end means that the provider honored the full 4 GiB+ length -> note.
    """
    rv = _parse_prefixed_int(stdout, "TARGET_RV:")
    if rv != 0:
        # Module rejected the oversized length -- classify (pass or xfail).
        classify_negative_rv(
            rv,
            reject_rvs,
            label=f"{op_name} rejects oversized 64-bit data length",
        )
        return

    underfill = _parse_prefixed_int_optional(stdout, "UNDERFILL:")
    assert underfill is not None, (
        f"{op_name} returned CKR_OK but UNDERFILL line missing: {stdout[-300:]}"
    )
    out_len = _parse_prefixed_int(stdout, "OUT_LEN:")

    def wrong(what: str, expected: str, actual: str, seen: dict[str, object]) -> NoReturn:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{mechanism}:{operation} {what}",
            operation=operation,
            mechanism=mechanism,
            expected=(expected,),
            actual=actual,
            summary=(
                f"{op_name} returned CKR_OK but did not give the whole output: "
                f"expected {expected}, observed {actual}"
            ),
            detail={
                "expected": {"output_length": OVERSIZE_WRITE_LEN},
                "actual": {"reported_output_length": out_len, **seen},
            },
        )

    if underfill == 1:
        # CKR_OK but only the truncated low-32 bytes written: silent under-fill.
        wrong(
            "output-length underfill",
            f"output at offset 0x{PROBE_OFFSET:x} after successful "
            f"0x{OVERSIZE_WRITE_LEN:x}-byte operation",
            f"nothing or only zeros written at offset 0x{PROBE_OFFSET:x}; "
            f"reported output length 0x{out_len:x}",
            {"unwritten_offset": PROBE_OFFSET},
        )
    end = _parse_end(stdout)
    assert end is not None, f"{op_name} returned CKR_OK but END line missing: {stdout[-300:]}"
    state, at = end
    if state in _BAD_ENDS:
        wrong(
            "output-length underfill" if state == "unwritten" else "end of the output",
            f"0x{OVERSIZE_WRITE_LEN:x} bytes of output up to the last one",
            f"{_BAD_ENDS[state].format(at=at)}; reported output length 0x{out_len:x}",
            {"end_of_output": state, "offset": at},
        )
    if out_len != OVERSIZE_WRITE_LEN:
        wrong(
            "reported output length",
            f"output length 0x{OVERSIZE_WRITE_LEN:x}",
            f"output length 0x{out_len:x}, although the end of the output is written",
            {"end_of_output": state},
        )
    # CKR_OK and the output goes to its end: full 4 GiB+ honored.
    note(
        f"{op_name} honored a 4 GiB+ data length (0x{OVERSIZE_WRITE_LEN:x} bytes): "
        f"conformant -- no truncation observed; {_GOOD_ENDS[state]}",
        ComplianceLevel.EXTENDED,
        reference="PKCS#11 v3.2, 5.8.2 C_Encrypt and 5.10.2 C_Decrypt",
        test_id=test_id,
    )


def _run_output_length_probe(
    rs: Any,
    p11_config: Any,
    *,
    mechanism: str,
    skip_message: str,
    purpose: str,
    which: str,
    context: str,
    reject_rvs: tuple[Any, ...],
    op_name: str,
    operation: str,
    oracle_mechanism: str,
    test_id: str,
) -> None:
    """Gate, probe, and classify one output-length truncation case.

    Shared by the eight encrypt/decrypt truncation tests: mechanism
    gate, an AES-256 setup key (destroyed after setup), one
    ``run_probe("output_length", ...)`` call, the crash gate, and the
    shared oracle verdict.
    """
    if not rs.has_mechanism(mechanism):
        pytest.skip(skip_message)
    setup_key = gen_aes_key_or_xfail(
        rs,
        256,
        purpose=purpose,
    )
    destroy_returned_handles(rs, setup_key)

    result = run_probe(
        "output_length",
        {
            "module_path": str(p11_config.module),
            "which": which,
        },
        pin=pin_from_config(p11_config),
        timeout=_HONORING_TIMEOUT_S,
        coverage="session",
        interface=getattr(p11_config, "interface", "auto"),
    )
    assert_subprocess_no_crash(
        result.returncode,
        result.stdout,
        result.stderr,
        context=context,
    )
    _classify_oracle(
        result.stdout,
        reject_rvs=reject_rvs,
        op_name=op_name,
        operation=operation,
        mechanism=oracle_mechanism,
        test_id=test_id,
    )


class TestEncryptOutputLengthTruncation:
    """C_Encrypt must not silently truncate a 64-bit input/output length.

    Probe: AES-CTR encrypt a ``0x100000008`` (4 GiB + 8) byte demand-zero input
    into an output buffer with ``*pulEncryptedDataLen`` declared at the
    same size.  AES-CTR is a 1:1 stream cipher, so the write length tracks the
    input length.  A truncating provider casts the input length to 32 bits (=8),
    encrypts 8 bytes, writes ~8 output bytes, and returns CKR_OK -- leaving the
    output past offset 8 (and certainly at 1 MiB) as it was.  That is a silent
    cryptographic-contract violation -> wrong_result / crypto.
    """

    @pytest.mark.allocation_amplifying
    def test_encrypt_oversized_length_rejects_or_honors(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_Encrypt must reject or fully honor a 4 GiB+ AES-CTR input length."""
        rs = p11_raw_session
        _run_output_length_probe(
            rs,
            p11_config,
            mechanism="AES_CTR",
            skip_message="CKM_AES_CTR not supported",
            purpose="C_Encrypt output-length truncation probe setup",
            which="aes_ctr_encrypt",
            context=f"C_Encrypt(AES_CTR, ulDataLen=0x{OVERSIZE_WRITE_LEN:x})",
            reject_rvs=_OUTPUT_LENGTH_REJECT_RVS,
            op_name="C_Encrypt",
            operation="C_Encrypt",
            oracle_mechanism="CKM_AES_CTR",
            test_id=(
                "TestEncryptOutputLengthTruncation.test_encrypt_oversized_length_rejects_or_honors"
            ),
        )


class TestDecryptOutputLengthTruncation:
    """C_Decrypt must not silently truncate a 64-bit input/output length.

    Symmetric to the encrypt probe: AES-CTR decrypt of a ``0x100000008`` byte
    demand-zero input into an output buffer.  AES-CTR decryption is the
    same 1:1 stream transform, so an oversize input drives an oversize write; a
    truncating provider under-fills the output and nothing is written at 1 MiB.
    """

    @pytest.mark.allocation_amplifying
    def test_decrypt_oversized_length_rejects_or_honors(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_Decrypt must reject or fully honor a 4 GiB+ AES-CTR input length."""
        rs = p11_raw_session
        _run_output_length_probe(
            rs,
            p11_config,
            mechanism="AES_CTR",
            skip_message="CKM_AES_CTR not supported",
            purpose="C_Decrypt output-length truncation probe setup",
            which="aes_ctr_decrypt",
            context=f"C_Decrypt(AES_CTR, ulEncryptedDataLen=0x{OVERSIZE_WRITE_LEN:x})",
            reject_rvs=_DECRYPT_LENGTH_REJECT_RVS,
            op_name="C_Decrypt",
            operation="C_Decrypt",
            oracle_mechanism="CKM_AES_CTR",
            test_id=(
                "TestDecryptOutputLengthTruncation.test_decrypt_oversized_length_rejects_or_honors"
            ),
        )


# ---------------------------------------------------------------------------
# AES-OFB -- strictly 1:1 stream mode, 16-byte IV parameter
# ---------------------------------------------------------------------------


class TestAesOFBOutputLengthTruncation:
    """C_Encrypt / C_Decrypt must not silently truncate a 64-bit length for AES-OFB.

    AES-OFB (Output Feedback) is a strictly 1:1 stream mode: output length equals
    input length with no padding.  The mechanism parameter is a raw 16-byte IV.
    The demand-zero mmap oracle applies identically to AES-CTR: an oversize input
    drives an oversize write, and a truncating provider under-fills the output.
    """

    @pytest.mark.allocation_amplifying
    def test_encrypt_oversized_length_rejects_or_honors(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_Encrypt must reject or fully honor a 4 GiB+ AES-OFB input length."""
        rs = p11_raw_session
        _run_output_length_probe(
            rs,
            p11_config,
            mechanism="AES_OFB",
            skip_message="CKM_AES_OFB not supported",
            purpose="C_Encrypt AES-OFB output-length truncation probe setup",
            which="aes_ofb_encrypt",
            context=f"C_Encrypt(AES_OFB, ulDataLen=0x{OVERSIZE_WRITE_LEN:x})",
            reject_rvs=_OUTPUT_LENGTH_REJECT_RVS,
            op_name="C_Encrypt(AES-OFB)",
            operation="C_Encrypt",
            oracle_mechanism="CKM_AES_OFB",
            test_id=(
                "TestAesOFBOutputLengthTruncation.test_encrypt_oversized_length_rejects_or_honors"
            ),
        )

    @pytest.mark.allocation_amplifying
    def test_decrypt_oversized_length_rejects_or_honors(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_Decrypt must reject or fully honor a 4 GiB+ AES-OFB input length."""
        rs = p11_raw_session
        _run_output_length_probe(
            rs,
            p11_config,
            mechanism="AES_OFB",
            skip_message="CKM_AES_OFB not supported",
            purpose="C_Decrypt AES-OFB output-length truncation probe setup",
            which="aes_ofb_decrypt",
            context=f"C_Decrypt(AES_OFB, ulEncryptedDataLen=0x{OVERSIZE_WRITE_LEN:x})",
            reject_rvs=_DECRYPT_LENGTH_REJECT_RVS,
            op_name="C_Decrypt(AES-OFB)",
            operation="C_Decrypt",
            oracle_mechanism="CKM_AES_OFB",
            test_id=(
                "TestAesOFBOutputLengthTruncation.test_decrypt_oversized_length_rejects_or_honors"
            ),
        )


# ---------------------------------------------------------------------------
# AES-CFB128 -- strictly 1:1 stream mode, 16-byte IV parameter
# ---------------------------------------------------------------------------


class TestAesCFB128OutputLengthTruncation:
    """C_Encrypt / C_Decrypt must not silently truncate a 64-bit length for AES-CFB128.

    AES-CFB128 (Cipher Feedback, 128-bit segment) is a strictly 1:1 stream mode.
    The mechanism parameter is a raw 16-byte IV.  The demand-zero mmap oracle applies
    identically: an oversize input drives an oversize write.
    """

    @pytest.mark.allocation_amplifying
    def test_encrypt_oversized_length_rejects_or_honors(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_Encrypt must reject or fully honor a 4 GiB+ AES-CFB128 input length."""
        rs = p11_raw_session
        _run_output_length_probe(
            rs,
            p11_config,
            mechanism="AES_CFB128",
            skip_message="CKM_AES_CFB128 not supported",
            purpose="C_Encrypt AES-CFB128 output-length truncation probe setup",
            which="aes_cfb128_encrypt",
            context=f"C_Encrypt(AES_CFB128, ulDataLen=0x{OVERSIZE_WRITE_LEN:x})",
            reject_rvs=_OUTPUT_LENGTH_REJECT_RVS,
            op_name="C_Encrypt(AES-CFB128)",
            operation="C_Encrypt",
            oracle_mechanism="CKM_AES_CFB128",
            test_id=(
                "TestAesCFB128OutputLengthTruncation"
                ".test_encrypt_oversized_length_rejects_or_honors"
            ),
        )

    @pytest.mark.allocation_amplifying
    def test_decrypt_oversized_length_rejects_or_honors(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_Decrypt must reject or fully honor a 4 GiB+ AES-CFB128 input length."""
        rs = p11_raw_session
        _run_output_length_probe(
            rs,
            p11_config,
            mechanism="AES_CFB128",
            skip_message="CKM_AES_CFB128 not supported",
            purpose="C_Decrypt AES-CFB128 output-length truncation probe setup",
            which="aes_cfb128_decrypt",
            context=f"C_Decrypt(AES_CFB128, ulEncryptedDataLen=0x{OVERSIZE_WRITE_LEN:x})",
            reject_rvs=_DECRYPT_LENGTH_REJECT_RVS,
            op_name="C_Decrypt(AES-CFB128)",
            operation="C_Decrypt",
            oracle_mechanism="CKM_AES_CFB128",
            test_id=(
                "TestAesCFB128OutputLengthTruncation"
                ".test_decrypt_oversized_length_rejects_or_honors"
            ),
        )


# ---------------------------------------------------------------------------
# AES-CFB8 -- strictly 1:1 stream mode (8-bit CFB segment), 16-byte IV parameter
# ---------------------------------------------------------------------------


class TestAesCFB8OutputLengthTruncation:
    """C_Encrypt / C_Decrypt must not silently truncate a 64-bit length for AES-CFB8.

    AES-CFB8 (Cipher Feedback, 8-bit segment) produces exactly one byte of output
    per byte of input (1:1).  The mechanism parameter is a raw 16-byte IV.  The
    demand-zero mmap oracle applies identically.
    """

    @pytest.mark.allocation_amplifying
    def test_encrypt_oversized_length_rejects_or_honors(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_Encrypt must reject or fully honor a 4 GiB+ AES-CFB8 input length."""
        rs = p11_raw_session
        _run_output_length_probe(
            rs,
            p11_config,
            mechanism="AES_CFB8",
            skip_message="CKM_AES_CFB8 not supported",
            purpose="C_Encrypt AES-CFB8 output-length truncation probe setup",
            which="aes_cfb8_encrypt",
            context=f"C_Encrypt(AES_CFB8, ulDataLen=0x{OVERSIZE_WRITE_LEN:x})",
            reject_rvs=_OUTPUT_LENGTH_REJECT_RVS,
            op_name="C_Encrypt(AES-CFB8)",
            operation="C_Encrypt",
            oracle_mechanism="CKM_AES_CFB8",
            test_id=(
                "TestAesCFB8OutputLengthTruncation.test_encrypt_oversized_length_rejects_or_honors"
            ),
        )

    @pytest.mark.allocation_amplifying
    def test_decrypt_oversized_length_rejects_or_honors(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_Decrypt must reject or fully honor a 4 GiB+ AES-CFB8 input length."""
        rs = p11_raw_session
        _run_output_length_probe(
            rs,
            p11_config,
            mechanism="AES_CFB8",
            skip_message="CKM_AES_CFB8 not supported",
            purpose="C_Decrypt AES-CFB8 output-length truncation probe setup",
            which="aes_cfb8_decrypt",
            context=f"C_Decrypt(AES_CFB8, ulEncryptedDataLen=0x{OVERSIZE_WRITE_LEN:x})",
            reject_rvs=_DECRYPT_LENGTH_REJECT_RVS,
            op_name="C_Decrypt(AES-CFB8)",
            operation="C_Decrypt",
            oracle_mechanism="CKM_AES_CFB8",
            test_id=(
                "TestAesCFB8OutputLengthTruncation.test_decrypt_oversized_length_rejects_or_honors"
            ),
        )


# ---------------------------------------------------------------------------
# ChaCha20 -- strictly 1:1 stream cipher, CK_CHACHA20_PARAMS parameter
# ---------------------------------------------------------------------------


class TestChaCha20OutputLengthTruncation:
    """C_Encrypt / C_Decrypt must not silently truncate a 64-bit length for ChaCha20.

    ChaCha20 (``CKM_CHACHA20``) is a strictly 1:1 stream cipher: output length
    equals input length.  The mechanism parameter is ``CK_CHACHA20_PARAMS`` (block
    counter + nonce).  The key is generated via ``CKM_CHACHA20_KEY_GEN`` (separate
    from AES key generation).  The demand-zero mmap oracle applies identically.
    """

    @pytest.mark.allocation_amplifying
    def test_encrypt_oversized_length_rejects_or_honors(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_Encrypt must reject or fully honor a 4 GiB+ ChaCha20 input length."""
        rs = p11_raw_session
        if not rs.has_mechanism("CHACHA20"):
            pytest.skip("CKM_CHACHA20 not supported")
        if not rs.has_mechanism("CHACHA20_KEY_GEN"):
            pytest.skip("CKM_CHACHA20_KEY_GEN not supported")

        result = run_probe(
            "output_length",
            {
                "module_path": str(p11_config.module),
                "which": "chacha20_encrypt",
            },
            pin=pin_from_config(p11_config),
            timeout=_HONORING_TIMEOUT_S,
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=f"C_Encrypt(CHACHA20, ulDataLen=0x{OVERSIZE_WRITE_LEN:x})",
        )
        _classify_oracle(
            result.stdout,
            reject_rvs=_OUTPUT_LENGTH_REJECT_RVS,
            op_name="C_Encrypt(ChaCha20)",
            operation="C_Encrypt",
            mechanism="CKM_CHACHA20",
            test_id=(
                "TestChaCha20OutputLengthTruncation.test_encrypt_oversized_length_rejects_or_honors"
            ),
        )

    @pytest.mark.allocation_amplifying
    def test_decrypt_oversized_length_rejects_or_honors(
        self,
        p11_raw_session: Any,
        p11_config: Any,
    ) -> None:
        """C_Decrypt must reject or fully honor a 4 GiB+ ChaCha20 input length."""
        rs = p11_raw_session
        if not rs.has_mechanism("CHACHA20"):
            pytest.skip("CKM_CHACHA20 not supported")
        if not rs.has_mechanism("CHACHA20_KEY_GEN"):
            pytest.skip("CKM_CHACHA20_KEY_GEN not supported")

        result = run_probe(
            "output_length",
            {
                "module_path": str(p11_config.module),
                "which": "chacha20_decrypt",
            },
            pin=pin_from_config(p11_config),
            timeout=_HONORING_TIMEOUT_S,
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        assert_subprocess_no_crash(
            result.returncode,
            result.stdout,
            result.stderr,
            context=f"C_Decrypt(CHACHA20, ulEncryptedDataLen=0x{OVERSIZE_WRITE_LEN:x})",
        )
        _classify_oracle(
            result.stdout,
            reject_rvs=_DECRYPT_LENGTH_REJECT_RVS,
            op_name="C_Decrypt(ChaCha20)",
            operation="C_Decrypt",
            mechanism="CKM_CHACHA20",
            test_id=(
                "TestChaCha20OutputLengthTruncation.test_decrypt_oversized_length_rejects_or_honors"
            ),
        )
