"""Behavioral regressions for the output-length probe dispatch and verdict metadata."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std
from pkcs11_check.raw.types_std import (
    CK_CHACHA20_PARAMS,
    CKK_AES,
    CKK_CHACHA20,
    CKM_AES_CFB8,
    CKM_AES_CFB128,
    CKM_AES_CTR,
    CKM_AES_OFB,
    CKM_CHACHA20,
)
from pkcs11_check.testcases._probes import output_length
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.security import test_output_length_truncation
from pkcs11_check.testcases.security._boundary_values import OVERSIZE_WRITE_LEN, PROBE_OFFSET

_ROUTES = [
    pytest.param(
        "TestEncryptOutputLengthTruncation",
        "test_encrypt_oversized_length_rejects_or_honors",
        "aes_ctr_encrypt",
        CKM_AES_CTR,
        "CKM_AES_CTR",
        "C_EncryptInit",
        "C_Encrypt",
        id="aes-ctr-encrypt",
    ),
    pytest.param(
        "TestDecryptOutputLengthTruncation",
        "test_decrypt_oversized_length_rejects_or_honors",
        "aes_ctr_decrypt",
        CKM_AES_CTR,
        "CKM_AES_CTR",
        "C_DecryptInit",
        "C_Decrypt",
        id="aes-ctr-decrypt",
    ),
    pytest.param(
        "TestAesOFBOutputLengthTruncation",
        "test_encrypt_oversized_length_rejects_or_honors",
        "aes_ofb_encrypt",
        CKM_AES_OFB,
        "CKM_AES_OFB",
        "C_EncryptInit",
        "C_Encrypt",
        id="aes-ofb-encrypt",
    ),
    pytest.param(
        "TestAesOFBOutputLengthTruncation",
        "test_decrypt_oversized_length_rejects_or_honors",
        "aes_ofb_decrypt",
        CKM_AES_OFB,
        "CKM_AES_OFB",
        "C_DecryptInit",
        "C_Decrypt",
        id="aes-ofb-decrypt",
    ),
    pytest.param(
        "TestAesCFB128OutputLengthTruncation",
        "test_encrypt_oversized_length_rejects_or_honors",
        "aes_cfb128_encrypt",
        CKM_AES_CFB128,
        "CKM_AES_CFB128",
        "C_EncryptInit",
        "C_Encrypt",
        id="aes-cfb128-encrypt",
    ),
    pytest.param(
        "TestAesCFB128OutputLengthTruncation",
        "test_decrypt_oversized_length_rejects_or_honors",
        "aes_cfb128_decrypt",
        CKM_AES_CFB128,
        "CKM_AES_CFB128",
        "C_DecryptInit",
        "C_Decrypt",
        id="aes-cfb128-decrypt",
    ),
    pytest.param(
        "TestAesCFB8OutputLengthTruncation",
        "test_encrypt_oversized_length_rejects_or_honors",
        "aes_cfb8_encrypt",
        CKM_AES_CFB8,
        "CKM_AES_CFB8",
        "C_EncryptInit",
        "C_Encrypt",
        id="aes-cfb8-encrypt",
    ),
    pytest.param(
        "TestAesCFB8OutputLengthTruncation",
        "test_decrypt_oversized_length_rejects_or_honors",
        "aes_cfb8_decrypt",
        CKM_AES_CFB8,
        "CKM_AES_CFB8",
        "C_DecryptInit",
        "C_Decrypt",
        id="aes-cfb8-decrypt",
    ),
    pytest.param(
        "TestChaCha20OutputLengthTruncation",
        "test_encrypt_oversized_length_rejects_or_honors",
        "chacha20_encrypt",
        CKM_CHACHA20,
        "CKM_CHACHA20",
        "C_EncryptInit",
        "C_Encrypt",
        id="chacha20-encrypt",
    ),
    pytest.param(
        "TestChaCha20OutputLengthTruncation",
        "test_decrypt_oversized_length_rejects_or_honors",
        "chacha20_decrypt",
        CKM_CHACHA20,
        "CKM_CHACHA20",
        "C_DecryptInit",
        "C_Decrypt",
        id="chacha20-decrypt",
    ),
]


def test_chacha20_probe_uses_canonical_32_bit_counter_with_96_bit_nonce() -> None:
    mechanism, references = output_length._make_chacha20_mech()

    assert references
    params = ctypes.cast(
        mechanism.pParameter,
        ctypes.POINTER(CK_CHACHA20_PARAMS),
    ).contents
    assert mechanism.mechanism == CKM_CHACHA20
    assert params.blockCounterBits == 32
    assert ctypes.string_at(params.pBlockCounter, 4) == b"\x00" * 4
    assert params.ulNonceBits == 96
    assert ctypes.string_at(params.pNonce, 12) == bytes(range(12))


@pytest.mark.parametrize(
    "_class_name,_method_name,which,mechanism_id,_mechanism_name,init_fn,op_fn",
    _ROUTES,
)
def test_each_child_dispatch_reaches_the_intended_mechanism_and_operation(
    monkeypatch: pytest.MonkeyPatch,
    _class_name: str,
    _method_name: str,
    which: str,
    mechanism_id: int,
    _mechanism_name: str,
    init_fn: str,
    op_fn: str,
) -> None:
    calls: list[tuple[int, str, str]] = []
    ctx = SimpleNamespace(raw=object(), sh=7)

    keys = {CKK_AES: (41, b"a"), CKK_CHACHA20: (42, b"c")}
    monkeypatch.setattr(output_length, "_setup_key", lambda _raw, _sh, kind: keys[kind])
    monkeypatch.setattr(output_length, "destroy_quietly", lambda *_args: None)

    def _record_oracle(
        _raw: Any,
        _sh: int,
        *,
        init_fn: str,
        op_fn: str,
        mech: Any,
        key: int,
        value: bytes | None,
    ) -> None:
        assert (key, value) == ((42, b"c") if mech.mechanism == CKM_CHACHA20 else (41, b"a"))
        calls.append((int(mech.mechanism), init_fn, op_fn))

    monkeypatch.setattr(output_length, "_run_oracle", _record_oracle)

    output_length._main(ctx, {"which": which})

    assert calls == [(int(mechanism_id), init_fn, op_fn)]


class _AdvertisesEveryRoute:
    def has_mechanism(self, _name: str) -> bool:
        return True


_FULL = f"OUT_LEN:0x{OVERSIZE_WRITE_LEN:016x}"
#: What the probe says, and what the verdict has to say about it.
_WRONG = {
    "truncated": (
        f"UNDERFILL:1\nEND:unwritten 0xfffffc00\n{_FULL}",
        f"output at offset 0x{PROBE_OFFSET:x} after successful "
        f"0x{OVERSIZE_WRITE_LEN:x}-byte operation",
        f"nothing or only zeros written at offset 0x{PROBE_OFFSET:x}; "
        f"reported output length 0x{OVERSIZE_WRITE_LEN:x}",
    ),
    "stopped later": (
        f"UNDERFILL:0\nEND:unwritten 0x100000000\n{_FULL}",
        f"0x{OVERSIZE_WRITE_LEN:x} bytes of output up to the last one",
        "nothing or only zeros written at offset 0x100000000; "
        f"reported output length 0x{OVERSIZE_WRITE_LEN:x}",
    ),
    "wrong end": (
        f"UNDERFILL:0\nEND:wrong 0x100000003\n{_FULL}",
        f"0x{OVERSIZE_WRITE_LEN:x} bytes of output up to the last one",
        "at offset 0x100000003 another byte than the key gives; "
        f"reported output length 0x{OVERSIZE_WRITE_LEN:x}",
    ),
    "wrong length": (
        "UNDERFILL:0\nEND:right 0xfffffc00\nOUT_LEN:0x0000000000000008",
        f"output length 0x{OVERSIZE_WRITE_LEN:x}",
        "output length 0x8, although the end of the output is written",
    ),
}


def _judge(
    monkeypatch: pytest.MonkeyPatch, stdout: str, class_name: str, method_name: str
) -> list[tuple[str, dict[str, object]]]:
    """Run the test with a probe that printed ``stdout``; returns the launches."""
    calls: list[tuple[str, dict[str, object]]] = []

    def _probe(probe: str, params: dict[str, object], **_kwargs: object) -> ProbeResult:
        calls.append((probe, dict(params)))
        return ProbeResult(returncode=0, stdout=f"TARGET_RV:0x00000000\n{stdout}\n", stderr="")

    subject = test_output_length_truncation
    monkeypatch.setattr(subject, "run_probe", _probe)
    monkeypatch.setattr(subject, "gen_aes_key_or_xfail", lambda *_args, **_kwargs: 1)
    monkeypatch.setattr(subject, "destroy_returned_handles", lambda *_args: None)
    method = getattr(getattr(subject, class_name)(), method_name)
    method(_AdvertisesEveryRoute(), SimpleNamespace(module="/tmp/module.so", pin=None))
    return calls


@pytest.fixture()
def _clean_records() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


@pytest.mark.usefixtures("_clean_records")
@pytest.mark.parametrize("wrong", _WRONG)
@pytest.mark.parametrize(
    "class_name,method_name,_which,_mechanism_id,mechanism_name,_init_fn,operation",
    _ROUTES,
)
def test_each_successful_underfill_emits_identified_wrong_result(
    monkeypatch: pytest.MonkeyPatch,
    class_name: str,
    method_name: str,
    _which: str,
    _mechanism_id: int,
    mechanism_name: str,
    _init_fn: str,
    operation: str,
    wrong: str,
) -> None:
    stdout, expected, actual = _WRONG[wrong]
    with pytest.raises(pytest.fail.Exception):
        _judge(monkeypatch, stdout, class_name, method_name)

    record = classification.get_records()[-1]
    assert record.reason == "wrong_result"
    assert record.kind == "crypto"
    assert record.operation == operation
    assert record.mechanism == mechanism_name
    assert record.expected_ckr == [expected]
    assert record.actual_ckr == actual


@pytest.mark.usefixtures("_clean_records")
@pytest.mark.parametrize(
    ("state", "text"),
    [
        ("right", "the end of the output is what the key gives for this place"),
        ("follows", "whether something is missing in the middle was not checked"),
        ("written", "its value was not checked, because the value of the key is not known"),
    ],
)
def test_a_full_output_passes_and_says_what_was_checked(
    monkeypatch: pytest.MonkeyPatch, state: str, text: str
) -> None:
    notes: list[str] = []
    monkeypatch.setattr(
        test_output_length_truncation, "note", lambda said, *_a, **_k: notes.append(said)
    )
    class_name, method_name, which = _ROUTES[0].values[:3]

    calls = _judge(
        monkeypatch, f"UNDERFILL:0\nEND:{state} 0xfffffc00\n{_FULL}", class_name, method_name
    )

    assert calls == [("output_length", {"module_path": "/tmp/module.so", "which": which})]
    assert classification.get_records() == []
    (said,) = notes
    assert text in said


@pytest.mark.usefixtures("_clean_records")
@pytest.mark.parametrize(
    "code", ["CKR_DEVICE_ERROR", "CKR_DEVICE_MEMORY", "CKR_USER_NOT_LOGGED_IN"]
)
def test_a_problem_of_the_token_is_a_refusal_of_the_length(
    monkeypatch: pytest.MonkeyPatch, code: str
) -> None:
    """Section 5.1.3 lists "some problem has occurred with the token" beside a lack of memory."""
    monkeypatch.setattr(
        test_output_length_truncation,
        "_parse_prefixed_int",
        lambda _text, _prefix: int(getattr(types_std, code)),
    )
    if code == "CKR_USER_NOT_LOGGED_IN":
        with pytest.raises(pytest.xfail.Exception):
            _judge(monkeypatch, "", *_ROUTES[0].values[:2])
    else:
        _judge(monkeypatch, "", *_ROUTES[0].values[:2])
        assert classification.get_records() == []


@pytest.mark.parametrize("missing", ["UNDERFILL:0\n", "END:right 0x0\n"])
def test_a_probe_that_does_not_say_what_it_saw_is_no_pass(
    monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    said = f"UNDERFILL:0\nEND:right 0x0\n{_FULL}".replace(missing, "")
    with pytest.raises(AssertionError, match="line missing"):
        _judge(monkeypatch, said, *_ROUTES[0].values[:2])
