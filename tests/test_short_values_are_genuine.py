"""A value that is too short lies in memory as a whole genuine one.

A module that reads past the declared length then finds the genuine rest and accepts the
value every time. With a buffer that ends where the value ends, it is noticed only by chance.
"""

# ruff: noqa: N802 -- the names are those of the PKCS#11 functions

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pkcs11_check.classification import clear, get_records
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw.recipes import cut_short, to_ubyte_buf
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_AES_GCM,
    CKM_ECDSA,
    CKM_SHA_1,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_OK,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases import _oaep
from pkcs11_check.testcases._probes import error_path_kwp, error_path_rsa
from pkcs11_check.testcases._usable_sizes import RSA, sized
from pkcs11_check.testcases.ckr import test_ckr_decrypt, test_ckr_verify
from pkcs11_check.testcases.security import test_aead_short_ciphertext as aead
from pkcs11_check.testcases.security import test_error_path_rsa as parent
from pkcs11_check.testcases.test_operation_termination import _bad_sig_variants

NO_SKIP_OR_XFAIL = True
_GENUINE = bytes(range(1, 65))


def test_the_buffer_holds_the_whole_value_and_the_length_is_short() -> None:
    short = cut_short(_GENUINE, 10)
    assert (len(short), bytes(short)) == (10, _GENUINE[:10])
    assert bytes(to_ubyte_buf(short)) == _GENUINE
    assert bytes(to_ubyte_buf(cut_short(_GENUINE, 0))) == _GENUINE


@pytest.mark.parametrize("length", [-1, len(_GENUINE), len(_GENUINE) + 1])
def test_only_a_shorter_value_is_cut(length: int) -> None:
    with pytest.raises(AssertionError):
        cut_short(_GENUINE, length)


def test_the_short_signatures_of_the_termination_tests() -> None:
    variants = dict(_bad_sig_variants(_GENUINE, b"wrong"))
    for name in ("too-short", "empty"):
        assert len(variants[name]) < len(_GENUINE)
        assert bytes(to_ubyte_buf(variants[name])) == _GENUINE


class _Verifier:
    """Refuses another length; ``reads_all`` takes a whole signature from the buffer."""

    def __init__(self, genuine: bytes, *, reads_all: bool) -> None:
        self.genuine, self.reads_all = genuine, reads_all

    def C_VerifyInit(self, *_args: Any) -> int:
        return int(CKR_OK)

    def C_Verify(self, _s: int, _data: Any, _size: int, given: Any, length: int) -> int:
        if self.reads_all:
            length = len(self.genuine)
        right = ctypes.string_at(given, length) == self.genuine
        return int(CKR_OK if right else CKR_SIGNATURE_LEN_RANGE)


_VERIFY_TESTS = {
    "rsa": ("test_signature_wrong_length", 256),
    "rsa-3072": ("test_signature_wrong_length", 384),
    "ecdsa": ("test_ecdsa_signature_wrong_length", 64),
    "eddsa": ("test_eddsa_signature_wrong_length", 64),
    "hmac": ("test_hmac_signature_wrong_length", 32),
}


@pytest.mark.parametrize("reads_all", [False, True])
@pytest.mark.parametrize("kind", list(_VERIFY_TESTS))
def test_the_verify_tests_of_a_wrong_length(
    monkeypatch: pytest.MonkeyPatch, kind: str, reads_all: bool
) -> None:
    name, size = _VERIFY_TESTS[kind]
    genuine = hashlib.shake_128(kind.encode()).digest(size)
    if kind == "hmac":
        genuine = hmac.digest(bytes(range(32)), b"CKR compliance test data", "sha256")
    subject = test_ckr_verify
    for gen in ("gen_rsa_keypair", "gen_ec_keypair", "gen_edwards_keypair"):
        pair = sized(RSA, size * 8, (1, 2)) if "rsa" in gen else (1, 2)
        monkeypatch.setattr(subject, f"{gen}_or_xfail", lambda *_a, pair=pair, **_k: pair)
    for silent in ("skip_unless_mechanism_flag", "judge_valid_start", "destroy_quietly"):
        monkeypatch.setattr(subject, silent, lambda *_a, **_k: None)
    monkeypatch.setattr(subject, "import_secret_key", lambda *_a, **_k: 3)
    monkeypatch.setattr(subject, "sign_single", lambda *_a, **_k: genuine)
    rs = SimpleNamespace(raw=_Verifier(genuine, reads_all=reads_all), sh=1)
    test = getattr(subject.TestVerifyErrors(), name)
    clear()
    if reads_all:
        with pytest.raises(pytest.fail.Exception):
            test(rs, False)
        assert get_records()[-1].reason == "accepted_invalid"
    else:
        test(rs, False)


@pytest.mark.parametrize("reads_all", [False, True])
def test_the_decrypt_test_of_a_wrong_length(
    monkeypatch: pytest.MonkeyPatch, reads_all: bool
) -> None:
    subject = test_ckr_decrypt
    genuine = bytes([7]) * 256

    class Module:
        def C_DecryptInit(self, *_args: Any) -> int:
            return int(CKR_OK)

        def C_Decrypt(self, _s: int, data: Any, length: int, *_output: Any) -> int:
            if reads_all:
                length = len(genuine)
            right = ctypes.string_at(data, length) == genuine
            return int(CKR_OK if right else CKR_ENCRYPTED_DATA_LEN_RANGE)

    monkeypatch.setattr(subject, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (1, 2))
    for silent in ("skip_unless_mechanism_flag", "judge_valid_start", "destroy_quietly"):
        monkeypatch.setattr(subject, silent, lambda *_a, **_k: None)
    monkeypatch.setattr(subject, "encrypt_single", lambda *_a, **_k: genuine)
    test = subject.TestDecryptDataErrors().test_rsa_ciphertext_wrong_length
    rs = SimpleNamespace(raw=Module(), sh=1)
    if reads_all:
        with pytest.raises(pytest.fail.Exception):
            test(rs, False)
    else:
        test(rs, False)


@pytest.mark.parametrize("cls", [aead.TestGcmShortCiphertext, aead.TestCcmShortCiphertext])
def test_a_short_aead_ciphertext_is_the_start_of_a_genuine_tag(
    monkeypatch: pytest.MonkeyPatch, cls: type
) -> None:
    tag, sent = bytes(range(16)), []
    monkeypatch.setattr(aead, "skip_unless_capability", lambda *_a, **_k: None)
    monkeypatch.setattr(aead, "gen_aes_key_or_xfail", lambda *_a, **_k: 1)
    monkeypatch.setattr(aead, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(aead, "encrypt_single", lambda *_a, **_k: tag)
    monkeypatch.setattr(aead, "decrypt_single", lambda *a, **_k: sent.append(a[4]))
    monkeypatch.setattr(aead, "reject_or_classify", lambda *_a, **_k: None)
    name = next(each for each in vars(cls) if each.startswith("test_"))
    getattr(cls(), name)(SimpleNamespace(raw=None, sh=1), 15)
    assert (len(sent[0]), bytes(to_ubyte_buf(sent[0]))) == (15, tag)


def test_the_cut_wrapped_key_lies_whole_in_memory() -> None:
    wrapped = bytes(range(24))
    blob = error_path_kwp._apply_corruption(wrapped, "truncate")
    seen: list[bytes] = []

    class Module:
        def C_UnwrapKey(self, _s: int, _m: Any, _k: int, data: Any, length: int, *_a: Any) -> int:
            seen.append(ctypes.string_at(data, len(wrapped)))
            assert length == len(wrapped) - 8
            return int(CKR_SIGNATURE_LEN_RANGE)

    error_path_kwp._do_unwrap(Module(), 1, 2, blob, 3)
    assert seen == [wrapped]


@pytest.mark.parametrize("given", ["the whole", "another", "a longer one", "none"])
def test_the_probe_tells_when_the_whole_ciphertext_was_opened(
    capsys: pytest.CaptureFixture[str], given: str
) -> None:
    """Another plaintext is the answer of a module that hides a wrong padding."""
    plaintext = {"the whole": b"genuine", "another": b"random!", "a longer one": b"genuine!"}

    class Module:
        def C_DecryptInit(self, *_args: Any) -> int:
            return int(CKR_OK)

        def C_Decrypt(self, _s: int, _c: Any, _n: int, out: Any, size: Any) -> int:
            if given == "none":
                return int(CKR_ENCRYPTED_DATA_LEN_RANGE)
            text = plaintext[given]
            ctypes.memmove(out, text, len(text))
            size._obj.value = len(text)
            return int(CKR_OK)

    case = "decrypt:pkcs:truncated"
    error_path_rsa._pkcs_decrypt(Module(), 1, 2, bytes(128), 256, case)
    line = capsys.readouterr().out.splitlines()[-1]
    told = parent._parse_rv(line, case_id=case, mechanism="CKM_RSA_PKCS")
    assert ("opened" in told) is (given == "the whole")
    record = parent._record_rv(
        told,
        label=case,
        mechanism="CKM_RSA_PKCS",
        expected_rvs=(int(CKR_ENCRYPTED_DATA_LEN_RANGE),),
    )
    reason = record.reason if record else ""
    others = "" if given == "none" else "honest_deviation"
    assert reason == ("accepted_invalid" if given == "the whole" else others)


@pytest.mark.parametrize(
    ("case", "change"),
    [
        ("decrypt:pkcs:random", {"opened": True}),
        ("decrypt:pkcs:truncated", {"opened": False}),
        ("decrypt:pkcs:truncated", {"opened": True, "rv": 0x41}),
        ("decrypt:pkcs:truncated", {"opened": True, "stage": "decrypt_init"}),
    ],
)
def test_the_parent_believes_no_other_opened_ciphertext(case: str, change: dict[str, Any]) -> None:
    told = {"schema": 1, "case": case, "stage": "decrypt", "operation": "C_Decrypt"}
    told |= {"mechanism": "CKM_RSA_PKCS", "rv": 0, **change}
    with pytest.raises(ValueError):
        parent._parse_rv("RSA_RV:" + json.dumps(told), case_id=case, mechanism="CKM_RSA_PKCS")


@pytest.mark.parametrize(
    ("rv", "outcome"),
    [(CKR_DEVICE_ERROR, "xfail"), (0x7777, "fail"), (CKR_KEY_FUNCTION_NOT_PERMITTED, "")],
)
@pytest.mark.parametrize("use", ["signature", "tag", "hash", "ciphertext"])
def test_a_module_that_makes_no_genuine_value_is_on_record(
    monkeypatch: pytest.MonkeyPatch, use: str, rv: int, outcome: str
) -> None:
    """The test goes on without it. A plain refusal is only a note, an error is a record."""

    def refuse(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError("refused", int(rv), "C_SignInit")

    monkeypatch.setattr(test_ckr_verify, "sign_single", refuse)
    monkeypatch.setattr(aead, "encrypt_single", refuse)
    monkeypatch.setattr(_oaep, "encrypt_single", refuse)
    clear()
    clear_notes()
    rs = SimpleNamespace(raw=None, sh=1)
    if use == "signature":
        made = test_ckr_verify._genuine_signature(rs, 1, CKM_ECDSA, b"data", 64)
        assert made == bytes(64)
    elif use == "tag":
        assert aead._cut_tag(rs, 1, CKM_AES_GCM, None, 4) == b"\xaa" * 4  # type: ignore[arg-type]
    elif use == "ciphertext":
        pair = sized(RSA, 2048, (1, 2))
        monkeypatch.setattr(test_ckr_decrypt, "encrypt_single", refuse)
        monkeypatch.setattr(test_ckr_decrypt, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: pair)
        for silent in ("skip_unless_mechanism_flag", "judge_valid_start", "destroy_quietly"):
            monkeypatch.setattr(test_ckr_decrypt, silent, lambda *_a, **_k: None)
        rs.raw = SimpleNamespace(
            C_DecryptInit=lambda *_a: int(CKR_OK),
            C_Decrypt=lambda *_a: int(CKR_ENCRYPTED_DATA_LEN_RANGE),
        )
        test_ckr_decrypt.TestDecryptDataErrors().test_rsa_ciphertext_wrong_length(rs, False)
    else:
        hashed = _oaep.oaep_for(rs, sized(RSA, 2048, 1)).packed.params.hashAlg
        assert hashed == CKM_SHA_1
    assert [each.outcome for each in get_records()] == ([outcome] if outcome else [])
    assert len(get_notes()) == (0 if outcome else 1)


@pytest.mark.parametrize("mech", ["pkcs", "oaep"])
def test_the_truncated_rsa_ciphertext_is_the_start_of_a_genuine_one(mech: str) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    modulus = key.public_key().public_numbers().n.to_bytes(256, "big")
    short = error_path_rsa._make_bad_ct("truncated", modulus, 256, mech)
    scheme = (
        padding.PKCS1v15()
        if mech == "pkcs"
        else padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
    )
    assert len(short) == 128
    assert key.decrypt(bytes(to_ubyte_buf(short)), scheme) == b"genuine"
