"""Regression tests for multipart mechanism runtime-result classification."""

from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKK_AES,
    CKM_AES_CBC,
    CKM_AES_CMAC,
    CKM_AES_GCM,
    CKM_HOTP,
    CKM_SHA256,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_GENERAL_ERROR,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases import test_mech_multipart as mech_multipart
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import (
    MECHANISM_REGISTRY,
    KeygenRecipe,
    MechConfig,
    ParamRecipe,
)
from tests.test_unnamed_refusals import outcome


def _encrypt_entry(*, deterministic: bool = True, auth_tag_included: bool = False) -> MechEntry:
    mech_id = int(CKM_AES_GCM) if auth_tag_included else int(CKM_AES_CBC)
    mech_name = "AES_GCM" if auth_tag_included else "AES_CBC"
    param_style = "gcm" if auth_tag_included else "iv"
    return MechEntry(
        mech_id=mech_id,
        mech_name=mech_name,
        flags=0,
        min_key_size=16,
        max_key_size=32,
        config=MechConfig(
            key_type=int(CKK_AES),
            key_sizes=(128,),
            param_recipe=ParamRecipe(param_style),
            keygen_recipe=KeygenRecipe("symmetric"),
            deterministic=deterministic,
            auth_tag_included=auth_tag_included,
        ),
    )


def _digest_entry() -> MechEntry:
    return MechEntry(
        mech_id=int(CKM_SHA256),
        mech_name="SHA256",
        flags=0,
        min_key_size=0,
        max_key_size=0,
        config=MechConfig(),
    )


def _sign_entry() -> MechEntry:
    return MechEntry(
        mech_id=int(CKM_AES_CMAC),
        mech_name="AES_CMAC",
        flags=0,
        min_key_size=16,
        max_key_size=32,
        config=MechConfig(
            key_type=int(CKK_AES),
            key_sizes=(128,),
            param_recipe=ParamRecipe("none"),
            keygen_recipe=KeygenRecipe("symmetric"),
        ),
    )


def _session() -> SimpleNamespace:
    return SimpleNamespace(raw=object(), sh=1)


def test_multipart_encrypt_runtime_reject_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
) -> None:
    def _encrypt_multipart_reject(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_MECHANISM_PARAM_INVALID",
            int(CKR_MECHANISM_PARAM_INVALID),
        )

    monkeypatch.setattr(mech_multipart, "generate_key_for_encrypt", lambda *_args: (1, None))
    monkeypatch.setattr(mech_multipart, "_PLAINTEXT", b"0" * 32)
    monkeypatch.setattr(mech_multipart, "make_mech_param", lambda _entry: None)
    monkeypatch.setattr(mech_multipart, "encrypt_single", lambda *_args, **_kwargs: b"1" * 32)
    monkeypatch.setattr(mech_multipart, "encrypt_multipart", _encrypt_multipart_reject)
    monkeypatch.setattr(mech_multipart, "destroy_quietly", lambda *_args: None)

    with pytest.raises(pytest.xfail.Exception, match="advertised but not operational"):
        mech_multipart.TestMultipartEncrypt().test_streaming_equals_single(
            _session(),
            _encrypt_entry(),
            request,
        )


def test_multipart_decrypt_runtime_reject_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
) -> None:
    def _decrypt_multipart_reject(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_ENCRYPTED_DATA_LEN_RANGE",
            int(CKR_ENCRYPTED_DATA_LEN_RANGE),
        )

    monkeypatch.setattr(mech_multipart, "generate_key_for_encrypt", lambda *_args: (1, None))
    monkeypatch.setattr(mech_multipart, "_PLAINTEXT", b"0" * 32)
    monkeypatch.setattr(mech_multipart, "make_mech_param", lambda _entry: b"iv" * 8)
    monkeypatch.setattr(mech_multipart, "encrypt_single", lambda *_args, **_kwargs: b"1" * 32)
    monkeypatch.setattr(mech_multipart, "decrypt_multipart", _decrypt_multipart_reject)
    monkeypatch.setattr(mech_multipart, "destroy_quietly", lambda *_args: None)

    with pytest.raises(pytest.xfail.Exception, match="advertised but not operational"):
        mech_multipart.TestMultipartEncrypt().test_streaming_equals_single(
            _session(),
            _encrypt_entry(deterministic=False),
            request,
        )


def test_multipart_encrypt_aead_reference_retries_buffer_too_small(
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
) -> None:
    encrypt_calls: list[dict[str, Any]] = []

    def _encrypt_single(*_args: Any, **kwargs: Any) -> bytes:
        encrypt_calls.append(kwargs)
        return b"1" * 48

    monkeypatch.setattr(mech_multipart, "generate_key_for_encrypt", lambda *_args: (1, None))
    monkeypatch.setattr(mech_multipart, "_PLAINTEXT", b"0" * 32)
    monkeypatch.setattr(mech_multipart, "make_mech_param", lambda _entry: b"gcm")
    monkeypatch.setattr(mech_multipart, "encrypt_single", _encrypt_single)
    monkeypatch.setattr(mech_multipart, "decrypt_multipart", lambda *_args, **_kwargs: b"0" * 32)
    monkeypatch.setattr(mech_multipart, "destroy_quietly", lambda *_args: None)

    mech_multipart.TestMultipartEncrypt().test_streaming_equals_single(
        _session(),
        _encrypt_entry(deterministic=False, auth_tag_included=True),
        request,
    )

    assert encrypt_calls[-1]["output_overhead"] == 16
    assert encrypt_calls[-1]["retry_on_buffer_too_small"] is True


def test_multipart_digest_runtime_reject_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _digest_multipart_reject(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError("Unexpected CK_RV CKR_GENERAL_ERROR", int(CKR_GENERAL_ERROR))

    monkeypatch.setattr(mech_multipart, "digest_single", lambda *_args, **_kwargs: b"digest")
    monkeypatch.setattr(mech_multipart, "digest_multipart", _digest_multipart_reject)

    with pytest.raises(pytest.xfail.Exception, match="advertised but not operational"):
        mech_multipart.TestMultipartDigest().test_streaming_equals_single(
            _session(),
            _digest_entry(),
        )


@pytest.mark.parametrize("name", [n for n in vars(mech_multipart.TestMultipartSign) if "test" in n])
def test_a_one_time_password_signs_no_data(name: str) -> None:
    """PKCS#11 v3.2, 6.53.9.3: pData is NULL and ulDataLen is 0."""
    entry = MechEntry(int(CKM_HOTP), "HOTP", 0, 16, 64, MECHANISM_REGISTRY[CKM_HOTP])
    with pytest.raises(pytest.skip.Exception, match="one-time passwords have their own tests"):
        getattr(mech_multipart.TestMultipartSign(), name)(_session(), entry)


def test_multipart_sign_runtime_reject_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _sign_multipart_reject(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError("Unexpected CK_RV CKR_DEVICE_ERROR", int(CKR_DEVICE_ERROR))

    monkeypatch.setattr(mech_multipart, "generate_key_for_sign", lambda *_args: (1, None))
    monkeypatch.setattr(mech_multipart, "make_mech_param_or_skip", lambda _entry: None)
    monkeypatch.setattr(mech_multipart, "sign_multipart", _sign_multipart_reject)
    monkeypatch.setattr(mech_multipart, "destroy_quietly", lambda *_args: None)

    with pytest.raises(pytest.xfail.Exception, match="advertised but not operational"):
        mech_multipart.TestMultipartSign().test_multipart_sign_verify(
            _session(),
            _sign_entry(),
        )


def test_multipart_verify_runtime_reject_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _verify_multipart_reject(*_args: Any, **_kwargs: Any) -> bool:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_KEY_TYPE_INCONSISTENT",
            int(CKR_KEY_TYPE_INCONSISTENT),
        )

    monkeypatch.setattr(mech_multipart, "generate_key_for_sign", lambda *_args: (1, None))
    monkeypatch.setattr(mech_multipart, "make_mech_param_or_skip", lambda _entry: None)
    monkeypatch.setattr(mech_multipart, "sign_multipart", lambda *_args, **_kwargs: b"sig")
    monkeypatch.setattr(mech_multipart, "verify_multipart", _verify_multipart_reject)
    monkeypatch.setattr(mech_multipart, "destroy_quietly", lambda *_args: None)

    with pytest.raises(pytest.xfail.Exception, match="advertised but not operational"):
        mech_multipart.TestMultipartSign().test_multipart_sign_verify(
            _session(),
            _sign_entry(),
        )


_TEXT = b"p" * 32


def _refused(rv: int) -> CkrAssertionError:
    return CkrAssertionError("refused", int(rv), "C_Decrypt")


def _run_ciphertext_check(
    monkeypatch: pytest.MonkeyPatch, *, multi: bytes, bad: Any, one_shot_works: bool = True
) -> None:
    """``multi`` is what the encryption in parts returns; ``bad`` what C_Decrypt makes of it."""

    def decrypt(_raw: Any, _sh: int, _key: int, _mech: Any, data: bytes, **_: Any) -> bytes:
        if data == b"one-shot" and one_shot_works or data == b"good":
            return _TEXT
        if isinstance(bad, bytes):
            return bad
        raise _refused(bad)

    monkeypatch.setattr(mech_multipart, "generate_key_for_encrypt", lambda *_: (1, None))
    monkeypatch.setattr(mech_multipart, "_PLAINTEXT", _TEXT)
    monkeypatch.setattr(mech_multipart, "encrypt_multipart", lambda *_a, **_k: multi)
    monkeypatch.setattr(mech_multipart, "encrypt_single", lambda *_a, **_k: b"one-shot")
    monkeypatch.setattr(mech_multipart, "decrypt_single", decrypt)
    monkeypatch.setattr(mech_multipart, "destroy_quietly", lambda *_: None)
    mech_multipart.TestMultipartEncrypt().test_multipart_ciphertext_decrypts(
        _session(), _encrypt_entry(deterministic=False, auth_tag_included=True)
    )


def test_right_multipart_ciphertext_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_ciphertext_check(monkeypatch, multi=b"good", bad=CKR_DEVICE_ERROR)


def test_multipart_ciphertext_of_other_data_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(AssertionError, match="decrypts to other data"):
        _run_ciphertext_check(monkeypatch, multi=b"wrong", bad=b"q" * 32)


@pytest.mark.parametrize("rv", [CKR_ENCRYPTED_DATA_LEN_RANGE, CKR_GENERAL_ERROR])
def test_refused_multipart_ciphertext_fails_if_one_shot_works(
    monkeypatch: pytest.MonkeyPatch, rv: int
) -> None:
    """An authenticated cipher answers a wrong ciphertext with an error, not with wrong data."""
    with pytest.raises(pytest.fail.Exception, match="refuses the multipart") as caught:
        _run_ciphertext_check(monkeypatch, multi=b"wrong", bad=rv)
    assert not isinstance(caught.value, pytest.xfail.Exception)


def test_a_mechanism_that_never_decrypts_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(pytest.xfail.Exception, match="one-shot-control"):
        _run_ciphertext_check(
            monkeypatch, multi=b"wrong", bad=CKR_DEVICE_ERROR, one_shot_works=False
        )


def _check_verification(
    monkeypatch: pytest.MonkeyPatch, verify: Callable[[list[bytes], bytes], bool]
) -> str:
    """The test for wrong signatures, with a module that signs with the bytes ``0000``."""
    monkeypatch.setattr(mech_multipart, "generate_key_for_sign", lambda *_args: (1, None))
    monkeypatch.setattr(mech_multipart, "make_mech_param_or_skip", lambda _entry: None)
    monkeypatch.setattr(mech_multipart, "sign_multipart", lambda *_args, **_kwargs: b"0000")
    monkeypatch.setattr(mech_multipart, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(
        mech_multipart, "verify_multipart", lambda *args, **_kwargs: verify(args[4], args[5])
    )
    test = mech_multipart.TestMultipartSign().test_wrong_multipart_signature_is_refused
    return outcome(lambda: test(_session(), _sign_entry()))


def test_a_module_that_compares_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    signed: list[bytes] = []

    def verify(parts: list[bytes], signature: bytes) -> bool:
        signed[:] = signed or [b"".join(parts)]
        return signature == b"0000" and b"".join(parts) == signed[0]

    assert _check_verification(monkeypatch, verify) == "pass"


@pytest.mark.parametrize("looks_at", ["nothing", "the length", "the data", "the signature"])
def test_a_module_that_does_not_compare_all_fails(
    monkeypatch: pytest.MonkeyPatch, looks_at: str
) -> None:
    """Such a module calls each genuine signature valid, so only a wrong one shows the fault."""
    signed: list[list[bytes]] = []

    def verify(parts: list[bytes], signature: bytes) -> bool:
        signed.append(parts)
        if looks_at == "the data":
            return parts == signed[0]
        return signature == b"0000" if looks_at == "the signature" else len(signature) == 4

    assert _check_verification(monkeypatch, verify) == "fail"
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("accepted_invalid", "crypto")
    assert (record.operation, record.mechanism) == ("C_VerifyFinal", "CKM_AES_CMAC")


def test_only_the_third_part_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    signed: list[list[bytes]] = []

    def verify(parts: list[bytes], signature: bytes) -> bool:
        signed.append(parts)
        return signature == b"0000" and parts[:2] == signed[0][:2] and parts[3:] == signed[0][3:]

    assert _check_verification(monkeypatch, verify) == "fail"


def test_a_poor_code_for_a_wrong_signature_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    signed: list[list[bytes]] = []

    def verify(parts: list[bytes], signature: bytes) -> bool:
        signed.append(parts)
        if signature == b"0000" and parts == signed[0]:
            return True
        raise CkrAssertionError("refused", int(CKR_GENERAL_ERROR), "C_VerifyFinal")

    assert _check_verification(monkeypatch, verify) == "xfail"
    assert len(signed) == 6
    assert len(classification.get_records()) == 1  # five wrong signatures got the same code


def test_a_poor_code_does_not_hide_a_part_that_is_lost(monkeypatch: pytest.MonkeyPatch) -> None:
    """The second part counts neither in the signature nor in its check."""
    signed: list[list[bytes]] = []

    def verify(parts: list[bytes], signature: bytes) -> bool:
        signed.append(parts)
        if signature == b"0000" and parts[:1] + parts[2:] == signed[0][:1] + signed[0][2:]:
            return True
        raise CkrAssertionError("refused", int(CKR_GENERAL_ERROR), "C_VerifyFinal")

    assert _check_verification(monkeypatch, verify) == "fail"
    assert len(signed) == 4  # the genuine one, one with another bit, and two other parts
    assert [r.reason for r in classification.get_records()][-1] == "accepted_invalid"


@pytest.mark.parametrize("roundtrip", [False, True])
@pytest.mark.parametrize(
    ("rv", "ends"), [(CKR_SIGNATURE_LEN_RANGE, "fail"), (CKR_GENERAL_ERROR, "xfail")]
)
def test_the_length_of_its_own_signature_is_not_wrong(
    monkeypatch: pytest.MonkeyPatch, rv: int, ends: str, roundtrip: bool
) -> None:
    def verify(_parts: list[bytes], _signature: bytes) -> bool:
        raise CkrAssertionError("refused", int(rv), "C_VerifyFinal")

    if roundtrip:
        monkeypatch.setattr(
            mech_multipart.TestMultipartSign,
            "test_wrong_multipart_signature_is_refused",
            mech_multipart.TestMultipartSign.test_multipart_sign_verify,
        )
    assert _check_verification(monkeypatch, verify) == ends


def test_the_text_names_the_function_that_signed(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _check_verification(monkeypatch, lambda _parts, _signature: False) == "fail"
    (record,) = classification.get_records()
    assert "from C_SignFinal of this module" in str(record.summary)


@pytest.mark.parametrize("wrong_from", [3, 4, None])
@pytest.mark.parametrize("direction", ["encrypt", "decrypt", "encrypt, then decrypt"])
def test_a_cipher_that_is_wrong_from_the_third_part_on_fails(
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
    direction: str,
    wrong_from: int | None,
) -> None:
    """The fake cipher adds 1 to each byte. In parts of whole blocks, two parts are right."""

    def shifted(data: bytes, by: int) -> bytes:
        return bytes((byte + by) % 256 for byte in data)

    def in_parts(parts: list[bytes], by: int) -> bytes:
        assert all(len(part) % 16 == 0 for part in parts)
        right = len(parts) if wrong_from is None else wrong_from - 1
        return shifted(b"".join(parts[:right]), by) + bytes(len(b"".join(parts[right:])))

    def patch(name: str, function: Callable[..., Any]) -> None:
        monkeypatch.setattr(mech_multipart, name, function)

    patch("generate_key_for_encrypt", lambda *_: (1, None))
    patch("make_mech_param", lambda _entry: None if direction == "encrypt" else b"iv")
    patch("encrypt_single", lambda *args, **_: shifted(args[4], 1))
    patch("decrypt_single", lambda *args, **_: shifted(args[4], -1))
    patch("encrypt_multipart", lambda *args, **_: in_parts(args[4], 1))
    patch("decrypt_multipart", lambda *args, **_: in_parts(args[4], -1))
    patch("destroy_quietly", lambda *_: None)
    tests = mech_multipart.TestMultipartEncrypt()
    entry = _encrypt_entry(deterministic=direction == "encrypt")

    def run() -> None:
        if direction == "encrypt, then decrypt":
            tests.test_multipart_ciphertext_decrypts(_session(), entry)
        else:
            tests.test_streaming_equals_single(_session(), entry, request)

    if wrong_from is None:
        run()
    else:
        with pytest.raises(AssertionError, match="multipart"):
            run()
