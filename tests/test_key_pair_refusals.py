# ruff: noqa: N802 - the functions of a module
"""The registry tests for a wrong key type and a missing permission, with key pairs."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from ctypes import c_ulong
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import OutputLengthOverrunError
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.testcases import _key_pair_refusals as refusals
from pkcs11_check.testcases import test_mech_message, test_mech_negative, test_mech_sign_recover
from pkcs11_check.testcases._key_type_contracts import wrong_secret_key_type
from pkcs11_check.testcases._well_formed import reset_well_formed_cache
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY
from tests._scripted_objects import ObjectStore, parse, session, ulong

_OK = int(ck.CKR_OK)
_WRONG, _DENIED = int(ck.CKR_KEY_TYPE_INCONSISTENT), int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED)
_TYPE_OF_GENERATOR = {
    int(ck.CKM_RSA_PKCS_KEY_PAIR_GEN): int(ck.CKK_RSA),
    int(ck.CKM_EC_KEY_PAIR_GEN): int(ck.CKK_EC),
    int(ck.CKM_EC_EDWARDS_KEY_PAIR_GEN): int(ck.CKK_EC_EDWARDS),
    int(ck.CKM_DSA_KEY_PAIR_GEN): int(ck.CKK_DSA),
    int(ck.CKM_ML_DSA_KEY_PAIR_GEN): int(ck.CKK_ML_DSA),
}
_MADE = b"made by the right key"


class _Module(ObjectStore):
    """Faults: ``late`` looks at the key after the start only, ``never`` does not look at it."""

    def __init__(self, fault: str = "") -> None:
        super().__init__(fault)
        self.mechanism = 0
        self.refusal = _OK
        self.worked = 0
        self.tries_new_pairs = False

    def C_GenerateKey(self, _sh: int, _mechanism: Any, template: Any, count: int, out: Any) -> int:
        generic = _mechanism._obj.mechanism == ck.CKM_GENERIC_SECRET_KEY_GEN
        kind = ck.CKK_GENERIC_SECRET if generic else ck.CKK_AES
        made = {int(ck.CKA_KEY_TYPE): ulong(int(kind))} | parse(template, count)
        return self.add(made, out, "C_GenerateKey")

    def C_GenerateKeyPair(self, _sh: int, mechanism: Any, *rest: Any) -> int:
        public, public_count, private, private_count, *handles = rest
        may = {**parse(public, public_count), **parse(private, private_count)}
        if self.tries_new_pairs and may.get(int(ck.CKA_SIGN)) != may.get(int(ck.CKA_VERIFY)):
            return _WRONG
        kind = {int(ck.CKA_KEY_TYPE): ulong(_TYPE_OF_GENERATOR[mechanism._obj.mechanism])}
        self.add(kind | parse(public, public_count), handles[0], "C_GenerateKeyPair")
        return self.add(kind | parse(private, private_count), handles[1], "C_GenerateKeyPair")

    def _look(self, mechanism: Any, key: int, permission: int, wrong: int = _WRONG) -> int:
        config = MECHANISM_REGISTRY[mechanism._obj.mechanism]
        assert config.key_type is not None
        attributes = self.objects[key]
        right = {int(config.key_type)}
        if config.key_type == ck.CKK_SHA256_HMAC:
            right.add(int(ck.CKK_GENERIC_SECRET))
        if c_ulong.from_buffer_copy(attributes[int(ck.CKA_KEY_TYPE)]).value not in right:
            return wrong
        return _OK if attributes.get(int(permission)) != b"\0" else _DENIED

    def _start(self, mechanism: Any, key: int, permission: int) -> int:
        if self.fault == "refuses all":
            return int(ck.CKR_FUNCTION_FAILED)
        answer = self._look(mechanism, key, permission)
        self.refusal = int(ck.CKR_FUNCTION_FAILED) if answer and self.fault == "late" else _OK
        return _OK if self.fault in ("late", "never") else answer

    def C_SignInit(self, _sh: int, mechanism: Any, key: int) -> int:
        return self._start(mechanism, key, ck.CKA_SIGN)

    def C_VerifyInit(self, _sh: int, mechanism: Any, key: int) -> int:
        return self._start(mechanism, key, ck.CKA_VERIFY)

    def C_VerifySignatureInit(self, sh: int, mechanism: Any, key: int, *given: Any) -> int:
        self.given = given
        return self._start(mechanism, key, ck.CKA_VERIFY)

    def C_VerifySignature(self, sh: int, _data: Any, _length: int) -> int:
        return self._open(sh, *self.given)

    def C_SignRecoverInit(self, _sh: int, mechanism: Any, key: int) -> int:
        return self._start(mechanism, key, ck.CKA_SIGN_RECOVER)

    def C_VerifyRecoverInit(self, _sh: int, mechanism: Any, key: int) -> int:
        return self._start(mechanism, key, ck.CKA_VERIFY_RECOVER)

    def C_EncryptInit(self, _sh: int, mechanism: Any, key: int) -> int:
        return self._start(mechanism, key, ck.CKA_ENCRYPT)

    def C_DecryptInit(self, _sh: int, mechanism: Any, key: int) -> int:
        return self._start(mechanism, key, ck.CKA_DECRYPT)

    def _make(self, _sh: int, _data: Any, _length: int, out: Any, size: Any) -> int:
        self.worked += not self.refusal
        size._obj.value = len(_MADE)
        if out:
            out[: len(_MADE)] = _MADE
        return self.refusal

    def _open(self, _sh: int, given: Any, length: int, *_out: Any) -> int:
        good = bytes(given[:length]) == _MADE
        self.worked += good and not self.refusal
        return self.refusal or (_OK if good else int(ck.CKR_ENCRYPTED_DATA_INVALID))

    def C_Verify(self, _sh: int, _data: Any, _length: int, given: Any, length: int) -> int:
        return self._open(_sh, given, length)

    C_Sign = C_SignRecover = C_Encrypt = _make
    C_Decrypt = C_VerifyRecover = _open

    C_MessageSignInit, C_MessageVerifyInit = C_SignInit, C_VerifyInit

    def C_SignMessage(self, _sh: int, _parameter: Any, _size: int, *rest: Any) -> int:
        return self._make(_sh, *rest)

    def C_VerifyMessage(self, _sh: int, _parameter: Any, _size: int, *rest: Any) -> int:
        return self.C_Verify(_sh, *rest)

    def C_MessageSignFinal(self, _sh: int) -> int:
        return _OK

    C_MessageVerifyFinal = C_MessageSignFinal

    def _at_once(self, answer: int) -> int:
        self.worked += self.fault == "never" and answer != _OK
        return int(ck.CKR_FUNCTION_FAILED) if self.fault == "refuses all" else answer

    def C_WrapKey(self, _sh: int, mechanism: Any, wrapping: int, _key: int, *rest: Any) -> int:
        wrong = int(ck.CKR_WRAPPING_KEY_TYPE_INCONSISTENT)
        answer = self._at_once(self._look(mechanism, wrapping, ck.CKA_WRAP, wrong))
        rest[1]._obj.value = len(_MADE)
        return _OK if self.fault == "never" else answer

    def C_UnwrapKey(self, _sh: int, mechanism: Any, key: int, *rest: Any) -> int:
        wrong = int(ck.CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT)
        answer = self._at_once(self._look(mechanism, key, ck.CKA_UNWRAP, wrong))
        return answer if answer and self.fault != "never" else self._new(*rest[2:])

    def C_DeriveKey(self, _sh: int, mechanism: Any, key: int, *rest: Any) -> int:
        answer = self._at_once(self._look(mechanism, key, ck.CKA_DERIVE))
        return answer if answer and self.fault != "never" else self._new(*rest)

    def _new(self, template: Any, count: int, out: Any) -> int:
        return self.add(parse(template, count), out, "new key")


def _entry(mechanism: int, name: str) -> MechEntry:
    return MechEntry(int(mechanism), name, 0, 0, 0, MECHANISM_REGISTRY[int(mechanism)])


_RSA = _entry(ck.CKM_RSA_PKCS, "RSA_PKCS")
_CASES = [
    (_entry(ck.CKM_ECDSA_SHA256, "ECDSA_SHA256"), "C_SignInit", "C_Sign"),
    (_entry(ck.CKM_EDDSA, "EDDSA"), "C_SignInit", "C_Sign"),
    (_entry(ck.CKM_DSA_SHA256, "DSA_SHA256"), "C_VerifyInit", "C_Verify"),
    (_entry(ck.CKM_ML_DSA, "ML_DSA"), "C_VerifyInit", "C_Verify"),
    (_entry(ck.CKM_ML_DSA, "ML_DSA"), "C_VerifySignatureInit", "C_VerifySignature"),
    (_entry(ck.CKM_SHA256_HMAC, "SHA256_HMAC"), "C_VerifySignatureInit", "C_VerifySignature"),
    (_entry(ck.CKM_ML_DSA, "ML_DSA"), "C_MessageSignInit", "C_SignMessage"),
    (_entry(ck.CKM_ECDSA, "ECDSA"), "C_MessageVerifyInit", "C_VerifyMessage"),
    (_RSA, "C_SignRecoverInit", "C_SignRecover"),
    (_RSA, "C_VerifyRecoverInit", "C_VerifyRecover"),
    (_RSA, "C_EncryptInit", "C_Encrypt"),
    (_RSA, "C_DecryptInit", "C_Decrypt"),
    (_RSA, "C_WrapKey", ""),
    (_RSA, "C_UnwrapKey", ""),
    (_entry(ck.CKM_ECDH1_DERIVE, "ECDH1_DERIVE"), "C_DeriveKey", ""),
]
_ALL = pytest.mark.parametrize(
    ("entry", "function", "then"), _CASES, ids=[f"{c[0].mech_name}-{c[1]}" for c in _CASES]
)
_JUDGES = pytest.mark.parametrize(
    "judge", [refusals.refuses_another_type, refusals.refuses_without_permission]
)
type _Judge = Callable[[Any, MechEntry, str], None]


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _run(judge: _Judge, module: _Module, entry: MechEntry, function: str) -> None:
    try:
        judge(session(module), entry, function)
    finally:
        assert not module.objects  # no key is left


@_JUDGES
@_ALL
def test_a_module_that_looks_at_the_key_passes(
    judge: _Judge, entry: MechEntry, function: str, then: str
) -> None:
    _run(judge, _Module(), entry, function)
    assert classification.get_records() == []


@_JUDGES
@_ALL
def test_a_module_that_uses_the_key_fails(
    judge: _Judge, entry: MechEntry, function: str, then: str
) -> None:
    module = _Module("never")
    if judge is refusals.refuses_another_type and then in (
        "C_Verify",
        "C_VerifySignature",
        "C_VerifyMessage",
        "C_VerifyRecover",
        "C_Decrypt",
    ):
        # Nothing genuine exists for the other key, so the input is refused in the end.
        with pytest.raises(pytest.xfail.Exception, match=f"answered CKR_OK, and only {then}"):
            _run(judge, module, entry, function)
        return
    with pytest.raises(pytest.fail.Exception):
        _run(judge, module, entry, function)
    assert module.worked


@_JUDGES
@pytest.mark.parametrize(
    ("entry", "function", "then"), [case for case in _CASES if case[2]], ids=lambda v: str(v)[:20]
)
def test_a_late_refusal_is_told(judge: _Judge, entry: MechEntry, function: str, then: str) -> None:
    wanted = f"{function} answered CKR_OK, and only {then} refused, with CKR_FUNCTION_FAILED"
    with pytest.raises(pytest.xfail.Exception, match=wanted):
        _run(judge, _Module("late"), entry, function)
    (record,) = classification.get_records()
    # The start took the key. CKR_FUNCTION_FAILED is a right code of the function after it.
    assert (record.operation, record.actual_ckr) == (function, "CKR_OK")
    wrong_type = judge is refusals.refuses_another_type
    code = ck.CKR_KEY_TYPE_INCONSISTENT if wrong_type else ck.CKR_KEY_FUNCTION_NOT_PERMITTED
    assert record.expected_ckr == [ckr_name(int(code))]
    reference = f"PKCS#11 v3.2 · {function} · CKM_{entry.mech_name}"
    assert (record.reason, record.spec_ref) == ("nonspec_reject", reference)


def test_a_late_refusal_with_a_mechanism_of_the_draft_names_the_draft() -> None:
    entry = _entry(ck.CKM_ML_DSA_EXTERNAL_MU, "ML_DSA_EXTERNAL_MU")
    with pytest.raises(pytest.xfail.Exception, match="only C_Sign refused"):
        _run(refusals.refuses_another_type, _Module("late"), entry, "C_SignInit")
    (record,) = classification.get_records()
    assert record.spec_ref == "draft of PKCS#11 3.3 · C_SignInit · CKM_ML_DSA_EXTERNAL_MU"
    assert (record.operation, record.actual_ckr) == ("C_SignInit", "CKR_OK")


def test_an_undefined_code_of_the_late_call_is_its_own_fault() -> None:
    class Undefined(_Module):
        def C_Sign(self, *_given: Any) -> int:
            return 0x777

    with pytest.raises(pytest.fail.Exception):
        _run(refusals.refuses_another_type, Undefined("late"), _CASES[0][0], "C_SignInit")
    (record,) = classification.get_records()
    assert (record.operation, record.reason) == ("C_Sign", "self_contradiction")


@_JUDGES
@_ALL
def test_a_module_that_refuses_every_key_shows_nothing(
    judge: _Judge, entry: MechEntry, function: str, then: str
) -> None:
    with pytest.raises(pytest.xfail.Exception, match="with valid input was refused"):
        _run(judge, _Module("refuses all"), entry, function)


def test_an_output_longer_than_the_buffer_is_told() -> None:
    class Longer(_Module):
        def C_Sign(self, *given: Any) -> int:  # noqa: N802
            rv = self._make(*given)
            given[-1]._obj.value = 1 << 20
            return rv

    with pytest.raises(OutputLengthOverrunError):
        _run(
            refusals.refuses_another_type,
            Longer("never"),
            _entry(ck.CKM_EDDSA, "EDDSA"),
            "C_SignInit",
        )


@pytest.mark.parametrize("function", ["C_SignInit", "C_VerifyInit"])
def test_a_module_that_tries_each_new_pair_is_asked_all_the_same(function: str) -> None:
    """It cannot make a pair of which one half may not work. Then neither half may."""
    entry = _entry(ck.CKM_EDDSA, "EDDSA")
    correct, faulty = _Module(), _Module("never")
    correct.tries_new_pairs = faulty.tries_new_pairs = True
    _run(refusals.refuses_without_permission, correct, entry, function)
    assert classification.get_records() == []
    with pytest.raises(pytest.fail.Exception):
        _run(refusals.refuses_without_permission, faulty, entry, function)


@pytest.mark.parametrize("fault", ["", "late"])
def test_the_registry_tests_use_key_pairs(fault: str) -> None:
    """The tests themselves: a mechanism of a key pair is no reason for a skip."""
    rsa, rs = _RSA, session(_Module(fault))
    eddsa = _entry(ck.CKM_EDDSA, "EDDSA")
    wrong, denied = (
        test_mech_negative.TestWrongKeyType(),
        test_mech_negative.TestMissingPermission(),
    )
    message = test_mech_message.TestRegistryMessageWrongKeyType()
    may = test_mech_message.TestRegistryMessagePermission()
    recover = test_mech_sign_recover.TestRegistryRecoverKeys()
    runs: list[Callable[[], None]] = [
        lambda: wrong.test_registry_sign_wrong_key_type(rs, eddsa),
        lambda: wrong.test_registry_verify_wrong_key_type(rs, eddsa),
        lambda: wrong.test_registry_encrypt_wrong_key_type(rs, rsa),
        lambda: wrong.test_registry_decrypt_wrong_key_type(rs, rsa),
        lambda: denied.test_registry_sign_without_flag(rs, eddsa),
        lambda: denied.test_registry_verify_without_flag(rs, eddsa),
        lambda: denied.test_registry_encrypt_without_flag(rs, rsa),
        lambda: denied.test_registry_decrypt_without_flag(rs, rsa),
        lambda: message.test_registry_message_sign_wrong_key_type(rs, eddsa),
        lambda: message.test_registry_message_verify_wrong_key_type(rs, eddsa),
        lambda: may.test_registry_message_sign_without_flag(rs, eddsa),
        lambda: may.test_registry_message_verify_without_flag(rs, eddsa),
        lambda: recover.test_registry_sign_recover_wrong_key_type(rs, rsa),
        lambda: recover.test_registry_verify_recover_wrong_key_type(rs, rsa),
        lambda: recover.test_registry_sign_recover_without_flag(rs, rsa),
        lambda: recover.test_registry_verify_recover_without_flag(rs, rsa),
    ]
    for run in runs:
        if fault:
            with pytest.raises(pytest.xfail.Exception, match="answered CKR_OK, and only"):
                run()
        else:
            run()


# -- wrapped data that is not what the module made

_RSA_BLOCK = bytes(range(256))
_BLOBS = test_mech_negative.TestMalformedWrappedBlob()
_BLOB_TESTS = pytest.mark.parametrize(
    "test",
    [
        _BLOBS.test_registry_unwrap_rejects_empty_blob,
        _BLOBS.test_registry_unwrap_rejects_one_byte_blob,
        _BLOBS.test_registry_unwrap_rejects_truncated_blob,
    ],
    ids=["empty", "one byte", "truncated"],
)
_WRAPPING = pytest.mark.parametrize(
    "entry",
    [
        _RSA,
        _entry(ck.CKM_RSA_X_509, "RSA_X_509"),
        _entry(ck.CKM_RSA_PKCS_OAEP, "RSA_PKCS_OAEP"),
        _entry(ck.CKM_RSA_AES_KEY_WRAP, "RSA_AES_KEY_WRAP"),
        _entry(ck.CKM_ECDH_AES_KEY_WRAP, "ECDH_AES_KEY_WRAP"),
    ],
    ids=lambda entry: entry.mech_name,
)


class _Wraps(_Module):
    """``answer`` is what it says to data that it did not make."""

    answer = int(ck.CKR_WRAPPED_KEY_LEN_RANGE)

    def C_WrapKey(self, _sh: int, mechanism: Any, _wrapping: int, _key: int, *rest: Any) -> int:
        if self.fault == "does not wrap":
            return int(ck.CKR_FUNCTION_FAILED)
        rest[1]._obj.value = len(_RSA_BLOCK)
        if rest[0]:
            rest[0][: len(_RSA_BLOCK)] = _RSA_BLOCK
        return _OK

    def C_UnwrapKey(self, _sh: int, mechanism: Any, key: int, *rest: Any) -> int:
        if self.fault == "refuses all":
            return int(ck.CKR_FUNCTION_FAILED)
        if bytes(rest[0][: rest[1]]) != _RSA_BLOCK and self.answer != _OK:
            return self.answer
        return self._new(*rest[2:])


def _unwrap(test: Callable[[Any, MechEntry], None], module: _Module, entry: MechEntry) -> None:
    reset_well_formed_cache()
    try:
        test(session(module), entry)
    finally:
        assert not module.objects


@_BLOB_TESTS
@_WRAPPING
def test_data_of_another_length_is_refused(test: Any, entry: MechEntry) -> None:
    _unwrap(test, _Wraps(), entry)
    assert classification.get_records() == []


@_BLOB_TESTS
@_WRAPPING
def test_a_key_from_data_of_another_length_is_a_failure(test: Any, entry: MechEntry) -> None:
    module = _Wraps()
    module.answer = _OK
    with pytest.raises(pytest.fail.Exception):
        _unwrap(test, module, entry)
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("accepted_invalid", "C_UnwrapKey")
    assert record.mechanism == f"CKM_{entry.mech_name}"


@_BLOB_TESTS
def test_another_code_for_wrapped_data_is_a_deviation(test: Any) -> None:
    module = _Wraps()
    module.answer = int(ck.CKR_DEVICE_ERROR)
    with pytest.raises(pytest.xfail.Exception, match="CKR_DEVICE_ERROR"):
        _unwrap(test, module, _RSA)


@_BLOB_TESTS
@pytest.mark.parametrize("fault", ["refuses all", "does not wrap"])
def test_genuine_data_that_is_refused_is_a_deviation(test: Any, fault: str) -> None:
    with pytest.raises(pytest.xfail.Exception, match="valid input was .* CKR_FUNCTION_FAILED"):
        _unwrap(test, _Wraps(fault), _RSA)
    (record,) = classification.get_records()
    function = "C_WrapKey" if fault == "does not wrap" else "C_UnwrapKey"
    assert (record.reason, record.operation) == ("not_operational", function)


def test_a_module_that_has_no_c_wrapkey_shows_nothing() -> None:
    class Without(_Wraps):
        def C_WrapKey(self, *_args: Any) -> int:
            return int(ck.CKR_FUNCTION_NOT_SUPPORTED)

    with pytest.raises(pytest.skip.Exception, match="C_WrapKey is not supported"):
        _unwrap(_BLOBS.test_registry_unwrap_rejects_empty_blob, Without(), _RSA)
    assert classification.get_records() == []


# -- an HMAC takes a generic secret and its own key type, and no AES key

_HMAC = _entry(ck.CKM_SHA256_HMAC, "SHA256_HMAC")
_HMAC_TESTS = pytest.mark.parametrize(
    "test",
    [
        test_mech_negative.TestWrongKeyType().test_registry_sign_wrong_key_type,
        test_mech_negative.TestWrongKeyType().test_registry_verify_wrong_key_type,
        test_mech_message.TestRegistryMessageWrongKeyType().test_registry_message_sign_wrong_key_type,
        test_mech_message.TestRegistryMessageWrongKeyType().test_registry_message_verify_wrong_key_type,
    ],
    ids=["sign", "verify", "message sign", "message verify"],
)


@_HMAC_TESTS
def test_an_hmac_refuses_an_aes_key(test: Any) -> None:
    module = _Module()
    _unwrap(test, module, _HMAC)
    assert classification.get_records() == []


@_HMAC_TESTS
def test_an_hmac_with_an_aes_key_is_a_failure(test: Any) -> None:
    with pytest.raises(pytest.fail.Exception, match="wrong key type"):
        _unwrap(test, _Module("never"), _HMAC)
    assert classification.get_records()[-1].reason == "accepted_invalid"


@_HMAC_TESTS
def test_an_hmac_that_takes_no_key_is_a_deviation(test: Any) -> None:
    with pytest.raises(pytest.xfail.Exception, match="with valid input was refused"):
        _unwrap(test, _Module("refuses all"), _HMAC)
    (record,) = classification.get_records()
    assert record.reason == "not_operational"


def test_no_mechanism_with_a_generic_secret_gets_one_as_the_wrong_key() -> None:
    """The generator says that a generic secret is right, whatever type the registry names."""
    generic = int(ck.CKM_GENERIC_SECRET_KEY_GEN)
    for mechanism, config in MECHANISM_REGISTRY.items():
        if config.keygen_mech == generic and config.key_type is not None:
            entry = _entry(mechanism, hex(mechanism))
            assert wrong_secret_key_type(entry) == ck.CKK_AES, hex(mechanism)
