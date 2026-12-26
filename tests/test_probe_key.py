"""The raw probes send one fault at a time, so they reach the check behind the key lookup."""

from __future__ import annotations

import contextlib
import inspect
import io
import sys
from collections.abc import Callable, Iterator
from ctypes import c_ulong, sizeof
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases._probes import (
    api_boundary,
    ckr_raw_args_bad,
    ckr_raw_state,
    ckr_v30_raw,
    ckr_v32_raw,
    ffi_null_pointer,
    tls12,
)
from pkcs11_check.testcases.ckr import test_ckr_derive as derive
from pkcs11_check.testcases.ckr import test_ckr_raw_args_bad as args
from pkcs11_check.testcases.ckr import test_ckr_raw_state as state
from pkcs11_check.testcases.ckr import test_ckr_v30_raw as v30
from pkcs11_check.testcases.ckr import test_ckr_v32_raw as v32
from pkcs11_check.testcases.security import test_api_boundary as boundary
from pkcs11_check.testcases.security import test_ffi_null_pointer as pointer
from tests._scripted_objects import through_the_call_layer

UNDEFINED = 0x1234
#: Where a function has its keys, and where the template of a new key.
KEYS = {"C_WrapKeyAuthenticated": (2, 3), "C_WrapKey": (2, 3), "C_SetAttributeValue": (1,)}
TEMPLATES = {"C_EncapsulateKey": 3, "C_DecapsulateKey": 3, "C_DeriveKey": 3, "C_UnwrapKey": 5}


def _bad_handle(function: str) -> int:
    changes = function == "C_SetAttributeValue"
    return int(ck.CKR_OBJECT_HANDLE_INVALID if changes else ck.CKR_KEY_HANDLE_INVALID)


class KeyFirst:
    """A module that looks at the key, then at the template, and only then at the rest."""

    interface_version = "3.2"

    def __init__(self, answer: int, keys: int = ck.CKR_OK) -> None:
        self._answer, self._keys = int(answer), int(keys)
        self._made: set[int] = set()
        self._funcs = dict.fromkeys(("C_MessageEncryptInit", "C_VerifySignatureInit"))
        self.reached: list[tuple[str, tuple[Any, ...]]] = []
        self.asked: list[str] = []

    def _make(self, *handles: Any) -> int:
        if self._keys == ck.CKR_OK:
            for handle in handles:
                handle._obj.value = 40 + len(self._made)
                self._made.add(handle._obj.value)
        return self._keys

    def C_GenerateKey(self, *args: Any) -> int:  # noqa: N802 - the name of the function
        self.asked.append("C_GenerateKey")
        return self._make(args[4])

    def C_GenerateKeyPair(self, *args: Any) -> int:  # noqa: N802 - the name of the function
        self.asked.append("C_GenerateKeyPair")
        return self._make(args[6], args[7])

    def C_DestroyObject(self, *_args: Any) -> int:  # noqa: N802 - the name of the function
        return int(ck.CKR_OK)

    def available_function_names(self) -> set[str]:
        return {"C_DecapsulateKey"}

    def __getattr__(self, name: str) -> Callable[..., int]:
        if not name.startswith("C_"):
            raise AttributeError(name)

        def call(*args: Any) -> int:
            if any(args[each] not in self._made for each in KEYS.get(name, (2,))):
                return _bad_handle(name)
            at = TEMPLATES.get(name)
            if at is not None:
                told = {int(args[at][each].type) for each in range(args[at + 1])}
                if not {int(ck.CKA_CLASS), int(ck.CKA_KEY_TYPE)} <= told:
                    return int(ck.CKR_TEMPLATE_INCOMPLETE)
            self.reached.append((name, args))
            return self._answer

        return call


WRONG, BAD = int(ck.CKR_MECHANISM_INVALID), int(ck.CKR_ARGUMENTS_BAD)
#: The file of the probe, the test, its arguments and the right answer.
PROBES = [
    (ckr_v30_raw, v30.TestMessageEncryptErrors.test_mechanism_invalid, {}, WRONG),
    (ckr_v30_raw, v30.TestMessageDecryptErrors.test_mechanism_invalid, {}, WRONG),
    (ckr_v30_raw, v30.TestMessageSignErrors.test_mechanism_invalid, {}, WRONG),
    (ckr_v30_raw, v30.TestMessageVerifyErrors.test_mechanism_invalid, {}, WRONG),
    (ckr_v32_raw, v32.TestVerifySignatureErrors.test_mechanism_invalid, {}, WRONG),
    (ckr_v32_raw, v32.TestEncapsulateKeyErrors.test_encapsulate_wrong_mechanism, {}, WRONG),
    (ckr_v32_raw, v32.TestEncapsulateKeyErrors.test_encapsulate_null_pointers, {}, BAD),
    (ckr_v32_raw, v32.TestDecapsulateKeyErrors.test_decapsulate_wrong_mechanism, {}, WRONG),
    (ckr_v32_raw, v32.TestDecapsulateKeyErrors.test_decapsulate_null_pointers, {}, BAD),
    (ckr_v32_raw, v32.TestWrapKeyAuthenticatedErrors.test_wrap_auth_wrong_mechanism, {}, WRONG),
    (ckr_raw_args_bad, args.TestArgsBadNullPointers.test_encrypt_init_null_mechanism, {}, BAD),
    (ckr_raw_args_bad, args.TestArgsBadNullPointers.test_decrypt_init_null_mechanism, {}, BAD),
    (ckr_raw_args_bad, args.TestArgsBadNullPointers.test_sign_init_null_mechanism, {}, BAD),
    (ckr_raw_args_bad, args.TestArgsBadNullPointers.test_verify_init_null_mechanism, {}, BAD),
    (ckr_raw_args_bad, args.TestArgsBadNullPointers.test_wrap_key_null_mechanism, {}, BAD),
    (ckr_raw_args_bad, args.TestArgsBadNullPointers.test_derive_key_null_mechanism, {}, BAD),
    *(
        (
            api_boundary,
            boundary.TestNullMechanismInit.test_null_mechanism_init,
            {"func_name": function},
            BAD,
        )
        for function in ("C_EncryptInit", "C_DecryptInit", "C_SignInit", "C_VerifyInit")
    ),
    (
        api_boundary,
        boundary.TestNullTemplateNonzeroCount.test_null_template_nonzero_count,
        {"func_name": "C_SetAttributeValue"},
        BAD,
    ),
    (ffi_null_pointer, pointer.TestNullKemApi.test_decapsulate_key_null_ciphertext, {}, BAD),
]
every_probe = pytest.mark.parametrize(
    ("module", "test", "given", "right"),
    PROBES,
    ids=["-".join([each[1].__qualname__, *each[2].values()]) for each in PROBES],
)


def _may_accept(test: Any) -> bool:
    """The start of an operation with a NULL mechanism ends another one: CKR_OK is right too."""
    return "init_null_mechanism" in test.__name__ or "null_mechanism_init" in test.__name__


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    clear_notes()
    yield
    C.clear()
    clear_notes()


@pytest.fixture
def verdict(monkeypatch: pytest.MonkeyPatch) -> Callable[..., str]:
    """Run a test whose probe process is a call here, with ``raw`` as the module."""

    def run(module: Any, test: Any, given: dict[str, Any], raw: KeyFirst) -> str:
        def probe(_name: str, params: dict[str, Any], **_given: Any) -> SimpleNamespace:
            ctx = SimpleNamespace(raw=raw, sh=1, slot_id=None, block_cipher="AES_ECB")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                (module._main if hasattr(module, "_main") else module._run)(ctx, params)
            return SimpleNamespace(returncode=0, stdout=out.getvalue(), stderr="")

        parent = sys.modules[test.__module__]
        monkeypatch.setattr(parent, "run_probe", probe)
        for step in ("block_cipher_or_skip", "_preflight_aes_key", "pin_from_config"):
            monkeypatch.setattr(parent, step, lambda *_a, **_k: None, raising=False)
        config = SimpleNamespace(module="module", slot=0, interface="auto")
        fixtures = {"p11_config": config, "p11_raw_session": None}
        wanted = inspect.signature(test).parameters
        try:
            test(None, **{k: v for k, v in fixtures.items() if k in wanted}, **given)
        except pytest.xfail.Exception:  # before the failure, which is its base class
            return "xfail"
        except (pytest.fail.Exception, CkrAssertionError):
            return "fail"
        return "pass"

    return run


@every_probe
def test_what_is_behind_the_key_is_reached(
    verdict: Any, module: Any, test: Any, given: Any, right: int
) -> None:
    """A module that accepts the fault does so behind the key lookup, and that is a failure."""
    raw = KeyFirst(ck.CKR_OK)
    assert verdict(module, test, given, raw) == ("pass" if _may_accept(test) else "fail")
    assert raw.reached
    assert _may_accept(test) or C.get_records()[-1].reason == "accepted_invalid"


@every_probe
def test_the_right_answer_passes_with_one_key(
    verdict: Any, module: Any, test: Any, given: Any, right: int
) -> None:
    raw = KeyFirst(right)
    assert verdict(module, test, given, raw) == "pass"
    assert len(raw.asked) == 1 and get_notes() == []


@every_probe
def test_a_good_key_is_not_an_invalid_handle(
    verdict: Any, module: Any, test: Any, given: Any, right: int
) -> None:
    raw = KeyFirst(_bad_handle(given.get("func_name", "")))
    assert verdict(module, test, given, raw) == "xfail"


@every_probe
def test_without_a_key_the_code_for_the_handle_fits(
    verdict: Any, module: Any, test: Any, given: Any, right: int
) -> None:
    """The token may not offer the key. The report says that the test had none."""
    raw = KeyFirst(ck.CKR_OK, keys=ck.CKR_MECHANISM_INVALID)
    assert verdict(module, test, given, raw) == "pass"
    assert raw.reached == []
    (told,) = get_notes()
    assert raw.asked[0] in told.description and "CKR_MECHANISM_INVALID" in told.description


@every_probe
@pytest.mark.parametrize("code", [int(ck.CKR_GENERAL_ERROR), UNDEFINED])
def test_a_fault_while_the_key_is_made_is_reported(
    verdict: Any, module: Any, test: Any, given: Any, right: int, code: int
) -> None:
    raw = KeyFirst(right, keys=code)
    # The two families judge a defined error of a call before the test in their own way.
    ckr = "testcases.ckr." in test.__module__
    expected = "xfail" if ckr and code != UNDEFINED else "fail"
    assert verdict(module, test, given, raw) == expected
    assert raw.reached == []
    assert not ckr or C.get_records()[-1].operation == raw.asked[0]


def _nulls(raw: KeyFirst) -> list[tuple[str, list[int]]]:
    return [
        (name, [n for n, each in enumerate(args) if each is None]) for name, args in raw.reached
    ]


@pytest.mark.parametrize(
    ("test", "function", "nulls"),
    [
        (v32.TestEncapsulateKeyErrors.test_encapsulate_null_pointers, "C_EncapsulateKey", [1, 6]),
        (
            v32.TestDecapsulateKeyErrors.test_decapsulate_null_pointers,
            "C_DecapsulateKey",
            [1, 7, 5],
        ),
    ],
)
def test_the_null_pointer_is_the_only_fault(
    verdict: Any, test: Any, function: str, nulls: list[int]
) -> None:
    raw = KeyFirst(ck.CKR_ARGUMENTS_BAD)
    assert verdict(ckr_v32_raw, test, {}, raw) == "pass"
    assert _nulls(raw) == [(function, [each]) for each in nulls]
    sent = [args[1]._obj.mechanism for _name, args in raw.reached if args[1] is not None]
    assert set(sent) == {ck.CKM_ML_KEM}


def test_only_a_missing_mechanism_may_be_an_invalid_one(verdict: Any) -> None:
    """The other NULL pointers come with a good mechanism, so that code is wrong for them."""
    raw = KeyFirst(ck.CKR_MECHANISM_INVALID)
    test = v32.TestEncapsulateKeyErrors.test_encapsulate_null_pointers
    assert verdict(ckr_v32_raw, test, {}, raw) == "xfail"
    assert [each.operation for each in C.get_records()] == ["C_EncapsulateKey.pulCiphertextLen"]


@pytest.mark.parametrize("test", [each[1] for each in PROBES if each[0] is ckr_raw_args_bad])
def test_a_null_mechanism_is_judged_alike_for_every_function(verdict: Any, test: Any) -> None:
    raw = KeyFirst(ck.CKR_MECHANISM_PARAM_INVALID)
    assert verdict(ckr_raw_args_bad, test, {}, raw) == "pass"


def test_null_data_is_unwrapped_with_a_complete_template(verdict: Any) -> None:
    raw = KeyFirst(ck.CKR_OK)
    test = pointer.TestNullWrapUnwrap.test_unwrap_key_null_wrapped_data
    assert verdict(ffi_null_pointer, test, {}, raw) == "fail"
    ((function, args),) = raw.reached
    assert (function, args[3], args[4]) == ("C_UnwrapKey", None, 32)


def test_a_null_ciphertext_comes_with_a_mechanism_for_it(verdict: Any) -> None:
    raw = KeyFirst(ck.CKR_ARGUMENTS_BAD)
    test = pointer.TestNullKemApi.test_decapsulate_key_null_ciphertext
    assert verdict(ffi_null_pointer, test, {}, raw) == "pass"
    ((_function, args),) = raw.reached
    assert (args[1]._obj.mechanism, args[5], args[6]) == (ck.CKM_ML_KEM, None, 1088)


def test_a_bad_object_handle_comes_with_a_change_that_is_allowed(verdict: Any) -> None:
    """CKA_LABEL is the one attribute of every object that may be changed."""
    sent: list[int] = []

    class Raw(KeyFirst):
        def C_SetAttributeValue(self, *args: Any) -> int:  # noqa: N802 - the name of the function
            sent.append(int(args[2][0].type))
            return int(ck.CKR_OBJECT_HANDLE_INVALID)

    test = boundary.TestObjectHandleBoundary.test_object_handle_boundary
    given = {"func_name": "C_SetAttributeValue", "handle": 0}
    assert verdict(api_boundary, test, given, Raw(ck.CKR_OK)) == "pass"
    assert sent == [ck.CKA_LABEL]


class Signs(KeyFirst):
    """Starts a signature with the mechanisms ``offered``, and answers ``again`` for a second."""

    def __init__(self, offered: set[int], again: int) -> None:
        super().__init__(ck.CKR_OK)
        self.offered, self.again, self.started = offered, int(again), list[int]()

    def C_SignInit(self, _sh: int, mechanism: Any, key: int) -> int:  # noqa: N802 - the name
        assert key
        if self.started:
            return self.again
        if mechanism._obj.mechanism not in self.offered:
            return int(ck.CKR_MECHANISM_INVALID)
        self.started.append(int(mechanism._obj.mechanism))
        return int(ck.CKR_OK)


@pytest.mark.parametrize("offered", [ck.CKM_AES_CMAC, ck.CKM_SHA256_HMAC])
@pytest.mark.parametrize(
    ("again", "expected"),
    [(ck.CKR_OPERATION_ACTIVE, "pass"), (ck.CKR_OK, "xfail"), (UNDEFINED, "fail")],
)
def test_a_second_signature_is_started_beside_a_first_one(
    verdict: Any, offered: int, again: int, expected: str
) -> None:
    """The first start needs a mechanism that signs, or there is no second one to judge."""
    raw = Signs({int(offered)}, again)
    test = state.TestOperationActive.test_double_sign_init
    assert verdict(ckr_raw_state, test, {}, raw) == expected
    assert raw.started == [offered]


class SignsWithAnImportedKey(Signs):
    """Has HMAC but no CKM_GENERIC_SECRET_KEY_GEN, and takes only keys of ``key_type``."""

    def __init__(self, key_type: int, refusal: int = ck.CKR_MECHANISM_INVALID) -> None:
        super().__init__({int(ck.CKM_SHA256_HMAC)}, ck.CKR_OPERATION_ACTIVE)
        self.key_type, self.refusal = int(key_type), int(refusal)

    def C_GenerateKey(self, sh: int, mechanism: Any, *rest: Any) -> int:  # noqa: N802
        if mechanism._obj.mechanism == ck.CKM_GENERIC_SECRET_KEY_GEN:
            return self.refusal
        return int(super().C_GenerateKey(sh, mechanism, *rest))

    def C_CreateObject(self, _sh: int, template: Any, count: int, new: Any) -> int:  # noqa: N802
        given = {template[at].type: template[at] for at in range(count)}
        asked = c_ulong.from_address(given[ck.CKA_KEY_TYPE].pValue).value
        return int(self._make(new) if asked == self.key_type else ck.CKR_ATTRIBUTE_VALUE_INVALID)


def _start_two_signatures(raw: Signs) -> None:
    ctx = SimpleNamespace(raw=through_the_call_layer(raw), sh=1, slot_id=0)
    ckr_raw_state._run(ctx, {"probe": "double_sign_init"})  # type: ignore[arg-type]


@pytest.mark.parametrize("key_type", [ck.CKK_GENERIC_SECRET, ck.CKK_SHA256_HMAC])
def test_a_second_signature_needs_no_generated_key(
    capsys: pytest.CaptureFixture[str], key_type: int
) -> None:
    raw = SignsWithAnImportedKey(key_type)
    _start_two_signatures(raw)
    assert raw.started == [ck.CKM_SHA256_HMAC]
    assert f"CKR:0x{int(ck.CKR_OPERATION_ACTIVE):08x}" in capsys.readouterr().out


@pytest.mark.parametrize("refusal", [ck.CKR_DEVICE_ERROR, UNDEFINED])
def test_a_fault_of_the_generation_is_not_replaced_by_an_import(refusal: int) -> None:
    raw = SignsWithAnImportedKey(ck.CKK_GENERIC_SECRET, refusal)
    with pytest.raises(CkrAssertionError) as fault:
        _start_two_signatures(raw)
    assert fault.value.rv == refusal and not raw.started


def test_a_signature_that_does_not_start_is_not_a_pass() -> None:
    ctx = SimpleNamespace(raw=Signs(set(), ck.CKR_OK), sh=1, slot_id=0)
    with pytest.raises(CkrAssertionError) as refused:
        ckr_raw_state._run(ctx, {"probe": "double_sign_init"})  # type: ignore[arg-type]
    assert refused.value.rv == ck.CKR_MECHANISM_INVALID


def _is_complete(template: Any, count: int) -> bool:
    return {ck.CKA_CLASS, ck.CKA_KEY_TYPE, ck.CKA_VALUE_LEN} <= {
        template[at].type for at in range(count)
    }


class Derives:
    """Looks at the key last: at the template and the parameter before, with a code for each."""

    def __init__(self, parameter: type[Any] | None, answer: int) -> None:
        self.size = sizeof(parameter) if parameter else 0
        self.answer = int(answer)

    def C_CreateObject(self, _sh: int, _template: Any, _count: int, new: Any) -> int:  # noqa: N802
        new._obj.value = 7
        return int(ck.CKR_OK)

    def C_DestroyObject(self, *_args: Any) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_SignInit(self, _sh: int, mechanism: Any, _key: int) -> int:  # noqa: N802
        if mechanism._obj.ulParameterLen != self.size:
            return int(ck.CKR_MECHANISM_PARAM_INVALID)
        return self.answer

    def C_DeriveKey(  # noqa: N802
        self, sh: int, mechanism: Any, key: int, template: Any, count: int, _new: Any
    ) -> int:
        if not count or not _is_complete(template, count):
            return int(ck.CKR_TEMPLATE_INCOMPLETE)
        return self.C_SignInit(sh, mechanism, key)


@pytest.mark.parametrize(
    ("test", "parameter", "answer"),
    [
        ("test_mechanism_invalid", None, ck.CKR_MECHANISM_INVALID),
        ("test_key_type_inconsistent", ck.CK_ECDH1_DERIVE_PARAMS, ck.CKR_KEY_TYPE_INCONSISTENT),
    ],
)
def test_a_derivation_has_one_fault(
    monkeypatch: pytest.MonkeyPatch, test: str, parameter: type[Any] | None, answer: int
) -> None:
    """A module that looks at the key type or the mechanism last has nothing else to refuse."""
    monkeypatch.setattr(derive, "gen_rsa_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(derive, "gen_aes_key_or_xfail", lambda *_a, **_k: 1)
    session = SimpleNamespace(
        raw=Derives(parameter, answer), sh=1, has_mechanism=lambda _name: True
    )
    getattr(derive.TestDeriveKeyErrors(), test)(session, False)


@pytest.mark.parametrize(
    ("probe", "parameter"),
    [
        ("derive_without_derive_attr", ck.CK_TLS12_MASTER_KEY_DERIVE_PARAMS),
        ("sign_without_sign_attr", ck.CK_TLS_MAC_PARAMS),
    ],
)
def test_a_module_that_ignores_what_a_tls_key_may_do_is_noticed(
    capsys: pytest.CaptureFixture[str], probe: str, parameter: type[Any]
) -> None:
    """With a bad parameter such a module refused the request, which looked right."""
    ctx = SimpleNamespace(raw=Derives(parameter, ck.CKR_OK), sh=1)
    tls12._run(ctx, {"probe": probe})  # type: ignore[arg-type]
    assert capsys.readouterr().out.splitlines() == ["CKR:0x00000000"]
