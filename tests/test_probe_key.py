"""The raw probes send one fault at a time, so they reach the check behind the key lookup."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases._probes import ckr_raw_args_bad, ckr_v30_raw, ckr_v32_raw
from pkcs11_check.testcases.ckr import test_ckr_raw_args_bad, test_ckr_v30_raw, test_ckr_v32_raw

UNDEFINED = 0x1234
#: Where a function has its keys, and where the template of a new key.
KEYS = {"C_WrapKeyAuthenticated": (2, 3), "C_WrapKey": (2, 3)}
TEMPLATES = {"C_EncapsulateKey": 3, "C_DecapsulateKey": 3, "C_DeriveKey": 3}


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

    def __getattr__(self, name: str) -> Callable[..., int]:
        if not name.startswith("C_"):
            raise AttributeError(name)

        def call(*args: Any) -> int:
            if any(args[each] not in self._made for each in KEYS.get(name, (2,))):
                return int(ck.CKR_KEY_HANDLE_INVALID)
            at = TEMPLATES.get(name)
            if at is not None:
                told = {int(args[at][each].type) for each in range(args[at + 1])}
                if not {int(ck.CKA_CLASS), int(ck.CKA_KEY_TYPE)} <= told:
                    return int(ck.CKR_TEMPLATE_INCOMPLETE)
            self.reached.append((name, args))
            return self._answer

        return call


def _v30(out: str, func: str) -> None:
    test_ckr_v30_raw._check(0, out, "", func)


def _v32(out: str, func: str) -> None:
    test_ckr_v32_raw._check(0, out, "", func)


def _args(out: str, func: str) -> None:
    test_ckr_raw_args_bad._assert_ok(0, out, "", func)


WRONG, BAD = int(ck.CKR_MECHANISM_INVALID), int(ck.CKR_ARGUMENTS_BAD)
#: The probe, its parent, what the parent calls it, and the right answer to its fault.
PROBES = [
    (ckr_v30_raw, "message_encrypt_mech_invalid", _v30, "C_MessageEncryptInit", WRONG),
    (ckr_v30_raw, "message_decrypt_mech_invalid", _v30, "C_MessageDecryptInit", WRONG),
    (ckr_v30_raw, "message_sign_mech_invalid", _v30, "C_MessageSignInit", WRONG),
    (ckr_v30_raw, "message_verify_mech_invalid", _v30, "C_MessageVerifyInit", WRONG),
    (ckr_v32_raw, "verify_signature_mech_invalid", _v32, "C_VerifySignatureInit", WRONG),
    (ckr_v32_raw, "encapsulate_wrong_mechanism", _v32, "C_EncapsulateKey", WRONG),
    (ckr_v32_raw, "encapsulate_null_pointers", _v32, "C_EncapsulateKey_NULLs", BAD),
    (ckr_v32_raw, "decapsulate_wrong_mechanism", _v32, "C_DecapsulateKey", WRONG),
    (ckr_v32_raw, "decapsulate_null_pointers", _v32, "C_DecapsulateKey_NULLs", BAD),
    (ckr_v32_raw, "wrap_auth_wrong_mechanism", _v32, "C_WrapKeyAuthenticated", WRONG),
    (ckr_raw_args_bad, "encrypt_init", _args, "C_EncryptInit(NULL mech)", BAD),
    (ckr_raw_args_bad, "decrypt_init", _args, "C_DecryptInit(NULL mech)", BAD),
    (ckr_raw_args_bad, "sign_init", _args, "C_SignInit(NULL mech)", BAD),
    (ckr_raw_args_bad, "verify_init", _args, "C_VerifyInit(NULL mech)", BAD),
    (ckr_raw_args_bad, "wrap_key", _args, "C_WrapKey(NULL mech)", BAD),
    (ckr_raw_args_bad, "derive_key", _args, "C_DeriveKey(NULL mech)", BAD),
]
#: The start of an operation with a NULL mechanism ends another one, so CKR_OK is right as well.
ENDS = {"encrypt_init", "decrypt_init", "sign_init", "verify_init"}
every_probe = pytest.mark.parametrize(
    ("module", "probe", "parent", "name", "right"), PROBES, ids=[each[1] for each in PROBES]
)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    clear_notes()
    yield
    C.clear()
    clear_notes()


@pytest.fixture
def verdict(capsys: pytest.CaptureFixture[str]) -> Callable[..., str]:
    def run(module: Any, probe: str, parent: Any, name: str, raw: KeyFirst) -> str:
        module._run(SimpleNamespace(raw=raw, sh=1, slot_id=None), {"probe": probe})
        out = capsys.readouterr().out
        try:
            parent(out, name)
        except pytest.xfail.Exception:  # before the failure, which is its base class
            return "xfail"
        except pytest.fail.Exception:
            return "fail"
        return "pass"

    return run


@every_probe
def test_what_is_behind_the_key_is_reached(
    verdict: Any, module: Any, probe: str, parent: Any, name: str, right: int
) -> None:
    """A module that accepts the fault does so behind the key lookup, and that is a failure."""
    raw = KeyFirst(ck.CKR_OK)
    assert verdict(module, probe, parent, name, raw) == ("pass" if probe in ENDS else "fail")
    assert raw.reached
    assert probe in ENDS or C.get_records()[-1].reason == "accepted_invalid"


@every_probe
def test_the_right_answer_passes_with_one_key(
    verdict: Any, module: Any, probe: str, parent: Any, name: str, right: int
) -> None:
    raw = KeyFirst(right)
    assert verdict(module, probe, parent, name, raw) == "pass"
    assert len(raw.asked) == 1 and get_notes() == []


@every_probe
def test_a_good_key_is_not_an_invalid_handle(
    verdict: Any, module: Any, probe: str, parent: Any, name: str, right: int
) -> None:
    raw = KeyFirst(ck.CKR_KEY_HANDLE_INVALID)
    assert verdict(module, probe, parent, name, raw) == "xfail"


@every_probe
def test_without_a_key_the_code_for_the_handle_fits(
    verdict: Any, module: Any, probe: str, parent: Any, name: str, right: int
) -> None:
    """The token may not offer the key. The report says that the test had none."""
    raw = KeyFirst(ck.CKR_OK, keys=ck.CKR_MECHANISM_INVALID)
    assert verdict(module, probe, parent, name, raw) == "pass"
    assert raw.reached == []
    (told,) = get_notes()
    assert raw.asked[0] in told.description and "CKR_MECHANISM_INVALID" in told.description


@every_probe
@pytest.mark.parametrize(
    ("code", "outcome"), [(int(ck.CKR_GENERAL_ERROR), "xfail"), (UNDEFINED, "fail")]
)
def test_a_fault_while_the_key_is_made_is_reported(
    verdict: Any,
    module: Any,
    probe: str,
    parent: Any,
    name: str,
    right: int,
    code: int,
    outcome: str,
) -> None:
    raw = KeyFirst(right, keys=code)
    assert verdict(module, probe, parent, name, raw) == outcome
    assert raw.reached == [] and C.get_records()[-1].operation == raw.asked[0]


def _nulls(raw: KeyFirst) -> list[tuple[str, list[int]]]:
    return [
        (name, [n for n, each in enumerate(args) if each is None]) for name, args in raw.reached
    ]


@pytest.mark.parametrize(
    ("probe", "nulls"),
    [
        ("encapsulate_null_pointers", [("C_EncapsulateKey", [1]), ("C_EncapsulateKey", [6])]),
        (
            "decapsulate_null_pointers",
            [("C_DecapsulateKey", [1]), ("C_DecapsulateKey", [7]), ("C_DecapsulateKey", [5])],
        ),
    ],
)
def test_the_null_pointer_is_the_only_fault(verdict: Any, probe: str, nulls: Any) -> None:
    raw = KeyFirst(ck.CKR_ARGUMENTS_BAD)
    assert verdict(ckr_v32_raw, probe, _v32, f"{nulls[0][0]}_NULLs", raw) == "pass"
    assert _nulls(raw) == nulls
    sent = [args[1]._obj.mechanism for _name, args in raw.reached if args[1] is not None]
    assert set(sent) == {ck.CKM_ML_KEM}


def test_only_a_missing_mechanism_may_be_an_invalid_one(verdict: Any) -> None:
    """The other NULL pointers come with a good mechanism, so that code is wrong for them."""
    raw = KeyFirst(ck.CKR_MECHANISM_INVALID)
    checked = (ckr_v32_raw, "encapsulate_null_pointers", _v32, "C_EncapsulateKey_NULLs")
    assert verdict(*checked, raw) == "xfail"
    assert [each.operation for each in C.get_records()] == ["C_EncapsulateKey.pulCiphertextLen"]


@pytest.mark.parametrize(
    ("probe", "name"), [(each[1], each[3]) for each in PROBES if each[0] is ckr_raw_args_bad]
)
def test_a_null_mechanism_is_judged_alike_for_every_function(
    verdict: Any, probe: str, name: str
) -> None:
    raw = KeyFirst(ck.CKR_MECHANISM_PARAM_INVALID)
    assert verdict(ckr_raw_args_bad, probe, _args, name, raw) == "pass"
