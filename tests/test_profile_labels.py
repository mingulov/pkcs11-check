"""A module that keeps no object without a label is measured with labelled ones."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.characterization.choices import module_choices
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import create_object, gen_aes_key, gen_rsa_keypair
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_KEY = {
    ck.CKA_CLASS: ck.CKO_SECRET_KEY,
    ck.CKA_KEY_TYPE: ck.CKK_AES,
    ck.CKA_VALUE: bytes(16),
    ck.CKA_TOKEN: False,
    ck.CKA_PRIVATE: False,
}
_USAGE = {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False}


class _Module:
    """Refuses each template without a label with ``without``, and the others with ``with_one``."""

    def __init__(self, without: int, with_one: int = ck.CKR_OK) -> None:
        self.answers = {False: int(without), True: int(with_one)}
        self.asked: list[list[dict[int, bytes]]] = []

    def _answer(self, *templates: tuple[Any, int], out: tuple[Any, ...]) -> int:
        read = []
        for pointer, count in templates:
            entries = ctypes.cast(pointer, ctypes.POINTER(ck.CK_ATTRIBUTE))
            items = [entries[index] for index in range(count)]
            read.append({x.type: ctypes.string_at(x.pValue, x.ulValueLen) for x in items})
        self.asked.append(read)
        for number, handle in enumerate(out):
            ctypes.cast(handle, ctypes.POINTER(ctypes.c_ulong))[0] = 77 + number
        return self.answers[all(int(ck.CKA_LABEL) in each for each in read)]

    def C_CreateObject(self, _sh: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        return self._answer((template, count), out=(out,))

    def C_GenerateKey(self, _sh: int, _m: Any, template: Any, count: int, out: Any) -> int:  # noqa: N802
        return self._answer((template, count), out=(out,))

    def C_GenerateKeyPair(  # noqa: N802
        self, _sh: int, _m: Any, public: Any, n: int, private: Any, m: int, a: Any, b: Any
    ) -> int:
        return self._answer((public, n), (private, m), out=(a, b))

    def C_DestroyObject(self, _sh: int, _handle: int) -> int:  # noqa: N802
        return int(ck.CKR_OK)


def _case(module: _Module) -> tuple[OwnedObjects, CryptoObservation, list[Any]]:
    guard = SessionObjectGuard(module, session=3, slot=0)  # type: ignore[arg-type]
    values: list[Any] = []
    observation = CryptoObservation(
        "C_Encrypt",
        ck.CKM_AES_ECB,
        {"key_bits": 128, "key_usage": "encrypt", "key_encoding": "aes"},
        "example",
        lambda _name, value: values.append(value),
    )
    return OwnedObjects(SimpleNamespace(raw=guard, sh=3)), observation, values  # type: ignore[arg-type]


def _made(objects: OwnedObjects, how: str) -> Any:
    raw, sh = objects.session.raw, objects.session.sh
    if how == "import":
        return objects.add(lambda: create_object(raw, sh, _KEY))
    if how == "key":
        return objects.add(lambda: gen_aes_key(raw, sh, 128, _USAGE))
    return objects.add_pair(
        lambda: gen_rsa_keypair(raw, sh, 2048, public_attrs=_USAGE, private_attrs=_USAGE)
    )


_NAME = "Objects without a label"


@pytest.mark.parametrize("how", ["import", "key", "pair"])
def test_the_case_goes_on_with_a_label_and_says_so(how: str) -> None:
    module = _Module(ck.CKR_ARGUMENTS_BAD)
    objects, observation, values = _case(module)
    assert _made(objects, how) == ((77, 78) if how == "pair" else 77)
    observation.complete(comparison="match")
    objects.close()
    [usual, labelled] = module.asked
    for before, after in zip(usual, labelled, strict=True):
        assert {**after, int(ck.CKA_LABEL): None} == {**before, int(ck.CKA_LABEL): None}
        assert after[int(ck.CKA_TOKEN)] == b"\0"
    [measured] = values
    assert measured["context"]["unlabelled_ckr"] == ck.CKR_ARGUMENTS_BAD
    assert valid_observation(measured)
    choices = module_choices({"attempts": [{"observations": values}]})
    assert choices[_NAME] == "refused with CKR_ARGUMENTS_BAD, taken with a label"


@pytest.mark.parametrize(
    ("code", "calls"),
    [(ck.CKR_ARGUMENTS_BAD, 2), (ck.CKR_TEMPLATE_INCOMPLETE, 2), (ck.CKR_TEMPLATE_INCONSISTENT, 1)],
)
def test_the_first_refusal_counts_if_a_label_does_not_help(code: int, calls: int) -> None:
    module = _Module(code, ck.CKR_TEMPLATE_INCONSISTENT)
    objects, observation, values = _case(module)
    with pytest.raises(pytest.skip.Exception):
        observation.import_handle(objects, lambda: create_object(objects.session.raw, 3, _KEY))
    objects.close()
    [refused] = values
    assert (refused["ckr"], len(module.asked)) == (code, calls)
    assert "unlabelled_ckr" not in refused["context"]


def test_the_usual_template_stays_and_the_next_case_starts_without_the_fact() -> None:
    module = _Module(ck.CKR_OK)
    objects, observation, values = _case(module)
    _made(objects, "import")
    observation.complete(comparison="match")
    objects.close()
    assert len(module.asked) == 1 and "unlabelled_ckr" not in values[0]["context"]
    choices = module_choices({"attempts": [{"observations": values}]})
    assert choices[_NAME] == "taken"


def test_a_label_of_the_case_stays() -> None:
    module = _Module(ck.CKR_OK, ck.CKR_ARGUMENTS_BAD)
    objects, _, _ = _case(module)
    with pytest.raises(AssertionError):
        objects.add(lambda: create_object(objects.session.raw, 3, {**_KEY, ck.CKA_LABEL: b"mine"}))
    assert len(module.asked) == 1


def test_a_device_error_of_the_second_call_is_not_lost() -> None:
    module = _Module(ck.CKR_ARGUMENTS_BAD, ck.CKR_DEVICE_ERROR)
    objects, _, _ = _case(module)
    with pytest.raises(AssertionError, match="CKR_DEVICE_ERROR"):
        _made(objects, "import")
