"""A module that takes test keys only in a read/write session is measured in one."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw.recipes import create_object, gen_aes_key
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_ENCRYPT,
    CKA_KEY_TYPE,
    CKA_PRIVATE,
    CKA_TOKEN,
    CKA_VALUE,
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKK_AES,
    CKM_AES_ECB,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_OK,
    CKR_SESSION_READ_ONLY,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

READ_ONLY, READ_WRITE = 3, 4


class _Module:
    """Refuses new objects in a read-only session, and maybe also in the other one."""

    def __init__(self, *, in_read_write: int = CKR_OK, opens: int = CKR_OK) -> None:
        self.in_read_write, self.opens = in_read_write, opens
        self.calls: list[tuple[str, int]] = []

    def C_OpenSession(self, _slot: int, flags: int, _app: Any, _notify: Any, out: Any) -> int:  # noqa: N802
        self.calls.append(("open", flags))
        if self.opens == CKR_OK:
            ctypes.cast(out, ctypes.POINTER(ctypes.c_ulong))[0] = READ_WRITE
        return int(self.opens)

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        self.calls.append(("close", session))
        return int(CKR_OK)

    def C_CreateObject(self, session: int, _template: Any, _count: int, out: Any) -> int:  # noqa: N802
        self.calls.append(("create", session))
        if session == READ_ONLY:
            return int(CKR_SESSION_READ_ONLY)
        if self.in_read_write == CKR_OK:
            ctypes.cast(out, ctypes.POINTER(ctypes.c_ulong))[0] = 77
        return int(self.in_read_write)

    def C_DestroyObject(self, session: int, _handle: int) -> int:  # noqa: N802
        self.calls.append(("destroy", session))
        return int(CKR_OK)


def _import(module: _Module) -> tuple[OwnedObjects, CryptoObservation, list[Any]]:
    guard = SessionObjectGuard(module, session=READ_ONLY, slot=0)  # type: ignore[arg-type]
    objects = OwnedObjects(SimpleNamespace(raw=guard, sh=READ_ONLY))  # type: ignore[arg-type]
    values: list[Any] = []
    observation = CryptoObservation(
        "C_Encrypt",
        CKM_AES_ECB,
        {"key_bits": 128, "key_usage": "encrypt", "key_encoding": "aes"},
        "example",
        lambda _name, value: values.append(value),
    )
    return objects, observation, values


def _create(objects: OwnedObjects) -> int:
    template = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_AES,
        CKA_VALUE: bytes(16),
        CKA_TOKEN: False,
        CKA_PRIVATE: False,
        CKA_ENCRYPT: True,
    }
    return create_object(objects.session.raw, objects.session.sh, template)


def test_the_case_goes_on_in_a_read_write_session_and_says_so() -> None:
    module = _Module()
    objects, observation, values = _import(module)
    assert observation.import_handle(objects, lambda: _create(objects)) == 77
    observation.complete(comparison="match")
    objects.close()
    [measured] = values
    assert measured["context"]["observed_rw"] is True
    assert valid_observation(measured)
    assert module.calls == [
        ("create", READ_ONLY),
        ("open", CKF_SERIAL_SESSION | CKF_RW_SESSION),
        ("create", READ_WRITE),
        ("destroy", READ_WRITE),
        ("close", READ_WRITE),
    ]


@pytest.mark.parametrize(
    ("module", "creations"),
    [
        (_Module(in_read_write=CKR_SESSION_READ_ONLY), 2),
        (_Module(in_read_write=CKR_ATTRIBUTE_VALUE_INVALID), 2),
        (_Module(opens=CKR_SESSION_READ_ONLY), 1),
    ],
)
def test_a_second_refusal_ends_the_case(module: _Module, creations: int) -> None:
    objects, observation, values = _import(module)
    with pytest.raises(pytest.skip.Exception):
        observation.import_handle(objects, lambda: _create(objects))
    objects.close()
    assert [name for name, _ in module.calls].count("create") == creations
    [refused] = values
    assert refused["operation"] == "C_CreateObject"
    assert refused["context"].get("observed_rw", False) == (creations == 2)


def test_generated_keys_too() -> None:
    class Generator(_Module):
        def C_GenerateKey(  # noqa: N802
            self, session: int, _mech: Any, _template: Any, _count: int, out: Any
        ) -> int:
            return self.C_CreateObject(session, None, 0, out)

    module = Generator()
    objects, observation, values = _import(module)
    template = {CKA_TOKEN: False, CKA_PRIVATE: False, CKA_ENCRYPT: True}
    raw, session = objects.session.raw, objects.session.sh
    assert objects.add(lambda: gen_aes_key(raw, session, 128, template)) == 77
    observation.complete(comparison="match")
    objects.close()
    assert values[0]["context"]["observed_rw"] is True
    assert module.calls[-1] == ("close", READ_WRITE)


def test_the_next_case_starts_without_the_fact() -> None:
    _, observation, values = _import(_Module())
    observation.complete(comparison="match")
    assert "observed_rw" not in values[0]["context"]


def test_other_refusals_do_not_open_another_session() -> None:
    class Strict(_Module):
        def C_CreateObject(self, session: int, *_: Any) -> int:  # noqa: N802
            self.calls.append(("create", session))
            return int(CKR_ATTRIBUTE_VALUE_INVALID)

    module = Strict()
    objects, observation, _ = _import(module)
    with pytest.raises(pytest.skip.Exception):
        observation.import_handle(objects, lambda: _create(objects))
    objects.close()
    assert module.calls == [("create", READ_ONLY)]
