"""Flags of the message functions that are missing: they are told, and do not stop the tests."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_bytes, mech_simple
from pkcs11_check.testcases import _message_operation as message_operation
from pkcs11_check.testcases import test_message_flags as flags
from tests.test_message_misuse_checks import TEXT, Cipher, _cipher_case, _entry, _session
from tests.test_unnamed_refusals import outcome


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    message_operation._ended.clear()
    yield
    C.clear()
    message_operation._ended.clear()


ONE, MANY = int(ck.CKF_MESSAGE_ENCRYPT), int(ck.CKF_MULTI_MESSAGE)


@pytest.mark.parametrize(
    ("told", "parts", "missing"),
    [
        (ONE | MANY, True, []),
        (ONE, False, []),
        (ONE, True, ["CKF_MULTI_MESSAGE"]),
        (0, False, ["CKF_MESSAGE_ENCRYPT"]),
        (0, True, ["CKF_MESSAGE_ENCRYPT", "CKF_MULTI_MESSAGE"]),
    ],
)
def test_a_flag_that_is_missing_is_told(
    monkeypatch: pytest.MonkeyPatch, told: int, parts: bool, missing: list[str]
) -> None:
    module = Cipher()
    module.parts = parts
    rs = _session(module)
    entry = _entry("AES_CBC", told | int(ck.CKF_ENCRYPT))
    monkeypatch.setattr(
        flags,
        "_ensure_mechanism_catalog",
        lambda _config: SimpleNamespace(all_entries=lambda: [entry]),
    )
    monkeypatch.setattr(flags, "make_mech_param_or_skip", lambda _entry: mech_bytes(1, bytes(16)))
    monkeypatch.setattr(flags, "message_case", lambda *_args: nullcontext(_cipher_case(rs, module)))
    request: Any = SimpleNamespace(config=None)
    ended = outcome(lambda: flags.test_works_without_its_flag(rs, request, flags.DIRECTIONS[0]))
    assert ended == ("xfail" if missing else "pass")
    records = C.get_records()
    assert [record.label.split()[0] for record in records] == missing
    assert all(record.reason == "undeclared_capability" for record in records)
    assert all(record.detail == {"mechanisms": ["CKM_AES_CBC"]} for record in records)


def test_a_mechanism_that_the_functions_refuse_gets_no_key(monkeypatch: pytest.MonkeyPatch) -> None:
    module = Cipher()
    monkeypatch.setattr(
        module, "C_MessageEncryptInit", lambda *_args: int(ck.CKR_MECHANISM_INVALID), raising=False
    )
    monkeypatch.setattr(flags, "make_mech_param_or_skip", lambda _entry: None)
    entry = _entry("AES_CBC", int(ck.CKF_ENCRYPT))
    lacking = flags._without_flags(_session(module), [entry], flags.DIRECTIONS[0])
    assert not any(lacking.values())


@pytest.mark.parametrize("parts", [True, False])
def test_the_tests_in_parts_ask_the_module_if_the_flag_is_missing(parts: bool) -> None:
    module = Cipher()
    module.parts = parts
    packed = mech_bytes(ck.CKM_AES_CBC, TEXT)
    given = ctypes.create_string_buffer(TEXT, 16), 16
    silent, telling = _session(module, lacks=(MANY,)), _session(None)
    works = message_operation.messages_in_parts_work
    assert works(silent, packed, 7, "Encrypt", *given) is parts
    assert module.iv is None, "the operation has to end"
    assert works(telling, mech_simple(ck.CKM_AES_ECB), 7, "Encrypt")
    if not parts:
        with pytest.raises(pytest.skip.Exception, match="CKF_MULTI_MESSAGE"):
            message_operation.require_messages_in_parts(silent, packed, 7, "Encrypt", *given)
