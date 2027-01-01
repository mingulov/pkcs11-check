"""A parameter that is a single number, and one that `C_WrapKey` gets inside another one."""

from __future__ import annotations

import ctypes
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.raw import known_state, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import (
    _HANDLE_FIELD,
    PackedMechanism,
    has_data,
    may_name_an_object,
    mech_bytes,
    mech_rsa_aes_key_wrap,
    mech_simple,
    mech_ulong,
)
from tests.test_requests_with_another_parameter import KEY, _ask
from tests.test_run_memory import _accepted_before, _another_process, _init, _raw

_FILES = pytest.mark.parametrize("another_file", [False, True], ids=["one-file", "two-files"])
_CODES = pytest.mark.parametrize(
    "code", [ck.CKR_MECHANISM_PARAM_INVALID, ck.CKR_ARGUMENTS_BAD], ids=rv.ckr_name
)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    yield
    _another_process(None)


@_CODES
@_FILES
def test_another_bit_to_start_at_is_another_request(
    tmp_path: Path, another_file: bool, code: int
) -> None:
    _another_process(tmp_path)
    first = mech_ulong(ck.CKM_EXTRACT_KEY_FROM_KEY, 0)
    assert _ask("C_DeriveKey", ck.CKR_OK, first) is None
    if another_file:
        _another_process(tmp_path)
    other = mech_ulong(ck.CKM_EXTRACT_KEY_FROM_KEY, 300)
    assert not _accepted_before(tmp_path, _ask("C_DeriveKey", code, other))
    same = mech_ulong(ck.CKM_EXTRACT_KEY_FROM_KEY, 0)
    assert _accepted_before(tmp_path, _ask("C_DeriveKey", code, same))


@_FILES
def test_the_handle_of_another_key_is_the_same_request(tmp_path: Path, another_file: bool) -> None:
    """A handle says nothing about the key, and each process has others."""
    _another_process(tmp_path)
    one = mech_ulong(ck.CKM_CONCATENATE_BASE_AND_KEY, 9)
    assert _ask("C_DeriveKey", ck.CKR_OK, one) is None
    if another_file:
        _another_process(tmp_path)
    other = mech_ulong(ck.CKM_CONCATENATE_BASE_AND_KEY, 11)
    assert _accepted_before(tmp_path, _ask("C_DeriveKey", ck.CKR_FUNCTION_FAILED, other))


def test_a_handle_that_is_the_whole_parameter_names_an_object() -> None:
    """A module that calls a handle invalid may mean this one, and not the base key."""
    assert may_name_an_object(mech_ulong(ck.CKM_CONCATENATE_BASE_AND_KEY, 9).ck)
    assert not may_name_an_object(mech_ulong(ck.CKM_CONCATENATE_BASE_AND_KEY, 0).ck)
    assert not may_name_an_object(mech_ulong(ck.CKM_EXTRACT_KEY_FROM_KEY, 9).ck)


def test_no_handle_is_another_request_than_a_handle() -> None:
    none, one = (mech_ulong(ck.CKM_CONCATENATE_BASE_AND_KEY, each) for each in (0, 9))
    assert none.choices() != one.choices()


def test_a_wrong_address_or_length_is_not_read() -> None:
    """A test may give both on purpose."""
    mech = mech_ulong(ck.CKM_CONCATENATE_BASE_AND_KEY, 9)
    mech.ck.pParameter, mech.ck.ulParameterLen = 8, 1 << 30  # fits in 32 bits
    assert may_name_an_object(mech.ck)


def _wrap(code: int, mech: PackedMechanism) -> Any:
    """Wrap key 8 with key 7; return the error of a refusal."""
    known_state.key_facts[7] = known_state.key_facts[8] = KEY
    out, size = (ctypes.c_ubyte * 512)(), ck.CK_ULONG(512)
    arguments = (1, mech.byref(), 7, 8, out, ctypes.byref(size))
    kind = int(mech.ck.mechanism)
    result = _raw()._invoke("C_WrapKey", lambda *_a: int(code), arguments, kind, None, False)
    try:
        rv.expect_rv(result, ck.CKR_OK)
    except rv.CkrAssertionError as exc:
        return exc
    return None


@_CODES
@_FILES
def test_another_hash_to_wrap_with_is_another_request(
    tmp_path: Path, another_file: bool, code: int
) -> None:
    _another_process(tmp_path)
    assert _wrap(ck.CKR_OK, mech_rsa_aes_key_wrap(256, "sha1")) is None
    if another_file:
        _another_process(tmp_path)
    other = _wrap(code, mech_rsa_aes_key_wrap(256, "sha256"))
    assert not _accepted_before(tmp_path, other)
    same = _wrap(code, mech_rsa_aes_key_wrap(256, "sha1"))
    assert _accepted_before(tmp_path, same)


@pytest.mark.parametrize(
    "code",
    [
        ck.CKR_KEY_NOT_WRAPPABLE,
        ck.CKR_WRAPPING_KEY_SIZE_RANGE,
        ck.CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
    ],
    ids=rv.ckr_name,
)
@pytest.mark.parametrize(
    "make",
    [lambda: mech_simple(ck.CKM_AES_KEY_WRAP), lambda: mech_rsa_aes_key_wrap(256, "sha1")],
    ids=["no-parameter", "parameter"],
)
def test_a_reason_about_the_key_contradicts_the_same_request(
    tmp_path: Path, make: Any, code: int
) -> None:
    """Such a code says why. That is no excuse if the module did just this before."""
    _another_process(tmp_path)
    assert _wrap(ck.CKR_OK, make()) is None
    assert _accepted_before(tmp_path, _wrap(code, make()))


@pytest.mark.parametrize(
    ("mechanism", "size"), [(ck.CKM_DES3_CBC, 8), (ck.CKM_AES_CBC, 16)], ids=["des3", "aes"]
)
def test_another_iv_is_the_same_request_for_every_size(
    tmp_path: Path, mechanism: int, size: int
) -> None:
    """An IV of 8 bytes is as large as a number, and is data all the same."""
    one, other = (mech_bytes(mechanism, bytes([each]) * size) for each in (0, 1))
    assert one.choices() == other.choices()
    assert has_data(one.ck)
    _another_process(tmp_path)
    assert _init(ck.CKR_OK, one, KEY, "C_EncryptInit") is None
    refused = _init(ck.CKR_KEY_SIZE_RANGE, other, KEY, "C_EncryptInit")
    assert _accepted_before(tmp_path, refused)


def test_every_handle_in_a_parameter_is_known_as_one() -> None:
    """CK_OBJECT_HANDLE and CK_ULONG are the same type for ctypes, so only the name tells."""
    source = Path(ck.__file__).read_text(encoding="utf-8")
    fields = re.findall(r'\("(\w+)", (CK_\w+)\)', source)
    handles = {name for name, kind in fields if kind == "CK_OBJECT_HANDLE"}
    assert len(handles) > 20
    assert {name for name in handles if not _HANDLE_FIELD.match(name)} == set()
    assert {name for name, kind in fields if kind == "CK_ULONG" and _HANDLE_FIELD.match(name)} == (
        set()
    )
