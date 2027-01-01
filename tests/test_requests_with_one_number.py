"""A parameter that is a single number, and one that `C_WrapKey` gets inside another one."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.raw import known_state, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import (
    PackedMechanism,
    may_name_an_object,
    mech_rsa_aes_key_wrap,
    mech_ulong,
)
from tests.test_requests_with_another_parameter import KEY, _ask
from tests.test_run_memory import _accepted_before, _another_process, _raw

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
