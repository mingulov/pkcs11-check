"""Which keys a process made and used, and how long its outputs were."""

from __future__ import annotations

import ctypes
import json
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import process_log
from pkcs11_check.raw import pack
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters

_AES, _EC = int(ck.CKM_AES_KEY_GEN), int(ck.CKM_EC_KEY_PAIR_GEN)
_CBC, _HMAC = int(ck.CKM_AES_CBC), int(ck.CKM_SHA256_HMAC)


@pytest.fixture()
def lines(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[], Any]]:
    """Ends the run, and returns the line of this process."""
    monkeypatch.delenv(process_log.FOLDER_ENV, raising=False)
    path = tmp_path / process_log.FILE_NAME
    process_log.start_run(path)

    def read() -> Any:
        process_log.finish_run()
        (line,) = path.read_text(encoding="utf-8").splitlines()
        return json.loads(line)

    yield read
    process_log.finish_run()


def _call(name: str, *args: Any, rv: int = 0, mechanism: int | None = None) -> None:
    assert process_log.run(name, lambda *_: rv, args, mechanism) == rv
    process_log.follow(name, args, rv)


def _template(*attributes: Any) -> tuple[Any, int]:
    template = pack.TemplateArg(*attributes)
    return template.ptr, template.count


def _handle(number: int) -> Any:
    return ctypes.byref(ck.CK_OBJECT_HANDLE(number))


def _make_aes(handle: int, size: int = 32, rv: int = 0) -> None:
    template = _template(pack.attr_ulong(ck.CKA_VALUE_LEN, size))
    _call("C_GenerateKey", 1, None, *template, _handle(handle), rv=rv, mechanism=_AES)


def _use(name: str, handle: int, rv: int = 0, mechanism: int = _CBC) -> None:
    _call(name, 1, None, handle, rv=rv, mechanism=mechanism)


def _output(name: str, length: int, rv: int = 0, buffer: object = b"room") -> None:
    _call(name, 1, b"data", 4, buffer, ctypes.byref(ck.CK_ULONG(length)), rv=rv)


def test_keys_are_counted_by_kind_with_what_they_were_used_for(
    lines: Callable[[], Any],
) -> None:
    for handle in (5, 6):
        _make_aes(handle)
    _make_aes(7, size=16)
    _make_aes(8, rv=int(ck.CKR_KEY_SIZE_RANGE))
    for handle in (5, 5, 5, 6):
        _use("C_EncryptInit", handle)
    _use("C_DecryptInit", 6)
    _use("C_DecryptInit", 6, rv=int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED))
    made = {"made_by": "C_GenerateKey", "mechanism": "0x00001080", "class": "secret"}
    assert lines()["keys"] == [
        {
            **made,
            "key_type": "0x0000001f",
            "bytes": 32,
            "made": 2,
            "used": {
                "C_EncryptInit": {"keys": 2, "calls": 4, "most_for_one_key": 3},
                "C_DecryptInit": {"keys": 1, "calls": 1, "most_for_one_key": 1},
            },
        },
        {**made, "key_type": "0x0000001f", "bytes": 16, "made": 1, "used": {}},
    ]


def test_a_pair_is_two_kinds_and_its_curve_has_its_name(lines: Callable[[], Any]) -> None:
    curve = encode_named_curve_parameters("secp256r1")
    public = _template(pack.attr_bytes(ck.CKA_EC_PARAMS, curve))
    private = _template(pack.attr_bool(ck.CKA_SIGN, True))
    pair = (*public, *private, _handle(5), _handle(6))
    _call("C_GenerateKeyPair", 1, None, *pair, mechanism=_EC)
    _use("C_SignInit", 6, mechanism=int(ck.CKM_ECDSA))
    first, second = lines()["keys"]
    for row in (first, second):
        assert (row["key_type"], row["curve"], row["made"]) == ("0x00000003", "secp256r1", 1)
    assert (first["class"], first["used"]) == ("public", {})
    assert second["class"] == "private" and list(second["used"]) == ["C_SignInit"]


@pytest.mark.parametrize(
    ("attributes", "expected"),
    [
        (
            (
                pack.attr_ulong(ck.CKA_CLASS, ck.CKO_SECRET_KEY),
                pack.attr_ulong(ck.CKA_KEY_TYPE, ck.CKK_GENERIC_SECRET),
                pack.attr_bytes(ck.CKA_VALUE, bytes(20)),
            ),
            {"class": "secret", "key_type": "0x00000010", "bytes": 20},
        ),
        (
            (
                pack.attr_ulong(ck.CKA_CLASS, ck.CKO_PUBLIC_KEY),
                pack.attr_ulong(ck.CKA_KEY_TYPE, ck.CKK_RSA),
                pack.attr_bytes(ck.CKA_MODULUS, bytes(256)),
                pack.attr_bytes(ck.CKA_PUBLIC_EXPONENT, b"\1\0\1"),
            ),
            {"class": "public", "key_type": "0x00000000", "bits": 2048},
        ),
        (
            (
                pack.attr_ulong(ck.CKA_CLASS, ck.CKO_PRIVATE_KEY),
                pack.attr_ulong(ck.CKA_KEY_TYPE, ck.CKK_ML_DSA),
                pack.attr_ulong(ck.CKA_PARAMETER_SET, 2),
                pack.attr_bytes(ck.CKA_VALUE, bytes(4032)),
            ),
            {"class": "private", "key_type": "0x0000004a", "parameter_set": 2},
        ),
        (
            (
                pack.attr_ulong(ck.CKA_CLASS, ck.CKO_PUBLIC_KEY),
                pack.attr_ulong(ck.CKA_KEY_TYPE, ck.CKK_EC),
                pack.attr_bytes(ck.CKA_EC_PARAMS, b"\x06\x03\x2a\x03\x04"),
            ),
            {"class": "public", "key_type": "0x00000003"},
        ),
    ],
    ids=["value", "modulus", "parameter-set", "unknown-curve"],
)
def test_the_size_comes_from_the_template(
    lines: Callable[[], Any], attributes: tuple[Any, ...], expected: dict[str, Any]
) -> None:
    _call("C_CreateObject", 1, *_template(*attributes), _handle(5))
    (row,) = lines()["keys"]
    assert row == {
        "made_by": "C_CreateObject",
        "mechanism": None,
        **expected,
        "made": 1,
        "used": {},
    }


def test_what_is_no_key_is_not_in_the_list(lines: Callable[[], Any]) -> None:
    data = _template(
        pack.attr_ulong(ck.CKA_CLASS, ck.CKO_DATA), pack.attr_bytes(ck.CKA_VALUE, b"x")
    )
    _call("C_CreateObject", 1, *data, _handle(5))
    assert lines()["keys"] == []


@pytest.mark.parametrize("how", ["other", "destroyed", "finalized"])
def test_a_key_that_nobody_saw_made_is_of_no_known_kind(lines: Callable[[], Any], how: str) -> None:
    _make_aes(5)
    if how == "destroyed":
        _call("C_DestroyObject", 1, 5)
    elif how == "finalized":
        _call("C_Finalize", None)
    _use("C_EncryptInit", 9 if how == "other" else 5)
    made, unknown = lines()["keys"]
    assert (made["made"], made["used"]) == (1, {})
    assert unknown == {
        "made_by": None,
        "mechanism": None,
        "class": None,
        "key_type": None,
        "made": 0,
        "used": {"C_EncryptInit": {"keys": 1, "calls": 1, "most_for_one_key": 1}},
    }


def test_a_handle_that_the_module_gives_again_is_another_key(lines: Callable[[], Any]) -> None:
    for _ in range(3):
        _make_aes(5)
        _use("C_EncryptInit", 5)
    (row,) = lines()["keys"]
    assert row["made"] == 3
    assert row["used"] == {"C_EncryptInit": {"keys": 3, "calls": 3, "most_for_one_key": 1}}


def test_a_template_with_a_wrong_address_is_not_read(lines: Callable[[], Any]) -> None:
    array, count = _template(pack.attr_ulong(ck.CKA_VALUE_LEN, 32))
    array[0].pValue = 0x10
    _call("C_GenerateKey", 1, None, array, count, _handle(5), mechanism=_AES)
    (row,) = lines()["keys"]
    assert row["key_type"] == "0x0000001f" and "bytes" not in row and row["made"] == 1


def test_the_lengths_of_outputs_are_counted_by_mechanism(lines: Callable[[], Any]) -> None:
    _use("C_SignInit", 5, mechanism=_HMAC)
    _output("C_Sign", 32, buffer=None)  # asks for the length
    _output("C_Sign", 32, rv=int(ck.CKR_BUFFER_TOO_SMALL))
    _output("C_Sign", 32)
    _use("C_EncryptInit", 5)
    for length in (16, 16, 48):
        _output("C_EncryptUpdate", length)
    _output("C_Decrypt", 7)
    assert lines()["output_lengths"] == [
        {"function": "C_Sign", "mechanism": f"0x{_HMAC:08x}", "lengths": {"32": 1}},
        {
            "function": "C_EncryptUpdate",
            "mechanism": f"0x{_CBC:08x}",
            "lengths": {"16": 2, "48": 1},
        },
        {"function": "C_Decrypt", "mechanism": None, "lengths": {"7": 1}},
    ]


def test_a_call_that_does_two_things_gives_the_output_of_the_cipher(
    lines: Callable[[], Any],
) -> None:
    _use("C_EncryptInit", 5)
    _use("C_SignInit", 5, mechanism=_HMAC)
    _output("C_SignEncryptUpdate", 16)
    (row,) = lines()["output_lengths"]
    assert (row["mechanism"], row["lengths"]) == (f"0x{_CBC:08x}", {"16": 1})


def test_a_call_that_names_its_mechanism_has_it_with_its_length(lines: Callable[[], Any]) -> None:
    length = ctypes.byref(ck.CK_ULONG(40))
    _call("C_WrapKey", 1, None, 5, 6, b"room", length, mechanism=int(ck.CKM_AES_KEY_WRAP))
    line = lines()
    (row,) = line["output_lengths"]
    assert row["mechanism"] == f"0x{int(ck.CKM_AES_KEY_WRAP):08x}" and row["lengths"] == {"40": 1}
    (key,) = line["keys"]
    assert key["used"] == {"C_WrapKey": {"keys": 2, "calls": 2, "most_for_one_key": 1}}


def test_what_has_no_place_in_the_file_is_counted(lines: Callable[[], Any]) -> None:
    rows = len(process_log._Page().lengths)
    for length in range(rows + 3):
        _output("C_Encrypt", length)
    line = lines()
    assert sum(len(row["lengths"]) for row in line["output_lengths"]) == rows
    assert line["not_listed"] == 3


def test_a_program_that_makes_very_many_keys_does_not_grow(
    lines: Callable[[], Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(process_log, "_MOST_HANDLES", 3)
    for handle in range(10):
        _make_aes(handle)
    record = process_log._record
    assert record is not None and len(record._keys) == 3
    _use("C_EncryptInit", 9)
    _use("C_EncryptInit", 1)
    known, unknown = lines()["keys"]
    assert known["made"] == 10 and known["used"]["C_EncryptInit"]["keys"] == 1
    assert unknown["used"]["C_EncryptInit"]["keys"] == 1


def test_the_line_has_no_handle_and_no_value(lines: Callable[[], Any]) -> None:
    secret = bytes(range(1, 33))
    attributes = (
        pack.attr_ulong(ck.CKA_CLASS, ck.CKO_SECRET_KEY),
        pack.attr_ulong(ck.CKA_KEY_TYPE, ck.CKK_AES),
        pack.attr_bytes(ck.CKA_LABEL, b"my-own-label"),
        pack.attr_bytes(ck.CKA_VALUE, secret),
    )
    _call("C_CreateObject", 1, *_template(*attributes), _handle(987654321))
    folder = os.environ[process_log.FOLDER_ENV]
    (file,) = Path(folder).iterdir()
    raw = file.read_bytes()
    assert secret not in raw and b"my-own-label" not in raw
    assert (987654321).to_bytes(8, "little") not in raw
    text = json.dumps(lines())
    assert "987654321" not in text and "my-own-label" not in text
