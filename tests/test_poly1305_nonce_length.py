"""Many modules count the length of a ChaCha20-Poly1305 nonce in bytes, the standard in bits."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import recipes, red_zones
from pkcs11_check.raw.nonce_units import settle_the_unit
from pkcs11_check.raw.pack_mechanisms import (
    mech_chacha20_poly1305,
    mech_chacha20_poly1305_message,
    mech_salsa20_poly1305,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_SALSA20_CHACHA20_POLY1305_PARAMS,
    CKM_CHACHA20_POLY1305,
    CKM_SALSA20_POLY1305,
    CKR_ARGUMENTS_BAD,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases import test_cipher_known_answers as known
from tests.test_unnamed_refusals import outcome


@pytest.fixture(autouse=True)
def _nothing_of_others() -> None:
    clear_notes()
    classification.clear()


class _Module:
    """Takes a nonce of 12 bytes and its length in one unit, and gives the plaintext back.

    ``in_bytes`` is its answer to the length 12, if that is another one.
    """

    def __init__(
        self,
        unit: int,
        refusal: int = int(CKR_MECHANISM_PARAM_INVALID),
        in_bytes: int | None = None,
    ) -> None:
        self.unit, self.refusal, self.in_bytes, self.asked = unit, refusal, in_bytes, []

    def _init(self, _session: int, mechanism: Any, _key: int) -> int:
        params = ctypes.cast(
            mechanism._obj.pParameter, ctypes.POINTER(CK_SALSA20_CHACHA20_POLY1305_PARAMS)
        ).contents
        self.asked.append(int(params.ulNonceLen))
        if params.ulNonceLen == 12 and self.in_bytes is not None:
            return self.in_bytes
        return int(CKR_OK) if params.ulNonceLen == 12 * self.unit else self.refusal

    C_EncryptInit = C_DecryptInit = _init

    def _whole(self, _session: int, data: Any, size: int, out: Any, length: Any) -> int:
        if out is not None:
            ctypes.memmove(out, data, size)
        length._obj.value = size
        return int(CKR_OK)

    C_Encrypt = C_Decrypt = C_EncryptUpdate = C_DecryptUpdate = _whole

    def _final(self, _session: int, _out: Any, length: Any) -> int:
        length._obj.value = 0
        return int(CKR_OK)

    C_EncryptFinal = C_DecryptFinal = _final

    C_SessionCancel = staticmethod(lambda *_: int(CKR_OK))


def _parameter(size: int = 12) -> Any:
    return mech_chacha20_poly1305(CKM_CHACHA20_POLY1305, bytes(size), aad=b"more")


@pytest.mark.parametrize(
    ("recipe", "data"),
    [
        (recipes.encrypt_single, b"text"),
        (recipes.decrypt_single, b"text"),
        (recipes.encrypt_multipart, [b"te", b"xt"]),
        (recipes.decrypt_multipart, [b"te", b"xt"]),
    ],
    ids=lambda each: getattr(each, "__name__", ""),
)
@pytest.mark.parametrize(
    "refusal", [CKR_MECHANISM_PARAM_INVALID, CKR_DATA_LEN_RANGE, CKR_ARGUMENTS_BAD], ids=str
)
def test_a_module_that_counts_bytes_gets_bytes(recipe: Any, data: Any, refusal: int) -> None:
    module, parameter = _Module(1, int(refusal)), _parameter()
    result = recipe(module, 1, 2, CKM_CHACHA20_POLY1305, data, mech_param=parameter)
    assert (result, module.asked) == (b"text", [96, 12])
    assert parameter.params.ulNonceLen == 96  # the caller's own structure stays as it was
    (record,) = classification.get_records()
    assert (record.reason, record.outcome, record.operation) == (
        "honest_deviation",
        "xfail",
        "C_DecryptInit" if "decrypt" in recipe.__name__ else "C_EncryptInit",
    )
    assert "in bytes" in str(record.summary)
    recipe(module, 1, 2, CKM_CHACHA20_POLY1305, data, mech_param=parameter)
    assert module.asked == [96, 12, 12]  # known by now
    assert len(classification.get_records()) == 1  # said once in each test
    classification.clear()
    recipe(module, 1, 2, CKM_CHACHA20_POLY1305, data, mech_param=parameter)
    assert len(classification.get_records()) == 1  # and in each test


def test_a_module_that_counts_bits_is_asked_once() -> None:
    module = _Module(8)
    recipes.encrypt_single(module, 1, 2, CKM_CHACHA20_POLY1305, b"text", mech_param=_parameter())
    assert module.asked == [96]
    assert not get_notes() and not classification.get_records()


@pytest.mark.parametrize(
    ("unit", "size", "refusal", "asked"),
    [
        (5, 12, CKR_MECHANISM_PARAM_INVALID, [96, 12]),  # neither: the first answer counts
        (1, 12, CKR_DEVICE_ERROR, [96]),  # not about the parameter
        (1, 13, CKR_MECHANISM_PARAM_INVALID, [104]),  # no nonce of this cipher has 13 bytes
    ],
)
def test_other_refusals_stay(unit: int, size: int, refusal: int, asked: list[int]) -> None:
    module = _Module(unit, int(refusal))
    with pytest.raises(CkrAssertionError) as refused:
        recipes.encrypt_single(
            module, 1, 2, CKM_CHACHA20_POLY1305, b"text", mech_param=_parameter(size)
        )
    assert (refused.value.rv, module.asked) == (int(refusal), asked)
    assert not get_notes() and not classification.get_records()


@pytest.mark.parametrize("answer", [CKR_DEVICE_ERROR, 0x7777], ids=str)
def test_an_answer_beyond_the_length_counts(answer: int, monkeypatch: pytest.MonkeyPatch) -> None:
    """The refused 96 may not hide what the module does with the length that it wants."""
    module = _Module(5, in_bytes=int(answer))
    with pytest.raises(CkrAssertionError) as refused:
        recipes.encrypt_single(
            module, 1, 2, CKM_CHACHA20_POLY1305, b"text", mech_param=_parameter()
        )
    assert refused.value.rv == int(answer)
    assert not get_notes() and not classification.get_records()

    monkeypatch.setattr(known, "_import_key", lambda *_: 5)
    monkeypatch.setattr(known, "destroy_quietly", lambda *_: None)
    with pytest.raises((AssertionError, pytest.xfail.Exception), match=f"{answer:08x}|DEVICE"):
        known.test_length_of_the_nonce_counts_bits(SimpleNamespace(raw=module, sh=1))


def test_a_wrong_nonce_goes_out_in_the_unit_of_the_module() -> None:
    """In bits the module refuses 104 as it refuses 96, which says nothing about 13 bytes."""
    module = _Module(1)
    recipes.encrypt_single(module, 1, 2, CKM_CHACHA20_POLY1305, b"text", mech_param=_parameter())
    with pytest.raises(CkrAssertionError):
        recipes.encrypt_single(
            module, 1, 2, CKM_CHACHA20_POLY1305, b"text", mech_param=_parameter(13)
        )
    assert module.asked == [96, 12, 13]


@pytest.mark.parametrize("pack", [mech_chacha20_poly1305, mech_salsa20_poly1305])
@pytest.mark.parametrize("length", [96, 12, 192, 24])
def test_the_watched_copy_has_the_whole_nonce(pack: Any, length: int) -> None:
    mechanism = CKM_CHACHA20_POLY1305 if pack is mech_chacha20_poly1305 else CKM_SALSA20_POLY1305
    size = length // 8 if length > 24 else length
    params = pack(mechanism, bytes(size), b"aad").params
    params.ulNonceLen = length
    layout = red_zones._layout(type(params))
    assert [each[1:] for each in red_zones._sized_pointers(layout, bytes(params))] == [
        (size, "pNonce"),
        (3, "pAAD"),
    ]


@pytest.mark.parametrize("size", [12, 13, 32, 64])
def test_the_watched_copy_of_a_wrong_nonce(size: int) -> None:
    """A module that copies a nonce of 32 bytes before it looks at the length does no harm."""
    layout = red_zones._layout(CK_SALSA20_CHACHA20_POLY1305_PARAMS)
    watched: list[int] = []

    class Module(_Module):
        def _init(self, session: int, mechanism: Any, key: int) -> int:
            data = ctypes.string_at(mechanism._obj.pParameter, mechanism._obj.ulParameterLen)
            watched.append(next(red_zones._sized_pointers(layout, data))[1])
            return super()._init(session, mechanism, key)

        C_EncryptInit = _init

    module = Module(1)
    recipes.encrypt_single(module, 1, 2, CKM_CHACHA20_POLY1305, b"text", mech_param=_parameter())
    if size != 12:
        with pytest.raises(CkrAssertionError):
            recipes.encrypt_single(
                module, 1, 2, CKM_CHACHA20_POLY1305, b"text", mech_param=_parameter(size)
            )
    assert (watched[-1], module.asked[-1]) == (size, size)


@pytest.mark.parametrize("refusal", [CKR_DATA_LEN_RANGE, CKR_ARGUMENTS_BAD], ids=str)
def test_a_module_that_refuses_both_units(refusal: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(known, "_import_key", lambda *_: 5)
    monkeypatch.setattr(known, "destroy_quietly", lambda *_: None)
    session = SimpleNamespace(raw=_Module(5, int(refusal)), sh=1)
    assert outcome(lambda: known.test_length_of_the_nonce_counts_bits(session)) == "xfail"


@pytest.mark.parametrize(
    ("unit", "kind", "reason", "text"),
    [
        (8, "pass", None, ""),
        (1, "xfail", "honest_deviation", "takes the length of the nonce in bytes (12)"),
        (5, "xfail", "not_operational", "is refused: CKR_MECHANISM_PARAM_INVALID"),
    ],
)
def test_one_test_reports_the_unit(
    unit: int, kind: str, reason: str | None, text: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(known, "_import_key", lambda *_: 5)
    monkeypatch.setattr(known, "destroy_quietly", lambda *_: None)
    session = SimpleNamespace(raw=_Module(unit), sh=1)
    assert outcome(lambda: known.test_length_of_the_nonce_counts_bits(session)) == kind
    records = classification.get_records()
    assert [each.reason for each in records] == ([] if reason is None else [reason])
    assert all(text in str(each.summary) for each in records)


@pytest.mark.parametrize(
    ("takes", "refusal", "left", "noted"),
    [
        (96, CKR_MECHANISM_PARAM_INVALID, 96, False),
        (12, CKR_MECHANISM_PARAM_INVALID, 12, True),
        (12, CKR_DATA_LEN_RANGE, 12, True),
        (0, CKR_MECHANISM_PARAM_INVALID, 96, False),
        (12, CKR_GENERAL_ERROR, 96, False),  # says nothing about the length
    ],
)
def test_the_unit_for_a_message(takes: int, refusal: int, left: int, noted: bool) -> None:
    parameter = mech_chacha20_poly1305_message(CKM_CHACHA20_POLY1305, bytes(12))

    def send() -> int:
        return int(CKR_OK if int(parameter.params.ulNonceLen) == takes else refusal)

    settle_the_unit(parameter, "C_EncryptMessage", send)
    assert parameter.params.ulNonceLen == left
    assert [each.operation for each in classification.get_records()] == ["C_EncryptMessage"] * noted
