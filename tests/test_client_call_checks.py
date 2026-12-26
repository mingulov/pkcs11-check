"""The checks of test_client_calls.py find a wrong module and leave a correct one alone."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.ciphers.modes import CBC, CTR, ECB

from pkcs11_check import classification, compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_client_calls as tcc
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import get_config
from tests._fake_token import decode_template

KEY = bytes(range(32))
OK = int(ck.CKR_OK)
CIPHERS = {"AES_CBC_PAD": ck.CKM_AES_CBC_PAD, "AES_CBC": ck.CKM_AES_CBC, "AES_CTR": ck.CKM_AES_CTR}


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> None:
    classification.clear()
    compliance.clear_notes()
    monkeypatch.setattr(tcc, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(tcc, "request_session_reopen", lambda: None)


def outcome(test: Any, *args: Any) -> str:
    try:
        test(*args)
    except pytest.xfail.Exception:
        return "xfail"
    except (pytest.fail.Exception, CkrAssertionError):
        return "fail"
    return "pass"


class Streaming:
    """AES in parts. ``holds`` says how much of the output waits for the final call."""

    #: "little" gives out all that is ready, "all" waits for the final call with everything.
    holds = "little"
    loses_state = False
    passes_data_through = False
    truncates = False
    writes_too_much = False
    asks_for: int | None = None
    final_rv = OK

    def __init__(self, name: str) -> None:
        self.name = name
        self.active = False
        self.calls = 0

    def _init(self, decrypt: bool, mech: Any) -> int:
        self.calls += 1
        ck_mech = mech._obj
        iv = ctypes.string_at(ck_mech.pParameter, ck_mech.ulParameterLen)[-16:]
        mode = CTR(iv) if self.name == "AES_CTR" else CBC(iv)
        cipher = Cipher(AES(KEY), mode)
        self.context = cipher.decryptor() if decrypt else cipher.encryptor()
        self.decrypt, self.active, self.waiting, self.data = decrypt, True, b"", b""
        return OK

    def _update(self, data: Any, size: int, out: Any, out_len: Any) -> int:
        self.calls += 1
        self.data = bytes(data[:size])
        padded = self.name == "AES_CBC_PAD"
        if padded and not self.decrypt:
            room = 16 - size % 16
            self.waiting = self.context.update(self.data + bytes([room]) * room)
            ready = size // 16 * 16
        else:
            self.waiting = self.context.update(self.data)
            ready = size
            if padded:
                self.waiting = self.waiting[: -self.waiting[-1]]
                ready = size - 16
        if self.holds == "all":
            ready = 0
        made, self.waiting = self.waiting[:ready], self.waiting[ready:]
        out[: len(made)] = made
        out_len._obj.value = len(made)
        return OK

    def _final(self, out: Any, out_len: Any) -> int:
        self.calls += 1
        if not self.active:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        if self.final_rv != OK:
            return int(self.final_rv)
        rest = self.waiting
        if self.truncates:
            rest = rest[:16]
        if out_len._obj.value < len(rest) and not self.writes_too_much:
            out_len._obj.value = len(rest) if self.asks_for is None else self.asks_for
            self.active = not self.loses_state
            if self.passes_data_through:
                self.waiting = self.data
            return int(ck.CKR_BUFFER_TOO_SMALL)
        out[: len(rest)] = rest
        out_len._obj.value = len(rest)
        self.active = False
        return OK

    def C_EncryptInit(self, _sh: int, mech: Any, _key: int) -> int:  # noqa: N802
        return self._init(False, mech)

    def C_DecryptInit(self, _sh: int, mech: Any, _key: int) -> int:  # noqa: N802
        return self._init(True, mech)

    def C_EncryptUpdate(self, _sh: int, *args: Any) -> int:  # noqa: N802
        return self._update(*args)

    def C_EncryptFinal(self, _sh: int, *args: Any) -> int:  # noqa: N802
        return self._final(*args)

    C_DecryptUpdate, C_DecryptFinal = C_EncryptUpdate, C_EncryptFinal

    def C_SessionCancel(self, _sh: int, _flags: int) -> int:  # noqa: N802
        self.active = False
        return OK


def cipher_run(
    monkeypatch: pytest.MonkeyPatch, name: str, *, value: bytes | None = KEY, **faults: Any
) -> tuple[Streaming, str]:
    module = Streaming(name)
    for attribute, setting in faults.items():
        setattr(module, attribute, setting)
    monkeypatch.setattr(tcc, "key_with_value", lambda *_a: (7, value))
    mechanism = int(CIPHERS[name])
    entry = MechEntry(mechanism, name, int(ck.CKF_ENCRYPT), 16, 32, get_config(mechanism))
    rs = SimpleNamespace(raw=module, sh=1)
    result = outcome(tcc.test_final_call_with_room_for_one_block, rs, entry)
    assert not module.active, "the test left the operation open"
    return module, result


@pytest.mark.parametrize("name", CIPHERS)
def test_a_module_that_gives_all_it_can_passes(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    module, result = cipher_run(monkeypatch, name)
    assert result == "pass"
    assert compliance.get_notes() == []
    assert module.calls == (3 if name == "AES_CBC" else 4) * 6, "Init, Update, Final, two ways"


@pytest.mark.parametrize(
    ("name", "lengths"),
    [("AES_CBC_PAD", [16, 17, 32, 100]), ("AES_CBC", [32, 96]), ("AES_CTR", [17, 32, 100])],
)
def test_holding_back_is_a_note_and_no_failure(
    monkeypatch: pytest.MonkeyPatch, name: str, lengths: list[int]
) -> None:
    assert cipher_run(monkeypatch, name, holds="all")[1] == "pass"
    assert classification.get_records() == []
    (note,) = compliance.get_notes()
    assert "OpenSSL with pkcs11-provider" in note.description
    assert f"C_EncryptFinal with {lengths} bytes" in note.description


def test_the_note_names_a_client_only_for_a_cipher_that_it_uses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tcc, "_PKCS11_PROVIDER_CIPHERS", frozenset())
    assert cipher_run(monkeypatch, "AES_CTR", holds="all")[1] == "pass"
    (note,) = compliance.get_notes()
    assert "Client compatibility, a client with room for one block only: AES_CTR" in (
        note.description
    )
    assert "OpenSSL" not in note.description


def test_the_ciphers_of_the_named_client() -> None:
    assert int(ck.CKM_AES_CTS) in tcc._PKCS11_PROVIDER_CIPHERS
    for other in (ck.CKM_AES_CFB64, ck.CKM_DES3_CBC_PAD, ck.CKM_CAMELLIA_CBC, ck.CKM_CHACHA20):
        assert int(other) not in tcc._PKCS11_PROVIDER_CIPHERS


@pytest.mark.parametrize(
    ("faults", "reason"),
    [
        ({"loses_state": True}, "self_contradiction"),
        ({"passes_data_through": True}, "wrong_result"),
        ({"truncates": True}, "wrong_result"),
        ({"asks_for": 16}, "self_contradiction"),
        ({"asks_for": 1 << 40}, "self_contradiction"),
        ({"writes_too_much": True}, "wrong_result"),
    ],
    ids=lambda value: next(iter(value)) if isinstance(value, dict) else "",
)
def test_a_wrong_module_is_found(
    monkeypatch: pytest.MonkeyPatch, faults: dict[str, Any], reason: str
) -> None:
    assert cipher_run(monkeypatch, "AES_CTR", holds="all", **faults)[1] == "fail"
    assert classification.get_records()[-1].reason == reason


def test_a_hidden_key_still_gets_the_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    assert cipher_run(monkeypatch, "AES_CTR", holds="all", value=None)[1] == "pass"
    assert cipher_run(monkeypatch, "AES_CTR", holds="all", value=None, truncates=True)[1] == "fail"


@pytest.mark.parametrize(
    ("rv", "expected"), [(ck.CKR_FUNCTION_NOT_SUPPORTED, "xfail"), (0x12345, "fail")]
)
def test_another_code_of_the_final_call(
    monkeypatch: pytest.MonkeyPatch, rv: int, expected: str
) -> None:
    result = cipher_run(monkeypatch, "AES_CTR", final_rv=rv)[1]
    records = classification.get_records()
    assert result == expected
    assert records[-1].reason == (
        "not_operational" if expected == "xfail" else "self_contradiction"
    )


@pytest.mark.parametrize(
    ("mechanism", "expected"),
    # NIST SP 800-38A, F.3.7, F.3.13 and F.4.1: AES-128, the first bytes.
    [
        (ck.CKM_AES_CFB8, "3b79424c9c0dd436bace9e0ed4586a4f32b9"),
        (ck.CKM_AES_CFB128, "3b3fd92eb72dad20333449f8e83cfb4ac8a6"),
        (ck.CKM_AES_OFB, "3b3fd92eb72dad20333449f8e83cfb4a7789"),
    ],
)
def test_the_feedback_references(mechanism: int, expected: str) -> None:
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    text = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d")
    made = tcc._REFERENCES[int(mechanism)](key, bytes(range(16)), text)
    assert made.hex() == expected


class Tls:
    """Derives the write keys. ``length_rv`` answers a template with CKA_VALUE_LEN."""

    plain_rv = OK
    length_rv = OK
    zero_key_with_length = False

    def __init__(self) -> None:
        self.keys: dict[int, bytes] = {}

    def C_DeriveKey(  # noqa: N802
        self, _sh: int, mech: Any, _base: int, attrs: Any, count: int, key: Any
    ) -> int:
        assert key is None
        template = dict(decode_template(attrs, count))
        with_length = int(ck.CKA_VALUE_LEN) in template
        rv = int(self.length_rv if with_length else self.plain_rv)
        if rv != OK:
            return rv
        params = ctypes.cast(
            mech._obj.pParameter, ctypes.POINTER(ck.CK_TLS12_KEY_MAT_PARAMS)
        ).contents
        out = ctypes.cast(
            params.pReturnedKeyMaterial, ctypes.POINTER(ck.CK_SSL3_KEY_MAT_OUT)
        ).contents
        client_key, server_key, client_iv, server_iv = tcc._key_block(tcc._PRE_MASTER_SECRET)
        if with_length and self.zero_key_with_length:
            server_key = bytes(16)
        first = len(self.keys) + 1
        self.keys |= {first: client_key, first + 1: server_key}
        out.hClientKey, out.hServerKey = first, first + 1
        ctypes.memmove(out.pIVClient, client_iv, 16)
        ctypes.memmove(out.pIVServer, server_iv, 16)
        return OK


def tls_run(monkeypatch: pytest.MonkeyPatch, *, aes: bool = True, **faults: Any) -> str:
    module = Tls()
    for attribute, setting in faults.items():
        setattr(module, attribute, setting)

    def encrypt(_rs: Any, key: int, data: bytes) -> bytes:
        return Cipher(AES(module.keys[key]), ECB()).encryptor().update(data)

    secret = tcc._PRE_MASTER_SECRET
    cipher = SimpleNamespace(encrypt=encrypt)
    monkeypatch.setattr(tcc, "secret_key_with_known_value", lambda *_a, **_k: (9, secret))
    monkeypatch.setattr(tcc, "block_cipher_or_skip", lambda *_a: cipher)
    monkeypatch.setattr(tcc, "destroy_returned_handles", lambda *_a: None)
    monkeypatch.setattr(tcc, "told_attribute", lambda _raw, _sh, key, _attr: module.keys[key])
    rs = SimpleNamespace(
        raw=module, sh=1, has_mechanism=lambda _n: True, has_mechanism_flag=lambda *_a: aes
    )
    return outcome(tcc.test_tls12_key_derivation_with_the_key_length, rs)


@pytest.mark.parametrize("aes", [True, False], ids=["by-use", "by-value"])
def test_the_key_length_attribute(monkeypatch: pytest.MonkeyPatch, aes: bool) -> None:
    assert tls_run(monkeypatch, aes=aes) == "pass"
    assert classification.get_records() == []
    assert tls_run(monkeypatch, aes=aes, zero_key_with_length=True) == "fail"
    assert classification.get_records()[-1].reason == "wrong_result"


def test_a_refused_key_length_names_the_client(monkeypatch: pytest.MonkeyPatch) -> None:
    assert tls_run(monkeypatch, length_rv=ck.CKR_TEMPLATE_INCONSISTENT) == "xfail"
    (record,) = classification.get_records()
    assert record.reason == "honest_deviation"
    assert "NSS" in str(record.summary)
    assert "CKR_TEMPLATE_INCONSISTENT" in str(record.summary)


@pytest.mark.parametrize("rv", [int(ck.CKR_DEVICE_ERROR), 0x12345])
def test_a_fault_is_no_refusal_of_the_key_length(monkeypatch: pytest.MonkeyPatch, rv: int) -> None:
    assert tls_run(monkeypatch, length_rv=rv) == "fail"


def test_a_refused_derivation_is_not_blamed_on_the_attribute(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert tls_run(monkeypatch, plain_rv=ck.CKR_MECHANISM_INVALID) == "xfail"
    assert classification.get_records()[-1].reason == "not_operational"


class Slots:
    """A module with the slots ``ids``. ``answers`` gives the code of a call that is refused.

    It has no other functions, so a call for a session or an object ends a test.
    """

    def __init__(self, *ids: int, **answers: int) -> None:
        self.ids, self.answers = list(ids), answers
        self.calls: list[str] = []
        self.count: int | None = len(ids)
        self.filled: int | None = None
        self.writes = True

    def _answer(self, name: str) -> int:
        self.calls.append(name)
        return int(self.answers.get(name, OK))

    def C_GetInfo(self, _info: Any) -> int:  # noqa: N802
        return self._answer("C_GetInfo")

    def C_GetSlotList(self, present: int, slots: Any, count: Any) -> int:  # noqa: N802
        assert present == 1
        rv = self._answer("count" if slots is None else "fill")
        if rv != OK:
            return rv
        if slots is None:
            if self.count is not None:
                count._obj.value = self.count
            return OK
        room = count._obj.value
        count._obj.value = len(self.ids) if self.filled is None else self.filled
        if self.filled is None and room < len(self.ids):
            return int(ck.CKR_BUFFER_TOO_SMALL)
        if self.writes:
            for number, each in enumerate(self.ids[:room]):
                slots[number] = each
        return OK

    def C_GetSlotInfo(self, slot: int, _info: Any) -> int:  # noqa: N802
        assert slot in self.ids
        return self._answer("C_GetSlotInfo")

    def C_GetTokenInfo(self, slot: int, _info: Any) -> int:  # noqa: N802
        assert slot in self.ids
        return self._answer("C_GetTokenInfo")


ITERATOR = ["C_GetInfo", "count", "fill", "C_GetSlotInfo", "C_GetTokenInfo"]


def iterate(raw: Slots, target: int) -> str | None:
    """The note of the test, which passes in any case."""
    compliance.clear_notes()
    session: Any = SimpleNamespace(raw=raw, slot_id=target)
    tcc.test_token_iterator_reaches_the_token(session)
    assert classification.get_records() == []
    notes = [each.description for each in compliance.get_notes()]
    assert len(notes) <= 1
    return notes[0] if notes else None


@pytest.mark.parametrize(
    ("ids", "target"),
    [((7,), 7), ((0,), 0), ((5, 0), 0), ((9, 4, 7), 7), ((1, 2**32 - 2), 2**32 - 2)],
    ids=str,
)
def test_the_iterator_reaches_the_slot_with_that_id(ids: tuple[int, ...], target: int) -> None:
    raw = Slots(*ids)
    assert iterate(raw, target) is None
    assert raw.calls == ITERATOR


@pytest.mark.parametrize(
    ("refused", "told"),
    [
        ("C_GetInfo", "skips the module"),
        ("count", "for the count returned CKR_DEVICE_ERROR, so the client gives up"),
        ("fill", "with room for 2 slots returned CKR_DEVICE_ERROR"),
        ("C_GetSlotInfo", "C_GetSlotInfo returned CKR_DEVICE_ERROR, so the client skips the slot"),
        ("C_GetTokenInfo", "C_GetTokenInfo returned CKR_DEVICE_ERROR, so the client skips"),
    ],
)
def test_each_refusal_ends_the_iterator(refused: str, told: str) -> None:
    raw = Slots(3, 7, **{refused: int(ck.CKR_DEVICE_ERROR)})
    assert told in (iterate(raw, 7) or "")
    assert raw.calls == ITERATOR[: ITERATOR.index(refused) + 1]


@pytest.mark.parametrize("asked", ITERATOR)
def test_a_code_that_the_standard_does_not_know_is_a_failure(asked: str) -> None:
    session: Any = SimpleNamespace(raw=Slots(3, 7, **{asked: 0x12345}), slot_id=7)
    assert outcome(tcc.test_token_iterator_reaches_the_token, session) == "fail"
    (record,) = classification.get_records()
    function = asked if asked.startswith("C_") else "C_GetSlotList"
    assert (record.operation, record.outcome) == (function, "fail")
    # A vendor code is defined, so it stays a note.
    classification.clear()
    vendor = Slots(3, 7, **{asked: int(ck.CKR_VENDOR_DEFINED) + 1})
    assert iterate(vendor, 7) is not None


def _changed(count: int | None, ids: tuple[int, ...], **state: Any) -> Slots:
    raw = Slots(*ids)
    raw.count = count
    for name, value in state.items():
        setattr(raw, name, value)
    return raw


@pytest.mark.parametrize(
    ("raw", "told"),
    [
        # A position is not an ID: slot 1 is not the second entry.
        (_changed(2, (0, 7)), "the count 2, and the slot is not among them"),
        (_changed(0, ()), "the count 0, and the slot is not among them"),
        (_changed(2, (7,)), "the count 1, and the slot is not among them"),
        (_changed(1, (7, 1)), "CKR_BUFFER_TOO_SMALL and the count 2, so the client gives up"),
        (_changed(0, (1,)), "CKR_BUFFER_TOO_SMALL and the count 1, so the client gives up"),
        (_changed(None, (1,)), "no count, so it is not known"),
        (_changed(200_000, (1,)), "the count 200000, so it is not known"),
        (_changed(1, (1,), writes=False), "not all entries"),
        (_changed(1, (7, 1), filled=2), "not all entries"),
    ],
)
def test_a_list_without_the_slot_is_a_note(raw: Slots, told: str) -> None:
    assert told in (iterate(raw, 1) or "")
    assert "C_GetSlotInfo" not in raw.calls


def test_a_shorter_list_with_the_slot_is_enough() -> None:
    assert iterate(_changed(3, (4, 1)), 1) is None
