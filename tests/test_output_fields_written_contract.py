"""Meta-tests for testcases/test_output_fields_written.py against a fake module.

The fake writes every output correctly unless a quirk names one. Each quirk is a
way a module can report CKR_OK without delivering, and every one must fail; the
legitimate behaviors (changing counters, conditional token fields, refusals,
absent capabilities) must not.
"""

from __future__ import annotations

import ctypes
import itertools
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, Skipped, XFailed

from pkcs11_check import classification
from pkcs11_check.core.characterization.fields import FIELDS
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.struct_evidence import observe_outputs
from pkcs11_check.testcases import test_output_fields_written as cases

_STRUCTS = {
    "C_GetInfo": ck.CK_INFO,
    "C_GetSlotInfo": ck.CK_SLOT_INFO,
    "C_GetTokenInfo": ck.CK_TOKEN_INFO,
    "C_GetSessionInfo": ck.CK_SESSION_INFO,
    "C_GetMechanismInfo": ck.CK_MECHANISM_INFO,
}
_MECHANISMS = (
    ck.CKM_AES_KEY_GEN,
    ck.CKM_AES_ECB,
    ck.CKM_AES_CBC_PAD,
    ck.CKM_AES_CMAC,
    ck.CKM_SHA256,
    ck.CKM_EC_KEY_PAIR_GEN,
)
_NAMES = frozenset(
    {"AES_KEY_GEN", "AES_ECB", "AES_CBC_PAD", "AES_CMAC", "SHA256", "EC_KEY_PAIR_GEN"}
)


def _put(pointer: Any, value: int) -> None:
    pointer._obj.value = value


class FakeModule:
    """A correct module; ``quirks`` switches single outputs to broken behavior."""

    def __init__(self, *quirks: str, token_flags: int | None = None) -> None:
        self.quirks = set(quirks)
        self.unsignable: set[int] = set()
        self.capacities: list[int] = []
        self.token_flags = (
            ck.CKF_TOKEN_INITIALIZED | ck.CKF_CLOCK_ON_TOKEN | ck.CKF_RNG
            if token_flags is None
            else token_flags
        )
        self._tick = itertools.count(1)
        self._handles = itertools.count(100)
        self._objects: dict[int, bytes] = {}
        self._found: list[int] = []
        self._random = itertools.count(0)
        self.closed: list[int] = []

    def available_function_names(self) -> set[str]:
        return {"C_GetInterfaceList", "C_GetOperationState"}

    def _writes(self, output: str) -> bool:
        return f"omit:{output}" not in self.quirks

    # -- structures -----------------------------------------------------------------

    def _fill(self, operation: str, pointer: Any, values: dict[str, Any]) -> int:
        struct = pointer._obj
        base = ctypes.addressof(struct)
        for member, value in values.items():
            if not self._writes(f"{operation}.{member}"):
                continue
            field = getattr(type(struct), member)
            if isinstance(value, str):
                data = value.encode().ljust(field.size)
                if f"short:{operation}.{member}" in self.quirks:
                    data = value.encode()
            elif isinstance(value, tuple):
                data = bytes(value)
            else:
                data = value.to_bytes(field.size, "little")
            if f"or:{operation}.{member}" in self.quirks:
                old = ctypes.string_at(base + field.offset, field.size)
                data = bytes(a | b for a, b in zip(old, data))
            ctypes.memmove(base + field.offset, data, len(data))
        return ck.CKR_OK

    def C_GetInfo(self, info: Any) -> int:  # noqa: N802
        return self._fill(
            "C_GetInfo",
            info,
            {
                "cryptokiVersion": (3, 2),
                "manufacturerID": "maker",
                "flags": 0,
                "libraryDescription": "library",
                "libraryVersion": (1, 0),
            },
        )

    def C_GetSlotInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        return self._fill(
            "C_GetSlotInfo",
            info,
            {
                "slotDescription": "slot",
                "manufacturerID": "maker",
                "flags": ck.CKF_TOKEN_PRESENT,
                "hardwareVersion": (0, 0),
                "firmwareVersion": (0, 0),
            },
        )

    def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        tick = next(self._tick)
        return self._fill(
            "C_GetTokenInfo",
            info,
            {
                "label": "token",
                "manufacturerID": "maker",
                "model": "model",
                "serialNumber": "0001",
                "flags": self.token_flags,
                "ulMaxSessionCount": 0,
                "ulSessionCount": tick,
                "ulMaxRwSessionCount": 0,
                "ulRwSessionCount": tick,
                "ulMaxPinLen": 64,
                "ulMinPinLen": 4,
                "ulTotalPublicMemory": ck.CK_UNAVAILABLE_INFORMATION,
                "ulFreePublicMemory": 1_000_000 - tick,
                "ulTotalPrivateMemory": ck.CK_UNAVAILABLE_INFORMATION,
                "ulFreePrivateMemory": 2_000_000 - tick,
                "hardwareVersion": (1, 0),
                "firmwareVersion": (1, 0),
                "utcTime": f"20260101000000{tick % 100:02d}",
            },
        )

    def C_GetSessionInfo(self, session: int, info: Any) -> int:  # noqa: N802
        return self._fill(
            "C_GetSessionInfo",
            info,
            {"slotID": 0, "state": ck.CKS_RW_USER_FUNCTIONS, "flags": 6, "ulDeviceError": 0},
        )

    def C_GetMechanismInfo(self, slot: int, mechanism: int, info: Any) -> int:  # noqa: N802
        if f"refuse:mechanism:{mechanism}" in self.quirks:
            return ck.CKR_FUNCTION_FAILED
        target = f"or:mechanism:{mechanism}" in self.quirks
        if target:
            self.quirks.add("or:C_GetMechanismInfo.flags")
        try:
            return self._fill(
                "C_GetMechanismInfo",
                info,
                {"ulMinKeySize": 16, "ulMaxKeySize": 32, "flags": ck.CKF_ENCRYPT},
            )
        finally:
            if target:
                self.quirks.discard("or:C_GetMechanismInfo.flags")

    # -- lists ----------------------------------------------------------------------

    def _list(self, operation: str, values: tuple[int, ...], out: Any, count: Any) -> int:
        if out is None:
            if self._writes(f"{operation}.count"):
                _put(count, len(values))
            return ck.CKR_OK
        if f"none:{operation}" in self.quirks:
            _put(count, 0)
            return ck.CKR_OK
        for index, value in enumerate(values):
            if not self._writes(f"{operation}.entry[{index}]"):
                continue
            ored = f"or:{operation}.entries" in self.quirks
            out[index] = out[index] | value if ored else value
        if f"or:{operation}.filled" in self.quirks:
            count._obj.value |= len(values)
        elif self._writes(f"{operation}.filled"):
            _put(count, len(values))
        return ck.CKR_OK

    def C_GetSlotList(self, present: int, out: Any, count: Any) -> int:  # noqa: N802
        return self._list("C_GetSlotList", (0, 5), out, count)

    def C_GetMechanismList(self, slot: int, out: Any, count: Any) -> int:  # noqa: N802
        return self._list("C_GetMechanismList", _MECHANISMS, out, count)

    def C_GetInterfaceList(self, out: Any, count: Any) -> int:  # noqa: N802
        if out is None:
            _put(count, 1)
            return ck.CKR_OK
        base = ctypes.addressof(out)
        for name, *_ in ck.CK_INTERFACE._fields_:
            if self._writes(f"C_GetInterfaceList.{name}"):
                field = getattr(ck.CK_INTERFACE, name)
                ctypes.memmove(
                    base + field.offset, (0x1000).to_bytes(field.size, "little"), field.size
                )
        _put(count, 1)
        return ck.CKR_OK

    # -- handles --------------------------------------------------------------------

    def _issue(self) -> int:
        return next(self._handles)

    def _new_handle(self, output: str, pointer: Any, label: bytes = b"") -> None:
        handle = self._issue()
        self._objects[handle] = label
        if not self._writes(output):
            return
        full = ctypes.sizeof(ck.CK_ULONG)
        width = full // 2 if f"short:{output}" in self.quirks else full
        data = handle.to_bytes(full, "little")[:width]
        if f"or:{output}" in self.quirks:
            old = ctypes.string_at(pointer, width)
            data = bytes(a | b for a, b in zip(old, data, strict=True))
        ctypes.memmove(pointer, data, width)

    def C_OpenSession(self, slot: int, flags: int, app: Any, notify: Any, out: Any) -> int:  # noqa: N802
        self._new_handle("C_OpenSession.handle", out)
        return ck.CKR_OK

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        self.closed.append(session)
        return ck.CKR_OK

    def C_CreateObject(self, session: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        self._new_handle("C_CreateObject.handle", out, _label(tmpl, count))
        return ck.CKR_OK

    def C_GenerateKey(self, session: int, mech: Any, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        self._new_handle("C_GenerateKey.handle", out)
        if not any(
            int(tmpl[i].type) == ck.CKA_SIGN and ctypes.string_at(tmpl[i].pValue, 1) == b"\x01"
            for i in range(count)
        ):
            self.unsignable.add(out._obj.value)
        return ck.CKR_OK

    def C_GenerateKeyPair(  # noqa: N802
        self, session: int, mech: Any, t1: Any, n1: int, t2: Any, n2: int, pub: Any, priv: Any
    ) -> int:
        self._new_handle("C_GenerateKeyPair.public", pub)
        self._new_handle("C_GenerateKeyPair.private", priv)
        return ck.CKR_OK

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        self._objects.pop(handle, None)
        return ck.CKR_OK

    def C_FindObjectsInit(self, session: int, tmpl: Any, count: int) -> int:  # noqa: N802
        label = _label(tmpl, count)
        self._found = [h for h, value in self._objects.items() if value == label]
        return ck.CKR_OK

    def C_FindObjects(self, session: int, out: Any, capacity: int, count: Any) -> int:  # noqa: N802
        if self._found and self._writes("C_FindObjects.handle"):
            ored = "or:C_FindObjects.handle" in self.quirks
            out[0] = out[0] | self._found[0] if ored else self._found[0]
        if not self._found and "zero:C_FindObjects.count" in self.quirks:
            return ck.CKR_OK
        if self._writes("C_FindObjects.count"):
            _put(count, len(self._found))
        return ck.CKR_OK

    def C_FindObjectsFinal(self, session: int) -> int:  # noqa: N802
        return ck.CKR_OK

    # -- lengths and bytes ------------------------------------------------------------

    def _output(self, operation: str, size: int, out: Any, length: Any) -> int:
        which = "query" if out is None else "real"
        capacity = int(length._obj.value)
        if out is not None:
            self.capacities.append(capacity)
        if f"or:{operation}.{which}" in self.quirks:
            length._obj.value |= size
        elif f"minus:{operation}.{which}" in self.quirks:
            _put(length, capacity - 1)
        elif f"half:{operation}.{which}" in self.quirks:
            width = ctypes.sizeof(ck.CK_ULONG) // 2
            ctypes.memmove(ctypes.addressof(length._obj), size.to_bytes(width, "little"), width)
        elif self._writes(f"{operation}.{which}"):
            _put(length, size)
        return ck.CKR_OK

    def C_DigestInit(self, session: int, mech: Any) -> int:  # noqa: N802
        return ck.CKR_OK

    def C_Digest(self, session: int, data: Any, n: int, out: Any, length: Any) -> int:  # noqa: N802
        return self._output("C_Digest", 32, out, length)

    def C_DigestUpdate(self, session: int, data: Any, n: int) -> int:  # noqa: N802
        return ck.CKR_OK

    def C_GetOperationState(self, session: int, out: Any, length: Any) -> int:  # noqa: N802
        return self._output("C_GetOperationState", 200, out, length)

    def C_EncryptInit(self, session: int, mech: Any, key: int) -> int:  # noqa: N802
        return ck.CKR_OK

    def C_Encrypt(self, session: int, data: Any, n: int, out: Any, length: Any) -> int:  # noqa: N802
        return self._output("C_Encrypt", 16, out, length)

    def C_EncryptUpdate(  # noqa: N802
        self, session: int, data: Any, n: int, out: Any, length: Any
    ) -> int:
        if "nonzero:C_EncryptUpdate" in self.quirks:
            return self._output("C_EncryptUpdate", 5, out, length)
        return self._output("C_EncryptUpdate", 0, out, length)

    def C_EncryptFinal(self, session: int, out: Any, length: Any) -> int:  # noqa: N802
        return ck.CKR_OK

    def C_SignInit(self, session: int, mech: Any, key: int) -> int:  # noqa: N802
        # A secret key signs only when its template asked for it, as in NSS softokn.
        return ck.CKR_KEY_TYPE_INCONSISTENT if key in self.unsignable else ck.CKR_OK

    def C_Sign(self, session: int, data: Any, n: int, out: Any, length: Any) -> int:  # noqa: N802
        return self._output("C_Sign", 16, out, length)

    def C_GetObjectSize(self, session: int, handle: int, size: Any) -> int:  # noqa: N802
        if "refuse:C_GetObjectSize" in self.quirks:
            return ck.CKR_FUNCTION_NOT_SUPPORTED
        if self._writes("C_GetObjectSize.size"):
            _put(size, ck.CK_UNAVAILABLE_INFORMATION)
        return ck.CKR_OK

    def C_GenerateRandom(self, session: int, out: Any, length: int) -> int:  # noqa: N802
        seed = next(self._random)
        written = length - 8 if "short:C_GenerateRandom" in self.quirks else length
        for i in range(written):
            byte = (i * 37 + seed * 101 + 11) % 256
            out[i] = out[i] | byte if "or:C_GenerateRandom" in self.quirks else byte
        return ck.CKR_OK


def _label(tmpl: Any, count: int) -> bytes:
    for i in range(count):
        if tmpl[i].type == ck.CKA_LABEL:
            return ctypes.string_at(tmpl[i].pValue, tmpl[i].ulValueLen)
    return b""


def _run(test: Callable[[Any], None], module: FakeModule) -> None:
    classification.clear()
    test(SimpleNamespace(raw=module, sh=1, slot_id=0, has_mechanism=_NAMES.__contains__))


def _failure(test: Callable[[Any], None], module: FakeModule) -> classification.Classification:
    with pytest.raises(Failed):
        _run(test, module)
    record = classification.get_records()[-1]
    assert record.outcome == "fail"
    return record


_S = cases.TestStructureOutputsWritten()
_C = cases.TestCountAndHandleOutputsWritten()
_L = cases.TestLengthOutputsWritten()
_STRUCT_CASES: dict[str, Callable[[Any], None]] = {
    "C_GetInfo": _S.test_library_info,
    "C_GetSlotInfo": _S.test_slot_info,
    "C_GetTokenInfo": _S.test_token_info,
    "C_GetSessionInfo": _S.test_session_info,
    "C_GetMechanismInfo": _S.test_mechanism_info,
}
_ALL_CASES: tuple[Callable[[Any], None], ...] = (
    *_STRUCT_CASES.values(),
    _C.test_slot_list,
    _C.test_mechanism_list,
    _C.test_interface_list,
    _C.test_open_session_handle,
    _C.test_find_objects_empty_result,
    _C.test_find_objects_match,
    _C.test_create_object_handle,
    _C.test_generate_key_handle,
    _C.test_generate_key_pair_handles,
    _L.test_digest_lengths,
    _L.test_encrypt_lengths,
    _L.test_sign_lengths,
    _L.test_encrypt_update_partial_block_length,
    _L.test_object_size,
    _L.test_operation_state_length,
    cases.test_generate_random_fills_buffer,
)


@pytest.mark.parametrize("case", _ALL_CASES, ids=lambda case: case.__name__)
def test_correct_module_passes_although_counters_change(case: Callable[[Any], None]) -> None:
    _run(case, FakeModule())
    assert classification.get_records() == []


def test_written_bytes_that_equal_the_first_prefill_pass() -> None:
    """UTF-8 text may hold the 0xA5 marker; the complementary prefill tells."""

    class Module(FakeModule):
        def C_GetInfo(self, info: Any) -> int:  # noqa: N802
            status = super().C_GetInfo(info)
            text = "Ume\u00e5".encode().ljust(32)
            assert 0xA5 in text
            ctypes.memmove(info._obj.manufacturerID, text, len(text))
            return status

    _run(_S.test_library_info, Module())
    assert classification.get_records() == []


@pytest.mark.parametrize("operation", sorted(_STRUCTS))
def test_field_table_names_every_structure_member(operation: str) -> None:
    """The cases take their member list from the characterization field table."""
    assert {spec.member for spec in FIELDS[operation].values()} == {
        name for name, *_ in _STRUCTS[operation]._fields_
    }


@pytest.mark.parametrize(
    ("operation", "member"),
    [(op, name) for op, struct in _STRUCTS.items() for name, *_ in struct._fields_],
)
def test_structure_member_never_written_fails_and_is_named(operation: str, member: str) -> None:
    record = _failure(_STRUCT_CASES[operation], FakeModule(f"omit:{operation}.{member}"))
    assert (record.reason, record.kind, record.operation) == (
        "self_contradiction",
        "metadata",
        operation,
    )
    assert member in record.summary


@pytest.mark.parametrize(
    ("operation", "member"),
    [
        ("C_GetInfo", "manufacturerID"),
        ("C_GetInfo", "libraryDescription"),
        ("C_GetSlotInfo", "slotDescription"),
        ("C_GetTokenInfo", "serialNumber"),
    ],
)
def test_text_copied_without_padding_fails(operation: str, member: str) -> None:
    record = _failure(_STRUCT_CASES[operation], FakeModule(f"short:{operation}.{member}"))
    assert member in record.summary


@pytest.mark.parametrize(
    ("operation", "member"),
    [
        ("C_GetMechanismInfo", "flags"),
        ("C_GetSlotInfo", "flags"),
        ("C_GetTokenInfo", "flags"),
        ("C_GetInfo", "libraryVersion"),
        # Every byte of this OR changes some sample; only the replay shows it.
        ("C_GetInfo", "cryptokiVersion"),
    ],
)
def test_value_ored_into_the_callers_memory_fails(operation: str, member: str) -> None:
    record = _failure(_STRUCT_CASES[operation], FakeModule(f"or:{operation}.{member}"))
    assert member in record.summary


def test_stable_output_that_changes_but_is_written_is_not_unwritten() -> None:
    """A changing value is test_mech_flags' finding, not an unwritten output."""
    values = iter((b"\x01", b"\x02", b"\x03"))
    evidence = observe_outputs(lambda fill: (0, {"x": next(values)}), {"x": 1})
    assert len(evidence.samples) == 3
    assert (evidence.unwritten, evidence.follows_prefill) == ((), ())


def test_one_answered_call_concludes_nothing() -> None:
    answers = iter((0, ck.CKR_FUNCTION_FAILED))

    def call(fill: dict[str, bytes]) -> tuple[int, dict[str, bytes]]:
        return next(answers), {"x": fill["x"]}

    evidence = observe_outputs(call, {"x": 8})
    assert evidence.ckrs == (0, ck.CKR_FUNCTION_FAILED)
    assert (evidence.unwritten, evidence.follows_prefill) == ((), ())


def test_every_offending_mechanism_is_named_in_one_verdict() -> None:
    module = FakeModule(
        f"or:mechanism:{int(ck.CKM_AES_ECB)}",
        f"or:mechanism:{int(ck.CKM_SHA256)}",
        f"refuse:mechanism:{int(ck.CKM_AES_CMAC)}",
    )
    record = _failure(_S.test_mechanism_info, module)
    assert "CKM_AES_ECB: flags" in record.summary
    assert "CKM_SHA256: flags" in record.summary
    assert "CKM_AES_CBC_PAD" not in record.summary
    assert "2 of 6 mechanisms" in record.summary


def test_refused_mechanism_info_is_not_an_unwritten_output() -> None:
    module = FakeModule(f"refuse:mechanism:{int(ck.CKM_AES_CMAC)}")
    with pytest.raises(XFailed):
        _run(_S.test_mechanism_info, module)
    record = classification.get_records()[-1]
    assert record.reason == "not_operational"
    assert "CKM_AES_CMAC" in record.summary


@pytest.mark.parametrize(
    ("member", "flags"),
    [
        ("utcTime", ck.CKF_TOKEN_INITIALIZED | ck.CKF_RNG),
        ("label", ck.CKF_CLOCK_ON_TOKEN | ck.CKF_RNG),
    ],
)
def test_conditional_token_member_may_stay_unwritten(member: str, flags: int) -> None:
    _run(_S.test_token_info, FakeModule(f"omit:C_GetTokenInfo.{member}", token_flags=flags))
    assert classification.get_records() == []


@pytest.mark.parametrize(
    ("case", "quirk", "operation", "kind"),
    [
        (_C.test_slot_list, "omit:C_GetSlotList.count", "C_GetSlotList", "metadata"),
        (_C.test_slot_list, "omit:C_GetSlotList.filled", "C_GetSlotList", "metadata"),
        (_C.test_slot_list, "omit:C_GetSlotList.entry[1]", "C_GetSlotList", "metadata"),
        (_C.test_mechanism_list, "omit:C_GetMechanismList.count", "C_GetMechanismList", "metadata"),
        (
            _C.test_mechanism_list,
            "omit:C_GetMechanismList.filled",
            "C_GetMechanismList",
            "metadata",
        ),
        (
            _C.test_mechanism_list,
            "omit:C_GetMechanismList.entry[2]",
            "C_GetMechanismList",
            "metadata",
        ),
        (
            _C.test_interface_list,
            "omit:C_GetInterfaceList.flags",
            "C_GetInterfaceList",
            "metadata",
        ),
        (
            _C.test_open_session_handle,
            "omit:C_OpenSession.handle",
            "C_OpenSession",
            "lifecycle",
        ),
        (
            _C.test_open_session_handle,
            "short:C_OpenSession.handle",
            "C_OpenSession",
            "lifecycle",
        ),
        (
            _C.test_find_objects_empty_result,
            "zero:C_FindObjects.count",
            "C_FindObjects",
            "lifecycle",
        ),
        (_C.test_find_objects_match, "omit:C_FindObjects.count", "C_FindObjects", "lifecycle"),
        (_C.test_find_objects_match, "omit:C_FindObjects.handle", "C_FindObjects", "lifecycle"),
        (
            _C.test_create_object_handle,
            "omit:C_CreateObject.handle",
            "C_CreateObject",
            "lifecycle",
        ),
        (_C.test_generate_key_handle, "omit:C_GenerateKey.handle", "C_GenerateKey", "lifecycle"),
        (
            _C.test_generate_key_pair_handles,
            "omit:C_GenerateKeyPair.private",
            "C_GenerateKeyPair",
            "lifecycle",
        ),
        (_L.test_digest_lengths, "omit:C_Digest.query", "C_Digest", "lifecycle"),
        (_L.test_digest_lengths, "omit:C_Digest.real", "C_Digest", "lifecycle"),
        (_L.test_encrypt_lengths, "omit:C_Encrypt.query", "C_Encrypt", "lifecycle"),
        (_L.test_encrypt_lengths, "omit:C_Encrypt.real", "C_Encrypt", "lifecycle"),
        (_L.test_sign_lengths, "omit:C_Sign.query", "C_Sign", "lifecycle"),
        (_L.test_sign_lengths, "omit:C_Sign.real", "C_Sign", "lifecycle"),
        (
            _L.test_encrypt_update_partial_block_length,
            "omit:C_EncryptUpdate.real",
            "C_EncryptUpdate",
            "lifecycle",
        ),
        (_L.test_object_size, "omit:C_GetObjectSize.size", "C_GetObjectSize", "metadata"),
        (
            _L.test_operation_state_length,
            "omit:C_GetOperationState.query",
            "C_GetOperationState",
            "lifecycle",
        ),
        (
            _L.test_operation_state_length,
            "omit:C_GetOperationState.real",
            "C_GetOperationState",
            "lifecycle",
        ),
        (
            cases.test_generate_random_fills_buffer,
            "short:C_GenerateRandom",
            "C_GenerateRandom",
            "crypto",
        ),
    ],
)
def test_output_left_alone_fails(
    case: Callable[[Any], None], quirk: str, operation: str, kind: str
) -> None:
    record = _failure(case, FakeModule(quirk))
    assert (record.reason, record.kind, record.operation) == ("self_contradiction", kind, operation)


def test_partial_block_update_reporting_output_fails() -> None:
    record = _failure(
        _L.test_encrypt_update_partial_block_length, FakeModule("nonzero:C_EncryptUpdate")
    )
    assert (record.reason, record.operation) == ("wrong_result", "C_EncryptUpdate")


def test_unsupported_optional_function_skips() -> None:
    with pytest.raises(Skipped):
        _run(_L.test_object_size, FakeModule("refuse:C_GetObjectSize"))
    assert classification.get_records() == []


class _ReusingHandles(FakeModule):
    """Gives out the handle freed last again, as a correct module may."""

    def __init__(self) -> None:
        super().__init__()
        self._free: list[int] = []

    def _issue(self) -> int:
        return self._free.pop() if self._free else super()._issue()

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        self._free.append(handle)
        return super().C_DestroyObject(session, handle)

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        self._free.append(session)
        return super().C_CloseSession(session)


@pytest.mark.parametrize("case", _ALL_CASES, ids=lambda case: case.__name__)
def test_correct_module_that_reuses_handles_passes(case: Callable[[Any], None]) -> None:
    _run(case, _ReusingHandles())
    assert classification.get_records() == []


def test_session_handles_that_rotate_pass() -> None:
    class Module(FakeModule):
        _slots = itertools.cycle((7, 9))

        def _issue(self) -> int:
            return next(self._slots)

    _run(_C.test_open_session_handle, Module())
    assert classification.get_records() == []


_HANDLE_WRITES: tuple[tuple[Callable[[Any], None], str, str], ...] = (
    (_C.test_open_session_handle, "C_OpenSession", "C_OpenSession.handle"),
    (_C.test_create_object_handle, "C_CreateObject", "C_CreateObject.handle"),
    (_C.test_generate_key_handle, "C_GenerateKey", "C_GenerateKey.handle"),
    (_C.test_generate_key_pair_handles, "C_GenerateKeyPair", "C_GenerateKeyPair.public"),
    (_C.test_generate_key_pair_handles, "C_GenerateKeyPair", "C_GenerateKeyPair.private"),
)


@pytest.mark.parametrize("mode", ["omit", "short", "or"])
@pytest.mark.parametrize(
    ("case", "operation", "output"), _HANDLE_WRITES, ids=[row[2] for row in _HANDLE_WRITES]
)
def test_handle_not_fully_written_fails(
    case: Callable[[Any], None], operation: str, output: str, mode: str
) -> None:
    record = _failure(case, FakeModule(f"{mode}:{output}"))
    assert (record.reason, record.kind, record.operation) == (
        "self_contradiction",
        "lifecycle",
        operation,
    )


@pytest.mark.parametrize("quirks", [(), ("or:C_CreateObject.handle",)], ids=["written", "ored"])
def test_wide_handle_is_judged_by_the_bits_it_keeps(quirks: tuple[str, ...]) -> None:
    """With no zero byte in the handle, only the kept prefill bits show an OR."""
    base = 0x1122334455667788 & ((1 << 8 * ctypes.sizeof(ck.CK_ULONG)) - 1)

    class Module(FakeModule):
        def __init__(self) -> None:
            super().__init__(*quirks)
            self._handles = itertools.count(base)

    if not quirks:
        _run(_C.test_create_object_handle, Module())
        assert classification.get_records() == []
        return
    record = _failure(_C.test_create_object_handle, Module())
    assert record.operation == "C_CreateObject"


def test_found_handle_ored_into_the_callers_memory_fails() -> None:
    record = _failure(_C.test_find_objects_match, FakeModule("or:C_FindObjects.handle"))
    assert record.operation == "C_FindObjects"


def test_random_bytes_ored_into_the_buffer_fail() -> None:
    record = _failure(cases.test_generate_random_fills_buffer, FakeModule("or:C_GenerateRandom"))
    assert (record.reason, record.kind, record.operation) == (
        "self_contradiction",
        "crypto",
        "C_GenerateRandom",
    )


_LISTS: tuple[tuple[Callable[[Any], None], str], ...] = (
    (_C.test_slot_list, "C_GetSlotList"),
    (_C.test_mechanism_list, "C_GetMechanismList"),
)


@pytest.mark.parametrize("quirk", ["or:{}.filled", "none:{}", "or:{}.entries"])
@pytest.mark.parametrize(("case", "operation"), _LISTS, ids=[row[1] for row in _LISTS])
def test_wrong_filled_list_fails(case: Callable[[Any], None], operation: str, quirk: str) -> None:
    record = _failure(case, FakeModule(quirk.format(operation)))
    assert (record.reason, record.kind, record.operation) == (
        "self_contradiction",
        "metadata",
        operation,
    )


def test_list_returned_in_another_order_passes() -> None:
    class Module(FakeModule):
        _orders = itertools.cycle((1, -1))

        def C_GetMechanismList(self, slot: int, out: Any, count: Any) -> int:  # noqa: N802
            order = _MECHANISMS[:: next(self._orders)] if out is not None else _MECHANISMS
            return self._list("C_GetMechanismList", order, out, count)

    _run(_C.test_mechanism_list, Module())
    assert classification.get_records() == []


def test_list_that_changed_between_the_calls_is_not_judged_by_its_count() -> None:
    class Module(FakeModule):
        _queries = 0

        def C_GetSlotList(self, present: int, out: Any, count: Any) -> int:  # noqa: N802
            if out is None:
                self._queries += 1
            # A slot is removed after the first two count queries.
            slots = (0, 5) if self._queries <= 2 and out is None else (0,)
            return self._list("C_GetSlotList", slots, out, count)

    _run(_C.test_slot_list, Module())
    assert classification.get_records() == []


_LENGTH_CASES: tuple[tuple[Callable[[Any], None], str], ...] = (
    (_L.test_digest_lengths, "C_Digest"),
    (_L.test_encrypt_lengths, "C_Encrypt"),
    (_L.test_sign_lengths, "C_Sign"),
    (_L.test_encrypt_update_partial_block_length, "C_EncryptUpdate"),
    (_L.test_operation_state_length, "C_GetOperationState"),
)
_needs_wide_buffer = pytest.mark.skipif(
    cases._wide_buffer() is None, reason="no buffer wide enough can be backed here"
)


@pytest.mark.parametrize("mode", ["or", "minus", pytest.param("half", marks=_needs_wide_buffer)])
@pytest.mark.parametrize(("case", "operation"), _LENGTH_CASES, ids=[r[1] for r in _LENGTH_CASES])
def test_wrong_length_from_the_real_call_fails(
    case: Callable[[Any], None], operation: str, mode: str
) -> None:
    record = _failure(case, FakeModule(f"{mode}:{operation}.real"))
    assert record.operation == operation


@_needs_wide_buffer
def test_correct_module_is_offered_a_capacity_that_is_wide() -> None:
    module = FakeModule()
    _run(_L.test_digest_lengths, module)
    assert max(module.capacities) == cases._wide_buffer()[1]


def test_module_that_clears_the_whole_buffer_is_not_given_the_wide_one() -> None:
    class Module(FakeModule):
        def C_Digest(self, session: int, data: Any, n: int, out: Any, length: Any) -> int:  # noqa: N802
            if out is not None:
                ctypes.memset(out, 0, length._obj.value)
            return super().C_Digest(session, data, n, out, length)

    module = Module()
    _run(_L.test_digest_lengths, module)
    assert classification.get_records() == []
    assert max(module.capacities) < 1024


@pytest.mark.parametrize("rv", [ck.CKR_ARGUMENTS_BAD, ck.CKR_BUFFER_TOO_SMALL])
def test_refused_wide_capacity_concludes_nothing(rv: int) -> None:
    class Module(FakeModule):
        def C_Digest(self, session: int, data: Any, n: int, out: Any, length: Any) -> int:  # noqa: N802
            if out is not None and length._obj.value > 1024:
                return rv
            return super().C_Digest(session, data, n, out, length)

    _run(_L.test_digest_lengths, Module())
    assert classification.get_records() == []


def test_query_answering_with_an_upper_bound_passes() -> None:
    class Module(FakeModule):
        def C_Digest(self, session: int, data: Any, n: int, out: Any, length: Any) -> int:  # noqa: N802
            return self._output("C_Digest", 40 if out is None else 32, out, length)

    _run(_L.test_digest_lengths, Module())
    assert classification.get_records() == []


@pytest.mark.parametrize(
    ("mechanism", "verdict"), [("ECDSA", None), ("AES_CMAC", "C_Sign")], ids=["ecdsa", "cmac"]
)
def test_signature_length_may_vary_only_for_ecdsa(mechanism: str, verdict: str | None) -> None:
    class Module(FakeModule):
        _lengths = itertools.cycle((64, 62))

        def C_Sign(self, session: int, data: Any, n: int, out: Any, length: Any) -> int:  # noqa: N802
            size = 64 if out is None else next(self._lengths)
            return self._output("C_Sign", size, out, length)

    classification.clear()
    names = {"AES_KEY_GEN", mechanism}
    session = SimpleNamespace(raw=Module(), sh=1, slot_id=0, has_mechanism=names.__contains__)
    if verdict is None:
        _L.test_sign_lengths(session)
        assert classification.get_records() == []
        return
    with pytest.raises(Failed):
        _L.test_sign_lengths(session)
    assert classification.get_records()[-1].operation == verdict
