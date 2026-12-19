"""The init/discovery product cases must observe the operation they name (#204).

Each case is driven with recording doubles so a body that skips its named
operation (no second load, no token-info read, a slot-list query standing in
for the function-list query) cannot pass.
"""

from __future__ import annotations

import ctypes
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import clear, get_records
from pkcs11_check.raw import bootstrap
from pkcs11_check.raw.api import RawPKCS11, function_list_header_size
from pkcs11_check.raw.metadata_std import FUNCTION_INDICES
from pkcs11_check.raw.types_std import CKR_FUNCTION_FAILED, CKR_OK
from pkcs11_check.testcases import test_init as t_init
from pkcs11_check.testcases import test_interface as t_interface
from pkcs11_check.testcases import test_protocol_edge_cases as t_edge

_PTR = ctypes.sizeof(ctypes.c_void_p)


@pytest.fixture(autouse=True)
def _clean_records() -> None:
    clear()


# --- test_multiple_lib_loads -------------------------------------------------


class _FakeRaw:
    def __init__(self, names: set[str], version: str = "3.0") -> None:
        self._names = names
        self.interface_version = version
        self.finalized = False

    def available_function_names(self) -> set[str]:
        return set(self._names)

    def C_Finalize(self, *_a: Any) -> int:  # noqa: N802
        self.finalized = True
        return 0

    def C_Initialize(self, *_a: Any) -> int:  # noqa: N802
        raise AssertionError("a second load must not re-initialize the shared module")


class _FakeModule:
    def __init__(self, raw: _FakeRaw, path: Path) -> None:
        self.raw = raw
        self.path = path
        self.interface_version = raw.interface_version
        self.slot_queries = 0

    def get_slots(self, token_present: bool = False) -> list[Any]:
        self.slot_queries += 1
        return []


def _patch_second_load(
    monkeypatch: pytest.MonkeyPatch, second: _FakeRaw | Exception
) -> list[tuple[str, str]]:
    loads: list[tuple[str, str]] = []

    def _from_lib(lib_path: str, interface: str = "auto") -> _FakeRaw:
        loads.append((lib_path, interface))
        if isinstance(second, Exception):
            raise second
        return second

    monkeypatch.setattr(RawPKCS11, "from_lib", staticmethod(_from_lib))
    return loads


def _run_multiple_loads(module: _FakeModule) -> None:
    cfg = SimpleNamespace(interface="auto")
    t_init.TestRepeatedInit().test_multiple_lib_loads(module, cfg)


def test_multiple_lib_loads_performs_and_checks_second_load(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    names = {"C_GetSlotList", "C_GetTokenInfo"}
    first = _FakeRaw(names)
    second = _FakeRaw(names)
    loads = _patch_second_load(monkeypatch, second)
    module = _FakeModule(first, tmp_path / "lib.so")
    _run_multiple_loads(module)
    assert loads == [(str(tmp_path / "lib.so"), "auto")]
    # Shared initialization ownership: neither handle finalized, original still answers.
    assert not first.finalized
    assert not second.finalized
    assert module.slot_queries >= 1


def test_multiple_lib_loads_second_load_disagreement_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_second_load(monkeypatch, _FakeRaw({"C_GetSlotList"}))
    module = _FakeModule(_FakeRaw({"C_GetSlotList", "C_GetTokenInfo"}), tmp_path / "lib.so")
    with pytest.raises(pytest.fail.Exception):
        _run_multiple_loads(module)
    assert [r.reason for r in get_records()] == ["wrong_result"]


def test_multiple_lib_loads_real_load_failure_is_not_swallowed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_second_load(monkeypatch, RuntimeError("dlopen failed"))
    module = _FakeModule(_FakeRaw({"C_GetSlotList"}), tmp_path / "lib.so")
    with pytest.raises(RuntimeError, match="dlopen failed"):
        _run_multiple_loads(module)


# --- test_slot_has_token_info --------------------------------------------------


class _RecordingToken:
    def __init__(
        self, label: str = "tok", model: str = "m", mfr: str = "v", flags: int = 1
    ) -> None:
        self.reads: list[str] = []
        self._v = {"label": label, "model": model, "manufacturer_id": mfr, "flags": flags}

    def _read(self, name: str) -> Any:
        self.reads.append(name)
        return self._v[name]

    label = property(lambda s: s._read("label"))
    model = property(lambda s: s._read("model"))
    manufacturer_id = property(lambda s: s._read("manufacturer_id"))
    flags = property(lambda s: s._read("flags"))


class _TokenSlot:
    def __init__(self, token: _RecordingToken) -> None:
        self.token = token
        self.get_token_calls = 0

    def get_token(self) -> _RecordingToken:
        self.get_token_calls += 1
        return self.token


class _SlotModule:
    def __init__(self, slots: list[Any]) -> None:
        self._slots = slots

    def get_slots(self, token_present: bool = False) -> list[Any]:
        return self._slots


def test_slot_has_token_info_reads_token_properties(capsys: pytest.CaptureFixture[str]) -> None:
    token = _RecordingToken(label="SECRET-LABEL", model="SECRET-MODEL", mfr="SECRET-MFR")
    slot = _TokenSlot(token)
    t_interface.TestSlotEnumeration().test_slot_has_token_info(_SlotModule([slot]))
    assert slot.get_token_calls == 1
    assert {"label", "model", "manufacturer_id", "flags"} <= set(token.reads)
    out = capsys.readouterr()
    assert "SECRET" not in out.out + out.err


def test_slot_has_token_info_structural_violation_fails() -> None:
    token = _RecordingToken(label="x" * 40)
    with pytest.raises(pytest.fail.Exception):
        t_interface.TestSlotEnumeration().test_slot_has_token_info(_SlotModule([_TokenSlot(token)]))
    assert [r.reason for r in get_records()] == ["wrong_result"]


def test_slot_has_token_info_no_token_is_capability_skip() -> None:
    with pytest.raises(pytest.skip.Exception, match="token"):
        t_interface.TestSlotEnumeration().test_slot_has_token_info(_SlotModule([]))


def test_slot_has_token_info_read_failure_propagates() -> None:
    class _Broken(_RecordingToken):
        label = property(lambda s: (_ for _ in ()).throw(RuntimeError("C_GetTokenInfo failed")))

    with pytest.raises(RuntimeError, match="C_GetTokenInfo failed"):
        t_interface.TestSlotEnumeration().test_slot_has_token_info(
            _SlotModule([_TokenSlot(_Broken())])
        )


# --- test_get_function_list_always_works --------------------------------------


_RELIED_ON = (
    "C_Initialize",
    "C_Finalize",
    "C_GetInfo",
    "C_GetFunctionList",
    "C_GetSlotList",
    "C_GetSlotInfo",
    "C_GetTokenInfo",
    "C_OpenSession",
    "C_CloseSession",
)


def _table(missing: tuple[str, ...] = ()) -> Any:
    size = function_list_header_size() + (max(FUNCTION_INDICES.values()) + 1) * _PTR
    buf = ctypes.create_string_buffer(size)
    for name in _RELIED_ON:
        if name in missing:
            continue
        offset = function_list_header_size() + FUNCTION_INDICES[name] * _PTR
        ctypes.c_void_p.from_buffer(buf, offset).value = 0x1000 + FUNCTION_INDICES[name]
    return buf


class _FunctionListRaw:
    def __init__(self, rv: int, address: int | None) -> None:
        self.rv = rv
        self.address = address
        self.queries = 0
        self.slot_list_calls = 0

    def query_function_list(self) -> tuple[int, int | None]:
        self.queries += 1
        return self.rv, self.address

    def C_GetSlotList(self, *_a: Any) -> int:  # noqa: N802
        self.slot_list_calls += 1
        return 0


def _run_function_list(raw: _FunctionListRaw) -> None:
    t_edge.TestSpecAmbiguousCalls().test_get_function_list_always_works(SimpleNamespace(raw=raw))


def test_function_list_case_queries_function_list_not_slot_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    slot_ids_calls: list[Any] = []
    monkeypatch.setattr(bootstrap, "get_slot_ids", lambda *a, **k: slot_ids_calls.append(a) or [])
    buf = _table()
    raw = _FunctionListRaw(int(CKR_OK), ctypes.addressof(buf))
    _run_function_list(raw)
    assert raw.queries == 1
    assert raw.slot_list_calls == 0


def test_function_list_clean_error_is_xfail() -> None:
    raw = _FunctionListRaw(int(CKR_FUNCTION_FAILED), None)
    with pytest.raises(pytest.xfail.Exception):
        _run_function_list(raw)
    rec = get_records()[0]
    assert (rec.reason, rec.operation) == ("not_operational", "C_GetFunctionList")


def test_function_list_ok_with_null_table_fails() -> None:
    raw = _FunctionListRaw(int(CKR_OK), None)
    with pytest.raises(pytest.fail.Exception):
        _run_function_list(raw)
    assert [r.reason for r in get_records()] == ["wrong_result"]


def test_function_list_null_entry_fails() -> None:
    buf = _table(missing=("C_GetTokenInfo",))
    raw = _FunctionListRaw(int(CKR_OK), ctypes.addressof(buf))
    with pytest.raises(pytest.fail.Exception):
        _run_function_list(raw)
    rec = get_records()[0]
    assert rec.reason == "wrong_result"
    assert "C_GetTokenInfo" in rec.summary


def test_null_entry_helper_reports_missing_names() -> None:
    buf = _table(missing=("C_OpenSession",))
    assert bootstrap.null_function_list_entries(ctypes.addressof(buf), _RELIED_ON) == [
        "C_OpenSession"
    ]
