"""The init/discovery product cases must observe the operation they name (#204).

Each case is driven with recording doubles so a body that skips its named
operation (no second load, no token-info read, a slot-list query standing in
for the function-list query) cannot pass.
"""

from __future__ import annotations

import ctypes
import json
from collections import Counter, defaultdict
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import clear, get_records
from pkcs11_check.raw import bootstrap
from pkcs11_check.raw.api import MissingExportError, RawPKCS11, function_list_header_size
from pkcs11_check.raw.metadata_std import FUNCTION_INDICES
from pkcs11_check.raw.rv import is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.raw.types_std import CKR_FUNCTION_FAILED, CKR_OK
from pkcs11_check.testcases import test_init as t_init
from pkcs11_check.testcases import test_interface as t_interface
from pkcs11_check.testcases import test_protocol_edge_cases as t_edge

_PTR = ctypes.sizeof(ctypes.c_void_p)
_DEFAULT_SLOT = SimpleNamespace(slot=None)


@pytest.fixture(autouse=True)
def _clean_records() -> None:
    clear()


# --- test_multiple_lib_loads -------------------------------------------------


class _FakeRaw:
    function_table_source: str | None = None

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


def _fill(buf: Any, value: bytes) -> None:
    ctypes.memmove(ctypes.addressof(buf), value.ljust(ctypes.sizeof(buf), b" "), ctypes.sizeof(buf))


class _TokenRaw:
    """Recording C_GetTokenInfo double that writes into the caller's CK_TOKEN_INFO."""

    def __init__(
        self,
        rv: int = int(CKR_OK),
        label: bytes = b"tok",
        model: bytes = b"m",
        mfr: bytes = b"v",
        flags: int = 1,
    ) -> None:
        self.rv = rv
        self.fields = (label, model, mfr)
        self.flags = flags
        self.calls: list[int] = []

    def C_GetTokenInfo(self, slot_id: int, ref: Any) -> int:  # noqa: N802
        self.calls.append(slot_id)
        info = ref._obj
        if self.rv == int(CKR_OK):
            _fill(info.label, self.fields[0])
            _fill(info.model, self.fields[1])
            _fill(info.manufacturerID, self.fields[2])
            info.flags = self.flags
        return self.rv


class _TokenSlot:
    def __init__(self, slot_id: int = 7) -> None:
        self.slot_id = slot_id

    def get_token(self) -> Any:
        raise AssertionError("the case must read CK_TOKEN_INFO through the raw call")


class _SlotModule:
    def __init__(self, slots: list[Any], raw: Any = None) -> None:
        self._slots = slots
        self.raw = raw

    def get_slots(self, token_present: bool = False) -> list[Any]:
        return self._slots


def _run_token(raw: _TokenRaw, slots: list[Any] | None = None) -> None:
    mod = _SlotModule([_TokenSlot()] if slots is None else slots, raw)
    t_interface.TestSlotEnumeration().test_slot_has_token_info(mod, _DEFAULT_SLOT)


def test_slot_has_token_info_reads_token_info_without_printing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    raw = _TokenRaw(label=b"SECRET-LABEL", model=b"SECRET-MODEL", mfr=b"SECRET-MFR")
    _run_token(raw)
    assert raw.calls == [7]
    out = capsys.readouterr()
    assert "SECRET" not in out.out + out.err
    assert get_records() == []


def test_slot_has_token_info_nul_padding_is_tolerated() -> None:
    # Trailing NUL/blank padding is judged acceptable elsewhere in the repo.
    _run_token(_TokenRaw(label=b"tok" + b"\x00" * 29, model=b"m" + b"\x00" * 15))


@pytest.mark.parametrize(
    ("kw", "field"),
    [
        ({"label": b"a\x00LEAK"}, "label"),
        ({"model": b"LEAK\xff"}, "model"),
        ({"mfr": b"ok\x00LEAK"}, "manufacturerID"),
    ],
)
def test_slot_has_token_info_malformed_field_fails_without_token_bytes(
    kw: dict[str, bytes], field: str
) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run_token(_TokenRaw(**kw))
    (rec,) = get_records()
    assert (rec.reason, rec.operation) == ("wrong_result", "C_GetTokenInfo")
    assert field in rec.summary
    assert "LEAK" not in repr(rec)


def test_slot_has_token_info_no_token_is_capability_skip() -> None:
    with pytest.raises(pytest.skip.Exception, match="token"):
        _run_token(_TokenRaw(), slots=[])


def test_slot_has_token_info_defined_refusal_is_at_source_xfail() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_token(_TokenRaw(rv=int(CKR_FUNCTION_FAILED)))
    (rec,) = get_records()
    assert (rec.outcome, rec.reason, rec.operation) == (
        "xfail",
        "not_operational",
        "C_GetTokenInfo",
    )
    assert rec.actual_ckr == "CKR_FUNCTION_FAILED"


def test_slot_has_token_info_undefined_rv_is_metadata_failure() -> None:
    rv = 0x0000000F
    assert not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv))
    with pytest.raises(pytest.fail.Exception):
        _run_token(_TokenRaw(rv=rv))
    (rec,) = get_records()
    assert (rec.outcome, rec.reason, rec.kind) == ("fail", "self_contradiction", "metadata")
    assert rec.operation == "C_GetTokenInfo"
    assert rec.detail == {"ckr_validity": "undefined"}


def test_slot_has_token_info_enumeration_error_stays_visible() -> None:
    class _Boom(_SlotModule):
        def get_slots(self, token_present: bool = False) -> list[Any]:
            raise RuntimeError("C_GetSlotList failed")

    with pytest.raises(RuntimeError, match="C_GetSlotList failed"):
        t_interface.TestSlotEnumeration().test_slot_has_token_info(
            _Boom([], _TokenRaw()), _DEFAULT_SLOT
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
    assert slot_ids_calls == []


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


def test_function_list_undefined_rv_is_metadata_failure() -> None:
    rv = 0x0000000F
    assert not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv))
    with pytest.raises(pytest.fail.Exception):
        _run_function_list(_FunctionListRaw(rv, None))
    (rec,) = get_records()
    assert (rec.outcome, rec.reason, rec.kind) == ("fail", "self_contradiction", "metadata")
    assert rec.operation == "C_GetFunctionList"
    assert rec.actual_ckr == "0x0000000f"
    assert rec.detail == {"ckr_validity": "undefined"}


def test_function_list_missing_export_is_classified_at_source() -> None:
    class _NoExport:
        def query_function_list(self) -> Any:
            raise MissingExportError("C_GetFunctionList")

    with pytest.raises(pytest.fail.Exception):
        t_edge.TestSpecAmbiguousCalls().test_get_function_list_always_works(
            SimpleNamespace(raw=_NoExport())
        )
    (rec,) = get_records()
    assert (rec.reason, rec.operation) == ("wrong_result", "C_GetFunctionList")


# --- table-source attribution + query instrumentation -------------------------


def test_multiple_lib_loads_v3_mismatch_attributes_to_get_interface(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    first = _FakeRaw({"C_GetSlotList", "C_GetTokenInfo"})
    first.function_table_source = "C_GetInterface"
    second = _FakeRaw({"C_GetSlotList"})
    second.function_table_source = "C_GetInterface"
    _patch_second_load(monkeypatch, second)
    with pytest.raises(pytest.fail.Exception):
        _run_multiple_loads(_FakeModule(first, tmp_path / "lib.so"))
    (rec,) = get_records()
    assert rec.operation == "C_GetInterface"
    assert rec.detail == {
        "first_table_api": "C_GetInterface",
        "second_table_api": "C_GetInterface",
    }


def test_multiple_lib_loads_mixed_sources_name_no_single_operation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    first = _FakeRaw({"C_GetSlotList", "C_GetTokenInfo"})
    first.function_table_source = "C_GetInterface"
    second = _FakeRaw({"C_GetSlotList"})
    second.function_table_source = "C_GetFunctionList"
    _patch_second_load(monkeypatch, second)
    with pytest.raises(pytest.fail.Exception):
        _run_multiple_loads(_FakeModule(first, tmp_path / "lib.so"))
    (rec,) = get_records()
    assert rec.operation is None
    assert rec.detail == {
        "first_table_api": "C_GetInterface",
        "second_table_api": "C_GetFunctionList",
    }


class _GetFunctionListSymbol:
    restype = None
    argtypes = None

    def __init__(self, rv: int = 0) -> None:
        self.rv = rv

    def __call__(self, _out: object) -> int:
        return self.rv


def _bare_raw(lib: Any) -> RawPKCS11:
    raw = object.__new__(RawPKCS11)
    raw._lib = lib
    raw._module_id = "fake"
    raw._call_log = defaultdict(int)
    raw._call_log_ok = defaultdict(int)
    raw._used_mechanisms = set()
    raw._mechanism_counts = Counter()
    raw._mechanism_rv_counts = defaultdict(Counter)
    raw._rv_trace = None
    raw._rv_trace_total = 0
    raw._journal = None
    raw._funcs = {}
    return raw


def test_query_function_list_uses_per_handle_instrumentation() -> None:
    raw = _bare_raw(SimpleNamespace(C_GetFunctionList=_GetFunctionListSymbol()))
    raw.enable_rv_trace()
    rv, _address = raw.query_function_list()
    assert rv == 0
    assert raw.call_log["C_GetFunctionList"] == 1
    assert raw.call_log_ok["C_GetFunctionList"] == 1
    assert [(e["fn"], e["rv"]) for e in raw.rv_trace] == [("C_GetFunctionList", 0)]


def test_query_function_list_missing_export_raises_typed_error() -> None:
    raw = _bare_raw(SimpleNamespace())
    with pytest.raises(MissingExportError):
        raw.query_function_list()
    assert raw.call_log.get("C_GetFunctionList", 0) == 0


def test_ordinary_call_is_still_recorded_exactly_once() -> None:
    raw = _bare_raw(SimpleNamespace())
    seen: list[tuple[Any, ...]] = []
    raw._funcs["C_GetInfo"] = lambda *a: seen.append(a) or 0
    raw.enable_rv_trace()
    assert int(raw.C_GetInfo(None)) == 0
    assert seen == [(None,)]
    assert raw.call_log["C_GetInfo"] == 1
    assert raw.call_log_ok["C_GetInfo"] == 1
    assert [(e["fn"], e["rv"]) for e in raw.rv_trace] == [("C_GetInfo", 0)]


def test_query_function_list_instruments_journal_and_central_counters(tmp_path: Path) -> None:
    from pkcs11_check.core import call_counters
    from pkcs11_check.raw.api import _RvTraceJournal

    call_counters.reset_for_tests()
    try:
        raw = _bare_raw(SimpleNamespace(C_GetFunctionList=_GetFunctionListSymbol()))
        journal = tmp_path / "rv.jsonl"
        raw._journal = _RvTraceJournal(str(journal))

        raw.query_function_list()

        rows = [r for r in call_counters.flatten_current() if r[1] == "C_GetFunctionList"]
        assert [r[:4] for r in rows] == [["fake", "C_GetFunctionList", 0, 1]]
        events = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
        assert [(e["ev"], e.get("fn")) for e in events] == [
            ("call", "C_GetFunctionList"),
            ("ret", None),
        ]
        assert events[1]["rv"] == 0
    finally:
        call_counters.reset_for_tests()
