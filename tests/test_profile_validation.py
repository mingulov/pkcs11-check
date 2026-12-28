"""Validation indicators in Profile: both paths on stand-ins, and the offline report."""

from __future__ import annotations

import ctypes
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.characterization.validation import (
    VALIDATION_PROPERTY,
    describe_validation,
    valid_validation,
)
from pkcs11_check.core.loader import InterfaceDiscovery
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_FLAGS_PTR,
    CK_MECHANISM,
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CK_VERSION,
    CKA_OBJECT_VALIDATION_FLAGS,
    CKM_AES_KEY_GEN,
    CKM_AES_KEY_WRAP,
    CKM_SHA256,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_OK,
    _CKStructure,
)
from pkcs11_check.report.profile import main
from pkcs11_check.testcases import _nss_fips_status as vendor
from pkcs11_check.testcases.characterization import _validation as producer
from pkcs11_check.testcases.characterization import probe_validation
from tests._scenario_module import ScenarioModule

NODE = "testcases/characterization/probe_validation.py::test_sha256_validation_indicator[single]"
FIELDS = (
    "flag",
    "type",
    "authority_type",
    "level",
    "version",
    "module_id",
    "country",
    "certificate_identifier",
    "certificate_uri",
    "vendor_uri",
    "profile",
)


def _validation(**values: Any) -> dict[str, Any]:
    return {**dict.fromkeys(FIELDS), **values}


def _indicator(source: str, ckr: int | None = 0, value: int | None = 0) -> dict[str, Any]:
    written = value is not None if ckr == 0 else None
    return {
        "source": source,
        "ckr": ckr,
        "written": written,
        "value": value if ckr == 0 else None,
    }


def _record(*indicators: dict[str, Any], objects: list | None = None, **values: Any) -> dict:
    return {
        "step": 1,
        "operation": "C_Digest",
        "mechanism_id": int(CKM_SHA256),
        "operation_ckr": 0,
        "indicators": list(indicators),
        "validations": None if objects is None else {"ckr": 0, "objects": objects},
        **values,
    }


def _session_flags(value: int | None, objects: list | None, ckr: int | None = 0) -> dict:
    record = _record(_indicator("session_flags", ckr, value), objects=objects)
    assert valid_validation(record)
    return describe_validation(record)["indicators"][0]


# --- what a mask can say -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mask", "flags", "status", "unmapped", "complete"),
    [
        (0, [1], ["not-indicated"], 0, True),
        (0, [], [], 0, True),
        (1, [1], ["indicated"], 0, True),
        (5, [1, 2, 4], ["indicated", "not-indicated", "indicated"], 0, True),
        (9, [1], ["indicated"], 8, True),  # an unknown bit stays visible
        (1, [None], ["unknown"], 1, False),  # the object does not tell its flag
        (1, [0], ["unknown"], 1, False),
        (1, [1, 1], ["ambiguous", "ambiguous"], 0, True),  # one bit, two validations
        (1, [3], ["ambiguous"], 0, True),  # one of two bits
    ],
)
def test_a_mask_is_decoded_per_validation(mask, flags, status, unmapped, complete) -> None:
    row = _session_flags(mask, [_validation(flag=flag) for flag in flags])
    assert row["state"] == "reported" and row["value"] == mask
    assert row["validations"] == status
    assert (row["unmapped_bits"], row["mapping_complete"]) == (unmapped, complete)


def test_a_mask_without_a_readable_list_of_validations_means_nothing() -> None:
    row = _session_flags(1, None)
    assert (row["validations"], row["unmapped_bits"]) == ([], 1)
    assert row["mapping_complete"] is False


@pytest.mark.parametrize(
    ("ckr", "value", "state"),
    [
        (None, None, "unsupported"),
        (int(CKR_FUNCTION_NOT_SUPPORTED), None, "unsupported"),
        (int(CKR_GENERAL_ERROR), None, "query-error"),
        (0, None, "unknown"),  # CKR_OK, but nothing was written
    ],
)
def test_no_answer_is_never_an_observed_zero(ckr, value, state) -> None:
    row = _session_flags(value, [], ckr)
    assert row["state"] == state and "validations" not in row


@pytest.mark.parametrize(
    ("status", "state"),
    [(0, "not-indicated"), (1, "indicated"), (2, "unknown"), (0xFFFFFFFF, "unknown")],
)
def test_the_vendor_status_has_two_known_values(status, state) -> None:
    record = _record(_indicator("nss_session_status", 0, status))
    assert describe_validation(record)["indicators"][0]["state"] == state


@pytest.mark.parametrize(
    ("mask", "status", "result"),
    [(1, 1, "same"), (0, 0, "same"), (0, 1, "different"), (1, 0, "different")],
)
def test_both_paths_are_compared_and_both_values_stay(mask, status, result) -> None:
    record = _record(
        _indicator("session_flags", 0, mask),
        _indicator("nss_session_status", 0, status),
        objects=[_validation(flag=1)],
    )
    shown = describe_validation(record)
    assert shown["path_comparison"] == {"last_operation": result}
    assert [row["value"] for row in shown["indicators"]] == [mask, status]


def test_a_failed_query_is_not_compared() -> None:
    record = _record(
        _indicator("session_flags", int(CKR_GENERAL_ERROR)), _indicator("nss_session_status", 0, 1)
    )
    assert describe_validation(record)["path_comparison"] == {}


@pytest.mark.parametrize(
    "change",
    [
        {"operation_ckr": 5},  # an indicator beside a refused call belongs to an earlier one
        {"operation": "C_Unknown"},
        {"operation": None},
        {"operation": None, "mechanism_id": None, "operation_ckr": None, "indicators": []},
        {"step": 0},
        {"indicators": [_indicator("session_flags"), _indicator("session_flags")]},
        {"indicators": [{**_indicator("session_flags"), "written": False}]},
        {"indicators": [{**_indicator("session_flags"), "approved": True}]},
        {"indicators": [_indicator("other")]},
        {"validations": {"ckr": 5, "objects": [_validation()]}},
        {"validations": {"ckr": 0, "objects": [_validation(module_id="x" * 513)]}},
        {"validations": {"ckr": 0, "objects": [{"flag": 1}]}},
        {"extra": 1},
    ],
)
def test_a_record_with_another_shape_is_refused(change) -> None:
    assert valid_validation(_record(_indicator("session_flags")))
    assert not valid_validation({**_record(_indicator("session_flags")), **change})


# --- the two paths on stand-ins ------------------------------------------------------------


class _Raw:
    """Keeps the flags of the last completed operation of each session."""

    def __init__(self, *, flags: int | None = 1, query: int = 0, standard: bool = True) -> None:
        self.flags = flags
        self.query = query
        self.standard = standard
        self.last: dict[int, int | None] = {}
        self.calls: list[str] = []
        self.refuse = 0
        self.call_log: dict[str, int] = {}

    def available_function_names(self) -> set[str]:
        return {producer.FLAGS_FUNCTION} if self.standard else set()

    def _done(self, name: str, session: int) -> int:
        self.calls.append(name)
        self.call_log[name] = self.call_log.get(name, 0) + 1
        if self.refuse:
            return self.refuse
        self.last[session] = self.flags
        return int(CKR_OK)

    def C_DigestInit(self, _session: int, _mechanism: Any) -> int:  # noqa: N802
        self.calls.append("C_DigestInit")
        return int(CKR_OK)

    def C_Digest(self, session: int, _data: Any, _n: int, output: Any, _len: Any) -> int:  # noqa: N802
        if output is None:
            self.calls.append("size")
            return int(CKR_OK)
        return self._done("C_Digest", session)

    def C_WrapKey(self, session: int, _m: Any, _w: int, _k: int, output: Any, _n: Any) -> int:  # noqa: N802
        return self._done("C_WrapKey", session) if output is not None else 0

    def C_GenerateKey(self, session: int, _m: Any, _t: Any, _n: int, handle: Any) -> int:  # noqa: N802
        handle._obj.value = 77
        return self._done("C_GenerateKey", session)

    def C_GetSessionValidationFlags(self, session: int, selector: int, out: Any) -> int:  # noqa: N802
        assert selector == 1
        self.calls.append("flags")
        value = self.last.get(session, 0)
        if self.query == 0 and value is not None:
            ctypes.cast(out, CK_FLAGS_PTR)[0] = value
        return self.query

    def C_GetAttributeValue(self, _session: int, handle: int, rows: Any, count: int) -> int:  # noqa: N802
        row = rows._obj
        assert (handle, count, row.type) == (77, 1, int(CKA_OBJECT_VALIDATION_FLAGS))
        self.calls.append("object-flags")
        ctypes.cast(row.pValue, CK_FLAGS_PTR)[0] = 4
        return int(CKR_OK)


class _Vendor:
    """A real function table in memory, as an interface list names it."""

    def __init__(self, status: int = 1, *, rv: int = 0, name: bytes = vendor.INTERFACE_NAME):
        self.asked: list[tuple[int, int, int]] = []

        def answer(session: int, handle: int, selector: int, out: Any) -> int:
            self.asked.append((session, handle, selector))
            if rv == 0 and status >= 0:
                out[0] = status
            return rv

        self._callback = vendor._GET_STATUS(answer)
        self.table = vendor._Functions()
        self.table.version.major = 1
        address = ctypes.cast(self._callback, ctypes.c_void_p).value
        self.table.NSC_NSSGetFIPSStatus = address
        self.name = name
        self.version = 1

    def inspect_interfaces(self) -> InterfaceDiscovery:
        return InterfaceDiscovery(
            "returned",
            (0,),
            1,
            1,
            ((self.name.decode(), self.version, 0),),
            (0,),
            (self.name,),
            (ctypes.addressof(self.table),),
        )


NO_VENDOR = SimpleNamespace(inspect_interfaces=lambda: InterfaceDiscovery("not_available"))


@pytest.fixture
def objects(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    shown = [_validation(flag=1, module_id="stand-in")]
    monkeypatch.setattr(
        producer, "read_validations", lambda *_: ({"ckr": 0, "objects": list(shown)}, None)
    )
    return shown


def _watch(raw: _Raw, module: Any) -> tuple[Any, list[dict[str, Any]]]:
    records: list[dict[str, Any]] = []

    def keep(name: str, value: Any) -> None:
        assert name == VALIDATION_PROPERTY and valid_validation(value)
        json.dumps(value)
        records.append(value)

    session = RawSession(raw, 3, 0)  # type: ignore[arg-type]
    module = SimpleNamespace(raw=raw, inspect_interfaces=module.inspect_interfaces)
    return producer.ValidationIndicators(session, module, keep).watched(), records


def _digest(session: Any, output: Any = "buffer") -> int:
    mechanism = CK_MECHANISM(int(CKM_SHA256), None, 0)
    session.raw.C_DigestInit(session.sh, ctypes.byref(mechanism))
    length = CK_ULONG(32)
    return session.raw.C_Digest(session.sh, b"abc", 3, output, ctypes.byref(length))


def test_the_flags_are_read_right_after_the_operation(objects) -> None:
    raw = _Raw(flags=5)
    session, records = _watch(raw, NO_VENDOR)
    assert _digest(session) == 0
    assert raw.calls == ["C_DigestInit", "C_Digest", "flags"]
    (record,) = records
    assert (record["operation"], record["mechanism_id"]) == ("C_Digest", int(CKM_SHA256))
    assert record["indicators"] == [_indicator("session_flags", 0, 5)]
    assert record["validations"]["objects"] == objects


def test_a_size_query_and_a_refused_call_get_no_indicator(objects) -> None:
    raw = _Raw()
    session, records = _watch(raw, _Vendor())
    _digest(session, None)
    assert records == [] and "flags" not in raw.calls
    _digest(session)  # its flags are now the last ones of the session
    raw.refuse = int(CKR_KEY_SIZE_RANGE)
    raw.calls.clear()
    assert _digest(session) == CKR_KEY_SIZE_RANGE
    assert records[-1]["operation_ckr"] == CKR_KEY_SIZE_RANGE
    assert records[-1]["indicators"] == [] and "flags" not in raw.calls


@pytest.mark.parametrize(("flags", "query"), [(1, int(CKR_GENERAL_ERROR)), (None, 0)])
def test_a_failed_or_unwritten_answer_leaves_the_operation_alone(objects, flags, query) -> None:
    session, records = _watch(_Raw(flags=flags, query=query), NO_VENDOR)
    assert _digest(session) == 0
    (record,) = records
    assert record["operation_ckr"] == 0 and record["validations"] is None
    assert record["indicators"] == [_indicator("session_flags", query, None)]


def test_sessions_keep_their_own_indicator(objects) -> None:
    raw = _Raw(flags=1)
    first, seen = _watch(raw, NO_VENDOR)
    second, other = _watch(raw, NO_VENDOR)
    second.sh = 4
    _digest(first)
    raw.flags = 0
    raw.C_Digest(4, b"abc", 3, "buffer", None)
    _digest(first)
    assert [r["indicators"][0]["value"] for r in seen] == [1, 0]
    assert raw.last == {3: 0, 4: 0} and not other


def test_the_vendor_path_works_alone_and_beside_the_standard_one(objects) -> None:
    module = _Vendor(0)
    session, records = _watch(_Raw(standard=False), module)
    _digest(session)
    assert module.asked == [(3, 0, vendor.SESSION_LAST_CHECK)]
    assert records[0]["indicators"] == [
        _indicator("session_flags", None),
        _indicator("nss_session_status", 0, 0),
    ]
    session, records = _watch(_Raw(flags=1), module)
    _digest(session)
    assert describe_validation(records[0])["path_comparison"] == {"last_operation": "different"}


def test_a_new_key_has_flags_of_its_own(objects) -> None:
    module = _Vendor(1)
    raw = _Raw(flags=1)
    session, records = _watch(raw, module)
    mechanism = CK_MECHANISM(int(CKM_AES_KEY_GEN), None, 0)
    handle = CK_OBJECT_HANDLE(0)
    session.raw.C_GenerateKey(3, ctypes.byref(mechanism), None, 0, ctypes.byref(handle))
    # The session comes first: a read of the object could be the last operation.
    assert raw.calls == ["C_GenerateKey", "flags", "object-flags"]
    assert module.asked == [(3, 0, vendor.SESSION_LAST_CHECK), (3, 77, vendor.OBJECT_CHECK)]
    assert [(row["source"], row["value"]) for row in records[0]["indicators"]] == [
        ("session_flags", 1),
        ("nss_session_status", 1),
        ("object_flags", 4),
        ("nss_object_status", 1),
    ]


def test_the_mechanism_of_a_wrap_is_recorded(objects) -> None:
    session, records = _watch(_Raw(), NO_VENDOR)
    mechanism = CK_MECHANISM(int(CKM_AES_KEY_WRAP), None, 0)
    session.raw.C_WrapKey(3, ctypes.byref(mechanism), 1, 2, "buffer", None)
    assert records[0]["mechanism_id"] == int(CKM_AES_KEY_WRAP)


def test_the_vendor_interface_is_found_by_name_and_version() -> None:
    known = _Vendor()
    query = vendor.find_status_query(known)
    assert query is not None and query(3, 0, 4) == (0, 1)
    assert vendor.find_status_query(_Vendor(name=b"Vendor NSS Module Interface")) is None
    known.version = 2
    assert vendor.find_status_query(known) is None
    empty = _Vendor()
    empty.table.NSC_NSSGetFIPSStatus = None
    assert vendor.find_status_query(empty) is None
    assert vendor.find_status_query(NO_VENDOR) is None


def test_the_vendor_query_keeps_errors_and_missing_answers() -> None:
    failed = vendor.find_status_query(_Vendor(rv=int(CKR_GENERAL_ERROR)))
    silent = vendor.find_status_query(_Vendor(-1))
    assert failed is not None and failed(3, 0, 4) == (CKR_GENERAL_ERROR, None)
    assert silent is not None and silent(3, 0, 4) == (0, None)


def test_a_module_without_an_indicator_runs_no_digest() -> None:
    raw = _Raw(standard=False)
    facts: list[tuple[str, Any]] = []
    session = RawSession(raw, 3, 0)  # type: ignore[arg-type]
    with pytest.raises(pytest.skip.Exception):
        probe_validation.test_sha256_validation_indicator(
            session,
            SimpleNamespace(raw=raw, inspect_interfaces=NO_VENDOR.inspect_interfaces),
            lambda *item: facts.append(item),
            "single",
        )
    assert raw.calls == []
    assert facts[0][1]["prerequisite"] == producer.FLAGS_FUNCTION


def test_validation_objects_are_read_field_by_field(monkeypatch: pytest.MonkeyPatch) -> None:
    from pkcs11_check.raw.recipes import AttrReadResult
    from pkcs11_check.raw.types_std import (
        CKA_CLASS,
        CKA_VALIDATION_FLAG,
        CKA_VALIDATION_MODULE_ID,
        CKA_VALIDATION_VERSION,
        CKO_DATA,
    )

    answers = [AttrReadResult(), AttrReadResult(), AttrReadResult()]
    answers[0].update(
        {
            CKA_VALIDATION_FLAG: 2,
            CKA_VALIDATION_MODULE_ID: "module " + "x" * 600,
            CKA_VALIDATION_VERSION: b"\x03\x00",
        }
    )
    answers[1].update({CKA_CLASS: int(CKO_DATA)})  # a search that ignored the class
    answers[2].update({CKA_VALIDATION_FLAG: 0x41414141})
    answers[2].unproved_delivery.add(CKA_VALIDATION_FLAG)
    monkeypatch.setattr(producer, "find_objects_exhaustive", lambda *_: [0, 1, 2])
    monkeypatch.setattr(producer, "read_attributes", lambda _r, _s, h, *_a, **_k: answers[h])
    found, _ = producer.read_validations(None, 3)  # type: ignore[arg-type]
    first, second = found["objects"]
    assert (first["flag"], first["version"]) == (2, [3, 0])
    assert len(first["module_id"]) == 512 and first["level"] is None
    assert second["flag"] is None


@pytest.mark.parametrize(
    ("failing", "searched"),
    [
        ("C_FindObjectsInit", False),
        ("C_FindObjects", False),
        ("C_FindObjectsFinal", False),
        ("C_GetAttributeValue", True),
    ],
)
def test_an_error_while_the_validations_are_read_names_its_call(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, failing: str, searched: bool
) -> None:
    raw = ScenarioModule()
    raw.searches = [[101], []]
    raw.returns[failing] = 0x30
    facts: list[tuple[str, Any]] = []
    with pytest.raises(CkrAssertionError) as caught:
        probe_validation.test_validation_objects(
            RawSession(raw, 41, 0),  # type: ignore[arg-type]
            SimpleNamespace(raw=raw, inspect_interfaces=NO_VENDOR.inspect_interfaces),
            lambda *item: facts.append(item),
        )
    assert (caught.value.operation, caught.value.rv) == (failing, 0x30)
    # What the search found before stays: one object that tells nothing.
    path = tmp_path / "report.jsonl"
    node = "testcases/characterization/probe_validation.py::test_validation_objects"
    rows: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    for when in ("setup", "call", "teardown"):
        called = when == "call"
        rows.append(
            {
                "$report_type": "TestReport",
                "nodeid": node,
                "when": when,
                "outcome": "failed" if called else "passed",
                "user_properties": [list(fact) for fact in facts] if called else [],
            }
        )
    rows.append({"$report_type": "SessionFinish", "exitstatus": 1})
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    assert main(["--report", str(path), "--json"]) == 0
    view = json.loads(capsys.readouterr().out)["profiles"]["profile"]
    assert view["source"]["invalid_observations"] == 0
    (attempt,) = view["attempts"]
    assert attempt["measurement_error"]["stage"] == failing
    assert attempt["measurement_error"]["ckr"] == 0x30
    assert [each["operation"] for each in attempt["observations"]] == ["C_FindObjects"] * searched
    assert len(attempt["validation"][0]["validations"]["objects"]) == searched


def test_more_validations_than_a_record_holds_are_no_complete_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(producer, "find_objects_exhaustive", lambda *_: list(range(70)))
    # The first ones have another class: they must not use up the room.
    monkeypatch.setattr(
        producer, "_read_object", lambda _r, _s, h: None if h < 3 else _validation(flag=1 << h % 60)
    )
    found, _ = producer.read_validations(None, 3)  # type: ignore[arg-type]
    assert len(found["objects"]) == 64
    row = _session_flags(1 << 61, found["objects"])
    assert row["mapping_complete"] is False


# --- the offline report --------------------------------------------------------------------


OBSERVATION = {
    "operation": "C_Digest",
    "mechanism": "CKM_SHA256",
    "parameters": {"message_length": 3},
    "ckr": 0,
    "behavior": "returned",
    "oracle": {"id": "public", "comparison": "match"},
    "context": {"call_shape": "single"},
}


def _report(path: Path, *records: Any, when: str = "call") -> Path:
    def phase(name: str, properties: list) -> dict[str, Any]:
        return {
            "$report_type": "TestReport",
            "nodeid": NODE,
            "when": name,
            "outcome": "passed",
            "user_properties": properties,
        }

    carried = [[VALIDATION_PROPERTY, record] for record in records]
    rows = [
        {"$report_type": "SessionStart"},
        phase("setup", carried if when == "setup" else []),
        phase(
            "call",
            [["pkcs11_characterization_v2", OBSERVATION], *(carried if when == "call" else [])],
        ),
        phase("teardown", carried),
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    path.write_bytes(b"".join(json.dumps(row).encode() + b"\n" for row in rows))
    return path


def test_the_report_shows_the_operation_and_its_indicator_separately(capsys, tmp_path) -> None:
    record = _record(
        _indicator("session_flags", 0, 0),
        _indicator("nss_session_status", 0, 0),
        objects=[_validation(flag=1, type=1, authority_type=1, level=1, module_id="Module 1")],
    )
    report = _report(tmp_path / "report.jsonl", record)
    assert main(["--report", str(report), "--json"]) == 0
    (attempt,) = json.loads(capsys.readouterr().out)["profiles"]["profile"]["attempts"]
    assert attempt["collection"] == "passed"
    assert attempt["observations"] == [OBSERVATION]
    (shown,) = attempt["validation"]
    assert {key: shown[key] for key in ("operation", "operation_ckr", "validations")} == {
        key: record[key] for key in ("operation", "operation_ckr", "validations")
    }
    assert shown["indicators"][0]["validations"] == ["not-indicated"]
    for mode in ([], ["--summary"]):
        assert main(["--report", str(report), *mode]) == 0
        text = capsys.readouterr().out
        assert "C_Digest CKM_SHA256: CKR_OK" in text
        assert "validation 1 not indicated" in text
        assert "no certificate" in text and "approved" not in text


def test_a_report_without_these_records_stays_as_it_was(capsys, tmp_path) -> None:
    report = _report(tmp_path / "report.jsonl")
    assert main(["--report", str(report), "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert "validation" not in document["profiles"]["profile"]["attempts"][0]
    assert main(["--report", str(report)]) == 0
    assert "alidation indicator" not in capsys.readouterr().out


def test_bad_and_foreign_records_are_counted_not_shown(capsys, tmp_path) -> None:
    good = _record(_indicator("session_flags", 0, 1))
    report = _report(tmp_path / "bad.jsonl", good, {"approved": True})
    assert main(["--report", str(report), "--json"]) == 0
    view = json.loads(capsys.readouterr().out)["profiles"]["profile"]
    assert view["source"]["invalid_observations"] == 1
    assert len(view["attempts"][0]["validation"]) == 1
    # A record of the setup says nothing about the call.
    report = _report(tmp_path / "setup.jsonl", good, when="setup")
    assert main(["--report", str(report), "--json"]) == 0
    view = json.loads(capsys.readouterr().out)["profiles"]["profile"]
    assert "validation" not in view["attempts"][0]


def test_equal_lines_are_counted_and_a_difference_is_named(capsys, tmp_path) -> None:
    pair = (_indicator("session_flags", 0, 1), _indicator("nss_session_status", 0, 0))
    records = [_record(*pair, objects=[], step=step) for step in (1, 2)]
    refused = _record(step=3, operation_ckr=5)
    assert main(["--report", str(_report(tmp_path / "report.jsonl", *records, refused))]) == 0
    lines = [
        line for line in capsys.readouterr().out.splitlines() if "C_Digest CKM_SHA256:" in line
    ]
    assert len(lines) == 2
    assert "bits 0x1 belong to no validation that is known" in lines[0]
    assert "the two ways differ for the last operation" in lines[0]
    assert lines[0].endswith("(2 times)")
    assert "CKR_GENERAL_ERROR; not asked" in lines[1]


def test_text_of_a_module_cannot_leave_its_line(capsys, tmp_path) -> None:
    record = _record(
        _indicator("session_flags", 0, 1),
        objects=[_validation(flag=1, module_id="a\n\x1b[31mb")],
    )
    assert main(["--report", str(_report(tmp_path / "report.jsonl", record))]) == 0
    text = capsys.readouterr().out
    assert "\x1b" not in text and "a\\n" in text


# --- the table of the NSS interface --------------------------------------------------------


def test_the_nss_table_has_the_packing_of_the_other_structures() -> None:
    """Its header is read inside the packed part of the PKCS#11 headers on Windows."""
    assert issubclass(vendor._Functions, _CKStructure)
    packed = sys.platform == "win32"
    offset = ctypes.sizeof(CK_VERSION) if packed else ctypes.sizeof(ctypes.c_void_p)
    assert vendor._Functions.NSC_NSSGetFIPSStatus.offset == offset
