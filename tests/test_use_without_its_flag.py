"""A refused mechanism is no broken promise if its flag for that use is not set."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import _plugin_report_attach as attach
from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.core import request_history
from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified
from pkcs11_check.core.merge import merge_shard_dirs
from pkcs11_check.raw import recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.metadata_std import FUNCTION_SIGNATURES
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.testcases import conftest as shared
from pkcs11_check.testcases._mechanism_requirements import FLAG_OF_FUNCTION
from pkcs11_check.testcases._probes import session as probe_session
from pkcs11_check.testcases._unjudged_refusal import note_uses_in_probe, refused_call_from
from tests._scripted_objects import through_the_call_layer
from tests.test_request_history import _load, _run_plain, _verdicts
from tests.test_request_history import _run as _run_files

INVALID, OK = int(ck.CKR_MECHANISM_INVALID), int(ck.CKR_OK)
CBC, GCM = int(ck.CKM_AES_CBC), int(ck.CKM_AES_GCM)


class _Module:
    """Refuses every use with ``code``. ``flags`` are those of all mechanisms."""

    def __init__(self, code: int = INVALID, flags: int = 0) -> None:
        self.code, self.flags, self.info_code = code, flags, OK
        for name in FLAG_OF_FUNCTION:
            setattr(self, name, lambda *_a: self.code)

    def C_DestroyObject(self, *_args: Any) -> int:  # noqa: N802
        return OK

    def C_GetMechanismList(self, _slot: int, out: Any, count: Any) -> int:  # noqa: N802
        count._obj.value = 1
        if out is not None:
            out[0] = CBC
        return OK

    def C_GetMechanismInfo(self, _slot: int, _mechanism: int, out: Any) -> int:  # noqa: N802
        out._obj.flags = self.flags
        return self.info_code


class _Session:
    """What the session fixture gives, for a token that lists every mechanism."""

    def __init__(self, module: _Module) -> None:
        self.raw, self.sh, self.slot_id = through_the_call_layer(module), 1, 0

    def advertised_mechanism_id(self, mechanism: int) -> int:
        return mechanism

    def has_mechanism_flag(self, mechanism: int, flag: int) -> bool:
        return bool(recipes.get_mechanism_info(self.raw, 0, mechanism)["flags"] & flag)


def _run(test: Callable[[Any], None], rs: Any) -> tuple[str, str]:
    """Run ``test`` and what the plugin makes of its end: the outcome and its text."""
    ended: BaseException | None = None
    try:
        test(rs)
    except (AssertionError, pytest.fail.Exception) as exc:  # XFailed is a Failed
        ended = exc
    report = SimpleNamespace(when="call", outcome="passed", longrepr=None, user_properties=[])
    if isinstance(ended, pytest.xfail.Exception):
        report.outcome, report.wasxfail = "skipped", str(ended)
    elif ended is not None:
        report.outcome = "failed"
    call: Any = SimpleNamespace(excinfo=None if ended is None else SimpleNamespace(value=ended))
    item: Any = SimpleNamespace(funcargs={"p11_raw_session": rs})
    attach._judge_unjudged_refusal(item, report, call)
    attach._skip_use_without_its_flag(item, report, call)
    attach._apply_recorded_outcome(report, C.get_records())
    if hasattr(report, "wasxfail"):
        return "xfail", report.wasxfail
    longrepr: Any = report.longrepr
    return report.outcome, longrepr[2] if isinstance(longrepr, tuple) else str(longrepr)


def _start(rs: Any, function: str = "C_EncryptInit", mechanism: int = CBC) -> int:
    packed = mech_simple(ck.CKM(mechanism))
    more = (7,) if FUNCTION_SIGNATURES[function][2:3] == ["CK_OBJECT_HANDLE"] else ()
    return int(getattr(rs.raw, function)(rs.sh, packed.byref(), *more))


def _not_judged(rs: Any) -> None:
    rv.expect_rv(_start(rs), ck.CKR_OK)


def _judged_by_the_test(rs: Any) -> None:
    try:
        _not_judged(rs)
    except rv.CkrAssertionError as exc:
        shared.xfail_if_known_ckr(exc, (INVALID,), "AES-CBC advertised but not operational")


def _judged_by_the_code(rs: Any) -> None:
    """Expects another refusal, and cleans up before it gives the verdict."""
    code = _start(rs)
    rs.raw.C_DestroyObject(rs.sh, 7)
    shared.classify_negative_rv(code, (ck.CKR_MECHANISM_PARAM_INVALID,), label="bad IV")


def _judged_without_the_code(rs: Any) -> None:
    try:
        _not_judged(rs)
    except rv.CkrAssertionError as exc:
        C.xfail_as("not_operational", label="tag of 96 bits", summary=f"refused: {exc}")


_WAYS = pytest.mark.parametrize(
    "test", [_not_judged, _judged_by_the_test, _judged_by_the_code, _judged_without_the_code]
)


def test_the_table_has_every_function_that_takes_a_mechanism() -> None:
    takes_one = {name for name, args in FUNCTION_SIGNATURES.items() if "CK_MECHANISM_PTR" in args}
    assert takes_one - {"C_DigestXofInit"} == set(FLAG_OF_FUNCTION)


@_WAYS
def test_without_the_flag_it_is_a_skip(test: Callable[[Any], None]) -> None:
    outcome, text = _run(test, _Session(_Module()))
    assert outcome == "skipped"
    assert "C_EncryptInit" in text and "CKM_AES_CBC" in text and "CKF_ENCRYPT" in text
    assert not C.get_records()


@_WAYS
def test_with_the_flag_it_is_an_expected_failure(test: Callable[[Any], None]) -> None:
    assert _run(test, _Session(_Module(flags=int(ck.CKF_ENCRYPT))))[0] == "xfail"
    C.clear()
    assert _run(test, _Session(_Module(flags=int(ck.CKF_DECRYPT))))[0] == "skipped"


@_WAYS
@pytest.mark.parametrize(
    ("code", "outcome"), [(ck.CKR_MECHANISM_INVALID, "xfail"), (ck.CKR_DEVICE_ERROR, "failed")]
)
def test_an_unknown_flag_excuses_nothing(
    test: Callable[[Any], None], code: int, outcome: str
) -> None:
    """A fault of the module in the answer about the flags is a finding of its own."""
    module = _Module()
    module.info_code = int(code)
    assert _run(test, _Session(module))[0] == outcome


@_WAYS
def test_a_module_that_tells_no_flags_is_not_excused(test: Callable[[Any], None]) -> None:
    rs = _Session(_Module())
    del rs.raw._funcs["C_GetMechanismInfo"]
    with pytest.raises(AttributeError):
        rs.has_mechanism_flag(CBC, int(ck.CKF_ENCRYPT))
    assert _run(test, rs)[0] == "xfail"


@_WAYS
@pytest.mark.parametrize(
    "code", [ck.CKR_DEVICE_ERROR, ck.CKR_KEY_TYPE_INCONSISTENT, 0x1234, 0x80000001]
)
def test_no_other_code_is_excused(test: Callable[[Any], None], code: int) -> None:
    assert _run(test, _Session(_Module(int(code))))[0] in ("failed", "xfail")


@_WAYS
def test_a_use_that_worked_before_is_there(test: Callable[[Any], None]) -> None:
    module = _Module(OK)
    rs = _Session(module)
    _start(rs)
    module.code = INVALID
    assert _run(test, rs)[0] in ("failed", "xfail")
    C.clear()
    other = _run(lambda each: rv.expect_rv(_start(each, mechanism=GCM), ck.CKR_OK), rs)
    assert other[0] == "skipped", "another mechanism proves nothing"


@_WAYS
def test_another_finding_of_the_test_stays(test: Callable[[Any], None]) -> None:
    def with_a_finding(rs: Any) -> None:
        C.record_as("wrong_result", kind="crypto", label="wrong ciphertext")
        test(rs)

    assert _run(with_a_finding, _Session(_Module()))[0] == "failed"


def test_a_device_error_after_the_refusal_is_a_failure() -> None:
    def goes_on(rs: Any) -> None:
        try:
            _not_judged(rs)
        except rv.CkrAssertionError:
            rv.expect_rv(int(ck.CKR_DEVICE_ERROR), ck.CKR_OK, operation="C_SignInit")

    assert _run(goes_on, _Session(_Module()))[0] == "failed"


@pytest.mark.parametrize("function", sorted(FLAG_OF_FUNCTION))
def test_every_function_asks_for_its_own_flag(function: str) -> None:
    refused = rv.CkrAssertionError("refused", INVALID, function)
    refused.called, refused.mechanism, refused.wanted_ok = function, CBC, True

    def test(_rs: Any) -> None:
        raise refused

    own = FLAG_OF_FUNCTION[function]
    assert _run(test, _Session(_Module(flags=0xFFFFFFFF & ~own)))[0] == "skipped"
    assert _run(test, _Session(_Module(flags=own)))[0] == "xfail"


# --- Calls in a probe process ------------------------------------------------------------


def _report(path: Path, *rows: tuple[str, int, int]) -> str:
    counted = [["module", function, code, 1, mechanism] for function, mechanism, code in rows]
    path.write_text(json.dumps({"call_counters": counted}), encoding="utf-8")
    return str(path)


def _code_from_the_probe(_rs: Any) -> None:
    shared.classify_negative_rv(INVALID, (ck.CKR_ARGUMENTS_BAD,), label="bad length")


def test_every_refused_call_of_a_probe_must_lack_its_flag(tmp_path: Path) -> None:
    rs = _Session(_Module())
    assert _run(_code_from_the_probe, rs)[0] == "xfail"
    C.clear()
    note_uses_in_probe(_report(tmp_path / "one", ("C_DeriveKey", CBC, INVALID)))
    outcome, text = _run(_code_from_the_probe, rs)
    assert outcome == "skipped" and "C_DeriveKey" in text and "CKF_DERIVE" in text
    C.clear()
    both = ("C_DeriveKey", CBC, INVALID), ("C_WrapKey", CBC, INVALID)
    note_uses_in_probe(_report(tmp_path / "two", *both))
    outcome, text = _run(_code_from_the_probe, rs)
    assert outcome == "skipped" and "CKF_DERIVE" in text and "CKF_WRAP" in text
    C.clear()
    note_uses_in_probe(_report(tmp_path / "again", *both))
    half = _Session(_Module(flags=int(ck.CKF_WRAP)))
    assert _run(_code_from_the_probe, half)[0] == "xfail", "either of them may be meant"


def _record(reason: Any, actual: str | None, summary: str = "") -> C.Classification:
    outcome, severity = C.derive_verdict(reason, None)
    return C.Classification(
        reason=reason, outcome=outcome, severity=severity, actual_ckr=actual, summary=summary
    )


@pytest.mark.parametrize(
    ("record", "outcome"),
    [
        (_record("not_operational", "CKR_MECHANISM_INVALID"), "skipped"),
        (_record("honest_deviation", "CKR_MECHANISM_INVALID"), "skipped"),
        (_record("not_operational", None, "setup failed: CKR_MECHANISM_INVALID"), "skipped"),
        (_record("honest_deviation", None, "wanted: CKR_MECHANISM_INVALID"), "xfail"),
        (_record("not_operational", None, "CKR_MECHANISM_INVALID, then no key"), "xfail"),
        (_record("not_operational", "CKR_DEVICE_ERROR"), "xfail"),
    ],
)
def test_a_record_that_a_probe_reader_builds(
    tmp_path: Path, record: C.Classification, outcome: str
) -> None:
    record = dataclasses.replace(record)  # the calls are noted on the record itself
    note_uses_in_probe(_report(tmp_path / "one", ("C_DeriveKey", CBC, INVALID)))

    def test(_rs: Any) -> None:
        C.record(record)
        C.raise_for_record(record)

    assert _run(test, _Session(_Module()))[0] == outcome


def test_a_probe_that_went_on_has_several_records(tmp_path: Path) -> None:
    def test(_rs: Any) -> None:
        first = _record("not_operational", "CKR_MECHANISM_INVALID")
        C.record(first)
        C.record(_record("not_operational", "CKR_MECHANISM_INVALID"))
        if more:
            C.record(_record("not_operational", "CKR_KEY_SIZE_RANGE"))
        C.raise_for_record(first)

    path = _report(tmp_path / "one", ("C_DeriveKey", CBC, INVALID))
    for more, outcome in ((False, "skipped"), (True, "xfail")):
        C.clear()
        note_uses_in_probe(path)
        assert _run(test, _Session(_Module()))[0] == outcome


def test_the_next_test_starts_without_refusals(tmp_path: Path) -> None:
    _start(_Session(_Module()))
    note_uses_in_probe(_report(tmp_path / "one", ("C_DeriveKey", CBC, INVALID)))
    assert rv.refused_mechanisms == {("C_EncryptInit", CBC), ("C_DeriveKey", CBC)}
    C.clear()
    assert not rv.refused_mechanisms


@pytest.mark.parametrize("opens", [True, False])
def test_a_test_without_a_session_gets_one_for_the_question(opens: bool) -> None:
    asked: list[str] = []

    def getfixturevalue(name: str) -> Any:
        asked.append(name)
        if not opens:
            raise rv.CkrAssertionError("no session", int(ck.CKR_SESSION_COUNT), "C_OpenSession")
        return _Session(_Module())

    item: Any = SimpleNamespace(
        funcargs={}, _request=SimpleNamespace(getfixturevalue=getfixturevalue)
    )
    flag = int(ck.CKF_ENCRYPT)
    assert attach._token_has_flag(item, CBC, flag) is (False if opens else None)
    assert asked == ["p11_raw_session"]


@pytest.mark.parametrize("function", ["C_DeriveKey", "C_EncryptInit"])
def test_what_worked_in_a_probe_is_there(tmp_path: Path, function: str) -> None:
    note_uses_in_probe(_report(tmp_path / "works", (function, CBC, OK)))
    note_uses_in_probe(_report(tmp_path / "refuses", (function, CBC, INVALID)))
    assert _run(_code_from_the_probe, _Session(_Module()))[0] == "xfail"


@pytest.mark.parametrize(
    ("flags", "info_code", "outcome"),
    [
        (0, OK, "skipped"),
        (int(ck.CKF_ENCRYPT), OK, "xfail"),
        (0, int(ck.CKR_DEVICE_ERROR), "xfail"),
    ],
)
def test_a_probe_asks_for_the_flag_itself(
    capsys: pytest.CaptureFixture[str], flags: int, info_code: int, outcome: str
) -> None:
    module = _Module(flags=flags)
    module.info_code = info_code
    rs = _Session(module)
    with pytest.raises(rv.CkrAssertionError) as refused:
        _not_judged(rs)
    probe_session._emit_refused_call(rs.raw, 0, refused.value)
    told = refused_call_from(capsys.readouterr().out)
    assert told is not None

    def parent(_rs: Any) -> None:
        raise told

    assert _run(parent, None)[0] == outcome  # the parent has no session


# --- Several test files ------------------------------------------------------------------

_USES = """
import json, pytest
from pkcs11_check.classification import xfail_as
from pkcs11_check.raw import rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases._unjudged_refusal import note_uses_in_probe

INVALID, CBC, GCM = ck.CKR_MECHANISM_INVALID, int(ck.CKM_AES_CBC), int(ck.CKM_AES_GCM)

class Token:
    def has_mechanism_flag(self, mechanism, flag):
        return False

@pytest.fixture
def p11_raw_session():
    return Token()

def in_a_probe(path, function, code):
    row = ["module", function, int(code), 1, CBC]
    path.write_text(json.dumps({"call_counters": [row]}), encoding="utf-8")
    note_uses_in_probe(str(path))

def refuse(function, mechanism):
    rv.refused_mechanisms.add((function, mechanism))
    xfail_as("not_operational", label="a use", operation=function, expected=ck.CKR_OK,
             actual=INVALID, summary="a use is refused")
"""
_ACCEPTS_USES = """
def test_accepted(tmp_path):
    rv.note_accepted(rv.Asked("C_SignInit", CBC))
    in_a_probe(tmp_path / "one", "C_DeriveKey", ck.CKR_OK)
"""
_REFUSES_USES = """
def test_same(p11_raw_session): refuse("C_SignInit", CBC)
def test_same_in_a_probe(p11_raw_session, tmp_path):
    in_a_probe(tmp_path / "one", "C_DeriveKey", INVALID)
    refuse("C_DeriveKey", CBC)
def test_other_function(p11_raw_session): refuse("C_EncryptInit", CBC)
def test_other_mechanism(p11_raw_session): refuse("C_SignInit", GCM)
"""
_FOUND = {
    "test_same": "xfailed",
    "test_same_in_a_probe": "xfailed",
    "test_other_function": "skipped",
    "test_other_mechanism": "skipped",
}


def _uses(folder: Path, *texts: str) -> list[str]:
    folder.mkdir()
    files = [folder / f"test_{name}.py" for name, _text in zip("ab", texts, strict=False)]
    for file, text in zip(files, texts, strict=True):
        file.write_text(_USES + text, encoding="utf-8")
    # The plugin judges only tests of the framework itself, so these have to pass for some.
    own = "from pkcs11_check import plugin\nplugin._is_testcase_item = lambda item: True\n"
    (folder / "conftest.py").write_text(own, encoding="utf-8")
    return [str(file) for file in files]


def _found(out: Path) -> tuple[dict[str, str], str]:
    results = _load(out / "results.json")
    verdicts = _verdicts(results, out / "report.jsonl")
    summary = results["summary"]
    assert not summary["failed"]
    told = list(verdicts.values())
    assert [summary[each] for each in ("xfailed", "skipped")] == [
        told.count(each) for each in ("xfailed", "skipped")
    ]
    found = {name.rpartition("::")[2]: outcome for name, outcome in verdicts.items()}
    found.pop("test_accepted", None)
    return found, json.dumps(results)


def test_one_file_that_accepts_and_refuses(tmp_path: Path) -> None:
    out = tmp_path / "out"
    assert _run_files(out, _uses(tmp_path / "suite", _ACCEPTS_USES + _REFUSES_USES))[0] == 0
    assert _found(out)[0] == _FOUND


@pytest.mark.parametrize("workers", [0, 2])
def test_an_earlier_file_that_had_the_use_makes_the_skip_an_expected_failure(
    tmp_path: Path, workers: int
) -> None:
    """The result does not depend on whether one process ran both."""
    out = tmp_path / "out"
    files = _uses(tmp_path / "suite", _ACCEPTS_USES, _REFUSES_USES)
    assert _run_files(out, files, workers)[0] == 0
    found, told = _found(out)
    assert found == _FOUND
    assert "CKF_SIGN is not set; the module accepted this use earlier in this run, in " in told
    assert "test_a.py::test_accepted" in told


def test_a_later_file_changes_nothing(tmp_path: Path) -> None:
    out = tmp_path / "out"
    _run_files(out, _uses(tmp_path / "suite", _REFUSES_USES, _ACCEPTS_USES))
    assert set(_found(out)[0].values()) == {"skipped"}


def test_so_it_is_in_one_process_and_with_shards(tmp_path: Path) -> None:
    files = _uses(tmp_path / "suite", _ACCEPTS_USES, _REFUSES_USES)
    outs = [tmp_path / "shard0", tmp_path / "shard1"]
    for out, file in zip(outs, files, strict=True):
        assert _run_files(out, [file])[0] == 0
    merge_shard_dirs(outs, tmp_path / "merged")
    assert _found(tmp_path / "merged")[0] == _FOUND
    plain = tmp_path / "plain"
    _run_plain(plain, *files)
    log = plain / "report.jsonl"
    before = log.read_bytes()
    assert not request_history.settle_log(log) and log.read_bytes() == before
    postprocess_jsonl_to_unified(log, plain / "results.json")
    assert _found(plain)[0] == _FOUND
