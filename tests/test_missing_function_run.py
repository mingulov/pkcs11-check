"""A module that loses a function in the middle of a run, seen through the real runner.

The files run in real test processes, in a folder named ``testcases``: so the plugin judges
them like the test cases of the framework. Each process has a token of its own, in Python.
"""

from __future__ import annotations

import json
import textwrap
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.test_cmd import _assemble_json_artifacts_from_jsonl
from pkcs11_check.core._jsonl_extract import postprocess_jsonl_to_unified
from pkcs11_check.core._run_units import IsolatedReportConfig
from pkcs11_check.core.request_history import settle_log
from tests.test_request_history import _load, _run, _run_plain, _verdicts

pytestmark = [pytest.mark.timeout(300), pytest.mark.independent_tests]

_CONFTEST = f"""
import sys
sys.path.insert(0, {str(Path(__file__).parents[1])!r})
import pytest
from pkcs11_check.raw import types_std as ck
from tests._scripted_objects import ObjectStore, session, through_the_call_layer

class Module(ObjectStore):
    gone = False
    def C_Finalize(self, _reserved): return int(ck.CKR_OK)
    def __getattribute__(self, name):
        found = super().__getattribute__(name)
        if not name.startswith("C_") or name == "C_Finalize": return found
        return lambda *args: int(ck.CKR_FUNCTION_NOT_SUPPORTED) if self.gone else found(*args)

@pytest.fixture(name="module", scope="session")
def _module(): return Module()

@pytest.fixture
def p11_raw_session(module): return session(through_the_call_layer(module))
"""
_HEAD = """
import pytest
from pkcs11_check.classification import xfail_as
from pkcs11_check.raw import recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases._unjudged_refusal import missing_call_behind, skip_missing

AES = {ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: ck.CKK_AES, ck.CKA_VALUE: b"k" * 16}
DATA = {ck.CKA_CLASS: ck.CKO_DATA, ck.CKA_VALUE: b"v"}
def make(rs, attrs): return recipes.create_object(rs.raw, 1, attrs)
def key(rs): return recipes.gen_aes_key(rs.raw, 1)
def search(rs): return recipes.find_objects(rs.raw, 1)
"""
_WORKS = """
def test_works(p11_raw_session):
    rs = p11_raw_session
    data = make(rs, DATA)
    recipes.copy_object(rs.raw, 1, data, {ck.CKA_TOKEN: False})
    recipes.set_attributes(rs.raw, 1, data, {ck.CKA_LABEL: "x"})
    assert search(rs)
    recipes.destroy_object(rs.raw, 1, data)
"""
#: Each test makes a key while the module still works. Then the function is gone.
_REFUSED = """
@pytest.fixture
def rs(p11_raw_session, module):
    module.gone = False
    p11_raw_session.key = key(p11_raw_session)
    module.gone = True
    return p11_raw_session

def test_import(rs): make(rs, DATA)
def test_other_value(rs): make(rs, DATA | {ck.CKA_VALUE: b"w"})
def test_import_with_a_skip(rs):
    try: make(rs, DATA)
    except CkrAssertionError: pytest.skip("no data objects")
def test_import_with_an_expected_failure(rs):
    try: make(rs, DATA)
    except CkrAssertionError as exc:
        xfail_as("not_operational", label="data", operation="C_CreateObject", actual=exc.rv)
def test_import_with_a_remembered_refusal(rs):
    try: make(rs, DATA)
    except CkrAssertionError as exc: call = missing_call_behind(exc)
    skip_missing("no data objects", call)
def test_search(rs): search(rs)
@pytest.fixture
def found(rs): return search(rs)
def test_search_in_a_fixture(found): pass

def test_new_token_object(rs): make(rs, DATA | {ck.CKA_TOKEN: True})
def test_new_private_object(rs): make(rs, DATA | {ck.CKA_PRIVATE: True})
def test_new_class(rs): make(rs, AES)
def test_new_class_with_an_expected_failure(rs):
    try: make(rs, AES)
    except CkrAssertionError as exc:
        xfail_as("not_operational", label="AES", operation="C_CreateObject", actual=exc.rv)
def test_new_class_refused_on_purpose(rs):
    try: make(rs, AES)
    except CkrAssertionError as exc:
        xfail_as("nonspec_reject", label="AES", operation="C_CreateObject", actual=exc.rv)
def test_new_copy(rs): recipes.copy_object(rs.raw, 1, rs.key, {ck.CKA_TOKEN: False})
def test_new_set(rs): recipes.set_attributes(rs.raw, 1, rs.key, {ck.CKA_LABEL: "x"})
def test_new_destroy(rs): recipes.destroy_object(rs.raw, 1, rs.key)
"""
_EXPECTED = {
    "test_import": "failed",
    "test_other_value": "failed",
    "test_import_with_a_skip": "failed",
    "test_import_with_an_expected_failure": "failed",
    "test_import_with_a_remembered_refusal": "failed",
    "test_search": "failed",
    "test_search_in_a_fixture": "error",
    "test_new_token_object": "skipped",
    "test_new_private_object": "skipped",
    "test_new_class": "skipped",
    "test_new_class_with_an_expected_failure": "skipped",
    "test_new_class_refused_on_purpose": "xfailed",
    "test_new_copy": "skipped",
    "test_new_set": "skipped",
    "test_new_destroy": "skipped",
}
_LOST = "[C_CreateObject for CKO_DATA: CKR_FUNCTION_NOT_SUPPORTED]"


@pytest.fixture(name="units")
def _units(tmp_path: Path) -> list[str]:
    return _suite(tmp_path, {"test_a.py": _WORKS, "test_b.py": _REFUSED})


def _suite(tmp_path: Path, bodies: dict[str, str]) -> list[str]:
    folder = tmp_path / "testcases"
    folder.mkdir()
    (folder / "conftest.py").write_text(_CONFTEST, encoding="utf-8")
    for name, body in bodies.items():
        (folder / name).write_text(_HEAD + textwrap.dedent(body), encoding="utf-8")
    return [str(folder / name) for name in bodies]


def _run_all(out: Path, units: list[str], workers: int | None) -> None:
    """With None in one process, and then compared as `--isolation none` does it."""
    if workers is None:
        _run_plain(out, *units)
        settle_log(out / "report.jsonl")
        postprocess_jsonl_to_unified(out / "report.jsonl", out / "results.json")
    else:
        _run(out, units, workers)


def _reasons(report: Path) -> dict[str, str]:
    """The reason of the last classification of each test, from the report log."""
    found = {}
    for line in report.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        for name, value in record.get("user_properties") or ():
            if name == "pkcs11_classification":
                found[record["nodeid"].rsplit("::", 1)[-1]] = value[-1]["reason"]
    return found


@pytest.mark.parametrize("workers", [None, 0, 2], ids=["one-process", "files", "two-workers"])
def test_what_worked_before_is_not_missing(
    tmp_path: Path, units: list[str], workers: int | None
) -> None:
    out = tmp_path / "out"
    _run_all(out, units, workers)
    results = _load(out / "results.json")
    found = {
        name.split("::")[1]: end for name, end in _verdicts(results, out / "report.jsonl").items()
    }
    assert found == _EXPECTED | {"test_works": "passed"}
    reasons = _reasons(out / "report.jsonl")
    lost = {name for name, end in _EXPECTED.items() if end in ("failed", "error")}
    assert {name for name, reason in reasons.items() if reason == "self_contradiction"} == lost


def test_a_module_that_never_had_it_costs_only_skips(tmp_path: Path, units: list[str]) -> None:
    out = tmp_path / "out"
    code, _shown = _run(out, units[1:])
    results = _load(out / "results.json")
    ends = set(_verdicts(results, out / "report.jsonl").values())
    assert code == 0 and ends == {"skipped", "xfailed"}
    (unit,) = results["units"]
    assert any(_LOST in reason for reason in unit["skip_reasons"])


_REMEMBERED = """
seen = []

def ask(rs):
    if not seen:
        try: make(rs, DATA)
        except CkrAssertionError as exc: seen.append(missing_call_behind(exc))
    skip_missing("no data objects", seen[0])
def test_refused(p11_raw_session, module):
    module.gone = True
    try: ask(p11_raw_session)
    finally: module.gone = False
def test_works(p11_raw_session): make(p11_raw_session, DATA)
def test_remembers(p11_raw_session): ask(p11_raw_session)
"""


@pytest.mark.parametrize("workers", [None, 0], ids=["one-process", "files"])
@pytest.mark.parametrize("earlier", [False, True])
def test_a_remembered_refusal_counts_where_it_came(
    tmp_path: Path, workers: int | None, earlier: bool
) -> None:
    """Not in each test that remembers it. A function that works later was never missing."""
    bodies = {"test_a.py": _WORKS} if earlier else {}
    units = _suite(tmp_path, bodies | {"test_b.py": _REMEMBERED})
    out = tmp_path / "out"
    _run_all(out, units, workers)
    found = _verdicts(_load(out / "results.json"), out / "report.jsonl")
    ends = {name: end for name, end in found.items() if name.startswith("test_b.py")}
    refused, remembers = (ends[f"test_b.py::test_{each}"] for each in ("refused", "remembers"))
    assert refused == "failed", "the next test had the same request accepted"
    # In one process the memory has the judgment of its time. The end of a run by file changes
    # only the test in which the refusal came.
    assert remembers == ("failed" if earlier and workers is None else "skipped")


@pytest.mark.parametrize("workers", [None, 0, 2], ids=["one-process", "files", "two-workers"])
def test_what_works_later_was_not_missing(tmp_path: Path, workers: int | None) -> None:
    """The module says once that it has no function, for example because of a lost connection."""
    refused = _REFUSED.split("def test_other_value(")[0] + "def test_key(rs): make(rs, AES)\n"
    accepted = """
    def test_ok(p11_raw_session, module):
        module.gone = False
        make(p11_raw_session, DATA)
    """
    units = _suite(tmp_path, {"test_a.py": refused, "test_b.py": accepted})
    out = tmp_path / "out"
    _run_all(out, units, workers)
    found = _verdicts(_load(out / "results.json"), out / "report.jsonl")
    assert found == {
        "test_a.py::test_import": "failed",
        "test_a.py::test_key": "skipped",  # no other test had this kind of object accepted
        "test_b.py::test_ok": "passed",
    }
    assert "later in this run, in" in (out / "report.jsonl").read_text(encoding="utf-8")


_ONE = "def test_no(rs): make(rs, AES)\n"


def _said(text: str) -> tuple[bool, bool, bool]:
    text = " ".join(text.split())
    answered = "C_CreateObject answered CKR_FUNCTION_NOT_SUPPORTED in 1 test" in text
    return answered, "worked in others" in text, "does not support" in text


def test_the_notice_knows_what_worked_in_other_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fixture = _REFUSED.split("def test_import(")[0]
    units = _suite(tmp_path, {"test_a.py": _WORKS, "test_b.py": fixture + _ONE})
    out = tmp_path / "out"
    for resume in (False, True):  # nothing is left to run the second time
        _run(out, units, resume=resume)
        said = capsys.readouterr().err
        assert _said(said) == (True, True, False), said
    plain = tmp_path / "plain"
    _run_plain(plain, *units)
    capsys.readouterr()
    _assemble_json_artifacts_from_jsonl(
        plain / "report.jsonl",
        str(tmp_path / "again" / "results.json"),
        {},
        junit_path=tmp_path / "junit.xml",
    )
    said = capsys.readouterr().err
    assert _said(said) == (True, True, False), said
    told = [each.text or "" for each in ET.parse(tmp_path / "junit.xml").iter("system-out")]
    assert [_said(each) for each in told if "C_CreateObject" in each] == [(True, True, False)]


def test_without_the_counts_the_notice_says_only_the_answer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fixture = _REFUSED.split("def test_import(")[0]
    units = _suite(tmp_path, {"test_a.py": _WORKS, "test_b.py": fixture + _ONE})
    xml = tmp_path / "junit.xml"
    more: dict[str, Any] = {"report_config": IsolatedReportConfig("junit", xml)}
    _run(tmp_path / "out", units, **more)
    assert _said(capsys.readouterr().err) == (True, False, False)
    told = [each.text or "" for each in ET.parse(xml).getroot().iter("system-out")]
    assert [_said(each) for each in told if "C_CreateObject" in each] == [(True, False, False)]
