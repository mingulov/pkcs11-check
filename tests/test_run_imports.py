"""A module that stops taking objects between two files, and correct ones that take only some.

The files run with the real runner and the real negotiation of imports, on a stand-in module.
"""

from __future__ import annotations

import re
import textwrap
from pathlib import Path

import pytest

from pkcs11_check.core._durability_io import COUNTERS_DIR_ENV
from pkcs11_check.core.provider_workers import WORKER_ENV
from tests.test_request_history import _load, _run, _run_plain, _verdicts

pytestmark = [pytest.mark.timeout(300), pytest.mark.independent_tests]


@pytest.fixture(autouse=True)
def _folder_of_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The command line makes one for every run with test processes."""
    folder = tmp_path / "counters"
    folder.mkdir()
    monkeypatch.setenv(COUNTERS_DIR_ENV, str(folder))


_MODULE = f"""
import ctypes, os, time
from pathlib import Path
from types import SimpleNamespace
from pkcs11_check.raw import known_state
from pkcs11_check.raw import types_std as ck
from pkcs11_check.classification import xfail_as
from pkcs11_check.raw.recipes import create_object
from pkcs11_check.testcases._import_negotiation import RefusedImportError, create_object_negotiated

known_state.session_opened(1, 0, True)
known_state.logged_in(1, int(ck.CKU_USER))
WORKERS = {WORKER_ENV!r} in os.environ
HERE = Path(__file__)

def read(attrs, count):
    return {{a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}}

class Module:
    \"\"\"Each object that this file made is there until it is destroyed.\"\"\"
    live, last, found = {{}}, 6, []
    def C_CreateObject(self, _session, attrs, count, handle):
        sent = read(attrs, count)
        same = [any(sent.get(a, 0) == each.get(a) for each in self.live.values()) for a in UNIQUE]
        if any(same) or not takes(sent[int(ck.CKA_VALUE)]):
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        Module.last += 1
        self.live[self.last] = sent
        handle._obj.value = self.last
        return int(ck.CKR_OK)
    def C_DestroyObject(self, _session, handle):
        self.live.pop(handle)
        return int(ck.CKR_OK)
    def C_FindObjectsInit(self, _session, attrs, count):
        asked = read(attrs, count).items()
        Module.found = [each for each, its in self.live.items() if asked <= its.items()]
        return int(ck.CKR_OK)
    def C_FindObjects(self, _session, handles, room, count):
        for place, each in enumerate(self.found[:room]):
            handles[place] = each
        count._obj.value = len(self.found[:room])
        Module.found = self.found[room:]
        return int(ck.CKR_OK)
    def C_FindObjectsFinal(self, _session): return int(ck.CKR_OK)

UNIQUE = []
SHARED = SimpleNamespace(raw=Module(), sh=1, reopen=print, refused_imports={{}})

def template(value, key_type=ck.CKK_AES, key_class=ck.CKO_SECRET_KEY, **more):
    attrs = {{ck.CKA_CLASS: key_class, ck.CKA_KEY_TYPE: key_type}}
    attrs |= {{ck.CKA_TOKEN: False, ck.CKA_VALUE: bytes(value)}}
    return attrs | {{getattr(ck, name): each for name, each in more.items()}}

def store(*args, rs=None, **more):
    rs = rs or SimpleNamespace(raw=Module(), sh=1)
    try:
        create_object_negotiated(rs, template(*args, **more))
    except RefusedImportError as exc:
        if exc.accepted_before:
            raise
        xfail_as("not_operational", label="an import", operation="C_CreateObject",
                 expected=ck.CKR_OK, actual=exc.rv, summary="an import is refused")

def both_tokens_were_used():
    HERE.with_suffix(".done").touch()
    until = time.monotonic() + 30
    while WORKERS and len(list(HERE.parent.glob("*.done"))) < 2 and time.monotonic() < until:
        time.sleep(0.05)
"""
_FIRST = """
def takes(value): return {takes}
def test_taken():
    store({value})
    both_tokens_were_used()
"""
_LATER = """
def takes(value): return {takes}
def test_one(): store({value})
def test_two(): store({value})
"""
_MODES = ["file", "mixed", "test", "2 workers"]


def _run_files(folder: Path, mode: str, **files: str) -> tuple[int, dict[str, str]]:
    suite = folder / "suite"
    suite.mkdir(parents=True)
    units = []
    for name, body in files.items():
        path = suite / f"test_{name}.py"
        path.write_text(_MODULE + textwrap.dedent(body), encoding="utf-8")
        tests = re.findall(r"def (test_\w+)", body)
        units += [f"{path}::{test}" for test in tests] if mode == "test" else [str(path)]
    out = folder / "out"
    if mode == "none":
        _run_plain(out, *units)
        code, shown = 0, ""
    elif mode == "2 workers":
        code, shown = _run(out, units, 2)
    else:
        code, shown = _run(out, units, granularity=mode)
    results = _load(out / "results.json")
    if results["summary"].get("incomplete"):  # A process that ended early gives no verdict.
        pytest.fail(f"the run is incomplete, exit code {code}:\n{shown}\n{results['units']}")
    return code, _verdicts(results, out / "report.jsonl")


@pytest.mark.parametrize("mode", _MODES)
def test_a_module_that_stops_taking_objects_fails(tmp_path: Path, mode: str) -> None:
    """Also for a key of another size than any that it took: it takes no key any more."""
    first = _FIRST.format(takes="True", value="range(16)")
    later = _LATER.format(takes="False", value="range(32)")
    code, found = _run_files(tmp_path, mode, a=first, b=first, c=later, d=later)
    assert code == 1
    assert found == {
        "test_a.py::test_taken": "passed",
        "test_b.py::test_taken": "passed",
        **{f"test_{name}.py::test_{n}": "failed" for name in "cd" for n in ("one", "two")},
    }


_PARITY = "all(byte.bit_count() % 2 for byte in value)"
_GOOD, _BAD = (
    f"(b ^ ({odd} - b.bit_count() % 2 + 2) % 2 for b in range(9, 201, 8)), ck.CKK_DES3"
    for odd in (1, 0)
)


@pytest.mark.parametrize("mode", ["none", *_MODES])
@pytest.mark.parametrize(
    ("takes", "accepted", "refused"),
    [
        ("len(value) != 24", "range(16)", "range(24)"),
        (_PARITY, _GOOD, _BAD),
        (
            "value[:32] != value[32:]",
            "range(64), ck.CKK_AES_XTS",
            "[*range(32)] * 2, ck.CKK_AES_XTS",
        ),
    ],
    ids=["size", "parity", "equal-halves"],
)
def test_a_module_that_refuses_only_some_keys_is_not_blamed(
    tmp_path: Path, mode: str, takes: str, accepted: str, refused: str
) -> None:
    first = _FIRST.format(takes=takes, value=accepted)
    later = _LATER.format(takes=takes, value=refused)
    code, found = _run_files(tmp_path, mode, a=first, b=first, c=later, d=later)
    assert code == 0
    assert {name: each for name, each in found.items() if each != "xfailed"} == {
        "test_a.py::test_taken": "passed",
        "test_b.py::test_taken": "passed",
    }


_KEY_IN_USE = """
from pkcs11_check.raw import types_std as ck
UNIQUE = [int(ck.{unique})]
def takes(value): return True
def test_one():
    Module.live or create_object(Module(), 1, template({held}))
    store({value})
def test_two(): test_one()
"""


@pytest.mark.parametrize("mode", ["none", *_MODES])
@pytest.mark.parametrize(
    ("unique", "held", "value"),
    [
        ("CKA_LABEL", "range(16), CKA_SIGN=True, CKA_LABEL=b'a'", "range(16), CKA_LABEL=b'a'"),
        ("CKA_ID", "range(16), CKA_SIGN=True, CKA_ID=b'a'", "range(16), CKA_ID=b'a'"),
        ("CKA_VALUE", "range(16), CKA_SIGN=True", "range(16)"),
        ("CKA_VALUE", "bytes(16), CKA_SIGN=True", "bytes(16)"),
        (
            "CKA_VALUE",
            "range(16), key_class=ck.CKO_PUBLIC_KEY, CKA_WRAP=True",
            "range(16), key_class=ck.CKO_PUBLIC_KEY",
        ),
    ],
    ids=["label", "id", "value", "weak-value", "public-value"],
)
def test_a_module_that_allows_something_once_is_not_blamed(
    tmp_path: Path, mode: str, unique: str, held: str, value: str
) -> None:
    """The first files had just this import accepted; now another object has its name or value."""
    first = _FIRST.format(takes="True", value=value)
    later = _KEY_IN_USE.format(unique=unique, held=held, value=value)
    code, found = _run_files(tmp_path, mode, a=first, b=first, c=later)
    assert "failed" not in found.values()
    assert found["test_c.py::test_one"] == "xfailed"
    assert code == 0


@pytest.mark.parametrize("mode", _MODES)
def test_a_weak_key_before_does_not_hide_a_module_that_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """The refusal is remembered, and later keys of the session are not sent any more.

    Without a common folder no object is sent again, as on another token.
    """
    monkeypatch.setenv(COUNTERS_DIR_ENV, "")
    first = _FIRST.format(takes="True", value="range(32)")
    later = """
    def takes(value): return False
    def test_zero(): store(bytes(32), rs=SHARED)
    def test_ones(): store(b"\\1" * 32, rs=SHARED)
    def test_ordinary(): store(range(1, 33), rs=SHARED)
    """
    code, found = _run_files(tmp_path, mode, a=first, b=first, c=later)
    assert {test: each for test, each in found.items() if "test_c" in test} == {
        f"test_c.py::test_{name}": "failed" for name in ("zero", "ones", "ordinary")
    }
    assert code == 1


@pytest.mark.parametrize("mode", _MODES)
def test_a_name_does_not_hide_a_module_that_stops(tmp_path: Path, mode: str) -> None:
    first = _FIRST.format(takes="True", value="range(16), CKA_LABEL=b'a', CKA_ID=b'a'")
    later = _LATER.format(takes="False", value="range(16), CKA_LABEL=b'a', CKA_ID=b'a'")
    code, found = _run_files(tmp_path, mode, a=first, b=first, c=later)
    assert (found["test_c.py::test_one"], found["test_c.py::test_two"]) == ("failed", "failed")
    assert code == 1
