"""A module that stops taking objects between two files, and correct ones that take only some.

The files run with the real runner and the real negotiation of imports, on a stand-in module.
"""

from __future__ import annotations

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
from pkcs11_check.testcases._import_negotiation import RefusedImportError, create_object_negotiated

known_state.session_opened(1, 0, True)
WORKERS = {WORKER_ENV!r} in os.environ
HERE = Path(__file__)

class Module:
    def C_CreateObject(self, _session, attrs, count, handle):
        sent = {{a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}}
        if not takes(sent[int(ck.CKA_VALUE)]):
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        handle._obj.value = 7
        return int(ck.CKR_OK)
    def C_DestroyObject(self, _session, _handle): return int(ck.CKR_OK)

def store(value, key_type=ck.CKK_AES):
    attrs = {{ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: key_type}}
    attrs |= {{ck.CKA_TOKEN: False, ck.CKA_VALUE: bytes(value)}}
    try:
        create_object_negotiated(SimpleNamespace(raw=Module(), sh=1), attrs)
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
        tests = ["test_taken"] if "test_taken" in body else ["test_one", "test_two"]
        units += [f"{path}::{test}" for test in tests] if mode == "test" else [str(path)]
    out = folder / "out"
    if mode == "none":
        _run_plain(out, *units)
        code = 0
    elif mode == "2 workers":
        code, _ = _run(out, units, 2)
    else:
        code, _ = _run(out, units, granularity=mode)
    return code, _verdicts(_load(out / "results.json"), out / "report.jsonl")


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
