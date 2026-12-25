"""Only the call that gets the large region may take longer than the limit of its probe."""

from __future__ import annotations

import ast
import ctypes
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKR_OK
from pkcs11_check.testcases._probes import (
    _emit,
    arithmetic_overflow,
    digest_length,
    honeypot,
    output_length,
    runner,
    session,
)

PROBES = Path(runner.__file__).parent
#: What gives a probe its region.
REGIONS = {
    "demand_zero_region",
    "demand_zero_buffer",
    "_demand_readable_or_hostile",
    "_honest_template_or_hostile",
    "_demand_zero_pair",
    "output_region",
}


@pytest.fixture()
def phase_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """The state of a new probe child that is about to make its calls."""
    path = tmp_path / "phase"
    path.write_bytes(b"")
    for name, value in (
        ("_phase_path", None),
        ("_phase", "setup"),
        ("_phase_since", 0.0),
        ("_phase_call", ""),
        ("_running_calls", {}),
        ("_large_region", False),
        ("_next_large_call", ""),
    ):
        monkeypatch.setattr(_emit, name, value)
    monkeypatch.setattr(honeypot, "_honeypot_ptr", None)
    monkeypatch.setenv(_emit.PROBE_PHASE_ENV, str(path))
    _emit.note_probe_phase("call")
    yield path


def _phase_during_a_long_call(path: Path) -> str:
    """What the parent reads if the call that is running now does not return."""
    return runner._read_phase(str(path), limit=0)[0]


class _Module:
    """Answers CKR_OK to everything, and records what the parent would make of each call."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.large: list[str] = []
        self.calls: list[str] = []
        session._note_each_call(self)  # type: ignore[arg-type]

    def _call(self, name: str, *args: Any) -> int:
        self.calls.append(name)
        if self.path.read_text(encoding="ascii").split()[2:] == [name]:
            self.large.append(name)
        for given in args:  # Handles and lengths that the module returns.
            if type(given).__name__ == "CArgObject" and hasattr(given._obj, "value"):
                given._obj.value = given._obj.value or 1
        return int(CKR_OK)

    def __getattr__(self, name: str) -> Any:
        if not name.startswith("C_"):
            raise AttributeError(name)
        return lambda *args: self._call(name, *args)


def _region(*_args: Any, **_kwargs: Any) -> Any:
    """Stands in for gigabytes, so that the test needs none."""
    _emit.note_large_region()
    return ctypes.cast((ctypes.c_ubyte * 8)(), ctypes.POINTER(ctypes.c_ubyte))


def test_only_the_call_with_the_region_is_a_large_request(
    monkeypatch: pytest.MonkeyPatch, phase_file: Path
) -> None:
    """The start before it and the clean-up after it get nothing large: they hang if they do."""
    monkeypatch.setattr(digest_length, "demand_zero_buffer", _region)
    module = _Module(phase_file)

    digest_length._run_hmac_sha256(SimpleNamespace(raw=module, sh=1), {})  # type: ignore[arg-type]

    assert module.calls == ["C_CreateObject", "C_SignInit", "C_Sign", "C_DestroyObject"]
    assert module.large == ["C_Sign"]


def test_a_call_whose_length_has_no_memory_behind_it_is_no_large_request(
    monkeypatch: pytest.MonkeyPatch, phase_file: Path
) -> None:
    monkeypatch.setattr(arithmetic_overflow, "gen_aes_key", lambda *_args: 7)
    monkeypatch.setattr(
        arithmetic_overflow,
        "probe_block_cipher",
        lambda _ctx: SimpleNamespace(packed=lambda: SimpleNamespace(byref=lambda: None)),
    )
    module = _Module(phase_file)
    request = {"func": "C_Encrypt", "init_func": "C_EncryptInit", "data_len": (1 << 64) - 1}

    arithmetic_overflow._run_data_length_overflow(
        SimpleNamespace(raw=module, sh=1),  # type: ignore[arg-type]
        request,
    )

    assert module.calls == ["C_EncryptInit", "C_Encrypt", "C_DestroyObject"]
    assert module.large == []


def test_the_parent_calls_only_the_named_call_large(phase_file: Path) -> None:
    _emit.note_large_region()

    _emit.note_call_begins("C_EncryptInit")
    assert _phase_during_a_long_call(phase_file) == "call"
    _emit.note_call_returned()

    _emit.note_large_request("C_Encrypt")
    _emit.note_call_begins("C_Encrypt")
    assert _phase_during_a_long_call(phase_file) == _emit.PROBE_PHASE_LARGE
    _emit.note_call_returned()

    # The same function again, now with a small input.
    _emit.note_call_begins("C_Encrypt")
    assert _phase_during_a_long_call(phase_file) == "call"


def test_the_real_regions_say_that_they_are_there(phase_file: Path) -> None:
    for make in (honeypot.demand_zero_region, output_length._demand_zero_pair):
        _emit._large_region = False
        try:
            made: Any = make()
        except (honeypot.HoneypotUnavailable, output_length._SetupXfailError):
            assert not _emit._large_region  # This system has no memory of this kind.
            continue
        assert _emit._large_region, make.__name__
        for region in made if isinstance(made, tuple) else ():
            region.close()


def _called(call: ast.Call) -> str:
    """The name of the module function that this calls, as source text; empty for others."""
    function = call.func
    if isinstance(function, ast.Attribute) and function.attr.startswith("C_"):
        return repr(function.attr)
    if isinstance(function, ast.Call) and ast.unparse(function.func) == "getattr":
        return ast.unparse(function.args[1])
    return ""


def _names(node: ast.AST) -> set[str]:
    """The variables that an expression uses, but not those that it only gives to the module."""
    if isinstance(node, ast.Call) and _called(node):
        return set()
    found = {node.id} if isinstance(node, ast.Name) else set()
    return found.union(*(_names(child) for child in ast.iter_child_nodes(node)))


def _with_region(function: ast.FunctionDef) -> set[str]:
    """The variables that hold the region or something that points to it."""
    found: set[str] = set()
    while True:
        before = len(found)
        for node in ast.walk(function):
            if not isinstance(node, ast.Assign):
                continue
            calls = {ast.unparse(c.func) for c in ast.walk(node.value) if isinstance(c, ast.Call)}
            if calls & REGIONS or _names(node.value) & found:
                for target in node.targets:
                    held = target
                    while isinstance(held, ast.Attribute | ast.Subscript):
                        held = held.value
                    found |= {n.id for n in ast.walk(held) if isinstance(n, ast.Name)}
        if len(found) == before:
            return found


def _statements(function: ast.FunctionDef) -> Iterator[tuple[ast.stmt | None, ast.stmt]]:
    """Each statement without a body, with the one before it in the same block."""
    for node in ast.walk(function):
        for field in ("body", "orelse", "finalbody"):
            block = getattr(node, field, None)
            if isinstance(block, list):
                for number, statement in enumerate(block):
                    if not hasattr(statement, "body"):
                        yield (block[number - 1] if number else None), statement


def _notes_and_calls() -> Iterator[tuple[str, bool, bool]]:
    """For each call of a probe: where it is, if a note names it, and if it gets the region."""
    for path in sorted(PROBES.glob("*.py")):
        for function in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(function, ast.FunctionDef):
                continue
            region = _with_region(function)
            for before, statement in _statements(function):
                for call in ast.walk(statement):
                    if not isinstance(call, ast.Call) or not (name := _called(call)):
                        continue
                    given = [*call.args, *(each.value for each in call.keywords)]
                    is_large = any(_names(each) & region for each in given)
                    note = ast.unparse(before) if before is not None else ""
                    said = note == f"note_large_request({name})"
                    if is_large or note.startswith("note_large_request("):
                        yield f"{path.name}:{call.lineno} {name}", said, is_large


def test_every_call_with_a_region_is_named_and_no_other_one() -> None:
    found = list(_notes_and_calls())
    assert len(found) > 40
    assert [where for where, said, is_large in found if not (said and is_large)] == []
