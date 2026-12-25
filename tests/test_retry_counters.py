"""The second retry of a file after crashes collects its call counters without a warning."""

from __future__ import annotations

from pkcs11_check.core._run_units import FileRunState
from pkcs11_check.core.file_runner import _last_attempt


def test_the_number_is_of_the_last_process_of_the_unit() -> None:
    def process(target: str, attempt: int, parent: str | None = None) -> dict[str, object]:
        return {"target": target, "attempt": attempt, "parent_nodeid": parent}

    state = FileRunState(units=["a.py"], fingerprint="", results=[])
    assert _last_attempt(state, "a.py") == _last_attempt(None, "a.py") == 0
    state.process_observations += [
        process("a.py", 0),
        process("a.py", 1),
        process("a.py", 7, "a.py::test_child"),
        process("b.py", 5),
    ]
    assert _last_attempt(state, "a.py") == 1
