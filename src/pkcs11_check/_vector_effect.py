"""A declaration and an observed comparison are separate facts.

The fixture supplies an explicit state machine. Only native vector-shard
calls attach this evidence; ordinary pytest and schema-1 keep their reports.
"""

from __future__ import annotations

import os
from typing import Any, NoReturn

import pytest

from pkcs11_check.core.vector_dispatch import SUFFIX
from pkcs11_check.core.vector_partition import VECTOR_MARK, vector_id


class VectorCase:
    """One independent expected answer. No session or cross-case state."""

    def __init__(self) -> None:
        self.stage = "idle"
        self.reason: dict[str, Any] | None = None

    def _advance(self, required: str, new: str) -> None:
        if self.stage != required:
            pytest.fail(f"vector protocol: cannot go from {self.stage} to {new}")
        self.stage = new

    def restart(self) -> None:
        """Before the same case runs again because a leaked operation blocked it."""
        self.stage = "idle"
        self.reason = None

    def prepare(self) -> None:
        """Before prerequisite setup that can fail or be xfailed."""
        self._advance("idle", "preparing")

    def begin(self) -> None:
        """Immediately before attempting the operation under test."""
        self._advance("preparing" if self.stage == "preparing" else "idle", "attempted")

    def checked(self) -> None:
        """One terminal comparison decision, before emitting any mismatch.

        A match on an intermediate step is not yet a complete decision.
        This observation does not set the verdict or give positive credit.
        """
        self._advance("attempted", "checked")

    def unavailable(self) -> NoReturn:
        """Known missing data; not evidence of provider non-support."""
        self._advance("idle", "unavailable")
        self.reason = {"kind": "missing-data"}
        pytest.skip("Vector input unavailable")

    def unsupported_function(self, name: str, rv: str) -> NoReturn:
        """An explicit prerequisite refusal, distinct from an absent export."""
        from pkcs11_check.core.vector_coverage import function_absence

        reason = {"kind": "function-returned-not-supported", "name": name, "rv": rv}
        if not function_absence(reason):
            pytest.fail(f"unexpected prerequisite result for {name}: {rv}")
        self._advance("preparing" if self.stage == "preparing" else "idle", "unsupported")
        self.reason = reason
        pytest.skip(f"Module does not implement {name}")

    def unsupported_mechanism(self, name: str, mechanism: int) -> NoReturn:
        """Use only after an observed negative advertised-mechanism check.

        No unexpected operation return, missing input, or untyped exception
        may be classified this way. Merge independently checks the plan.
        """
        self.note_missing_mechanism(name, mechanism)
        pytest.skip(f"{name} not supported by module")

    def note_missing_mechanism(self, name: str, mechanism: int) -> None:
        """Attach evidence before an existing unmodified skip."""
        self._advance("idle", "unsupported")
        self.reason = {"kind": "mechanism-not-advertised", "name": name, "id": mechanism}

    def note_missing_flag(self, name: str, mechanism: int, flag: int) -> None:
        """One observed missing operation bit, corroborated at aggregate."""
        self._advance("idle", "unsupported")
        self.reason = {
            "kind": "operation-not-advertised",
            "name": name,
            "id": mechanism,
            "flag": flag,
        }


_CASE = pytest.StashKey[VectorCase]()


@pytest.fixture
def p11_vector(request: pytest.FixtureRequest) -> VectorCase:
    case = VectorCase()
    request.node.stash[_CASE] = case
    return case


@pytest.hookimpl(specname="pytest_runtest_makereport", wrapper=True, tryfirst=True)
def pytest_runtest_makereport_vectors(item: pytest.Item, call: pytest.CallInfo[Any]) -> Any:
    """Observe the final pytest verdict including xfail classification."""
    report = yield
    if (
        call.when != "call"
        or not os.environ.get("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", "").endswith(SUFFIX)
        or item.get_closest_marker(VECTOR_MARK) is None
    ):
        return report
    case = item.stash.get(_CASE, None)
    if case is None:
        case = VectorCase()
    stage = case.stage
    if (report.passed and stage != "checked") or (
        report.skipped
        and not hasattr(report, "wasxfail")
        and stage in ("preparing", "attempted", "checked")
    ):
        report.outcome = "failed"
        report.longrepr = (
            f"vector protocol: no verified comparison (stage={stage}): {report.longrepr}"
        )
    proof = {"schema": 1, "id": vector_id(item.nodeid), "stage": stage, "reason": case.reason}
    # Do not leak the call witness to the setup/teardown phase.
    report.user_properties = [*report.user_properties, ("pkcs11_vector", proof)]
    return report
