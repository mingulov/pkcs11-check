"""A vector case that a leaked operation blocks: report the leak, then judge the case.

A module may leave an operation active that the specification ends, and offer no
way to cancel it. On the shared session the next case then gets
CKR_OPERATION_ACTIVE from its own ``C_*Init``. Its question was never put to the
module, so whatever it concludes from that return says nothing about the vector.

The leak is recorded as a lifecycle finding that names the operation left behind.
The case then runs once more on a reopened session and keeps that verdict.

The standard itself keeps an operation active after CKR_BUFFER_TOO_SMALL and after
a successful size query. A recipe that gives up there leaves the operation behind,
not the module. The next case then runs again in the same way, without a finding
about a leak. The size request is a matter of the case that got it. The
observer below only listens to the recipes: a module that ends its operations
gets exactly the calls it would get without it.
"""

from __future__ import annotations

from collections.abc import Callable, Generator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.classification import Classification
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import BlockedOperation, observe_blocked_operations
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import CKR_BUFFER_TOO_SMALL, CKR_OK, CKR_OPERATION_ACTIVE

#: Names under which the vector tests receive their case.
_VECTOR_PARAMS = ("vec", "vector")


class _Attempt:
    """What one run of the case left behind, up to and after its first blocked start."""

    def __init__(self) -> None:
        self.context = classification.save_context()
        self.start = len(classification.get_records())
        self.block: BlockedOperation | None = None
        self.block_at = 0
        self.error: BaseException | None = None

    def blocked(self, block: BlockedOperation) -> None:
        if self.block is None:
            self.block = block
            self.block_at = len(classification.get_records())

    def may_repeat(self) -> bool:
        """Never answer an interrupt, or a timeout that has used up its timer."""
        if isinstance(self.error, (KeyboardInterrupt, SystemExit, pytest.exit.Exception)):
            return False
        return not (
            isinstance(self.error, pytest.fail.Exception) and str(self.error).startswith("Timeout")
        )


def _record_leak(block: BlockedOperation) -> Classification:
    previous = block.previous
    detail: dict[str, Any] = {"blocked_operation": block.operation}
    if previous is None:
        cause = "an earlier operation"
    else:
        result = None if previous.result is None else ckr_name(previous.result)
        detail["previous_operation"] = previous.operation
        detail["previous_result"] = result
        detail["previous_test"] = previous.owner
        cause = f"the operation started by {previous.operation}"
        if previous.owner:
            cause += f" in {previous.owner}"
        if result:
            cause += f", which ended with {result},"
    return classification.record_as(
        "self_contradiction",
        kind="lifecycle",
        label="leaked operation",
        operation=block.operation,
        inherit_mechanism=False,
        expected=CKR_OK,
        actual=CKR_OPERATION_ACTIVE,
        summary=(
            f"{block.operation} returned CKR_OPERATION_ACTIVE and the operation could not be "
            f"cancelled: {cause} was left active. This finding is about the earlier "
            "operation; this vector's own result is recorded separately"
        ),
        detail=detail,
    )


def _kept_active(block: BlockedOperation) -> bool:
    """Whether the standard keeps the earlier operation active, so nothing leaked."""
    return block.previous is not None and block.previous.kept_active


def _keep_size_request_visible(block: BlockedOperation, start: int) -> None:
    """Name the size request behind a block that the case met in itself.

    The case may go on after the refusal and then only see CKR_OPERATION_ACTIVE.
    """
    previous = block.previous
    if previous is None or previous.result != CKR_BUFFER_TOO_SMALL:
        return
    name = ckr_name(CKR_BUFFER_TOO_SMALL)
    if any(record.actual_ckr == name for record in classification.get_records()[start:]):
        return
    classification.record_as(
        "nonspec_reject",
        kind="lifecycle",
        label="output buffer size",
        operation=previous.returned_by,
        expected=CKR_OK,
        actual=CKR_BUFFER_TOO_SMALL,
        summary=(
            f"{previous.returned_by} returned {name} for the buffer of this case. The "
            f"operation stayed active, as the standard requires, and blocked {block.operation}"
        ),
    )


def _judge_again(
    session: RawSession,
    first: _Attempt,
    run: Callable[[], object],
    restart: Callable[[], None] | None,
) -> None:
    """Run the case on a reopened session after its first attempt was blocked."""
    assert first.block is not None and session.reopen is not None
    records = classification.get_records()
    leak = None if _kept_active(first.block) else _record_leak(first.block)
    session.reopen()
    # Only what followed the blocked start is void. Earlier findings stand.
    classification.drop_records(records[first.block_at :])
    before = records[first.start : first.block_at] + ([] if leak is None else [leak])
    classification.restore_context(first.context)
    if restart is not None:
        restart()
    second = _Attempt()
    try:
        with observe_blocked_operations(second.blocked):
            run()
    finally:
        if second.block is not None and _kept_active(second.block):
            _keep_size_request_visible(second.block, second.start)
        elif second.block is not None:
            _record_leak(second.block)
        # The raised exception refers to the later copy of a repeated finding.
        repeated = classification.get_records()[second.start :]
        classification.drop_records([record for record in before if record in repeated])


def evaluate_case(
    session: RawSession,
    run: Callable[[], object],
    *,
    restart: Callable[[], None] | None = None,
) -> None:
    """Run one vector case, and once more if a leaked operation blocked it."""
    first = _Attempt()
    with observe_blocked_operations(first.blocked):
        try:
            run()
        except BaseException as exc:
            first.error = exc
    if first.block is not None and first.may_repeat():
        _judge_again(session, first, run, restart)
    elif first.error is not None:
        raise first.error


def shared_vector_session(item: Any) -> RawSession | None:
    """The module session of a vector case, if it can be reopened."""
    params = getattr(getattr(item, "callspec", None), "params", {})
    if not any(isinstance(params.get(name), dict) for name in _VECTOR_PARAMS):
        return None
    session = item.funcargs.get("p11_module_session")
    if getattr(session, "reopen", None) is None:
        return None
    return session  # type: ignore[no-any-return]


@pytest.hookimpl(specname="pytest_pyfunc_call", wrapper=True)
def pytest_pyfunc_call_vectors(pyfuncitem: pytest.Function) -> Generator[None, object, object]:
    """Give a blocked vector case its own verdict; leave every other test alone."""
    session = shared_vector_session(pyfuncitem)
    if session is None:
        return (yield)
    outcome: list[object] = []
    first = _Attempt()
    with observe_blocked_operations(first.blocked):
        try:
            outcome.append((yield))
        except BaseException as exc:
            first.error = exc
    if first.block is None or not first.may_repeat():
        if first.error is not None:
            raise first.error
        return outcome[0]
    names = pyfuncitem._fixtureinfo.argnames
    arguments = {name: pyfuncitem.funcargs[name] for name in names}
    case: Any = pyfuncitem.funcargs.get("p11_vector")
    _judge_again(
        session,
        first,
        lambda: pyfuncitem.obj(**arguments),
        None if case is None else case.restart,
    )
    return True
