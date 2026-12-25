"""``--stop-on-failure`` without isolation: pytest stops, and we name the tests that are left."""

from __future__ import annotations

from collections.abc import Collection

import pytest


class StopAtFirstFailure:
    """A pytest plugin that ends the run after the first test that fails."""

    def __init__(self) -> None:
        self.left: dict[str, None] = {}

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        # Not earlier: a file that cannot be collected would then count as the first failure,
        # and the exit code would no longer say that the tests could not be collected.
        session.config.option.maxfail = 1
        self.left = dict.fromkeys(item.nodeid for item in session.items)

    def pytest_runtest_logfinish(self, nodeid: str) -> None:
        self.left.pop(nodeid, None)


def stopped_text(left: Collection[str]) -> str:
    return f"{len(left)} test(s): no final result, the run stopped at a failure"
