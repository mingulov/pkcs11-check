"""What a test file makes once for all its tests. It lasts as long as the session that has it."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Self

import pytest


class Kept:
    """What the tests of a file share, made when a test needs it.

    ``session`` tells which session holds it: a new one has lost it all.
    """

    def __init__(self) -> None:
        self.rs: Any = None
        self._session: Callable[[], object] = lambda: None
        self._kept_for: object = None
        self._made: dict[object, Any] = {}

    def use(self, rs: Any, session: Callable[[], object]) -> Self:
        self.rs, self._session = rs, session
        return self

    def _forget(self) -> None:
        """The session is a new one."""
        self._made.clear()

    def _once(self, kind: object, make: Callable[[], Any]) -> Any:
        """What ``make`` gives, asked for once in a session, also if the module refuses."""
        if self._session() != self._kept_for:
            self._forget()
            self._kept_for = self._session()
        if kind not in self._made:
            self._made[kind] = None  # stays if the module refuses, which ends this test
            self._made[kind] = make()
        if self._made[kind] is None:
            pytest.skip(f"no key for {kind}: an earlier test of this file did not get one")
        return self._made[kind]


def kept_fixture[K: Kept](make: Callable[[], K]) -> Any:
    """A fixture with one ``make()`` for the whole test file, and the session of each test."""
    of_file: dict[object, K] = {}

    @pytest.fixture
    def kept(p11_module_session: Any, _p11_module_session_holder: Any) -> K:
        rs, holder = p11_module_session, _p11_module_session_holder
        if holder not in of_file:  # each test file has its own
            of_file[holder] = make()
        return of_file[holder].use(rs, lambda: (rs.sh, holder.reopen_count))

    return kept
