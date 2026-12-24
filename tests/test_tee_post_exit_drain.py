"""The post-exit reader-thread drain must be bounded by a short grace, not the full
per-test timeout, so a stuck reader (grandchild holding the pipe) cannot hang the run."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.core import file_runner


class _StuckReader:
    """A reader whose pipe stays open: every join takes its whole limit, on a clock of its own."""

    now = 1000.0

    def join(self, timeout: float | None = None) -> None:
        assert timeout is not None, "a join without a limit never returns"
        _StuckReader.now += timeout


def test_post_exit_join_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_StuckReader, "now", 1000.0)
    monkeypatch.setattr(file_runner.time, "monotonic", lambda: _StuckReader.now)
    readers: Any = [_StuckReader(), _StuckReader()]
    # The helper the runner uses to drain both readers after the child exits.
    file_runner._join_readers_bounded(readers, grace=0.25)
    assert _StuckReader.now - 1000.0 == 0.25, "the grace is for all readers together"
