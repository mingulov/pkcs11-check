"""A probe logs in with the PIN of the chosen token, so it must open no other one."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.testcases._probes import runner


class _AskedError(Exception):
    """The parameters are known, and no process is needed."""


@pytest.mark.parametrize(
    ("chosen", "params", "opened"),
    [
        (2, {}, 2),
        (2, {"slot_id": None}, 2),  # a helper that passes on a default
        (2, {"slot_id": 0}, 0),
        (2, {"slot_id": 1}, 1),
        (0, {"slot_id": None}, None),  # the probe takes the first token
        (None, {}, None),
    ],
)
def test_a_probe_without_a_slot_gets_the_chosen_one(
    monkeypatch: pytest.MonkeyPatch,
    chosen: int | None,
    params: dict[str, Any],
    opened: int | None,
) -> None:
    def dump(asked: dict[str, Any]) -> str:
        raise _AskedError(asked.get("slot_id"))

    monkeypatch.setattr(runner, "_selected_slot", chosen)
    monkeypatch.setattr(runner.ProbeParams, "dump", dump)
    with pytest.raises(_AskedError) as asked:
        runner._launch_probe("session", {"module_path": "none.so", **params}, timeout=1)
    assert asked.value.args == (opened,)
