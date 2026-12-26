"""A slot or URI that the token does not have is a mistake in the options, exit code 2.

A module that cannot give its slots is not: that is exit code 3.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import cleanup_cmd, slot_events_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.cli.info_cmd import InfoQueryError, _run_isolated
from pkcs11_check.core.target_binding import WrongSlotError, choose_slot
from pkcs11_check.core.target_selection import TargetSelectionError
from pkcs11_check.raw.bootstrap import UnconfirmedSlotListError
from pkcs11_check.raw.rv import CkrAssertionError
from tests._plain_cli_runner import PlainCliRunner
from tests._scenario_module import SLOTS, ScenarioModule

URI = "pkcs11:token=correct-horse"


def _choose(slot: int, uri: str | None, refuses: bool = False) -> int:
    module = ScenarioModule()
    if refuses:
        module.behaviour = {"C_GetTokenInfo": "refuse"}
    return choose_slot(module, list(SLOTS), slot, uri)[1]


def test_a_slot_that_is_not_there_is_a_wrong_choice() -> None:
    assert choose_slot(ScenarioModule(), list(SLOTS), 1, None) == (1, SLOTS[1])
    for positions, slot, uri in (
        (list(SLOTS), 2, None),
        (list(SLOTS), -1, None),
        ([], 0, None),
        (list(SLOTS), 0, "pkcs11:token=another"),
        (list(SLOTS), 0, URI),  # Both tokens have this label.
    ):
        with pytest.raises(WrongSlotError):
            choose_slot(ScenarioModule(), positions, slot, uri)


def test_a_module_that_does_not_say_its_slots_is_no_wrong_choice() -> None:
    with pytest.raises(UnconfirmedSlotListError):
        choose_slot(ScenarioModule(), [None, SLOTS[1]], 0, None)
    with pytest.raises((TargetSelectionError, CkrAssertionError)):
        _choose(0, URI, refuses=True)


def test_the_kind_of_mistake_survives_the_way_out_of_the_process() -> None:
    with pytest.raises(WrongSlotError, match="slot 7 not found"):
        _run_isolated(_choose, 7, None)
    with pytest.raises(InfoQueryError):
        _run_isolated(_choose, 0, URI, True)


@pytest.mark.parametrize(
    ("command", "used"), [("cleanup", cleanup_cmd), ("slot-events", slot_events_cmd)]
)
def test_the_commands_end_with_2_for_a_wrong_slot(
    command: str, used: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    module = tmp_path / "module.so"
    module.write_bytes(b"")
    for error, code in ((WrongSlotError("slot 7 not found"), 2), (InfoQueryError("refused"), 3)):

        def isolated(*_: Any, error: Exception = error, **__: Any) -> Any:
            raise error

        monkeypatch.setattr(used, "_run_isolated", isolated)
        result = PlainCliRunner().invoke(app, [command, "--module", str(module)])
        assert (result.exit_code, str(error) in result.output) == (code, True), result.output
