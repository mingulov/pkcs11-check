"""A probe's own child that cannot confirm the --uri target says so, and the test fails."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import clear, get_records
from pkcs11_check.core.target_binding import encode_binding, select_by_uri
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV
from pkcs11_check.testcases import test_subprocess_safety as parent
from pkcs11_check.testcases._probes import subprocess_safety as probe
from tests._token_double import TokenDouble, token


class _Module(TokenDouble):
    def __init__(self) -> None:
        super().__init__({22: token("Lab A", "002")})

    def C_Initialize(self, args: Any) -> int:  # noqa: N802
        return 0

    def C_Finalize(self, reserved: Any) -> int:  # noqa: N802
        return 0

    def reset_call_log(self) -> None:
        self.call_log.clear()

    def reset_used_mechanisms(self) -> None:
        pass


@pytest.fixture
def lost_target(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> _Module:
    """A bound token whose identity can no longer be read."""
    module = tmp_path / "module.so"
    module.write_bytes(b"x")
    uri = "pkcs11:serial=002"
    raw = _Module()
    _index, identity = select_by_uri(raw, [22], uri)
    monkeypatch.setenv(TARGET_BINDING_ENV, encode_binding(uri, module, 0, 22, identity))
    raw.token_rv = 5
    return raw


@pytest.mark.skipif(not hasattr(os, "fork"), reason="os.fork() is POSIX-only")
def test_the_forked_child_reports_an_unconfirmed_target(
    lost_target: _Module, capfd: pytest.CaptureFixture[str]
) -> None:
    probe._fork_after_initialize(SimpleNamespace(raw=lost_target), {})  # type: ignore[arg-type]

    lines = capfd.readouterr().out.splitlines()
    refusal = [line for line in lines if line.startswith("CHILD_TARGET:")]
    assert len(refusal) == 1 and "C_GetTokenInfo returned CKR_GENERAL_ERROR" in refusal[0]
    assert "CHILD_EXIT:8" in lines


def test_the_spawned_child_reports_an_unconfirmed_target(
    lost_target: _Module, capsys: pytest.CaptureFixture[str]
) -> None:
    ctx = SimpleNamespace(raw=lost_target, slot_id=0)

    with pytest.raises(SystemExit) as stopped:
        probe._session_object_isolation_child(ctx, {"label": "x"})  # type: ignore[arg-type]

    out = capsys.readouterr().out
    assert stopped.value.code == 10
    assert "CHILD_TARGET:The token selected by --uri cannot be confirmed" in out
    assert "CHILD_TARGET:" in probe._CHILD_RELAY_PREFIXES


@pytest.mark.parametrize(
    "case",
    [
        parent.TestForkSafety.test_fork_after_initialize,
        parent.TestSessionObjectProcessIsolation.test_session_object_not_visible_to_other_process,
    ],
    ids=["fork", "spawned"],
)
def test_the_parent_fails_on_an_unconfirmed_target(
    monkeypatch: pytest.MonkeyPatch, case: Any
) -> None:
    stdout = "CHILD_PHASE:Slot\nCHILD_TARGET:target lost\nCHILD_EXIT:8\n"
    monkeypatch.setattr(parent, "_run_probe", lambda *_a, **_k: (0, stdout, ""))
    clear()

    with pytest.raises(pytest.fail.Exception, match="target lost"):
        case(None, SimpleNamespace())

    assert [record.reason for record in get_records()] == ["probe_incomplete"]
    clear()
