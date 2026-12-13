"""Diagnostic failure must not change a completed observation or a cancellation (S129)."""

from __future__ import annotations

import subprocess
import warnings
from pathlib import Path
from typing import Literal

import pytest

from pkcs11_check.core import metadata_probe, preflight


@pytest.mark.parametrize("role", ["preflight", "metadata"])
@pytest.mark.parametrize("event", ["error", "timeout", "interrupt"])
@pytest.mark.parametrize("action", ["always", "ignore", "error"])
def test_failed_retention_does_not_replace_primary_outcome(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    role: str,
    event: str,
    action: Literal["always", "ignore", "error"],
) -> None:
    """A failed evidence append keeps the primary outcome under any warning filter.

    S129: with UserWarning promoted to an error, the warning-only retention
    diagnostic used to displace an in-flight cancellation by identity and to
    re-enter cleanup on timeouts (relabeling them). The diagnostic stays
    visible: under the error filter it falls back to stderr instead of going
    silent, and global warning filters are never reset.
    """
    problem = KeyboardInterrupt()
    attempts: list[str] = []

    class Child:
        pid = 4242

        def wait(self, timeout: float | None = None) -> int:
            attempts.append("wait")
            if len(attempts) != 1:
                return -9
            if event == "interrupt":
                raise problem
            if event == "timeout":
                raise subprocess.TimeoutExpired("synthetic", timeout or 0)
            return 2

        def kill(self) -> None:
            attempts.append("kill")

    child = Child()
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: child)
    module = preflight if role == "preflight" else metadata_probe
    monkeypatch.setattr(module, "preflight_child_env", lambda _: {})
    counters = preflight.PreflightCounters(
        counters_dir=tmp_path / "counters",
        run_id="offline",
        unit=role,
        attempt=0,
        evidence_path=tmp_path / "not-a-file",
    )
    counters.evidence_path.mkdir()
    output = tmp_path / "absent"

    def run() -> str:
        if role == "preflight":
            return preflight.run_preflight_subprocess(
                tmp_path / "synthetic",
                interface="auto",
                slot=0,
                timeout=1,
                output_path=output,
                counters=counters,
            ).status
        return metadata_probe.run_metadata_child(
            tmp_path / "synthetic",
            timeout=1,
            output_path=output,
            counters=counters,
        ).status

    with warnings.catch_warnings(record=True) as captured:
        warnings.simplefilter(action, UserWarning)
        if event == "interrupt":
            with pytest.raises(KeyboardInterrupt) as caught:
                run()
            assert caught.value is problem
        else:
            assert run() == event
    assert attempts == (["wait"] if event == "error" else ["wait", "kill", "wait"])
    assert counters.evidence_path.is_dir()
    fallback = f"warning: {role} counter evidence for {role} not retained"
    if action == "always":
        assert len(captured) == 1
        assert captured[0].category is UserWarning
        assert f"{role} counter evidence for {role} not retained" in str(captured[0].message)
        assert fallback not in capsys.readouterr().err
    elif action == "ignore":
        assert not captured
        assert fallback not in capsys.readouterr().err
    else:
        assert not captured
        assert fallback in capsys.readouterr().err
