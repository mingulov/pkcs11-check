"""Exercise the CI commands as installed, without a provider."""

import json
import os
import subprocess
import sys
from pathlib import Path


def _call(*args: str, pin: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={**os.environ, "P11TEST_PIN": pin, "NO_COLOR": "1"},
        check=False,
    )


def test_ci_writes_a_decision_for_a_module_that_is_missing(tmp_path: Path) -> None:
    out = tmp_path / "out"
    pin = "proof-do-not-publish-this-pin"
    run = _call("pkcs11_check", "ci", "--module", "gone.so", "--output-dir", str(out), pin=pin)
    assert run.returncode == 2, run.stderr
    result = json.loads((out / "ci.json").read_text(encoding="utf-8"))
    assert result["result"] == "error"
    assert "gone.so does not exist" in (out / "summary.md").read_text(encoding="utf-8")
    assert pin not in run.stdout + run.stderr
    for path in out.rglob("*"):
        assert path.is_dir() or pin not in path.read_text(encoding="utf-8")
