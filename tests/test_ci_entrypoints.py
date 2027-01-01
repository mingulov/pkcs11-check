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


def test_ci_handled_setup_failure_writes_decision(tmp_path: Path) -> None:
    out = tmp_path / "out"
    pin = "proof-do-not-publish-this-pin"
    run = _call(
        "pkcs11_check", "ci", "--module", "missing-provider", "--output-dir", str(out), pin=pin
    )
    assert run.returncode == 1, run.stderr
    result = json.loads((out / "ci.json").read_text(encoding="utf-8"))
    assert result["result"] == "fail"
    assert result["incomplete"] is True
    assert "CI FAIL" in (out / "summary.md").read_text(encoding="utf-8")
    assert (out / "page.md").is_file()
    assert pin not in run.stdout + run.stderr
    for path in out.iterdir():
        if path.suffix in {".md", ".json"}:
            assert pin not in path.read_text(encoding="utf-8")
