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


def test_compare_invalid_input_publishes_offline_failure(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "results.json").write_text("not JSON", encoding="utf-8")
    out = tmp_path / "output"
    run = _call("pkcs11_check.report", "compare", "--output-dir", str(out), str(source))
    assert run.returncode == 1, run.stderr
    decision = json.loads((out / "ci.json").read_text(encoding="utf-8"))
    assert decision["result"] == "fail"
    assert decision["incomplete"] is True
    assert (source / "results.json").read_text(encoding="utf-8") == "not JSON"


def test_compare_cannot_overwrite_saved_report(tmp_path: Path) -> None:
    receipt = tmp_path / "ci.json"
    receipt.write_text("previous receipt", encoding="utf-8")
    run = _call("pkcs11_check.report", "compare", "--output-dir", str(tmp_path), str(tmp_path))
    assert run.returncode == 2
    assert receipt.read_text(encoding="utf-8") == "previous receipt"


def test_summary_bounds_utf8_and_preserves_status(tmp_path: Path) -> None:
    from pkcs11_check.report.ci_publish import write_reports

    decision = {
        "result": "fail",
        "incomplete": True,
        "reasons": ["Profile incomplete", "<img src=x>"],
        "findings": [{"title": "é" * 400, "detail": "é" * 500} for _ in range(1500)],
    }
    write_reports(tmp_path, decision, summary="full")
    summary = (tmp_path / "summary.md").read_bytes()
    page = (tmp_path / "page.md").read_bytes()
    assert len(page) > 1024**2
    assert len(summary) < 1024**2
    assert b"CI FAIL" in summary
    assert b"INCOMPLETE" in summary
    assert b"Profile incomplete" in summary
    assert b"page.md" in summary
    from markdown_it import MarkdownIt

    assert "<img" not in MarkdownIt().render(summary.decode("utf-8"))
