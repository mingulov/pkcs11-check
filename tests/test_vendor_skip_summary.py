"""The coverage warning counts executed skips, not collection marks.

A marked-but-deselected vector test must not trigger a whole-suite omission
warning, and one executed missing-data skip must read as exactly that -- once,
in one module, in serial and distributed runs alike.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

_TITLE = "vector data coverage"
_ORDINARY = "tests/test_slow_marker_selection.py::test_combine_none"
_LOADER = "tests/test_acvp_rsa_pss_loader.py"


def _child_env(vendor: Path) -> dict[str, str]:
    """Child environment: this process, but with an empty vendor-data root.

    Plugin autoload off and addopts blanked so the child run is fully
    described by its argv; UTF-8 stdio so the captured text decodes.
    """
    env = dict(os.environ)
    env["PKCS11_CHECK_DATA_DIR"] = str(vendor)
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["PYTEST_ADDOPTS"] = ""
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _child_argv(log: Path, args: tuple[str, ...]) -> list[str]:
    """Deterministic child argv: repo pytest with the reporting plugins."""
    argv = [sys.executable, "-B", "-m", "pytest"]
    for plugin in (
        "no:cacheprovider",
        "pytest_timeout",
        "pytest_reportlog.plugin",
        "pkcs11_check.plugin",
    ):
        argv.extend(("-p", plugin))
    argv.extend(("-o", "addopts=", "-q", "--report-log", str(log)))
    argv.extend(args)
    return argv


def _child(tmp_path: Path, *args: str) -> tuple[str, int, int]:
    """Run the selected targets with an empty vendor-data root.

    Returns (terminal text, executed setup skips, passed calls) from the
    report log. The child inherits this environment with an empty data dir.
    """
    vendor = tmp_path / "empty-vendor-data"
    vendor.mkdir(exist_ok=True)
    log = tmp_path / "run.jsonl"
    log.unlink(missing_ok=True)
    proc = subprocess.run(
        _child_argv(log, args),
        cwd=Path(__file__).resolve().parents[1],
        env=_child_env(vendor),
        capture_output=True,
        encoding="utf-8",
        timeout=45,
    )
    diagnosis = proc.stdout[-2000:] + proc.stderr[-800:]
    assert proc.returncode == 0, diagnosis
    setup_skips = 0
    passed_calls = 0
    for row in log.read_text(encoding="utf-8").splitlines():
        event = json.loads(row)
        if event.get("when") == "setup" and event.get("outcome") == "skipped":
            setup_skips += 1
        elif event.get("when") == "call" and event.get("outcome") == "passed":
            passed_calls += 1
    return proc.stdout, setup_skips, passed_calls


def test_deselected_vector_mark_claims_no_gap(tmp_path: Path) -> None:
    """A collection mark removed by -k is not an executed skip: no warning."""
    text, skipped, passed = _child(tmp_path, _LOADER, _ORDINARY, "-k", "test_combine_none")
    assert (skipped, passed) == (0, 1)
    assert _TITLE not in text


def test_one_executed_skip_reads_exactly_once(tmp_path: Path) -> None:
    """One executed missing-data skip warns once, with its observed count.

    Distributed: the controller rendering the summary never shares the
    workers' collection state, so the count must come from final reports.
    """
    text, skipped, passed = _child(tmp_path, "-p", "xdist.plugin", "-n", "2", _LOADER, _ORDINARY)
    assert (skipped, passed) == (1, 1)
    assert text.count(_TITLE) == 1
    assert "NOT release-grade" in text
    assert "~290" not in text
    assert "entire duplicate-detection" not in text
    assert "1 meta-test" in text and "1 module" in text
