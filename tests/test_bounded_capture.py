"""Bounded tee capture: retained output is capped, never dropped silently (F-021).

The tee pump used to retain every byte of child stdout/stderr in memory and
persist full blobs into results/state. Retention is now capped per stream
(1 MiB: first half + last half); anything beyond is drained but not kept, and
the retained text carries an explicit truncation marker with omitted counts.
The diagnostic tail -- the evidence that explains a timeout -- always survives.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from pkcs11_check.core.bounded_output import MAX_BYTES, BoundedCapture, shorten
from pkcs11_check.core.file_runner import _run_subprocess_tee


def test_small_output_retained_verbatim() -> None:
    capture = BoundedCapture("stdout")
    capture.write(b"hello\n")
    capture.write(b"world\n")
    assert capture.getvalue() == b"hello\nworld\n"


def test_empty_capture() -> None:
    assert BoundedCapture("stdout").getvalue() == b""


def test_at_cap_no_marker() -> None:
    capture = BoundedCapture("stdout", max_bytes=16, head_bytes=8)
    capture.write(b"0123456789abcdef")
    assert capture.getvalue() == b"0123456789abcdef"


def test_over_cap_keeps_head_and_tail_with_counts() -> None:
    capture = BoundedCapture("stdout", max_bytes=16, head_bytes=8)
    capture.write(b"HEADHEAD")
    capture.write(b"mid" * 100)
    capture.write(b"TAILTAIL")
    retained = capture.getvalue()
    assert retained.startswith(b"HEADHEAD")
    assert retained.endswith(b"TAILTAIL")
    assert b"omitted" in retained
    assert b"stdout" in retained
    # 8 head + 8 tail shown of 316 total -> 300 omitted.
    assert b"300" in retained
    assert b"316" in retained
    assert len(retained) <= 16 + 256  # cap + small marker slack


def test_marker_counts_span_many_writes() -> None:
    capture = BoundedCapture("stderr", max_bytes=10, head_bytes=4)
    for _ in range(50):
        capture.write(b"xy")
    retained = capture.getvalue()
    assert retained.startswith(b"xyxy")
    assert retained.endswith(b"xyxyxy")
    assert b"stderr" in retained
    assert b"90" in retained  # 100 total - 10 shown


def test_tee_capture_bounded_with_tail_preserved(tmp_path: Path) -> None:
    """A chatty child cannot OOM the runner; the tail still explains the end."""
    del tmp_path
    script = (
        "import sys\n"
        "for i in range(60000):\n"
        "    sys.stdout.write('line-%06d padding-padding-padding\\n' % i)\n"
        "sys.stdout.write('FINAL-DIAGNOSTIC-TAIL\\n')\n"
        "sys.stdout.flush()\n"
    )
    rc, out, _err, _observation = _run_subprocess_tee(
        [sys.executable, "-c", script],
        env={"PATH": "/usr/bin:/bin"},
        timeout=60,
    )
    assert rc == 0
    assert len(out.encode("utf-8")) <= 1024 * 1024 + 512
    assert "omitted" in out
    assert "line-000000" in out
    assert "FINAL-DIAGNOSTIC-TAIL" in out


FILL = b"noise noise noise\n" * 5000


@pytest.mark.parametrize("size", [1, 7, 100, 8192, 10**7])
def test_a_crash_message_in_the_omitted_part_is_kept(size: int) -> None:
    hint = b"thread 'main' panicked at src/lib.rs:7: index out of range"
    raw = b"BEGIN" + FILL + b"\n" + hint + b"\n" + FILL + b"END"
    capture = BoundedCapture("stderr", max_bytes=100, head_bytes=50)
    for start in range(0, len(raw), size):
        capture.write(raw[start : start + size])
    kept = capture.getvalue()
    assert kept.startswith(b"BEGIN") and kept.endswith(b"END")
    assert kept.count(hint) == 1 and len(kept) < 500
    assert f"{len(raw) - 100} bytes omitted".encode() in kept


def test_crash_messages_without_end_stay_small() -> None:
    capture = BoundedCapture("stderr", max_bytes=100, head_bytes=50)
    for _ in range(1000):
        capture.write(b"double free " * 1000)
    assert len(capture.getvalue()) < 20 * 500


def test_a_text_at_the_limit_is_unchanged() -> None:
    text = "\u00e4" * (MAX_BYTES // 2)
    assert shorten("Captured stderr call", text) is text
    assert "3 bytes omitted" in shorten("Captured stderr call", text + "abc")


def test_the_captured_output_of_a_test_is_limited(tmp_path: Path) -> None:
    folder = tmp_path / "testcases"
    folder.mkdir()
    (folder / "test_loud.py").write_text(
        "import sys\ndef test_loud():\n    sys.stderr.write('x' * 5_000_000)\n    assert 0\n",
        encoding="utf-8",
    )
    log = tmp_path / "log.jsonl"
    command = [sys.executable, "-m", "pytest", "-c", os.devnull, "--report-log", str(log)]
    command += ["--p11-module", str(log.with_name("module.so"))]  # the test does not load it
    subprocess.run([*command, str(folder)], capture_output=True, cwd=tmp_path, check=False)
    assert log.stat().st_size < 3 * MAX_BYTES
    assert "bytes omitted" in log.read_text(encoding="utf-8")


@pytest.mark.timeout(60)
@pytest.mark.parametrize("piece", ["x", "Assertion ", "SIG", "\n", "free() "])
def test_the_search_for_crash_messages_is_quick(piece: str) -> None:
    text = piece * (20 * MAX_BYTES // len(piece))
    assert len(shorten("Captured stderr call", text)) < MAX_BYTES + 20 * 500
