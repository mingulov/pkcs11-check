"""Regression tests for crash-vs-timeout classification in the tee runner.

``_run_subprocess_tee`` ends its read loop on pipe-EOF, not process death. A
crashed child whose stdout/stderr is held open by a surviving grandchild (e.g. a
module that spawned a daemon inheriting the pipe fds) keeps the pipes open past
the deadline. The runner must report the child's real (crash) returncode rather
than synthesizing a timeout — otherwise "a segfault IS the finding" is silently
downgraded to a timeout (review findings R2/R5).
"""

from __future__ import annotations

import io
import os
import signal
import sys
import time
from typing import Any

import pytest
from _pytest._io import TerminalWriter

from pkcs11_check.core import file_runner as file_runner_mod
from pkcs11_check.core.crash_codes import crash_detail_name, is_crash_returncode
from pkcs11_check.core.file_runner import _QuietDisplayFilter, _run_subprocess_tee
from pkcs11_check.core.process_observation import build_process_observation

# Direct child spawns a grandchild that inherits stdout/stderr (close_fds keeps
# 0/1/2) and sleeps, holding the pipe open; then the child kills itself abruptly so its
# returncode denotes a crash. The pipe never EOFs before the deadline.
#
# The self-kill is necessarily platform-specific: Windows has no signals at all (there is
# no signal.SIGKILL, so the POSIX form raised AttributeError there). Its ABI-equivalent is
# terminating with an NTSTATUS exception code, which is exactly what crash_codes.py
# recognizes as a crash, so both branches exercise the same product contract.
_SELF_KILL = (
    # argtypes/restype are REQUIRED, not decoration: GetCurrentProcess returns the
    # pseudo-handle (HANDLE)-1, and under ctypes' default c_int signature it is truncated,
    # so the call silently fails and the process exits 0 -- which reads as "no crash".
    # Measured: typed -> 0xC0000005, untyped -> 0.
    "import ctypes\n"
    "k = ctypes.windll.kernel32\n"
    "k.GetCurrentProcess.restype = ctypes.c_void_p\n"
    "k.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]\n"
    # 0xC0000005 == EXCEPTION_ACCESS_VIOLATION, the NTSTATUS a real faulting module yields.
    # Note ctypes.string_at(0) is NOT usable here: Windows SEH translates the fault into a
    # catchable OSError, so the child exits 1 and never reports a crash code at all.
    "k.TerminateProcess(k.GetCurrentProcess(), 0xC0000005)\n"
    if sys.platform == "win32"
    else "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n"
)
_CRASH_WITH_LINGERING_GRANDCHILD = (
    "import subprocess, sys\n"
    "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(25)'])\n" + _SELF_KILL
)


def test_crash_is_not_misreported_as_timeout_when_grandchild_holds_pipe() -> None:
    start = time.monotonic()
    rc, _out, _err, _observation = _run_subprocess_tee(
        [sys.executable, "-c", _CRASH_WITH_LINGERING_GRANDCHILD],
        env=dict(os.environ),
        # Only a wrong runner gets here. The child needs time to start two interpreters.
        timeout=30,
    )
    elapsed = time.monotonic() - start

    # The child crashed, NOT timed out (124). Assert via the product's own platform-aware
    # classifier rather than a POSIX signal number, so this pins the contract the runner
    # actually relies on: negative signal on POSIX, NTSTATUS on Windows.
    assert is_crash_returncode(rc), f"{rc} ({crash_detail_name(rc)}) must classify as a crash"
    assert rc != 124, rc
    if sys.platform == "win32":
        assert rc & 0xFFFFFFFF == 0xC0000005, crash_detail_name(rc)
    else:
        assert rc == -signal.SIGKILL, rc
    # And it returned without the end of the pipe, which the grandchild holds for 25 s.
    assert elapsed < 25, elapsed


def test_genuinely_hung_child_still_times_out() -> None:
    # A live child producing no output must be killed, reaped, and returned as
    # the legacy timeout code while retaining the post-kill raw code.
    rc, _out, _err, observation = _run_subprocess_tee(
        [
            sys.executable,
            "-c",
            "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)",
        ],
        env=dict(os.environ),
        timeout=1,
    )
    assert rc == 124
    assert observation["termination"]["kind"] == "timeout"  # type: ignore[index]
    if sys.platform == "win32":
        assert isinstance(observation["termination"]["raw_code"], int)  # type: ignore[index]
    else:
        assert observation["termination"]["raw_code"] == -signal.SIGKILL  # type: ignore[index]


def test_child_exit_124_reports_raw_exit_without_timeout_claim() -> None:
    # F-012: the previous expectation (bare 124 implies timeout) is the defect
    # this fixes -- a provider exiting 124 was misreported as a timeout. The
    # tee layer reports raw facts only (a self-exit is never "our kill"), so
    # kind is never timeout here; the 124 -> timeout upgrade lives in
    # _run_outer_tee and requires TimeoutExpired evidence (see
    # tests/test_timeout_evidence.py).
    rc, _out, _err, observation = _run_subprocess_tee(
        [sys.executable, "-c", "raise SystemExit(124)"],
        env=dict(os.environ),
        timeout=30,
    )

    assert rc == 124
    assert observation["termination"]["kind"] != "timeout"  # type: ignore[index]
    assert observation["termination"]["raw_code"] == 124  # type: ignore[index]


def test_tee_captures_both_streams_and_returncode() -> None:
    # tee must capture stdout AND stderr in full and return the real exit code.
    # (The reader must not depend on select(), which cannot poll OS pipes on
    # Windows -- issue #3.)
    script = (
        "import sys\n"
        "sys.stdout.write('OUT-marker\\n'); sys.stdout.flush()\n"
        "sys.stderr.write('ERR-marker\\n'); sys.stderr.flush()\n"
        "sys.exit(3)\n"
    )
    rc, out, err, _observation = _run_subprocess_tee(
        [sys.executable, "-c", script], env=dict(os.environ), timeout=30
    )
    assert rc == 3, rc
    assert "OUT-marker" in out, out
    assert "ERR-marker" in err, err


def test_tee_passes_caught_windows_access_violation_to_observation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def windows_observation(*args: Any, **kwargs: Any) -> dict[str, object]:
        return build_process_observation(*args, platform="win32", **kwargs)

    monkeypatch.setattr(file_runner_mod, "build_process_observation", windows_observation)
    script = (
        "import sys\n"
        "sys.stderr.write('Traceback (most recent call last):\\n'"
        " + 'OSError: exception: access violation reading 0x0\\n')\n"
        "sys.exit(1)\n"
    )

    rc, _out, _err, observation = _run_subprocess_tee(
        [sys.executable, "-c", script], env=dict(os.environ), timeout=30
    )

    assert rc == 1
    assert observation["termination"]["kind"] == "exception"  # type: ignore[index]
    assert observation["termination"]["windows_status"] == 0xC0000005  # type: ignore[index]


def test_tee_captures_output_larger_than_pipe_buffer() -> None:
    # Output bigger than the OS pipe buffer (~64KiB) must be captured in full:
    # the reader has to drain concurrently with the child, not after it exits,
    # or the child blocks on a full pipe and we deadlock/truncate.
    n = 300_000
    script = f"import sys\nsys.stdout.write('x' * {n})\nsys.stdout.flush()\n"
    rc, out, _err, _observation = _run_subprocess_tee(
        [sys.executable, "-c", script], env=dict(os.environ), timeout=30
    )
    assert rc == 0, rc
    assert len(out) == n, len(out)


def test_quiet_display_hides_report_log_chatter_but_keeps_capture(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """U6: internal report-log lines leave live display, stay in capture."""
    script = (
        "import sys\n"
        "sys.stdout.write('hello\\n')\n"
        "sys.stdout.write('------ generated report log file: /tmp/x.jsonl -------\\n')\n"
        "sys.stdout.write('world\\n')\n"
    )
    rc, out, _err, _observation = _run_subprocess_tee(
        [sys.executable, "-c", script],
        env=dict(os.environ),
        timeout=30,
        quiet_unit_display=True,
    )
    shown = capsys.readouterr().out
    assert rc == 0, rc
    assert "hello" in shown and "world" in shown, shown
    assert "generated report log file" not in shown, shown
    assert "generated report log file" in out, out


def test_loud_display_shows_everything(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """U6 control: without the flag the display is byte-identical."""
    script = (
        "import sys\nsys.stdout.write("
        "'------ generated report log file: /tmp/x.jsonl -------\\n')\n"
    )
    rc, _out, _err, _observation = _run_subprocess_tee(
        [sys.executable, "-c", script], env=dict(os.environ), timeout=30
    )
    shown = capsys.readouterr().out
    assert rc == 0, rc
    assert "generated report log file" in shown, shown


def test_quiet_display_flushes_long_unterminated_line(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """M6: the hold cap never stalls liveness output (e.g. -q dots).

    20000 newline-free bytes force multiple 8 KiB reads, so the hold cap
    must flush mid-stream however the pipe chunks -- deterministic, no
    sleeps. The completed line still filters on its marker.
    """
    script = (
        "import sys\n"
        "sys.stdout.write('x' * 20000)\n"
        "sys.stdout.write('------ generated report log file: /tmp/x.jsonl -------\\n')\n"
    )
    rc, _out, _err, _observation = _run_subprocess_tee(
        [sys.executable, "-c", script],
        env=dict(os.environ),
        timeout=30,
        quiet_unit_display=True,
    )
    shown = capsys.readouterr().out
    assert rc == 0, rc
    assert "x" * 1024 in shown, shown
    assert "generated report log file" not in shown, shown


def test_quiet_display_eof_flushing_and_filtering(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """M6: EOF flushes a normal tail but still withholds a noise tail."""
    script = "import sys\nsys.stdout.write('tail-no-newline')\nsys.stdout.flush()\n"
    rc, _out, _err, _observation = _run_subprocess_tee(
        [sys.executable, "-c", script],
        env=dict(os.environ),
        timeout=30,
        quiet_unit_display=True,
    )
    shown = capsys.readouterr().out
    assert rc == 0, rc
    assert "tail-no-newline" in shown, shown


def test_quiet_display_eof_withholds_noise_tail(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """M6: an unterminated noise line stays hidden at EOF."""
    script = (
        "import sys\n"
        "sys.stdout.write('------ generated report log file: /tmp/x.jsonl -------')\n"
        "sys.stdout.flush()\n"
    )
    rc, out, _err, _observation = _run_subprocess_tee(
        [sys.executable, "-c", script],
        env=dict(os.environ),
        timeout=30,
        quiet_unit_display=True,
    )
    shown = capsys.readouterr().out
    assert rc == 0, rc
    assert "generated report log file" not in shown, shown
    assert "generated report log file" in out, out


def _long_noise_line(total: int = 1153) -> bytes:
    """A write_sep-framed noise line of exactly ``total`` bytes (with newline)."""
    head = b"------ generated report log file: "
    assert len(head) < total - 1
    return head + b"p" * (total - 1 - len(head)) + b"\n"


def _terminal_writer_separator(width: int = 2220) -> bytes:
    """The real pytest separator line: marker sits past the hold cap."""
    buf = io.StringIO()
    TerminalWriter(file=buf).sep("-", "generated report log file: /tmp/x.jsonl", fullwidth=width)
    return buf.getvalue().encode("utf-8")


@pytest.mark.parametrize("split_at", [None, 7, 10, 30, 1025, 1152])
def test_quiet_filter_split_noise_line_stays_hidden(split_at: int | None) -> None:
    """R18-3a: a noise line is hidden however the pipe chunks it.

    Split points cover whole delivery, right after the dashes, mid-marker
    (twice), the old hold-cap trip point, and just before the newline.
    """
    line = _long_noise_line()
    assert len(line) == 1153
    chunks = [line] if split_at is None else [line[:split_at], line[split_at:]]
    display = _QuietDisplayFilter()
    shown = b"".join(display.feed(chunk) for chunk in chunks) + display.finish()
    assert shown == b""


def test_quiet_filter_shows_dots_immediately() -> None:
    """R18-3b: short liveness output never waits for EOF in quiet mode."""
    display = _QuietDisplayFilter()
    assert display.feed(b"." * 40) == b"." * 40
    assert display.feed(b"more\n") == b"more\n"
    assert display.finish() == b""


def test_quiet_filter_holds_noise_prefix_across_chunks() -> None:
    """R18-3a: a dash-tolerant marker prefix holds until it resolves."""
    display = _QuietDisplayFilter()
    assert display.feed(b"--- gen") == b""
    assert display.feed(b"erated report log file: /x ---\nOK\n") == b"OK\n"
    assert display.finish() == b""


def test_quiet_filter_suppression_resumes_after_newline() -> None:
    """R18-3a: a mid-line marker drops through the next newline, then shows."""
    display = _QuietDisplayFilter()
    assert display.feed(b"------ generated report log file: /par") == b""
    assert display.feed(b"tial-path ---\nvisible\n") == b"visible\n"
    assert display.finish() == b""


def test_quiet_filter_cap_flushes_markerless_dash_run() -> None:
    """R18-3a: the cap backstops dash-only runs that never resolve."""
    display = _QuietDisplayFilter()
    shown = display.feed(b"-" * 2000)
    assert len(shown) > 1024
    assert shown + display.finish() == b"-" * 2000


def test_quiet_filter_wide_separator_split_mid_marker_stays_hidden() -> None:
    """R19-3: Codex's 2220-wide separator hides marker+path whole and split.

    The split lands past the hold cap, so leading framing dashes may show
    (content-free, like any pytest separator); the marker, path, and
    everything after them never do.
    """
    line = _terminal_writer_separator()
    assert len(line) > 1024 and b"generated report log file:" in line
    split_at = line.find(b"generated") + 5
    assert split_at > 1024
    whole = _QuietDisplayFilter()
    assert whole.feed(line) + whole.finish() == b""
    split = _QuietDisplayFilter()
    shown = split.feed(line[:split_at]) + split.feed(line[split_at:]) + split.finish()
    assert b"generated" not in shown
    assert b"/tmp/x.jsonl" not in shown
    assert shown.strip(b"- ") == b""


def test_quiet_filter_holds_mid_line_marker_prefix() -> None:
    """R19-3: a marker starting mid-tail still suppresses (suffix match)."""
    display = _QuietDisplayFilter()
    assert display.feed(b"foo gener") == b""
    assert display.feed(b"ated report log file: /x\nOK\n") == b"OK\n"
    assert display.finish() == b""


def test_quiet_filter_cap_overlap_preserves_split_marker() -> None:
    """R19-3: a cap flush never breaks a marker across the boundary."""
    display = _QuietDisplayFilter()
    shown = display.feed(b"-" * 2000 + b"generated rep")
    assert b"generated rep" not in shown
    assert display.feed(b"ort log file: /p ---\nDONE\n") == b"DONE\n"
    assert display.finish() == b""


def test_quiet_filter_finish_shows_held_non_noise() -> None:
    """R18-3: an unresolved held prefix still shows at EOF (evidence)."""
    display = _QuietDisplayFilter()
    assert display.feed(b"--- gen") == b""
    assert display.finish() == b"--- gen"


def test_quiet_filter_finish_withholds_noise() -> None:
    """R18-3: an unterminated noise tail stays hidden at EOF."""
    display = _QuietDisplayFilter()
    assert display.feed(b"------ generated report log file: /x ---") == b""
    assert display.finish() == b""


def test_quiet_display_hides_chunked_long_noise_line(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R18-3a end to end: a two-write noise line hides however chunked."""
    head = "------ generated report log file: " + "p" * 990
    tail = "q" * 100 + "\n"
    script = (
        "import sys\n"
        f"sys.stdout.write({head!r})\n"
        "sys.stdout.flush()\n"
        f"sys.stdout.write({tail!r})\n"
        "sys.stdout.flush()\n"
    )
    rc, out, _err, _observation = _run_subprocess_tee(
        [sys.executable, "-c", script],
        env=dict(os.environ),
        timeout=30,
        quiet_unit_display=True,
    )
    shown = capsys.readouterr().out
    assert rc == 0, rc
    assert "generated report log file" not in shown, shown
    assert "p" * 990 in out and "q" * 100 in out, out
