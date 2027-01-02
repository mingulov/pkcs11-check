"""Unit tests for the shared append-only JSONL primitive."""

from __future__ import annotations

import errno
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core._jsonl_append import (
    AppendError,
    JsonlAppender,
    _reset_pid_cache,
    cached_pid,
)


def _appender(tmp_path: Path, **kwargs) -> JsonlAppender:
    return JsonlAppender(tmp_path / "test.jsonl", **kwargs)


def test_appends_line_with_newline_and_flushes(tmp_path: Path) -> None:
    app = _appender(tmp_path)
    try:
        written = app.append_line('{"seq": 0}')
        assert written > 0
        app.append_line('{"seq": 1}')
    finally:
        app.close()
    assert (tmp_path / "test.jsonl").read_bytes() == b'{"seq": 0}\n{"seq": 1}\n'


def test_pid_guard_reopens_on_pid_change(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_open = os.open
    opens: list[int] = []

    def counting_open(*args: Any, **kwargs: Any) -> int:
        opens.append(1)
        return real_open(*args, **kwargs)

    monkeypatch.setattr(os, "open", counting_open)
    app = _appender(tmp_path)
    try:
        app.append_line('{"seq": 0}')
        assert len(opens) == 1
        monkeypatch.setattr(os, "getpid", lambda: 99999999)
        app.append_line('{"seq": 1}')
        assert len(opens) == 2
    finally:
        app.close()
    assert (tmp_path / "test.jsonl").read_bytes().count(b"\n") == 2


def test_fork_inherit_mode_keeps_fd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_open = os.open
    opens: list[int] = []

    def counting_open(*args: Any, **kwargs: Any) -> int:
        opens.append(1)
        return real_open(*args, **kwargs)

    monkeypatch.setattr(os, "open", counting_open)
    app = _appender(tmp_path, on_fork="inherit")
    try:
        app.append_line('{"seq": 0}')
        monkeypatch.setattr(os, "getpid", lambda: 99999999)
        app.append_line('{"seq": 1}')
        assert len(opens) == 1
    finally:
        app.close()
    assert (tmp_path / "test.jsonl").read_bytes().count(b"\n") == 2


def test_failure_reports_bytes_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_write = os.write
    calls = 0

    def partial_then_fail(fd: int, data: bytes) -> int:
        nonlocal calls
        calls += 1
        if calls == 1:
            return real_write(fd, data[:5])
        raise OSError(errno.EIO, "injected fault")

    monkeypatch.setattr(os, "write", partial_then_fail)
    app = _appender(tmp_path)
    try:
        with pytest.raises(AppendError) as excinfo:
            app.append_line('{"seq": 0, "pad": "0123456789"}')
        assert excinfo.value.bytes_written == 5
    finally:
        app.close()


def test_transient_eagain_retries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_write = os.write
    attempts: list[int] = []

    def flaky(fd: int, data: bytes) -> int:
        attempts.append(len(data))
        if len(attempts) < 3:
            raise OSError(errno.EAGAIN, "injected transient")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", flaky)
    app = _appender(tmp_path)
    try:
        written = app.append_line('{"seq": 0}')
    finally:
        app.close()
    assert written == len(b'{"seq": 0}\n')
    assert len(attempts) == 3
    assert (tmp_path / "test.jsonl").read_bytes() == b'{"seq": 0}\n'


def test_non_transient_raises_without_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempts: list[int] = []

    def failing(fd: int, data: bytes) -> int:
        attempts.append(len(data))
        raise OSError(errno.EIO, "injected fault")

    monkeypatch.setattr(os, "write", failing)
    app = _appender(tmp_path)
    try:
        with pytest.raises(AppendError):
            app.append_line('{"seq": 0}')
        assert len(attempts) == 1
    finally:
        app.close()


_CLOSES_TWICE = """
import os, sys
from contextlib import suppress
from pkcs11_check.core._jsonl_append import JsonlAppender

def opens(name):
    return os.open(name, os.O_WRONLY | os.O_CREAT, 0o600)

if int(sys.argv[1]):
    import resource
    most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (int(sys.argv[1]), most))
first = opens("first")
os.close(first)
log = JsonlAppender("log")
with suppress(OSError):
    os.close(first)
assert opens("second") == first
log.append_line("ours")
"""


@pytest.mark.skipif(os.name == "nt", reason="Windows cannot choose the number of a file")
@pytest.mark.parametrize("most_files", [0, 256, 64], ids=["usual", "256", "64"])
def test_a_module_that_closes_a_file_twice_does_not_get_our_lines(
    tmp_path: Path, most_files: int
) -> None:
    command = [sys.executable, "-c", _CLOSES_TWICE, str(most_files)]
    done = subprocess.run(command, cwd=tmp_path, check=False, capture_output=True, encoding="utf-8")
    # With so few files there is no number far away. Then it is as it was, and no error.
    assert done.returncode == 0, done.stderr
    ours, second = (tmp_path / name for name in ("log", "second"))
    assert (second if most_files == 64 else ours).read_text(encoding="utf-8") == "ours\n"


def test_the_error_says_that_somebody_else_closed_the_file(tmp_path: Path) -> None:
    log = JsonlAppender(tmp_path / "log")
    os.close(log.fileno())
    with pytest.raises(AppendError, match="closed the file, perhaps the module"):
        log.append_line("ours")
    log.close()


def test_close_ignores_errors(tmp_path: Path) -> None:
    app = _appender(tmp_path)
    app.close()
    app.close()  # double close must not raise


def test_constructor_opens_eagerly(tmp_path: Path) -> None:
    with pytest.raises(AppendError):
        JsonlAppender(tmp_path / "no-such-dir" / "j.jsonl")


def test_no_crlf_translation(tmp_path: Path) -> None:
    app = _appender(tmp_path)
    try:
        app.append_line('{"seq": 0}')
    finally:
        app.close()
    assert b"\r" not in (tmp_path / "test.jsonl").read_bytes()


def test_cached_pid_tracks_getpid_replacement(monkeypatch: pytest.MonkeyPatch) -> None:
    """The pid cache keys on the getpid implementation, never stale."""
    assert cached_pid() == os.getpid()
    with monkeypatch.context() as scoped:
        scoped.setattr(os, "getpid", lambda: 424242)
        assert cached_pid() == 424242
        scoped.setattr(os, "getpid", lambda: 434343)
        assert cached_pid() == 434343
    assert cached_pid() == os.getpid()


def test_cached_pid_reset_forces_reread(monkeypatch: pytest.MonkeyPatch) -> None:
    """The fork hook's reset drops the cache so the next read is fresh."""
    assert cached_pid() == os.getpid()
    with monkeypatch.context() as scoped:
        scoped.setattr(os, "getpid", lambda: 424242)
        assert cached_pid() == 424242
        _reset_pid_cache()
        scoped.setattr(os, "getpid", lambda: 434343)
        assert cached_pid() == 434343
        _reset_pid_cache()
    assert cached_pid() == os.getpid()


def test_append_line_rejects_embedded_breaks(tmp_path: Path) -> None:
    app = _appender(tmp_path)
    try:
        with pytest.raises(ValueError, match="embedded line breaks"):
            app.append_line('{"a": 1}\n{"b": 2}')
        with pytest.raises(ValueError, match="embedded line breaks"):
            app.append_line('{"a": 1}\r')
    finally:
        app.close()
