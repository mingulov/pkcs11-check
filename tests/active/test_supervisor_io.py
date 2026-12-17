"""Supervisor-only controls: no subprocess, provider or module loader."""

import os
import stat

import pytest

from pkcs11_check.active import run
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner


class Sink:
    def __init__(self, chunks):
        self.chunks = iter(chunks)
        self.data = bytearray()

    def write(self, data):
        n = next(self.chunks)
        if isinstance(n, Exception):
            raise n
        n = min(n, len(data))
        self.data.extend(data[:n])
        return n

    def fileno(self):
        return 42

    def close(self):
        pass


def test_frame_written_fully_before_fsync(monkeypatch):
    j = run.Journal(None, {})
    j.socket = sink = Sink([1, 2, 200])
    synced = []
    monkeypatch.setattr(run.os, "fsync", lambda fd: synced.append(bytes(sink.data)))
    j.put(["stop", "deadline", 1])
    assert synced == [b'["stop","deadline",1]\n']


@pytest.mark.parametrize("failure", [OSError("disk full"), 0])
def test_bad_writer_is_poisoned_and_tail_is_never_certified(monkeypatch, failure):
    j = run.Journal(None, {})
    j.socket = sink = Sink([1, failure, 200])
    synced = []
    monkeypatch.setattr(run.os, "fsync", lambda fd: synced.append(fd))
    with pytest.raises(OSError):
        j.put(["event", ["ready"]])
    j.put(["stop", "deadline", 0])
    assert not synced and bytes(sink.data) == b"["


def test_new_entry_and_header_sync_before_return(tmp_path, monkeypatch):
    real = os.fsync
    syncs = []

    def note(fd):
        syncs.append(stat.S_ISDIR(os.fstat(fd).st_mode))
        real(fd)

    monkeypatch.setattr(run.os, "fsync", note)
    j = run.Journal(tmp_path / "journal", {"v": 1})
    try:
        assert syncs == [False, True]
    finally:
        j.close()


def test_directory_sync_error_closes_journal_and_preserves_valid_header(tmp_path, monkeypatch):
    real = os.fsync
    checked = []

    def note(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("directory sync unavailable")
        checked.append(fd)
        real(fd)

    monkeypatch.setattr(run.os, "fsync", note)
    path = tmp_path / "journal"
    with pytest.raises(OSError, match="directory sync unavailable"):
        run.Journal(path, {"v": 1})
    with pytest.raises(OSError):
        os.fstat(checked[0])
    assert path.read_text() == '["header",{"v":1}]\n'


def test_expired_preflight_never_starts_worker(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("worker launched after deadline")

    monkeypatch.setattr(run.subprocess, "Popen", forbidden)
    assert run.stream(["NEVER"], 0, forbidden) == "deadline"


def test_normal_cli_refuses_unpersisted_initial_name_before_any_fixture(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("fixture preflight must not start before the new journal is durable")

    monkeypatch.setattr(run, "command", forbidden)
    orig = os.fsync

    def sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("directory sync failure")
        orig(fd)

    monkeypatch.setattr(run.os, "fsync", sync)
    path = tmp_path / "journal"
    cli = PlainCliRunner()
    result = cli.invoke(
        app, ["characterize", "--module", "never-inspected.so", "--journal", str(path)]
    )
    assert result.exit_code == 2 and "Cannot start or save this run" in result.output
    assert path.is_file()
    replay = cli.invoke(app, ["characterize", "--recover-journal", str(path), "--output", "json"])
    import json

    d = json.loads(replay.output)
    assert replay.exit_code == 1 and d["attempts"] == [] and d["status"] == "partial"
    assert d["stop_reason"] == "journal-interrupted"
