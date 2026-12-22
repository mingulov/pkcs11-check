"""fetch-data freshness skip, retry, and JSON status (#132).

CI wrappers cache the vector data dir; 0.3.2 weakened that cache three ways:
``fetch-data`` always re-downloaded everything, a single transient network
error failed the whole fetch, and ``--status`` printed rich text only. These
tests pin the fix: skip-at-pin (with ``--force`` to re-fetch), backoff retry
on transient errors only (never on a checksum mismatch), and ``--status
--output json`` with a ``manifest_sha256`` CI cache key. No network: urlopen
is stubbed everywhere.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import ssl
import sys
import zipfile
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError

import pytest

from pkcs11_check.cli import fetch_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.cli.fetch_cmd import _load_manifest, _record_fetched_version
from pkcs11_check.testcases.data import SOURCES_TOML
from tests._plain_cli_runner import PIPED, PlainCliRunner

runner = PlainCliRunner()

_PIN = "a" * 40


def _entry(**overrides: object) -> dict[str, object]:
    entry: dict[str, object] = {
        "repo": "X/Y",
        "commit": _PIN,
        "commit_date": "2026-01-01T00:00:00Z",
        "description": "demo source",
    }
    entry.update(overrides)
    return entry


class _FakeFetchResponse(io.BytesIO):
    """Minimal urlopen response: context manager + headers + read()."""

    def __init__(self, payload: bytes) -> None:
        super().__init__(payload)
        self.headers = {"Content-Length": str(len(payload))}


def _zip_bytes(files: dict[str, bytes], prefix: str = "Y-aaa/") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for rel, content in files.items():
            zf.writestr(prefix + rel, content)
    return buf.getvalue()


def _stub_download(payload: bytes, calls: dict[str, Any]) -> Any:  # noqa: ANN401
    """Stand-in for _download_with_progress: counts calls, writes payload."""

    def fake(url: str, dest: Path, label: str) -> None:
        calls["count"] = int(calls.get("count", 0)) + 1
        calls["url"] = url
        calls["label"] = label
        dest.write_bytes(payload)

    return fake


def _http_error(code: int) -> HTTPError:
    return HTTPError("https://example.com/f.zip", code, "reason", {}, None)


class TestSkipAtPin:
    def test_fetch_one_skips_when_at_pin(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """commit == pin + dir exists => no download, sentinel untouched."""
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(b"x", calls))
        dest = tmp_path / "demo"
        dest.mkdir()
        (dest / "sentinel.txt").write_text("keep", encoding="utf-8")
        entry = _entry()
        _record_fetched_version("demo", entry, tmp_path)
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        assert calls.get("count", 0) == 0
        assert (dest / "sentinel.txt").read_text(encoding="utf-8") == "keep"

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission semantics")
    def test_fetch_one_current_skips_lock_on_read_only_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A current source on a read-only data dir skips WITHOUT the lock (N1).

        Opening versions.json.lock for append fails on a 0555 dir
        (baked-in image layers, read-only cache mounts); a current
        source needs no write, so it must return before locking.
        """
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            pytest.skip("root bypasses permission bits")
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(b"x", calls))
        (tmp_path / "demo").mkdir()
        entry = _entry()
        _record_fetched_version("demo", entry, tmp_path)
        tmp_path.chmod(0o555)
        try:
            assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        finally:
            tmp_path.chmod(0o755)
        assert calls.get("count", 0) == 0
        assert not (tmp_path / "versions.json.lock").exists()

    def test_fetch_one_receipt_invalidated_mid_check_takes_locked_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A receipt invalidated between the lock-free reads takes the lock (GX3).

        R1 reads a matching receipt while a concurrent forced fetch is
        mid-replace; the directory check then sees the partial install.
        The double-read observes the invalidation and falls through to
        the locked path, which repairs -- instead of skipping a torn
        install as current.
        """
        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        dest = tmp_path / "demo"
        dest.mkdir()
        (dest / "partial-junk.txt").write_text("torn", encoding="utf-8")
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        _record_fetched_version("demo", entry, tmp_path)
        matching = fetch_cmd._read_fetched_versions(tmp_path)

        real_read = fetch_cmd._read_fetched_versions
        reads = {"n": 0}

        def scripted_read(data_dir: Path) -> dict[str, dict[str, str]]:
            reads["n"] += 1
            if reads["n"] == 1:
                return {name: dict(receipt) for name, receipt in matching.items()}
            if reads["n"] == 2:
                # The concurrent fetch invalidated the receipt after R1.
                return {}
            return real_read(data_dir)

        monkeypatch.setattr(fetch_cmd, "_read_fetched_versions", scripted_read)
        # The on-disk receipt is invalidated too: the concurrent fetch
        # died mid-replace, so the locked re-check must repair rather
        # than trust the torn dir.
        (tmp_path / "versions.json").write_text("{}\n", encoding="utf-8")
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        assert calls["count"] == 1
        assert reads["n"] >= 3
        assert (dest / "vec.json").is_file()
        assert not (dest / "partial-junk.txt").exists()

    def test_fetch_one_refetches_when_stale(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Recorded commit != pin => download + reinstall."""
        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        dest = tmp_path / "demo"
        dest.mkdir()
        (dest / "old.txt").write_text("stale", encoding="utf-8")
        _record_fetched_version("demo", _entry(commit="0" * 40), tmp_path)
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        assert calls["count"] == 1
        assert (dest / "vec.json").is_file()
        assert not (dest / "old.txt").exists()

    def test_fetch_one_refetches_when_unrecorded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Dir exists but no versions.json entry => download."""
        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        (tmp_path / "demo").mkdir()
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        assert calls["count"] == 1

    def test_fetch_one_refetches_when_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No dir at all => download (plain first fetch)."""
        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        assert calls["count"] == 1
        assert (tmp_path / "demo" / "vec.json").is_file()

    def test_fetch_one_refetches_when_path_is_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A regular file squatting on the source dir is not a usable install."""
        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        (tmp_path / "demo").write_text("squat", encoding="utf-8")
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        _record_fetched_version("demo", entry, tmp_path)
        fetched = fetch_cmd._read_fetched_versions(tmp_path)
        assert fetch_cmd._source_state("demo", entry, fetched, tmp_path) == "missing"
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        assert calls["count"] == 1
        assert (tmp_path / "demo").is_dir()

    def test_failed_replace_leaves_no_certifiable_partial(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failed --force replace must not leave a partial dir the next fetch trusts."""
        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        _record_fetched_version("demo", entry, tmp_path)
        (tmp_path / "demo").mkdir()

        def failing_move(src: str, dst: str) -> str:
            Path(dst).mkdir(parents=True, exist_ok=True)
            (Path(dst) / "partial.txt").write_text("torn", encoding="utf-8")
            raise OSError("cross-device link vanished mid-copy")

        monkeypatch.setattr(fetch_cmd.shutil, "move", failing_move)
        with pytest.raises(OSError, match="vanished"):
            fetch_cmd._fetch_one("demo", entry, tmp_path, force=True)
        assert not (tmp_path / "demo").exists()
        fetched = fetch_cmd._read_fetched_versions(tmp_path)
        assert fetch_cmd._source_state("demo", entry, fetched, tmp_path) == "missing"

    @pytest.mark.parametrize("exc_type", [OSError, KeyboardInterrupt])
    def test_interrupted_replace_leaves_no_certifiable_partial(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc_type: type[BaseException]
    ) -> None:
        """Any interruption of the replace (incl. Ctrl-C) must decertify the install.

        The receipt is invalidated BEFORE the destructive rmtree/move, so a
        partial dir can never sit beside a matching receipt (DX2). The next
        ordinary fetch refetches instead of skipping as current.
        """
        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        _record_fetched_version("demo", entry, tmp_path)
        (tmp_path / "demo").mkdir()

        def failing_move(src: str, dst: str) -> str:
            Path(dst).mkdir(parents=True, exist_ok=True)
            (Path(dst) / "partial.txt").write_text("torn", encoding="utf-8")
            raise exc_type("torn mid-copy")

        with monkeypatch.context() as m:
            m.setattr(fetch_cmd.shutil, "move", failing_move)
            with pytest.raises(exc_type):
                fetch_cmd._fetch_one("demo", entry, tmp_path, force=True)
        fetched = fetch_cmd._read_fetched_versions(tmp_path)
        assert fetch_cmd._source_state("demo", entry, fetched, tmp_path) != "current"
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        assert calls["count"] == 2
        assert (tmp_path / "demo" / "vec.json").is_file()

    def test_torn_remove_leaves_no_certifiable_partial(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Ctrl-C during the pre-move rmtree also decertifies (DX2: rmtree covered)."""
        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        _record_fetched_version("demo", entry, tmp_path)
        (tmp_path / "demo").mkdir()
        (tmp_path / "demo" / "old.txt").write_text("old", encoding="utf-8")

        def torn_remove(dest: Path) -> None:
            (dest / "old.txt").unlink()
            (dest / "torn.txt").write_text("torn", encoding="utf-8")
            raise KeyboardInterrupt("ctrl-c during rmtree")

        with monkeypatch.context() as m:
            m.setattr(fetch_cmd, "_remove_installed_path", torn_remove)
            with pytest.raises(KeyboardInterrupt):
                fetch_cmd._fetch_one("demo", entry, tmp_path, force=True)
        fetched = fetch_cmd._read_fetched_versions(tmp_path)
        assert fetch_cmd._source_state("demo", entry, fetched, tmp_path) != "current"
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        assert calls["count"] == 2

    def test_denied_cleanup_after_failed_move_leaves_no_certifiable_partial(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failed move plus denied cleanup still decertifies (DX2)."""
        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        _record_fetched_version("demo", entry, tmp_path)
        (tmp_path / "demo").mkdir()
        real_remove = fetch_cmd._remove_installed_path
        seen = {"n": 0}

        def flaky_remove(dest: Path) -> None:
            seen["n"] += 1
            if seen["n"] == 1:
                real_remove(dest)
                return
            raise OSError("cleanup denied")

        def failing_move(src: str, dst: str) -> str:
            Path(dst).mkdir(parents=True, exist_ok=True)
            (Path(dst) / "partial.txt").write_text("torn", encoding="utf-8")
            raise OSError("cross-device link vanished mid-copy")

        with monkeypatch.context() as m:
            m.setattr(fetch_cmd, "_remove_installed_path", flaky_remove)
            m.setattr(fetch_cmd.shutil, "move", failing_move)
            with pytest.raises(OSError, match="vanished"):
                fetch_cmd._fetch_one("demo", entry, tmp_path, force=True)
        assert seen["n"] == 2
        fetched = fetch_cmd._read_fetched_versions(tmp_path)
        assert fetch_cmd._source_state("demo", entry, fetched, tmp_path) != "current"
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        assert calls["count"] == 2

    def test_checksum_mismatch_keeps_prior_install_certified(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Invalidation happens after verify: a bad download keeps the old receipt."""
        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        entry = _entry(archive_sha256="0" * 64)
        dest = tmp_path / "demo"
        dest.mkdir()
        (dest / "old.txt").write_text("old", encoding="utf-8")
        _record_fetched_version("demo", entry, tmp_path)
        assert fetch_cmd._fetch_one("demo", entry, tmp_path, force=True) is False
        assert (dest / "old.txt").read_text(encoding="utf-8") == "old"
        fetched = fetch_cmd._read_fetched_versions(tmp_path)
        assert fetch_cmd._source_state("demo", entry, fetched, tmp_path) == "current"

    def test_fetch_one_refetches_when_archive_sha_changed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Same-commit sources.toml sha change => refetch, never skip."""
        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        (tmp_path / "demo").mkdir()
        _record_fetched_version("demo", _entry(archive_sha256="0" * 64), tmp_path)
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        fetched = fetch_cmd._read_fetched_versions(tmp_path)
        assert fetch_cmd._source_state("demo", entry, fetched, tmp_path) == "stale"
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        assert calls["count"] == 1

    def test_fetch_one_refetches_when_include_selection_changed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Same archive + changed include selection => refetch, never skip (DX7)."""
        payload = _zip_bytes({"vec.json": b"{}", "more.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        (tmp_path / "demo").mkdir()
        sha = hashlib.sha256(payload).hexdigest()
        _record_fetched_version("demo", _entry(archive_sha256=sha, include=["vec.json"]), tmp_path)
        entry = _entry(archive_sha256=sha, include=["vec.json", "more.json"])
        fetched = fetch_cmd._read_fetched_versions(tmp_path)
        assert fetch_cmd._source_state("demo", entry, fetched, tmp_path) == "stale"
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        assert calls["count"] == 1
        fetched = fetch_cmd._read_fetched_versions(tmp_path)
        assert fetch_cmd._source_state("demo", entry, fetched, tmp_path) == "current"

    def test_force_refetches_at_pin(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """force=True re-downloads even when versions.json matches the pin."""
        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        (tmp_path / "demo").mkdir()
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        _record_fetched_version("demo", entry, tmp_path)
        assert fetch_cmd._fetch_one("demo", entry, tmp_path, force=True) is True
        assert calls["count"] == 1

    @pytest.mark.parametrize(
        ("argv", "expected_force"),
        [(["fetch-data", "NAME"], False), (["fetch-data", "NAME", "--force"], True)],
    )
    def test_force_flag_wiring(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        argv: list[str],
        expected_force: bool,
    ) -> None:
        """The CLI --force flag reaches _fetch_one (default False)."""
        name = next(iter(_load_manifest()))
        seen: dict[str, Any] = {}

        def fake(
            got_name: str,
            got_entry: dict[str, object],
            got_dir: Path,
            *,
            force: bool = False,
        ) -> bool:
            seen["name"] = got_name
            seen["force"] = force
            return True

        monkeypatch.setattr(fetch_cmd, "_fetch_one", fake)
        result = runner.invoke(
            app, [a if a != "NAME" else name for a in argv] + ["--data-dir", str(tmp_path)]
        )
        assert result.exit_code == 0, result.output
        assert seen == {"name": name, "force": expected_force}


class TestDataDirSerialization:
    def test_fetch_one_waits_for_data_dir_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two fetches sharing a data dir serialize: _fetch_one blocks while
        another holder owns the dir lock, then proceeds (EX2). Without the
        lock the receipt read-modify-writes interleave and one writer can
        resurrect a receipt for a torn install."""
        import threading

        from pkcs11_check.core._run_guard import try_lock_file, unlock_file

        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        held = try_lock_file(fetch_cmd._fetch_lock_path(tmp_path))
        assert held is not None
        done: dict[str, Any] = {}

        def _run() -> None:
            done["ok"] = fetch_cmd._fetch_one("demo", entry, tmp_path)

        worker = threading.Thread(target=_run, daemon=True)
        worker.start()
        try:
            worker.join(timeout=5.0)
            assert worker.is_alive()
        finally:
            unlock_file(held)
        worker.join(timeout=60.0)
        assert not worker.is_alive()
        assert done.get("ok") is True
        assert calls["count"] == 1
        assert (tmp_path / "demo" / "vec.json").is_file()

    def test_fetch_one_releases_data_dir_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A finished fetch leaves the dir lock acquirable (no stuck holder)."""
        from pkcs11_check.core._run_guard import try_lock_file, unlock_file

        payload = _zip_bytes({"vec.json": b"{}"})
        calls: dict[str, Any] = {}
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        entry = _entry(archive_sha256=hashlib.sha256(payload).hexdigest())
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is True
        probe = try_lock_file(fetch_cmd._fetch_lock_path(tmp_path))
        assert probe is not None
        unlock_file(probe)


@pytest.mark.parametrize("operation", ["listing", "interrupted", "mismatch"])
def test_checksum_archive_lifetime_and_bounded_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    """The downloader must own its output path; no live Windows delete-on-close handle."""
    payload = _zip_bytes({"vec.json": b"x" * 300_000})
    actual = hashlib.sha256(payload).hexdigest()
    entry = _entry(archive_sha256="0" * 64)
    paths: list[Path] = []
    existed: list[bool] = []
    reads: list[str] = []
    whole: list[str] = []
    original_read = Path.read_bytes
    original_open = Path.open

    def download(_url: str, dest: Path, _label: str) -> None:
        paths.append(dest)
        existed.append(dest.exists())
        dest.write_bytes(payload)
        if operation == "interrupted":
            raise OSError("synthetic transfer interruption")

    def read_bytes(path: Path) -> bytes:
        if path in paths:
            whole.append(path.name)
        return original_read(path)

    def opened(path: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if path in paths and mode == "rb":
            reads.append(path.name)
        return original_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(fetch_cmd, "_load_manifest", lambda: {"demo": entry})
    monkeypatch.setattr(fetch_cmd, "_download_with_progress", download)
    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    monkeypatch.setattr(Path, "open", opened)
    args = ["demo"] if operation == "mismatch" else ["--checksums"]
    result = runner.invoke(app, ["fetch-data", *args, "--data-dir", str(tmp_path)])
    assert len(paths) == 1
    assert not paths[0].exists()
    assert existed == [False]
    assert not (tmp_path / "demo").exists()
    assert not fetch_cmd._read_fetched_versions(tmp_path)
    assert whole == []
    if operation == "interrupted":
        assert isinstance(result.exception, OSError)
        assert "synthetic transfer interruption" in str(result.exception)
        assert reads == []
        return
    assert reads == [paths[0].name]
    assert result.exit_code == (1 if operation == "mismatch" else 0), result.output
    plain = "".join(result.output.split())
    if operation == "mismatch":
        assert f"Actual:{actual}" in plain
        assert "Expected:" + "0" * 64 in plain
    else:
        assert f'archive_sha256="{actual}"' in plain


class TestRetry:
    def test_transient_failures_then_success(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two transient failures then success: 3 attempts, 2 backoff sleeps."""
        attempts: list[str] = []
        sleeps: list[float] = []

        def flaky(url: str, **kwargs: Any) -> _FakeFetchResponse:
            attempts.append(url)
            if len(attempts) < 3:
                raise URLError("connection reset")
            return _FakeFetchResponse(b"data")

        monkeypatch.setattr(fetch_cmd, "urlopen", flaky)
        monkeypatch.setattr(fetch_cmd, "sleep", sleeps.append)
        dest = tmp_path / "f.zip"
        fetch_cmd._download_with_progress("https://example.com/f.zip", dest, "label")
        assert dest.read_bytes() == b"data"
        assert len(attempts) == 3
        assert len(sleeps) == 2
        assert sleeps[1] >= sleeps[0] > 0

    def test_gives_up_after_max_attempts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Persistent transient errors: exactly 3 attempts, then the error."""
        attempts: list[str] = []

        def always_fail(url: str, **kwargs: Any) -> _FakeFetchResponse:
            attempts.append(url)
            raise URLError("connection reset")

        monkeypatch.setattr(fetch_cmd, "urlopen", always_fail)
        monkeypatch.setattr(fetch_cmd, "sleep", lambda _s: None)
        with pytest.raises(URLError, match="connection reset"):
            fetch_cmd._download_with_progress(
                "https://example.com/f.zip", tmp_path / "f.zip", "label"
            )
        assert len(attempts) == 3

    def test_retries_429_and_5xx(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """HTTP 500 then 429 then success: all transient, download lands."""
        attempts: list[str] = []
        errors = [_http_error(500), _http_error(429)]

        def flaky(url: str, **kwargs: Any) -> _FakeFetchResponse:
            attempts.append(url)
            if errors:
                raise errors.pop(0)
            return _FakeFetchResponse(b"data")

        monkeypatch.setattr(fetch_cmd, "urlopen", flaky)
        monkeypatch.setattr(fetch_cmd, "sleep", lambda _s: None)
        dest = tmp_path / "f.zip"
        fetch_cmd._download_with_progress("https://example.com/f.zip", dest, "label")
        assert dest.read_bytes() == b"data"
        assert len(attempts) == 3

    @pytest.mark.parametrize("code", [400, 403, 404])
    def test_no_retry_on_client_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
    ) -> None:
        """HTTP 4xx (not 429): fail fast on the first attempt."""
        attempts: list[str] = []

        def failing(url: str, **kwargs: Any) -> _FakeFetchResponse:
            attempts.append(url)
            raise _http_error(code)

        monkeypatch.setattr(fetch_cmd, "urlopen", failing)
        monkeypatch.setattr(fetch_cmd, "sleep", lambda _s: None)
        with pytest.raises(HTTPError):
            fetch_cmd._download_with_progress(
                "https://example.com/f.zip", tmp_path / "f.zip", "label"
            )
        assert len(attempts) == 1

    def test_checksum_mismatch_fails_fast_one_attempt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A checksum mismatch is never retried: one download, False."""
        calls: dict[str, Any] = {}
        payload = _zip_bytes({"vec.json": b"{}"})
        monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
        entry = _entry(archive_sha256="0" * 64)
        assert fetch_cmd._fetch_one("demo", entry, tmp_path) is False
        assert calls["count"] == 1

    def test_no_retry_on_tls_certificate_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A wrapped TLS cert-verification failure is permanent: 1 attempt."""
        attempts: list[str] = []

        def failing(url: str, **kwargs: Any) -> _FakeFetchResponse:
            attempts.append(url)
            raise URLError(ssl.SSLCertVerificationError("certificate verify failed"))

        monkeypatch.setattr(fetch_cmd, "urlopen", failing)
        monkeypatch.setattr(fetch_cmd, "sleep", lambda _s: None)
        with pytest.raises(URLError, match="certificate verify failed"):
            fetch_cmd._download_with_progress(
                "https://example.com/f.zip", tmp_path / "f.zip", "label"
            )
        assert len(attempts) == 1

    def test_tls_certificate_failure_is_not_transient(self) -> None:
        """The classifier carves wrapped cert errors out of the URLError bucket."""
        assert (
            fetch_cmd._is_transient_download_error(
                URLError(ssl.SSLCertVerificationError("certificate verify failed"))
            )
            is False
        )
        assert fetch_cmd._is_transient_download_error(URLError("connection reset")) is True

    def test_backoff_attempts_invariant(self) -> None:
        """Attempts derive from the backoff table: 1 initial + one retry per delay."""
        assert fetch_cmd._DOWNLOAD_MAX_ATTEMPTS == 3
        assert len(fetch_cmd._RETRY_BACKOFF_S) == fetch_cmd._DOWNLOAD_MAX_ATTEMPTS - 1


class TestJsonStatus:
    def test_output_json_without_status_is_usage_error(self, tmp_path: Path) -> None:
        """--output json without --status fails loud (exit 2), never renders rich."""
        result = PIPED.invoke(app, ["fetch-data", "--output", "json", "--data-dir", str(tmp_path)])
        assert result.exit_code == 2
        assert "--output json requires --status" in result.output

    def test_status_sources_cover_manifest_keys(self, tmp_path: Path) -> None:
        """The status payload carries every manifest source, no more, no less."""
        payload = fetch_cmd._status_payload(tmp_path)
        sources = payload["sources"]
        assert isinstance(sources, dict)
        assert set(sources) == set(_load_manifest())

    def test_status_json_schema_all_states(self, tmp_path: Path) -> None:
        """--status --output json: schema + one source per state."""
        manifest = _load_manifest()
        names = list(manifest)
        assert len(names) >= 4
        current, stale, missing, unrecorded = names[:4]
        (tmp_path / current).mkdir()
        _record_fetched_version(current, manifest[current], tmp_path)
        (tmp_path / stale).mkdir()
        _record_fetched_version(stale, {**manifest[stale], "commit": "0" * 40}, tmp_path)
        (tmp_path / unrecorded).mkdir()

        result = PIPED.invoke(
            app, ["fetch-data", "--status", "--output", "json", "--data-dir", str(tmp_path)]
        )
        assert result.exit_code == 0, result.output
        payload = json.loads(result.stdout)
        assert payload["data_dir"] == str(tmp_path)
        assert payload["manifest_sha256"] == hashlib.sha256(SOURCES_TOML.read_bytes()).hexdigest()
        sources = payload["sources"]
        assert sources[current]["state"] == "current"
        assert sources[current]["pinned"] == manifest[current]["commit"]
        assert sources[current]["fetched"] == manifest[current]["commit"]
        assert sources[stale]["state"] == "stale"
        assert sources[stale]["fetched"] == "0" * 40
        assert sources[missing]["state"] == "missing"
        assert sources[unrecorded]["state"] == "unrecorded"
        assert sources[unrecorded]["fetched"] is None
        assert {s["state"] for s in sources.values()} <= {
            "current",
            "stale",
            "missing",
            "unrecorded",
        }

    def test_manifest_sha256_stable(self) -> None:
        """Same manifest file => same hash across calls."""
        expected = hashlib.sha256(SOURCES_TOML.read_bytes()).hexdigest()
        assert fetch_cmd._manifest_sha256() == expected
        assert fetch_cmd._manifest_sha256() == fetch_cmd._manifest_sha256()

    def test_status_output_choice_rejects_bogus(self, tmp_path: Path) -> None:
        """--output bogus is a usage error, not a traceback."""
        result = runner.invoke(
            app, ["fetch-data", "--status", "--output", "bogus", "--data-dir", str(tmp_path)]
        )
        assert result.exit_code == 2, result.output
        assert "Invalid value" in result.output

    def test_status_default_stays_rich(self, tmp_path: Path) -> None:
        """Bare --status keeps the human-readable report (no behavior change)."""
        result = PIPED.invoke(app, ["fetch-data", "--status", "--data-dir", str(tmp_path)])
        assert result.exit_code == 0, result.output
        assert "Test vector data status" in result.output
        with pytest.raises(json.JSONDecodeError):
            json.loads(result.stdout)
