"""The fetch-data version manifest records what actually landed.

``sources.toml`` pins what to fetch; ``versions.json`` in the data dir records
what is there, so ``fetch-data --status`` can show the fetched short-sha and
flag stale checkouts. No network: record/read are pure local helpers.
"""

from __future__ import annotations

import errno
import io
import json
import os
import stat
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pkcs11_check.cli import fetch_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.cli.fetch_cmd import (
    VERSIONS_FILE,
    _invalidate_fetched_version,
    _load_manifest,
    _read_fetched_versions,
    _record_fetched_version,
)
from tests._plain_cli_runner import PIPED, PlainCliRunner

runner = PlainCliRunner()

_ENTRY = {
    "repo": "X/Y",
    "commit": "abc123def456",
    "commit_date": "2026-01-01T00:00:00Z",
    "archive_sha256": "dead",
}


def test_record_then_read_roundtrips(tmp_path: Path) -> None:
    _record_fetched_version("demo", _ENTRY, tmp_path)
    back = _read_fetched_versions(tmp_path)
    assert back["demo"]["commit"] == "abc123def456"
    assert back["demo"]["repo"] == "X/Y"
    assert back["demo"]["fetched_at"]  # stamped at record time
    assert (tmp_path / VERSIONS_FILE).is_file()


def test_read_absent_or_corrupt_yields_empty(tmp_path: Path) -> None:
    assert _read_fetched_versions(tmp_path) == {}
    (tmp_path / VERSIONS_FILE).write_text("not json{", encoding="utf-8")
    assert _read_fetched_versions(tmp_path) == {}
    (tmp_path / VERSIONS_FILE).write_text("[1, 2]", encoding="utf-8")
    assert _read_fetched_versions(tmp_path) == {}


def test_status_shows_fetched_and_stale(tmp_path: Path) -> None:
    manifest = _load_manifest()
    name = next(iter(manifest))
    (tmp_path / name).mkdir()
    # Matching pin: fetched short-sha shown, no stale flag.
    _record_fetched_version(name, manifest[name], tmp_path)
    shown = runner.invoke(app, ["fetch-data", "--status", "--data-dir", str(tmp_path)])
    assert shown.exit_code == 0, shown.output
    assert f"@{manifest[name]['commit'][:8]}" in shown.output
    assert "stale" not in shown.output
    # Diverged pin: stale flag names both sides.
    _record_fetched_version(name, {**manifest[name], "commit": "0" * 40}, tmp_path)
    shown = runner.invoke(app, ["fetch-data", "--status", "--data-dir", str(tmp_path)])
    assert shown.exit_code == 0, shown.output
    assert "stale" in shown.output
    assert f"@{manifest[name]['commit'][:8]}" in shown.output


def _tearing_write_text(
    fired: list[bool],
    committed_snapshots: list[bytes] | None = None,
    receipt_path: Path | None = None,
) -> object:
    """ONE write fault for baseline writers AND the staging seam (Task 4).

    Wraps `Path.write_text`: writes the first half of the payload, then
    raises. A raise-only fake would leave old bytes intact and prove
    nothing -- this one actually tears. Both current writers call
    `write_text` on the receipt; the seam's staging write uses the same
    primitive (newline-translation parity), so the identical fault tears
    the receipt pre-seam and only the staging file post-seam. A plain
    function (not an instance): patched attribute lookup binds `self`
    only for functions. When `receipt_path` is given, the committed
    bytes are snapshotted INSIDE the fault (before the raise) as well.
    """
    real = Path.write_text

    def fake(path_self: Path, data: object, *args: object, **kwargs: object) -> int:
        assert isinstance(data, str)
        fired.append(True)
        real(path_self, data[: len(data) // 2], *args, **kwargs)
        if committed_snapshots is not None and receipt_path is not None:
            committed_snapshots.append(receipt_path.read_bytes())
        raise OSError("injected torn write")

    return fake


def _seed_two_receipts(data_dir: Path) -> bytes:
    _record_fetched_version("target", _ENTRY, data_dir)
    _record_fetched_version("unrelated", _ENTRY, data_dir)
    return (data_dir / VERSIONS_FILE).read_bytes()


@pytest.mark.parametrize("writer", ["invalidate", "record"])
def test_regression_partial_write_preserves_old_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, writer: str
) -> None:
    """REGRESSION RED: interruption keeps exactly the old committed bytes."""
    old_bytes = _seed_two_receipts(tmp_path)
    fired: list[bool] = []
    snapshots: list[bytes] = []
    monkeypatch.setattr(
        Path, "write_text", _tearing_write_text(fired, snapshots, tmp_path / VERSIONS_FILE)
    )
    with pytest.raises(OSError, match="injected torn write"):
        if writer == "invalidate":
            _invalidate_fetched_version("target", tmp_path)
        else:
            _record_fetched_version("target", _ENTRY, tmp_path)
    assert fired
    assert snapshots == [old_bytes]
    assert (tmp_path / VERSIONS_FILE).read_bytes() == old_bytes


def _staging_tmp_files(data_dir: Path) -> list[Path]:
    return sorted(data_dir.glob(f"{VERSIONS_FILE}.tmp-*"))


def _exact_receipt_bytes(versions: dict[str, object]) -> bytes:
    """Platform receipt bytes: same JSON + same newline translation."""
    text = json.dumps(versions, indent=2, sort_keys=True) + "\n"
    return text.replace("\n", os.linesep).encode("utf-8")


def _zip_bytes(files: dict[str, bytes], prefix: str = "Y-aaa/") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for rel, content in files.items():
            zf.writestr(prefix + rel, content)
    return buf.getvalue()


class _FrozenDateTime:
    """datetime stand-in freezing the receipt clock (exact-bytes oracle)."""

    @staticmethod
    def now(tz: object = None) -> datetime:
        assert tz is UTC
        return datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only replace semantics")
@pytest.mark.skipif(
    getattr(os, "geteuid", lambda: 0)() == 0,
    reason="chmod does not block the in-place write under root",
)
def test_d6_refetch_replaces_unwritable_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """D6 RED (binding): directory writability governs receipt replacement."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    old_entry = {**_ENTRY, "commit": "0" * 40}
    _record_fetched_version("target", old_entry, data_dir)
    _record_fetched_version("unrelated", _ENTRY, data_dir)
    receipt = data_dir / VERSIONS_FILE
    receipt.chmod(0o444)
    monkeypatch.setattr(fetch_cmd, "datetime", _FrozenDateTime)
    monkeypatch.setattr(
        fetch_cmd,
        "_download_with_progress",
        lambda url, dest, label: dest.write_bytes(_zip_bytes({"f.txt": b"new"})),
    )
    calls: list[str] = []
    real_invalidate = fetch_cmd._invalidate_fetched_version
    real_record = fetch_cmd._record_fetched_version

    def _spy_invalidate(name: str, data_dir: Path) -> None:
        calls.append("invalidate")
        real_invalidate(name, data_dir)

    def _spy_record(name: str, entry: dict[str, object], data_dir: Path) -> None:
        calls.append("record")
        real_record(name, entry, data_dir)

    monkeypatch.setattr(fetch_cmd, "_invalidate_fetched_version", _spy_invalidate)
    monkeypatch.setattr(fetch_cmd, "_record_fetched_version", _spy_record)
    assert (
        fetch_cmd._fetch_one(
            "target", {**_ENTRY, "archive_sha256": "PLACEHOLDER"}, data_dir, force=True
        )
        is True
    )
    assert calls == ["invalidate", "record"]
    assert (data_dir / "target" / "f.txt").read_bytes() == b"new"
    assert stat.S_IMODE(receipt.stat().st_mode) == 0o444
    versions = json.loads(receipt.read_bytes().decode("utf-8"))
    assert versions["target"]["commit"] == _ENTRY["commit"]
    assert versions["unrelated"]["commit"] == _ENTRY["commit"]
    assert versions["target"]["fetched_at"] == "2026-12-08T12:00:00+00:00"
    assert receipt.read_bytes() == _exact_receipt_bytes(_read_fetched_versions(data_dir))


def test_staging_failure_keeps_old_bytes_and_cleans_tmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Staging write injected alone: old bytes survive, no tmp left."""
    old_bytes = _seed_two_receipts(tmp_path)
    fired: list[bool] = []

    def _fail_stage(staging_path: Path, text: str, mode: int) -> None:
        fired.append(True)
        raise OSError("injected staging failure")

    monkeypatch.setattr(fetch_cmd, "_stage_versions_text", _fail_stage)
    with pytest.raises(OSError, match="injected staging failure"):
        _record_fetched_version("target", _ENTRY, tmp_path)
    assert fired
    assert (tmp_path / VERSIONS_FILE).read_bytes() == old_bytes
    assert _staging_tmp_files(tmp_path) == []


def test_replace_failure_keeps_old_bytes_and_cleans_tmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """os.replace injected alone (non-refusal error): old bytes survive."""
    old_bytes = _seed_two_receipts(tmp_path)
    calls: list[tuple[str, str]] = []

    def _fail_replace(src: object, dst: object) -> None:
        calls.append((str(src), str(dst)))
        raise OSError(errno.EIO, "injected replace failure")

    monkeypatch.setattr(os, "replace", _fail_replace)
    with pytest.raises(OSError, match="injected replace failure"):
        _record_fetched_version("target", _ENTRY, tmp_path)
    assert len(calls) == 1
    assert (tmp_path / VERSIONS_FILE).read_bytes() == old_bytes
    assert _staging_tmp_files(tmp_path) == []


def test_successful_publication_writes_exact_new_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Replacement success: byte-exact new receipt (frozen clock)."""
    _seed_two_receipts(tmp_path)
    monkeypatch.setattr(fetch_cmd, "datetime", _FrozenDateTime)
    _record_fetched_version("target", _ENTRY, tmp_path)
    versions = _read_fetched_versions(tmp_path)
    assert versions["target"]["fetched_at"] == "2026-12-08T12:00:00+00:00"
    assert (tmp_path / VERSIONS_FILE).read_bytes() == _exact_receipt_bytes(versions)
    assert _staging_tmp_files(tmp_path) == []


def test_staging_handle_closed_after_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mkstemp fd is closed: fstat on it raises after the write."""
    import tempfile

    fds: list[int] = []
    real_mkstemp = tempfile.mkstemp

    def _spy_mkstemp(*args: object, **kwargs: object) -> tuple[int, str]:
        fd, path = real_mkstemp(*args, **kwargs)
        fds.append(fd)
        return fd, path

    monkeypatch.setattr(tempfile, "mkstemp", _spy_mkstemp)
    _record_fetched_version("target", _ENTRY, tmp_path)
    assert len(fds) == 1
    with pytest.raises(OSError):
        os.fstat(fds[0])


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_first_creation_uses_umask_mode(tmp_path: Path) -> None:
    """First receipt creation publishes 0o666 & ~umask."""
    _record_fetched_version("target", _ENTRY, tmp_path)
    current_umask = os.umask(0)
    os.umask(current_umask)
    assert stat.S_IMODE((tmp_path / VERSIONS_FILE).stat().st_mode) == (0o666 & ~current_umask)


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_replacement_keeps_restricted_existing_mode(tmp_path: Path) -> None:
    """Replacement of a 0o600 receipt keeps 0o600 (not mkstemp 0600)."""
    _record_fetched_version("target", _ENTRY, tmp_path)
    receipt = tmp_path / VERSIONS_FILE
    receipt.chmod(0o600)
    _record_fetched_version("target", _ENTRY, tmp_path)
    assert stat.S_IMODE(receipt.stat().st_mode) == 0o600
    assert _read_fetched_versions(tmp_path)["target"]["commit"] == _ENTRY["commit"]


def _stub_fetch_download(monkeypatch: pytest.MonkeyPatch, payload: bytes) -> list[str]:
    calls: list[str] = []

    def fake(url: str, dest: Path, label: str) -> None:
        calls.append(url)
        dest.write_bytes(payload)

    monkeypatch.setattr(fetch_cmd, "_download_with_progress", fake)
    return calls


def test_first_install_publication_failure_leaves_absent_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """First install: recording fails -> no receipt, no staging, uncertified tree."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    _stub_fetch_download(monkeypatch, _zip_bytes({"f.txt": b"new"}))
    fired: list[bool] = []
    monkeypatch.setattr(Path, "write_text", _tearing_write_text(fired))
    with pytest.raises(OSError, match="injected torn write"):
        fetch_cmd._fetch_one("target", {**_ENTRY, "archive_sha256": "PLACEHOLDER"}, data_dir)
    assert fired
    assert not (data_dir / VERSIONS_FILE).exists()
    assert _staging_tmp_files(data_dir) == []
    assert (data_dir / "target" / "f.txt").read_bytes() == b"new"
    fetched = _read_fetched_versions(data_dir)
    assert fetched == {}
    assert (
        fetch_cmd._source_state(
            "target", {**_ENTRY, "archive_sha256": "PLACEHOLDER"}, fetched, data_dir
        )
        == "unrecorded"
    )


def test_failed_invalidation_prevents_removal_and_move(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Invalidation fault: pre-invalidation bytes kept, installed tree intact."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    old_bytes = _seed_two_receipts(data_dir)
    (data_dir / "target").mkdir()
    (data_dir / "target" / "old.txt").write_text("old", encoding="utf-8")
    downloads = _stub_fetch_download(monkeypatch, _zip_bytes({"f.txt": b"new"}))
    fired: list[bool] = []
    snapshots: list[bytes] = []
    monkeypatch.setattr(
        Path,
        "write_text",
        _tearing_write_text(fired, snapshots, data_dir / VERSIONS_FILE),
    )
    with pytest.raises(OSError, match="injected torn write"):
        fetch_cmd._fetch_one(
            "target", {**_ENTRY, "archive_sha256": "PLACEHOLDER"}, data_dir, force=True
        )
    assert fired
    assert downloads
    assert snapshots == [old_bytes]
    assert (data_dir / VERSIONS_FILE).read_bytes() == old_bytes
    assert _staging_tmp_files(data_dir) == []
    assert (data_dir / "target" / "old.txt").read_text(encoding="utf-8") == "old"
    assert not (data_dir / "target" / "f.txt").exists()


def test_failed_recording_leaves_install_uncertified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Recording fault: post-invalidation bytes kept, unrelated retained."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    _seed_two_receipts(data_dir)
    pre_versions = _read_fetched_versions(data_dir)
    receipt_path = data_dir / VERSIONS_FILE
    (data_dir / "target").mkdir()
    (data_dir / "target" / "old.txt").write_text("old", encoding="utf-8")
    _stub_fetch_download(monkeypatch, _zip_bytes({"f.txt": b"new"}))
    writes = 0
    snapshots: list[bytes] = []
    real_write_text = Path.write_text

    def _fail_second_write(path_self: Path, data: object, *args: object, **kwargs: object) -> int:
        nonlocal writes
        assert isinstance(data, str)
        writes += 1
        if writes == 2:
            real_write_text(path_self, data[: len(data) // 2], *args, **kwargs)
            snapshots.append(receipt_path.read_bytes())
            raise OSError("injected recording failure")
        return real_write_text(path_self, data, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", _fail_second_write)
    with pytest.raises(OSError, match="injected recording failure"):
        fetch_cmd._fetch_one(
            "target", {**_ENTRY, "archive_sha256": "PLACEHOLDER"}, data_dir, force=True
        )
    assert writes == 2
    # Exact post-invalidation bytes in-fault AND after unwinding (no clock
    # freeze needed -- invalidation restamps nothing).
    expected = {k: v for k, v in pre_versions.items() if k != "target"}
    assert snapshots == [_exact_receipt_bytes(expected)]
    assert receipt_path.read_bytes() == _exact_receipt_bytes(expected)
    assert _staging_tmp_files(data_dir) == []
    versions = _read_fetched_versions(data_dir)
    assert "target" not in versions
    assert versions["unrelated"]["commit"] == _ENTRY["commit"]
    # The new tree moved in but certifies nothing without its receipt.
    assert (data_dir / "target" / "f.txt").read_bytes() == b"new"
    assert (
        fetch_cmd._source_state(
            "target", {**_ENTRY, "archive_sha256": "PLACEHOLDER"}, versions, data_dir
        )
        == "unrecorded"
    )


def test_retryable_replace_failure_then_success_counts_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two refused replaces then success: exact call count + new bytes."""
    _seed_two_receipts(tmp_path)
    monkeypatch.setattr(sys, "platform", "win32")
    sleeps: list[float] = []
    monkeypatch.setattr(fetch_cmd, "sleep", lambda seconds: sleeps.append(seconds))
    calls: list[int] = []
    real_replace = os.replace

    def _flaky_replace(src: object, dst: object) -> None:
        calls.append(1)
        if len(calls) < 3:
            raise OSError(errno.EACCES, "injected sharing violation")
        assert isinstance(src, (str, bytes, os.PathLike))
        assert isinstance(dst, (str, bytes, os.PathLike))
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _flaky_replace)
    monkeypatch.setattr(fetch_cmd, "datetime", _FrozenDateTime)
    _record_fetched_version("target", _ENTRY, tmp_path)
    assert len(calls) == 3
    assert len(sleeps) == 2
    versions = _read_fetched_versions(tmp_path)
    assert (tmp_path / VERSIONS_FILE).read_bytes() == _exact_receipt_bytes(versions)
    assert _staging_tmp_files(tmp_path) == []


@pytest.mark.parametrize(("platform", "expected_calls"), [("win32", 5), ("linux", 1)])
def test_rename_refusal_falls_back_with_loud_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    platform: str,
    expected_calls: int,
) -> None:
    """Refusing filesystem: direct write + stderr warning naming the path."""
    _seed_two_receipts(tmp_path)
    receipt = tmp_path / VERSIONS_FILE
    seeded_mode = stat.S_IMODE(receipt.stat().st_mode)
    monkeypatch.setattr(sys, "platform", platform)
    sleeps: list[float] = []
    monkeypatch.setattr(fetch_cmd, "sleep", lambda seconds: sleeps.append(seconds))
    calls: list[int] = []

    def _refuse_replace(src: object, dst: object) -> None:
        calls.append(1)
        raise OSError(errno.EPERM, "injected rename refusal")

    monkeypatch.setattr(os, "replace", _refuse_replace)
    monkeypatch.setattr(fetch_cmd, "datetime", _FrozenDateTime)
    _record_fetched_version("target", _ENTRY, tmp_path)
    assert len(calls) == expected_calls
    assert len(sleeps) == (expected_calls - 1 if platform == "win32" else 0)
    versions = _read_fetched_versions(tmp_path)
    assert receipt.read_bytes() == _exact_receipt_bytes(versions)
    assert _staging_tmp_files(tmp_path) == []
    if os.name == "posix":
        # In-place fallback preserves the existing bits (by truncate).
        assert stat.S_IMODE(receipt.stat().st_mode) == seeded_mode
    captured = capsys.readouterr()
    assert "refuses rename-over-existing" in captured.err
    assert VERSIONS_FILE in captured.err


def test_fetch_versions_receipt_replace_over_existing(tmp_path: Path) -> None:
    """Windows proof (Task-0-NAMED): replace publishes, no alias left."""
    _seed_two_receipts(tmp_path)
    receipt = tmp_path / VERSIONS_FILE
    before = receipt.stat().st_ino if hasattr(receipt.stat(), "st_ino") else None
    _record_fetched_version("new", _ENTRY, tmp_path)
    assert _read_fetched_versions(tmp_path)["new"]["commit"] == _ENTRY["commit"]
    assert _staging_tmp_files(tmp_path) == []
    if before is not None:
        # A directory-entry replace publishes a fresh inode (no aliasing).
        assert receipt.stat().st_ino != before


def test_empty_object_and_corrupt_json_read_equivalent(tmp_path: Path) -> None:
    """`{}` and torn bytes both read as no receipts; raw bytes differ."""
    receipt = tmp_path / VERSIONS_FILE
    receipt.write_text("{}", encoding="utf-8")
    assert _read_fetched_versions(tmp_path) == {}
    empty_raw = receipt.read_bytes()
    receipt.write_bytes(b'{\n  "targe')
    assert _read_fetched_versions(tmp_path) == {}
    assert receipt.read_bytes() != empty_raw
    with pytest.raises(ValueError):
        json.loads(receipt.read_bytes().decode("utf-8"))


def test_squat_refetch_installs_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A squatting file refetches into a real install (new gate behavior)."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "target").write_text("squatter", encoding="utf-8")
    _stub_fetch_download(monkeypatch, _zip_bytes({"f.txt": b"new"}))
    assert (
        fetch_cmd._fetch_one("target", {**_ENTRY, "archive_sha256": "PLACEHOLDER"}, data_dir)
        is True
    )
    assert (data_dir / "target").is_dir()
    assert (data_dir / "target" / "f.txt").read_bytes() == b"new"


def test_status_reports_squat_as_missing_control(tmp_path: Path) -> None:
    """A#9 CONTROL: `--status` already says missing on squats (own state)."""
    manifest = _load_manifest()
    name = next(iter(manifest))
    (tmp_path / name).write_text("squatter", encoding="utf-8")
    shown = PIPED.invoke(
        app, ["fetch-data", "--status", "--output", "json", "--data-dir", str(tmp_path)]
    )
    assert shown.exit_code == 0, shown.output
    payload = json.loads(shown.output)
    assert payload["sources"][name]["state"] == "missing"


def test_receipt_link_predicate(tmp_path: Path) -> None:
    """Linked-receipt check: regular/missing pass, links refuse."""
    receipt = tmp_path / VERSIONS_FILE
    assert fetch_cmd._receipt_is_linked(receipt) is False
    receipt.write_text("{}", encoding="utf-8")
    assert fetch_cmd._receipt_is_linked(receipt) is False
    try:
        linked = tmp_path / "linked.json"
        linked.symlink_to(receipt)
        dangling = tmp_path / "dangling.json"
        dangling.symlink_to(tmp_path / "nowhere.json")
        hardlink = tmp_path / "hard.json"
        os.link(receipt, hardlink)
    except OSError:
        pytest.skip("symlinks unavailable")
    assert fetch_cmd._receipt_is_linked(linked) is True
    assert fetch_cmd._receipt_is_linked(dangling) is True
    directory = tmp_path / "dir.json"
    directory.mkdir()
    assert fetch_cmd._receipt_is_linked(directory) is True
    try:
        assert fetch_cmd._receipt_is_linked(receipt) is True
    finally:
        hardlink.unlink()


@pytest.mark.parametrize("link_kind", ["symlink", "hardlink", "dangling", "directory"])
def test_linked_receipt_refuses_before_any_destruction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    link_kind: str,
) -> None:
    """Linked receipt: fetch refuses, tree/install untouched, no download."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    try:
        if link_kind == "dangling":
            (data_dir / VERSIONS_FILE).symlink_to(data_dir / "nowhere.json")
        elif link_kind == "directory":
            (data_dir / VERSIONS_FILE).mkdir()
        else:
            _seed_two_receipts(data_dir)
            receipt = data_dir / VERSIONS_FILE
            if link_kind == "symlink":
                target = data_dir / "real-versions.json"
                receipt.rename(target)
                receipt.symlink_to(target)
            else:
                os.link(receipt, data_dir / "alias.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    receipt_path = data_dir / VERSIONS_FILE
    if link_kind == "symlink":
        assert receipt_path.is_symlink()
        link_target = receipt_path.readlink()
        link_target_bytes = (data_dir / link_target).read_bytes()
    elif link_kind == "hardlink":
        assert receipt_path.stat().st_nlink == 2
        alias_bytes = (data_dir / "alias.json").read_bytes()
    (data_dir / "target").mkdir()
    (data_dir / "target" / "old.txt").write_text("old", encoding="utf-8")
    downloads = _stub_fetch_download(monkeypatch, _zip_bytes({"f.txt": b"new"}))
    assert (
        fetch_cmd._fetch_one(
            "target", {**_ENTRY, "archive_sha256": "PLACEHOLDER"}, data_dir, force=True
        )
        is False
    )
    assert downloads == []
    assert (data_dir / "target" / "old.txt").read_text(encoding="utf-8") == "old"
    assert not (data_dir / "target" / "f.txt").exists()
    # Receipt-side post-state: the link arrangement is byte-identical.
    if link_kind == "symlink":
        assert receipt_path.is_symlink()
        assert receipt_path.readlink() == link_target
        assert (data_dir / link_target).read_bytes() == link_target_bytes
    elif link_kind == "hardlink":
        assert receipt_path.stat().st_nlink == 2
        assert (data_dir / "alias.json").read_bytes() == alias_bytes
        assert receipt_path.read_bytes() == alias_bytes
    elif link_kind == "directory":
        assert receipt_path.is_dir()
        assert not receipt_path.is_symlink()
    else:
        assert receipt_path.is_symlink()
        assert os.path.lexists(receipt_path)
        assert not receipt_path.exists()
    out = capsys.readouterr().out
    assert "Refusing fetch" in out
    assert "not a regular file" in out


def test_hardlink_recovery_refetch_succeeds_after_unlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refusal is not sticky: unlink the alias, refetch proceeds."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    _seed_two_receipts(data_dir)
    receipt = data_dir / VERSIONS_FILE
    alias = data_dir / "alias.json"
    try:
        os.link(receipt, alias)
    except OSError:
        pytest.skip("hardlinks unavailable")
    assert (
        fetch_cmd._fetch_one(
            "target", {**_ENTRY, "archive_sha256": "PLACEHOLDER"}, data_dir, force=True
        )
        is False
    )
    alias.unlink()
    _stub_fetch_download(monkeypatch, _zip_bytes({"f.txt": b"new"}))
    assert (
        fetch_cmd._fetch_one(
            "target", {**_ENTRY, "archive_sha256": "PLACEHOLDER"}, data_dir, force=True
        )
        is True
    )
    versions = _read_fetched_versions(data_dir)
    assert receipt.read_bytes() == _exact_receipt_bytes(versions)
    assert (data_dir / "target" / "f.txt").read_bytes() == b"new"


def test_linked_receipt_refuses_even_without_target_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refusal precedes invalidation's early-return (absent target)."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    try:
        (data_dir / VERSIONS_FILE).symlink_to(data_dir / "nowhere.json")
    except OSError:
        pytest.skip("symlinks unavailable")
    (data_dir / "target").mkdir()
    (data_dir / "target" / "old.txt").write_text("old", encoding="utf-8")
    downloads = _stub_fetch_download(monkeypatch, _zip_bytes({"f.txt": b"new"}))
    assert (
        fetch_cmd._fetch_one(
            "other", {**_ENTRY, "archive_sha256": "PLACEHOLDER"}, data_dir, force=True
        )
        is False
    )
    assert downloads == []
    assert (data_dir / "target" / "old.txt").read_text(encoding="utf-8") == "old"
    receipt_path = data_dir / VERSIONS_FILE
    assert receipt_path.is_symlink()
    assert os.path.lexists(receipt_path)
    assert not receipt_path.exists()
