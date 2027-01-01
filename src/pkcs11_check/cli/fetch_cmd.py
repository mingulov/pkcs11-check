"""pkcs11-check fetch-data and fetch-disabled commands."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import sys
import tempfile
import tomllib
import zipfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from time import sleep
from typing import NamedTuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import urlopen

import typer
from rich.console import Console
from rich.markup import escape
from rich.progress import (
    BarColumn,
    DownloadColumn,
    Progress,
    TextColumn,
    TransferSpeedColumn,
)

from pkcs11_check.cli._choices import StatusOutputChoice
from pkcs11_check.core._run_guard import wait_lock_file
from pkcs11_check.core.corpus_snapshot import (
    DIGEST_FIELD,
    payload_digest,
    selection_contains,
    source_pin_mismatches,
)
from pkcs11_check.scenario import source as profiles
from pkcs11_check.testcases.data import (
    SOURCES_TOML,
    VERSIONS_FILE,
    include_selection_hash,
    read_fetched_versions,
    resolve_data_dir,
)

console = Console()

_DISABLED_BASELINE_URL = (
    "https://raw.githubusercontent.com/mingulov/pkcs11-check/main/data/disabled-tests.txt"
)

# M-20: socket timeout (connect + each recv) for urlopen. A stalled server must
# fail loud instead of hanging fetch-data/fetch-disabled forever.
_DOWNLOAD_TIMEOUT_S = 60

# #132: transient download failures are retried with backoff: 1 initial
# attempt plus one retry per delay. Attempts derive from the table so the
# two cannot drift (T5-nit1); the value (3) is pinned by test.
_RETRY_BACKOFF_S: tuple[float, ...] = (1.0, 2.0)
_DOWNLOAD_MAX_ATTEMPTS = len(_RETRY_BACKOFF_S) + 1

# The fetch receipt reader lives in testcases.data (shared with provenance);
# this alias keeps the private name importable for existing callers.
_read_fetched_versions = read_fetched_versions


def _validate_https_url(url: str) -> None:
    """Require HTTPS URLs before handing them to urlopen."""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc:
        msg = f"only HTTPS downloads are allowed: {url}"
        raise ValueError(msg)


def _load_manifest() -> dict[str, dict[str, object]]:
    """Load the sources.toml manifest from the package."""
    with open(SOURCES_TOML, "rb") as f:
        return tomllib.load(f)


def known_sources() -> tuple[str, ...]:
    """Every name that `fetch-data` takes."""
    return ("all", *_load_manifest(), profiles.NAME)


def split_sources(text: str) -> list[str]:
    """Several names, separated by spaces or commas."""
    return list(dict.fromkeys(text.replace(",", " ").split()))


def _manifest_sha256() -> str:
    """SHA-256 of the sources.toml bytes: the CI cache key (#132)."""
    return hashlib.sha256(SOURCES_TOML.read_bytes()).hexdigest()


class _SourceStatus(NamedTuple):
    pinned: str
    fetched: str | None
    state: str
    mismatches: tuple[str, ...] = ()


def _source_status(
    name: str, entry: dict[str, object], fetched: Mapping[str, Mapping[str, object]], data_dir: Path
) -> _SourceStatus:
    """Project the same quick decision for fetch, text and machine output."""
    pinned = str(entry.get("commit", ""))
    got = fetched.get(name, {})
    value = got.get("commit")
    # A parseable versions.json can still contain a non-string field.
    commit = value if isinstance(value, str) and value.strip() and value.isprintable() else None
    # Only a directory counts as an install, even with a matching receipt.
    if not (data_dir / name).is_dir():
        return _SourceStatus(pinned, commit, "missing")
    if commit is None:
        return _SourceStatus(pinned, None, "unrecorded")
    mismatches = source_pin_mismatches(entry, got)
    return _SourceStatus(pinned, commit, "stale" if mismatches else "current", mismatches)


def missing_data_note(data_dir: Path) -> str | None:
    """One line about the sets of vectors that are not there, else None."""
    missing = []
    for name in _load_manifest():
        try:
            if not (data_dir / name).is_dir() or not any((data_dir / name).iterdir()):
                missing.append(name)
        except OSError:
            continue  # an unreadable folder must not stop the run
    if not missing:
        return None
    return (
        f"No vectors of {', '.join(missing)} in {data_dir}: their tests are skipped. "
        "Run `pkcs11-check fetch-data all` to get them."
    )


def outdated_data_warning(data_dir: Path) -> str | None:
    """One warning about fetched data of another commit than the pinned one, else None."""
    fetched = _read_fetched_versions(data_dir)
    outdated = []
    for name, entry in _load_manifest().items():
        try:
            status = _source_status(name, entry, fetched, data_dir)
        except OSError:
            continue  # an unreadable folder must not stop the run
        if "commit" in status.mismatches and status.fetched:
            outdated.append(f"{name} {status.fetched[:8]} (pinned {status.pinned[:8]})")
    if not outdated:
        return None
    return (
        f"test data differ from the pinned commit: {', '.join(outdated)}. "
        "Run `pkcs11-check fetch-data all` to update."
    )


def _source_state(
    name: str, entry: dict[str, object], fetched: Mapping[str, Mapping[str, object]], data_dir: Path
) -> str:
    """Freshness state of one source: current|stale|missing|unrecorded."""
    return _source_status(name, entry, fetched, data_dir).state


def _remove_installed_path(dest: Path) -> None:
    """Remove a previously installed source path: dir, file, or symlink.

    Symlinks are unlinked, never followed (an rmtree through a link
    would delete outside the data dir); a missing path is a no-op.
    """
    if dest.is_symlink() or (dest.exists() and not dest.is_dir()):
        dest.unlink()
    elif dest.is_dir():
        shutil.rmtree(dest)


def _is_transient_download_error(exc: BaseException) -> bool:
    """True when a failed download is worth retrying.

    Timeouts, resets, HTTP 429 and 5xx are transient. Any other HTTP status
    (notably 4xx) and every non-network error fail fast on the first attempt.
    HTTPError subclasses URLError, so it is classified before the broad check.
    A URLError wrapping a TLS certificate-verification failure is permanent:
    retrying a distrusted/hostile endpoint cannot succeed (CX4a).
    """
    if isinstance(exc, HTTPError):
        return exc.code == 429 or exc.code >= 500
    try:
        from ssl import SSLCertVerificationError  # `test` also loads this file, but needs no ssl
    except ImportError:
        return False  # No attempt can reach an https address then.
    if isinstance(exc, URLError) and isinstance(exc.reason, SSLCertVerificationError):
        return False
    return isinstance(exc, URLError | TimeoutError | ConnectionError)


def _download_with_progress(url: str, dest: Path, label: str) -> None:
    """Download a URL to a file with a rich progress bar.

    Transient errors are retried with backoff up to _DOWNLOAD_MAX_ATTEMPTS;
    anything else (bad URL, HTTP 4xx, disk errors) raises immediately.
    """
    _validate_https_url(url)
    for attempt in range(_DOWNLOAD_MAX_ATTEMPTS):
        try:
            _download_once(url, dest, label)
            return
        except Exception as exc:
            last = attempt == _DOWNLOAD_MAX_ATTEMPTS - 1
            if last or not _is_transient_download_error(exc):
                raise
            sleep(_RETRY_BACKOFF_S[attempt])


def _download_once(url: str, dest: Path, label: str) -> None:
    """One download attempt; the caller owns validation and retry."""
    # _validate_https_url rejects local and non-HTTPS schemes before urlopen.
    with urlopen(url, timeout=_DOWNLOAD_TIMEOUT_S) as resp:  # nosec B310
        total = int(resp.headers.get("Content-Length", 0))
        with Progress(
            TextColumn("[bold blue]{task.description}"),
            BarColumn(),
            DownloadColumn(),
            TransferSpeedColumn(),
        ) as progress:
            task = progress.add_task(label, total=total or None)
            with open(dest, "wb") as f:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    f.write(chunk)
                    progress.update(task, advance=len(chunk))


def _archive_sha256(path: Path) -> str:
    """Hash the downloaded archive once, without buffering the complete ZIP."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _extract_filtered(
    zip_path: Path,
    dest: Path,
    include: list[str] | None,
    *,
    facts: dict[str, tuple[int, str]] | None = None,
) -> int:
    """Extract a zip, strip GitHub prefix dir, apply include filter.

    Returns count of extracted files.
    """
    with zipfile.ZipFile(zip_path) as zf:
        names = zf.namelist()
        if not names:
            return 0
        prefix = names[0].split("/")[0] + "/"

        count = 0
        for info in zf.infolist():
            if info.is_dir():
                continue
            if not info.filename.startswith(prefix):
                msg = f"unsafe archive member outside root prefix: {info.filename}"
                raise ValueError(msg)
            rel = info.filename[len(prefix) :]
            if not rel:
                continue
            if not selection_contains(rel, include):
                continue
            target = dest / rel
            try:
                target.resolve().relative_to(dest.resolve())
            except ValueError as exc:
                msg = f"unsafe archive member path: {info.filename}"
                raise ValueError(msg) from exc
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as dst:
                if facts is None:
                    shutil.copyfileobj(src, dst)
                else:
                    if rel in facts:
                        raise ValueError("duplicate selected archive member")
                    h = hashlib.sha256()
                    size = 0
                    while chunk := src.read(1024 * 1024):
                        dst.write(chunk)
                        h.update(chunk)
                        size += len(chunk)
                    facts[rel] = (size, h.hexdigest())
            count += 1
    return count


def _license_files_from_entry(entry: dict[str, object]) -> list[str]:
    """Return the license_files paths declared for a manifest entry."""
    raw = entry.get("license_files")
    if not isinstance(raw, list):
        return []
    return [str(p) for p in raw]


def _print_license_line(entry: dict[str, object]) -> None:
    """Print the SPDX + upstream-URL line for a manifest entry."""
    license_id = str(entry.get("license") or "unknown")
    paths = _license_files_from_entry(entry)
    if not paths:
        console.print(
            f"  license: {license_id} "
            "[dim](no upstream license file pinned — see THIRD_PARTY_LICENSES.md)[/dim]"
        )
        return
    repo = str(entry["repo"])
    commit = str(entry["commit"])
    url = f"https://github.com/{repo}/blob/{commit}/{paths[0]}"
    console.print(f"  license: {license_id} — {url}")


def _locate_upstream_license_paths(dest: Path, license_files: list[str]) -> list[Path]:
    """Resolve declared license paths on disk after extraction.

    For each declared path `p`, try `dest/p` first; if missing, look one
    level down (GitHub archives extract as `dest/<repo>-<sha>/...`). Returns
    the resolved paths in declaration order; entries that cannot be found
    are simply omitted.
    """
    found: list[Path] = []
    if not dest.is_dir():
        return found
    top_subdirs = [child for child in dest.iterdir() if child.is_dir()]
    for rel in license_files:
        direct = dest / rel
        if direct.is_file():
            found.append(direct)
            continue
        for sub in top_subdirs:
            candidate = sub / rel
            if candidate.is_file():
                found.append(candidate)
                break
    return found


#: Bounded os.replace retries for the receipt publish (Task 4): a
#: momentarily locked receipt (Windows AV/indexer class) succeeds on
#: retry instead of failing the fetch.
_RECEIPT_REPLACE_ATTEMPTS = 5
_RECEIPT_REPLACE_BACKOFF_S = 0.05


def _stage_versions_text(staging_path: Path, text: str, mode: int) -> None:
    """Write receipt bytes to the staging path with the publish mode.

    Uses `Path.write_text` (same newline translation as the receipt
    writers ever used). Independently fault-injectable from the replace.
    """
    staging_path.write_text(text, encoding="utf-8")
    os.chmod(staging_path, mode)


def _replace_versions_receipt(staging_path: Path, receipt_path: Path) -> None:
    """Publish the staged receipt over the live path (Task 4).

    `os.replace` with bounded Windows retry; a filesystem that refuses
    rename-over-existing (EPERM/EACCES past retries) falls back to a
    direct write with a LOUD stderr warning naming the path (decided:
    failing loud there would regress fetch where it works today; the
    fallback reopens the torn window ONLY on such filesystems and
    receipts self-heal since torn reads as empty). Independently
    fault-injectable from the staging write (patch `os.replace`).
    """
    for attempt in range(_RECEIPT_REPLACE_ATTEMPTS):
        try:
            os.replace(staging_path, receipt_path)
            return
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EPERM):
                raise
            if sys.platform == "win32" and attempt + 1 < _RECEIPT_REPLACE_ATTEMPTS:
                sleep(_RECEIPT_REPLACE_BACKOFF_S)
                continue
            break
    print(
        f"warning: {receipt_path} refuses rename-over-existing "
        "(often a Windows lock held by a concurrent reader); "
        "writing directly (a torn write stays possible here)",
        file=sys.stderr,
    )
    receipt_path.write_bytes(staging_path.read_bytes())


def _write_versions_json_atomic(receipt_path: Path, text: str) -> None:
    """Publish receipt bytes atomically: same-dir temp + `os.replace`.

    Old-or-new bytes survive interruption; staging is cleaned on
    failure. The published mode keeps the live receipt's existing bits
    on replacement (`0o666 & ~umask` on first creation). Deliberately
    NOT `write_sidecar_atomic` (its unlink/in-place fallback breaks the
    link + permission contract decided for receipts).
    """
    try:
        mode = receipt_path.stat().st_mode & 0o777
    except OSError:
        current_umask = os.umask(0)
        os.umask(current_umask)
        mode = 0o666 & ~current_umask
    fd, staging = tempfile.mkstemp(prefix=f"{receipt_path.name}.tmp-", dir=receipt_path.parent)
    os.close(fd)
    staging_path = Path(staging)
    try:
        _stage_versions_text(staging_path, text, mode)
        _replace_versions_receipt(staging_path, receipt_path)
    finally:
        try:
            staging_path.unlink(missing_ok=True)
        except OSError:
            pass


def _invalidate_fetched_version(name: str, data_dir: Path) -> None:
    """Drop `name` from the data-dir version manifest (receipt-first replace).

    Called after download+verify+extract and BEFORE the destructive
    rmtree/move: ANY interruption past this point (KeyboardInterrupt,
    SIGTERM, kill, denied cleanup) leaves the install missing or
    unrecorded, so the next fetch refetches instead of trusting a
    partial dir beside a matching old receipt (DX2). A failure here
    propagates: proceeding into the replace without invalidation would
    recreate the hole.
    """
    versions = _read_fetched_versions(data_dir)
    if name not in versions:
        return
    del versions[name]
    _write_versions_json_atomic(
        data_dir / VERSIONS_FILE,
        json.dumps(versions, indent=2, sort_keys=True) + "\n",
    )


def _record_fetched_version(
    name: str, entry: dict[str, object], data_dir: Path, *, payload_sha256_v1: str | None = None
) -> None:
    """Record the fetched pin for `name` in the data-dir version manifest."""
    versions = _read_fetched_versions(data_dir)
    versions[name] = {
        "repo": str(entry["repo"]),
        "commit": str(entry["commit"]),
        "commit_date": str(entry.get("commit_date", "")),
        "archive_sha256": str(entry.get("archive_sha256", "")),
        "include_sha256": include_selection_hash(entry),
        "fetched_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    if payload_sha256_v1 is not None:
        versions[name][DIGEST_FIELD] = payload_sha256_v1
    _write_versions_json_atomic(
        data_dir / VERSIONS_FILE,
        json.dumps(versions, indent=2, sort_keys=True) + "\n",
    )


_FETCH_LOCK_MARKER = b"pkcs11-check fetch-data dir guard\n"


def _fetch_lock_path(data_dir: Path) -> Path:
    """Inter-process fetch lock for one shared data dir (EX2)."""
    return data_dir / f"{VERSIONS_FILE}.lock"


def _print_already_current(name: str, entry: dict[str, object]) -> None:
    """Report a current source skipped without a fetch."""
    commit = str(entry["commit"])
    console.print(
        f"{name}: already at pinned commit @{commit[:8]} — skipping (use --force to re-fetch)"
    )


def _fetch_one(name: str, entry: dict[str, object], data_dir: Path, *, force: bool = False) -> bool:
    """Fetch a single source. Returns True on success.

    Serialized per data dir: the freshness check, the destructive
    replace, and the receipt update run under one inter-process lock,
    so two concurrent fetches cannot interleave their versions.json
    read-modify-writes and resurrect a receipt for a torn install
    (EX2). A contended fetch waits (saying so) instead of failing.
    A current source (without --force) returns BEFORE the lock: it
    needs no write, and opening the lock file fails on a read-only
    data dir (baked-in layers, read-only mounts) that used to skip
    cleanly (N1). The check-then-act gap this opens is closed by the
    re-check under the lock in :func:`_fetch_one_locked`.
    """
    if not force:
        fetched_before = _read_fetched_versions(data_dir)
        state = _source_state(name, entry, fetched_before, data_dir)
        if state == "current":
            # GX3: double-read the receipt around the directory check
            # (R1 above, the check inside _source_state, R2 here). The
            # writer invalidates before destroying and re-records only
            # after the move, so a receipt that changed between the
            # reads means a concurrent mutation is mid-replace: fall
            # through to the locked path, which waits and repairs,
            # instead of pairing an old receipt with a partial dir.
            fetched_after = _read_fetched_versions(data_dir)
            if fetched_after.get(name) == fetched_before.get(name):
                _print_already_current(name, entry)
                return True
    with wait_lock_file(
        _fetch_lock_path(data_dir),
        marker=_FETCH_LOCK_MARKER,
        on_wait=lambda: console.print(f"  [dim]waiting for another fetch in {data_dir}...[/dim]"),
    ):
        return _fetch_one_locked(name, entry, data_dir, force=force)


def _receipt_is_linked(receipt_path: Path) -> bool:
    """Whether the receipt path is not a writable regular file (Task 4).

    Lexical: `is_symlink` catches dangling links too; `st_nlink > 1`
    catches hardlinks; an explicit `is_dir` catches directories (dir
    link counts are filesystem-dependent -- verified 1 on some --
    so the nlink check alone cannot carry them). `is_dir` follows
    symlinks, but the verdict is order-free (every arm refuses). A
    directory-entry replace would silently SEVER a link (verified
    asymmetry), so the fetch refuses before ANY destructive step
    instead -- even when no receipt for the target is recorded
    (invalidation early-returns while the caller still removes+moves,
    so a writer-internal refusal would land too late).
    """
    if receipt_path.is_symlink():
        return True
    if receipt_path.is_dir():
        return True
    try:
        return receipt_path.stat().st_nlink > 1
    except OSError:
        return False


def _fetch_one_locked(
    name: str, entry: dict[str, object], data_dir: Path, *, force: bool = False
) -> bool:
    """Fetch a single source with the data-dir lock already held."""
    if not force:
        state = _source_state(name, entry, _read_fetched_versions(data_dir), data_dir)
        if state == "current":
            _print_already_current(name, entry)
            return True
    if _receipt_is_linked(data_dir / VERSIONS_FILE):
        console.print(
            f"  [red]Refusing fetch:[/red] {VERSIONS_FILE} is not a regular "
            "file (symlink, hardlink, or directory); replace it with a "
            "regular file first (an atomic receipt update would sever the "
            "link)."
        )
        return False
    commit = str(entry["commit"])
    repo = str(entry["repo"])
    sha256 = str(entry.get("archive_sha256", ""))
    include_raw = entry.get("include")
    include = [str(i) for i in include_raw] if isinstance(include_raw, list) else None
    desc = str(entry.get("description", name))
    license_files = _license_files_from_entry(entry)

    url = f"https://github.com/{repo}/archive/{commit}.zip"

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        zip_path = tmp / "archive.zip"

        console.print(f"\n[bold]{escape(str(name))}[/bold]: {desc}")
        _print_license_line(entry)
        _download_with_progress(url, zip_path, f"Downloading {name}")

        if sha256 and sha256 != "PLACEHOLDER":
            actual = _archive_sha256(zip_path)
            if actual != sha256:
                console.print("  [red]SHA-256 mismatch![/red]")
                console.print(f"  Expected: {sha256}")
                console.print(f"  Actual:   {actual}")
                return False
            console.print("  [green]Checksum OK[/green]")
        else:
            console.print("  [yellow]Checksum: PLACEHOLDER (skipping)[/yellow]")

        extract_dir = tmp / "extracted"
        facts: dict[str, tuple[int, str]] | None = (
            {} if sha256 and sha256 != "PLACEHOLDER" else None
        )
        count = _extract_filtered(zip_path, extract_dir, include, facts=facts)

        dest = data_dir / name
        # Receipt-FIRST (DX2): invalidate before the destructive steps so
        # any interruption (BaseException, denied cleanup) leaves the
        # install uncertifiable. The except below stays as hygiene: it
        # removes the partial dir when it can, but correctness no longer
        # depends on the cleanup succeeding.
        _invalidate_fetched_version(name, data_dir)
        _remove_installed_path(dest)
        try:
            shutil.move(str(extract_dir), str(dest))
        except Exception:
            try:
                _remove_installed_path(dest)
            except OSError:
                pass
            raise
        if facts is None:
            _record_fetched_version(name, entry, data_dir)
        else:
            _record_fetched_version(name, entry, data_dir, payload_sha256_v1=payload_digest(facts))
        console.print(f"  Installed {count} files to {dest}")

        for path in _locate_upstream_license_paths(dest, license_files):
            console.print(f"  upstream license: {escape(str(path))}")

    return True


def _fetch_profiles(data_dir: Path, *, force: bool) -> bool:
    """Fetch the examples of the PKCS#11 Profiles standard, for the ``scenario`` command."""
    console.print(f"\n[bold]{profiles.NAME}[/bold]: {profiles.TITLE} {profiles.VERSION}")
    console.print(f"  terms: {profiles.TERMS}", soft_wrap=True)
    # A current install returns before the lock: it needs no write.
    if not force and profiles.is_installed(data_dir):
        console.print(f"  already there: {escape(str(profiles.folder(data_dir)))}", soft_wrap=True)
        return True
    with wait_lock_file(
        _fetch_lock_path(data_dir),
        marker=_FETCH_LOCK_MARKER,
        on_wait=lambda: console.print("  [dim]waiting for another fetch...[/dim]"),
    ):
        try:
            count = profiles.install(
                data_dir,
                lambda url, dest: _download_with_progress(
                    url, dest, f"Downloading {profiles.NAME}"
                ),
            )
        except profiles.SourceError as exc:
            console.print(f"  [red]{escape(str(exc))}[/red]", soft_wrap=True)
            return False
    console.print("  [green]Checksum OK[/green]")
    console.print(
        f"  Installed {count} files to {escape(str(profiles.folder(data_dir)))}", soft_wrap=True
    )
    return True


def _status_payload(data_dir: Path) -> dict[str, object]:
    """Machine-readable status of each source (#132)."""
    sources = _load_manifest()
    fetched = _read_fetched_versions(data_dir)
    return {
        "data_dir": str(data_dir),
        "manifest_sha256": _manifest_sha256(),
        "sources": {
            name: _source_status(name, entry, fetched, data_dir)._asdict()
            for name, entry in sources.items()
        },
    }


def _show_status_json(data_dir: Path) -> None:
    """Print the status payload as JSON (stdout carries JSON only)."""
    typer.echo(json.dumps(_status_payload(data_dir), indent=2))


def _show_status(data_dir: Path) -> None:
    """Show status of each source."""
    sources = _load_manifest()
    fetched = _read_fetched_versions(data_dir)
    console.print(f"[bold]Test vector data status[/bold] (target: {escape(str(data_dir))})\n")
    for name, entry in sources.items():
        desc = str(entry.get("description", name))
        license_id = str(entry.get("license") or "unknown")
        row = _source_status(name, entry, fetched, data_dir)
        if row.state != "missing":
            short = escape((row.fetched or "")[:8])
            mark = "[yellow]![/yellow]"
            if row.state == "stale":
                fields = ", ".join(row.mismatches)
                suffix = f" [yellow]@{short} stale (pinned @{row.pinned[:8]}; {fields})[/yellow]"
            elif row.state == "current":
                mark = "[green]\u2713[/green]"
                suffix = f"  [dim]@{short}[/dim]"
            else:
                suffix = "  [dim](unrecorded — re-fetch to stamp versions.json)[/dim]"
            console.print(f"  {mark} {name:<14} {desc}  [dim][{license_id}][/dim]{suffix}")
        else:
            console.print(
                f"  [red]\u2717[/red] {name:<14} {desc}  "
                f"[dim][{license_id}][/dim] "
                f"[dim](pkcs11-check fetch-data {name})[/dim]"
            )
    there = profiles.is_installed(data_dir)
    mark = "[green]\u2713[/green]" if there else "[dim]-[/dim]"
    hint = "" if there else f" [dim](pkcs11-check fetch-data {profiles.NAME})[/dim]"
    console.print(
        f"  {mark} {profiles.NAME:<14} {profiles.TITLE} {profiles.VERSION}, "
        f"optional examples for `pkcs11-check scenario`{hint}"
    )
    console.print()
    console.print(
        "[dim]Each archive carries its own license \u2014 see THIRD_PARTY_LICENSES.md.[/dim]"
    )


def _print_checksums() -> None:
    """Download all archives and print SHA-256 checksums."""
    sources = _load_manifest()
    console.print("[bold]Downloading archives and computing SHA-256...[/bold]\n")
    for name, entry in sources.items():
        repo = str(entry["repo"])
        commit = str(entry["commit"])
        url = f"https://github.com/{repo}/archive/{commit}.zip"
        console.print(f"  {escape(str(name))}: {url}")
        # The downloader opens the path itself. A live delete-on-close
        # temporary file cannot be reopened this way on Windows.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp) / "archive.zip"
            _download_with_progress(url, tmp_path, f"  {name}")
            h = _archive_sha256(tmp_path)
            console.print(f'  archive_sha256 = "{h}"\n')


def _snapshot_pins(source: str) -> dict[str, dict[str, object]]:
    """The pins of the chosen sources. ``all`` is each source of the manifest."""
    pins, chosen = _load_manifest(), split_sources(source)
    if not chosen or any(name not in pins for name in chosen if name != "all"):
        raise ValueError("unknown source")
    return pins if "all" in chosen else {name: pins[name] for name in chosen}


def _print_snapshot_key(source: str, *, alone: bool) -> None:
    """The key alone on one line, as a shell needs it, or nothing."""
    from pkcs11_check.core.corpus_snapshot import lookup

    try:
        if not alone:
            raise ValueError("it takes only the names of the sources")
        key = lookup(_snapshot_pins(source))["cache_key"]
    except (OSError, ValueError, TypeError) as exc:
        typer.echo(f"Error: --snapshot-key: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(key)


def _verify_snapshot(
    source: str, data_dir: Path | None, expected: str | None, *, alone: bool
) -> None:
    from pkcs11_check.core.corpus_snapshot import SnapshotMissError, verify_snapshot

    result: dict[str, object]
    try:
        if not alone or data_dir is None:
            raise ValueError("invalid flags")
        pins = _snapshot_pins(source)
        result = verify_snapshot(data_dir, pins, marker=_FETCH_LOCK_MARKER, expected=expected)
    except SnapshotMissError as exc:
        result = dict(schema=1, status="miss", reason=str(exc))
    except (OSError, ValueError, TypeError, RecursionError):
        # A bad flag or unpinned sources is an operator error. A corrupt
        # restored receipt or unavailable directory is an ordinary miss.
        result = dict(schema=1, status="invalid", reason="invalid snapshot flags or source pins")
    typer.echo(json.dumps(result, sort_keys=True))
    if result["status"] != "verified":
        raise typer.Exit(code=1 if result["status"] == "miss" else 2)


def fetch_data_command(
    source: str = typer.Argument(
        "all", help="Source name or 'all'. The two snapshot options take several: 'cctv wycheproof'"
    ),
    snapshot_key: bool = typer.Option(
        False, "--snapshot-key", help="Print a portable lookup key, alone on one line; never fetch"
    ),
    verify_snapshot: bool = typer.Option(
        False, "--verify-snapshot", help="Check a dedicated --data-dir (JSON); never fetch"
    ),
    expect_receipt: str | None = typer.Option(
        None, "--expect-receipt", help="Require this exact trusted v1 receipt digest"
    ),
    status: bool = typer.Option(False, "--status", help="Show status of each source"),
    checksums: bool = typer.Option(
        False,
        "--checksums",
        help="Download and print SHA-256 checksums",
    ),
    data_dir: Path | None = typer.Option(None, "--data-dir", help="Override data directory"),
    force: bool = typer.Option(
        False, "--force", help="Re-fetch even sources already at the pinned commit"
    ),
    output: StatusOutputChoice = typer.Option(
        "rich", "--output", "-o", help="Status output: rich or json (only with --status)"
    ),
) -> None:
    """Download third-party test vectors."""
    alone = not (status or checksums or force or output != "rich")
    if verify_snapshot or expect_receipt is not None:
        alone = alone and verify_snapshot and not snapshot_key
        _verify_snapshot(source, data_dir, expect_receipt, alone=alone)
        return
    if snapshot_key:
        _print_snapshot_key(source, alone=alone)
        return
    if output == "json" and not status:
        console.print("[red]Error:[/red] --output json requires --status")
        raise typer.Exit(code=2)
    target = data_dir or resolve_data_dir()

    if status:
        if output == "json":
            _show_status_json(target)
        else:
            _show_status(target)
        return

    if checksums:
        _print_checksums()
        return

    sources = _load_manifest()

    console.print("[dim]See THIRD_PARTY_LICENSES.md for upstream notices and scope.[/dim]")

    if source == "all":
        target.mkdir(parents=True, exist_ok=True)
        failed: list[str] = []
        for name, entry in sources.items():
            if not _fetch_one(name, entry, target, force=force):
                failed.append(name)
        if failed:
            console.print(f"\n[red]Failed:[/red] {', '.join(failed)}")
            raise typer.Exit(code=1)
        console.print("\n[green]Done. All sources fetched.[/green]")
    elif source == profiles.NAME:
        if not _fetch_profiles(target, force=force):
            raise typer.Exit(code=1)
    else:
        if source not in sources:
            console.print(f"[red]Unknown source:[/red] {source}")
            console.print(f"Available: {', '.join([*sources, profiles.NAME])}")
            raise typer.Exit(code=2)
        target.mkdir(parents=True, exist_ok=True)
        if not _fetch_one(source, sources[source], target, force=force):
            raise typer.Exit(code=1)


def fetch_disabled_command(
    data_dir: Path | None = typer.Option(None, "--data-dir", help="Override data directory"),
) -> None:
    """Download the disabled-tests baseline from GitHub."""
    target = data_dir or resolve_data_dir()
    target.mkdir(parents=True, exist_ok=True)
    dest = target / "disabled-tests.txt"

    console.print("[bold]Fetching disabled-tests baseline...[/bold]")

    try:
        _validate_https_url(_DISABLED_BASELINE_URL)
        # _DISABLED_BASELINE_URL is an HTTPS constant and is validated above.
        with urlopen(_DISABLED_BASELINE_URL, timeout=_DOWNLOAD_TIMEOUT_S) as resp:  # nosec B310
            content = resp.read().decode("utf-8")
    except Exception as exc:
        console.print(f"[red]Download failed:[/red] {escape(str(exc))}")
        raise typer.Exit(code=1) from exc

    lines = [
        line.strip()
        for line in content.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    nodeid_lines = [line for line in lines if "::" in line]
    # A baseline with no active entries (empty or comments-only) is valid -- it
    # just means no tests are disabled. Only a NON-empty file that doesn't look
    # like a baseline (e.g. an HTML error page) is a real error.
    if lines and len(nodeid_lines) < len(lines) * 0.5:
        console.print("[red]Downloaded file doesn't look like a disabled-tests baseline[/red]")
        raise typer.Exit(code=1)

    dest.write_text(content, encoding="utf-8")
    if nodeid_lines:
        console.print(f"  [green]Downloaded {len(nodeid_lines)} disabled entries[/green] to {dest}")
    else:
        console.print(f"  [green]No disabled tests in baseline (empty)[/green] -> {dest}")
