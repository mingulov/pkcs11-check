"""Pytest collection metadata helpers for isolation planning."""

from __future__ import annotations

import argparse
import configparser
import fnmatch
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Generator, Sequence
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any, TypeGuard

import pytest

from pkcs11_check.core.cache_paths import drop_unused, mark_used, secure_cache_dir
from pkcs11_check.core.child_output import child_output
from pkcs11_check.core.collection_errors import collection_failure_message
from pkcs11_check.core.nodeids import (
    AmbiguousCollectionError,
    item_nodeid,
    literal_pytest_target,
    normalize_nodeid,
)

# Collection-metadata cache (Lever 2 of the speedup gap analysis). The full
# --collect-only pass over ~106k items costs ~13-18s but its result changes only
# when an input that affects collection changes. We key a cache on a digest of
# ALL such inputs -- every .py in the package, every vendor vector file, the
# collection-affecting pytest args, and the tool/interpreter versions -- so a
# cache hit provably yields identical collection. Any change (or any error
# computing the digest) falls back to a fresh collection: the cache can never
# drop or alter a test. Profiles that can expand a pytest @ response file
# always collect fresh (S141): the digest keys option text, never the
# referenced file contents. The cache lives in a private owner-only dir
# (never /tmp, which is world-writable) and is stored as plain JSON (no
# code-object surface). Disable with PKCS11_CHECK_NO_COLLECTION_CACHE=1.
# Format 7 keys the ordered selector sequence (S22): a sorted key served a
# cached first order to a warm reversed request, changing the prefix a
# stop-on-failure run executes. Format 6 entries stay on disk unread.
_CACHE_FORMAT = 7
_PACKAGE_DIR = Path(__file__).resolve().parents[1]
# pytest args that name a per-run temp file: the PATH stays out of the digest
# so a fresh path each run does not defeat the cache, but the manifest's
# CONTENT is digested via its capability identity (CI1): pytest_generate_tests
# parametrizes dynamic collection from the named manifest during --collect-only,
# so reusing a cache entry across different catalogs would drop/alter tests.
_VOLATILE_ARG_FLAGS = frozenset({"--p11-manifest"})


def _collection_cache_dir() -> Path | None:
    return secure_cache_dir("collection")


def _digest_args(pytest_args: list[str]) -> list[str]:
    """Drop volatile (per-run temp path) flag/value pairs from the digest args."""
    out: list[str] = []
    skip_next = False
    for arg in pytest_args:
        if skip_next:
            skip_next = False
            continue
        flag = arg.split("=", 1)[0]
        if flag in _VOLATILE_ARG_FLAGS:
            skip_next = "=" not in arg  # "--flag value" form consumes the next token
            continue
        out.append(arg)
    return out


def _directory_identity(path: Path) -> tuple[int, int] | tuple[str, str]:
    """Directory identity for the walk cycle guard, from a full ``os.stat``.

    ``DirEntry.stat()`` reports zero device/inode fields on Windows, so
    every directory would alias to one identity there (X2-6); the full
    stat carries the real values on all platforms. A stat failure keys
    the directory uniquely by its spelling instead: the ancestor rule
    admits it exactly once along the current walk path, and the walk
    never crashes on the failure itself.
    """
    try:
        stat_result = os.stat(path)
    except OSError:
        return ("spelling", str(path))
    return (stat_result.st_dev, stat_result.st_ino)


def _rglob_follow_symlinked_dirs(root: Path, pattern: str) -> list[Path]:
    """``root.rglob(pattern)`` that also descends symlinked directories.

    Pytest collects test files under symlinked subdirectories, but
    ``Path.rglob`` never descends into them, so a digest keyed on the
    plain walk serves stale plans after edits below a link (W2-F1).
    Cycle safety comes from the ANCESTOR chain, not a global visited
    set (X2-7): a directory is descended unless its identity is already
    among its own ancestors in the current walk path, so a true cycle
    still terminates while the same subtree reached via two non-nested
    aliases is walked and keyed under BOTH spellings (removing one
    alias then rekeys). Entries reached via a symlinked directory are
    returned under BOTH their walk spelling and their resolved
    spelling, so the existing spelling machinery keys the association
    either way; entries under plain directories come back exactly as
    rglob yields them, so plain-tree (no symlinks) digests stay
    byte-identical. Unreadable or unresolvable entries contribute
    nothing, mirroring rglob.
    """
    try:
        if not root.is_dir():
            return []
        root_stat = root.stat()
        root_is_link = root.is_symlink()
    except OSError:
        return []
    root_identity: tuple[int, int] | tuple[str, str] = (root_stat.st_dev, root_stat.st_ino)
    found: list[Path] = []

    def _walk(
        directory: Path,
        via_link: bool,
        ancestors: frozenset[tuple[int, int] | tuple[str, str]],
    ) -> None:
        try:
            with os.scandir(directory) as iterator:
                entries = list(iterator)
        except OSError:
            return
        for entry in entries:
            try:
                is_link = entry.is_symlink()
            except OSError:
                continue
            if fnmatch.fnmatch(entry.name, pattern):
                spelling = Path(entry.path)
                found.append(spelling)
                if via_link:
                    try:
                        resolved = spelling.resolve()
                    except (OSError, RuntimeError):
                        resolved = None
                    if resolved is not None and resolved != spelling:
                        found.append(resolved)
            try:
                is_dir = entry.is_dir(follow_symlinks=True)
            except OSError:
                continue
            if not is_dir:
                continue
            identity = _directory_identity(Path(entry.path))
            if identity in ancestors:
                continue
            _walk(Path(entry.path), via_link or is_link, ancestors | {identity})

    _walk(root, root_is_link, frozenset({root_identity}))
    return found


class _AmbiguousConfigManifestError(Exception):
    """The config layer cannot name one manifest (W2-F2): bypass, never stale."""


def _manifest_path_from_args(args: list[str]) -> str | None:
    """Resolve the effective ``--p11-manifest`` value from pytest-style args.

    Mirrors :func:`_digest_args` parsing (both ``--flag value`` and
    ``--flag=value`` forms); the last occurrence wins, matching pytest's
    store-action semantics. A dangling flag (no value) raises: the collecting
    child unconditionally rejects such an invocation, so resolving it to
    "no manifest" could serve a stale cache entry for a run that must fail.
    """
    found: str | None = None
    pending = False
    for arg in args:
        if pending:
            found = arg
            pending = False
            continue
        flag, eq, value = arg.partition("=")
        if flag in _VOLATILE_ARG_FLAGS:
            if eq:
                found = value
            else:
                pending = True
    if pending:
        raise ValueError("capability manifest flag --p11-manifest has no value")
    return found


def _manifest_config_candidates(
    target_files: list[Path],
    flag_files: list[Path],
    positional_files: list[Path],
) -> list[Path]:
    """In-scope config files whose addopts the digest scans (W2-F2/S141).

    The -c files, the positional-discovered configs, and the
    discovered-config names among the target files, deduped by identical
    (directory spelling, filename) pairs only -- distinct filenames
    sharing one target select different pytest loaders and all stay
    candidates (R3 F2). Shared by the response-file scan and the
    config-manifest scan so both reason about the same in-scope set.
    """
    candidates = list(flag_files)
    candidates.extend(positional_files)
    candidates.extend(path for path in target_files if path.name in _DISCOVERED_CONFIG_NAMES)
    seen: set[str] = set()
    unique: list[Path] = []
    for path in candidates:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(path)
    return unique


def _config_layer_manifest(
    pytest_args: list[str],
    addopts_args: list[str],
    config_files: list[Path],
) -> str | None:
    """The ``--p11-manifest`` value at the config layer, None when unnamed.

    Consulted only when the CLI args and env addopts name no manifest
    (both win over this layer by pytest's last-wins argv order). Votes
    come from every in-scope config file's addopts plus every
    ``-o/--override-ini addopts=...`` value in the env/CLI streams (which
    pytest's determine_setup applies to the loaded inicfg BEFORE the
    addopts are prepended to argv, so an override replaces the file
    addopts in the manifest-bearing argv). An override is voted as an
    additional candidate rather than a replacement: agreement resolves,
    disagreement bypasses, so a loose -o reading can only cold-miss,
    never serve stale. ``-o`` inside FILE addopts has no argv effect
    (applied post-prepend) and stays out.

    Raises :class:`_AmbiguousConfigManifestError` when the layer cannot name
    one manifest: disagreeing sources, an unreadable/unparseable source,
    or a dangling flag whose value pytest would consume across stream
    boundaries. Callers bypass the cache (fresh collection follows
    pytest's own resolution); a falsy-but-present value (``--p11-manifest=``)
    is a legitimate vote for the live probe, matching the child.
    """
    votes: list[str] = []
    for stream in (addopts_args, pytest_args):
        for value in _override_ini_values(stream):
            key, sep, rest = value.partition("=")
            if not sep or key != "addopts":
                # Another ini key (no addopts effect), or a value without
                # "=" (the child dies with UsageError: doomed either way).
                continue
            tokens = _try_split_options(rest)
            if tokens is None:
                raise _AmbiguousConfigManifestError(
                    f"unparseable -o/--override-ini addopts value: {value!r}"
                )
            try:
                vote = _manifest_path_from_args(tokens)
            except ValueError:
                raise _AmbiguousConfigManifestError(
                    f"dangling --p11-manifest in -o/--override-ini addopts: {value!r}"
                ) from None
            if vote is not None:
                votes.append(vote)
    for path in config_files:
        tokens = _config_addopts_tokens(path)
        if tokens is None:
            raise _AmbiguousConfigManifestError(f"unreadable config addopts: {path}")
        try:
            vote = _manifest_path_from_args(tokens)
        except ValueError:
            raise _AmbiguousConfigManifestError(
                f"dangling --p11-manifest in config addopts: {path}"
            ) from None
        if vote is not None:
            votes.append(vote)
    if len(set(votes)) > 1:
        raise _AmbiguousConfigManifestError(
            f"in-scope configs disagree on --p11-manifest: {sorted(set(votes))}"
        )
    return votes[0] if votes else None


def _capability_digest_part(
    pytest_args: list[str],
    addopts_args: list[str],
    config_files: list[Path],
) -> str | None:
    """Digest part keying the named capability manifest's CONTENT (CI1).

    The effective manifest resolves CLI args > env addopts > in-scope
    config addopts (W2-F2): pytest builds the manifest-bearing argv as
    ini-addopts + PYTEST_ADDOPTS + CLI, and the store action resolves
    last-wins. A CLI/env manifest that is missing, malformed, or not
    ``ok`` raises ``ValueError`` -- it can never drive collection, so it
    must fail here rather than serve an old cache entry or bypass to a
    child that fails less clearly. A CONFIG-layer manifest that cannot
    drive the digest (ambiguous sources, or missing/malformed/not-ok
    content in a file pytest may not even load) returns None instead:
    the run bypasses to a fresh child, which follows pytest's own
    resolution and fails loud when the loaded manifest is unusable.
    No named manifest -- or an explicitly EMPTY value, which the child
    treats as falsy (live probe) -- yields the explicit
    ``capability=none`` part (a live-probing child: cache hits across
    live probes are a pre-existing accepted residual, not a regression).
    Relative manifest paths resolve against the CWD exactly like the
    child (plain ``Path(value)``, never against the config directory).
    """
    # Localised seam like the testcases.data import below: keeps a
    # core<->preflight module-load edge out of the collection helper path.
    from pkcs11_check.core.preflight import capability_identity_v1, load_manifest

    cli_env_path = _manifest_path_from_args([*addopts_args, *pytest_args])
    from_config = cli_env_path is None
    if from_config:
        try:
            manifest_path = _config_layer_manifest(pytest_args, addopts_args, config_files)
        except _AmbiguousConfigManifestError:
            return None
    else:
        manifest_path = cli_env_path
    if not manifest_path:
        return "capability=none"
    try:
        manifest = load_manifest(Path(manifest_path))
    except (OSError, ValueError, TypeError) as exc:
        if from_config:
            return None
        raise ValueError(
            f"capability manifest {manifest_path!r} is missing or malformed: {exc}"
        ) from exc
    if manifest.status != "ok":
        if from_config:
            return None
        raise ValueError(
            f"capability manifest {manifest_path!r} cannot drive collection: "
            f"preflight status {manifest.status!r} ({manifest.error or 'no detail'})"
        )
    try:
        identity = capability_identity_v1(manifest)
    except ValueError as exc:
        if from_config:
            return None
        raise ValueError(f"capability manifest {manifest_path!r} is malformed: {exc}") from exc
    return f"capability={identity.digest()}"


def _iter_input_files(data_dir_override: str | None = None) -> list[Path]:
    """Inputs that can change what pytest collects: package source
    plus the resolved vendor vector data.

    `data_dir_override` is the child env's PKCS11_CHECK_DATA_DIR (see
    `_collection_inputs_digest`): the digest runs in the parent but collection
    runs in the child, so the walked tree must be the child's effective one.
    """
    files = _rglob_follow_symlinked_dirs(_PACKAGE_DIR, "*.py")
    # Packaged vector JSONs drive parametrization (e.g. test_kat reads
    # testcases/data/sha256.json at collection time), so they are collection
    # inputs too -- the *.py walk alone missed a refreshed bundled corpus.
    packaged_data = _PACKAGE_DIR / "testcases" / "data"
    if packaged_data.is_dir():
        files.extend(
            p for p in _rglob_follow_symlinked_dirs(packaged_data, "*.json") if p.is_file()
        )
    # Resolve as a *fresh child* would. The parent may have imported the
    # data module before a home change or a repository dataset appeared.
    try:
        from pkcs11_check.testcases.data import resolve_data_dir, vendor_directories

        root = Path(data_dir_override) if data_dir_override else resolve_data_dir()
    except RuntimeError as exc:
        # Path.home() could not determine the effective child layout.
        raise OSError("cannot resolve the collection data directory") from exc
    vendor = vendor_directories(root)
    acvp = vendor["acvp"]
    # ACVP_AVAILABLE is ACVP_DIR.exists(): even an empty directory exposes
    # literal parameters. Include its stat identity, not just files below it.
    # A missing path is a normal negative; an unreadable one bypasses caching.
    try:
        acvp.stat()
    except FileNotFoundError:
        pass
    else:
        files.append(acvp)

    # Keep walking the entire explicit override, including nonstandard vendor
    # inputs. Implicit roots retain the four standard, narrower walks.
    walks = (root,) if data_dir_override else tuple(vendor.values())
    for data_dir in walks:
        if data_dir.exists():
            files.extend(p for p in _rglob_follow_symlinked_dirs(data_dir, "*") if p.is_file())
    return files


# Collection-affecting files pytest loads above a target: conftest.py at
# every level plus the rootdir config files (markers, options). Walked per
# target so an edit above an external target invalidates the cache (R20-2);
# in-tree files duplicate the package walk harmlessly (same key material).
# The config names mirror pytest's own locate_config list exactly (R21-2).
_COLLECTION_CONFIG_NAMES: tuple[str, ...] = (
    "conftest.py",
    "pytest.toml",
    ".pytest.toml",
    "pytest.ini",
    ".pytest.ini",
    "pyproject.toml",
    "tox.ini",
    "setup.cfg",
)


def _anchor_spellings(anchor: Path, resolved_anchor: Path) -> list[Path]:
    """Both spellings walked for ancestor discovery: resolved, plus lexical.

    Pytest's absolutepath never resolves symlinks, so a config above a
    directory-symlink junction is visible through the lexical path even
    when no resolved ancestor holds it (S141 F2). The lexical spelling
    uses abspath+normpath normalization only (collapsing ``.``/``..``
    lexically, never resolving), mirroring pytest (R3 F2).
    """
    lexical_anchor = Path(os.path.normpath(os.path.abspath(str(anchor))))
    if lexical_anchor == resolved_anchor:
        return [resolved_anchor]
    return [resolved_anchor, lexical_anchor]


def _existing_candidate_spellings(candidate: Path) -> list[Path]:
    """Existing spellings of a target token: lexical-normalized first (R3 F2).

    Pytest's absolutepath normpaths ``.``/``..`` lexically before any
    existence check, so ``jump/../dot/test_x.py`` names
    ``dot/test_x.py`` even when ``jump`` is a symlink (the OS would
    resolve ``..`` under the symlink target's parent instead, missing
    the lexical file and its config). Check the normpath spelling
    first; keep the raw spelling too when it alone exists, so a path
    reachable only through OS resolution still contributes (superset).
    """
    normalized = Path(os.path.normpath(str(candidate)))
    spellings: list[Path] = []
    for spelling in (normalized, candidate):
        if spelling in spellings:
            continue
        try:
            if spelling.is_dir() or spelling.is_file():
                spellings.append(spelling)
        except OSError:
            continue
    return spellings


def _iter_target_files(targets: list[str]) -> list[Path]:
    """Target files whose content affects collection (R19-2).

    The package walk covers in-tree targets only; an edited external
    target otherwise reuses a stale cache entry (M3b then refuses a
    runnable test). Directories contribute their ``*.py`` files, nodeids
    their file part; missing targets contribute nothing (their path
    string already keys them, and collection fails loudly). Directory
    walks descend symlinked subdirectories with a cycle guard (W2-F1),
    like pytest's own collection. Ancestor
    conftest/config files ride along: pytest loads them above the target,
    so editing one must rekey just like editing the target itself. Both
    spellings are walked (S141 F2): a config above a directory-symlink
    junction is visible through the lexical target path even when no
    resolved ancestor holds it. Tokens are normpath-normalized lexically
    before existence checks (R3 F2), and config dedup keys identical
    (directory spelling, filename) pairs only -- never a resolved target
    shared by distinct filenames.
    """
    files: list[Path] = []
    for target in targets:
        candidate = Path(target.split("::", 1)[0])
        existing = _existing_candidate_spellings(candidate)
        if not existing:
            continue
        try:
            seen_configs: set[str] = set()
            for spelling in existing:
                if spelling.is_dir():
                    files.extend(
                        p for p in _rglob_follow_symlinked_dirs(spelling, "*.py") if p.is_file()
                    )
                    anchor = spelling
                else:
                    files.append(spelling)
                    anchor = spelling.parent
                resolved_anchor = anchor.resolve()
                for walk_anchor in _anchor_spellings(anchor, resolved_anchor):
                    for directory in (walk_anchor, *walk_anchor.parents):
                        for name in _COLLECTION_CONFIG_NAMES:
                            conf = directory / name
                            if not conf.is_file():
                                continue
                            # Dedup only identical (directory spelling,
                            # filename) pairs (R3 F2): distinct filenames
                            # sharing one target (pytest.ini -> setup.cfg)
                            # select different pytest loaders, so every
                            # spelling stays a candidate.
                            key = str(conf)
                            if key in seen_configs:
                                continue
                            seen_configs.add(key)
                            files.append(conf)
        except OSError:
            continue
    return files


def _iter_config_flag_files(args: list[str]) -> list[Path]:
    """Config files named by -c/--config-file flags (R22-2).

    Mirrors argparse store semantics: `-c PATH`, `-cPATH`, `-c=PATH`,
    `--config-file PATH`, `--config-file=PATH`, plus combined shorts
    with a c-taking-value (`-qc PATH`, `-qcPATH`; R23-2). Deliberately
    overcollects (a -k value resembling a flag only adds harmless key
    material, never a stale hit); combined forms never skip the next
    token (it is still read as the value, e.g. `-qc PATH`, but stays
    in the scan), so a `-kc`-style false positive cannot swallow a
    real flag.
    Missing files contribute nothing (collection fails loudly before
    anything is cached). Long-flag prefix abbreviations (`--config …`)
    are not covered (vanishingly rare in practice).

    Values route through the same spellings as target/positional tokens
    (R3 F2 class): the lexical normpath spelling pytest loads (so
    ``jump/../outside/custom.ini`` through a symlinked ``jump`` is
    found), the raw spelling when it alone exists via OS resolution,
    and the resolved spelling when distinct (a symlinked filename then
    scans under both loaders, filename-sensitively). Every existing
    spelling contributes, mirroring the target/positional superset.
    """
    files: list[Path] = []
    index = 0
    while index < len(args):
        arg = args[index]
        values: list[str] = []
        if arg == "-c" or arg == "--config-file":
            if index + 1 < len(args):
                values.append(args[index + 1])
                index += 1
        elif arg.startswith("--config-file="):
            values.append(arg.split("=", 1)[1])
        elif arg.startswith("-") and not arg.startswith("--") and len(arg) > 2:
            pos = arg.find("c", 1)
            if pos != -1:
                rest = arg[pos + 1 :]
                if rest:
                    values.append(rest[1:] if rest.startswith("=") else rest)
                elif index + 1 < len(args):
                    values.append(args[index + 1])
        for value in values:
            if not value:
                continue
            candidate = Path(value)
            spellings = [
                spelling
                for spelling in _existing_candidate_spellings(candidate)
                if spelling.is_file()
            ]
            try:
                resolved = candidate.resolve()
            except (OSError, RuntimeError):
                resolved = None
            if resolved is not None and resolved not in spellings and resolved.is_file():
                spellings.append(resolved)
            files.extend(spellings)
        index += 1
    return files


def _input_digest_part(path: Path) -> str:
    """One input file's digest material: content hash for JSON, stat otherwise.

    Vector JSON membership is content-addressed because a reproducible
    refresh can keep the same size and timestamp with different cases;
    stat alone would reuse the previous snapshot's node IDs. Other inputs
    keep the cheap stat identity.
    """
    if path.suffix == ".json":
        digest = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
        return f"{path}:{digest.hexdigest()}"
    st = path.stat()
    return f"{path}:{st.st_mtime_ns}:{st.st_size}"


def _spelling_digest_part(spelling: Path) -> str:
    """One spelling's digest material, keying the resolved association (R4 F2).

    Swapping the targets of two config symlinks keeps the same sorted
    set of resolved files while pytest selects a different body, so a
    resolved-only contribution serves a stale hit. Key the
    (spelling -> resolved target) association instead: when the
    lexical absolute spelling equals the resolved target (plain real
    path, no symlink) the contribution is byte-identical to
    ``_input_digest_part(resolved)``; otherwise the lexical spelling
    prefixes the resolved material so any retargeting rekeys.
    Fail-safe: extra key material can only cold-miss, never stale-hit.
    """
    resolved = spelling.resolve()
    base = _input_digest_part(resolved)
    lexical = os.path.abspath(str(spelling))
    if Path(lexical) == resolved:
        return base
    return f"{lexical}->{base}"


#: Pytest-discovered config names that can carry addopts (S141). Mirrors
#: ``CONFIG_LOADERS_BY_NAME`` in pytest's findpaths (same names as
#: ``_COLLECTION_CONFIG_NAMES`` minus conftest.py, which holds no options).
_DISCOVERED_CONFIG_NAMES: frozenset[str] = frozenset(
    {
        "pytest.toml",
        ".pytest.toml",
        "pytest.ini",
        ".pytest.ini",
        "pyproject.toml",
        "tox.ini",
        "setup.cfg",
    }
)


def _try_split_options(value: str) -> list[str] | None:
    """Split an option string into tokens, None when unparseable."""
    try:
        return shlex.split(value)
    except ValueError:
        return None


def _override_ini_values(tokens: list[str]) -> list[str]:
    """Values of -o/--override-ini options in one token stream (S141).

    Detection-only: every value is scanned for response-file tokens whether or
    not it names addopts (over-approximating a non-addopts override only costs
    a cache hit, never a stale plan). Covers separate (``-o VALUE``,
    ``--override-ini VALUE``), attached long (``--override-ini=VALUE``),
    attached short (``-oVALUE``), and short clusters holding o (``-qoVALUE``).
    """
    values: list[str] = []
    for index, token in enumerate(tokens):
        if token == "-o" or token == "--override-ini":
            if index + 1 < len(tokens):
                values.append(tokens[index + 1])
        elif token.startswith("--override-ini="):
            values.append(token.partition("=")[2])
        elif (
            token.startswith("-")
            and not token.startswith("--")
            and len(token) > 2
            and "o" in token[1:]
        ):
            rest = token.split("o", 1)[1]
            if rest.startswith("="):
                rest = rest[1:]
            if rest:
                values.append(rest)
            elif index + 1 < len(tokens):
                values.append(tokens[index + 1])
    return values


def _override_value_tokens(value: str) -> list[str] | None:
    """Tokens an -o/--override-ini value can inject as addopts (S141).

    pytest takes everything after the first ``=`` as the override value; a
    missing ``=`` is a UsageError in the child, so the whole value is
    scanned as a harmless fallback (doomed runs fail loud either way).
    """
    _, sep, rest = value.partition("=")
    return _try_split_options(rest if sep else value)


def _ini_addopts_tokens(path: Path, section: str) -> list[str] | None:
    """Addopts tokens from an ini-style config section, None when unreadable."""
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(path, encoding="utf-8")
        if not parser.has_section(section):
            return []
        value = parser.get(section, "addopts", fallback=None)
    except (configparser.Error, OSError, ValueError):
        return None
    if value is None:
        return []
    return _try_split_options(value)


def _toml_table_addopts(table: object) -> list[str] | None:
    """Addopts tokens from one TOML table, None when absent-or-unusable.

    Absent (no table, no key) yields []; a present key must be a string
    (split) or a list of strings (tokens); anything else is unusable.
    """
    if not isinstance(table, dict):
        return []
    if "addopts" not in table:
        return []
    value = table["addopts"]
    if isinstance(value, str):
        return _try_split_options(value)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    return None


def _config_addopts_tokens(path: Path) -> list[str] | None:
    """Addopts tokens from a pytest config file, None when unusable (S141).

    Mirrors pytest's loader choice (name first, then suffix): pytest's own
    TOML files read [pytest]; pyproject reads [tool.pytest] plus
    [tool.pytest.ini_options]; ini/cfg files read [pytest]/[tool:pytest];
    an arbitrary -c TOML reads every table (pytest rejects a both-styles
    file, so over-reading one only costs a doomed run its cache, while the
    child still fails loud). An unknown kind yields []: pytest rejects a
    regular -c file it has no loader for, so the run is doomed either way.
    """
    try:
        if path.name in {"pytest.toml", ".pytest.toml"}:
            with path.open("rb") as handle:
                document = tomllib.load(handle)
            if not isinstance(document, dict):
                return None
            return _toml_table_addopts(document.get("pytest"))
        if path.name == "pyproject.toml":
            with path.open("rb") as handle:
                document = tomllib.load(handle)
            if not isinstance(document, dict):
                return None
            tool = document.get("tool")
            tool_pytest = tool.get("pytest") if isinstance(tool, dict) else None
            if not isinstance(tool_pytest, dict):
                return []
            tokens = _toml_table_addopts(tool_pytest)
            ini_options = _toml_table_addopts(tool_pytest.get("ini_options"))
            if tokens is None or ini_options is None:
                return None
            return [*tokens, *ini_options]
        if path.name in {"pytest.ini", ".pytest.ini", "tox.ini"} or (
            path.name not in _DISCOVERED_CONFIG_NAMES and path.suffix == ".ini"
        ):
            return _ini_addopts_tokens(path, "pytest")
        if path.name == "setup.cfg" or (
            path.name not in _DISCOVERED_CONFIG_NAMES and path.suffix == ".cfg"
        ):
            return _ini_addopts_tokens(path, "tool:pytest")
        if path.suffix == ".toml":
            with path.open("rb") as handle:
                document = tomllib.load(handle)
            if not isinstance(document, dict):
                return None
            tool = document.get("tool")
            tool_pytest = tool.get("pytest") if isinstance(tool, dict) else None
            first = _toml_table_addopts(tool_pytest) if tool_pytest is not None else []
            second = _toml_table_addopts(document.get("pytest"))
            nested: list[str] | None = []
            if isinstance(tool_pytest, dict):
                nested = _toml_table_addopts(tool_pytest.get("ini_options"))
            if first is None or second is None or nested is None:
                return None
            return [*first, *second, *nested]
    except (OSError, ValueError, tomllib.TOMLDecodeError):
        return None
    return []


def _iter_positional_config_files(
    pytest_args: list[str],
    addopts_args: list[str],
) -> list[Path]:
    """Discovered config files above positional path tokens (S141).

    Pytest's determine_setup derives candidate dirs from every
    non-option arg (get_dirs_from_args) and locate_config walks each
    dir and its parents, so a positional token in PYTEST_ADDOPTS or the
    CLI pytest args can select a config outside the explicit targets'
    ancestors (e.g. PYTEST_ADDOPTS=other/ selecting other/pytest.ini
    for a target in local/). Mirror that scope: each existing
    path-like token contributes discovered-config names in its
    directory (itself when a dir, else its parent) and every ancestor,
    exactly like _iter_target_files but config names only.
    Over-approximation is safe: an option value resembling a path
    (pytest's own check is equally naive) only adds scan/key material.

    Both spellings are walked (S141 F2): pytest's absolutepath never
    resolves symlinks, so a config above a directory-symlink junction
    is visible through the lexical path even when no resolved ancestor
    holds it. Tokens are normpath-normalized lexically before
    existence checks, and the union is deduped only by identical
    (directory spelling, filename) pairs -- distinct filenames sharing
    one target select different loaders and all stay candidates (R3 F2).
    """
    files: list[Path] = []
    seen: set[str] = set()
    for stream in (pytest_args, addopts_args):
        for token in stream:
            if token.startswith("-") or token.startswith("@"):
                continue
            raw = token.split("::", 1)[0]
            if not raw:
                continue
            candidate = Path(raw)
            for spelling in _existing_candidate_spellings(candidate):
                try:
                    anchor = spelling if spelling.is_dir() else spelling.parent
                    resolved_anchor = anchor.resolve()
                except OSError:
                    continue
                anchors = _anchor_spellings(anchor, resolved_anchor)
                for walk_anchor in anchors:
                    for directory in (walk_anchor, *walk_anchor.parents):
                        for name in _DISCOVERED_CONFIG_NAMES:
                            conf = directory / name
                            if not conf.is_file():
                                continue
                            key = str(conf)
                            if key in seen:
                                continue
                            seen.add(key)
                            files.append(conf)
    return files


def _positional_target_parts(
    tokens: list[str],
    *,
    key_missing: bool,
) -> tuple[list[Path], list[str]]:
    """Target files (and missing markers) for positional tokens (X2-8).

    Positional file/dir/nodeid tokens arriving via an addopts stream are
    collected by pytest exactly like explicit targets, but the digest
    keyed only their ancestor configs above (:func:`_iter_positional_
    config_files`), so editing or removing the external target itself
    served a stale warm plan. Each existing token now goes through the
    same keying as an explicit target (:func:`_iter_target_files`:
    both spellings, directory walk, ancestor configs). With
    ``key_missing`` a token with no existing spelling contributes a
    missing marker instead, so a missing target changes the digest and
    a warm hit can never serve it (the env-addopts stream; config-file
    addopts tokens key existing targets only, since a bare selector
    value there is not a target claim). Option tokens (leading ``-``)
    and response-file tokens (leading ``@``) are unchanged.
    """
    files: list[Path] = []
    missing: list[str] = []
    seen_missing: set[str] = set()
    for token in tokens:
        if token.startswith("-") or token.startswith("@"):
            continue
        raw = token.split("::", 1)[0]
        if not raw:
            continue
        if _existing_candidate_spellings(Path(raw)):
            files.extend(_iter_target_files([token]))
        elif key_missing and raw not in seen_missing:
            seen_missing.add(raw)
            missing.append(f"positional-target-missing:{raw}")
    return files, missing


def _uses_pytest_argfile(
    pytest_args: list[str],
    addopts_args: list[str],
    target_files: list[Path],
    flag_files: list[Path],
    positional_files: list[Path],
) -> bool:
    """Whether the profile can expand a pytest @ response file (S141).

    Argparse expands a leading-@ token wherever it stands in the combined
    (ini + env + command line) arguments -- including -k values and flag
    values -- recursively, before option parsing; -o/--override-ini values
    can also smuggle addopts in one level down. The digest keys option and
    config text but never the referenced file contents, so any response
    reference anywhere in the effective profile bypasses the cache (fresh
    collection is always correct; an ordinary @-free profile keeps its
    hits). Unreadable or unparseable option sources also bypass: a profile
    whose full dependencies cannot be established plans fresh.
    """
    streams: list[list[str]] = [list(pytest_args), list(addopts_args)]
    for stream in (pytest_args, addopts_args):
        for value in _override_ini_values(stream):
            tokens = _override_value_tokens(value)
            if tokens is None:
                return True
            streams.append(tokens)
    for stream in streams:
        if any(token.startswith("@") for token in stream):
            return True
    candidates = _manifest_config_candidates(target_files, flag_files, positional_files)
    for path in candidates:
        tokens = _config_addopts_tokens(path)
        if tokens is None:
            return True
        nested = list(tokens)
        for value in _override_ini_values(tokens):
            extra = _override_value_tokens(value)
            if extra is None:
                return True
            nested.extend(extra)
        if any(token.startswith("@") for token in nested):
            return True
    return False


def _collection_inputs_digest(
    targets: list[str],
    pytest_args: list[str],
    data_dir_override: str | None = None,
    pytest_addopts: str = "",
) -> str | None:
    """Digest every input that affects collection, or None to bypass the cache.

    `data_dir_override` is the collecting child's PKCS11_CHECK_DATA_DIR: the
    digest runs in the parent while collection runs in the child, so without
    it two children with different data dirs would alias to one cache entry
    (stale fetch-then-test ordering). The override string itself is digested
    so distinct-but-empty dirs still key apart. `pytest_addopts` is the
    child's PYTEST_ADDOPTS for the same reason (it injects -k/-m/-c and
    more); its -c file's contents ride along, since flag text alone would
    miss an edited config (R22-2). Unparseable addopts bypass the cache.

    A profile that can expand a pytest @ response file -- from command line
    args, PYTEST_ADDOPTS, -o/--override-ini values, or any in-scope config's
    addopts (including a config selected by a positional token in
    PYTEST_ADDOPTS or the args, per pytest's determine_setup) -- also
    bypasses (S141): the digest keys option and config text
    but never the referenced file contents, so a revised response file would
    otherwise serve the previous profile's plan. The check runs before
    manifest resolution so an expandable manifest path follows pytest's own
    expansion in a fresh child instead of failing here.

    Raises ``ValueError`` (never a silent bypass) when the CLI/env args
    name a capability manifest that is missing, malformed, or not ``ok``:
    such a manifest can never drive collection, so neither a stale hit
    nor a doomed child run is acceptable. A config-layer manifest that
    cannot drive the digest bypasses instead (None): the in-scope set is
    an over-approximation, so a missing file there must not fail a run
    pytest itself would complete.

    An empty targets list bypasses (W2-M1): pytest then falls back to
    CWD configs the target walk cannot see, so any digest would be
    CWD-independent and stale-prone.

    JSON inputs are content-hashed (`_input_digest_part`) so a same-size,
    same-timestamp corpus refresh invalidates the cache; other inputs keep
    stat identity.

    Positional targets arriving via the env addopts stream (and existing
    targets named by in-scope config addopts or ``-o addopts=...`` values)
    key like explicit targets (X2-8): both spellings plus stat identity,
    with an explicit missing marker for the env stream, so removing an
    external target rekeys instead of serving its warm plan.
    """
    if not targets:
        return None
    try:
        addopts_args = shlex.split(pytest_addopts) if pytest_addopts else []
    except ValueError:
        return None
    try:
        target_files = _iter_target_files(targets)
        flag_files = _iter_config_flag_files([*pytest_args, *addopts_args])
        positional_files = _iter_positional_config_files(pytest_args, addopts_args)
    except OSError:
        return None
    if _uses_pytest_argfile(pytest_args, addopts_args, target_files, flag_files, positional_files):
        return None
    try:
        from pkcs11_check import __version__ as pkg_version

        config_candidates = _manifest_config_candidates(target_files, flag_files, positional_files)
        capability_part = _capability_digest_part(
            pytest_args,
            addopts_args,
            config_candidates,
        )
        if capability_part is None:
            return None
        # X2-8: positional targets in the addopts streams key like explicit
        # targets. The env stream also keys a missing marker; config-file
        # and -o addopts tokens key existing targets only (a selector value
        # there is not a target claim). Unreadable sources already bypassed
        # above via _uses_pytest_argfile, so a None here is only defensive.
        addopts_target_files, missing_parts = _positional_target_parts(
            addopts_args, key_missing=True
        )
        config_tokens: list[str] = []
        for path in config_candidates:
            ini_tokens = _config_addopts_tokens(path)
            if ini_tokens:
                config_tokens.extend(ini_tokens)
        for stream in (pytest_args, addopts_args):
            for value in _override_ini_values(stream):
                override_tokens = _override_value_tokens(value)
                if override_tokens:
                    config_tokens.extend(override_tokens)
        config_target_files, _ = _positional_target_parts(config_tokens, key_missing=False)
        parts = [
            f"fmt={_CACHE_FORMAT}",
            f"py={sys.hexversion}",
            f"pytest={pytest.__version__}",
            f"pkg={pkg_version}",
            # S22: the selector sequence stays ordered (repeats kept): the
            # cached item list carries that order into auto planning, so two
            # orders of the same selectors are distinct cache keys. The file
            # metadata walked below stays canonically sorted: only the
            # requested sequence is order-sensitive.
            f"targets={[str(Path(t)) for t in targets]}",
            f"args={_digest_args(pytest_args)}",
            f"data_dir={data_dir_override or ''}",
            f"addopts={pytest_addopts}",
            capability_part,
        ]
        stats: list[str] = []
        for path in _iter_input_files(data_dir_override):
            stats.append(_input_digest_part(path))
        for path in target_files:
            stats.append(_spelling_digest_part(path))
        for path in flag_files:
            stats.append(f"config:{_spelling_digest_part(path)}")
        for path in positional_files:
            stats.append(f"config:{_spelling_digest_part(path)}")
        for path in addopts_target_files:
            stats.append(_spelling_digest_part(path))
        for path in config_target_files:
            stats.append(_spelling_digest_part(path))
        stats.extend(missing_parts)
        stats.sort()
        parts.extend(stats)
    except OSError:
        return None
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def _read_collection_cache(cache: Path) -> list[CollectedPytestItem] | None:
    try:
        items = load_collection_manifest(cache)
    except (OSError, ValueError):
        return None  # cold, corrupt, or malformed cache -> fresh collection
    mark_used(cache)
    return items


# Rows per encoded batch in the items-only cache writer: a bound on row count,
# not on bytes, and not tuned -- just small enough that neither the projected
# rows nor one encoded batch ever hold the whole list.
_CACHE_BATCH_ROWS = 512


def _cache_items_are_flat(items: list[CollectedPytestItem]) -> bool:
    """Whether *items* match the flat cache schema exactly (batchable).

    The batched writer projects the exact current field set with exact-type
    scalars; anything else -- a subclass, a drifted field, an odd container --
    takes the legacy whole-payload path instead of risking a shape change.
    """
    if type(items) is not list:
        return False
    names = tuple(field.name for field in fields(CollectedPytestItem))
    if names != ("nodeid", "file_path", "markers"):
        return False
    return all(
        type(row) is CollectedPytestItem
        and type(row.nodeid) is str
        and type(row.file_path) is str
        and type(row.markers) is list
        and all(type(marker) is str for marker in row.markers)
        for row in items
    )


def _project_cache_item(value: Any) -> dict[str, Any]:
    """Project one cache row to its flat JSON shape (a json ``default`` hook)."""
    if type(value) is CollectedPytestItem:
        return {
            "nodeid": value.nodeid,
            "file_path": value.file_path,
            "markers": value.markers,
        }
    raise TypeError(f"cannot encode cache item of type {type(value).__name__}")


def _write_collection_cache_whole(cache: Path, items: list[CollectedPytestItem]) -> None:
    """Legacy whole-payload cache write (fallback for non-flat inputs)."""
    payload = json.dumps({"items": [asdict(item) for item in items]})
    try:
        fd, tmp = tempfile.mkstemp(dir=cache.parent, suffix=".tmp")
    except OSError:
        return
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
        os.replace(tmp, cache)
    except OSError:
        Path(tmp).unlink(missing_ok=True)


def _write_collection_cache_batched(cache: Path, items: list[CollectedPytestItem]) -> None:
    """Write the cache in small encoded batches (flat inputs only).

    Emits ordinary encoded batches inside the existing ``{"items": [...]}``
    framing, so the bytes are identical to the whole-payload writer's. The
    temp file is dropped on any failure and the previous value retained.
    """
    try:
        fd, tmp = tempfile.mkstemp(dir=cache.parent, suffix=".tmp")
    except OSError:
        return
    committed = False
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write('{"items": [')
            for start in range(0, len(items), _CACHE_BATCH_ROWS):
                if start:
                    f.write(", ")
                block = json.dumps(
                    items[start : start + _CACHE_BATCH_ROWS],
                    default=_project_cache_item,
                )
                f.write(block[1:-1])
            f.write("]}")
        os.replace(tmp, cache)
        committed = True
    except OSError:
        return
    finally:
        if not committed:
            Path(tmp).unlink(missing_ok=True)


def _write_collection_cache(cache: Path, items: list[CollectedPytestItem]) -> None:
    """Atomically write the cache as compact JSON (mkstemp gives 0o600 files)."""
    if _cache_items_are_flat(items):
        _write_collection_cache_batched(cache, items)
    else:
        _write_collection_cache_whole(cache, items)
    drop_unused(cache.parent)


@dataclass(frozen=True)
class CollectedPytestItem:
    """Collection metadata for one pytest item."""

    nodeid: str
    file_path: str
    markers: list[str]


@dataclass(frozen=True)
class CollectedSkip:
    """A collector (usually a module) skipped during ``--collect-only``."""

    nodeid: str
    reason: str


@dataclass(frozen=True)
class CollectionCompletion:
    """Reconciled completion signal for one collection pass.

    ``completed`` holds iff the modifyitems hook ran, the finish hook
    ran, the exit code is a clean-collection code (0, or 5 for
    proved-zero), no collect report failed, and
    raw == pre == final + deselected. ``count`` is the final
    (post-deselection) set the manifest carries, None when unprovable.
    The remaining fields are the raw signals, kept as refusal evidence.
    """

    completed: bool
    count: int | None
    exit_code: int
    raw: int
    pre: int | None
    final: int | None
    deselected: int
    collect_failed: bool


def save_collection_manifest(
    path: Path,
    items: list[CollectedPytestItem],
    skips: Sequence[CollectedSkip] = (),
    *,
    completion: CollectionCompletion | None = None,
) -> None:
    """Persist collected pytest item metadata as JSON.

    ``completion`` carries the reconciled completion signal; omitted
    (legacy shape) when None. The helper always passes it; the
    items-only cache never does (the authoritative count path
    bypasses the cache, so it never reads a signal-less entry).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "items": [asdict(item) for item in items],
        "collection_skips": [asdict(skip) for skip in skips],
    }
    if completion is not None:
        payload["completion"] = asdict(completion)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_collection_completed(path: Path) -> CollectionCompletion | None:
    """Load the completion signal from a manifest, None when predating it.

    Strict about a PRESENT signal (malformed completion fails loudly);
    a missing key means a legacy signal-less entry (items-only cache
    or an older helper), which the authoritative count path never
    reads -- it bypasses the cache and the current helper always
    writes the signal.
    """
    return _parse_collection_completed(json.loads(path.read_text(encoding="utf-8")), path)


def _parse_collection_completed(raw: object, path: Path) -> CollectionCompletion | None:
    if not isinstance(raw, dict):
        raise ValueError(f"invalid collection manifest: {path}")
    signal = raw.get("completion")
    if signal is None:
        return None
    if not isinstance(signal, dict):
        raise ValueError(f"invalid completion signal in manifest: {path}")
    try:
        return CollectionCompletion(
            completed=_signal_bool(signal, "completed", path),
            count=_signal_optional_int(signal, "count", path),
            exit_code=_signal_int(signal, "exit_code", path),
            raw=_signal_int(signal, "raw", path),
            pre=_signal_optional_int(signal, "pre", path),
            final=_signal_optional_int(signal, "final", path),
            deselected=_signal_int(signal, "deselected", path),
            collect_failed=_signal_bool(signal, "collect_failed", path),
        )
    except KeyError as exc:
        raise ValueError(f"invalid completion signal in manifest: {path}") from exc


def _signal_bool(signal: dict[str, Any], key: str, path: Path) -> bool:
    value = signal[key]
    if not isinstance(value, bool):
        raise ValueError(f"invalid completion signal in manifest: {path}")
    return value


def _signal_int(signal: dict[str, Any], key: str, path: Path) -> int:
    value = signal[key]
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"invalid completion signal in manifest: {path}")
    return value


def _signal_optional_int(signal: dict[str, Any], key: str, path: Path) -> int | None:
    value = signal[key]
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"invalid completion signal in manifest: {path}")
    return value


def load_collection_manifest(path: Path) -> list[CollectedPytestItem]:
    """Load collected pytest item metadata from JSON.

    Strict (F-016): any malformed entry raises ValueError. For the cache that
    reads as a miss and triggers fresh collection; for fresh helper output it
    fails collection visibly. Unknown extra keys stay tolerated for
    forward compatibility.
    """
    items, _ = load_collection_manifest_with_skips(path)
    return items


def load_collection_manifest_with_skips(
    path: Path,
) -> tuple[list[CollectedPytestItem], list[CollectedSkip]]:
    """Load collected items plus collection-skip records from JSON.

    Items stay strict (F-016); skips are advisory and fail just as
    loudly when malformed, but a missing ``collection_skips`` key (old
    manifests and cache entries) simply means no skips.
    """
    return _parse_collection_rows(json.loads(path.read_text(encoding="utf-8")), path)


def _parse_collection_rows(
    raw: object, path: Path
) -> tuple[list[CollectedPytestItem], list[CollectedSkip]]:
    raw_items = raw.get("items", raw) if isinstance(raw, dict) else raw
    if not isinstance(raw_items, list):
        msg = f"invalid collection manifest: {path}"
        raise ValueError(msg)
    items: list[CollectedPytestItem] = []
    for index, item in enumerate(raw_items):
        if not isinstance(item, dict):
            raise ValueError(
                f"invalid collection manifest entry #{index} in {path}: "
                f"expected an object, got {type(item).__name__}"
            )
        nodeid = item.get("nodeid")
        file_path = item.get("file_path")
        markers = item.get("markers", [])
        if not isinstance(nodeid, str):
            raise ValueError(
                f"invalid collection manifest entry #{index} in {path}: "
                f"nodeid must be a string, got {type(nodeid).__name__}"
            )
        if not isinstance(file_path, str):
            raise ValueError(
                f"invalid collection manifest entry #{index} in {path}: "
                f"file_path must be a string, got {type(file_path).__name__}"
            )
        if not isinstance(markers, list):
            raise ValueError(
                f"invalid collection manifest entry #{index} in {path}: "
                f"markers must be a list, got {type(markers).__name__}"
            )
        for marker in markers:
            if not isinstance(marker, str):
                raise ValueError(
                    f"invalid collection manifest entry #{index} in {path}: "
                    f"marker must be a string, got {type(marker).__name__}"
                )
        items.append(
            CollectedPytestItem(
                nodeid=nodeid,
                file_path=file_path,
                markers=list(markers),
            )
        )
    skips: list[CollectedSkip] = []
    if isinstance(raw, dict) and "collection_skips" in raw:
        raw_skips = raw["collection_skips"]
        if not isinstance(raw_skips, list):
            msg = f"invalid collection manifest skips in {path}"
            raise ValueError(msg)
        for index, skip in enumerate(raw_skips):
            if not isinstance(skip, dict):
                raise ValueError(
                    f"invalid collection manifest skip #{index} in {path}: "
                    f"expected an object, got {type(skip).__name__}"
                )
            skip_nodeid = skip.get("nodeid")
            reason = skip.get("reason")
            if not isinstance(skip_nodeid, str):
                raise ValueError(
                    f"invalid collection manifest skip #{index} in {path}: "
                    f"nodeid must be a string, got {type(skip_nodeid).__name__}"
                )
            if not isinstance(reason, str):
                raise ValueError(
                    f"invalid collection manifest skip #{index} in {path}: "
                    f"reason must be a string, got {type(reason).__name__}"
                )
            skips.append(CollectedSkip(nodeid=skip_nodeid, reason=reason))
    return items, skips


def collect_pytest_item_metadata(
    targets: list[str],
    pytest_args: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | str | None = None,
) -> list[CollectedPytestItem]:
    """Collect pytest item metadata in a fresh subprocess.

    Backed by a content-addressed cache (see module docstring): on a digest hit
    the ~13-18s --collect-only pass is skipped. Set
    PKCS11_CHECK_NO_COLLECTION_CACHE=1 to bypass it entirely.
    """
    items, _ = collect_pytest_items_with_skips(targets, pytest_args, env=env, cwd=cwd)
    return items


def _refuse_ambiguous_items(items: list[CollectedPytestItem]) -> None:
    """Refuse items sharing one node-id (or head) across distinct files.

    The metadata channel carries proven owners, so unlike the listing
    path no target comparison is needed: the same node-id from two
    resolved files is ambiguous by itself, and so is the same file
    HEAD from two files (the report owner index keys by head — keying
    full ids only would slip different-selector pairs to a
    post-execution publication crash). Repeats from one file pass
    through untouched. Node-ids normalize before keying (parity with
    the listing path).
    """
    # A full-id collision implies a head collision, so the per-id index is only
    # needed once some head is about to acquire a second file. Until then only
    # the head index is kept (healthy space scales with distinct files, not
    # selectors); the complete earlier prefix is reconstructed from its
    # singleton head sets before the second file is inserted. Every path is
    # still resolved exactly once, in order, so a late I/O error surfaces and
    # an exact collision still outranks a head-only one.
    heads: dict[str, set[str]] = {}
    owners: dict[str, set[str]] | None = None
    resolved_paths: dict[str, str] = {}
    for index, item in enumerate(items):
        nodeid = normalize_nodeid(item.nodeid)
        if (resolved := resolved_paths.get(item.file_path, "")) == "":
            resolved = resolved_paths[item.file_path] = str(Path(item.file_path).resolve())
        files = heads.setdefault(nodeid.partition("::")[0], set())
        if owners is None and files and resolved not in files:
            owners = {}
            for prior_index in range(index):
                prior_id = normalize_nodeid(items[prior_index].nodeid)
                owners.setdefault(prior_id, set()).update(heads[prior_id.partition("::")[0]])
        files.add(resolved)
        if owners is not None:
            owners.setdefault(nodeid, set()).add(resolved)
    if owners is None:
        return
    collisions = sorted(nodeid for nodeid, files in owners.items() if len(files) > 1)
    if collisions:
        # Joined (not a list repr): repr would double Windows
        # backslashes (tier-1 N1, same class as the nodeids sites).
        detail = "; ".join(
            f"{nodeid} owned by {', '.join(sorted(owners[nodeid])[:3])}"
            for nodeid in collisions[:5]
        )
        raise AmbiguousCollectionError(
            f"collected {len(items)} row(s) sharing {len(collisions)} node-id(s) "
            f"across distinct files ({detail}); "
            "one id cannot name tests from two files"
        )
    head_collisions = sorted(head for head, files in heads.items() if len(files) > 1)
    if head_collisions:
        # Joined (not a list repr): repr would double Windows
        # backslashes (tier-1 N1, same class as the nodeids sites).
        detail = "; ".join(
            f"{head} owned by {', '.join(sorted(heads[head])[:3])}" for head in head_collisions[:5]
        )
        raise AmbiguousCollectionError(
            f"collected {len(items)} row(s) under {len(head_collisions)} shared "
            f"file head(s) across distinct files ({detail}); "
            "one head cannot name tests from two files"
        )


def collect_pytest_items_with_skips(
    targets: list[str],
    pytest_args: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | str | None = None,
) -> tuple[list[CollectedPytestItem], list[CollectedSkip]]:
    """Collect pytest item metadata plus collection-skip records.

    Same cache contract as :func:`collect_pytest_item_metadata`; a cache
    hit carries no skips (only non-empty collections are cached, and
    skips only matter when nothing was collected). ``cwd`` pins the
    helper child's working directory (for relative targets) and bypasses
    the cache: the child resolves relative targets against it, which the
    parent-side digest cannot see, so sharing an entry across cwds would
    serve one tree's ids for another.
    """
    effective_env = env if env is not None else os.environ
    cache_enabled = effective_env.get("PKCS11_CHECK_NO_COLLECTION_CACHE") not in {"1", "true"}
    # F2: the digest walks data dirs resolved from the parent environment when the
    # effective env carries no PKCS11_CHECK_DATA_DIR. An explicit env that drops a
    # parent override would hash tree A while the child collects tree B -- bypass
    # the cache rather than serve a manifest collected from another tree.
    drops_data_override = (
        env is not None
        and not effective_env.get("PKCS11_CHECK_DATA_DIR")
        and bool(os.environ.get("PKCS11_CHECK_DATA_DIR"))
    )
    # R2b/R3b: same class for the home-derived fallback root. Path.home()
    # honors HOME (POSIX) / USERPROFILE, else HOMEDRIVE+HOMEPATH (Windows), so
    # an explicit env that changes or drops any of these inputs walks a
    # different tree than the parent digest hashed. An explicit
    # PKCS11_CHECK_DATA_DIR fixes the identity and keeps the cache.
    shifts_home_root = (
        env is not None
        and not effective_env.get("PKCS11_CHECK_DATA_DIR")
        and any(
            effective_env.get(var) != os.environ.get(var)
            for var in ("HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH")
        )
    )
    # A supplied cwd bypasses the cache: the collecting child resolves
    # relative targets against it, outside the parent-side digest's view
    # (same target, two cwds, one entry would serve stale first-tree ids).
    cache_usable = (
        cache_enabled and not drops_data_override and not shifts_home_root and cwd is None
    )
    cache_dir = _collection_cache_dir() if cache_usable else None
    digest = (
        _collection_inputs_digest(
            targets,
            pytest_args,
            effective_env.get("PKCS11_CHECK_DATA_DIR"),
            effective_env.get("PYTEST_ADDOPTS", ""),
        )
        if cache_dir is not None
        else None
    )
    cache_path = cache_dir / f"{digest}.json" if (cache_dir is not None and digest) else None
    if cache_path is not None:
        cached = _read_collection_cache(cache_path)
        if cached is not None:
            _refuse_ambiguous_items(cached)
            return cached, []

    items, skips, _completion = _run_collection_helper(targets, pytest_args, env, cwd)
    _refuse_ambiguous_items(items)
    if cache_path is not None and items:
        # S31: the child may have collected a different snapshot than the
        # digest hashed (inputs swapped mid-collection). Publish only when
        # the inputs still digest to the cache key; a mismatch, or an
        # unusable revalidation (None / malformed manifest), skips caching
        # while the collected items stay truthful for this caller.
        try:
            revalidated = _collection_inputs_digest(
                targets,
                pytest_args,
                effective_env.get("PKCS11_CHECK_DATA_DIR"),
                effective_env.get("PYTEST_ADDOPTS", ""),
            )
        except ValueError:
            revalidated = None
        if revalidated == digest:
            _write_collection_cache(cache_path, items)
    return items, skips


def _synthetic_incomplete_completion(exit_code: int) -> CollectionCompletion:
    """Fail-closed signal when the manifest carries no completion evidence."""
    return CollectionCompletion(
        completed=False,
        count=None,
        exit_code=exit_code,
        raw=0,
        pre=None,
        final=None,
        deselected=0,
        collect_failed=False,
    )


def _run_collection_helper(
    targets: list[str],
    pytest_args: list[str],
    env: dict[str, str] | None,
    cwd: Path | str | None,
) -> tuple[list[CollectedPytestItem], list[CollectedSkip], CollectionCompletion]:
    """Run the collection helper child and load its manifest + signal.

    Shared by the cached planning path (which ignores the signal) and
    the authoritative count path (which refuses on unprovable). A
    missing manifest, or one predating the signal, yields a synthetic
    incomplete completion: items without proof are unprovable.
    """
    input_fd, input_raw_path = tempfile.mkstemp(
        prefix="pkcs11-check-collect-input-",
        suffix=".json",
    )
    output_fd, output_raw_path = tempfile.mkstemp(
        prefix="pkcs11-check-collect-output-",
        suffix=".json",
    )
    input_path = Path(input_raw_path)
    output_path = Path(output_raw_path)
    os.close(input_fd)
    os.close(output_fd)

    try:
        input_path.write_text(
            json.dumps({"targets": targets, "pytest_args": pytest_args}, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        cmd = [
            sys.executable,
            "-m",
            "pkcs11_check.core.collection",
            "--input",
            str(input_path),
            "--output",
            str(output_path),
        ]
        # Output goes to files: a process that the module leaves behind would
        # keep a pipe open, and this wait has no time limit.
        with child_output() as files:
            completed = subprocess.run(
                cmd,
                check=False,
                stdout=files.stdout,
                stderr=files.stderr,
                text=True,
                encoding="utf-8",
                # F18: a stray provider byte must not lose the collection result.
                errors="replace",
                env=dict(env if env is not None else os.environ),
                cwd=cwd,
            )
            stdout, stderr = files.decoded((completed.stdout, completed.stderr))

        if completed.returncode not in {0, 5}:
            raise ValueError(
                collection_failure_message(
                    returncode=completed.returncode,
                    stdout=stdout,
                    stderr=stderr,
                    targets=targets,
                    pytest_args=pytest_args,
                )
            )

        if not output_path.exists():
            return [], [], _synthetic_incomplete_completion(completed.returncode)

        # Keep the rows and their completion signal on the same decoded
        # output. A second parse would read and decode the entire roster
        # again, just to retrieve the small completion object.
        raw = json.loads(output_path.read_text(encoding="utf-8"))
        items, skips = _parse_collection_rows(raw, output_path)
        signal = _parse_collection_completed(raw, output_path)
        if signal is None:
            signal = _synthetic_incomplete_completion(completed.returncode)
        return items, skips, signal
    finally:
        input_path.unlink(missing_ok=True)
        output_path.unlink(missing_ok=True)


def collect_pytest_items_authoritative(
    targets: list[str],
    pytest_args: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | str | None = None,
) -> tuple[list[CollectedPytestItem], list[CollectedSkip], CollectionCompletion]:
    """Fresh structured collection with the completion signal (count path).

    ALWAYS bypasses the cache (determinism over speed): cached entries
    drop skips and predate the completion signal, so no cached entry
    can serve an authoritative count. Callers refuse on unprovable.
    """
    child_env = dict(env if env is not None else os.environ)
    child_env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
    return _run_collection_helper(targets, pytest_args, child_env, cwd)


def _ignore_hookcall(hook_name: str, hook_impls: Any, kwargs: Any) -> None:
    """No-op before-tracer (monitoring requires both callbacks)."""


def _stamp_report(collector: object, report: object) -> None:
    """Stamp a report with (collector path, is-session) (R24-1/R30-1).

    The kind travels with the path: session skips resolve to a conftest
    longrepr when one names the raising hook, and to the session path
    otherwise; file/dir stamps resolve to their own path.
    """
    collector_path = getattr(collector, "path", None)
    if collector_path is None:
        return
    mark = (str(collector_path), isinstance(collector, pytest.Session))
    report._p11c_nodeid = mark  # type: ignore[attr-defined]


def _stamp_make_collect_report(result: Any, hook_name: str, hook_impls: Any, kwargs: Any) -> None:
    """Stamp a made collect report via hook-call monitoring (R24-1/R27-1).

    Monitoring observes the FINAL result -- whatever wrappers ran, in
    whatever order or priority, including replacements. It registers at
    collection entry (see below), which also survives startup tracing
    teardown. Only make_collect_report calls are stamped; the stamp
    rides the report object into pytest_collectreport. Complements the
    tryfirst wrapper below, which stamps the same way.
    """
    if hook_name != "pytest_make_collect_report":
        return
    report = result.get_result()
    if report is None:
        return
    _stamp_report(kwargs.get("collector"), report)


def _is_path_tuple(longrepr: object) -> TypeGuard[tuple[str, Any, Any]]:
    """Whether a skip longrepr names a raising file (module-shaped)."""
    return (
        isinstance(longrepr, tuple)
        and len(longrepr) == 3
        and isinstance(longrepr[0], str)
        and bool(longrepr[0])
    )


def _names_conftest(longrepr: object) -> TypeGuard[tuple[str, Any, Any]]:
    """Whether a skip longrepr names a conftest (hook-raised session skip)."""
    return _is_path_tuple(longrepr) and Path(longrepr[0]).name == "conftest.py"


def _skip_path_from_longrepr(longrepr: object) -> str:
    """Resolve an empty skip nodeid to the raising file, else "".

    A target outside rootpath gets nodeid "" by pytest design
    (cross-drive on Windows); the report then carries nothing else
    (fspath/location derive from the nodeid too). But a module-level
    skip's longrepr is (path, lineno, message) naming the file that
    raised it -- usually the skipped module itself. Validated is-file:
    anything else stays empty rather than misattributing. (Pairing via
    pytest_make_collect_report cannot work: that hook never fires for
    File collectors -- verified -- and start/report pairing breaks when
    exact-node selection prunes intermediate reports.)
    """
    try:
        if not _is_path_tuple(longrepr):
            return ""
        candidate = Path(longrepr[0])
        return str(candidate) if candidate.is_file() else ""
    except (OSError, ValueError):
        return ""


class _CollectionPlugin:
    """Collect marker metadata for each pytest item, plus collection skips."""

    def __init__(self) -> None:
        self.items: list[CollectedPytestItem] = []
        self.skips: list[CollectedSkip] = []
        self._skip_keys: set[tuple[str, str]] = set()
        self._file_starts: list[str] = []
        self._deselected_files: set[str] = set()
        self._pending: list[tuple[tuple[str, bool] | None, int, object]] = []
        # Completion reconciliation (slice 3b): raw report-sum, tryfirst
        # pre-count, deselected count, finish count. COMPLETE iff
        # modifyitems-observed and finish-observed and rc in {0,5} and
        # raw == pre == final + deselected.
        self._raw_items = 0
        self._pre_items: int | None = None
        self._modifyitems_observed = False
        self._deselected_count = 0
        self._final_items: int | None = None
        self._finish_observed = False
        self._collect_failed = False

    def pytest_collectstart(self, collector: pytest.Collector) -> None:
        try:
            is_file = Path(collector.path).is_file()
        except (OSError, ValueError):
            is_file = False
        if is_file:
            self._file_starts.append(str(collector.path))

    def pytest_deselected(self, items: list[pytest.Item]) -> None:
        self._deselected_count += len(items)
        for item in items:
            item_path = getattr(item, "path", None)
            if item_path is not None:
                self._deselected_files.add(os.path.normcase(str(item_path)))

    @pytest.hookimpl(tryfirst=True)
    def pytest_collection_modifyitems(
        self,
        session: pytest.Session,
        config: pytest.Config,
        items: list[pytest.Item],
    ) -> None:
        """Observe the pre-modifyitems item count (pure observer).

        tryfirst precedes every normal-priority hook regardless of
        registration order, so this sees the raw item list unless an
        earlier-tryfirst hook already mutated it -- and that shows as
        a raw/pre split against the report sum. Never mutates, never
        returns non-None (short-circuiting would corrupt collection).
        """
        self._modifyitems_observed = True
        self._pre_items = len(items)

    @pytest.hookimpl(wrapper=True)
    def pytest_collection(self, session: pytest.Session) -> Generator[Any, Any, Any]:
        # Register monitoring at collection entry (not configure): a
        # startup plugin that enables tracing in pytest_configure and
        # stops it in pytest_sessionstart would otherwise remove it
        # before the first make call (R31-1). Collection runs after all
        # startup hooks regardless of their relative order.
        session.config.pluginmanager.add_hookcall_monitoring(
            _ignore_hookcall, _stamp_make_collect_report
        )
        return (yield)

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_make_collect_report(
        self, collector: pytest.Collector
    ) -> Generator[None, pytest.CollectReport, pytest.CollectReport]:
        """Stamp made reports (survives monitoring removal) (R30-1)."""
        report = yield
        _stamp_report(collector, report)
        return report

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        # Raw item sum: collectreport fires during collection, strictly
        # before pytest_collection_modifyitems, so no modifyitems hook
        # (any priority) can alter this count. Each Item appears in
        # exactly one parent report's result; pytest dedupes argv itself.
        for node in getattr(report, "result", None) or []:
            if isinstance(node, pytest.Item):
                self._raw_items += 1
        if report.outcome == "failed":
            self._collect_failed = True
        if report.outcome != "skipped":
            return
        nodeid = str(report.nodeid)
        if nodeid:
            self._record_skip(nodeid, report.longrepr)
        else:
            # Empty nodeids (cross-rootpath targets) resolve at finish,
            # when the final item set disambiguates them (R23-1).
            marked = getattr(report, "_p11c_nodeid", None)
            if not (isinstance(marked, tuple) and len(marked) == 2):
                marked = None
            self._pending.append((marked, len(self._file_starts), report.longrepr))

    def _record_skip(self, nodeid: str, longrepr: object) -> None:
        if isinstance(longrepr, tuple):
            reason = str(longrepr[-1])
        else:
            reason = str(longrepr)
        if reason.startswith("Skipped:"):
            reason = reason[len("Skipped:") :].strip()
        key = (nodeid, reason)
        if key in self._skip_keys:
            return
        self._skip_keys.add(key)
        self.skips.append(CollectedSkip(nodeid=nodeid, reason=reason))

    def _resolve_pending(self) -> None:
        """Attribute deferred empty-nodeid skips (called at finish).

        Reports alone cannot tell two same-helper skips apart (R22-3);
        eager pairing misattributes once exact-node selection prunes an
        intermediate passed report (R20-4/R23-1), because items may arrive
        after the skip. With the FINAL item set the pairing is exact: each
        pending skip belongs to the nearest preceding file start with no
        collected or deselected items (a skipped file is always barren;
        anything completed is a stale top). Unmatched skips fall through
        to the longrepr path.
        """
        completed = {os.path.normcase(item.file_path) for item in self.items}
        completed |= self._deselected_files
        consumed: set[int] = set()
        for marked, seen_count, longrepr in self._pending:
            if marked is not None:
                mark_path, mark_is_session = marked
                if mark_is_session and _names_conftest(longrepr):
                    self._record_skip(str(Path(longrepr[0])), longrepr)
                else:
                    self._record_skip(mark_path, longrepr)
                continue
            paired = ""
            # Pair only module-shaped skips (tuple longrepr naming the
            # raising file): string longreprs are session-ish and must
            # never absorb a file start, whatever the hook order (R28-1).
            # A tuple naming a conftest is a hook-raised session skip, not
            # a module skip: it skips pairing but still falls through to
            # the longrepr path, which names the raising conftest
            # truthfully (R29-1). (A -p plugin hook raising with a tuple
            # is indistinguishable from a helper-raise via public APIs --
            # accepted residual; real plugins never do this.)
            # Completed files are excluded from pairing AND fallback alike:
            # a file that yielded items cannot have skipped.
            if _is_path_tuple(longrepr):
                if not _names_conftest(longrepr):
                    for index in range(min(seen_count, len(self._file_starts)) - 1, -1, -1):
                        if index in consumed:
                            continue
                        if os.path.normcase(self._file_starts[index]) in completed:
                            continue
                        paired = self._file_starts[index]
                        consumed.add(index)
                        break
                if not paired:
                    candidate = _skip_path_from_longrepr(longrepr)
                    if candidate and os.path.normcase(candidate) not in completed:
                        paired = candidate
            self._record_skip(paired, longrepr)
        self._pending.clear()

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        self._finish_observed = True
        self._final_items = len(session.items)
        for item in session.items:
            item_path = getattr(item, "path", None)
            if item_path is None:
                file_path = Path(item.nodeid.split("::", 1)[0]).resolve()
            else:
                file_path = Path(item_path).resolve()
            markers = sorted({marker.name for marker in item.iter_markers()})
            if "independent_vector" in markers:
                from pkcs11_check.core.vector_dispatch import INVALID_VECTOR, valid_vector_item

                if not valid_vector_item(item, item_nodeid(item)):
                    markers.append(INVALID_VECTOR)
            if "split_vectors" in markers:
                from pkcs11_check.core.vector_dispatch import split_token

                markers.append(split_token(item, item_nodeid(item)))
            self.items.append(
                CollectedPytestItem(
                    nodeid=item_nodeid(item),
                    file_path=str(file_path),
                    markers=markers,
                )
            )
        self._resolve_pending()

    def collection_completeness(self, exit_code: int) -> CollectionCompletion:
        """Reconcile the observed signals into a completion signal.

        Complete iff modifyitems ran, finish ran, the exit code is a
        clean-collection code (0, or 5 for proved-zero), no collect
        report failed, and raw == pre == final + deselected. The count
        is the final (post-deselection) set the manifest carries; an
        unprovable collection yields count None and the caller must
        refuse.
        """
        complete = (
            self._modifyitems_observed
            and self._finish_observed
            and exit_code in (0, 5)
            and not self._collect_failed
            and self._pre_items is not None
            and self._final_items is not None
            and self._raw_items == self._pre_items
            and self._pre_items == self._final_items + self._deselected_count
        )
        return CollectionCompletion(
            completed=complete,
            count=self._final_items if complete else None,
            exit_code=exit_code,
            raw=self._raw_items,
            pre=self._pre_items,
            final=self._final_items,
            deselected=self._deselected_count,
            collect_failed=self._collect_failed,
        )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Write pytest collection metadata")
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    return parser.parse_args()


def main() -> None:
    """CLI entry point for the helper subprocess."""
    args = _parse_args()
    raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
    targets = [str(target) for target in raw.get("targets", [])]
    pytest_args = [str(arg) for arg in raw.get("pytest_args", [])]
    plugin = _CollectionPlugin()
    exit_code = pytest.main(
        [
            *(literal_pytest_target(target) for target in targets),
            *pytest_args,
            "--collect-only",
            "-qq",
            "--no-header",
        ],
        plugins=[plugin],
    )
    completion = plugin.collection_completeness(int(exit_code))
    save_collection_manifest(Path(args.output), plugin.items, plugin.skips, completion=completion)
    raise SystemExit(int(exit_code))


if __name__ == "__main__":
    main()
