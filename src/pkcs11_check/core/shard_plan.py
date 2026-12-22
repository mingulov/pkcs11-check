"""Immutable shard-plan bundle: schema, canonical bytes, strict verifier.

A shard plan is the reproducibility artifact that bound execution (CI4) and
strict merge (CI5) consume. The bundle is content-addressed:

- ``plan.json`` carries the semantic payload; ``plan_id`` is the SHA-256 of
  its canonical JSON (every referenced sidecar bound by explicit
  ``{path, count, sha256}`` refs), so identical content yields the identical
  plan id across checkout and installed roots.
- ``transport.json`` binds the exact bytes of every other bundle file plus
  the semantic ``plan_id``; ``transport_id`` (computed externally, never
  embedded) changes when only display/raw bytes change. Receipts bind both
  ids; cross-transport receipts are never silently mixed.
- ``eligible.jsonl`` / ``selected.jsonl`` / ``admitted.jsonl`` are the exact
  rosters; selected-but-excluded nodes and reasons live in ``plan.json``.
- ``shards/NNNN.json`` hold each shard's exact portable node roster.
- ``evidence/planner-preflight.json`` retains the raw preflight receipt
  verbatim (transport-bound, never part of the semantic id).

Loading is strict: fixed file set, no-follow opens, regular files with link
count one, bounded sizes, pre/post identity comparison, duplicate-key and
non-finite rejection, and full relation revalidation. A plan is an
integrity artifact, not a signature: nothing here authenticates a producer.
"""

from __future__ import annotations

import codecs
import hashlib
import io
import json
import math
import os
import re
import stat
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal, Self

from pkcs11_check.core.preflight import (
    CapabilityCatalogEntryV1,
    CapabilityIdentityV1,
    observed_mechanism_flags,
)
from pkcs11_check.core.sharding import place_planned_files
from pkcs11_check.core.worker_observations import ClientModuleObservation, WorkerObservationError

SCHEMA = 1
VECTOR_SCHEMA = 2
INDEPENDENT_SCHEMA = 3
PLANNER_REVISION = 1
EXIT_POLICY = "pkcs11-check-v1"
RESOURCE_POLICY_MODE = "exclusive_provider_instance_per_shard"
INDEPENDENT_RESOURCE_POLICY_MODE = "exclusive_target_per_worker"
_LOCAL_TARGET_KIND: Final = "local-target-binding"
_OBSERVATION_TARGET_KIND: Final = "planner-uri-observation-only"
_PORTABLE_SYMBOL = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", re.ASCII)

PLAN_FILE = "plan.json"
TRANSPORT_FILE = "transport.json"
ELIGIBLE_FILE = "eligible.jsonl"
SELECTED_FILE = "selected.jsonl"
ADMITTED_FILE = "admitted.jsonl"
SHARD_DIR = "shards"
PREFLIGHT_REL = "evidence/planner-preflight.json"

MAX_PLAN_BYTES = 64 * 1024 * 1024
MAX_TRANSPORT_BYTES = 16 * 1024 * 1024
MAX_ROSTER_BYTES = 256 * 1024 * 1024
MAX_SHARD_BYTES = 64 * 1024 * 1024
MAX_PREFLIGHT_BYTES = 16 * 1024 * 1024
MAX_ROSTER_LINES = 4_000_000
MAX_ROSTER_LINE_BYTES = 1024 * 1024
MAX_BUNDLE_ENTRIES = 100_000
MAX_BUNDLE_DEPTH = 16

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class ShardPlanError(ValueError):
    """A shard-plan bundle (or plan input) failed validation."""


def _canonical_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (UnicodeEncodeError, ValueError) as exc:
        raise ShardPlanError(f"value is not canonically encodable: {exc}") from exc


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _finite_cost(value: Any, label: str) -> float:
    """Numeric cost as float; bool/str/huge-int/non-finite all refused."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ShardPlanError(f"{label} must be numeric: {value!r}")
    try:
        result = float(value)
    except OverflowError as exc:
        raise ShardPlanError(f"{label} out of range: {value!r}") from exc
    if not math.isfinite(result):
        raise ShardPlanError(f"{label} must be finite: {value!r}")
    return result


def _require_int(value: Any, label: str) -> int:
    """Exact-int check: bool/float stand-ins (True == 1) are refused."""
    if type(value) is not int:
        raise ShardPlanError(f"{label} must be an integer: {value!r}")
    return value


def _require_sha256(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ShardPlanError(f"{label} must be a sha256 hex digest: {value!r}")
    return value


def _strict_parse_json(raw: bytes | str, label: str) -> Any:
    """Parse JSON refusing duplicate keys and non-finite constants."""

    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, item in pairs:
            if key in out:
                raise ShardPlanError(f"{label}: duplicate JSON key {key!r}")
            out[key] = item
        return out

    def no_constants(name: str) -> Any:
        raise ShardPlanError(f"{label}: non-finite value {name} refused")

    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    except UnicodeDecodeError as exc:
        raise ShardPlanError(f"{label}: not valid UTF-8: {exc}") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=no_duplicates,
            parse_constant=no_constants,
        )
    except ShardPlanError:
        raise
    except RecursionError as exc:
        raise ShardPlanError(f"{label}: JSON nested too deeply") from exc
    except json.JSONDecodeError as exc:
        raise ShardPlanError(f"{label}: invalid JSON: {exc}") from exc
    _require_finite(parsed, label)
    return parsed


def _require_finite(value: Any, label: str) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise ShardPlanError(f"{label}: non-finite numeric value refused")
    if isinstance(value, dict):
        for item in value.values():
            _require_finite(item, label)
    elif isinstance(value, list):
        for item in value:
            _require_finite(item, label)


# --- strict bundle reader ---------------------------------------------------
# POSIX: descriptor-relative no-follow opens. Windows: handle-based opens
# with reparse-point and link-count checks (FILE_FLAG_OPEN_REPARSE_POINT).
# Both refuse symlinks/junctions, hardlinks, non-regular files, oversize
# files, and any identity change between the pre/post checks.


def _validate_rel_path(rel: str, label: str) -> tuple[str, ...]:
    if not isinstance(rel, str) or not rel:
        raise ShardPlanError(f"{label}: empty bundle path")
    if "\\" in rel or "\x00" in rel or rel.startswith("/") or _DRIVE_RE.match(rel):
        raise ShardPlanError(f"{label}: bundle path must be relative posix: {rel!r}")
    parts = tuple(rel.split("/"))
    if any(part in ("", ".", "..") for part in parts):
        raise ShardPlanError(f"{label}: bundle path traversal refused: {rel!r}")
    return parts


def _stat_identity(result: os.stat_result) -> tuple[int, ...]:
    return (
        result.st_dev,
        result.st_ino,
        result.st_nlink,
        result.st_size,
        result.st_mtime_ns,
        result.st_ctime_ns,
    )


def _posix_dir_flags() -> int:
    # Fail closed where no-follow protection is unavailable (spec01:64).
    # O_NONBLOCK: a FIFO/special file must fail the S_ISREG check in the
    # reader below, never block forever in open().
    if not hasattr(os, "O_NOFOLLOW"):
        raise ShardPlanError("strict reader unavailable: O_NOFOLLOW missing")
    return os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)


def _open_bundle_root_posix(root: Path) -> int:
    """Open the bundle root once; enumeration and reads anchor to this fd."""
    try:
        return os.open(root, _posix_dir_flags() | getattr(os, "O_DIRECTORY", 0))
    except OSError as exc:
        raise ShardPlanError(f"bundle root unreadable: {exc}") from exc


def _read_bundle_file_posix(root_fd: int, rel: str, max_bytes: int) -> bytes:
    parts = _validate_rel_path(rel, rel)
    flags = _posix_dir_flags()
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            try:
                next_fd = os.open(part, flags | getattr(os, "O_DIRECTORY", 0), dir_fd=fd)
            except OSError as exc:
                raise ShardPlanError(f"{rel}: cannot open directory {part!r}: {exc}") from exc
            os.close(fd)
            fd = next_fd
        try:
            file_fd = os.open(parts[-1], flags, dir_fd=fd)
        except OSError as exc:
            raise ShardPlanError(f"{rel}: cannot open file: {exc}") from exc
        try:
            try:
                before = os.fstat(file_fd)
            except OSError as exc:
                raise ShardPlanError(f"{rel}: cannot stat file: {exc}") from exc
            if not stat.S_ISREG(before.st_mode):
                raise ShardPlanError(f"{rel}: not a regular file")
            if before.st_nlink != 1:
                raise ShardPlanError(f"{rel}: linked file (nlink={before.st_nlink}) refused")
            if before.st_size > max_bytes:
                raise ShardPlanError(f"{rel}: size {before.st_size} exceeds bound {max_bytes}")
            chunks: list[bytes] = []
            total = 0
            try:
                while True:
                    chunk = os.read(file_fd, 1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ShardPlanError(f"{rel}: size exceeds bound {max_bytes}")
                    chunks.append(chunk)
                after = os.fstat(file_fd)
            except OSError as exc:
                raise ShardPlanError(f"{rel}: cannot read file: {exc}") from exc
            if _stat_identity(before) != _stat_identity(after):
                raise ShardPlanError(f"{rel}: file changed during read")
            return b"".join(chunks)
        finally:
            os.close(file_fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class _WindowsFileState:
    """Handle-metadata snapshot used for Windows identity comparison."""

    attributes: int
    number_of_links: int
    size: int
    identity: tuple[Any, ...]


def _windows_file_state(kernel32: Any, handle: int, rel: str) -> _WindowsFileState:
    """Snapshot one open handle (attributes/links/size/identity incl. ChangeTime).

    Fail-closed: if the extended info calls are unavailable the strict
    reader refuses rather than degrading to a weaker identity.
    """
    import ctypes
    from ctypes import wintypes

    class FileInformation(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    class FileBasicInfo(ctypes.Structure):
        # FILE_BASIC_INFO: four LARGE_INTEGER times + attributes (40 bytes
        # padded on x64). FILETIME pairs would undersize the buffer.
        _fields_ = [
            ("creationTime", ctypes.c_int64),
            ("lastAccessTime", ctypes.c_int64),
            ("lastWriteTime", ctypes.c_int64),
            ("changeTime", ctypes.c_int64),
            ("fileAttributes", wintypes.DWORD),
        ]

    class FileIdInfo(ctypes.Structure):
        _fields_ = [
            ("volumeSerialNumber", ctypes.c_ulonglong),
            ("fileId", ctypes.c_ubyte * 16),
        ]

    get_info = kernel32.GetFileInformationByHandle
    get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(FileInformation)]
    get_info.restype = wintypes.BOOL
    get_info_ex = kernel32.GetFileInformationByHandleEx
    get_info_ex.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    get_info_ex.restype = wintypes.BOOL

    info = FileInformation()
    if not get_info(handle, ctypes.byref(info)):
        raise ShardPlanError(f"{rel}: GetFileInformationByHandle failed: {_win_error()}")
    basic = FileBasicInfo()
    if not get_info_ex(handle, 0, ctypes.byref(basic), ctypes.sizeof(basic)):
        raise ShardPlanError(
            f"{rel}: GetFileInformationByHandleEx(FileBasicInfo) failed: {_win_error()}"
        )
    file_id = FileIdInfo()
    # FileIdInfo class is 18 (0x12); class 2 is FileNameInfo.
    if not get_info_ex(handle, 18, ctypes.byref(file_id), ctypes.sizeof(file_id)):
        raise ShardPlanError(
            f"{rel}: GetFileInformationByHandleEx(FileIdInfo) failed: {_win_error()}"
        )
    identity: tuple[Any, ...] = (
        file_id.volumeSerialNumber,
        bytes(file_id.fileId),
        info.nNumberOfLinks,
        info.nFileSizeHigh,
        info.nFileSizeLow,
        basic.changeTime,
        info.ftLastWriteTime.dwHighDateTime,
        info.ftLastWriteTime.dwLowDateTime,
    )
    return _WindowsFileState(
        attributes=int(info.dwFileAttributes),
        number_of_links=int(info.nNumberOfLinks),
        size=(int(info.nFileSizeHigh) << 32) | int(info.nFileSizeLow),
        identity=identity,
    )


def _read_bundle_file_windows(root: Path, rel: str, max_bytes: int) -> bytes:
    import ctypes
    from ctypes import wintypes

    parts = _validate_rel_path(rel, rel)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]

    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    read_file = kernel32.ReadFile
    read_file.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    read_file.restype = wintypes.BOOL
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL

    invalid_handle = ctypes.c_void_p(-1).value
    reparse_flag = 0x00000400
    directory_flag = 0x00000010
    backup_semantics = 0x02000000
    open_reparse = 0x00200000

    def open_part(path: Path, *, want_directory: bool) -> int:
        access = 0x80000000  # GENERIC_READ
        flags = open_reparse
        if want_directory:
            flags |= backup_semantics
        handle = create_file(
            str(path),
            access,
            0,
            None,
            3,
            flags,
            None,  # OPEN_EXISTING, no sharing
        )
        if handle == invalid_handle or not handle:
            raise ShardPlanError(f"{rel}: cannot open {path.name!r}: {_win_error()}")
        return int(handle)

    def check_directory(path: Path, label: str) -> None:
        dir_handle = open_part(path, want_directory=True)
        try:
            state = _windows_file_state(kernel32, dir_handle, rel)
        finally:
            close_handle(dir_handle)
        if state.attributes & reparse_flag:
            raise ShardPlanError(f"{rel}: linked directory {label!r} refused")
        if not (state.attributes & directory_flag):
            raise ShardPlanError(f"{rel}: {label!r} is not a directory")

    # Path-based opens cannot be descriptor-relative on Windows, so every
    # component (bundle root included) is handle-checked before the file
    # open and again after it; a swap in between is still caught by the
    # transport digest over the bytes actually read.
    def check_components() -> None:
        check_directory(root, ".")
        current = root
        for part in parts[:-1]:
            current = current / part
            check_directory(current, part)

    check_components()
    handle = open_part(root.joinpath(*parts), want_directory=False)
    try:
        before = _windows_file_state(kernel32, handle, rel)
        if before.attributes & reparse_flag:
            raise ShardPlanError(f"{rel}: linked (reparse) file refused")
        if before.attributes & directory_flag:
            raise ShardPlanError(f"{rel}: not a regular file")
        if before.number_of_links != 1:
            raise ShardPlanError(f"{rel}: linked file (links={before.number_of_links}) refused")
        if before.size > max_bytes:
            raise ShardPlanError(f"{rel}: size {before.size} exceeds bound {max_bytes}")
        check_components()
        chunks: list[bytes] = []
        total = 0
        buffer = ctypes.create_string_buffer(1024 * 1024)
        while True:
            wanted = wintypes.DWORD(0)
            if not read_file(handle, buffer, 1024 * 1024, ctypes.byref(wanted), None):
                raise ShardPlanError(f"{rel}: ReadFile failed: {_win_error()}")
            if wanted.value == 0:
                break
            total += wanted.value
            if total > max_bytes:
                raise ShardPlanError(f"{rel}: size exceeds bound {max_bytes}")
            chunks.append(buffer.raw[: wanted.value])
        after = _windows_file_state(kernel32, handle, rel)
        if before.identity != after.identity:
            raise ShardPlanError(f"{rel}: file changed during read")
        return b"".join(chunks)
    finally:
        close_handle(handle)


def _win_error() -> str:
    import ctypes

    return f"errno={ctypes.get_last_error()}"  # type: ignore[attr-defined]


def _read_bundle_file(root: Path, rel: str, max_bytes: int, *, root_fd: int | None = None) -> bytes:
    if os.name == "nt":
        return _read_bundle_file_windows(root, rel, max_bytes)
    if root_fd is None:
        root_fd = _open_bundle_root_posix(root)
        try:
            return _read_bundle_file_posix(root_fd, rel, max_bytes)
        finally:
            os.close(root_fd)
    return _read_bundle_file_posix(root_fd, rel, max_bytes)


def _list_bundle_files(root: Path, *, root_fd: int | None = None) -> set[str]:
    """All bundle-relative file AND directory paths, without following links.

    POSIX enumerates from the same verified root descriptor the reads
    anchor to (descriptor-relative opens, budget enforced while iterating,
    never materialising a whole directory). Windows enumerates by path;
    its per-component handle checks plus transport digests backstop the
    residual pathname race (documented in the adapter).
    """
    found: set[str] = set()
    if os.name != "nt" and root_fd is not None:
        flags = _posix_dir_flags() | getattr(os, "O_DIRECTORY", 0)

        def walk_fd(dir_fd: int, prefix: str, depth: int) -> None:
            if depth > MAX_BUNDLE_DEPTH:
                raise ShardPlanError(f"bundle depth exceeds bound {MAX_BUNDLE_DEPTH}")
            try:
                with os.scandir(dir_fd) as entries:
                    for entry in entries:
                        rel = f"{prefix}{entry.name}"
                        found.add(rel)
                        if len(found) > MAX_BUNDLE_ENTRIES:
                            raise ShardPlanError(
                                f"bundle entry count exceeds bound {MAX_BUNDLE_ENTRIES}"
                            )
                        try:
                            sub_fd = os.open(entry.name, flags, dir_fd=dir_fd)
                        except NotADirectoryError:
                            continue
                        except OSError:
                            continue
                        try:
                            walk_fd(sub_fd, rel + "/", depth + 1)
                        finally:
                            os.close(sub_fd)
            except ShardPlanError:
                raise
            except OSError as exc:
                raise ShardPlanError(f"bundle listing failed: {exc}") from exc

        walk_fd(root_fd, "", 0)
        return found

    def walk(directory: Path, prefix: str, depth: int) -> None:
        if depth > MAX_BUNDLE_DEPTH:
            raise ShardPlanError(f"bundle depth exceeds bound {MAX_BUNDLE_DEPTH}")
        try:
            entries = os.scandir(directory)
        except OSError as exc:
            raise ShardPlanError(f"bundle listing failed: {exc}") from exc
        with entries:
            for entry in entries:
                rel = f"{prefix}{entry.name}"
                found.add(rel)
                if len(found) > MAX_BUNDLE_ENTRIES:
                    raise ShardPlanError(f"bundle entry count exceeds bound {MAX_BUNDLE_ENTRIES}")
                if entry.is_dir(follow_symlinks=False) and not entry.is_symlink():
                    walk(Path(entry.path), rel + "/", depth + 1)

    walk(root, "", 0)
    return found


# --- typed plan content -----------------------------------------------------


@dataclass(frozen=True)
class SelectionIdentity:
    """Normalised selectors bound into plan identity (no divergent parser)."""

    match: str | None
    marker: str | None
    category: str | None
    skip_slow: bool
    only_slow: bool
    disabled_baseline_sha256: str | None
    isolation: str
    isolation_policy_sha256: str
    destructive: bool
    ckr_strict: bool

    def __post_init__(self) -> None:
        for field_name in ("match", "marker", "category", "disabled_baseline_sha256"):
            value = getattr(self, field_name)
            if value is not None and not isinstance(value, str):
                raise ShardPlanError(f"selection.{field_name} must be string|null")
        for field_name in ("skip_slow", "only_slow", "destructive", "ckr_strict"):
            if not isinstance(getattr(self, field_name), bool):
                raise ShardPlanError(f"selection.{field_name} must be boolean")
        if not isinstance(self.isolation, str) or not self.isolation:
            raise ShardPlanError("selection.isolation must be a non-empty string")
        _require_sha256(self.isolation_policy_sha256, "selection.isolation_policy")
        if self.disabled_baseline_sha256 is not None:
            _require_sha256(self.disabled_baseline_sha256, "disabled baseline")

    def to_dict(self) -> dict[str, Any]:
        return {
            "match": self.match,
            "marker": self.marker,
            "category": self.category,
            "skip_slow": self.skip_slow,
            "only_slow": self.only_slow,
            "disabled_baseline_sha256": self.disabled_baseline_sha256,
            "isolation": self.isolation,
            "isolation_policy_sha256": self.isolation_policy_sha256,
            "destructive": self.destructive,
            "ckr_strict": self.ckr_strict,
        }


@dataclass(frozen=True)
class DurationHistory:
    """Duration-history compatibility decision (placement only, never admission)."""

    status: str  # "absent" | "accepted" | "ignored"
    receipt_sha256: str | None
    ignored_reason: str | None

    def __post_init__(self) -> None:
        if self.status not in ("absent", "accepted", "ignored"):
            raise ShardPlanError(f"unknown duration history status: {self.status!r}")
        if self.status == "absent":
            if self.receipt_sha256 is not None or self.ignored_reason is not None:
                raise ShardPlanError("absent duration history carries no receipt/reason")
        elif self.status == "accepted":
            _require_sha256(self.receipt_sha256, "duration history receipt")
            if self.ignored_reason is not None:
                raise ShardPlanError("accepted duration history carries no ignored reason")
        else:
            _require_sha256(self.receipt_sha256, "duration history receipt")
            if not isinstance(self.ignored_reason, str) or not self.ignored_reason:
                raise ShardPlanError("ignored duration history requires a reason")

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "receipt_sha256": self.receipt_sha256,
            "ignored_reason": self.ignored_reason,
        }


@dataclass(frozen=True)
class ShardAssignment:
    """One expected shard: exact portable roster + affinity files."""

    shard_id: int
    files: tuple[str, ...]
    nodeids: tuple[str, ...]
    node_digest: str
    estimated_cost: float


@dataclass(frozen=True)
class TargetPolicy:
    """Portable logical intent, never a worker's raw ID, URI, or local configuration."""

    slot_index: int | None = None
    # An external opaque commitment, not a bare digest of a private or guessable URI.
    intent_sha256: str | None = None
    kind: Literal["local-target-binding", "planner-uri-observation-only"] = _LOCAL_TARGET_KIND

    @property
    def observation_only(self) -> bool:
        return self.kind == _OBSERVATION_TARGET_KIND

    def __post_init__(self) -> None:
        if self.kind not in (_LOCAL_TARGET_KIND, _OBSERVATION_TARGET_KIND):
            raise ShardPlanError("Unknown independent target policy kind")
        if self.observation_only and (
            self.slot_index is not None or self.intent_sha256 is not None
        ):
            raise ShardPlanError("Observation-only planner policy cannot bind a slot or intent")
        if self.slot_index is not None and (
            type(self.slot_index) is not int or self.slot_index < 0
        ):
            raise ShardPlanError("Target policy slot index must be a nonnegative integer")
        if self.slot_index is not None and self.intent_sha256 is not None:
            raise ShardPlanError("Target policy cannot bind both a slot and opaque intent")
        _optional_portable_sha256(self.intent_sha256, "target policy intent")

    def to_dict(self) -> dict[str, str | int | None]:
        return {
            "kind": self.kind,
            "slot_index": self.slot_index,
            "intent_sha256": self.intent_sha256,
        }

    @classmethod
    def from_dict(cls, payload: object) -> Self:
        if not isinstance(payload, dict) or payload.keys() != {
            "kind",
            "slot_index",
            "intent_sha256",
        }:
            raise ShardPlanError("Invalid independent target policy fields")
        return cls(
            slot_index=payload["slot_index"],
            intent_sha256=payload["intent_sha256"],
            kind=payload["kind"],
        )


def _optional_portable_sha256(value: object, label: str) -> str | None:
    if value is not None and (not isinstance(value, str) or not _SHA256_RE.fullmatch(value)):
        raise ShardPlanError(f"Invalid {label} digest")
    return value


@dataclass(frozen=True)
class ShardPlan:
    """A verified plan bundle (semantic content + transport identity)."""

    plan_id: str
    transport_id: str
    selection: SelectionIdentity
    capability_identity: CapabilityIdentityV1
    corpus_receipt_sha256: str
    product_tree_sha256: str
    package_version: str
    module_sha256: str | None
    runtime_equivalence_sha256: str | None
    requested_interface: str
    slot_selector_value: int | None
    duration_history: DurationHistory
    eligible: tuple[str, ...]
    selected: tuple[str, ...]
    admitted: tuple[str, ...]
    exclusions: tuple[tuple[str, str], ...]
    shards: tuple[ShardAssignment, ...]
    vector_files: tuple[str, ...] = ()
    vector_algorithm: str | None = None
    observed_flags: tuple[tuple[int, int], ...] = ()
    schema: int = SCHEMA
    target_policy: TargetPolicy | None = None
    planner_module_observation: ClientModuleObservation | None = None

    @property
    def planner_preflight_kind(self) -> Literal["legacy-original", "portable-flag-observation"]:
        """Distinguish the old raw artifact from the privacy-preserving v3 projection."""
        return (
            "portable-flag-observation" if self.schema == INDEPENDENT_SCHEMA else "legacy-original"
        )


def _portable_planner_preflight(
    raw: bytes,
    capability: CapabilityIdentityV1,
) -> tuple[bytes, tuple[tuple[int, int], ...]]:
    # The source may contain private files, selector information and diagnostics. The
    # plan already seals the capability identity; retain only flags actually observed.
    try:
        evidence = _strict_parse_json(raw, "planner preflight")
    except ShardPlanError:
        raise ShardPlanError("Invalid source for portable planner preflight evidence") from None
    if not isinstance(evidence, dict) or evidence.get("status") != "ok" or evidence.get("error"):
        raise ShardPlanError("Portable planner preflight requires successful source evidence")
    catalog = capability.effective_catalog
    if any(
        not _PORTABLE_SYMBOL.fullmatch(name)
        for name in (
            *capability.advertised_mechanisms,
            *capability.available_functions,
            *(entry.mechanism_name for entry in catalog),
        )
    ):
        raise ShardPlanError("Portable capability evidence has a nonportable symbol")
    if len({e.mechanism_id for e in catalog}) != len(catalog) or len(
        {e.mechanism_name for e in catalog}
    ) != len(catalog):
        raise ShardPlanError("Portable capability evidence has ambiguous mechanism identifiers")
    observed = observed_mechanism_flags(capability, evidence.get("mechanism_info"))
    flags = dict(observed)
    portable = {
        "status": "ok",
        "mechanism_info": {
            entry.mechanism_name: {"flags": flags[entry.mechanism_id]}
            for entry in catalog
            if entry.mechanism_id in flags
        },
    }
    return _canonical_bytes(portable), observed


def _vector_flag_observations(
    files: tuple[str, ...], capability: CapabilityIdentityV1, raw: bytes
) -> tuple[tuple[int, int], ...]:
    if not files:
        return ()
    evidence = _strict_parse_json(raw, "planner preflight")
    if not isinstance(evidence, dict) or evidence.get("status") != "ok" or evidence.get("error"):
        return ()
    return observed_mechanism_flags(capability, evidence.get("mechanism_info"))


def _validate_portable_nodeid(nodeid: Any, label: str) -> str:
    if not isinstance(nodeid, str) or not nodeid:
        raise ShardPlanError(f"{label}: portable node-id must be a non-empty string")
    # Only the path head is a path: backslash/drive/absolute refusals apply
    # there. The tail (test + exact pytest parameter ids) is preserved
    # byte-for-byte and may legitimately contain backslashes.
    head, sep, tail = nodeid.partition("::")
    if "\\" in head or head.startswith("/") or _DRIVE_RE.match(head):
        raise ShardPlanError(f"{label}: not a portable node-id: {nodeid!r}")
    if not sep or not head or not tail:
        raise ShardPlanError(f"{label}: not a portable node-id: {nodeid!r}")
    if any(segment in ("", ".", "..") for segment in head.split("/")):
        raise ShardPlanError(f"{label}: not a portable node-id: {nodeid!r}")
    try:
        nodeid.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ShardPlanError(f"{label}: node-id is not encodable as UTF-8: {nodeid!r}") from exc
    return nodeid


def _sorted_unique(nodeids: Iterable[Any], label: str) -> tuple[str, ...]:
    items = [_validate_portable_nodeid(n, label) for n in nodeids]
    if len(items) != len(set(items)):
        raise ShardPlanError(f"{label}: duplicate node-id in roster")
    return tuple(sorted(items))


_ROSTER_STRING_ENCODER = json.JSONEncoder(ensure_ascii=False)


def _roster_jsonl_line(nodeid: str) -> str:
    # Encode one string value with canonical JSON escaping and fixed framing.
    return '{"nodeid":' + _ROSTER_STRING_ENCODER.encode(nodeid) + "}\n"


def _roster_jsonl_bytes(nodeids: Sequence[str]) -> bytes:
    stream = io.BytesIO()
    write = stream.write
    for nodeid in nodeids:
        write(_roster_jsonl_line(nodeid).encode("utf-8"))
    return stream.getvalue()


def _node_digest(nodeids: Sequence[str]) -> str:
    digest = hashlib.sha256()
    for nodeid in sorted(nodeids):
        digest.update(_roster_jsonl_line(nodeid).encode("utf-8"))
    return digest.hexdigest()


def _validate_relations(
    *,
    eligible: tuple[str, ...],
    selected: tuple[str, ...],
    admitted: tuple[str, ...],
    exclusions: tuple[tuple[str, str], ...],
    groups: Sequence[tuple[str, Sequence[str]]],
    num_shards: int,
    vector_files: tuple[str, ...] = (),
) -> None:
    if not set(admitted) <= set(selected):
        raise ShardPlanError("admitted roster is not a subset of selected roster")
    if not set(selected) <= set(eligible):
        raise ShardPlanError("selected roster is not a subset of eligible roster")
    excluded_ids = [nodeid for nodeid, _reason in exclusions]
    if len(excluded_ids) != len(set(excluded_ids)):
        raise ShardPlanError("duplicate excluded node-id")
    if set(excluded_ids) != set(selected) - set(admitted):
        raise ShardPlanError("excluded roster does not equal selected minus admitted")
    grouped: list[str] = []
    seen_files: set[str] = set()
    for file_path, members in groups:
        _validate_portable_nodeid(f"{file_path}::x", "affinity group")
        if file_path in seen_files:
            raise ShardPlanError(f"duplicate affinity group file: {file_path!r}")
        seen_files.add(file_path)
        members_sorted = _sorted_unique(members, "affinity group")
        if not members_sorted:
            raise ShardPlanError(f"empty affinity group: {file_path!r}")
        for member in members_sorted:
            if member.partition("::")[0] != file_path:
                raise ShardPlanError(
                    f"affinity group {file_path!r} member {member!r} belongs to a different file"
                )
        grouped.extend(members_sorted)
    if sorted(grouped) != list(admitted):
        raise ShardPlanError("affinity groups do not partition the admitted roster exactly")
    if not admitted:
        raise ShardPlanError("admitted roster is empty; nothing to plan")
    if type(num_shards) is not int:
        raise ShardPlanError(f"shard count must be an integer: {num_shards!r}")
    if num_shards < 1:
        raise ShardPlanError(f"shard count must be >= 1: {num_shards}")
    if not vector_files and num_shards > len(groups):
        raise ShardPlanError(
            f"shard count {num_shards} exceeds nonempty affinity groups "
            f"{len(groups)}; planned mode does not create empty shards"
        )


def _sidecar_ref(path: str, count: int, blob: bytes) -> dict[str, Any]:
    return {"path": path, "count": count, "sha256": _sha256_hex(blob)}


def _shard_rel(shard_id: int) -> str:
    return f"{SHARD_DIR}/{shard_id:04d}.json"


def _vector_partition(
    groups: Mapping[str, Sequence[str]],
    files: tuple[str, ...],
    num_shards: int,
    algorithm: str | None,
) -> tuple[tuple[str, ...], ...]:
    from pkcs11_check.core.vector_partition import partition_cases

    try:
        return partition_cases(groups, files, num_shards, algorithm=algorithm)
    except ValueError as exc:
        raise ShardPlanError(f"invalid vector partition: {exc}") from exc


def build_shard_plan(
    out_dir: Path,
    *,
    eligible: Iterable[str],
    selected: Iterable[str],
    admitted: Iterable[str],
    exclusions: Mapping[str, str],
    affinity_groups: Sequence[tuple[str, Sequence[str]]],
    num_shards: int,
    selection: SelectionIdentity,
    capability_identity: CapabilityIdentityV1,
    corpus_receipt_sha256: str,
    product_tree_sha256: str,
    package_version: str,
    module_sha256: str | None,
    runtime_equivalence_sha256: str | None,
    requested_interface: str,
    slot_selector_value: int | None,
    duration_history: DurationHistory,
    planner_preflight_raw: bytes,
    estimated_costs: Mapping[str, float] | None = None,
    guard_single_owner: bool = False,
    vector_files: tuple[str, ...] = (),
    vector_algorithm: str | None = None,
    schema: int | None = None,
    target_policy: TargetPolicy | None = None,
    planner_module_observation: ClientModuleObservation | None = None,
) -> ShardPlan:
    """Validate inputs and materialize a complete plan bundle at ``out_dir``.

    Writes via a staging sibling + rename; validation failures write
    nothing. ``out_dir`` must not exist. The CLI can guard against a single
    owner of all unpriced ordinary files. Explicit vector declarations
    select schema 2 with count-based placement. Explicit schema 3 supports
    either partition and independent run-local targets. All reject empty shards.
    """
    if schema is not None and (
        type(schema) is not int or schema not in (SCHEMA, VECTOR_SCHEMA, INDEPENDENT_SCHEMA)
    ):
        raise ShardPlanError("Unsupported plan schema")
    independent = schema == INDEPENDENT_SCHEMA
    if independent:
        if (
            type(target_policy) is not TargetPolicy
            or type(planner_module_observation) is not ClientModuleObservation
        ):
            raise ShardPlanError(
                "Independent plan requires target policy and planner module observation"
            )
        if module_sha256 is not None or slot_selector_value is not None:
            raise ShardPlanError("Independent plan cannot also supply legacy module or slot fields")
        _optional_portable_sha256(runtime_equivalence_sha256, "runtime equivalence")
    else:
        if target_policy is not None or planner_module_observation is not None:
            raise ShardPlanError("Independent target evidence requires explicit schema 3")
        _require_sha256(runtime_equivalence_sha256, "runtime equivalence")
        _require_sha256(module_sha256, "module")
    _require_sha256(corpus_receipt_sha256, "corpus receipt")
    _require_sha256(product_tree_sha256, "product tree")
    if not isinstance(package_version, str) or not package_version:
        raise ShardPlanError("package_version must be a non-empty string")
    if not isinstance(requested_interface, str) or not requested_interface:
        raise ShardPlanError("requested_interface must be a non-empty string")
    if not independent and (
        not isinstance(slot_selector_value, int)
        or isinstance(slot_selector_value, bool)
        or slot_selector_value < 0
    ):
        raise ShardPlanError("slot_selector_value must be a non-negative int")
    if estimated_costs is not None:
        for file_path, cost in estimated_costs.items():
            _finite_cost(cost, f"estimated cost for {file_path!r}")
    if type(capability_identity.schema) is not int or capability_identity.schema != 1:
        raise ShardPlanError(
            f"unsupported capability identity schema: {capability_identity.schema!r}"
        )
    if any(entry.has_error for entry in capability_identity.effective_catalog):
        raise ShardPlanError(
            "capability identity carries per-mechanism probe errors; "
            "planned admission refused (error observation retained in evidence)"
        )
    eligible_t = _sorted_unique(eligible, "eligible roster")
    selected_t = _sorted_unique(selected, "selected roster")
    admitted_t = _sorted_unique(admitted, "admitted roster")
    exclusions_t = tuple(
        sorted(
            (
                _validate_portable_nodeid(nodeid, "excluded roster"),
                reason,
            )
            for nodeid, reason in exclusions.items()
        )
    )
    if any(not isinstance(reason, str) or not reason for _n, reason in exclusions_t):
        raise ShardPlanError("exclusion reasons must be non-empty strings")
    groups = tuple(
        (file_path, _sorted_unique(members, "affinity group"))
        for file_path, members in affinity_groups
    )
    _validate_relations(
        eligible=eligible_t,
        selected=selected_t,
        admitted=admitted_t,
        exclusions=exclusions_t,
        groups=groups,
        num_shards=num_shards,
        vector_files=vector_files,
    )
    if len(planner_preflight_raw) > MAX_PREFLIGHT_BYTES:
        raise ShardPlanError("planner preflight evidence exceeds size bound")

    if independent:
        planner_preflight_raw, observed_flags = _portable_planner_preflight(
            planner_preflight_raw, capability_identity
        )
    else:
        observed_flags = _vector_flag_observations(
            vector_files, capability_identity, planner_preflight_raw
        )
    members_by_file = dict(groups)
    assignments: list[ShardAssignment] = []
    shard_blobs: dict[str, bytes] = {}
    if type(vector_files) is not tuple:
        raise ShardPlanError("vector file declarations must be a tuple")
    if vector_files and vector_algorithm is None:
        from pkcs11_check.core.vector_partition import default_vector_algorithm

        vector_algorithm = default_vector_algorithm(vector_files)
    if not vector_files and vector_algorithm is not None:
        raise ShardPlanError("a vector layout requires admitted vector files")
    default_schema = VECTOR_SCHEMA if vector_files else SCHEMA
    if schema is None:
        schema = default_schema
    elif not independent and schema != default_schema:
        raise ShardPlanError("Legacy plan schema does not match the partition")
    work: list[tuple[tuple[str, ...], tuple[str, ...], float]] = []
    if vector_files:
        if estimated_costs is not None or duration_history.status == "accepted":
            raise ShardPlanError("file durations cannot be used for a vector partition")
        for nodes in _vector_partition(members_by_file, vector_files, num_shards, vector_algorithm):
            heads = tuple(sorted({n.partition("::")[0] for n in nodes}))
            work.append((heads, nodes, float(len(nodes))))
    else:
        placement, weights, _ = place_planned_files(
            members_by_file,
            num_shards,
            duration_by_unit=estimated_costs,
            guard_single_owner=guard_single_owner and duration_history.status != "accepted",
        )
        for group in placement:
            nodes = tuple(sorted(n for f in group for n in members_by_file[f]))
            try:
                cost = math.fsum(weights[f] for f in sorted(group))
            except OverflowError as exc:
                raise ShardPlanError("estimated cost overflow in shard") from exc
            work.append((tuple(sorted(group)), nodes, cost))
    for shard_id, (group_files, nodeids, cost) in enumerate(work):
        assignment = ShardAssignment(
            shard_id=shard_id,
            files=tuple(sorted(group_files)),
            nodeids=nodeids,
            node_digest=_node_digest(nodeids),
            estimated_cost=float(cost),
        )
        assignments.append(assignment)
        shard_blobs[_shard_rel(shard_id)] = _canonical_bytes(
            {
                "shard_id": shard_id,
                "files": list(assignment.files),
                "nodeids": list(nodeids),
                "node_digest": assignment.node_digest,
                "estimated_cost": assignment.estimated_cost,
            }
        )

    # Reuse the canonical bytes for references and publication. Adjacent
    # rosters often agree when no filters or exclusions are active.
    eligible_blob = _roster_jsonl_bytes(eligible_t)
    selected_blob = eligible_blob if selected_t == eligible_t else _roster_jsonl_bytes(selected_t)
    admitted_blob = selected_blob if admitted_t == selected_t else _roster_jsonl_bytes(admitted_t)
    roster_refs = {
        "eligible": _sidecar_ref(ELIGIBLE_FILE, len(eligible_t), eligible_blob),
        "selected": _sidecar_ref(SELECTED_FILE, len(selected_t), selected_blob),
        "admitted": _sidecar_ref(ADMITTED_FILE, len(admitted_t), admitted_blob),
    }
    semantic: dict[str, Any] = {
        "schema": schema,
        "product": {
            "logical_tree_sha256": product_tree_sha256,
            "package_version": package_version,
            "planner_revision": PLANNER_REVISION,
        },
        "corpus": {"receipt_sha256": corpus_receipt_sha256, "required": True},
        "capabilities": capability_identity.to_dict(),
        "selection": selection.to_dict(),
        "execution_policy": {
            "exit_policy": EXIT_POLICY,
            "requested_interface": requested_interface,
            "slot_selector": {
                "kind": "token-present-index",
                "value": slot_selector_value,
            },
        },
        "roster": {
            **roster_refs,
            "excluded": [{"nodeid": nodeid, "reason": reason} for nodeid, reason in exclusions_t],
        },
        "assignment": {
            "shards": [
                {
                    "shard_id": a.shard_id,
                    "file": _shard_rel(a.shard_id),
                    "node_count": len(a.nodeids),
                    "node_digest": a.node_digest,
                    "estimated_cost": a.estimated_cost,
                }
                for a in assignments
            ]
        },
        "history": duration_history.to_dict(),
        "resource_policy": {
            "mode": RESOURCE_POLICY_MODE,
            "within_shard": "serial",
        },
        "module_sha256": module_sha256,
        "runtime_equivalence_sha256": runtime_equivalence_sha256,
    }
    if independent:
        assert target_policy is not None and planner_module_observation is not None
        semantic["execution_policy"]["slot_selector"] = target_policy.to_dict()
        semantic["resource_policy"] = {
            "mode": INDEPENDENT_RESOURCE_POLICY_MODE,
            "within_shard": "independent-workers",
        }
        del semantic["module_sha256"]
        semantic["planner_module_observation"] = planner_module_observation.to_dict()
        module_sha256 = planner_module_observation.sha256
        slot_selector_value = target_policy.slot_index
    if vector_files:
        semantic["assignment"]["partition"] = {
            "algorithm": vector_algorithm,
            "cost": "case-count",
            "files": list(vector_files),
        }
    # Every semantic sidecar enters the plan id by digest ref.
    for rel_path, blob in shard_blobs.items():
        index = int(rel_path.split("/")[-1].split(".")[0])
        semantic["assignment"]["shards"][index]["sha256"] = _sha256_hex(blob)
    plan_id = _sha256_hex(_canonical_bytes(semantic))
    semantic["plan_id"] = plan_id
    plan_blob = _canonical_bytes(semantic)

    files: dict[str, bytes] = {
        PLAN_FILE: plan_blob,
        ELIGIBLE_FILE: eligible_blob,
        SELECTED_FILE: selected_blob,
        ADMITTED_FILE: admitted_blob,
        PREFLIGHT_REL: planner_preflight_raw,
        **shard_blobs,
    }
    transport = {
        "schema": schema,
        "plan_id": plan_id,
        "files": [
            {
                "path": path,
                "size": len(files[path]),
                "sha256": _sha256_hex(files[path]),
            }
            for path in sorted(files)
        ],
    }
    transport_blob = _canonical_bytes(transport)
    transport_id = _sha256_hex(transport_blob)

    # The builder must never publish a bundle its own reader refuses:
    # enforce every reader bound before writing anything.
    # Relations above prove admitted <= selected <= eligible as sets of
    # unique IDs. Every serialized row is identical in each roster that
    # contains it, so both reader bounds follow from the eligible bytes.
    if len(eligible_t) > MAX_ROSTER_LINES:
        raise ShardPlanError(f"roster line count exceeds bound {MAX_ROSTER_LINES}")
    start = 0
    while start < len(eligible_blob):
        end = eligible_blob.index(b"\n", start)
        if end - start > MAX_ROSTER_LINE_BYTES:
            raise ShardPlanError(f"serialized node-id exceeds line bound {MAX_ROSTER_LINE_BYTES}")
        start = end + 1
    # Reader inventory counts files + transport.json + the shards/ and
    # evidence/ directories; count the same here.
    if len(files) + 1 + 2 > MAX_BUNDLE_ENTRIES:
        raise ShardPlanError(f"bundle entry count exceeds bound {MAX_BUNDLE_ENTRIES}")
    _bounds = {
        PLAN_FILE: MAX_PLAN_BYTES,
        ELIGIBLE_FILE: MAX_ROSTER_BYTES,
        SELECTED_FILE: MAX_ROSTER_BYTES,
        ADMITTED_FILE: MAX_ROSTER_BYTES,
        PREFLIGHT_REL: MAX_PREFLIGHT_BYTES,
    }
    for rel, blob in files.items():
        bound = _bounds.get(rel, MAX_SHARD_BYTES)
        if len(blob) > bound:
            raise ShardPlanError(f"{rel}: size {len(blob)} exceeds bound {bound}")
    if len(transport_blob) > MAX_TRANSPORT_BYTES:
        raise ShardPlanError(f"{TRANSPORT_FILE}: size exceeds bound")

    if out_dir.exists():
        raise ShardPlanError(f"plan output already exists: {out_dir}")
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{out_dir.name}.staging-", dir=out_dir.parent))
    try:
        for rel, blob in files.items():
            target = staging / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob)
        (staging / TRANSPORT_FILE).write_bytes(transport_blob)
        # mkdtemp makes 0700; a published bundle should be normally readable.
        staging.chmod(0o755)
        if out_dir.exists():
            raise ShardPlanError(f"plan output already exists: {out_dir}")
        os.replace(staging, out_dir)
    except BaseException:
        import shutil

        shutil.rmtree(staging, ignore_errors=True)
        raise

    return ShardPlan(
        plan_id=plan_id,
        transport_id=transport_id,
        selection=selection,
        capability_identity=capability_identity,
        corpus_receipt_sha256=corpus_receipt_sha256,
        product_tree_sha256=product_tree_sha256,
        package_version=package_version,
        module_sha256=module_sha256,
        runtime_equivalence_sha256=runtime_equivalence_sha256,
        requested_interface=requested_interface,
        slot_selector_value=slot_selector_value,
        duration_history=duration_history,
        eligible=eligible_t,
        selected=selected_t,
        admitted=admitted_t,
        exclusions=exclusions_t,
        shards=tuple(assignments),
        vector_files=vector_files,
        vector_algorithm=vector_algorithm,
        observed_flags=observed_flags,
        schema=schema,
        target_policy=target_policy,
        planner_module_observation=planner_module_observation,
    )


def _require_keys(obj: Any, expected: set[str], label: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ShardPlanError(f"{label}: must be a JSON object")
    keys = set(obj)
    unknown = keys - expected
    if unknown:
        raise ShardPlanError(f"{label}: unknown fields {sorted(unknown)}")
    missing = expected - keys
    if missing:
        raise ShardPlanError(f"{label}: missing fields {sorted(missing)}")
    return obj


def _parse_capability(data: Any) -> CapabilityIdentityV1:
    obj = _require_keys(
        data,
        {
            "schema",
            "resolved_interface_version",
            "effective_catalog",
            "advertised_mechanisms",
            "available_functions",
        },
        "capabilities",
    )
    if _require_int(obj["schema"], "capabilities.schema") != 1:
        raise ShardPlanError(f"unsupported capability schema: {obj['schema']!r}")
    version = obj["resolved_interface_version"]
    if version is not None and not isinstance(version, str):
        raise ShardPlanError("capabilities.resolved_interface_version must be string|null")
    catalog_raw = obj["effective_catalog"]
    if not isinstance(catalog_raw, list):
        raise ShardPlanError("capabilities.effective_catalog must be a list")
    entries: list[CapabilityCatalogEntryV1] = []
    for i, entry in enumerate(catalog_raw):
        eobj = _require_keys(
            entry,
            {
                "mechanism_id",
                "mechanism_name",
                "flags",
                "min_key_size",
                "max_key_size",
                "has_error",
            },
            f"capabilities.effective_catalog[{i}]",
        )
        for field_name in ("mechanism_id", "flags", "min_key_size", "max_key_size"):
            if not isinstance(eobj[field_name], int) or isinstance(eobj[field_name], bool):
                raise ShardPlanError(
                    f"capabilities.effective_catalog[{i}].{field_name} must be int"
                )
        if not isinstance(eobj["mechanism_name"], str) or not isinstance(eobj["has_error"], bool):
            raise ShardPlanError(f"capabilities.effective_catalog[{i}] field types invalid")
        entries.append(
            CapabilityCatalogEntryV1(
                mechanism_id=eobj["mechanism_id"],
                mechanism_name=eobj["mechanism_name"],
                flags=eobj["flags"],
                min_key_size=eobj["min_key_size"],
                max_key_size=eobj["max_key_size"],
                has_error=eobj["has_error"],
            )
        )
    catalog_keys = [(e.mechanism_id, e.mechanism_name) for e in entries]
    if catalog_keys != sorted(catalog_keys) or len(catalog_keys) != len(set(catalog_keys)):
        raise ShardPlanError(
            "capabilities.effective_catalog must be sorted by (id, name) without duplicates"
        )
    for field_name in ("advertised_mechanisms", "available_functions"):
        value = obj[field_name]
        if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
            raise ShardPlanError(f"capabilities.{field_name} must be a list of strings")
        if value != sorted(set(value)):
            raise ShardPlanError(f"capabilities.{field_name} must be sorted without duplicates")
    return CapabilityIdentityV1(
        schema=1,
        resolved_interface_version=version,
        effective_catalog=tuple(entries),
        advertised_mechanisms=tuple(obj["advertised_mechanisms"]),
        available_functions=tuple(obj["available_functions"]),
    )


def _parse_selection(data: Any) -> SelectionIdentity:
    obj = _require_keys(
        data,
        {
            "match",
            "marker",
            "category",
            "skip_slow",
            "only_slow",
            "disabled_baseline_sha256",
            "isolation",
            "isolation_policy_sha256",
            "destructive",
            "ckr_strict",
        },
        "selection",
    )
    for field_name in ("match", "marker", "category", "disabled_baseline_sha256"):
        if obj[field_name] is not None and not isinstance(obj[field_name], str):
            raise ShardPlanError(f"selection.{field_name} must be string|null")
    for field_name in ("skip_slow", "only_slow", "destructive", "ckr_strict"):
        if not isinstance(obj[field_name], bool):
            raise ShardPlanError(f"selection.{field_name} must be boolean")
    if not isinstance(obj["isolation"], str) or not obj["isolation"]:
        raise ShardPlanError("selection.isolation must be a non-empty string")
    _require_sha256(obj["isolation_policy_sha256"], "selection.isolation_policy")
    if obj["disabled_baseline_sha256"] is not None:
        _require_sha256(obj["disabled_baseline_sha256"], "disabled baseline")
    return SelectionIdentity(
        match=obj["match"],
        marker=obj["marker"],
        category=obj["category"],
        skip_slow=obj["skip_slow"],
        only_slow=obj["only_slow"],
        disabled_baseline_sha256=obj["disabled_baseline_sha256"],
        isolation=obj["isolation"],
        isolation_policy_sha256=obj["isolation_policy_sha256"],
        destructive=obj["destructive"],
        ckr_strict=obj["ckr_strict"],
    )


def _parse_roster_jsonl(raw: bytes, label: str) -> tuple[str, ...]:
    # Preserve whole-file UTF-8 error priority without retaining the
    # decoded roster or widening it for a single non-BMP parameter.
    if not raw.isascii():
        decoder = codecs.getincrementaldecoder("utf-8")()
        block = 64 * 1024
        try:
            for start in range(0, len(raw), block):
                decoder.decode(raw[start : start + block])
            decoder.decode(b"", final=True)
        except UnicodeDecodeError as exc:
            raise ShardPlanError(f"{label}: not valid UTF-8") from exc
    if raw and not raw.endswith(b"\n"):
        raise ShardPlanError(f"{label}: canonical JSONL requires a final LF")
    line_count = raw.count(b"\n")
    if line_count > MAX_ROSTER_LINES:
        raise ShardPlanError(f"{label}: line count exceeds bound {MAX_ROSTER_LINES}")
    nodeids: list[str] = []
    ordered = True
    duplicate = False
    start = 0
    for i in range(line_count):
        end = raw.index(b"\n", start)
        if end - start > MAX_ROSTER_LINE_BYTES:
            raise ShardPlanError(f"{label}[{i}]: line exceeds bound {MAX_ROSTER_LINE_BYTES}")
        line = raw[start:end].decode("utf-8")
        start = end + 1
        parsed = _strict_parse_json(line, f"{label}[{i}]")
        obj = _require_keys(parsed, {"nodeid"}, f"{label}[{i}]")
        nodeid = _validate_portable_nodeid(obj["nodeid"], label)
        canonical = json.dumps(
            {"nodeid": nodeid}, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        if line != canonical:
            raise ShardPlanError(f"{label}[{i}]: non-canonical JSONL line")
        # On an ordered roster every duplicate is adjacent. Defer both
        # errors until all records are checked, keeping parse errors first.
        if nodeids:
            if nodeid < nodeids[-1]:
                ordered = False
            elif nodeid == nodeids[-1]:
                duplicate = True
        nodeids.append(nodeid)
    if not ordered:
        raise ShardPlanError(f"{label}: roster not in deterministic sorted order")
    if duplicate:
        raise ShardPlanError(f"{label}: duplicate node-id in roster")
    return tuple(nodeids)


def _parse_sidecar_ref(data: Any, path: str, label: str) -> dict[str, Any]:
    obj = _require_keys(data, {"path", "count", "sha256"}, label)
    if obj["path"] != path:
        raise ShardPlanError(f"{label}.path must be {path!r}: {obj['path']!r}")
    if not isinstance(obj["count"], int) or isinstance(obj["count"], bool) or obj["count"] < 0:
        raise ShardPlanError(f"{label}.count must be a non-negative int")
    _require_sha256(obj["sha256"], f"{label}.sha256")
    return obj


def load_shard_plan(path: Path, *, testcases_root: Path | None = None) -> ShardPlan:
    """Load and fully verify a plan bundle (directory or its plan.json).

    Every referenced sidecar is verified even when the caller will execute
    only one shard. With ``testcases_root``, every affinity file must also
    exist as a regular file inside that root (no symlink escape). On POSIX
    the enumeration and every read anchor to one verified root descriptor
    opened here; on Windows the adapter's per-component handle checks plus
    transport digests backstop its path-based opens.
    """
    root = path.parent if path.is_file() and path.name == PLAN_FILE else path
    if not root.is_dir():
        raise ShardPlanError(f"plan bundle directory not found: {root}")
    if os.name == "nt":
        return _load_shard_plan_verified(root, testcases_root, None)
    root_fd = _open_bundle_root_posix(root)
    try:
        return _load_shard_plan_verified(root, testcases_root, root_fd)
    finally:
        os.close(root_fd)


def _load_shard_plan_verified(
    root: Path, testcases_root: Path | None, root_fd: int | None
) -> ShardPlan:
    transport_raw = _read_bundle_file(root, TRANSPORT_FILE, MAX_TRANSPORT_BYTES, root_fd=root_fd)
    transport_id = _sha256_hex(transport_raw)
    # transport_id is defined over canonical bytes: a reformatted (but
    # semantically equal) transport file is a different transport.
    parsed_transport = _strict_parse_json(transport_raw, TRANSPORT_FILE)
    if _canonical_bytes(parsed_transport) != transport_raw:
        raise ShardPlanError(f"{TRANSPORT_FILE}: not canonical JSON bytes")
    transport = _require_keys(
        parsed_transport,
        {"schema", "plan_id", "files"},
        TRANSPORT_FILE,
    )
    schema = _require_int(transport["schema"], "transport.schema")
    if schema not in (SCHEMA, VECTOR_SCHEMA, INDEPENDENT_SCHEMA):
        raise ShardPlanError(f"unsupported transport schema: {transport['schema']!r}")
    independent = schema == INDEPENDENT_SCHEMA
    transport_plan_id = _require_sha256(transport["plan_id"], "transport plan_id")
    entries_raw = transport["files"]
    if not isinstance(entries_raw, list) or not entries_raw:
        raise ShardPlanError("transport files must be a non-empty list")
    entries: dict[str, dict[str, Any]] = {}
    for i, entry in enumerate(entries_raw):
        eobj = _require_keys(entry, {"path", "size", "sha256"}, f"transport.files[{i}]")
        rel = eobj["path"]
        _validate_rel_path(rel, f"transport.files[{i}]")
        if rel == TRANSPORT_FILE:
            raise ShardPlanError("transport.json must not reference itself")
        if rel in entries:
            raise ShardPlanError(f"transport: duplicate entry {rel!r}")
        if not isinstance(eobj["size"], int) or isinstance(eobj["size"], bool) or eobj["size"] < 0:
            raise ShardPlanError(f"transport.files[{i}].size must be a non-negative int")
        _require_sha256(eobj["sha256"], f"transport.files[{i}].sha256")
        entries[rel] = eobj
    if [e["path"] for e in entries_raw] != sorted(entries):
        raise ShardPlanError("transport files must be sorted by path")

    on_disk = _list_bundle_files(root, root_fd=root_fd)
    expected_on_disk = set(entries) | {TRANSPORT_FILE, SHARD_DIR, "evidence"}
    if on_disk != expected_on_disk:
        raise ShardPlanError(
            f"bundle file set mismatch: missing={sorted(expected_on_disk - on_disk)} "
            f"unexpected={sorted(on_disk - expected_on_disk)}"
        )

    def read(rel: str, max_bytes: int) -> bytes:
        entry = entries.get(rel)
        if entry is None:
            raise ShardPlanError(f"transport missing required file {rel!r}")
        blob = _read_bundle_file(root, rel, max_bytes, root_fd=root_fd)
        if len(blob) != entry["size"]:
            raise ShardPlanError(f"{rel}: transport size mismatch ({len(blob)} != {entry['size']})")
        digest = _sha256_hex(blob)
        if digest != entry["sha256"]:
            raise ShardPlanError(f"{rel}: transport sha256 digest mismatch")
        return blob

    plan_raw = read(PLAN_FILE, MAX_PLAN_BYTES)
    plan_obj = _require_keys(
        _strict_parse_json(plan_raw, PLAN_FILE),
        {
            "schema",
            "plan_id",
            "product",
            "corpus",
            "capabilities",
            "selection",
            "execution_policy",
            "roster",
            "assignment",
            "history",
            "resource_policy",
            "planner_module_observation" if independent else "module_sha256",
            "runtime_equivalence_sha256",
        },
        PLAN_FILE,
    )
    if _require_int(plan_obj["schema"], "plan.schema") != schema:
        raise ShardPlanError(f"unsupported plan schema: {plan_obj['schema']!r}")
    plan_id = _require_sha256(plan_obj["plan_id"], "plan_id")
    if plan_id != transport_plan_id:
        raise ShardPlanError("plan_id disagrees with transport plan_id")
    semantic = {k: v for k, v in plan_obj.items() if k != "plan_id"}
    if _sha256_hex(_canonical_bytes(semantic)) != plan_id:
        raise ShardPlanError("plan_id does not match recomputed semantic payload")

    product = _require_keys(
        plan_obj["product"],
        {"logical_tree_sha256", "package_version", "planner_revision"},
        "product",
    )
    _require_sha256(product["logical_tree_sha256"], "product tree")
    if not isinstance(product["package_version"], str) or not product["package_version"]:
        raise ShardPlanError("product.package_version must be a non-empty string")
    if _require_int(product["planner_revision"], "product.planner_revision") != PLANNER_REVISION:
        raise ShardPlanError(f"unsupported planner revision: {product['planner_revision']!r}")
    corpus = _require_keys(plan_obj["corpus"], {"receipt_sha256", "required"}, "corpus")
    _require_sha256(corpus["receipt_sha256"], "corpus receipt")
    if corpus["required"] is not True:
        raise ShardPlanError("corpus.required must be true for planned admission")
    capability = _parse_capability(plan_obj["capabilities"])
    if any(e.has_error for e in capability.effective_catalog):
        raise ShardPlanError("capability identity carries per-mechanism probe errors")
    selection = _parse_selection(plan_obj["selection"])
    policy = _require_keys(
        plan_obj["execution_policy"],
        {"exit_policy", "requested_interface", "slot_selector"},
        "execution_policy",
    )
    if policy["exit_policy"] != EXIT_POLICY:
        raise ShardPlanError(f"unsupported exit policy: {policy['exit_policy']!r}")
    if not isinstance(policy["requested_interface"], str) or not policy["requested_interface"]:
        raise ShardPlanError("execution_policy.requested_interface must be non-empty string")
    target_policy = None
    slot_selector_value: int | None
    if independent:
        target_policy = TargetPolicy.from_dict(policy["slot_selector"])
        slot_selector_value = target_policy.slot_index
    else:
        slot_selector = _require_keys(
            policy["slot_selector"], {"kind", "value"}, "execution_policy.slot_selector"
        )
        if slot_selector["kind"] != "token-present-index":
            raise ShardPlanError(f"unsupported slot selector kind: {slot_selector['kind']!r}")
        slot_selector_value = _require_int(
            slot_selector["value"], "execution_policy.slot_selector.value"
        )
        if slot_selector_value < 0:
            raise ShardPlanError("execution_policy.slot_selector.value must be >= 0")
    resource_policy = _require_keys(
        plan_obj["resource_policy"], {"mode", "within_shard"}, "resource_policy"
    )
    if independent:
        if resource_policy != {
            "mode": INDEPENDENT_RESOURCE_POLICY_MODE,
            "within_shard": "independent-workers",
        }:
            raise ShardPlanError("Invalid independent resource policy")
    elif resource_policy != {"mode": RESOURCE_POLICY_MODE, "within_shard": "serial"}:
        raise ShardPlanError(f"unsupported resource policy: {resource_policy!r}")
    history_obj = _require_keys(
        plan_obj["history"],
        {"status", "receipt_sha256", "ignored_reason"},
        "history",
    )
    duration_history = DurationHistory(
        status=history_obj["status"],
        receipt_sha256=history_obj["receipt_sha256"],
        ignored_reason=history_obj["ignored_reason"],
    )
    planner_module_observation = None
    module_sha256: str | None
    runtime_sha256: str | None
    if independent:
        try:
            planner_module_observation = ClientModuleObservation.from_dict(
                plan_obj["planner_module_observation"]
            )
        except WorkerObservationError as exc:
            raise ShardPlanError(f"Invalid planner module observation: {exc}") from None
        module_sha256 = planner_module_observation.sha256
        runtime_sha256 = _optional_portable_sha256(
            plan_obj["runtime_equivalence_sha256"], "runtime equivalence"
        )
    else:
        module_sha256 = _require_sha256(plan_obj["module_sha256"], "module")
        runtime_sha256 = _require_sha256(
            plan_obj["runtime_equivalence_sha256"], "runtime equivalence"
        )

    roster = _require_keys(
        plan_obj["roster"],
        {"eligible", "selected", "admitted", "excluded"},
        "roster",
    )
    rosters: dict[str, tuple[str, ...]] = {}
    previous_raw: bytes | None = None
    parsed: tuple[str, ...] | None = None
    for label, rel in (
        ("eligible", ELIGIBLE_FILE),
        ("selected", SELECTED_FILE),
        ("admitted", ADMITTED_FILE),
    ):
        ref = _parse_sidecar_ref(roster[label], rel, f"roster.{label}")
        # Always open and verify this file independently. Only reuse a
        # parsed tuple for byte-identical input within this load.
        raw = read(rel, MAX_ROSTER_BYTES)
        if parsed is None or raw != previous_raw:
            parsed = _parse_roster_jsonl(raw, f"roster.{label}")
        # Keep the latest bytes only. Leaving the first equal sidecar
        # alive would retain two old buffers while reading the third.
        previous_raw = raw
        # The parser proves canonical, sorted JSONL; read verified
        # the digest of exactly those bytes against the transport.
        if len(parsed) != ref["count"] or ref["sha256"] != entries[rel]["sha256"]:
            raise ShardPlanError(f"roster.{label}: sidecar ref digest/count mismatch")
        rosters[label] = parsed
    del previous_raw, raw, parsed

    # Only now allocate a per-load table. Keep any unknown IDs intact
    # for the same relation errors; no item is filtered by this lookup.
    eligible_ids = {n: n for n in rosters["eligible"]}
    selected = rosters["selected"]
    if selected is not rosters["eligible"]:
        rosters["selected"] = tuple(eligible_ids.get(n, n) for n in selected)
    if rosters["admitted"] is selected:
        rosters["admitted"] = rosters["selected"]
    else:
        rosters["admitted"] = tuple(eligible_ids.get(n, n) for n in rosters["admitted"])
    del selected

    excluded_raw = roster["excluded"]
    if not isinstance(excluded_raw, list):
        raise ShardPlanError("roster.excluded must be a list")
    exclusions: list[tuple[str, str]] = []
    for i, item in enumerate(excluded_raw):
        eobj = _require_keys(item, {"nodeid", "reason"}, f"roster.excluded[{i}]")
        nodeid = _validate_portable_nodeid(eobj["nodeid"], "roster.excluded")
        if not isinstance(eobj["reason"], str) or not eobj["reason"]:
            raise ShardPlanError(f"roster.excluded[{i}].reason must be non-empty string")
        exclusions.append((eligible_ids.get(nodeid, nodeid), eobj["reason"]))
    if exclusions != sorted(exclusions):
        raise ShardPlanError("roster.excluded must be sorted by nodeid")

    assignment_obj = plan_obj["assignment"]
    has_vectors = schema == VECTOR_SCHEMA or (
        independent and isinstance(assignment_obj, dict) and "partition" in assignment_obj
    )
    keys = {"shards", "partition"} if has_vectors else {"shards"}
    assignment = _require_keys(assignment_obj, keys, "assignment")
    vector_files: tuple[str, ...] = ()
    vector_algorithm: str | None = None
    if has_vectors:
        from pkcs11_check.core.vector_partition import PARTITIONS

        vector_policy = _require_keys(
            assignment["partition"], {"algorithm", "cost", "files"}, "partition"
        )
        if (
            vector_policy["algorithm"] not in PARTITIONS
            or vector_policy["cost"] != "case-count"
            or not isinstance(vector_policy["files"], list)
            or not vector_policy["files"]
            or duration_history.status == "accepted"
        ):
            raise ShardPlanError("unsupported vector partition policy or file timing history")
        vector_files = tuple(vector_policy["files"])
        vector_algorithm = vector_policy["algorithm"]
    shard_refs = assignment["shards"]
    if not isinstance(shard_refs, list) or not shard_refs:
        raise ShardPlanError("assignment.shards must be a non-empty list")
    assignments: list[ShardAssignment] = []
    groups: list[tuple[str, Sequence[str]]] = []
    for i, ref_raw in enumerate(shard_refs):
        ref = _require_keys(
            ref_raw,
            {"shard_id", "file", "node_count", "node_digest", "estimated_cost", "sha256"},
            f"assignment.shards[{i}]",
        )
        if _require_int(ref["shard_id"], f"assignment.shards[{i}].shard_id") != i:
            raise ShardPlanError(f"assignment.shards[{i}].shard_id must equal {i}")
        _require_int(ref["node_count"], f"assignment.shards[{i}].node_count")
        if ref["file"] != _shard_rel(i):
            raise ShardPlanError(f"assignment.shards[{i}].file must be {_shard_rel(i)!r}")
        _require_sha256(ref["sha256"], f"assignment.shards[{i}].sha256")
        _require_sha256(ref["node_digest"], f"assignment.shards[{i}].node_digest")
        if not isinstance(ref["estimated_cost"], (int, float)) or isinstance(
            ref["estimated_cost"], bool
        ):
            raise ShardPlanError(f"assignment.shards[{i}].estimated_cost must be numeric")
        rel = _shard_rel(i)
        blob = read(rel, MAX_SHARD_BYTES)
        # read() already checked this file's bytes against the transport.
        if entries[rel]["sha256"] != ref["sha256"]:
            raise ShardPlanError(f"shards/{i:04d}.json: assignment sha256 mismatch")
        sobj = _require_keys(
            _strict_parse_json(blob, _shard_rel(i)),
            {"shard_id", "files", "nodeids", "node_digest", "estimated_cost"},
            _shard_rel(i),
        )
        if _require_int(sobj["shard_id"], f"{_shard_rel(i)}.shard_id") != i:
            raise ShardPlanError(f"{_shard_rel(i)}: shard_id mismatch")
        if not isinstance(sobj["estimated_cost"], (int, float)) or isinstance(
            sobj["estimated_cost"], bool
        ):
            raise ShardPlanError(f"{_shard_rel(i)}: estimated_cost must be numeric")
        files = sobj["files"]
        if not isinstance(files, list) or any(not isinstance(f, str) for f in files):
            raise ShardPlanError(f"{_shard_rel(i)}: files must be a list of strings")
        if files != sorted(files) or not files:
            raise ShardPlanError(f"{_shard_rel(i)}: files must be non-empty and sorted")
        if not isinstance(sobj["nodeids"], list):
            raise ShardPlanError(f"{_shard_rel(i)}: nodeids must be a list")
        # A non-string (possibly unhashable) is still rejected by the
        # normal portable-ID validator, with its original diagnostic.
        nodeids = _sorted_unique(
            (eligible_ids.get(n, n) if isinstance(n, str) else n for n in sobj["nodeids"]),
            rel,
        )
        # Declared files must be exactly the roster's file heads: any node
        # outside its declared files (foreign/overlapping/unadmitted) is
        # refused here, never filtered out of the union check below.
        members_by_head: dict[str, list[str]] = {}
        for nodeid in nodeids:
            members_by_head.setdefault(nodeid.partition("::")[0], []).append(nodeid)
        if sorted(members_by_head) != list(files):
            raise ShardPlanError(f"{_shard_rel(i)}: declared files do not match roster file heads")
        if list(sobj["nodeids"]) != list(nodeids):
            raise ShardPlanError(f"{_shard_rel(i)}: nodeids must be sorted")
        digest = _node_digest(nodeids)
        if digest != ref["node_digest"] or digest != sobj["node_digest"]:
            raise ShardPlanError(f"{_shard_rel(i)}: node_digest mismatch")
        if len(nodeids) != ref["node_count"]:
            raise ShardPlanError(f"{_shard_rel(i)}: node_count mismatch")
        shard_cost = _finite_cost(sobj["estimated_cost"], f"{_shard_rel(i)}.estimated_cost")
        ref_cost = _finite_cost(ref["estimated_cost"], f"assignment.shards[{i}].estimated_cost")
        if shard_cost != ref_cost:
            raise ShardPlanError(f"{_shard_rel(i)}: estimated_cost mismatch")
        assignments.append(
            ShardAssignment(
                shard_id=i,
                files=tuple(files),
                nodeids=nodeids,
                node_digest=digest,
                estimated_cost=shard_cost,
            )
        )
        for f in files:
            groups.append((f, tuple(members_by_head[f])))
    del eligible_ids

    # Closed world: transport entries must be exactly the derived set --
    # no extra entries even when matching files exist on disk.
    derived_entries = {
        PLAN_FILE,
        ELIGIBLE_FILE,
        SELECTED_FILE,
        ADMITTED_FILE,
        PREFLIGHT_REL,
    } | {_shard_rel(a.shard_id) for a in assignments}
    if set(entries) != derived_entries:
        raise ShardPlanError(
            f"transport entries do not match the derived bundle set: "
            f"unexpected={sorted(set(entries) - derived_entries)} "
            f"missing={sorted(derived_entries - set(entries))}"
        )

    # A defaulted identity field is not direct evidence of a zero flag
    # mask. Read the bound original bytes before trusting such a claim.
    preflight_raw = read(PREFLIGHT_REL, MAX_PREFLIGHT_BYTES)
    if independent:
        portable_raw, observed_flags = _portable_planner_preflight(preflight_raw, capability)
        if preflight_raw != portable_raw:
            raise ShardPlanError("Planner preflight is not a canonical portable flag observation")
    else:
        observed_flags = _vector_flag_observations(vector_files, capability, preflight_raw)

    if vector_files:
        # Validate against the independently bound parent, not the claimed
        # shard union. A re-sealed exchange of two IDs is not this algorithm.
        parent: dict[str, list[str]] = {}
        for nodeid in rosters["admitted"]:
            parent.setdefault(nodeid.partition("::")[0], []).append(nodeid)
        expected = _vector_partition(parent, vector_files, len(assignments), vector_algorithm)
        for actual, members in zip(assignments, expected, strict=True):
            if actual.nodeids != members or actual.estimated_cost != len(members):
                raise ShardPlanError("assignment disagrees with deterministic vector partition")
        groups = list(parent.items())
    _validate_relations(
        eligible=rosters["eligible"],
        selected=rosters["selected"],
        admitted=rosters["admitted"],
        exclusions=tuple(exclusions),
        groups=groups,
        num_shards=len(assignments),
        vector_files=vector_files,
    )

    if testcases_root is not None:
        resolved_root = testcases_root.resolve()
        for file_path, _members in groups:
            candidate = resolved_root / file_path
            if candidate.is_symlink() or not candidate.is_file():
                raise ShardPlanError(
                    f"affinity file missing/not regular under testcases root: {file_path!r}"
                )
            if not candidate.resolve().is_relative_to(resolved_root):
                raise ShardPlanError(f"affinity file escapes testcases root: {file_path!r}")

    return ShardPlan(
        plan_id=plan_id,
        transport_id=transport_id,
        selection=selection,
        capability_identity=capability,
        corpus_receipt_sha256=corpus["receipt_sha256"],
        product_tree_sha256=product["logical_tree_sha256"],
        package_version=product["package_version"],
        module_sha256=module_sha256,
        runtime_equivalence_sha256=runtime_sha256,
        requested_interface=policy["requested_interface"],
        slot_selector_value=slot_selector_value,
        duration_history=duration_history,
        eligible=rosters["eligible"],
        selected=rosters["selected"],
        admitted=rosters["admitted"],
        exclusions=tuple(exclusions),
        shards=tuple(assignments),
        vector_files=vector_files,
        vector_algorithm=vector_algorithm,
        observed_flags=observed_flags,
        schema=schema,
        target_policy=target_policy,
        planner_module_observation=planner_module_observation,
    )


# --- shard receipts + reconciliation ----------------------------------------


@dataclass(frozen=True)
class ShardReceipt:
    """Identity/count adapter, not the versioned on-disk worker envelope.

    Schema 1 adapts both historical plan schemas. Schema 3 is only for a
    separately verified independent-worker envelope; numeric schema equality
    alone never authorizes or checks observed worker metadata here.
    """

    schema: int
    plan_id: str
    transport_id: str
    shard_id: int
    attempt_id: str
    resource_id: str
    runtime_equivalence_sha256: str | None
    module_sha256: str | None
    state: str  # "started" | "completed" | "incomplete"
    expected_count: int
    expected_digest: str
    outcome_count: int
    unaccounted_count: int
    unaccounted_digest: str | None
    public_exit_class: str  # clean|finding_or_incomplete|harness_or_config|module_unloadable
    worker_exit_code: int | None

    def __post_init__(self) -> None:
        if type(self.schema) is not int or self.schema not in (SCHEMA, INDEPENDENT_SCHEMA):
            raise ShardPlanError(f"unsupported shard receipt schema: {self.schema!r}")
        _require_int(self.shard_id, "receipt shard_id")
        for field_name in ("attempt_id", "resource_id"):
            value = getattr(self, field_name)
            if (
                not isinstance(value, str)
                or not value
                or len(value) > 128
                or "/" in value
                or "\\" in value
            ):
                raise ShardPlanError(
                    f"receipt {field_name} must be a bounded identifier without separators"
                )
        if self.schema == INDEPENDENT_SCHEMA:
            _optional_portable_sha256(
                self.runtime_equivalence_sha256, "receipt runtime equivalence"
            )
            _optional_portable_sha256(self.module_sha256, "receipt planner module")
        else:
            _require_sha256(self.runtime_equivalence_sha256, "receipt runtime equivalence")
            _require_sha256(self.module_sha256, "receipt module")
        _require_sha256(self.expected_digest, "receipt expected digest")
        if self.unaccounted_digest is not None:
            _require_sha256(self.unaccounted_digest, "receipt unaccounted digest")
        for field_name in ("expected_count", "outcome_count", "unaccounted_count"):
            value = getattr(self, field_name)
            if type(value) is not int or value < 0:
                raise ShardPlanError(f"receipt {field_name} must be a non-negative int")
        if self.public_exit_class not in (
            "clean",
            "finding_or_incomplete",
            "harness_or_config",
            "module_unloadable",
        ):
            raise ShardPlanError(f"unknown public exit class: {self.public_exit_class!r}")
        if self.worker_exit_code is not None and (
            type(self.worker_exit_code) is not int or self.worker_exit_code not in (0, 1, 2, 3)
        ):
            raise ShardPlanError(
                f"worker exit code must be null or 0..3: {self.worker_exit_code!r}"
            )


@dataclass(frozen=True)
class ReconciliationProblem:
    kind: str
    shard_id: int | None
    detail: str


@dataclass(frozen=True)
class ShardReconciliation:
    complete: bool
    accepted_shard_ids: tuple[int, ...]
    problems: tuple[ReconciliationProblem, ...]


def _exit_consistent(receipt: ShardReceipt) -> bool:
    """Terminal-state/exit-code/class consistency visible within CI2 scope."""
    code = receipt.worker_exit_code
    cls = receipt.public_exit_class
    if receipt.state == "completed":
        if code == 0:
            return cls == "clean"
        if code == 1:
            return cls == "finding_or_incomplete"
        return False
    if receipt.state == "incomplete":
        return (
            (code == 1 and cls == "finding_or_incomplete")
            or (code == 2 and cls == "harness_or_config")
            or (code == 3 and cls == "module_unloadable")
        )
    return True  # started/unknown states are handled by their own problems


def validate_shard_receipts(
    plan: ShardPlan, receipts: Iterable[ShardReceipt]
) -> ShardReconciliation:
    """Reconcile worker receipts against the expected plan roster.

    Scope (CI2): identity + count reconciliation only -- exactly one
    terminal receipt per expected shard, bound to both plan/transport ids,
    unique resource ids, and exact count accounting. Binding the observed
    roster, outcome sets, artifact hashes, and cleanup evidence is CI4's
    producer/evidence duty (CI5 revalidates); ``complete`` here certifies
    only this identity/count layer. A consistent ``incomplete`` receipt
    (including full accounting with failed cleanup evidence:
    unaccounted == 0) is accepted terminal evidence but surfaces as an
    ``incomplete_shard`` problem, so ``complete`` is true only when every
    shard completed cleanly accounted. Problems are typed.
    """
    problems: list[ReconciliationProblem] = []
    by_shard: dict[int, ShardReceipt] = {}
    seen_resources: dict[str, int] = {}
    for receipt in receipts:
        if receipt.shard_id in by_shard:
            problems.append(
                ReconciliationProblem(
                    "duplicate_shard",
                    receipt.shard_id,
                    f"multiple receipts for shard {receipt.shard_id}",
                )
            )
            continue
        by_shard[receipt.shard_id] = receipt
        if receipt.resource_id in seen_resources:
            problems.append(
                ReconciliationProblem(
                    "duplicate_resource",
                    receipt.shard_id,
                    f"resource_id {receipt.resource_id!r} also asserted by shard "
                    f"{seen_resources[receipt.resource_id]}",
                )
            )
        else:
            seen_resources[receipt.resource_id] = receipt.shard_id

    expected_ids = {a.shard_id for a in plan.shards}
    for shard_id in sorted(expected_ids - set(by_shard)):
        problems.append(
            ReconciliationProblem(
                "missing_shard", shard_id, f"no receipt for expected shard {shard_id}"
            )
        )
    accepted: list[int] = []
    expected_receipt_schema = INDEPENDENT_SCHEMA if plan.schema == INDEPENDENT_SCHEMA else SCHEMA
    for shard_id in sorted(set(by_shard) & expected_ids):
        receipt = by_shard[shard_id]
        assignment = plan.shards[shard_id]
        if (
            receipt.schema != expected_receipt_schema
            or receipt.plan_id != plan.plan_id
            or receipt.transport_id != plan.transport_id
            or receipt.runtime_equivalence_sha256 != plan.runtime_equivalence_sha256
            or receipt.module_sha256 != plan.module_sha256
            or receipt.expected_count != len(assignment.nodeids)
            or receipt.expected_digest != assignment.node_digest
        ):
            problems.append(
                ReconciliationProblem(
                    "foreign_receipt",
                    shard_id,
                    f"receipt identity/roster does not bind to plan shard {shard_id}",
                )
            )
            continue
        if receipt.state == "started":
            problems.append(
                ReconciliationProblem(
                    "nonterminal_receipt",
                    shard_id,
                    f"shard {shard_id} receipt never reached a terminal state",
                )
            )
            continue
        if receipt.state == "completed":
            ok = (
                receipt.outcome_count == len(assignment.nodeids)
                and receipt.unaccounted_count == 0
                and receipt.unaccounted_digest is None
            )
        elif receipt.state == "incomplete":
            # Either nodes are explicitly unaccounted (digest bound), or
            # every outcome is accounted but terminal/cleanup evidence
            # failed (nothing unaccounted, no digest) -- both legitimate
            # terminal-incomplete shapes.
            ok = receipt.outcome_count + receipt.unaccounted_count == len(assignment.nodeids) and (
                (receipt.unaccounted_count > 0 and receipt.unaccounted_digest is not None)
                or (receipt.unaccounted_count == 0 and receipt.unaccounted_digest is None)
            )
        else:
            problems.append(
                ReconciliationProblem(
                    "nonterminal_receipt",
                    shard_id,
                    f"unknown receipt state {receipt.state!r}",
                )
            )
            continue
        if not ok:
            problems.append(
                ReconciliationProblem(
                    "accounting_mismatch",
                    shard_id,
                    f"shard {shard_id} outcome/unaccounted accounting is inconsistent",
                )
            )
            continue
        if not _exit_consistent(receipt):
            problems.append(
                ReconciliationProblem(
                    "exit_mismatch",
                    shard_id,
                    f"shard {shard_id} terminal state/exit/class inconsistent "
                    f"(state={receipt.state}, exit={receipt.worker_exit_code}, "
                    f"class={receipt.public_exit_class})",
                )
            )
            continue
        accepted.append(shard_id)
        if receipt.state == "incomplete":
            problems.append(
                ReconciliationProblem(
                    "incomplete_shard",
                    shard_id,
                    f"shard {shard_id} terminally incomplete: "
                    f"{receipt.unaccounted_count} node(s) unaccounted",
                )
            )

    for shard_id in sorted(set(by_shard) - expected_ids):
        problems.append(
            ReconciliationProblem(
                "foreign_receipt",
                shard_id,
                f"receipt for unexpected shard {shard_id}",
            )
        )

    return ShardReconciliation(
        complete=not problems,
        accepted_shard_ids=tuple(accepted),
        problems=tuple(problems),
    )
