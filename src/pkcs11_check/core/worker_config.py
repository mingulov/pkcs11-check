"""Private local worker list and explicit per-child credential environment."""

import os
import re
import stat
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .pkcs11_uri import URIError, parse_pkcs11_uri
from .target_selection import TargetSelectionError, TargetSelector

_MAX_FILE_BYTES = 64 * 1024
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", re.ASCII)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.ASCII)
_RECORD_FIELDS = frozenset({"id", "slot", "uri", "env", "pin_env", "so_pin_env"})
# Parent data is not a blank check to copy the ambient environment. The controller may
# supply additional explicit provider defaults under the same restriction as worker env.
_OPERATIONAL_BASELINE = frozenset(
    {
        "PATH",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "TMPDIR",
        "LANG",
        "LANGUAGE",
        "TZ",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_RUNTIME_DIR",
        "XDG_DATA_HOME",
        "LOCALAPPDATA",
        "APPDATA",
    }
)
_CONTROL_PREFIXES = ("LD_", "DYLD_", "PYTHON", "PYTEST", "P11TEST_", "PKCS11_CHECK_")
_CONTROL_NAMES = frozenset({"VIRTUAL_ENV", "PATHEXT", "ENV", "BASH_ENV", "SHELLOPTS"})
_LOADER_COMPONENTS = frozenset({"MODULE", "LIBRARY", "DLL", "DYLIB", "URI", "SLOT"})
_SECRET_COMPONENTS = frozenset({"PIN", "PASS", "PASSWORD", "PASSPHRASE", "SECRET", "CREDENTIAL"})


class WorkerConfigError(ValueError):
    """The worker list is unusable; exceptions never contain its contents or secrets."""


@dataclass(frozen=True, slots=True)
class WorkerSpec:
    id: str
    selector: TargetSelector
    env: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    pin_env: str | None = field(default=None, repr=False)
    so_pin_env: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class WorkerEnvironment:
    spec: WorkerSpec
    _environment: tuple[tuple[str, str], ...] = field(repr=False)
    _pin: str | None = field(default=None, repr=False)
    _so_pin: str | None = field(default=None, repr=False)

    def environment(self, *, include_credentials: bool = False) -> dict[str, str]:
        """Return a new subprocess env; metadata-only discovery gets no credentials."""
        result = dict(self._environment)
        if include_credentials:
            if self._pin is not None:
                result["P11TEST_PIN"] = self._pin
            if self._so_pin is not None:
                result["P11TEST_SO_PIN"] = self._so_pin
        return result


def _operational(key: str) -> bool:
    upper = key.upper()
    return upper in _OPERATIONAL_BASELINE or upper.startswith("LC_")


def _control(key: str) -> bool:
    upper = key.upper()
    return (
        _operational(upper)
        or upper in _CONTROL_NAMES
        or upper.startswith(_CONTROL_PREFIXES)
        or bool(_LOADER_COMPONENTS.intersection(upper.split("_")))
    )


def _secret_ref(value: object, row: int) -> str:
    if not isinstance(value, str) or not _ENV_NAME.fullmatch(value) or _control(value):
        raise WorkerConfigError(f"Worker {row} has an invalid secret reference")
    return value


def _provider_pairs[K](values: Mapping[K, object], where: str) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for key, value in values.items():
        if not isinstance(key, str) or not _ENV_NAME.fullmatch(key):
            raise WorkerConfigError(f"{where} has an invalid provider environment key")
        upper = key.upper()
        if _control(upper) or _SECRET_COMPONENTS.intersection(upper.split("_")) or upper in seen:
            raise WorkerConfigError(f"{where} has a reserved or duplicate provider environment key")
        if not isinstance(value, str) or "\0" in value:
            raise WorkerConfigError(f"{where} has an invalid provider environment value")
        seen.add(upper)
        pairs.append((key, value))
    return tuple(sorted(pairs))


def parse_worker_config(text: str) -> tuple[WorkerSpec, ...]:
    """Parse the private TOML schema without ambient environment or provider reads."""
    try:
        data = tomllib.loads(text)
    except (ValueError, RecursionError):
        raise WorkerConfigError("Worker configuration is not valid TOML") from None
    if data.keys() != {"worker"} or not isinstance(data["worker"], list) or not data["worker"]:
        raise WorkerConfigError("Worker configuration must contain a nonempty worker list")
    workers: list[WorkerSpec] = []
    aliases: set[str] = set()
    explicit_targets: set[tuple[TargetSelector, tuple[tuple[str, str], ...]]] = set()
    for index, row in enumerate(data["worker"], start=1):
        if not isinstance(row, dict) or not row.keys() <= _RECORD_FIELDS:
            raise WorkerConfigError(f"Worker {index} has unsupported record fields")
        alias = row.get("id")
        if not isinstance(alias, str) or not _ID.fullmatch(alias) or alias.lower() in aliases:
            raise WorkerConfigError(f"Worker {index} has an invalid or duplicate ID")
        aliases.add(alias.lower())
        if len(row.keys() & {"slot", "uri"}) != 1:
            raise WorkerConfigError(f"Worker {index} requires exactly one slot or URI selector")
        try:
            if "slot" in row:
                if type(row["slot"]) is not int:
                    raise TargetSelectionError("invalid_index", "Expected a slot index")
                selector = TargetSelector(slot=row["slot"])
            else:
                if not isinstance(row["uri"], str):
                    raise URIError("Expected a PKCS#11 URI")
                selector = TargetSelector(uri=parse_pkcs11_uri(row["uri"]))
        except (TargetSelectionError, URIError) as exc:
            raise WorkerConfigError(f"Worker {index} selector is invalid: {exc}") from None
        raw_env = row.get("env", {})
        if not isinstance(raw_env, dict):
            raise WorkerConfigError(f"Worker {index} provider environment must be a table")
        env = _provider_pairs(raw_env, f"Worker {index}")
        if (selector, env) in explicit_targets:
            raise WorkerConfigError(f"Worker {index} repeats another explicit target")
        explicit_targets.add((selector, env))
        pin = _secret_ref(row["pin_env"], index) if "pin_env" in row else None
        so_pin = _secret_ref(row["so_pin_env"], index) if "so_pin_env" in row else None
        workers.append(WorkerSpec(alias, selector, env, pin, so_pin))
    refs = _secret_names(workers)
    if any(key.upper() in refs for worker in workers for key, _value in worker.env):
        raise WorkerConfigError("A provider environment cannot override a worker secret reference")
    return tuple(workers)


def _file_id(s: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def read_worker_config(path: Path) -> tuple[WorkerSpec, ...]:
    """Read a bounded private regular file, refusing symlinks and changed file identity."""
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            raise WorkerConfigError("Worker configuration must be a private regular file")
        # POSIX mode/owner are meaningful. On Windows the operator must enforce a private ACL.
        if os.name == "posix" and (before.st_uid != os.getuid() or before.st_mode & 0o077):
            raise WorkerConfigError("Worker configuration must be owned and private")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            start = os.fstat(handle.fileno())
            if _file_id(start) != _file_id(before) or start.st_uid != before.st_uid:
                raise WorkerConfigError("Worker configuration changed before reading")
            if start.st_size > _MAX_FILE_BYTES:
                raise WorkerConfigError("Worker configuration exceeds size limit")
            data = handle.read(_MAX_FILE_BYTES + 1)
            if (
                _file_id(os.fstat(handle.fileno())) != _file_id(start)
                or _file_id(path.lstat()) != _file_id(start)
                or len(data) != start.st_size
            ):
                raise WorkerConfigError("Worker configuration changed while reading")
    except OSError:
        raise WorkerConfigError("Cannot read the private worker configuration") from None
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeError:
        raise WorkerConfigError("Worker configuration is not valid UTF-8") from None
    return parse_worker_config(text)


def _secret_names(workers: Sequence[WorkerSpec]) -> set[str]:
    return {
        name.upper()
        for worker in workers
        for name in (worker.pin_env, worker.so_pin_env)
        if name is not None
    }


def _secret(source: Mapping[str, str], name: str | None, row: int) -> str | None:
    if name is None:
        return None
    value = source.get(name)
    if not isinstance(value, str) or "\0" in value:
        raise WorkerConfigError(f"Worker {row} has a missing or invalid secret reference")
    return value


def bind_worker_environments(
    workers: Sequence[WorkerSpec],
    *,
    baseline: Mapping[str, str],
    source_env: Mapping[str, str],
    provider_defaults: Mapping[str, str] | None = None,
) -> tuple[WorkerEnvironment, ...]:
    """Snapshot declared secrets and overlay only approved provider and operational data."""
    refs = _secret_names(workers)
    base = {
        key: value
        for key, value in baseline.items()
        if _operational(key) and key.upper() not in refs
    }
    common = _provider_pairs(dict(provider_defaults or {}), "Provider defaults")
    if any(key.upper() in refs for key, _value in common):
        raise WorkerConfigError("Provider defaults cannot override a worker secret reference")
    result = []
    for index, worker in enumerate(workers, start=1):
        local = _provider_pairs(dict(worker.env), f"Worker {index}")
        if any(key.upper() in refs for key, _value in local):
            raise WorkerConfigError(
                "A provider environment cannot override a worker secret reference"
            )
        # Replace case-insensitively so the child sees one intentional name on every OS.
        override = {key.upper() for key, _value in local}
        effective = {key: value for key, value in common if key.upper() not in override}
        effective.update(local)
        child = WorkerEnvironment(
            worker,
            tuple(sorted({**base, **effective}.items())),
            _secret(source_env, worker.pin_env, index),
            _secret(source_env, worker.so_pin_env, index),
        )
        result.append(child)
    return tuple(result)
