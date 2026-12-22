"""Close a verified collection into immutable independent whole-file units."""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from types import MappingProxyType
from typing import Protocol, TypedDict

from pkcs11_check.config_layers import TOML_FILENAME
from pkcs11_check.core.collection import (
    CollectedPytestItem,
    CollectedSkip,
    CollectionCompletion,
    collect_pytest_items_authoritative,
)
from pkcs11_check.core.file_runner import (
    IndependentFileUnit,
    IndependentFileWorker,
    independent_pytest_args,
)
from pkcs11_check.core.local_workers import PreparedTarget
from pkcs11_check.core.nodeids import normalize_nodeid
from pkcs11_check.core.target_runtime import ChildTarget, require_request_module
from pkcs11_check.core.worker_preparation import PreparedWorker


def freeze_independent_file_scope(
    root: Path,
    files: tuple[Path, ...],
    collected: Sequence[CollectedPytestItem],
    *,
    portable: Mapping[str, str],
    portable_root: Path | None = None,
) -> tuple[IndependentFileUnit, ...]:
    """Bind the final caller-admitted scope before issue. Do not collect or run cases.

    The caller pins the pytest collection root and separately proves resource
    compatibility. The portable/display correspondence is authoritative input,
    not reconstructed from later worker reports. Its source is independently
    checked relative to the admitted portable root.
    """
    if not files or len(set(files)) != len(files):
        raise ValueError("An exact nonempty independent file scope is required")
    if not root.is_absolute() or not root.is_dir() or root.resolve(strict=True) != root:
        raise ValueError("Independent collection root is not a canonical directory")
    logical_root = portable_root if portable_root is not None else root
    if (
        not logical_root.is_absolute()
        or not logical_root.is_dir()
        or logical_root.resolve(strict=True) != logical_root
    ):
        raise ValueError("Independent portable scope root is not a canonical directory")
    for path in files:
        if (
            not path.is_absolute()
            or not path.is_file()
            or path.resolve(strict=True) != path
            or not path.is_relative_to(root)
            or not path.is_relative_to(logical_root)
        ):
            raise ValueError("Admitted file scope escaped the canonical collection root")
    displays: dict[Path, list[str]] = {path: [] for path in files}
    logical: dict[Path, list[str]] = {path: [] for path in files}
    seen: set[str] = set()
    seen_portable: set[str] = set()
    for item in collected:
        path = Path(item.file_path)
        display = item.nodeid
        assigned = portable.get(display)
        if path not in displays or not isinstance(assigned, str) or display in seen:
            raise ValueError("Collected scope did not match the admitted file roster")
        display_head, divider, tail = display.partition("::")
        portable_head, portable_divider, portable_tail = assigned.partition("::")
        if (
            not divider
            or not portable_divider
            or not tail
            or tail != portable_tail
            or display_head != path.relative_to(root).as_posix()
            or portable_head != path.relative_to(logical_root).as_posix()
            or normalize_nodeid(assigned) != assigned
            or normalize_nodeid(display) != display
            or assigned in seen_portable
            or any(c in value for value in (assigned, display) for c in ("\r", "\n", "\0"))
        ):
            raise ValueError("Collected case did not match its exact admitted scope")
        seen.add(display)
        seen_portable.add(assigned)
        displays[path].append(display)
        logical[path].append(assigned)
    if any(not ids for ids in displays.values()) or seen != portable.keys():
        raise ValueError("Independent file roster has missing admitted cases")
    return tuple(
        IndependentFileUnit(path, tuple(displays[path]), tuple(logical[path])) for path in files
    )


def bind_independent_file_workers(
    prepared: tuple[PreparedWorker, ...],
    module: Path,
    interface: str,
    base_args: tuple[str, ...],
    *,
    generation: str,
    pinned_ini: Path | None = None,
    collection_root: Path | None = None,
) -> tuple[IndependentFileWorker[ChildTarget], ...]:
    """Build child arguments from the immutable, already prepared target bindings."""
    if not prepared or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", generation):
        raise ValueError("Independent workers need a prepared pool and a bounded generation")
    reserved = {
        "--p11-module",
        "--p11-interface",
        "--p11-manifest",
        "--p11-slot",
        "--p11-pin",
        "--p11-so-pin",
    }
    if any(arg == "--" or arg.partition("=")[0] in reserved for arg in base_args):
        raise ValueError("Base pytest arguments contain independent worker target overrides")
    if (pinned_ini is None) != (collection_root is None):
        raise ValueError("Independent pytest configuration and collection root must agree")
    fixed: tuple[str, ...] = ()
    if pinned_ini is not None and collection_root is not None:
        fixed = independent_pytest_args(collection_root, pinned_ini)
    workers = []
    for worker in prepared:
        request, proof = worker.binding
        if (
            request.module is None
            or worker.manifest.target_proof != proof
            or not worker.manifest_path.is_absolute()
            or worker.manifest_path.resolve(strict=True) != worker.manifest_path
            or not worker.manifest_path.is_file()
        ):
            raise ValueError("Incomplete independent worker proof")
        require_request_module(request, module, interface)
        environment = worker.environment(include_credentials=True)
        if fixed:
            environment.update(
                PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
                PYTHONDONTWRITEBYTECODE="1",
                PYTHONSAFEPATH="1",
            )
        workers.append(
            IndependentFileWorker(
                PreparedTarget(worker.alias, proof.binding, generation),
                worker.binding,
                MappingProxyType(environment),
                (
                    *base_args,
                    *fixed,
                    "--p11-module",
                    str(module.resolve(strict=True)),
                    "--p11-interface",
                    interface,
                    "--p11-manifest",
                    str(worker.manifest_path),
                    "--p11-slot",
                    str(proof.slot_index),
                ),
            )
        )
    return tuple(workers)


class _IndependentCollection(Protocol):
    def __call__(
        self,
        targets: list[str],
        pytest_args: list[str],
        *,
        env: dict[str, str],
        cwd: Path | None = None,
        timeout: int | None = None,
    ) -> tuple[list[CollectedPytestItem], list[CollectedSkip], CollectionCompletion]: ...


class _CollectionOptions(TypedDict, total=False):
    cwd: Path
    timeout: int


def confirm_independent_file_collection[Binding](
    root: Path,
    files: tuple[Path, ...],
    workers: tuple[IndependentFileWorker[Binding], ...],
    *,
    collection: _IndependentCollection = collect_pytest_items_authoritative,
    bind_environment: Callable[[Mapping[str, str], Binding], Mapping[str, str]] | None = None,
    portable_root: Path | None = None,
    collection_timeout: int | None = None,
    collection_cwd: Path | None = None,
) -> tuple[IndependentFileUnit, ...]:
    """Book a common exact roster; equal client files are not collection proof.

    The caller has already selected trusted whole files and prepared the worker
    pool. Collection gets each target environment without session credentials.
    It cannot add work, accept a partial selection, or choose a fallback target.
    """
    if not workers or len({row.target.alias.lower() for row in workers}) != len(workers):
        raise ValueError("Authoritative collection requires distinct prepared workers")
    logical_root = root if portable_root is None else portable_root
    if (
        not files
        or len(set(files)) != len(files)
        or any(
            not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir()
            for path in (root, logical_root)
        )
        or any(
            not filename.is_absolute()
            or filename.resolve(strict=True) != filename
            or not filename.is_file()
            or not filename.is_relative_to(root)
            or not filename.is_relative_to(logical_root)
            for filename in files
        )
    ):
        raise ValueError("Authoritative collection requires exact approved files and roots")
    options: _CollectionOptions = {}
    if collection_timeout is not None:
        options["timeout"] = collection_timeout
    if collection_cwd is not None:
        if (
            os.name != "posix"
            or not collection_cwd.is_absolute()
            or collection_cwd.resolve(strict=True) != collection_cwd
            or not collection_cwd.is_dir()
            or collection_cwd.stat().st_uid != os.getuid()
            or collection_cwd.stat().st_mode & 0o077
        ):
            raise ValueError("Independent collection needs an owned private working directory")
        options["cwd"] = collection_cwd
    targets = [str(file) for file in files]
    pinned = f"--rootdir={root}"
    restricted = {"P11TEST_PIN", "P11TEST_SO_PIN", "P11TEST_WRAP_KEY_VALUE"}
    first: tuple[IndependentFileUnit, ...] | None = None
    original_markers: tuple[tuple[str, tuple[str, ...]], ...] | None = None
    for index, worker in enumerate(workers, start=1):
        try:
            args = list(worker.pytest_args)
            if (
                any(
                    flag in {"--", "--rootdir"} or flag.startswith("--rootdir=") and flag != pinned
                    for flag in args
                )
                or args.count(pinned) > 1
            ):
                raise ValueError
            if pinned not in args:
                args.append(pinned)
            env = {k: v for k, v in worker.environment.items() if k.upper() not in restricted}
            if bind_environment is not None:
                env = dict(bind_environment(env, worker.binding))
            if any(key.upper() in restricted | {"PYTEST_ADDOPTS", "PYTEST_PLUGINS"} for key in env):
                raise ValueError
            if collection_cwd is not None and os.path.lexists(collection_cwd / TOML_FILENAME):
                raise ValueError("Independent collection refuses inherited test settings")
            rows, skips, ended = collection(targets.copy(), args, env=env, **options)
            if (
                ended.completed is not True
                or ended.collect_failed is not False
                or ended.exit_code != 0
                or type(ended.count) is not int
                or ended.raw != len(rows)
                or ended.pre != len(rows)
                or ended.final != len(rows)
                or ended.count != len(rows)
                or ended.deselected != 0
                or skips
            ):
                raise ValueError
            by_display: dict[str, str] = {}
            marks = []
            for item in rows:
                source = Path(item.file_path).relative_to(logical_root).as_posix()
                suffix = item.nodeid.partition("::")[2]
                if not suffix or any(
                    mark in {"destructive", "thread_safe"} for mark in item.markers
                ):
                    raise ValueError
                by_display[item.nodeid] = f"{source}::{suffix}"
                marks.append((item.nodeid, tuple(sorted(item.markers))))
            current = freeze_independent_file_scope(
                root, files, rows, portable=by_display, portable_root=logical_root
            )
            marker_contract = tuple(marks)
            if first is not None and (current != first or marker_contract != original_markers):
                raise ValueError
            first, original_markers = current, marker_contract
        except (OSError, RuntimeError, TypeError, ValueError, subprocess.TimeoutExpired):
            raise ValueError(f"Worker {index} collection was not confirmed") from None
    assert first is not None
    return first
