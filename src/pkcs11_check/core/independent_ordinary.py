"""Close a verified collection into immutable independent whole-file units."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import MappingProxyType

from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.file_runner import IndependentFileUnit, IndependentFileWorker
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
        workers.append(
            IndependentFileWorker(
                PreparedTarget(worker.alias, proof.binding, generation),
                worker.binding,
                MappingProxyType(worker.environment(include_credentials=True)),
                (
                    *base_args,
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
