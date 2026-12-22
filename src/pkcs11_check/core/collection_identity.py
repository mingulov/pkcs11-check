"""IN4 collection identity groundwork: logical tree + declared-module digests.

A shard plan binds the exact trees collection consumes. The logical tree
digest covers every regular file under a tree (product code, bundled
testcase data files, everything parametrization can read) as
root-independent posix relpaths, so identical content yields identical
digests across checkout and installed roots. ``__pycache__`` directories
are excluded (interpreter byproduct, never collection input). Any symlink
in the tree refuses: content hiding behind a link is not bound content.

Two trees are bound: the ``pkcs11_check`` package tree and the collected
testcases root (identical when the bundled suite is collected). The module
set is the DECLARED package module list (walked from the package files),
never ambient ``sys.modules`` state, so planner and worker agree regardless
of import context.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CollectionIdentityV2:
    """Package-tree + collected-root digests and the declared module set."""

    tree_sha256: str
    root_tree_sha256: str
    modules_sha256: str
    module_count: int

    def payload_sha256(self) -> str:
        """Single digest binding all halves (the plan's product-tree field)."""
        payload = json.dumps(
            {
                "tree_sha256": self.tree_sha256,
                "root_tree_sha256": self.root_tree_sha256,
                "modules_sha256": self.modules_sha256,
                "module_count": self.module_count,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


def _tree_files(root: Path) -> list[tuple[str, Path]]:
    """(posix relpath, path) for every regular file under ``root``, sorted.

    Refuses on any symlink (file or directory, ``__pycache__`` included)
    and on empty trees: an unbindable tree must fail admission, never
    hash to the empty digest.
    """
    if not root.is_dir():
        raise ValueError(f"identity tree not found: {root}")
    entries: list[tuple[str, Path]] = []

    def walk(directory: Path) -> None:
        for child in directory.iterdir():
            if child.is_symlink():
                raise ValueError(f"symlink in identity tree refused: {child}")
            if child.name == "__pycache__":
                continue
            if child.is_dir():
                walk(child)
            elif child.is_file():
                entries.append((child.relative_to(root).as_posix(), child))
            else:
                raise ValueError(f"non-regular entry in identity tree: {child}")

    walk(root)
    if not entries:
        raise ValueError(f"identity tree is empty: {root}")
    return sorted(entries)


def _file_digest(path: Path) -> tuple[int, str]:
    hasher = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            hasher.update(chunk)
    return size, hasher.hexdigest()


def logical_tree_sha256(root: Path) -> str:
    """Digest every regular file under ``root`` by posix relpath + content."""
    hasher = hashlib.sha256()
    for relpath, path in _tree_files(root):
        size, digest = _file_digest(path)
        hasher.update(f"{relpath}\x00{size}\x00{digest}\n".encode())
    return hasher.hexdigest()


def declared_module_set(package_dir: Path) -> tuple[str, ...]:
    """Declared module names derived from the package's own ``.py`` files.

    Dotted names come from relpaths inside ``package_dir`` only (no parent
    scan, no imports): ``a/b.py`` -> ``<pkg>.a.b``, ``a/__init__.py`` ->
    ``<pkg>.a``, the root itself -> ``<pkg>``.
    """
    top = package_dir.name
    found = {top}
    for relpath, _path in _tree_files(package_dir):
        if not relpath.endswith(".py"):
            continue
        parts = relpath[: -len(".py")].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        found.add(top if not parts else ".".join([top, *parts]))
    return tuple(sorted(found))


def collection_identity_v2(package_dir: Path, collected_root: Path) -> CollectionIdentityV2:
    modules = declared_module_set(package_dir)
    modules_digest = hashlib.sha256(
        json.dumps(
            list(modules),
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    return CollectionIdentityV2(
        tree_sha256=logical_tree_sha256(package_dir),
        root_tree_sha256=logical_tree_sha256(collected_root),
        modules_sha256=modules_digest,
        module_count=len(modules),
    )


# Closed plugin set loaded explicitly into planned-collection children
# (autoload disabled): the product's subprocess plugins plus the two
# collection-shaping plugins the legacy paths load. The planner consumes
# this constant and the policy digest binds it, so the list cannot drift
# from the digest silently.
# ``cacheprovider`` is a built-in: autoload-off does not disable it, so
# the planner additionally loads ``no:cacheprovider`` to keep
# .pytest_cache writes out of the hashed trees.
CLOSED_COLLECTION_PLUGINS: tuple[str, ...] = (
    "pkcs11-check",
    "pytest_reportlog",
    "timeout",
    "hypothesispytest",
    "benchmark",
)


def isolation_policy_sha256(isolation: str) -> str:
    """Digest of the closed bound-execution policy for a plan.

    Binds the isolation option plus the closed collection policy the
    planner enforces (ambient addopts/plugin-env refused, plugin autoload
    disabled for collection children with the product plugin loaded
    explicitly) and the interpreter/plugin versions those children run
    under, so a plan built under a different toolchain cannot silently
    bind. CI4 workers recompute through this same helper in their own
    environment; the plan identity carries the planner-side digest.
    """
    import platform
    import sys
    from importlib import metadata as _metadata

    import pytest

    def _dist_version(name: str) -> str | None:
        try:
            return _metadata.version(name)
        except _metadata.PackageNotFoundError:
            return None

    payload = json.dumps(
        {
            "isolation": isolation,
            "policy_revision": 7,
            "collection": {
                "plugin_autoload": "disabled",
                "addopts_env": "refused",
                "plugins_env": "refused",
                "plugins_loaded": list(CLOSED_COLLECTION_PLUGINS),
                "confcutdir": "collected root (ancestor conftests excluded)",
                "config": "pinned empty ini via -c",
                "rootdir": "collected root",
                "ini_pythonpath": "reset",
                "ini_addopts": "reset",
                "ini_roster_keys": "reset to pytest defaults",
                "cacheprovider": "disabled",
            },
            "toolchain": {
                "python": platform.python_version(),
                "pytest": pytest.__version__,
                "plugins": {
                    name: _dist_version(name)
                    for name in (
                        "pytest-timeout",
                        "pytest-reportlog",
                        "pytest-benchmark",
                        "hypothesis",
                    )
                },
                "executable_profile": sys.implementation.name,
            },
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


# ---------------------------------------------------------------------------
# Closed collection policy (shared by planner CI3 and worker CI4)
# ---------------------------------------------------------------------------

#: pytest's registered norecursedirs default, space-joined (pinned by test).
NORECURSEDIRS_RESET = "*.egg .* _darcs build CVS dist node_modules venv {arch}"


def append_closed_policy_args(
    args: list[str], *, pinned_ini: Path, root: Path, manifest_path: Path
) -> list[str]:
    """Append the closed collection-policy surface to selection args.

    Fixed config surface: ancestor conftests never load (confcutdir) and
    ini pythonpath is reset; in-root conftests load but are tree-bound by
    IN4 identity. Roster-shaping ini keys reset to pytest defaults so an
    ancestor config cannot shrink the universe invisibly. Collection
    children consume the bound preflight manifest, never a fresh
    re-preflight that could diverge between collects. Closed plugin set
    with autoload disabled; cacheprovider disabled so children never
    write .pytest_cache into hashed trees.
    """
    built = list(args)
    built += ["-c", str(pinned_ini), f"--rootdir={root}"]
    built.append(f"--confcutdir={root}")
    built += ["-o", "pythonpath="]
    built += [
        "-o",
        "python_files=test_*.py *_test.py",
        "-o",
        "python_classes=Test",
        "-o",
        "python_functions=test",
        "-o",
        f"norecursedirs={NORECURSEDIRS_RESET}",
        "-o",
        "collect_imported_tests=true",
    ]
    built += ["--p11-manifest", str(manifest_path)]
    for plugin_name in CLOSED_COLLECTION_PLUGINS:
        built += ["-p", plugin_name]
    built += ["-p", "no:cacheprovider"]
    return built


def collect_portable_shard_items(
    targets: list[str],
    args: list[str],
    *,
    root: Path,
    env: dict[str, str],
) -> list[tuple[str, str, str, tuple[str, ...]]]:
    """Collect items and map them to (portable, display, canonical, markers).

    Raises ShardPlanError on any non-provable collection (incomplete,
    skips, repair drift, duplicates, files outside root). Callers map
    the error to their own refusal surface (planner fail / worker drift).
    """
    from pkcs11_check.core.collection import collect_pytest_items_authoritative
    from pkcs11_check.core.shard_plan import ShardPlanError

    def _fail(message: str) -> ShardPlanError:
        return ShardPlanError(message)

    from pkcs11_check.core._run_units import _absolute_nodeid
    from pkcs11_check.core._unit_discovery import _collection_args
    from pkcs11_check.core.nodeids import normalize_nodeid, repair_or_refuse_nodeids_with_files
    from pkcs11_check.core.test_selection import portable_nodeid

    shaped_args = _collection_args(args, reset_addopts=True)
    items, collection_skips, completion = collect_pytest_items_authoritative(
        targets, shaped_args, env=env
    )
    if not completion.completed:
        raise _fail("planned collection did not provably complete")
    if collection_skips:
        rendered = "; ".join(f"{skip.nodeid}: {skip.reason}" for skip in collection_skips[:5])
        raise _fail(f"collection skipped {len(collection_skips)} unit(s): {rendered}")
    repaired = repair_or_refuse_nodeids_with_files(
        [(item.nodeid, item.file_path) for item in items],
        targets,
        require_parseable=True,
    )
    if len(repaired) != len(items):
        raise _fail("collection repair changed the item count")
    out: list[tuple[str, str, str, tuple[str, ...]]] = []
    seen: set[str] = set()
    for item, (display_id, proven_file) in zip(items, repaired, strict=True):
        if proven_file != item.file_path:
            raise _fail("collection repair changed proven files")
        proven = Path(proven_file).resolve()
        try:
            source = proven.relative_to(root).as_posix()
        except ValueError as exc:
            raise _fail(f"collected file outside the testcases root: {proven_file}") from exc
        portable = portable_nodeid(source, display_id, testcases_root=root)
        if portable in seen:
            raise _fail(f"duplicate collected node: {portable}")
        seen.add(portable)
        display = normalize_nodeid(display_id)
        canonical = normalize_nodeid(_absolute_nodeid(str(proven), display))
        out.append((portable, display, canonical, tuple(item.markers)))
    return out


def safety_reason(markers: tuple[str, ...], *, destructive_enabled: bool) -> str | None:
    """Typed safety-skip reason for one item's markers, or None (serial plans)."""
    if "destructive" in markers and not destructive_enabled:
        return "safety skip: destructive not enabled"
    if "thread_safe" in markers:
        return "safety skip: thread_safe not enabled in planned mode"
    return None


def admission_exclusions(
    forms: list[tuple[str, str, str, tuple[str, ...]]],
    *,
    disabled: set[str],
    destructive_enabled: bool,
    root: Path,
    unresolved_moves: list[tuple[str, str]] | None = None,
) -> dict[str, str]:
    """Planner admission exclusions over collected forms (shared worker logic).

    Disabled-baseline matcher over selector-filtered forms (never the
    eligible universe), then typed safety reasons. ``unresolved_moves``
    receives the disabled entries that found no test in their moved file.
    """
    from pkcs11_check.core.test_selection import prepare_selection_matcher

    exclusions: dict[str, str] = {}
    if disabled:
        matcher = prepare_selection_matcher(disabled, [(d, c) for _p, d, c, _m in forms])
        if unresolved_moves is not None:
            unresolved_moves.extend(matcher.unresolved_moves)
        for portable, display, canonical, _markers in forms:
            if matcher.matches(
                (display, canonical),
                file_key=str((root / portable.partition("::")[0]).resolve()),
                tail=display.partition("::")[2],
            ):
                exclusions[portable] = "disabled baseline"
    for portable, _display, _canonical, markers in forms:
        if portable in exclusions:
            continue
        reason = safety_reason(markers, destructive_enabled=destructive_enabled)
        if reason is not None:
            exclusions[portable] = reason
    return exclusions
