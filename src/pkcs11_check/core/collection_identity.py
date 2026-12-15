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
