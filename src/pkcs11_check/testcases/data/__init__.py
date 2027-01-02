"""Centralized test data paths -- single source of truth.

Own data (mechanism_vectors, KAT JSONs) lives here in src/.
Third-party vendor data lives in a resolved data directory.
"""

from __future__ import annotations

import hashlib
import json
import marshal
import os
import sys
import tempfile
from collections.abc import Mapping
from functools import cache
from pathlib import Path
from typing import Any, BinaryIO

from pkcs11_check.core.cache_paths import drop_unused, mark_used, secure_cache_dir

# Own data (tracked in git, part of the package)
DATA_DIR = Path(__file__).parent
KAT_DIR = DATA_DIR

# Path to the bundled sources.toml manifest
SOURCES_TOML = DATA_DIR / "sources.toml"

# Record of what is actually fetched (sources.toml pins what to fetch; this
# records what landed, so any data dir answers "which versions am I?").
VERSIONS_FILE = "versions.json"


def include_selection_hash(entry: Mapping[str, Any]) -> str:
    """Stable hash of the extraction `include` selection (DX7/EX4).

    Empty when the manifest declares no selection (None or non-list,
    matching fetch's reading). Shared by fetch (receipt record +
    freshness) and provenance (the expected selection identity carried
    on each test_data record). Order-insensitive: a reorder alone is
    not a new selection.
    """
    raw = entry.get("include")
    if not isinstance(raw, list):
        return ""
    canonical = json.dumps(sorted(str(i) for i in raw))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class _ReceiptObject(dict[str, Any]):
    """Keep duplicate names visible at both levels of versions.json."""

    def __init__(self, pairs: list[tuple[str, Any]]) -> None:
        super().__init__()
        self.duplicates: set[str] = set()
        for key, value in pairs:
            if key in self:
                self.duplicates.add(key)
            self[key] = value


def read_fetched_versions(data_dir: Path) -> dict[str, dict[str, object]]:
    """Return unambiguous fetch records, retaining unrelated valid sources."""
    try:
        raw = json.loads(
            (data_dir / VERSIONS_FILE).read_text(encoding="utf-8"),
            object_pairs_hook=_ReceiptObject,
        )
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(raw, _ReceiptObject):
        return {}
    return {
        k: dict(v)
        for k, v in raw.items()
        if k not in raw.duplicates and isinstance(v, _ReceiptObject) and not v.duplicates
    }


def _find_project_root() -> Path | None:
    """Walk up to find pyproject.toml (project root marker)."""
    p = Path(__file__).resolve().parent
    while p != p.parent:
        if (p / "pyproject.toml").exists():
            return p
        p = p.parent
    return None


def _find_repo_data_dir() -> Path | None:
    """Find repo-root data/ dir if we're running from the repo."""
    root = _find_project_root()
    if root is None:
        return None
    data = root / "data"
    # Only use repo data dir if it has fetched content (not just .gitignore)
    if data.is_dir() and any(p.is_dir() and p.name != "__pycache__" for p in data.iterdir()):
        return data
    return None


def has_files(folder: Path) -> bool:
    """Whether it is a folder with something in it. A cache that was not restored leaves none."""
    try:
        return any(folder.iterdir())
    except OSError:
        return False


def resolve_data_dir() -> Path:
    """Resolve the third-party vendor data directory.

    Resolution order:
    1. PKCS11_CHECK_DATA_DIR env var
    2. Repo root data/ dir (dev mode, if fetched content exists)
    3. ~/.local/share/pkcs11-check/data/ (XDG default)
    """
    env = os.environ.get("PKCS11_CHECK_DATA_DIR")
    if env:
        return Path(env)

    repo_dir = _find_repo_data_dir()
    if repo_dir is not None:
        return repo_dir

    return Path.home() / ".local" / "share" / "pkcs11-check" / "data"


def vendor_directories(root: Path) -> dict[str, Path]:
    """Project the same layout for collection digests and freshly imported loaders."""
    return {
        "wycheproof": root / "wycheproof" / "testvectors_v1",
        "acvp": root / "acvp" / "gen-val" / "json-files",
        "cctv": root / "cctv",
        "x509-limbo": root / "x509-limbo",
    }


_VENDOR_DIRS = vendor_directories(resolve_data_dir())
WYCHEPROOF_DIR = _VENDOR_DIRS["wycheproof"]
CCTV_DIR = _VENDOR_DIRS["cctv"]
ACVP_DIR = _VENDOR_DIRS["acvp"]
X509_LIMBO_DIR = _VENDOR_DIRS["x509-limbo"]

# Cache for parsed vector JSON, keyed by a hash of the source bytes. The JSON
# files stay the source of truth; the cache is a regenerable sidecar that
# avoids re-parsing large vector files in every isolated subprocess. A content
# hash (not mtime+size) keys the entry: reproducible packaging can refresh a
# corpus with identical size and timestamp, and stat alone would then serve
# the previous snapshot's values.
# marshal (not pickle) is used deliberately: the cached data is pure JSON
# (dicts/lists/scalars), and marshal -- unlike pickle -- cannot execute
# arbitrary code on load. The cache lives in a private, owner-only directory
# (never /tmp), is versioned + keyed by (size, content sha256), and falls back
# to JSON on any error.
_VECTOR_CACHE_VERSION = 2
# marshal format is Python-version specific; key on the interpreter too so an
# upgrade transparently rebuilds the cache instead of erroring.
_VECTOR_CACHE_TAG = (_VECTOR_CACHE_VERSION, sys.hexversion)


@cache
def _vector_cache_dir() -> Path | None:
    return secure_cache_dir("vectors")


def _vector_cache_path(source: Path) -> Path | None:
    cache_dir = _vector_cache_dir()
    if cache_dir is None:
        return None
    key = hashlib.sha256(str(source.resolve()).encode("utf-8")).hexdigest()
    return cache_dir / f"{key}.marshal"


def _write_vector_cache(cache: Path, key: tuple[Any, ...], data: Any) -> None:
    """Atomically write the cache; best-effort (never break the caller)."""
    try:
        fd, tmp = tempfile.mkstemp(dir=cache.parent, suffix=".tmp")
    except OSError:
        return
    try:
        with os.fdopen(fd, "wb") as f:
            marshal.dump((key, data), f)
        os.replace(tmp, cache)
    except (OSError, ValueError):
        Path(tmp).unlink(missing_ok=True)


# Memory budget per active small-cache reader, not a workload estimate.
# Preserve streaming on larger sidecars. Keep the original JSON until
# after validation: a fallback must parse those exact source bytes.
_VECTOR_CACHE_READ_LIMIT = 2 * 1024 * 1024


def _load_vector_sidecar(source: BinaryIO) -> Any:
    """Avoid a Python stream callback for every small marshalled field.

    This is still only for a locally generated, owner-private cache,
    never a shared artifact. For small entries the Python audit event
    becomes marshal.loads (buffer argument) rather than marshal.load.
    """
    size = os.fstat(source.fileno()).st_size
    if 0 <= size <= _VECTOR_CACHE_READ_LIMIT:
        raw = source.read(size)
        if len(raw) != size:
            raise EOFError("short vector cache read")
        return marshal.loads(raw)  # noqa: S302 - private regenerable cache only
    return marshal.load(source)  # noqa: S302 - same, bounded extra memory


def load_json_cached(path: str | Path) -> Any:
    """``json.load`` a vector file, backed by a marshal cache keyed by content.

    The returned data is identical to ``json.load``; the cache only avoids the
    (much slower) JSON re-parse on repeated/isolated runs. The source bytes
    are read once and both hashed (the cache key) and parsed, so a same-size,
    same-timestamp refresh can never serve the previous snapshot. Any cache
    miss, staleness, or corruption transparently falls back to the parsed
    bytes read here.
    """
    source = Path(path)
    raw = source.read_bytes()
    key = (*_VECTOR_CACHE_TAG, len(raw), hashlib.sha256(raw).hexdigest())
    cache = _vector_cache_path(source)
    if cache is not None:
        try:
            with cache.open("rb") as f:
                stored_key, data = _load_vector_sidecar(f)
            if stored_key == key:
                mark_used(cache)
                return data
        except (OSError, EOFError, ValueError, TypeError):
            pass  # cold, stale, or corrupt cache -> reparse below
    data = json.loads(raw.decode("utf-8"))
    if cache is not None:
        _write_vector_cache(cache, key, data)
        drop_unused(cache.parent)
    return data
