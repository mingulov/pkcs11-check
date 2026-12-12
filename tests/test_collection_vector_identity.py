"""Fresh vector observations must not depend on populated caches."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from pkcs11_check.core import collection
from pkcs11_check.testcases import data


def _write(path: Path, values: list[int], length: int, stamp: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json.dumps(values).ljust(length).encode("ascii"))
    os.utime(path, ns=(stamp, stamp))


def test_cached_vector_content_follows_same_metadata_refresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "vectors"
    cache.mkdir()
    monkeypatch.setattr(data, "_vector_cache_dir", lambda: cache)
    path = tmp_path / "answer.json"
    _write(path, [1], 40, 1_700_000_000_000_000_000)
    assert data.load_json_cached(path) == [1]
    before = path.stat()
    _write(path, [2], 40, before.st_mtime_ns)
    assert path.stat().st_size == before.st_size
    assert path.stat().st_mtime_ns == before.st_mtime_ns
    expected = json.loads(path.read_text(encoding="utf-8"))
    assert expected == [2]
    assert data.load_json_cached(path) == expected, "parsed vector comes from the previous data"


@pytest.mark.parametrize("kind", ["vendor", "packaged", "size_changed", "mtime_changed"])
def test_warm_collection_follows_vector_membership(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Isolate collection: the child reads JSON directly, without the parsed-vector cache."""
    package = tmp_path / "package"
    external = tmp_path / "vendor"
    monkeypatch.setattr(collection, "_PACKAGE_DIR", package)
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(external))
    for key in ("XDG_CACHE_HOME", "LOCALAPPDATA"):
        monkeypatch.setenv(key, str(tmp_path / "cache"))
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    if kind == "packaged":
        path = package / "testcases" / "data" / "sha256.json"
    else:
        path = external / "wycheproof" / "testvectors_v1" / "cases.json"
    target = tmp_path / "test_ids.py"
    target.write_text(
        "import json, pytest\n"
        "from pathlib import Path\n"
        f"cases = json.loads(Path({str(path)!r}).read_text(encoding='ascii'))\n"
        "@pytest.mark.parametrize('case', cases)\n"
        "def test_number(case): pass\n",
        encoding="utf-8",
    )

    def selected(*, fresh: bool = False) -> list[str]:
        env = dict(os.environ)
        if fresh:
            env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
        items = collection.collect_pytest_item_metadata([str(target)], [], env=env)
        return [item.nodeid.partition("::")[2] for item in items]

    _write(path, [1], 40, 1_700_000_000_000_000_000)
    assert selected() == ["test_number[1]"]
    old = path.stat()
    length = 60 if kind in {"size_changed", "packaged"} else 40
    delay = 10_000_000_000 if kind in {"mtime_changed", "packaged"} else 0
    _write(path, [1, 2], length, old.st_mtime_ns + delay)
    assert (path.stat().st_size, path.stat().st_mtime_ns) == (length, old.st_mtime_ns + delay)
    fresh = selected(fresh=True)
    assert fresh == ["test_number[1]", "test_number[2]"]
    assert selected() == fresh, "warm collection omitted a vector"
