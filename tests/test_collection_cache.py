"""Regression tests for the content-addressed collection-metadata cache.

The collection-metadata cache must be correct-by-construction -- a hit returns collection identical
to a fresh --collect-only, and ANY change to a collection-affecting input (source
file, vendor data, collection args, versions) must change the digest so a stale
cache can never drop or alter a test.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from pkcs11_check.core import collection as col
from pkcs11_check.core.collection import (
    _collection_cache_dir,
    _collection_inputs_digest,
    _digest_args,
    collect_pytest_item_metadata,
)

_SMALL_TARGET = ["src/pkcs11_check/testcases/test_session_info.py"]
_ARGS = ["-p", "no:cacheprovider"]


# -- volatile-arg handling --


def test_digest_args_drops_manifest_pair() -> None:
    args = ["--p11-module", "/x.so", "--p11-manifest", "/tmp/run123.json", "-m", "slow"]
    assert _digest_args(args) == ["--p11-module", "/x.so", "-m", "slow"]


def test_digest_args_drops_manifest_equals_form() -> None:
    args = ["--p11-manifest=/tmp/run123.json", "-k", "rsa"]
    assert _digest_args(args) == ["-k", "rsa"]


# -- digest sensitivity --


def test_digest_stable_for_same_inputs() -> None:
    d1 = _collection_inputs_digest(_SMALL_TARGET, _ARGS)
    d2 = _collection_inputs_digest(_SMALL_TARGET, _ARGS)
    assert d1 is not None and d1 == d2


def test_digest_changes_with_args() -> None:
    base = _collection_inputs_digest(_SMALL_TARGET, _ARGS)
    other = _collection_inputs_digest(_SMALL_TARGET, [*_ARGS, "-m", "slow"])
    assert base != other


def test_digest_changes_with_targets() -> None:
    base = _collection_inputs_digest(_SMALL_TARGET, _ARGS)
    other = _collection_inputs_digest(["src/pkcs11_check/testcases/test_init.py"], _ARGS)
    assert base != other


def test_digest_changes_when_input_file_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probe = tmp_path / "probe.py"
    probe.write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(col, "_iter_input_files", lambda _override=None: [probe])
    before = _collection_inputs_digest(_SMALL_TARGET, _ARGS)
    probe.write_text("x = 2  # changed size + mtime\n", encoding="utf-8")
    after = _collection_inputs_digest(_SMALL_TARGET, _ARGS)
    assert before is not None and before != after


def test_digest_changes_with_child_data_dir(tmp_path: Path) -> None:
    """The collecting child's PKCS11_CHECK_DATA_DIR is a digest input.

    The digest runs in the parent but collection runs in the child: without
    this, two children with different data dirs alias to one cache entry and
    fetch-then-test ordering goes stale (regression: the published-artifact
    fetch-then-test ordering test).
    """
    empty = tmp_path / "empty-data"
    empty.mkdir()
    fetched = tmp_path / "fetched-data"
    fetched.mkdir()
    base = _collection_inputs_digest(_SMALL_TARGET, _ARGS)
    assert base != _collection_inputs_digest(_SMALL_TARGET, _ARGS, str(empty))
    assert _collection_inputs_digest(_SMALL_TARGET, _ARGS, str(empty)) != _collection_inputs_digest(
        _SMALL_TARGET, _ARGS, str(fetched)
    )


# -- round-trip correctness --


def test_cache_hit_matches_fresh_collection() -> None:
    cache_dir = _collection_cache_dir()
    assert cache_dir is not None, "expected a private collection cache dir in the test env"
    shutil.rmtree(cache_dir, ignore_errors=True)
    cold = collect_pytest_item_metadata(_SMALL_TARGET, _ARGS)  # populates cache
    warm = collect_pytest_item_metadata(_SMALL_TARGET, _ARGS)  # served from cache
    assert cold == warm
    assert len(cold) > 0


def test_env_bypass_recollects(monkeypatch: pytest.MonkeyPatch) -> None:
    fresh = collect_pytest_item_metadata(_SMALL_TARGET, _ARGS)
    monkeypatch.setenv("PKCS11_CHECK_NO_COLLECTION_CACHE", "1")
    bypassed = collect_pytest_item_metadata(_SMALL_TARGET, _ARGS)
    assert fresh == bypassed


def test_cwd_collections_do_not_share_cache_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One relative target under different cwds collects distinctly.

    Same process, cache on, alpha-then-beta: the child resolves the
    relative target against its own cwd, which the parent-side digest
    cannot see — sharing the entry would serve alpha's ids for beta.
    """
    cache_home = tmp_path / "cache-home"
    cache_home.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
    monkeypatch.setenv("LOCALAPPDATA", str(cache_home))  # win32 cache root
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    alpha = tmp_path / "alpha"
    beta = tmp_path / "beta"
    alpha.mkdir()
    beta.mkdir()
    (alpha / "test_one.py").write_text("def test_alpha(): pass\n", encoding="utf-8")
    (beta / "test_one.py").write_text("def test_beta(): pass\n", encoding="utf-8")
    env = dict(os.environ)
    env.pop("PYTEST_ADDOPTS", None)
    first = collect_pytest_item_metadata(["test_one.py"], _ARGS, env=env, cwd=alpha)
    second = collect_pytest_item_metadata(["test_one.py"], _ARGS, env=env, cwd=beta)
    assert [item.nodeid for item in first] == ["test_one.py::test_alpha"]
    assert [item.nodeid for item in second] == ["test_one.py::test_beta"]
