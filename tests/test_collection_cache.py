"""Regression tests for the content-addressed collection-metadata cache.

The collection-metadata cache must be correct-by-construction -- a hit returns collection identical
to a fresh --collect-only, and ANY change to a collection-affecting input (source
file, vendor data, collection args, versions) must change the digest so a stale
cache can never drop or alter a test.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import collection as col
from pkcs11_check.core.collection import (
    _collection_cache_dir,
    _collection_inputs_digest,
    _digest_args,
    collect_pytest_item_metadata,
)
from pkcs11_check.core.preflight import CapabilityManifest, capability_identity_v1
from pkcs11_check.raw.types_std import CKF_DIGEST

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


# -- capability identity (CI1: the --collect-only child consults --p11-manifest
# via pytest_generate_tests, so manifest CONTENT is a digest input; only the
# volatile per-run tmp PATH stays out of the digest) --


def _synthetic_manifest(
    *,
    mechanisms: list[str],
    mechanism_info: dict[str, dict[str, Any]],
    interface_version: str | None = "3.0",
    functions: list[str] | None = None,
    **overrides: Any,
) -> dict[str, Any]:
    """A synthetic capability manifest payload (no provider needed)."""
    payload: dict[str, Any] = {
        "status": "ok",
        "module_path": "/fake/p11.so",
        "requested_interface": "auto",
        "interface_version": interface_version,
        "slot_index": 0,
        "slot_count": 1,
        "mechanisms": list(mechanisms),
        "functions": list(functions or []),
        "mechanism_info": {name: dict(info) for name, info in mechanism_info.items()},
    }
    payload.update(overrides)
    return payload


def _write_manifest(tmp_path: Path, name: str, payload: dict[str, Any]) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _digest_flags(value: int) -> dict[str, dict[str, Any]]:
    return {"CKM_SHA256": {"flags": value, "min_key_size": 0, "max_key_size": 0}}


def test_digest_changes_when_capability_manifest_content_changes(tmp_path: Path) -> None:
    """CI1: the digest keys on manifest content, not just the volatile path."""
    base = _write_manifest(
        tmp_path,
        "a.json",
        _synthetic_manifest(mechanisms=["CKM_SHA256"], mechanism_info=_digest_flags(0x400)),
    )
    changed = _write_manifest(
        tmp_path,
        "b.json",
        _synthetic_manifest(mechanisms=["CKM_SHA256"], mechanism_info=_digest_flags(0x000)),
    )
    added = _write_manifest(
        tmp_path,
        "c.json",
        _synthetic_manifest(
            mechanisms=["CKM_SHA256", "CKM_SHA_1"],
            mechanism_info={
                "CKM_SHA256": {"flags": 0x400, "min_key_size": 0, "max_key_size": 0},
                "CKM_SHA_1": {"flags": 0x400, "min_key_size": 0, "max_key_size": 0},
            },
        ),
    )
    renamed = _write_manifest(
        tmp_path, "renamed.json", json.loads(base.read_text(encoding="utf-8"))
    )
    digest_base = _collection_inputs_digest(_SMALL_TARGET, [*_ARGS, "--p11-manifest", str(base)])
    digest_changed = _collection_inputs_digest(
        _SMALL_TARGET, [*_ARGS, "--p11-manifest", str(changed)]
    )
    digest_added = _collection_inputs_digest(_SMALL_TARGET, [*_ARGS, "--p11-manifest", str(added)])
    digest_renamed = _collection_inputs_digest(
        _SMALL_TARGET, [*_ARGS, "--p11-manifest", str(renamed)]
    )
    assert digest_base is not None
    assert digest_changed != digest_base
    assert digest_added != digest_base
    assert digest_renamed == digest_base


def test_digest_missing_manifest_fails_clearly(tmp_path: Path) -> None:
    """CI1: a named-but-missing manifest must fail, never serve an old cache entry."""
    with pytest.raises(ValueError, match="capability manifest"):
        _collection_inputs_digest(
            _SMALL_TARGET, [*_ARGS, "--p11-manifest", str(tmp_path / "absent.json")]
        )


def test_digest_malformed_manifest_fails_clearly(tmp_path: Path) -> None:
    """CI1: a named-but-malformed manifest must fail, never serve an old cache entry."""
    bad = tmp_path / "bad.json"
    bad.write_text("{ not json", encoding="utf-8")
    with pytest.raises(ValueError, match="capability manifest"):
        _collection_inputs_digest(_SMALL_TARGET, [*_ARGS, "--p11-manifest", str(bad)])


def test_digest_error_manifest_fails_clearly(tmp_path: Path) -> None:
    """CI1: a non-ok manifest cannot drive collection; fail before any cache lookup."""
    failed = _write_manifest(
        tmp_path,
        "failed.json",
        _synthetic_manifest(
            mechanisms=[],
            mechanism_info={},
            status="error",
            error="No token present",
        ),
    )
    with pytest.raises(ValueError, match="capability manifest"):
        _collection_inputs_digest(_SMALL_TARGET, [*_ARGS, "--p11-manifest", str(failed)])


def test_cached_dynamic_collection_never_reuses_different_mechanism_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CI1: two manifests with different catalogs must collect different node IDs.

    End-to-end through a real --collect-only child: the target is parametrized
    by the plugin's pytest_generate_tests from the named manifest, so serving
    the first manifest's cache entry for the second would drop/alter tests.
    """
    cache_home = tmp_path / "cache-home"
    cache_home.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
    monkeypatch.setenv("LOCALAPPDATA", str(cache_home))  # win32 cache root
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    target = tmp_path / "testcases" / "test_mech_probe.py"
    _declare_suite(target.parent)
    target.write_text("def test_probe(mech_digest_entry):\n    pass\n", encoding="utf-8")
    manifest_a = _write_manifest(
        tmp_path,
        "a.json",
        _synthetic_manifest(
            mechanisms=["CKM_SHA256"],
            mechanism_info={
                "CKM_SHA256": {"flags": int(CKF_DIGEST), "min_key_size": 0, "max_key_size": 0}
            },
        ),
    )
    manifest_b = _write_manifest(
        tmp_path,
        "b.json",
        _synthetic_manifest(
            mechanisms=["CKM_SHA_1"],
            mechanism_info={
                "CKM_SHA_1": {"flags": int(CKF_DIGEST), "min_key_size": 0, "max_key_size": 0}
            },
        ),
    )
    env = dict(os.environ)
    env.pop("PYTEST_ADDOPTS", None)
    args_a = [*_ARGS, "--p11-module", "/nonexistent/p11.so", "--p11-manifest", str(manifest_a)]
    args_b = [*_ARGS, "--p11-module", "/nonexistent/p11.so", "--p11-manifest", str(manifest_b)]
    first = collect_pytest_item_metadata([str(target)], args_a, env=env)
    second = collect_pytest_item_metadata([str(target)], args_b, env=env)
    first_ids = [item.nodeid for item in first]
    second_ids = [item.nodeid for item in second]
    # W3: heads are rootdir-relative on POSIX but absolute on
    # cross-drive Windows CI (item_nodeid restores the path pytest
    # drops when the target drive differs from the cwd drive); the
    # CI1 signal is the parametrized tail -- what the manifest
    # content decides -- plus head agreement (same file collected
    # under both catalogs).
    assert [nid.partition("::")[2] for nid in first_ids] == ["test_probe[CKM_SHA256]"]
    assert [nid.partition("::")[2] for nid in second_ids] == ["test_probe[CKM_SHA_1]"]
    first_heads = [nid.partition("::")[0].replace("\\", "/") for nid in first_ids]
    second_heads = [nid.partition("::")[0].replace("\\", "/") for nid in second_ids]
    assert first_heads == second_heads
    assert all(head.endswith("test_mech_probe.py") for head in first_heads)


def test_catalog_tail_compare_accepts_windows_absolute_heads() -> None:
    """W3 pin: the CI1 tail compare holds for the Windows absolute-id shape.

    Pasted from the smoke-windows failure: cross-drive collection (cwd
    on D:, target under %TEMP% on C:) yields absolute heads via
    item_nodeid. The catalog test compares tails plus head agreement,
    never full ids, so both shapes pass.
    """
    win_first = (
        "C:/Users/runneradmin/AppData/Local/Temp/pytest-of-runneradmin/pytest-0/"
        "test_cached_dynamic_collection0/test_mech_probe.py::test_probe[CKM_SHA256]"
    )
    assert win_first != "test_mech_probe.py::test_probe[CKM_SHA256]"
    assert win_first.partition("::")[2] == "test_probe[CKM_SHA256]"
    assert win_first.partition("::")[0].endswith("test_mech_probe.py")


def _identity_manifest(**overrides: Any) -> CapabilityManifest:
    payload = _synthetic_manifest(
        mechanisms=["CKM_SHA256"],
        mechanism_info={
            "CKM_SHA256": {"flags": 0x400, "min_key_size": 0, "max_key_size": 0},
        },
        functions=["C_Digest"],
    )
    payload.update(overrides)
    return CapabilityManifest(**payload)


def test_capability_identity_renamed_equal_content_is_equal() -> None:
    """CI1: provenance renames (path/slot/process/error text) do not perturb identity."""
    base = _identity_manifest()
    renamed = _identity_manifest(
        module_path="/other/slot/p11.so",
        slot_index=3,
        slot_count=7,
        requested_interface="v3.0",
        error="some probe text",
        reason="module_unloadable",
        process_observation={"pid": 1234},
    )
    assert capability_identity_v1(renamed) == capability_identity_v1(base)
    assert capability_identity_v1(renamed).digest() == capability_identity_v1(base).digest()


def test_capability_identity_consumed_content_change_differs() -> None:
    """CI1: every consumed field (catalog/advertised/functions/interface) rekeys."""
    base = capability_identity_v1(_identity_manifest())
    variants = [
        _identity_manifest(
            mechanism_info={"CKM_SHA256": {"flags": 0x100, "min_key_size": 0, "max_key_size": 0}}
        ),
        _identity_manifest(
            mechanism_info={"CKM_SHA256": {"flags": 0x400, "min_key_size": 8, "max_key_size": 0}}
        ),
        _identity_manifest(
            mechanisms=["CKM_SHA256", "CKM_SHA_1"],
            mechanism_info={
                "CKM_SHA256": {"flags": 0x400, "min_key_size": 0, "max_key_size": 0},
                "CKM_SHA_1": {"flags": 0x400, "min_key_size": 0, "max_key_size": 0},
            },
        ),
        _identity_manifest(mechanisms=["CKM_SHA256", "CKM_VENDOR_X"]),
        _identity_manifest(functions=["C_Digest", "C_Sign"]),
        _identity_manifest(interface_version="3.1"),
    ]
    for variant in variants:
        assert capability_identity_v1(variant) != base


def test_capability_identity_key_spelling_is_consumed() -> None:
    """CI1: "renamed" means the manifest file, not mechanism keys: the key
    spelling feeds collected param IDs, so short vs CKM_ spellings differ."""
    full = _identity_manifest()
    short = _identity_manifest(
        mechanisms=["SHA256"],
        mechanism_info={"SHA256": {"flags": 0x400, "min_key_size": 0, "max_key_size": 0}},
    )
    assert capability_identity_v1(short) != capability_identity_v1(full)


def test_capability_identity_error_entry_is_not_equivalence() -> None:
    """CI1: a per-mechanism probe error is not proof of default-zero flags;
    error presence rekeys, error TEXT does not (raw text is excluded)."""
    base = capability_identity_v1(_identity_manifest())
    errored = capability_identity_v1(
        _identity_manifest(
            mechanism_info={"CKM_SHA256": {"error": "C_GetMechanismInfo crashed: boom"}}
        )
    )
    reworded = capability_identity_v1(
        _identity_manifest(mechanism_info={"CKM_SHA256": {"error": "totally different wording"}})
    )
    assert errored != base
    assert reworded == errored


def test_capability_identity_rejects_ambiguous_dual_spelling() -> None:
    """CX10: two spellings of one mechanism fail loud (input order would decide flags)."""
    conflicting = _identity_manifest(
        mechanisms=["AES_CBC", "CKM_AES_CBC"],
        mechanism_info={
            "AES_CBC": {"flags": 0x100, "min_key_size": 16, "max_key_size": 32},
            "CKM_AES_CBC": {"flags": 0x400, "min_key_size": 16, "max_key_size": 32},
        },
    )
    with pytest.raises(ValueError, match="ambiguous"):
        capability_identity_v1(conflicting)
    identical = _identity_manifest(
        mechanisms=["AES_CBC", "CKM_AES_CBC"],
        mechanism_info={
            "AES_CBC": {"flags": 0x100, "min_key_size": 16, "max_key_size": 32},
            "CKM_AES_CBC": {"flags": 0x100, "min_key_size": 16, "max_key_size": 32},
        },
    )
    with pytest.raises(ValueError, match="ambiguous"):
        capability_identity_v1(identical)


def test_capability_identity_unconsumed_unknown_key_is_equal() -> None:
    """CI1: an unknown mechanism_info key outside the advertised list is
    dropped by catalog construction, so it cannot perturb identity."""
    base = _identity_manifest()
    with_unknown = _identity_manifest(
        mechanism_info={
            "CKM_SHA256": {"flags": 0x400, "min_key_size": 0, "max_key_size": 0},
            "CKM_UNKNOWN_VENDOR_9Z": {"flags": 0x1, "min_key_size": 0, "max_key_size": 0},
        }
    )
    assert capability_identity_v1(with_unknown) == capability_identity_v1(base)


# -- S31: a mid-collection snapshot swap must not poison the cache --
#
# The planner hashes snapshot A, the collection child then observes
# replacement B. Publishing B's items under A's digest serves B's cases
# for A on every later warm hit. Publication must be gated on the
# collected snapshot still digesting to the cache key.


def _s31_env() -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PKCS11_CHECK_NO_COLLECTION_CACHE", None)
    env.pop("PYTEST_ADDOPTS", None)
    return env


def _s31_item(nodeid: str, target: Path) -> col.CollectedPytestItem:
    return col.CollectedPytestItem(nodeid=nodeid, file_path=str(target), markers=[])


def test_snapshot_swap_during_collection_does_not_poison_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S31: planner hashes A, child collects B -> B never caches under A."""
    cache_dir = tmp_path / "collection-cache"
    cache_dir.mkdir()
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: cache_dir)
    target = tmp_path / "test_x.py"
    target.write_text("def test_placeholder(): pass\n", encoding="utf-8")
    items_a = [
        _s31_item("test_x.py::test_a1", target),
        _s31_item("test_x.py::test_a2", target),
    ]
    items_b = [_s31_item("test_x.py::test_b1", target)]
    state: dict[str, Any] = {
        "digest": "digest-a",
        "swap": True,
        "calls": 0,
        "items": items_b,
    }

    def fake_digest(*args: Any, **kwargs: Any) -> str:
        return str(state["digest"])

    def fake_helper(*args: Any, **kwargs: Any) -> tuple[Any, ...]:
        state["calls"] = int(state["calls"]) + 1
        if bool(state["swap"]):
            state["digest"] = "digest-b"
        return state["items"], [], col._synthetic_incomplete_completion(0)

    monkeypatch.setattr(col, "_collection_inputs_digest", fake_digest)
    monkeypatch.setattr(col, "_run_collection_helper", fake_helper)

    collected, _ = col.collect_pytest_items_with_skips([str(target)], [], env=_s31_env())
    assert collected == items_b, "the child collected B; the caller sees B"
    assert not (cache_dir / "digest-a.json").exists(), "B cached under A's digest (S31)"

    # A is restored: the warm path must recollect A, never serve B.
    state["digest"] = "digest-a"
    state["swap"] = False
    state["items"] = items_a
    calls_before = int(state["calls"])
    warm, _ = col.collect_pytest_items_with_skips([str(target)], [], env=_s31_env())
    assert warm == items_a
    assert int(state["calls"]) == calls_before + 1, "warm path served poisoned B without collecting"


def test_stable_snapshot_still_publishes_cache_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Control: an unchanged snapshot still caches and hits warm."""
    cache_dir = tmp_path / "collection-cache"
    cache_dir.mkdir()
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: cache_dir)
    target = tmp_path / "test_x.py"
    target.write_text("def test_placeholder(): pass\n", encoding="utf-8")
    items = [_s31_item("test_x.py::test_one", target)]
    calls = 0

    def fake_helper(*args: Any, **kwargs: Any) -> tuple[Any, ...]:
        nonlocal calls
        calls += 1
        return items, [], col._synthetic_incomplete_completion(0)

    monkeypatch.setattr(col, "_collection_inputs_digest", lambda *a, **k: "digest-stable")
    monkeypatch.setattr(col, "_run_collection_helper", fake_helper)

    first, _ = col.collect_pytest_items_with_skips([str(target)], [], env=_s31_env())
    assert first == items
    assert (cache_dir / "digest-stable.json").exists()
    second, _ = col.collect_pytest_items_with_skips([str(target)], [], env=_s31_env())
    assert second == items
    assert calls == 1, "second call must be a warm cache hit"


@pytest.mark.parametrize("mode", ["none", "value_error"])
def test_unusable_revalidation_skips_cache_publication(
    mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """S31: no usable revalidation digest -> items returned, nothing cached."""
    cache_dir = tmp_path / "collection-cache"
    cache_dir.mkdir()
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: cache_dir)
    target = tmp_path / "test_x.py"
    target.write_text("def test_placeholder(): pass\n", encoding="utf-8")
    items = [_s31_item("test_x.py::test_one", target)]
    digest_calls = 0

    def fake_digest(*args: Any, **kwargs: Any) -> str | None:
        nonlocal digest_calls
        digest_calls += 1
        if digest_calls == 1:
            return "digest-a"
        if mode == "none":
            return None
        raise ValueError("capability manifest became malformed")

    monkeypatch.setattr(col, "_collection_inputs_digest", fake_digest)
    monkeypatch.setattr(
        col,
        "_run_collection_helper",
        lambda *a, **k: (items, [], col._synthetic_incomplete_completion(0)),
    )

    collected, _ = col.collect_pytest_items_with_skips([str(target)], [], env=_s31_env())
    assert collected == items
    assert not (cache_dir / "digest-a.json").exists()


# -- W2-F2: a --p11-manifest from in-scope config addopts drives the child
# (plugin generate_tests), so the digest must key it too --
#
# Pytest builds the manifest-bearing argv as ini-addopts + PYTEST_ADDOPTS +
# CLI (Config.parse prepends env first, then the -o-adjusted ini addopts),
# and store actions resolve last-wins, hence CLI > env > config. The child
# resolves a relative manifest against its CWD (plain Path(value), never
# against the config file's directory) and treats an empty value as falsy
# (live probe, capability none). The tests below pin each leg.


def _declare_suite(folder: Path) -> None:
    """Make ``folder`` the suite of a child: only its tests are parametrized."""
    folder.mkdir(exist_ok=True)
    (folder / "conftest.py").write_text(
        "from pathlib import Path\n\n"
        "from pkcs11_check import _plugin_state\n\n"
        "_plugin_state.get_testcases_root = lambda: Path(__file__).parent\n",
        encoding="utf-8",
    )


def _w2_mech_manifest(mechs: list[str]) -> dict[str, Any]:
    """Manifest payload driving mech_any_entry parametrization (no provider)."""
    return {
        "status": "ok",
        "module_path": "/nonexistent.so",
        "requested_interface": "auto",
        "interface_version": None,
        "slot_index": 0,
        "slot_count": 1,
        "mechanisms": list(mechs),
        "functions": [],
        "error": None,
        "reason": None,
        "mechanism_info": {m: {"flags": 0, "min_key_size": 16, "max_key_size": 32} for m in mechs},
        "process_observation": None,
    }


def _w2_config_with_manifest(
    tmp_path: Path, name: str, manifest: Path, *, separated: bool = True
) -> Path:
    """A pytest.ini whose addopts name the manifest (separated/attached form)."""
    # R23-4: quote the path: shlex would eat raw Windows backslashes.
    quoted = shlex.quote(str(manifest))
    flag = "--p11-manifest" if separated else f"--p11-manifest={quoted}"
    if separated:
        body = f"[pytest]\naddopts = {flag} {quoted}\n"
    else:
        body = f"[pytest]\naddopts = {flag}\n"
    config = tmp_path / name
    config.write_text(body, encoding="utf-8")
    return config


def test_w2_config_addopts_manifest_edit_rekeys_digest(tmp_path: Path) -> None:
    """W2-F2: editing a config-named manifest rekeys (separated/attached)."""
    for index, separated in enumerate((True, False)):
        case = tmp_path / f"case{index}"
        case.mkdir()
        target = case / "test_x.py"
        target.write_text("def test_x(mech_any_entry): pass\n", encoding="utf-8")
        manifest = case / "m.json"
        manifest.write_text(
            json.dumps(_w2_mech_manifest(["CKM_AES_CBC", "CKM_AES_GCM"])), encoding="utf-8"
        )
        _w2_config_with_manifest(case, "pytest.ini", manifest, separated=separated)
        before = _collection_inputs_digest([str(target)], _ARGS)
        assert before is not None
        manifest.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_CBC"])), encoding="utf-8")
        assert _collection_inputs_digest([str(target)], _ARGS) != before


def test_w2_config_manifest_serves_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """W2-F2 end-to-end: warm after a config-manifest edit matches fresh."""
    cache_home = tmp_path / "cache-home"
    cache_home.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
    monkeypatch.setenv("LOCALAPPDATA", str(cache_home))  # win32 cache root
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    monkeypatch.chdir(tmp_path)
    _declare_suite(tmp_path / "testcases")
    (tmp_path / "testcases" / "test_mech.py").write_text(
        "def test_x(mech_any_entry): pass\n", encoding="utf-8"
    )
    manifest = tmp_path / "m.json"
    manifest.write_text(
        json.dumps(_w2_mech_manifest(["CKM_AES_CBC", "CKM_AES_GCM"])), encoding="utf-8"
    )
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\naddopts = --p11-manifest m.json\n", encoding="utf-8"
    )
    env = dict(os.environ)
    env.pop("PYTEST_ADDOPTS", None)
    args = [*_ARGS, "--p11-module", "/nonexistent.so"]

    def _tails(fresh: bool) -> list[str]:
        probe_env = dict(env, PKCS11_CHECK_NO_COLLECTION_CACHE="1") if fresh else env
        items = collect_pytest_item_metadata(["."], args, env=probe_env)
        return sorted(item.nodeid.partition("::")[2] for item in items)

    assert _tails(fresh=False) == ["test_x[CKM_AES_CBC]", "test_x[CKM_AES_GCM]"]
    manifest.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_CBC"])), encoding="utf-8")
    assert _tails(fresh=False) == ["test_x[CKM_AES_CBC]"]
    assert _tails(fresh=False) == _tails(fresh=True)


def test_w2_manifest_precedence_cli_over_env_over_config(tmp_path: Path) -> None:
    """W2-F2: effective manifest resolves CLI args > env > config addopts."""
    manifest_a = _write_manifest(
        tmp_path,
        "a.json",
        _synthetic_manifest(mechanisms=["CKM_SHA256"], mechanism_info=_digest_flags(0x400)),
    )
    manifest_b = _write_manifest(
        tmp_path,
        "b.json",
        _synthetic_manifest(mechanisms=["CKM_SHA256"], mechanism_info=_digest_flags(0x100)),
    )
    manifest_c = _write_manifest(
        tmp_path,
        "c.json",
        _synthetic_manifest(mechanisms=["CKM_SHA256"], mechanism_info=_digest_flags(0x000)),
    )
    part = col._capability_digest_part
    cli_only = part(["--p11-manifest", str(manifest_a)], [], [])
    env_only = part([], ["--p11-manifest", str(manifest_b)], [])
    assert cli_only != env_only
    # CLI wins over env and config; env wins over config; config alone keys.
    both = part(["--p11-manifest", str(manifest_a)], ["--p11-manifest", str(manifest_b)], [])
    assert both == cli_only
    config = _w2_config_with_manifest(tmp_path, "pytest.ini", manifest_c)
    assert (
        part(["--p11-manifest", str(manifest_a)], ["--p11-manifest", str(manifest_b)], [config])
        == cli_only
    )
    assert part([], ["--p11-manifest", str(manifest_b)], [config]) == env_only
    config_only = part([], [], [config])
    assert config_only is not None and config_only != "capability=none"
    assert config_only != cli_only and config_only != env_only
    assert part([], [], []) == "capability=none"


def test_w2_config_manifest_disagreement_bypasses_digest(tmp_path: Path) -> None:
    """W2-F2: two in-scope configs naming different manifests bypass."""
    case = tmp_path / "case"
    target_dir = case / "a"
    target_dir.mkdir(parents=True)
    target = target_dir / "test_x.py"
    target.write_text("def test_x(): pass\n", encoding="utf-8")
    manifest_c = case / "mc.json"
    manifest_c.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_CBC"])), encoding="utf-8")
    manifest_o = case / "mo.json"
    manifest_o.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_GCM"])), encoding="utf-8")
    _w2_config_with_manifest(target_dir, "pytest.ini", manifest_c)
    other = case / "other"
    other.mkdir()
    _w2_config_with_manifest(other, "pytest.ini", manifest_o)
    assert _collection_inputs_digest([str(target)], [*_ARGS, str(other)]) is None


def test_w2_config_manifest_agreement_keys_digest(tmp_path: Path) -> None:
    """W2-F2 control: agreeing in-scope configs key one manifest, not bypass."""
    case = tmp_path / "case"
    target_dir = case / "a"
    target_dir.mkdir(parents=True)
    target = target_dir / "test_x.py"
    target.write_text("def test_x(): pass\n", encoding="utf-8")
    manifest = case / "m.json"
    manifest.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_CBC"])), encoding="utf-8")
    _w2_config_with_manifest(target_dir, "pytest.ini", manifest)
    other = case / "other"
    other.mkdir()
    _w2_config_with_manifest(other, "pytest.ini", manifest)
    before = _collection_inputs_digest([str(target)], [*_ARGS, str(other)])
    assert before is not None
    manifest.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_GCM"])), encoding="utf-8")
    assert _collection_inputs_digest([str(target)], [*_ARGS, str(other)]) != before


def test_w2_empty_manifest_value_means_live_probe(tmp_path: Path) -> None:
    """W2-F2: --p11-manifest= (attached/separated empty) keys capability none."""
    target = tmp_path / "test_x.py"
    target.write_text("def test_x(): pass\n", encoding="utf-8")
    plain = _collection_inputs_digest([str(target)], _ARGS)
    assert plain is not None
    assert _collection_inputs_digest([str(target)], [*_ARGS, "--p11-manifest="]) == plain
    assert _collection_inputs_digest([str(target)], [*_ARGS, "--p11-manifest", ""]) == plain
    # Non-empty missing/malformed still raises as today.
    with pytest.raises(ValueError, match="capability manifest"):
        _collection_inputs_digest(
            [str(target)], [*_ARGS, "--p11-manifest", str(tmp_path / "absent.json")]
        )
    bad = tmp_path / "bad.json"
    bad.write_text("{ not json", encoding="utf-8")
    with pytest.raises(ValueError, match="capability manifest"):
        _collection_inputs_digest([str(target)], [*_ARGS, "--p11-manifest", str(bad)])


def test_w2_child_empty_manifest_takes_live_probe_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """W2-F2: the child treats a falsy manifest option as a live probe.

    Pins the plugin contract the digest aligns with: "" behaves like
    None (live probe via resolve_cli_settings + run_preflight_subprocess,
    load_manifest never called); a named path loads the file instead.
    """
    import pkcs11_check._plugin_selection as selection

    ok_payload = _synthetic_manifest(mechanisms=["CKM_SHA256"], mechanism_info=_digest_flags(0x400))
    ok_manifest = CapabilityManifest(**ok_payload)
    calls: dict[str, int] = {"load": 0, "probe": 0}

    def fake_load(path: Path) -> CapabilityManifest:
        calls["load"] += 1
        return ok_manifest

    class _Merged:
        interface: str | None = "auto"
        slot: int = 0

    def fake_probe(*args: object, **kwargs: object) -> CapabilityManifest:
        calls["probe"] += 1
        return ok_manifest

    monkeypatch.setattr(selection, "load_manifest", fake_load)
    monkeypatch.setattr(selection, "resolve_cli_settings", lambda *a: _Merged())
    monkeypatch.setattr(selection, "run_preflight_subprocess", fake_probe)

    class _Config:
        def __init__(self, manifest_option: str | None) -> None:
            self.stash: dict[object, object] = {selection._MANIFEST_KEY: None}
            self._manifest_option = manifest_option

        def getoption(self, name: str, default: object = None) -> object:
            if name == "p11_module":
                return "/fake/p11.so"
            if name == "p11_manifest":
                return self._manifest_option
            return default

    for falsy in (None, ""):
        before = dict(calls)
        assert selection._ensure_manifest(_Config(falsy)) is ok_manifest  # type: ignore[arg-type]
        assert calls["probe"] == before["probe"] + 1
        assert calls["load"] == before["load"]
    manifest_file = _write_manifest(tmp_path, "m.json", ok_payload)
    assert selection._ensure_manifest(_Config(str(manifest_file))) is ok_manifest  # type: ignore[arg-type]
    assert calls["load"] == 1


def test_w2_relative_config_manifest_resolves_from_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """W2-F2: a relative config manifest resolves against CWD in both legs.

    The digest and the child must agree: a/pytest.ini naming bare
    "m.json" means <cwd>/m.json, never a/m.json. Distinct catalogs at
    the two spellings prove which file each leg read.
    """
    case = tmp_path / "case"
    sub = case / "testcases"
    sub.mkdir(parents=True)
    _declare_suite(sub)
    (sub / "test_mech.py").write_text("def test_x(mech_any_entry): pass\n", encoding="utf-8")
    (sub / "pytest.ini").write_text("[pytest]\naddopts = --p11-manifest m.json\n", encoding="utf-8")
    root_manifest = case / "m.json"
    root_manifest.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_GCM"])), encoding="utf-8")
    sub_manifest = sub / "m.json"
    sub_manifest.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_CBC"])), encoding="utf-8")
    monkeypatch.chdir(case)
    before = _collection_inputs_digest(["testcases/test_mech.py"], _ARGS)
    assert before is not None
    # The CWD spelling drives the digest; the config-dir spelling is inert.
    root_manifest.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_CBC"])), encoding="utf-8")
    assert _collection_inputs_digest(["testcases/test_mech.py"], _ARGS) != before
    root_manifest.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_GCM"])), encoding="utf-8")
    assert _collection_inputs_digest(["testcases/test_mech.py"], _ARGS) == before
    sub_manifest.write_text(
        json.dumps(_w2_mech_manifest(["CKM_AES_GCM", "CKM_AES_CBC"])), encoding="utf-8"
    )
    assert _collection_inputs_digest(["testcases/test_mech.py"], _ARGS) == before
    # The child reads the same CWD spelling: GCM tails, never CBC-only.
    cache_home = tmp_path / "cache-home"
    cache_home.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
    monkeypatch.setenv("LOCALAPPDATA", str(cache_home))  # win32 cache root
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    env = dict(os.environ)
    env.pop("PYTEST_ADDOPTS", None)
    items = collect_pytest_item_metadata(
        ["testcases/test_mech.py"], [*_ARGS, "--p11-module", "/nonexistent.so"], env=env
    )
    assert sorted(item.nodeid.partition("::")[2] for item in items) == ["test_x[CKM_AES_GCM]"]


def test_w2_override_ini_addopts_replaces_file_manifest(tmp_path: Path) -> None:
    """W2-F2: -o addopts=... replaces file addopts, so a clash bypasses."""
    case = tmp_path / "case"
    case.mkdir()
    target = case / "test_x.py"
    target.write_text("def test_x(): pass\n", encoding="utf-8")
    manifest_file = case / "file.json"
    manifest_file.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_CBC"])), encoding="utf-8")
    manifest_o = case / "o.json"
    manifest_o.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_GCM"])), encoding="utf-8")
    _w2_config_with_manifest(case, "pytest.ini", manifest_file)
    # R23-4: quote the path: shlex would eat raw Windows backslashes.
    override = [f"--override-ini=addopts=--p11-manifest {shlex.quote(str(manifest_o))}"]
    assert _collection_inputs_digest([str(target)], [*_ARGS, *override]) is None


def test_w2_override_ini_addopts_alone_keys_manifest(tmp_path: Path) -> None:
    """W2-F2: -o addopts naming a manifest keys it when the file is silent."""
    case = tmp_path / "case"
    case.mkdir()
    target = case / "test_x.py"
    target.write_text("def test_x(): pass\n", encoding="utf-8")
    manifest = case / "o.json"
    manifest.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_GCM"])), encoding="utf-8")
    (case / "pytest.ini").write_text("[pytest]\naddopts = -k test_x\n", encoding="utf-8")
    # R23-4: quote the path: shlex would eat raw Windows backslashes.
    override = ["-o", f"addopts=--p11-manifest {shlex.quote(str(manifest))}"]
    before = _collection_inputs_digest([str(target)], [*_ARGS, *override])
    assert before is not None
    manifest.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_CBC"])), encoding="utf-8")
    assert _collection_inputs_digest([str(target)], [*_ARGS, *override]) != before


def test_w2_override_ini_other_key_leaves_file_manifest(tmp_path: Path) -> None:
    """W2-F2: -o for a non-addopts key leaves the file manifest standing."""
    case = tmp_path / "case"
    case.mkdir()
    target = case / "test_x.py"
    target.write_text("def test_x(): pass\n", encoding="utf-8")
    manifest = case / "m.json"
    manifest.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_GCM"])), encoding="utf-8")
    _w2_config_with_manifest(case, "pytest.ini", manifest)
    override = ["-o", "cache_dir=/tmp/w2-other-key"]
    before = _collection_inputs_digest([str(target)], [*_ARGS, *override])
    assert before is not None
    manifest.write_text(json.dumps(_w2_mech_manifest(["CKM_AES_CBC"])), encoding="utf-8")
    assert _collection_inputs_digest([str(target)], [*_ARGS, *override]) != before


# -- W2-M1: no targets means pytest falls back to CWD configs the digest
# cannot see, so bypass rather than key a CWD-independent digest --


def test_w2_empty_targets_bypass_cache(tmp_path: Path) -> None:
    """W2-M1: an empty targets list never takes a cache digest."""
    assert _collection_inputs_digest([], []) is None
    assert _collection_inputs_digest([], _ARGS) is None
    manifest = _write_manifest(
        tmp_path,
        "m.json",
        _synthetic_manifest(mechanisms=["CKM_SHA256"], mechanism_info=_digest_flags(0x400)),
    )
    assert _collection_inputs_digest([], [*_ARGS, "--p11-manifest", str(manifest)]) is None
    assert (
        _collection_inputs_digest([], [*_ARGS, "--p11-manifest", str(tmp_path / "absent.json")])
        is None
    )
