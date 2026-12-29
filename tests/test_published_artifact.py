"""Published-artifact tests: install integrity, entry points, fetch-then-test order.

These are the assertions the manual TestPyPI validation pass showed were missing:
they run in the ordinary meta-test suite AND in the post-publish gate
(`.github/workflows/pypi-gate.yml`), which executes this file from outside
its checkout against the index-installed package. So every path here resolves
through the *imported* `pkcs11_check` package (package origin, shipped manifest),
never through the source checkout, and the file needs nothing beyond the runtime
dependencies (no yaml, no git).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from functools import partial
from importlib.metadata import PackageNotFoundError, entry_points, version
from pathlib import Path
from typing import Any

import pytest
import typer
from typer.main import get_command

import pkcs11_check
from pkcs11_check import __version__
from pkcs11_check.cli.app import app
from pkcs11_check.core.collection import CollectedPytestItem, collect_pytest_item_metadata
from pkcs11_check.testcases.data import SOURCES_TOML
from tests._native_cc import native_compiler
from tests._plain_cli_runner import PlainCliRunner

runner = PlainCliRunner()

# Resolved through the imported package so the gate (installed layout) and the
# dev suite (editable layout) both target the testcases they actually import.
_HMAC_MODULE = (
    Path(pkcs11_check.__file__).resolve().parent
    / "testcases"
    / "wycheproof"
    / "test_wycheproof_hmac.py"
)

_CANONICAL_VERSION = re.compile(
    r"^[0-9]+\.[0-9]+\.[0-9]+(?:rc[1-9][0-9]*|\.dev(?:0|[1-9][0-9]*))?$"
)


def _distribution_version() -> str:
    """Installed `pkcs11-check` dist version, or skip when no metadata exists.

    Under PKCS11_CHECK_GATE_STRICT (set by the PyPI gate, whose pip
    install always writes metadata) a missing distribution is a failure:
    skipping there would let a broken install stay green.
    """
    try:
        return version("pkcs11-check")
    except PackageNotFoundError:
        if os.environ.get("PKCS11_CHECK_GATE_STRICT"):
            pytest.fail("pkcs11-check distribution metadata is not installed")
        pytest.skip("pkcs11-check distribution metadata is not installed")


def test_version_stamp_is_canonical_and_matches_distribution() -> None:
    """Install integrity: the `__version__` stamp agrees with dist metadata."""
    assert _CANONICAL_VERSION.match(__version__), __version__
    assert _distribution_version() == __version__


def test_console_scripts_are_registered() -> None:
    """Install integrity: both console shims resolve to installed entry points."""
    _distribution_version()  # skip when there is no metadata to read
    scripts = {e.name: e for e in entry_points(group="console_scripts")}
    for name, value in (
        ("pkcs11-check", "pkcs11_check.cli.app:main"),
        ("pkcs11-check-report", "pkcs11_check.report.__main__:main"),
    ):
        entry = scripts.get(name)
        assert entry is not None, f"console script {name!r} is missing"
        assert entry.value == value, entry.value
        # A string match alone would pass with a deleted/renamed target.
        assert callable(entry.load()), f"console script {name!r} does not load"


def test_every_cli_command_loads() -> None:
    """Command modules are imported on first use, so `version` alone proves none of them."""
    group: Any = get_command(app)
    ctx = typer.Context(group)
    names = group.list_commands(ctx)
    assert "test" in names
    for name in names:
        callback = group.get_command(ctx, name).callback
        assert callback is not None and not isinstance(callback, partial), name


def test_pytest11_entry_point_loads_the_plugin() -> None:
    """Entry-point registration: the pytest plugin resolves and exposes hooks."""
    _distribution_version()  # skip when there is no metadata to read
    plugin_entry = next(
        (e for e in entry_points(group="pytest11") if e.name == "pkcs11-check"), None
    )
    assert plugin_entry is not None, "pytest11 entry point 'pkcs11-check' is missing"
    assert plugin_entry.value == "pkcs11_check.plugin", plugin_entry.value
    # Another distribution could register the same name and mask a missing one.
    assert plugin_entry.dist is not None
    assert plugin_entry.dist.metadata["Name"] == "pkcs11-check"
    plugin = plugin_entry.load()
    assert callable(plugin.pytest_addoption), "plugin exposes no pytest_addoption hook"
    assert callable(plugin.pytest_configure), "plugin exposes no pytest_configure hook"


def _manifest_source_names() -> list[str]:
    """Vendor source names from the SHIPPED manifest (no checkout, no network)."""
    assert SOURCES_TOML.is_file(), f"shipped manifest is missing: {SOURCES_TOML}"
    manifest = tomllib.loads(SOURCES_TOML.read_text(encoding="utf-8"))
    names = sorted(manifest)
    assert names, "shipped manifest lists no sources"
    return names


def test_fetch_data_status_distinguishes_missing_and_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ordering primitive: `--status` reports per-source missing vs fetched."""
    monkeypatch.chdir(tmp_path)  # status output names only the data dir, never the cwd
    names = _manifest_source_names()
    empty = tmp_path / "empty-data"
    empty.mkdir()

    missing = runner.invoke(app, ["fetch-data", "--status", "--data-dir", str(empty)])
    assert missing.exit_code == 0, missing.output
    for name in names:
        assert name in missing.output
        assert f"(pkcs11-check fetch-data {name})" in missing.output

    for name in names:
        (empty / name).mkdir()
    present = runner.invoke(app, ["fetch-data", "--status", "--data-dir", str(empty)])
    assert present.exit_code == 0, present.output
    for name in names:
        assert name in present.output
        assert f"(pkcs11-check fetch-data {name})" not in present.output


def _collect_hmac_items(data_dir: Path) -> list[CollectedPytestItem]:
    """Collect the HMAC vector module with `data_dir` as the only vector source."""
    assert _HMAC_MODULE.is_file(), f"shipped HMAC module is missing: {_HMAC_MODULE}"
    # Deliberately no PKCS11_CHECK_NO_COLLECTION_CACHE: the flip must prove
    # real fetch-then-test ordering through the production cache path (the
    # cache digest covers data-dir file mtimes/sizes, so distinct data dirs
    # can never alias — a stale hit here would be a product bug, not flakes).
    env = {
        **os.environ,
        "PKCS11_CHECK_DATA_DIR": str(data_dir),
    }
    # Must not raise: with vectors absent the suite skips, it never crashes.
    return collect_pytest_item_metadata([str(_HMAC_MODULE)], [], env=env)


# Two fresh-subprocess collections (each well under a second); the 180s
# allowance matches what the no-data guard needs for the same helper.
@pytest.mark.timeout(180)
def test_vector_suite_flips_from_skip_to_collected_when_data_appears(
    tmp_path: Path,
) -> None:
    """Fetch-then-test ordering: data presence flips the suite empty->executing.

    A synthetic one-vector file stands in for `fetch-data` (no network): with
    no data the module collects no vector cases, and once the vector file the
    fetch would have installed appears, the same module collects its case.
    """
    empty_data = tmp_path / "empty-data"
    empty_data.mkdir()
    before = _collect_hmac_items(empty_data)
    assert not any("tc1-valid" in item.nodeid for item in before), [i.nodeid for i in before]

    fetched = tmp_path / "fetched-data" / "wycheproof" / "testvectors_v1"
    fetched.mkdir(parents=True)
    # Three filename families, four cases each (12 labels): the exact
    # multiset -- including tc2, which sits outside the gate's fetched
    # slice, and tc10, whose label merely starts with "tc1" -- must
    # survive packaging and selection preparation intact.
    families = (
        "hmac_sha512_test.json",
        "hmac_sha512_224_test.json",
        "hmac_sha512_256_test.json",
    )
    cases = (
        (1, "valid", "tc1-valid"),
        (2, "valid", "tc2-valid"),
        (3, "invalid", "tc3-invalid"),
        (10, "valid", "tc10-valid"),
    )
    for filename in families:
        (fetched / filename).write_text(
            json.dumps(
                {
                    "testGroups": [
                        {
                            "tagSize": 128,
                            "tests": [
                                {
                                    "tcId": tc_id,
                                    "result": result,
                                    "key": "00",
                                    "msg": "00",
                                    "tag": "00",
                                }
                                for tc_id, result, _label in cases
                            ],
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
    after = _collect_hmac_items(tmp_path / "fetched-data")
    # File identity: every collected case resolves to the shipped HMAC
    # module itself, never a same-named impostor elsewhere on sys.path.
    assert after, "expected collected cases once data appears"
    for item in after:
        assert Path(item.file_path).resolve() == _HMAC_MODULE.resolve(), item.nodeid
    found = [
        (m.group(1), m.group(2))
        for item in after
        for m in [re.search(r"(hmac_sha512(?:_224|_256)?_test\.json):(tc\d+-\w+)", item.nodeid)]
        if m is not None
    ]
    expected = [(f, label) for f in families for _id, _res, label in cases]
    assert sorted(found) == sorted(expected), [i.nodeid for i in after]


# --- CI6a-minimum installed journey: plan -> execute -> merge ----------
#
# The journey runs the public CLI surface end to end: plan-shards
# (fabricated pin-consistent corpus per the CI3 pattern; real preflight
# against the QE3 fixture), then per-shard workers in separate roots
# with a relocated plan copy, then the strict merge. Execution and
# merge go through the real Typer app in-process. Receipts for
# wheel/sdist candidates are collected at Task 4 (CI6a admission);
# these controls are the local REDs those receipts must match by
# full case identity.

_REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def _journey_so(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if sys.platform == "win32":
        pytest.skip("QE3 host lane only; LLP64 lane is IN5d")
    strict = bool(os.environ.get("PKCS11_CHECK_GATE_STRICT"))
    compiler = native_compiler()
    if compiler is None:
        if strict:
            pytest.fail("no C compiler -- QE3 fixture unavailable (strict gate)")
        pytest.skip("no C compiler -- QE3 fixture unavailable")
    if not (_REPO_ROOT / "tests" / "native" / "contract_fixture.c").is_file():
        if strict:
            pytest.fail("QE3 fixture sources not present (strict gate)")
        pytest.skip("QE3 fixture sources not present (installed-package run)")
    out = tmp_path_factory.mktemp("qe3-journey") / "contract_fixture.so"
    result = subprocess.run(
        [
            compiler,
            "-shared",
            *(["-static-libgcc", "-static-libstdc++"] if sys.platform == "win32" else []),
            "-fPIC",
            "-Wno-cast-function-type",
            f"-I{_REPO_ROOT / 'third_party' / 'pkcs11-headers' / '3.2'}",
            "-o",
            str(out),
            str(_REPO_ROOT / "tests" / "native" / "contract_fixture.c"),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    return out


_JOURNEY_CALL = (
    "import ctypes\n"
    "import os\n"
    "from pathlib import Path\n\n"
    "from pkcs11_check.core.loader import load_module\n"
    "from pkcs11_check.raw.types_std import CK_INFO\n\n\n"
    "def _call_get_info():\n"
    '    raw = load_module(Path(os.environ["PKCS11_CHECK_JOURNEY_MODULE"])).raw\n'
    "    info = CK_INFO()\n"
    "    rv = raw.C_GetInfo(ctypes.byref(info))\n"
    "    assert rv == 0, rv\n"
    "    return rv\n"
)


def _journey_root(tmp_path: Path, *, failing: bool = False) -> Path:
    root = tmp_path / "root"
    root.mkdir(parents=True)
    (root / "test_one.py").write_text(
        _JOURNEY_CALL + "\ndef test_ok_one():\n    assert _call_get_info() == 0\n",
        encoding="utf-8",
    )
    body = "assert False" if failing else "assert True"
    (root / "test_two.py").write_text(
        _JOURNEY_CALL + f"\ndef test_ok_two():\n    _call_get_info()\n    {body}\n",
        encoding="utf-8",
    )
    return root


def _journey_worker(
    attempt_dir: Path,
    *,
    root: Path,
    module: Path,
    plan_dir: Path,
    shard_index: int,
    extra_env: dict[str, str] | None = None,
) -> Any:
    import pkcs11_check.cli.test_cmd as tc
    from pkcs11_check.cli.app import app

    # Scrub any ambient corpus dir: the explicit extra_env threading
    # must be what satisfies the worker corpus-drift gate.
    env = {
        **{k: v for k, v in os.environ.items() if k != "PKCS11_CHECK_DATA_DIR"},
        "PKCS11_CONTRACT_FIXTURE_MODE": "healthy",
        "PKCS11_CHECK_JOURNEY_MODULE": str(module),
        **(extra_env or {}),
    }
    argv = [
        "test",
        "--module",
        str(module),
        "--shard-plan",
        str(plan_dir),
        "--shard-index",
        str(shard_index),
        "--shard-attempt-id",
        f"journey-att-{shard_index}",
        "--shard-resource-id",
        f"journey-runner-{shard_index}",
        "--runtime-equivalence-sha256",
        "b" * 64,
        "--isolation",
        "file",
        "--output",
        "json",
        "--output-file",
        str(attempt_dir / "results.json"),
    ]
    attempt_dir.mkdir(parents=True, exist_ok=True)
    from pkcs11_check.core import call_counters as _cc

    _reset = getattr(_cc, "reset_for_tests", None)
    if _reset is not None:
        _reset()
    original_root = tc.get_testcases_root
    tc.get_testcases_root = lambda: root  # type: ignore[misc]
    saved = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update(env)
        return runner.invoke(app, argv)
    finally:
        os.environ.clear()
        os.environ.update(saved)
        tc.get_testcases_root = original_root  # type: ignore[misc]


def _journey_merge(plan_file: Path, shard_dirs: list[Path], out: Path) -> Any:
    from pkcs11_check.cli.app import app

    argv = ["--plan", str(plan_file), *[str(d) for d in shard_dirs], "--output", str(out)]
    return runner.invoke(app, ["merge-shards", *argv])


def _counter_totals(payload: dict) -> dict:
    """K-comparable counter totals: total_calls + per-bucket per-fn sums."""
    counters = payload.get("call_counters") or {}
    aggregated: dict[str, int] = {}
    by_module = counters.get("by_module") or {}
    # Merged shape wraps per-module blocks under a nested "by_module"
    # key; worker-payload shape maps module paths directly.
    inner_map = (
        by_module.get("by_module")
        if isinstance(by_module, dict) and isinstance(by_module.get("by_module"), dict)
        else by_module
    )
    for fn_block in (inner_map or {}).values():
        if isinstance(fn_block, dict):
            for bucket, bucket_block in (fn_block.get("buckets") or {}).items():
                for fn, fn_block in (bucket_block.get("by_fn") or {}).items():
                    by_rv = fn_block.get("by_rv") or {}
                    if by_rv:
                        for rv, rv_block in by_rv.items():
                            key = f"{bucket}:{fn}:{rv}"
                            # Real shape: {"name": ..., "count": int}.
                            aggregated[key] = aggregated.get(key, 0) + int(
                                rv_block.get("count", rv_block.get("calls", 0))
                            )
                    else:
                        key = f"{bucket}:{fn}"
                        aggregated[key] = aggregated.get(key, 0) + int(fn_block.get("calls", 0))
    return {
        "total_calls": counters.get("total_calls"),
        "by_bucket_fn_rv": aggregated,
        "complete": counters.get("complete"),
        "probes_lost": counters.get("probes_lost"),
    }


def _journey_plan(
    tmp_path: Path, module: Path, root: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, Any]:
    """Two-shard plan through the public plan-shards CLI.

    CI3 pattern: fabricated pin-consistent corpus (pins monkeypatched
    to match), disabled-baseline resolution stubbed empty; preflight
    is REAL against the contract fixture so worker capability
    admission compares like with like. Env is restored by monkeypatch;
    the corpus dir is returned and threaded explicitly into workers.
    """
    from pkcs11_check.cli import shard_cmd
    from pkcs11_check.cli.app import app
    from pkcs11_check.testcases.data import include_selection_hash

    def _pin(repo: str, include: list[str]) -> dict:
        return {
            "repo": repo,
            "commit": "0" * 40,
            "archive_sha256": "0" * 64,
            "fetched_at": "2026-01-01T00:00:00Z",
            "include": include,
        }

    pins = {
        "stub": _pin("example/stub", ["stub/"]),
        "x509-limbo": _pin("example/limbo", ["x509-limbo/"]),
        "acvp": _pin("example/acvp", ["gen-val/json-files/"]),
        "wycheproof": _pin("example/wycheproof", ["testvectors_v1/"]),
    }
    corpus = tmp_path / "corpus"
    (corpus / "stub").mkdir(parents=True)
    (corpus / "stub" / "vectors.json").write_text('{"a": 1}\n', encoding="utf-8")
    (corpus / "versions.json").write_text(
        json.dumps(
            {
                name: {**pin, "include_sha256": include_selection_hash(pin)}
                for name, pin in pins.items()
                if name != "x509-limbo"
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(shard_cmd, "_pin_manifest", lambda: pins)
    monkeypatch.setattr(shard_cmd, "resolve_disabled_nodeids", lambda **_kw: (set(), ""))
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(corpus))
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", "healthy")
    result = runner.invoke(
        app,
        [
            "plan-shards",
            "--shards",
            "2",
            "--testcases",
            str(root),
            "--module",
            str(module),
            "--runtime-equivalence-sha256",
            "b" * 64,
            "--isolation",
            "file",
            "--out",
            str(tmp_path / "plan"),
        ],
    )
    return corpus, result


def _run_journey(
    tmp_path: Path,
    module: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    failing: bool = False,
    flush_k: str | None = None,
    supply: tuple[int, ...] = (0, 1),
    relocate_plan: bool = True,
) -> tuple[Any, dict]:
    root = _journey_root(tmp_path, failing=failing)
    corpus_dir, plan_result = _journey_plan(tmp_path, module, root, monkeypatch)
    assert plan_result.exit_code == 0, plan_result.output
    plan_dir = tmp_path / "plan"
    if relocate_plan:
        relocated = tmp_path / "elsewhere" / "plan-copy"
        shutil.copytree(plan_dir, relocated)
        plan_dir = relocated
    extra_env = {"PKCS11_CHECK_DATA_DIR": str(corpus_dir)}
    if flush_k is not None:
        extra_env["PKCS11_CHECK_COUNTERS_FLUSH_K"] = flush_k
    attempt_dirs: list[Path] = []
    for shard_index in (0, 1):
        attempt_dir = tmp_path / f"worker{shard_index}" / "attempt"
        worker_root = _journey_root(tmp_path / f"wroot{shard_index}", failing=failing)
        result = _journey_worker(
            attempt_dir,
            root=worker_root,
            module=module,
            plan_dir=plan_dir,
            shard_index=shard_index,
            extra_env=extra_env,
        )
        expected_exit = 1 if (failing and shard_index == 1) else 0
        assert result.exit_code == expected_exit, result.output
        attempt_dirs.append(attempt_dir)
    out = tmp_path / "merged"
    supplied = [attempt_dirs[i] for i in supply]
    merge_result = _journey_merge(plan_dir / "plan.json", supplied, out)
    payload = (
        json.loads((out / "results.json").read_text(encoding="utf-8"))
        if (out / "results.json").exists()
        else {}
    )
    return merge_result, payload


@pytest.mark.timeout(300)
def test_installed_shard_plan_run_merge_roundtrip(tmp_path, _journey_so, monkeypatch) -> None:
    """CI6a journey: plan -> two workers (separate roots) -> merge from
    a relocated plan copy, exit 0; K=1 and K=100000 counters agree."""
    merge_result, payload = _run_journey(tmp_path, _journey_so, monkeypatch, flush_k="1")
    assert merge_result.exit_code == 0, merge_result.output
    assert payload["summary"]["passed"] == 2
    assert payload["summary"]["incomplete"] is False
    assert payload["shards"]["plan"]["missing_shard_ids"] == []
    counters_k1 = _counter_totals(payload)
    assert counters_k1["total_calls"], "counter evidence must be non-empty"
    assert counters_k1["complete"] is True
    assert counters_k1["probes_lost"] == 0
    assert sum(counters_k1["by_bucket_fn_rv"].values()) > 0, (
        "per-RV counter values must be non-empty"
    )
    # Each worker preflights the fixture's single slot and empty mechanism
    # list with a count and two fills per list. No PIN is configured, so it asks
    # once whether the token needs a login. File isolation attributes
    # the test body's C_GetInfo to session_provisioning.
    assert counters_k1["by_bucket_fn_rv"] == {
        "module_init:C_GetFunctionList:0": 2,
        "module_init:C_Initialize:0": 2,
        "preflight:C_Finalize:0": 2,
        "preflight:C_GetFunctionList:0": 2,
        "preflight:C_GetMechanismList:0": 6,
        "preflight:C_GetSlotList:0": 6,
        "preflight:C_GetTokenInfo:0": 2,
        "preflight:C_Initialize:0": 2,
        "session_provisioning:C_GetInfo:0": 2,
    }
    assert counters_k1["total_calls"] == 26
    assert any(
        key.startswith("preflight:") and value > 0
        for key, value in counters_k1["by_bucket_fn_rv"].items()
    ), "counted preflight must be folded into merged counters"

    merge_bigk, payload_bigk = _run_journey(
        tmp_path / "bigk", _journey_so, monkeypatch, flush_k="100000"
    )
    assert merge_bigk.exit_code == 0, merge_bigk.output
    assert _counter_totals(payload_bigk) == counters_k1


@pytest.mark.timeout(300)
def test_installed_shard_plan_lost_job_control(tmp_path, _journey_so, monkeypatch) -> None:
    """Lost job: healthy worker never supplied -> salvage bundle
    exit 1 naming the missing shard; the supplied shard's finding
    (seeded failure) is retained in the merged summary."""
    merge_result, payload = _run_journey(
        tmp_path, _journey_so, monkeypatch, failing=True, supply=(1,)
    )
    assert merge_result.exit_code == 1, merge_result.output
    assert payload["shards"]["plan"]["missing_shard_ids"] == [0]
    assert payload["summary"]["failed"] == 1
    assert payload["summary"]["passed"] == 0
    assert payload["summary"]["incomplete"] is True


@pytest.mark.timeout(300)
def test_installed_shard_plan_seeded_failure_control(tmp_path, _journey_so, monkeypatch) -> None:
    """Seeded failure: a failing test merges complete (not incomplete)
    at exit 1 with the failure counted -- never silent-complete."""
    merge_result, payload = _run_journey(tmp_path, _journey_so, monkeypatch, failing=True)
    assert merge_result.exit_code == 1, merge_result.output
    assert payload["summary"]["failed"] == 1
    assert payload["summary"]["incomplete"] is False
    assert payload["shards"]["plan"]["missing_shard_ids"] == []
    states = {d["state"] for d in payload["shards"]["plan"]["shards"]}
    assert states == {"completed"}


@pytest.mark.timeout(300)
def test_installed_shard_plan_proxy_blackhole_control(tmp_path, _journey_so, monkeypatch) -> None:
    """Proxy-blackhole smoke: the closed journey completes with proxy
    env pointed at a dead port. No journey code path calls urlopen
    (fetch_cmd is the only network caller in src/ and is not on this
    path), so this proves only that proxy env alone does not perturb
    the journey. True socket denial is the Task 4 gate environment,
    not this control."""
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    merge_result, payload = _run_journey(tmp_path, _journey_so, monkeypatch)
    assert merge_result.exit_code == 0, merge_result.output
    assert payload["summary"]["passed"] == 2


@pytest.mark.timeout(300)
def test_installed_shard_plan_empty_tree_control(tmp_path, _journey_so, monkeypatch) -> None:
    """Empty testcases tree (corpus present): the plan-shards CLI
    refuses (exit 2) and writes no plan bundle -- never a
    silent-complete empty plan."""
    empty_root = tmp_path / "emptyroot"
    empty_root.mkdir()
    _corpus, result = _journey_plan(tmp_path, _journey_so, empty_root, monkeypatch)
    assert result.exit_code == 2, result.output
    assert "identity tree is empty" in result.output, result.output
    assert not (tmp_path / "plan" / "plan.json").exists()


@pytest.mark.timeout(300)
def test_installed_shard_plan_corrupt_corpus_control(tmp_path: Path) -> None:
    """Corrupt corpus (collector level): an undecodable vector file
    fails collection loud with ValueError -- never a silent skip.
    CLI exit mapping for collection failures is pinned in the shard
    planner suites."""
    data = tmp_path / "data" / "wycheproof" / "testvectors_v1"
    data.mkdir(parents=True)
    (data / "hmac_sha512_test.json").write_text("{corrupt json", encoding="utf-8")
    with pytest.raises(ValueError, match="collection failed"):
        _collect_hmac_items(tmp_path / "data")


def test_ci_sharding_docs_and_examples_present(tmp_path, monkeypatch) -> None:
    """CI6a docs/examples exist with the unconditional-upload and
    merge-after-failure shape. Skipped outside a checkout (the gate
    runs this file against the installed package only)."""
    docs = _REPO_ROOT / "docs" / "ci-sharding.md"
    gh = _REPO_ROOT / "examples" / "ci" / "github-actions.yml"
    gl = _REPO_ROOT / "examples" / "ci" / "gitlab-ci.yml"
    if not (docs.is_file() and gh.is_file() and gl.is_file()):
        if (_REPO_ROOT / ".git").exists():
            pytest.fail("docs/examples missing inside a checkout")
        pytest.skip("checkout docs/examples not present (installed-package run)")
    gh_text = gh.read_text(encoding="utf-8")
    gl_text = gl.read_text(encoding="utf-8")
    doc_text = docs.read_text(encoding="utf-8")
    assert "## Merge exit codes" in doc_text
    assert "shards.plan" in doc_text
    assert "disposition-only" in doc_text
    assert "receipts contain no credentials" in doc_text.lower()
    for text in (gh_text, gl_text):
        assert "merge-shards" in text
        assert "--plan" in text
        # Required flag appears twice per file (plan + worker lines);
        # a single occurrence would let the plan line lose it again.
        assert text.count("--runtime-equivalence-sha256") >= 2
        assert text.count("pkcs11-check fetch-data all") == 1
        assert text.count('export PKCS11_CHECK_DATA_DIR="$PWD/ci-public-corpus"') == 2
    assert "name: shard-corpus" in gh_text
    assert "ci-public-corpus/" in gl_text
    # Merge consumes receipt-bearing dirs only: a worker killed
    # before its started receipt leaves guard locks, which strict
    # merge would otherwise refuse as foreign (exit 2).
    assert "shard-receipt.json" in gh_text
    assert "shard-receipt.json" in gl_text
    assert "for d in attempt-*/" in gl_text
    assert "if: always()" in gh_text  # unconditional attempt upload
    assert "when: always" in gl_text
    try:
        import importlib

        yaml = importlib.import_module("yaml")
    except ImportError:
        yaml = None
    if yaml is not None:
        gh_doc = yaml.safe_load(gh_text)
        gl_doc = yaml.safe_load(gl_text)

        # A second cold fetch can change versions.json even if the
        # payload is identical. Bind both jobs to the one input snapshot.
        def _artifacts(job: str, action: str) -> list[dict[str, Any]]:
            return [
                s["with"]
                for s in gh_doc["jobs"][job]["steps"]
                if action + "-artifact@" in s.get("uses", "")
            ]

        upload = [s for s in _artifacts("plan", "upload") if s.get("name") == "shard-corpus"]
        assert len(upload) == 1 and upload[0]["path"] == "ci-public-corpus/"
        assert upload[0]["include-hidden-files"] is True
        assert upload[0]["if-no-files-found"] == "error"
        restore = [s for s in _artifacts("shard", "download") if s.get("name") == "shard-corpus"]
        assert len(restore) == 1 and restore[0]["path"] == "ci-public-corpus"
        attempts = [s for s in _artifacts("merge", "download") if s.get("path") == "attempts"]
        assert len(attempts) == 1 and attempts[0]["pattern"] == "shard-attempt-*"
        assert not attempts[0].get("merge-multiple")
        jobs = gh_doc["jobs"]
        worker = jobs["shard"]["steps"]
        restore_idx = next(
            i for i, s in enumerate(worker) if s.get("with", {}).get("name") == "shard-corpus"
        )
        run_idx = next(i for i, s in enumerate(worker) if "pkcs11-check test" in s.get("run", ""))
        assert restore_idx < run_idx
        gl_job = gl_doc[".shard-job"]
        assert "ci-public-corpus/" in gl_doc["plan"]["artifacts"]["paths"]
        assert {"job": "plan", "artifacts": True} in gl_job["needs"]
        assert gl_doc["shard"]["extends"] == ".shard-job"
        for script in (worker[run_idx]["run"], "\n".join(gl_job["script"])):
            assert "fetch-data" not in script
            export = 'export PKCS11_CHECK_DATA_DIR="$PWD/ci-public-corpus"'
            assert script.index(export) < script.index("pkcs11-check test")
        # Parsed wiring (comments stripped): the plan job's commands
        # carry the required flag; the shard upload is unconditional.
        plan_runs = [
            str(step.get("run", ""))
            for step in gh_doc["jobs"]["plan"]["steps"]
            if isinstance(step, dict)
        ]

        # Execute the plan jobs' pkcs11-check steps under bash
        # with a recording stub first on PATH: bash parsing is the
        # ground truth, so comment/heredoc/quoting/redirection
        # fakes cannot masquerade as planner argv. The stub records
        # argv and, for plan-shards, seeds the fixture plan.
        stub_dir = tmp_path / "stubbin"
        stub_dir.mkdir()
        stub_log = tmp_path / "stub-argv.log"
        stub = stub_dir / "pkcs11-check"
        stub.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "args = sys.argv[1:]\n"
            "rec = {'argv': args, 'cwd': os.getcwd(),\n"
            "       'data_dir': os.environ.get('PKCS11_CHECK_DATA_DIR', '')}\n"
            "with open(os.environ['PKCS11_STUB_LOG'], 'a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps(rec) + chr(10))\n"
            "if args[:1] == ['plan-shards']:\n"
            "    out = None\n"
            "    for k, tok in enumerate(args):\n"
            "        if tok in ('--output', '--out', '-o') and k + 1 < len(args):\n"
            "            out = args[k + 1]\n"
            "        elif tok.startswith(('--output=', '--out=')):\n"
            "            out = tok.split('=', 1)[1]\n"
            "    if not out:\n"
            "        sys.exit(2)\n"
            "    os.makedirs(out, exist_ok=True)\n"
            "    payload = {'assignment': {'shards': [{'shard_id': 0}, {'shard_id': 1}]}}\n"
            "    with open(os.path.join(out, 'plan.json'), 'w', encoding='utf-8') as fh:\n"
            "        fh.write(json.dumps(payload))\n",
            encoding="utf-8",
        )
        stub.chmod(0o755)
        # No pre-seeded plan: the stub writes the fixture to the
        # planner's actual --output directory, so output-path drift
        # in the example fails the extractor assert below.
        gh_out = tmp_path / "github_output.txt"
        gh_out.touch()
        stub_env = {
            **os.environ,
            "PATH": f"{stub_dir}:{os.environ['PATH']}",
            "PKCS11_STUB_LOG": str(stub_log),
            "GITHUB_OUTPUT": str(gh_out),
            "P11_MODULE": "/nonexistent/provider.so",
            "P11_RUNTIME_EQUIVALENCE_SHA256": "0" * 64,
            "P11_SHARDS": "4",
            "P11CHECK_VERSION": "0.5.0",
        }
        # The commands themselves must set a fresh, explicit corpus dir.
        stub_env.pop("PKCS11_CHECK_DATA_DIR", None)

        def _run_stubbed(commands: list[str], *, pipefail: bool) -> list[dict[str, Any]]:
            # Fresh log per workflow: a later workflow must not
            # pass on an earlier workflow's recorded argv.
            stub_log.unlink(missing_ok=True)
            if sys.platform == "win32":
                # Bash lane only (bare bash is absent/a WSL stub on
                # Windows runners); structural asserts still run.
                return []
            for command in commands:
                # GitHub's default bash is -e only; GitLab Runner
                # enables pipefail. Mirror each workflow.
                bash_args = ["bash", "-e"] + (["-o", "pipefail"] if pipefail else [])
                proc = subprocess.run(
                    [*bash_args, "-c", command],
                    cwd=tmp_path,
                    env=stub_env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=60,
                )
                assert proc.returncode == 0, f"{command!r}\n{proc.stderr}"
            if not stub_log.exists():
                return []
            # JSON lines: argument boundaries preserved exactly
            # (a quoted "--flag value" stays one argument).
            return [
                json.loads(line)
                for line in stub_log.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]

        def _assert_recorded(records: list[dict[str, Any]], label: str) -> tuple[list[str], str]:
            # A downloading fetch whose effective destination is
            # the planner invocation's corpus directory: bare
            # `fetch-data` defaults to all; --status/--checksums/
            # --help only report. Effective dirs come from each
            # invocation's recorded env/--data-dir (flag wins),
            # so per-command env prefixes bind correctly.
            def _fetch_dir(toks: list[str]) -> str:
                # Click resolves repeated options last-wins.
                found = ""
                for k, tok in enumerate(toks):
                    if tok == "--data-dir" and k + 1 < len(toks):
                        found = toks[k + 1]
                    elif tok.startswith("--data-dir="):
                        found = tok.split("=", 1)[1]
                return found

            def _resolved(path: str, cwd: str) -> str:
                import posixpath

                if path and not posixpath.isabs(path):
                    path = posixpath.join(cwd, path)
                return posixpath.normpath(path) if path else ""

            planners = [
                (i, rec)
                for i, rec in enumerate(records)
                if rec["argv"] and rec["argv"][0] == "plan-shards"
            ]
            assert len(planners) == 1, f"{label}: expected exactly one plan-shards call: {records}"
            planner_dir = _resolved(planners[0][1]["data_dir"], planners[0][1]["cwd"])
            assert planner_dir == str(tmp_path.resolve() / "ci-public-corpus")
            assert [r["argv"] for r in records if r["argv"][:1] == ["fetch-data"]] == [
                ["fetch-data", "all"]
            ]
            fetch_idx = next(
                (
                    i
                    for i, rec in enumerate(records)
                    if rec["argv"]
                    and rec["argv"][0] == "fetch-data"
                    and "--status" not in rec["argv"]
                    and "--checksums" not in rec["argv"]
                    and "--help" not in rec["argv"]
                    and "-h" not in rec["argv"]
                    and _resolved(_fetch_dir(rec["argv"]) or rec["data_dir"], rec["cwd"])
                    == planner_dir
                ),
                None,
            )
            assert fetch_idx is not None, (
                f"{label}: downloading fetch-data never executed: {records}"
            )
            assert fetch_idx < planners[0][0], (
                f"{label}: fetch-data must precede plan-shards: {records}"
            )
            toks = planners[0][1]["argv"]
            flag = "--runtime-equivalence-sha256"
            expected = stub_env["P11_RUNTIME_EQUIVALENCE_SHA256"]
            # Click resolves repeated options last-wins: only the
            # last occurrence reaches the planner.
            values: list[str] = []
            for idx, tok in enumerate(toks):
                if tok == flag:
                    values.append(toks[idx + 1] if idx + 1 < len(toks) else "")
                elif tok.startswith(flag + "="):
                    values.append(tok.split("=", 1)[1])
            assert values, f"{label}: recorded planner argv lacks {flag}: {toks}"
            assert values[-1] == expected, (
                f"{label}: {flag} value is not the harness digest: {toks}"
            )
            return toks, planners[0][1]["cwd"]

        def _recorded_output(toks: list[str]) -> str:
            # Same invocation _assert_recorded validated; Click
            # resolves repeated options last-wins; mirror it.
            found = ""
            for k, tok in enumerate(toks):
                if tok in ("--output", "--out", "-o") and k + 1 < len(toks):
                    found = toks[k + 1]
                elif tok.startswith(("--output=", "--out=")):
                    found = tok.split("=", 1)[1]
            return found

        def _norm_dir(path: str, cwd: str) -> str:
            # Resolve against the given invocation cwd (planner
            # output) or the job workspace (upload paths).
            import posixpath

            if not posixpath.isabs(path):
                path = posixpath.join(cwd, path)
            return posixpath.normpath(path)

        gh_commands = [
            run
            for run in plan_runs
            if "pkcs11-check fetch-data" in run or "pkcs11-check plan-shards" in run
        ]
        assert gh_commands, "GitHub plan job has no pkcs11-check steps"
        if sys.platform != "win32":
            gh_argv = _run_stubbed(gh_commands, pipefail=False)
            gh_toks, gh_cwd = _assert_recorded(gh_argv, "github-actions")
            gh_out_dir = _recorded_output(gh_toks)
            gh_upload_paths = [
                str(step.get("with", {}).get("path", ""))
                for step in gh_doc["jobs"]["plan"]["steps"]
                if isinstance(step, dict) and "upload-artifact" in str(step.get("uses", ""))
            ]
            assert any(
                _norm_dir(path, str(tmp_path)) == _norm_dir(gh_out_dir, gh_cwd)
                for path in gh_upload_paths
            ), f"github-actions: upload lacks planner output {gh_out_dir!r}: {gh_upload_paths}"
            matrix_lines = [
                line
                for line in gh_out.read_text(encoding="utf-8").splitlines()
                if line.startswith("matrix=")
            ]
            assert matrix_lines, "matrix output not written to $GITHUB_OUTPUT"
            assert json.loads(matrix_lines[0].split("=", 1)[1]) == {"shard": [0, 1]}
        upload_steps = [
            step
            for step in gh_doc["jobs"]["shard"]["steps"]
            if isinstance(step, dict) and "upload-artifact" in str(step.get("uses", ""))
        ]
        assert upload_steps and all(step.get("if") == "always()" for step in upload_steps)
        gl_items = [str(x) for x in gl_doc["plan"]["script"]]
        gl_commands = [
            item
            for item in gl_items
            if "pkcs11-check fetch-data" in item or "pkcs11-check plan-shards" in item
        ]
        assert gl_commands, "GitLab plan job has no pkcs11-check items"
        if sys.platform != "win32":
            # GitLab runs script items in ONE shell session (cd and
            # exports persist across items); execute them joined.
            gl_argv = _run_stubbed(["\n".join(gl_items)], pipefail=True)
            gl_toks, gl_cwd = _assert_recorded(gl_argv, "gitlab-ci")
            gl_out_dir = _recorded_output(gl_toks)
            gl_paths = [str(x) for x in gl_doc["plan"]["artifacts"]["paths"]]
            assert any(
                _norm_dir(path, str(tmp_path)) == _norm_dir(gl_out_dir, gl_cwd) for path in gl_paths
            ), f"gitlab-ci: artifact paths lack planner output {gl_out_dir!r}: {gl_paths}"
        assert gl_doc[".shard-job"]["artifacts"]["when"] == "always"
    # merge job downloads the plan artifact it merges against
    # (upload in plan job + download in shard job + in merge job).
    assert gh_text.count("name: shard-plan") >= 3
    # matrix derives from assignment.shards[].shard_id in plan.json.
    assert "assignment" in gh_text
