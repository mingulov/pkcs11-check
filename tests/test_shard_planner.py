"""CI3 shard planner tests: plan-shards CLI, IN4 identity, corpus receipt, FW7."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from pkcs11_check.cli import shard_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import sharding, test_selection
from pkcs11_check.core.collection_identity import (
    CLOSED_COLLECTION_PLUGINS,
    collection_identity_v2,
    isolation_policy_sha256,
    logical_tree_sha256,
)
from pkcs11_check.core.disabled_baseline import resolve_disabled_nodeids
from pkcs11_check.core.preflight import (
    CapabilityManifest,
    capability_identity_v1,
    save_manifest,
)
from pkcs11_check.core.shard_plan import SelectionIdentity, load_shard_plan
from pkcs11_check.provenance import corpus_receipt_v1
from pkcs11_check.testcases.data import include_selection_hash
from tests._plain_cli_runner import PlainCliRunner
from tests._planner_child_sources import (
    ACVP_ECDH_BRIDGE_SOURCE,
    ED25519_VECTOR_SOURCE,
    HMAC_VECTOR_SHAPE_SOURCE,
    RSA_PSS_GLOB_SOURCE,
)

runner = PlainCliRunner()

HEX_RUNTIME = "d" * 64
STUBS = {
    "test_alpha.py": "def test_alpha():\n    assert True\n",
    "test_beta.py": (
        "def test_beta_one():\n    assert True\n\ndef test_beta_two():\n    assert True\n"
    ),
    "test_gamma.py": "def test_gamma():\n    assert True\n",
}


@pytest.fixture
def _planner_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    tree = tmp_path / "stubs"
    tree.mkdir()
    for name, body in STUBS.items():
        (tree / name).write_text(body, encoding="utf-8")
    module = tmp_path / "dummy.so"
    module.write_text("", encoding="utf-8")
    corpus = tmp_path / "corpus"
    (corpus / "stub").mkdir(parents=True)
    (corpus / "stub" / "vectors.json").write_text('{"a": 1}\n', encoding="utf-8")
    stub_pin = {
        "repo": "example/stub",
        "commit": "0" * 40,
        "archive_sha256": "0" * 64,
        "fetched_at": "2026-01-01T00:00:00Z",
        "include": ["stub/"],
    }
    limbo_pin = {
        "repo": "example/limbo",
        "commit": "0" * 40,
        "archive_sha256": "0" * 64,
        "fetched_at": "2026-01-01T00:00:00Z",
        "include": ["x509-limbo/"],
    }
    acvp_pin = {
        "repo": "example/acvp",
        "commit": "0" * 40,
        "archive_sha256": "0" * 64,
        "fetched_at": "2026-01-01T00:00:00Z",
        "include": ["gen-val/json-files/"],
    }
    wycheproof_pin = {
        "repo": "example/wycheproof",
        "commit": "0" * 40,
        "archive_sha256": "0" * 64,
        "fetched_at": "2026-01-01T00:00:00Z",
        "include": ["testvectors_v1/"],
    }
    monkeypatch.setattr(
        shard_cmd,
        "_pin_manifest",
        lambda: {
            "stub": stub_pin,
            "x509-limbo": limbo_pin,
            "acvp": acvp_pin,
            "wycheproof": wycheproof_pin,
        },
    )
    (corpus / "versions.json").write_text(
        json.dumps(
            {
                "stub": {**stub_pin, "include_sha256": include_selection_hash(stub_pin)},
                "acvp": {**acvp_pin, "include_sha256": include_selection_hash(acvp_pin)},
                "wycheproof": {
                    **wycheproof_pin,
                    "include_sha256": include_selection_hash(wycheproof_pin),
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(corpus))

    def ok_preflight(
        module_: Path,
        *,
        interface: str,
        slot: int,
        timeout: int,
        output_path: Path,
        counters: object = None,
        **_worker_options: object,
    ) -> CapabilityManifest:
        manifest = CapabilityManifest(
            status="ok",
            module_path=str(module_),
            requested_interface=interface,
            interface_version="3.2",
            slot_index=slot,
            slot_count=1,
            mechanisms=[],
        )
        save_manifest(Path(output_path), manifest)
        return manifest

    monkeypatch.setattr(shard_cmd, "run_preflight_subprocess", ok_preflight)
    monkeypatch.setattr(
        shard_cmd,
        "resolve_disabled_nodeids",
        lambda **_kw: (set(), ""),
    )
    return {
        "tree": tree,
        "module": module,
        "corpus": corpus,
        "root": tmp_path,
    }


def _plan_args(env: dict[str, Path], out: Path, *extra: str) -> list[str]:
    return [
        "plan-shards",
        "--shards",
        "2",
        "--testcases",
        str(env["tree"]),
        "--module",
        str(env["module"]),
        "--runtime-equivalence-sha256",
        HEX_RUNTIME,
        "--out",
        str(out),
        *extra,
    ]


def test_plan_shards_partitions_exactly(_planner_env: dict[str, Path]) -> None:
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    assert "plan_id: " in result.output
    plan = load_shard_plan(out)
    assert sorted(plan.admitted) == [
        "test_alpha.py::test_alpha",
        "test_beta.py::test_beta_one",
        "test_beta.py::test_beta_two",
        "test_gamma.py::test_gamma",
    ]
    assert plan.eligible == plan.admitted
    assert plan.exclusions == ()
    for shard in plan.shards:
        beta_inside = {
            "test_beta.py::test_beta_one",
            "test_beta.py::test_beta_two",
        } & set(shard.nodeids)
        assert beta_inside in (
            set(),
            {
                "test_beta.py::test_beta_one",
                "test_beta.py::test_beta_two",
            },
        )
    payload = json.loads((out / "plan.json").read_text(encoding="utf-8"))
    assert payload["capabilities"]["schema"] == 1
    assert payload["runtime_equivalence_sha256"] == HEX_RUNTIME
    assert payload["selection"]["isolation_policy_sha256"] == (isolation_policy_sha256("file"))
    assert payload["corpus"]["receipt_sha256"] == corpus_receipt_v1(_planner_env["corpus"]).sha256
    assert payload["history"]["status"] == "absent"


def test_plan_shards_binds_selection(_planner_env: dict[str, Path]) -> None:
    out = _planner_env["root"] / "plan"
    result = runner.invoke(
        app, _plan_args(_planner_env, out, "--match", "test_alpha", "--shards", "1")
    )
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(out)
    assert plan.admitted == ("test_alpha.py::test_alpha",)
    assert len(plan.eligible) == 4  # pre-selector universe
    assert plan.selected == ("test_alpha.py::test_alpha",)
    assert plan.selection.match == "test_alpha"
    assert plan.selection.isolation == "file"


def test_plan_shards_refuses_empty_admitted(_planner_env: dict[str, Path]) -> None:
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out, "--match", "nomatch_xyz_123"))
    assert result.exit_code == 2
    assert not out.exists()


def test_plan_shards_refuses_a_time_factor(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every shard of the plan would refuse it."""
    monkeypatch.setenv("P11TEST_TIME_FACTOR", "5")
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2 and "file jobs" in " ".join(result.output.split())
    assert not out.exists()


def test_plan_shards_refuses_excessive_shards(_planner_env: dict[str, Path]) -> None:
    out = _planner_env["root"] / "plan"
    args = _plan_args(_planner_env, out)
    args[args.index("2")] = "4"
    result = runner.invoke(app, args)
    assert result.exit_code == 2
    assert "shards" in result.output
    assert not out.exists()


def test_plan_shards_refusals(_planner_env: dict[str, Path]) -> None:
    root = _planner_env["root"]
    # isolation none is not a planned-mode granularity
    result = runner.invoke(app, _plan_args(_planner_env, root / "p1", "--isolation", "none"))
    assert result.exit_code == 2
    assert not (root / "p1").exists()
    # missing module file
    args = _plan_args(_planner_env, root / "p2")
    args[args.index(str(_planner_env["module"]))] = str(root / "nope.so")
    result = runner.invoke(app, args)
    assert result.exit_code == 2
    assert not (root / "p2").exists()
    # malformed runtime-equivalence digest
    args = _plan_args(_planner_env, root / "p3")
    args[args.index(HEX_RUNTIME)] = "xyz"
    result = runner.invoke(app, args)
    assert result.exit_code == 2
    assert not (root / "p3").exists()


def test_plan_shards_corpus_unknown_refuses(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(_planner_env["root"] / "no-such-corpus"))
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "corpus" in result.output
    assert not out.exists()


_STUB_ADMITTED = (
    "test_alpha.py::test_alpha",
    "test_beta.py::test_beta_one",
    "test_beta.py::test_beta_two",
    "test_gamma.py::test_gamma",
)


def _workload_sha(env: dict[str, Path]) -> str:
    """Independent replay of the planner's history-workload identity.

    Deliberately does NOT call shard_cmd._history_workload_sha256: the
    literal payload construction pins the formula bytes, so dropping a
    bound field from the production helper fails here.
    """
    package_dir = Path(shard_cmd.__file__).resolve().parent.parent
    payload = collection_identity_v2(package_dir, env["tree"]).payload_sha256()
    manifest = CapabilityManifest(
        status="ok",
        module_path=str(env["module"].resolve()),
        requested_interface="auto",
        interface_version="3.2",
        slot_index=0,
        slot_count=1,
        mechanisms=[],
    )
    selection = SelectionIdentity(
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        disabled_baseline_sha256=None,
        isolation="file",
        isolation_policy_sha256=isolation_policy_sha256("file"),
        destructive=False,
        ckr_strict=False,
    )
    body = json.dumps(
        {
            "in4_payload_sha256": payload,
            "module_sha256": hashlib.sha256(env["module"].read_bytes()).hexdigest(),
            "corpus_sha256": corpus_receipt_v1(env["corpus"]).sha256,
            "runtime_sha256": HEX_RUNTIME,
            "roster_sha256": hashlib.sha256(
                "".join(
                    json.dumps(
                        {"nodeid": n},
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    )
                    + "\n"
                    for n in sorted(_STUB_ADMITTED)
                ).encode("utf-8")
            ).hexdigest(),
            "selection": {
                "match": selection.match,
                "marker": selection.marker,
                "category": selection.category,
                "skip_slow": selection.skip_slow,
                "only_slow": selection.only_slow,
                "disabled_baseline_sha256": selection.disabled_baseline_sha256,
                "isolation": selection.isolation,
                "isolation_policy_sha256": selection.isolation_policy_sha256,
                "destructive": selection.destructive,
                "ckr_strict": selection.ckr_strict,
            },
            "capability_digest": capability_identity_v1(manifest).digest(),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def test_plan_shards_duration_history(_planner_env: dict[str, Path]) -> None:
    root = _planner_env["root"]
    good = root / "history.json"
    identity_sha = _workload_sha(_planner_env)
    good.write_text(
        json.dumps(
            {
                "schema": 1,
                "selection_identity_sha256": identity_sha,
                "files": {
                    "test_alpha.py": 42.0,
                    "test_beta.py": 1.0,
                    "test_gamma.py": 2.0,
                },
            }
        ),
        encoding="utf-8",
    )
    out = root / "p1"
    result = runner.invoke(app, _plan_args(_planner_env, out, "--duration-history", str(good)))
    assert result.exit_code == 0, result.output
    payload = json.loads((out / "plan.json").read_text(encoding="utf-8"))
    assert payload["history"]["status"] == "accepted"
    assert payload["history"]["receipt_sha256"] == hashlib.sha256(good.read_bytes()).hexdigest()

    bad = root / "history-bad.json"
    bad.write_text('{"schema": 9, "files": {}}', encoding="utf-8")
    out2 = root / "p2"
    result = runner.invoke(app, _plan_args(_planner_env, out2, "--duration-history", str(bad)))
    assert result.exit_code == 0, result.output
    payload = json.loads((out2 / "plan.json").read_text(encoding="utf-8"))
    assert payload["history"]["status"] == "ignored"
    assert payload["history"]["ignored_reason"]

    out3 = root / "p3"
    result = runner.invoke(
        app,
        _plan_args(_planner_env, out3, "--duration-history", str(root / "missing.json")),
    )
    assert result.exit_code == 2
    assert not out3.exists()


def test_plan_shards_disabled_exclusion(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Legacy parity: list-tests matches through the frozen matcher over
    # collected (display, canonical) forms only -- a bare relative entry
    # under a custom root retains the node there, so the entry here uses
    # the canonical absolute form the matcher owns.
    canonical_target = f"{_planner_env['tree']}/test_beta.py::test_beta_two"
    monkeypatch.setattr(
        shard_cmd,
        "resolve_disabled_nodeids",
        lambda **_kw: ({canonical_target}, "fp"),
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(out)
    target = "test_beta.py::test_beta_two"
    assert target not in plan.admitted
    assert plan.exclusions == ((target, "disabled baseline"),)
    assert plan.selection.disabled_baseline_sha256 is not None


def test_plan_shards_reads_the_disabled_list_before_the_collection(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The collection can take minutes. A list that cannot be read is known before."""

    def too_early(*_args: object, **_kw: object) -> None:
        raise AssertionError("asked the module before the list was read")

    monkeypatch.setattr(shard_cmd, "run_preflight_subprocess", too_early)
    monkeypatch.setattr(shard_cmd, "corpus_receipt_v1", too_early)
    monkeypatch.setattr(shard_cmd, "resolve_disabled_nodeids", resolve_disabled_nodeids)
    missing = _planner_env["root"] / "no-such-list.txt"
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(missing))
    result = runner.invoke(app, _plan_args(_planner_env, _planner_env["root"] / "plan"))
    assert result.exit_code == 2, result.output
    assert missing.name in result.output.replace("\n", "")  # a long folder folds the line


@pytest.mark.parametrize("matches", [False, True])
def test_plan_shards_warns_about_a_disabled_list_that_matches_nothing(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch, matches: bool
) -> None:
    monkeypatch.setattr(shard_cmd, "resolve_disabled_nodeids", resolve_disabled_nodeids)
    listed = _planner_env["root"] / "my-disabled.txt"
    name = "test_beta_two" if matches else "test_no_longer_there"
    listed.write_text(f"{_planner_env['tree']}/test_beta.py::{name}\n", encoding="utf-8")
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(listed))
    result = runner.invoke(app, _plan_args(_planner_env, _planner_env["root"] / "plan"))
    assert result.exit_code == 0, result.output
    said = " ".join(result.output.split())
    assert ("matched 0 collected items (1 entries)" in said) is not matches
    assert (listed.name in said) is not matches


def test_logical_tree_digest_stable_and_sensitive(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    (pkg / "sub").mkdir(parents=True)
    (pkg / "a.py").write_text("x = 1\n", encoding="utf-8")
    (pkg / "sub" / "b.py").write_text("y = 2\n", encoding="utf-8")
    (pkg / "notpy.txt").write_text("ignored\n", encoding="utf-8")
    first = logical_tree_sha256(pkg)
    moved = tmp_path / "elsewhere" / "pkg"
    moved.parent.mkdir()
    shutil.copytree(pkg, moved)
    assert logical_tree_sha256(moved) == first
    (moved / "a.py").write_text("x = 3\n", encoding="utf-8")
    assert logical_tree_sha256(moved) != first


def test_declared_module_set_from_file_tree(tmp_path: Path) -> None:
    from pkcs11_check.core.collection_identity import declared_module_set

    pkg = tmp_path / "parent" / "pkcs11_check"
    (pkg / "core").mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "core" / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "core" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (pkg / "top.py").write_text("y = 2\n", encoding="utf-8")
    (tmp_path / "parent" / "otherpkg.py").write_text("z = 3\n", encoding="utf-8")
    assert declared_module_set(pkg) == (
        "pkcs11_check",
        "pkcs11_check.core",
        "pkcs11_check.core.mod",
        "pkcs11_check.top",
    )


def test_corpus_receipt_states(tmp_path: Path) -> None:
    assert corpus_receipt_v1(tmp_path / "missing").state == "absent"
    corpus = tmp_path / "corpus"
    (corpus / "stub").mkdir(parents=True)
    (corpus / "stub" / "v.json").write_text("{}\n", encoding="utf-8")
    receipt = corpus_receipt_v1(corpus)
    # Presence needs consumer evidence: a complete versions.json receipt
    # plus payload under the receipt-named package, not a lone stray JSON.
    assert receipt.state == "error"
    (corpus / "versions.json").write_text(
        json.dumps(
            {
                "stub": {
                    "repo": "example/stub",
                    "commit": "0" * 40,
                    "archive_sha256": "0" * 64,
                    "fetched_at": "2026-01-01T00:00:00Z",
                }
            }
        ),
        encoding="utf-8",
    )
    receipt = corpus_receipt_v1(corpus)
    assert receipt.state == "present"
    assert receipt.file_count == 2
    assert receipt.sha256 == corpus_receipt_v1(corpus).sha256
    link = corpus / "link.json"
    try:
        link.symlink_to(corpus / "stub" / "v.json")
    except (OSError, NotImplementedError):
        pytest.skip("symlink unavailable")
    # Symlinked files bind by target content (collection reads them too).
    bound = corpus_receipt_v1(corpus)
    assert bound.state == "present" and bound.file_count == 3
    broken = corpus / "broken.json"
    broken.symlink_to(corpus / "missing.json")
    assert corpus_receipt_v1(corpus).state == "error"
    empty = tmp_path / "empty-corpus"
    empty.mkdir()
    empty_receipt = corpus_receipt_v1(empty)
    assert empty_receipt.state == "error"
    assert "no complete" in (empty_receipt.detail or "")


def test_fw7_weight_estimators_sole_owned_by_test_selection() -> None:
    assert sharding.estimate_shard_load is test_selection.estimate_shard_load
    assert sharding.estimate_unit_weight is test_selection.estimate_unit_weight
    assert sharding.duration_by_unit_from_results is test_selection.duration_by_unit_from_results
    assert sharding.DEFAULT_HEAVY_BASENAMES is test_selection.DEFAULT_HEAVY_BASENAMES


def test_plan_shards_help_lists_required_options() -> None:
    result = runner.invoke(app, ["plan-shards", "--help"], env={"COLUMNS": "250"})
    assert result.exit_code == 0
    assert "--runtime-equivalence-sha256" in result.output
    assert "--shards" in result.output


def test_plan_shards_refuses_ambient_addopts(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PYTEST_ADDOPTS", "-x")
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "PYTEST_ADDOPTS" in result.output
    assert not out.exists()


def test_plan_shards_refuses_match_and_category(
    _planner_env: dict[str, Path],
) -> None:
    out = _planner_env["root"] / "plan"
    result = runner.invoke(
        app,
        _plan_args(_planner_env, out, "--match", "test_alpha", "--category", "interface"),
    )
    assert result.exit_code == 2
    assert not out.exists()


def test_plan_shards_preflight_failure_refuses(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_preflight(
        module_: Path,
        *,
        interface: str,
        slot: int,
        timeout: int,
        output_path: Path,
        counters: object = None,
    ) -> CapabilityManifest:
        manifest = CapabilityManifest(
            status="error",
            module_path=str(module_),
            requested_interface=interface,
            interface_version=None,
            slot_index=slot,
            slot_count=0,
            mechanisms=[],
        )
        save_manifest(Path(output_path), manifest)
        return manifest

    monkeypatch.setattr(shard_cmd, "run_preflight_subprocess", failing_preflight)
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert not out.exists()


def test_plan_shards_partial_history_ignored(
    _planner_env: dict[str, Path],
) -> None:
    root = _planner_env["root"]
    partial = root / "history-partial.json"
    partial.write_text(
        json.dumps(
            {
                "schema": 1,
                "selection_identity_sha256": _workload_sha(_planner_env),
                "files": {"test_alpha.py": 42.0},
            }
        ),
        encoding="utf-8",
    )
    out = root / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out, "--duration-history", str(partial)))
    assert result.exit_code == 0, result.output
    payload = json.loads((out / "plan.json").read_text(encoding="utf-8"))
    assert payload["history"]["status"] == "ignored"


def test_plan_shards_safety_marked_items_excluded(
    _planner_env: dict[str, Path],
) -> None:
    tree = _planner_env["tree"]
    (tree / "test_marked.py").write_text(
        "import pytest\n\n\n"
        "@pytest.mark.destructive\n"
        "def test_destructive_one():\n    assert True\n\n\n"
        "@pytest.mark.thread_safe\n"
        "def test_concurrent_one():\n    assert True\n",
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(out)
    reasons = dict(plan.exclusions)
    assert reasons["test_marked.py::test_destructive_one"] == (
        "safety skip: destructive not enabled"
    )
    assert reasons["test_marked.py::test_concurrent_one"] == (
        "safety skip: thread_safe not enabled in planned mode"
    )
    assert not any(n.startswith("test_marked.py") for n in plan.admitted)


def test_plan_shards_output_alias(_planner_env: dict[str, Path]) -> None:
    out = _planner_env["root"] / "plan-alias"
    args = _plan_args(_planner_env, out)
    args[args.index("--out")] = "--output"
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert (out / "plan.json").is_file()


def test_plan_shards_history_identity_mismatch_ignored(
    _planner_env: dict[str, Path],
) -> None:
    root = _planner_env["root"]
    history = root / "history-identity.json"
    history.write_text(
        json.dumps(
            {
                "schema": 1,
                "selection_identity_sha256": "0" * 64,
                "files": {
                    "test_alpha.py": 1.0,
                    "test_beta.py": 2.0,
                    "test_gamma.py": 3.0,
                },
            }
        ),
        encoding="utf-8",
    )
    out = root / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out, "--duration-history", str(history)))
    assert result.exit_code == 0, result.output
    payload = json.loads((out / "plan.json").read_text(encoding="utf-8"))
    assert payload["history"]["status"] == "ignored"
    assert "identity" in payload["history"]["ignored_reason"]


def test_corpus_receipt_versions_only_is_error(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "versions.json").write_text("{}\n", encoding="utf-8")
    receipt = corpus_receipt_v1(corpus)
    assert receipt.state == "error"
    assert receipt.sha256 is None


def test_corpus_receipt_stray_files_only_is_error(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    (corpus / "sub").mkdir(parents=True)
    (corpus / "sub" / "versions.json").write_text("{}\n", encoding="utf-8")
    (corpus / ".gitignore").write_text("*\n", encoding="utf-8")
    (corpus / "disabled-tests.txt").write_text("", encoding="utf-8")
    receipt = corpus_receipt_v1(corpus)
    assert receipt.state == "error"


def test_closed_plugins_constant_matches_subprocess_base() -> None:
    from pkcs11_check.core.file_runner import _BASE_SUBPROCESS_PLUGINS

    assert CLOSED_COLLECTION_PLUGINS[: len(_BASE_SUBPROCESS_PLUGINS)] == (_BASE_SUBPROCESS_PLUGINS)


def test_plan_shards_module_drift_refuses(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _planner_env["module"]

    def mutating_preflight(
        module_: Path,
        *,
        interface: str,
        slot: int,
        timeout: int,
        output_path: Path,
        counters: object = None,
    ) -> CapabilityManifest:
        # Replace the module AFTER the planner hashed it but during the
        # capability probe window: capabilities now describe other bytes.
        module.write_text("replaced-bytes", encoding="utf-8")
        manifest = CapabilityManifest(
            status="ok",
            module_path=str(module_),
            requested_interface=interface,
            interface_version="3.2",
            slot_index=slot,
            slot_count=1,
            mechanisms=[],
        )
        save_manifest(Path(output_path), manifest)
        return manifest

    monkeypatch.setattr(shard_cmd, "run_preflight_subprocess", mutating_preflight)
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert not out.exists()


def test_plan_shards_refuses_deselect_env(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PKCS11_CHECK_DESELECT_FILE", "/nonexistent/disabled.txt")
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert not out.exists()


def test_plan_shards_overflow_history_ignored(_planner_env: dict[str, Path]) -> None:
    root = _planner_env["root"]
    history = root / "history-overflow.json"
    history.write_text(
        json.dumps(
            {
                "schema": 1,
                "selection_identity_sha256": _workload_sha(_planner_env),
                "files": {
                    "test_alpha.py": 1e308,
                    "test_beta.py": 1e308,
                    "test_gamma.py": 1.0,
                },
            }
        ),
        encoding="utf-8",
    )
    out = root / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out, "--duration-history", str(history)))
    assert result.exit_code == 0, result.output
    payload = json.loads((out / "plan.json").read_text(encoding="utf-8"))
    assert payload["history"]["status"] == "ignored"
    assert "overflow" in payload["history"]["ignored_reason"]


def test_plan_shards_ancestor_conftest_cannot_shrink_roster(
    _planner_env: dict[str, Path],
) -> None:
    # An ancestor conftest (outside the confcutdir root) must never load:
    # its collect_ignore cannot shrink the eligible universe.
    root = _planner_env["root"]
    (root / "conftest.py").write_text(
        "collect_ignore = ['stubs/test_gamma.py']\n", encoding="utf-8"
    )
    out = root / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(out)
    assert "test_gamma.py::test_gamma" in plan.admitted


def test_plan_shards_disabled_safety_combo(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A disabled+destructive item keeps the disabled reason; the scoped
    # proof must not false-refuse on the safety derivation difference.
    tree = _planner_env["tree"]
    (tree / "test_combo.py").write_text(
        "import pytest\n\n\n"
        "@pytest.mark.destructive\n"
        "def test_combo_destructive():\n    assert True\n\n\n"
        "def test_combo_plain():\n    assert True\n",
        encoding="utf-8",
    )
    canonical_target = f"{tree}/test_combo.py::test_combo_destructive"
    monkeypatch.setattr(
        shard_cmd,
        "resolve_disabled_nodeids",
        lambda **_kw: ({canonical_target}, "fp"),
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(out)
    assert dict(plan.exclusions)["test_combo.py::test_combo_destructive"] == ("disabled baseline")
    assert "test_combo.py::test_combo_plain" in plan.admitted


def test_plan_shards_bare_module_name_resolved(
    _planner_env: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A bare module name must be resolved before hashing/probing so the
    # loader search path cannot substitute a different library. The
    # preflight stub records the delivered path: it must be absolute.
    received: list[Path] = []

    def recording_preflight(
        module_: Path,
        *,
        interface: str,
        slot: int,
        timeout: int,
        output_path: Path,
        counters: object = None,
    ) -> CapabilityManifest:
        received.append(Path(module_))
        manifest = CapabilityManifest(
            status="ok",
            module_path=str(module_),
            requested_interface=interface,
            interface_version="3.2",
            slot_index=slot,
            slot_count=1,
            mechanisms=[],
        )
        save_manifest(Path(output_path), manifest)
        return manifest

    monkeypatch.setattr(shard_cmd, "run_preflight_subprocess", recording_preflight)
    monkeypatch.chdir(_planner_env["root"])
    out = _planner_env["root"] / "plan"
    args = _plan_args(_planner_env, out)
    args[args.index(str(_planner_env["module"]))] = _planner_env["module"].name
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert received == [_planner_env["module"].resolve()]
    plan = load_shard_plan(out)
    expected = hashlib.sha256(_planner_env["module"].read_bytes()).hexdigest()
    assert plan.module_sha256 == expected


def test_plan_shards_ancestor_ini_cannot_shrink_roster(
    _planner_env: dict[str, Path],
) -> None:
    # Roster-shaping ini keys (python_files/norecursedirs) in an ancestor
    # config are reset to pytest defaults by the planner.
    root = _planner_env["root"]
    (root / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\npython_files = ["zzz_*.py"]\nnorecursedirs = ["*"]\n',
        encoding="utf-8",
    )
    out = root / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(out)
    assert "test_gamma.py::test_gamma" in plan.admitted
    assert "test_beta.py::test_beta_two" in plan.admitted


_SCOPED_MODE_CONFTEST = """import pytest


def pytest_collection_modifyitems(config, items):
    scoped = any(str(a).endswith(".py") for a in config.args)
    for item in items:
        if item.name == "test_alpha" and scoped is MODE:
            item.add_marker(pytest.mark.destructive)
"""


def test_plan_shards_scoped_safety_gain_refuses(
    _planner_env: dict[str, Path],
) -> None:
    # Marker appears only in scoped (file-target) collection: the scoped
    # proof must refuse instead of admitting under stale full-pass markers.
    tree = _planner_env["tree"]
    (tree / "conftest.py").write_text(
        _SCOPED_MODE_CONFTEST.replace("MODE", "True"), encoding="utf-8"
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert not out.exists()


def test_plan_shards_scoped_safety_loss_refuses(
    _planner_env: dict[str, Path],
) -> None:
    # Marker present in full collection (planned safety exclusion) but
    # lost in scoped collection: the proof must refuse.
    tree = _planner_env["tree"]
    (tree / "conftest.py").write_text(
        _SCOPED_MODE_CONFTEST.replace("MODE", "False"), encoding="utf-8"
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert not out.exists()


def test_plan_shards_scoped_safety_vanish_refuses(
    _planner_env: dict[str, Path],
) -> None:
    # A safety-excluded node that vanishes from scoped collection (here:
    # removed by a scope-aware hook) is drift, not a pass.
    tree = _planner_env["tree"]
    (tree / "conftest.py").write_text(
        "import pytest\n\n\n"
        "def pytest_collection_modifyitems(config, items):\n"
        "    scoped = any(str(a).endswith('.py') for a in config.args)\n"
        "    if scoped:\n"
        "        gone = [i for i in items if i.name == 'test_alpha']\n"
        "        items[:] = [i for i in items if i.name != 'test_alpha']\n"
        "        config.hook.pytest_deselected(items=gone)\n"
        "    else:\n"
        "        for item in items:\n"
        "            if item.name == 'test_alpha':\n"
        "                item.add_marker(pytest.mark.destructive)\n",
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "vanished from scoped recollection" in result.output
    assert not out.exists()


def test_plan_shards_norecursedirs_default_parity(
    _planner_env: dict[str, Path],
) -> None:
    # The norecursedirs reset is pytest's registered default list, so a
    # build/ subtree stays out of the universe exactly as in legacy
    # collection (an empty reset would recurse into it).
    tree = _planner_env["tree"]
    build_dir = tree / "build"
    build_dir.mkdir()
    (build_dir / "test_in_build.py").write_text(
        "def test_in_build():\n    assert True\n", encoding="utf-8"
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(out)
    assert not any("test_in_build" in n for n in plan.eligible)
    assert "test_gamma.py::test_gamma" in plan.admitted


def test_corpus_receipt_metadata_only_package_is_error(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    (corpus / "stub").mkdir(parents=True)
    (corpus / "stub" / "LICENSE").write_text("text\n", encoding="utf-8")
    (corpus / "versions.json").write_text(
        json.dumps(
            {
                "stub": {
                    "repo": "example/stub",
                    "commit": "0" * 40,
                    "archive_sha256": "0" * 64,
                    "fetched_at": "2026-01-01T00:00:00Z",
                }
            }
        ),
        encoding="utf-8",
    )
    assert corpus_receipt_v1(corpus).state == "error"


def test_norecursedirs_reset_matches_pytest_default() -> None:
    # Literal pin: the reset string must stay byte-identical to pytest's
    # registered norecursedirs default (verified against _pytest.main).
    assert shard_cmd._NORECURSEDIRS_RESET == (
        "*.egg .* _darcs build CVS dist node_modules venv {arch}"
    )


def test_collection_args_preserve_pinned_config_tokens() -> None:
    # The pinned ini/rootdir/no-cacheprovider tokens must survive the
    # shared collection shaping verbatim (adjacency intact for -c).
    from pkcs11_check.core._unit_discovery import _collection_args

    shaped = _collection_args(
        [
            "-c",
            "/tmp/pinned/pytest.ini",
            "--rootdir=/some/root",
            "--confcutdir=/some/root",
            "-p",
            "no:cacheprovider",
            "-o",
            "python_files=test_*.py *_test.py",
        ],
        reset_addopts=True,
    )
    assert shaped[:2] == ["-c", "/tmp/pinned/pytest.ini"]
    assert "--rootdir=/some/root" in shaped
    assert "--confcutdir=/some/root" in shaped
    assert shaped.count("no:cacheprovider") == 1
    assert "python_files=test_*.py *_test.py" in shaped


def _add_x509_stub(tree: Path) -> None:
    pkg = tree / "x509"
    pkg.mkdir()
    (pkg / "test_limbo_import.py").write_text(
        "def load_limbo_testcases():\n    return []\n\n\n"
        "def test_limbo_stub():\n    assert load_limbo_testcases() == [] or True\n",
        encoding="utf-8",
    )


def test_plan_shards_x509_family_requires_limbo_file(
    _planner_env: dict[str, Path],
) -> None:
    _add_x509_stub(_planner_env["tree"])
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "limbo.json" in result.output
    assert not out.exists()


def test_plan_shards_x509_family_with_limbo_file_passes(
    _planner_env: dict[str, Path],
) -> None:
    _add_x509_stub(_planner_env["tree"])
    limbo_dir = _planner_env["corpus"] / "x509-limbo"
    limbo_dir.mkdir()
    (limbo_dir / "limbo.json").write_text('{"testcases": [{"id": "x"}]}\n', encoding="utf-8")
    stub_pin = {
        "repo": "example/stub",
        "commit": "0" * 40,
        "archive_sha256": "0" * 64,
        "fetched_at": "2026-01-01T00:00:00Z",
        "include": ["stub/"],
    }
    limbo_pin = {
        "repo": "example/limbo",
        "commit": "0" * 40,
        "archive_sha256": "0" * 64,
        "fetched_at": "2026-01-01T00:00:00Z",
        "include": ["x509-limbo/"],
    }
    (_planner_env["corpus"] / "versions.json").write_text(
        json.dumps(
            {
                "stub": {**stub_pin, "include_sha256": include_selection_hash(stub_pin)},
                "x509-limbo": {
                    **limbo_pin,
                    "include_sha256": include_selection_hash(limbo_pin),
                },
            }
        ),
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(out)
    assert "x509/test_limbo_import.py::test_limbo_stub" in plan.admitted


def test_plan_shards_empty_limbo_testcases_refuses(
    _planner_env: dict[str, Path],
) -> None:
    # limbo.json present but with zero testcases still yields only
    # placeholders: presence alone is not consumer evidence.
    _add_x509_stub(_planner_env["tree"])
    limbo_dir = _planner_env["corpus"] / "x509-limbo"
    limbo_dir.mkdir()
    (limbo_dir / "limbo.json").write_text('{"testcases": []}\n', encoding="utf-8")
    limbo_pin = {
        "repo": "example/limbo",
        "commit": "0" * 40,
        "archive_sha256": "0" * 64,
        "fetched_at": "2026-01-01T00:00:00Z",
        "include": ["x509-limbo/"],
    }
    entries = json.loads((_planner_env["corpus"] / "versions.json").read_text(encoding="utf-8"))
    entries["x509-limbo"] = {
        **limbo_pin,
        "include_sha256": include_selection_hash(limbo_pin),
    }
    (_planner_env["corpus"] / "versions.json").write_text(json.dumps(entries), encoding="utf-8")
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "limbo.json" in result.output
    assert not out.exists()


def test_plan_shards_cctv_ed25519_requires_vectors_file(
    _planner_env: dict[str, Path],
) -> None:
    tree = _planner_env["tree"]
    (tree / "test_cctv_ed25519.py").write_text(
        "def test_cctv_stub():\n    assert True\n", encoding="utf-8"
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "ed25519vectors.json" in result.output
    assert not out.exists()


def test_plan_shards_wycheproof_literal_requires_file(
    _planner_env: dict[str, Path],
) -> None:
    tree = _planner_env["tree"]
    pkg = tree / "wycheproof"
    pkg.mkdir()
    (pkg / "test_wycheproof_ed25519.py").write_text(
        ED25519_VECTOR_SOURCE,
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "ed25519_test.json" in result.output
    assert not out.exists()


def test_plan_shards_collection_skip_record_refuses(
    _planner_env: dict[str, Path],
) -> None:
    # A module-level collection skip (e.g. ACVP root absent) must refuse
    # planned admission instead of silently shrinking the roster.
    tree = _planner_env["tree"]
    (tree / "test_skipped_module.py").write_text(
        "import pytest\n\npytest.skip('vectors absent', allow_module_level=True)\n",
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "collection skipped" in result.output
    assert not out.exists()


def test_plan_shards_mlkem_encap_witness_refuses(
    _planner_env: dict[str, Path],
) -> None:
    tree = _planner_env["tree"]
    pkg = tree / "acvp"
    pkg.mkdir()
    (pkg / "test_acvp_mlkem.py").write_text(
        "def load_mlkem_encap_vectors():\n    return []\n\n\n"
        "def test_mlkem_stub():\n    assert load_mlkem_encap_vectors() == [] or True\n",
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "ML-KEM-encapDecap-FIPS203" in result.output
    assert not out.exists()


def test_plan_shards_all_limbo_cases_fixture_requires_limbo(
    _planner_env: dict[str, Path],
) -> None:
    tree = _planner_env["tree"]
    pkg = tree / "x509"
    pkg.mkdir()
    (pkg / "test_identity.py").write_text(
        "def test_identity_stub(all_limbo_cases=None):\n    assert True\n",
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "limbo.json" in result.output
    assert not out.exists()


def _add_acvp_stub(tree: Path, body: str) -> None:
    pkg = tree / "acvp"
    pkg.mkdir(exist_ok=True)
    (pkg / "test_acvp_stub.py").write_text(body, encoding="utf-8")


@pytest.mark.parametrize("folder", ["local", "acvp"])
def test_witness_follows_data_independent_source(
    _planner_env: dict[str, Path], folder: str
) -> None:
    pkg = _planner_env["tree"] / folder
    pkg.mkdir()
    (pkg / "test_local.py").write_text(
        'LABEL = {"ACVP-EXAMPLE-1.0": True}\ndef test_local():\n    assert 2 + 2 == 4\n',
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    assert f"{folder}/test_local.py::test_local" in load_shard_plan(out).admitted


def test_witness_wycheproof_only_inside_acvp(_planner_env: dict[str, Path]) -> None:
    _add_acvp_stub(
        _planner_env["tree"],
        ACVP_ECDH_BRIDGE_SOURCE,
    )
    out = _planner_env["root"] / "plan"
    missing = runner.invoke(app, _plan_args(_planner_env, out))
    assert missing.exit_code == 2, missing.output
    assert "ecdh_secp256r1_test.json" in missing.output
    assert "prompt" not in missing.output
    wp = _planner_env["corpus"] / "wycheproof" / "testvectors_v1"
    wp.mkdir(parents=True)
    (wp / "ecdh_secp256r1_test.json").write_text(
        '{"testGroups":[{"tests":[{"tcId":1}]}]}', encoding="utf-8"
    )
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    assert "acvp/test_acvp_stub.py::test_only" in load_shard_plan(out).admitted


@pytest.mark.parametrize("folder", ["local", "acvp"])
def test_witness_requires_mapped_algorithms_even_outside_acvp(
    _planner_env: dict[str, Path], folder: str
) -> None:
    pkg = _planner_env["tree"] / folder
    pkg.mkdir()
    (pkg / "test_mapped.py").write_text(
        "def load_acvp_vectors(name):\n    return []\n"
        "ALGS = {'SHA2-224-1.0': 1, 'SHA2-256-1.0': 2}\n"
        "def test_map():\n    for name, value in ALGS.items():\n        load_acvp_vectors(name)\n",
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2, result.output
    assert "SHA2-224-1.0" in result.output and "SHA2-256-1.0" in result.output
    assert not out.exists()


def test_witness_unresolved_call_not_certified_by_unrelated_prompt(
    _planner_env: dict[str, Path],
) -> None:
    _add_acvp_stub(
        _planner_env["tree"],
        "def load_acvp_vectors(name):\n    return []\n"
        "def get_case_name():\n    return 'A' + 'LG'\n"
        "def test_call():\n    load_acvp_vectors(get_case_name())\n",
    )
    other = _planner_env["corpus"] / "acvp" / "gen-val" / "json-files" / "OTHER"
    other.mkdir(parents=True)
    for name in ("prompt", "expectedResults"):
        (other / f"{name}.json").write_text(
            '{"testGroups":[{"tests":[{"tcId":1}]}]}', encoding="utf-8"
        )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2, result.output
    assert "unresolvable" in result.output and "load_acvp_vectors" in result.output
    assert not out.exists()


def test_plan_shards_acvp_pair_witness_refuses_metadata_only(
    _planner_env: dict[str, Path],
) -> None:
    # registration.json alone pairs nothing: _pair_files returns [].
    _add_acvp_stub(
        _planner_env["tree"],
        "def load_mldsa_sigver_vectors():\n    return []\n\n\n"
        "def test_sigver_stub():\n    assert load_mldsa_sigver_vectors() == [] or True\n",
    )
    sigver_dir = (
        _planner_env["corpus"] / "acvp" / "gen-val" / "json-files" / "ML-DSA-sigVer-FIPS204"
    )
    sigver_dir.mkdir(parents=True)
    (sigver_dir / "registration.json").write_text('{"algorithm": "ML-DSA"}\n', encoding="utf-8")
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "ML-DSA-sigVer-FIPS204" in result.output
    assert not out.exists()


def test_plan_shards_acvp_projection_empty_groups_refuses(
    _planner_env: dict[str, Path],
) -> None:
    # {"testGroups": []} parses truthy at top level but yields zero vectors.
    _add_acvp_stub(
        _planner_env["tree"],
        "def load_mlkem_encap_vectors():\n    return []\n\n\n"
        "def test_encap_stub():\n    assert load_mlkem_encap_vectors() == [] or True\n",
    )
    encap_dir = (
        _planner_env["corpus"] / "acvp" / "gen-val" / "json-files" / "ML-KEM-encapDecap-FIPS203"
    )
    encap_dir.mkdir(parents=True)
    (encap_dir / "internalProjection.json").write_text(
        '{"algorithm": "ML-KEM", "testGroups": []}\n', encoding="utf-8"
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "ML-KEM-encapDecap-FIPS203" in result.output
    assert not out.exists()


def test_plan_shards_wycheproof_hmac_bypass_not_demanded(
    _planner_env: dict[str, Path],
) -> None:
    # The HMAC loader explicitly skips its sha256 entry; the planner
    # must not invent that dependency.
    tree = _planner_env["tree"]
    pkg = tree / "wycheproof"
    pkg.mkdir()
    (pkg / "test_wycheproof_hmac.py").write_text(
        HMAC_VECTOR_SHAPE_SOURCE,
        encoding="utf-8",
    )
    wp_dir = _planner_env["corpus"] / "wycheproof" / "testvectors_v1"
    wp_dir.mkdir(parents=True)
    (wp_dir / "hmac_sha512_test.json").write_text(
        '{"testGroups": [{"tests": [{"tcId": 1}]}]}\n', encoding="utf-8"
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(out)
    assert "wycheproof/test_wycheproof_hmac.py::test_wp_hmac_stub" in plan.admitted


def test_plan_shards_aes_delegating_loader_witness_refuses(
    _planner_env: dict[str, Path],
) -> None:
    # AES leaves forward a literal to load_acvp_vectors via a delegating
    # loader; the algorithm directory must carry prompt/expected pairs.
    _add_acvp_stub(
        _planner_env["tree"],
        "def _load_vectors(name):\n    return []\n\n\n"
        "def test_aes_stub():\n    assert _load_vectors('ACVP-AES-CCM-1.0') == [] or True\n",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "ACVP-AES-CCM-1.0" in result.output
    assert not out.exists()


def test_plan_shards_aes_delegating_loader_witness_passes_with_pairs(
    _planner_env: dict[str, Path],
) -> None:
    _add_acvp_stub(
        _planner_env["tree"],
        "def _load_vectors(name):\n    return []\n\n\n"
        "def test_aes_stub():\n    assert _load_vectors('ACVP-AES-CCM-1.0') == [] or True\n",
    )
    algo_dir = _planner_env["corpus"] / "acvp" / "gen-val" / "json-files" / "ACVP-AES-CCM-1.0"
    algo_dir.mkdir(parents=True)
    (algo_dir / "prompt.json").write_text(
        '{"testGroups": [{"tests": [{"tcId": 1}]}]}\n', encoding="utf-8"
    )
    (algo_dir / "expectedResults.json").write_text('[{"tcId": 1}]\n', encoding="utf-8")
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    plan = load_shard_plan(out)
    assert "acvp/test_acvp_stub.py::test_aes_stub" in plan.admitted


def test_plan_shards_corpus_mismatch_refused(_planner_env: dict[str, Path]) -> None:
    # A versions.json entry whose commit disagrees with its sources.toml
    # pin is a signed mismatch: admission refuses (admission-record IN3b).
    corpus = _planner_env["corpus"]
    entries = json.loads((corpus / "versions.json").read_text(encoding="utf-8"))
    entries["stub"]["commit"] = "f" * 40
    (corpus / "versions.json").write_text(json.dumps(entries), encoding="utf-8")
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "mismatch" in result.output
    assert not out.exists()


def test_plan_shards_xts_each_version_required(_planner_env: dict[str, Path]) -> None:
    tree = _planner_env["tree"]
    pkg = tree / "acvp" / "aes"
    pkg.mkdir(parents=True)
    (pkg / "test_xts.py").write_text(
        "def load_acvp_vectors(name):\n    return []\n\n\n"
        "def _load_xts_vectors(version):\n"
        "    return load_acvp_vectors(f'ACVP-AES-XTS-{version}')\n\n\n"
        "def test_xts_stub():\n"
        "    _load_xts_vectors('1.0')\n    _load_xts_vectors('2.0')\n    assert True\n",
        encoding="utf-8",
    )
    base = _planner_env["corpus"] / "acvp" / "gen-val" / "json-files"
    for version in ("1.0", "2.0"):
        algo_dir = base / f"ACVP-AES-XTS-{version}"
        algo_dir.mkdir(parents=True)
        (algo_dir / "prompt.json").write_text(
            '{"testGroups": [{"tests": [{"tcId": 1}]}]}\n', encoding="utf-8"
        )
        (algo_dir / "expectedResults.json").write_text(
            '{"testGroups": [{"tests": [{"tcId": 1}]}]}\n', encoding="utf-8"
        )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 0, result.output
    # Remove only 2.0: prefix witness alone must not mask the loss.
    import shutil

    shutil.rmtree(base / "ACVP-AES-XTS-2.0")
    out2 = _planner_env["root"] / "plan2"
    result2 = runner.invoke(app, _plan_args(_planner_env, out2))
    assert result2.exit_code == 2
    assert "ACVP-AES-XTS-2.0" in result2.output
    assert not out2.exists()


def test_plan_shards_cts_variants_required(_planner_env: dict[str, Path]) -> None:
    tree = _planner_env["tree"]
    pkg = tree / "acvp" / "aes"
    pkg.mkdir(parents=True)
    (pkg / "test_cts.py").write_text(
        "def load_cbc_cs_vectors(v):\n    return []\n\n\n"
        "def test_cts_stub():\n"
        "    load_cbc_cs_vectors('1')\n    load_cbc_cs_vectors('2')\n"
        "    load_cbc_cs_vectors('3')\n    assert True\n",
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "ACVP-AES-CBC-CS1-1.0" in result.output
    assert "ACVP-AES-CBC-CS2-1.0" in result.output
    assert "ACVP-AES-CBC-CS3-1.0" in result.output
    assert not out.exists()


def test_plan_shards_paired_empty_prompts_refuse(_planner_env: dict[str, Path]) -> None:
    _add_acvp_stub(
        _planner_env["tree"],
        "def _load_vectors(name):\n    return []\n\n\n"
        "def test_aes_stub():\n    assert _load_vectors('ACVP-AES-CCM-1.0') == [] or True\n",
    )
    algo_dir = _planner_env["corpus"] / "acvp" / "gen-val" / "json-files" / "ACVP-AES-CCM-1.0"
    algo_dir.mkdir(parents=True)
    (algo_dir / "prompt.json").write_text('{"testGroups": []}\n', encoding="utf-8")
    (algo_dir / "expectedResults.json").write_text(
        '{"testGroups": [{"tests": [{"tcId": 1}]}]}\n', encoding="utf-8"
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "ACVP-AES-CCM-1.0" in result.output
    assert not out.exists()


def test_plan_shards_decap_only_projection_refuses_encap(
    _planner_env: dict[str, Path],
) -> None:
    _add_acvp_stub(
        _planner_env["tree"],
        "def load_mlkem_encap_vectors():\n    return []\n\n\n"
        "def test_encap_stub():\n    assert load_mlkem_encap_vectors() == [] or True\n",
    )
    encap_dir = (
        _planner_env["corpus"] / "acvp" / "gen-val" / "json-files" / "ML-KEM-encapDecap-FIPS203"
    )
    encap_dir.mkdir(parents=True)
    (encap_dir / "internalProjection.json").write_text(
        '{"testGroups": [{"function": "decapsulation", "tests": [{"tcId": 1}]}]}\n',
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "ML-KEM-encapDecap-FIPS203" in result.output
    assert not out.exists()


def test_plan_shards_corpus_pin_drift_variants_refused(
    _planner_env: dict[str, Path],
) -> None:
    # Archive drift, include drift, foreign package, and unrecorded
    # on-disk package all refuse as signed mismatches.
    corpus = _planner_env["corpus"]
    original = json.loads((corpus / "versions.json").read_text(encoding="utf-8"))

    def _run(label: str, needle: str = "mismatch") -> None:
        out = _planner_env["root"] / f"plan-{label}"
        result = runner.invoke(app, _plan_args(_planner_env, out))
        assert result.exit_code == 2, result.output
        assert needle in result.output
        assert not out.exists()

    drifted = json.loads(json.dumps(original))
    drifted["stub"]["archive_sha256"] = "f" * 64
    (corpus / "versions.json").write_text(json.dumps(drifted), encoding="utf-8")
    _run("archive")

    drifted = json.loads(json.dumps(original))
    drifted["stub"]["include_sha256"] = "f" * 64
    (corpus / "versions.json").write_text(json.dumps(drifted), encoding="utf-8")
    _run("include")

    drifted = json.loads(json.dumps(original))
    drifted["foreign"] = dict(drifted["stub"])
    (corpus / "versions.json").write_text(json.dumps(drifted), encoding="utf-8")
    _run("foreign")

    drifted = json.loads(json.dumps(original))
    drifted["acvp"] = {"repo": "example/acvp"}
    (corpus / "versions.json").write_text(json.dumps(drifted), encoding="utf-8")
    _run("unknown", needle="receipt identity unknown")

    (corpus / "versions.json").write_text(json.dumps(original), encoding="utf-8")
    (corpus / "acvp").mkdir(exist_ok=True)
    drifted = json.loads(json.dumps(original))
    del drifted["acvp"]
    (corpus / "versions.json").write_text(json.dumps(drifted), encoding="utf-8")
    _run("unrecorded")


def test_plan_shards_cts_unresolvable_refuses(_planner_env: dict[str, Path]) -> None:
    # Mentioning the CTS loader without any literal variant call cannot
    # be witnessed exactly: refuse instead of admitting quietly.
    tree = _planner_env["tree"]
    pkg = tree / "acvp" / "aes"
    pkg.mkdir(parents=True)
    (pkg / "test_cts_var.py").write_text(
        "def load_cbc_cs_vectors(v):\n    return []\n\n\n"
        "VERSION = '2'\n"
        "def test_cts_var_stub():\n    load_cbc_cs_vectors(VERSION)\n    assert True\n",
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "unresolvable" in result.output
    assert not out.exists()


def test_plan_shards_rsa_pss_empty_content_refuses(
    _planner_env: dict[str, Path],
) -> None:
    tree = _planner_env["tree"]
    pkg = tree / "wycheproof"
    pkg.mkdir()
    (pkg / "test_wycheproof_rsa_pss.py").write_text(
        RSA_PSS_GLOB_SOURCE,
        encoding="utf-8",
    )
    wp_dir = _planner_env["corpus"] / "wycheproof" / "testvectors_v1"
    wp_dir.mkdir(parents=True)
    (wp_dir / "rsa_pss_2048_8192_nohash_test.json").write_text(
        '{"testGroups": []}\n', encoding="utf-8"
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "globs it" in result.output
    assert not out.exists()


def test_plan_shards_cts_mixed_calls_unresolvable(
    _planner_env: dict[str, Path],
) -> None:
    # One literal call plus one variable call: the count clause must
    # refuse even though a literal variant was resolved.
    tree = _planner_env["tree"]
    pkg = tree / "acvp" / "aes"
    pkg.mkdir(parents=True)
    (pkg / "test_cts_mixed.py").write_text(
        "VERSION = '2'\n"
        "def test_cts_mixed_stub():\n"
        "    load_cbc_cs_vectors('1')\n    load_cbc_cs_vectors(VERSION)\n    assert True\n",
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "unresolvable" in result.output
    assert not out.exists()


def test_plan_shards_xts_unresolvable_refuses(_planner_env: dict[str, Path]) -> None:
    tree = _planner_env["tree"]
    pkg = tree / "acvp" / "aes"
    pkg.mkdir(parents=True)
    (pkg / "test_xts_var.py").write_text(
        "def load_acvp_vectors(name):\n    return []\n\n\n"
        "def _load_xts_vectors(version):\n"
        "    return load_acvp_vectors(f'ACVP-AES-XTS-{version}')\n\n\n"
        "VERSION = '2.0'\n"
        "def test_xts_var_stub():\n    _load_xts_vectors(VERSION)\n    assert True\n",
        encoding="utf-8",
    )
    out = _planner_env["root"] / "plan"
    result = runner.invoke(app, _plan_args(_planner_env, out))
    assert result.exit_code == 2
    assert "unresolvable" in result.output
    assert not out.exists()


def test_check_corpus_pins_unparseable_fails_closed(tmp_path: Path) -> None:
    import typer

    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "versions.json").write_text("not json", encoding="utf-8")
    try:
        shard_cmd._check_corpus_pins(corpus)
    except typer.Exit as exc:
        assert exc.exit_code == 2
    else:
        raise AssertionError("expected planner refusal")


def test_a_wrong_corpus_receipt_names_the_command_that_repairs_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import typer

    monkeypatch.setattr(shard_cmd, "_pin_manifest", lambda: {"acvp": {"commit": "a" * 40}})
    receipt = {"acvp": {"commit": "b" * 40, "fetched": "2026-01-01"}}
    (tmp_path / "versions.json").write_text(json.dumps(receipt), encoding="utf-8")
    monkeypatch.setattr(shard_cmd, "_fetched_receipt", lambda entry: entry)
    with pytest.raises(typer.Exit):
        shard_cmd._check_corpus_pins(tmp_path)
    assert "run pkcs11-check fetch-data" in " ".join(capsys.readouterr().err.split())
