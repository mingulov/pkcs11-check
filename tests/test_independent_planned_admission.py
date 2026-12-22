"""Pure public-file V3 admission on fixed arithmetic sources."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from pkcs11_check.core.collection_identity import collection_identity_v2, isolation_policy_sha256
from pkcs11_check.core.independent_planned_admission import (
    freeze_independent_plan_admission,
    verify_independent_plan_bookend,
)
from pkcs11_check.core.shard_execution import ShardBinding
from pkcs11_check.core.shard_plan import TargetPolicy
from pkcs11_check.provenance import corpus_receipt_v1
from tests.test_independent_plan import _options
from tests.test_shard_plan import _build, _selection


def _prepared(tmp: Path, *, shards: int = 2):
    product = tmp / "package"
    root = product / "testcases"
    root.mkdir(parents=True)
    data = tmp / "corpus"
    (data / "arithmetic").mkdir(parents=True)
    (data / "arithmetic" / "records.json").write_text("[1,4,9]\n", encoding="utf-8")
    (data / "versions.json").write_text(
        json.dumps(
            {
                "arithmetic": {
                    "repo": "example/arith",
                    "commit": "a" * 40,
                    "archive_sha256": "b" * 64,
                    "fetched_at": "2026-01-01T00:00:00Z",
                }
            }
        ),
        encoding="utf-8",
    )
    files = ("test_sum.py", "test_product.py")
    scope = []
    for name in files:
        (root / name).write_text("def test_case():\n    assert 8 * 8 == 64\n", encoding="utf-8")
        scope.append(f"{name}::test_case")
    corpus = corpus_receipt_v1(data)
    assert corpus.state == "present"
    plan = _build(
        tmp / "plan",
        **_options(
            selection=replace(
                _selection(), isolation_policy_sha256=isolation_policy_sha256("file")
            ),
            product_tree_sha256=collection_identity_v2(product, root).payload_sha256(),
            corpus_receipt_sha256=corpus.sha256,
            eligible=scope,
            selected=scope,
            admitted=scope,
            exclusions={},
            affinity_groups=tuple((name, (case,)) for name, case in zip(files, scope, strict=True)),
            num_shards=shards,
        ),
    )
    return (
        ShardBinding(plan, shards - 1, "attempt-b", "fixed-host"),
        root,
        product,
        data,
        frozenset(files),
    )


def test_admits_exact_assigned_verified_public_file_and_bookends(tmp_path: Path):
    binding, root, product, data, files = _prepared(tmp_path)
    proof = freeze_independent_plan_admission(binding, root, product, data, public_files=files)
    assert proof.files == tuple(root / name for name in binding.assignment.files)
    assert proof.expected_flags == binding.plan.observed_flags
    verify_independent_plan_bookend(proof)
    (data / "arithmetic" / "records.json").write_text("[1,4,9,16]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="corpus"):
        verify_independent_plan_bookend(proof)


@pytest.mark.parametrize(
    "change", ["other-file", "root-alias", "tree", "policy", "slot0", "vector", "filtered"]
)
def test_refuses_unapproved_or_mismatched_program_before_any_worker(tmp_path: Path, change: str):
    binding, root, product, data, files = _prepared(tmp_path)
    if change == "other-file":
        files = frozenset(binding.assignment.files)
    elif change == "root-alias":
        alias = tmp_path / "alias"
        alias.symlink_to(root, target_is_directory=True)
        root = alias
    elif change == "tree":
        (product / "surprise.py").write_text("# local unrelated edit", encoding="utf-8")
    elif change == "policy":
        binding = replace(binding, plan=replace(binding.plan, selection=_selection()))
    elif change == "slot0":
        binding = replace(
            binding,
            plan=replace(
                binding.plan, target_policy=TargetPolicy(slot_index=0), slot_selector_value=0
            ),
        )
    elif change == "vector":
        binding = replace(binding, plan=replace(binding.plan, vector_files=("test_sum.py",)))
    elif change == "filtered":
        binding = replace(
            binding,
            plan=replace(binding.plan, selection=replace(binding.plan.selection, match="test")),
        )
    with pytest.raises(ValueError, match="plan|scope|root|product"):
        freeze_independent_plan_admission(binding, root, product, data, public_files=files)
