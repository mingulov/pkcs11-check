"""Close the local inputs for a supported version-3 independent whole-file shard."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from pkcs11_check import __version__
from pkcs11_check.core.collection_identity import collection_identity_v2, isolation_policy_sha256
from pkcs11_check.core.shard_plan import INDEPENDENT_SCHEMA
from pkcs11_check.provenance import corpus_receipt_v1

if TYPE_CHECKING:
    from pkcs11_check.core.shard_execution import ShardBinding


@dataclass(frozen=True, slots=True)
class IndependentPlanAdmission:
    """One existing assignment and current, read-only local input bindings."""

    binding: ShardBinding
    root: Path
    package: Path
    data: Path
    files: tuple[Path, ...]

    @property
    def expected_flags(self) -> tuple[tuple[int, int], ...]:
        return self.binding.plan.observed_flags


def verify_independent_plan_bookend(admission: IndependentPlanAdmission) -> None:
    """Require the stock product, policy and corpus identities before issue."""
    plan = admission.binding.plan
    if plan.target_policy is not None and plan.target_policy.observation_only:
        raise ValueError("Planner URI plan is observation-only and cannot be executed")
    try:
        if (
            plan.package_version != __version__
            or collection_identity_v2(admission.package, admission.root).payload_sha256()
            != plan.product_tree_sha256
            or isolation_policy_sha256(plan.selection.isolation)
            != plan.selection.isolation_policy_sha256
        ):
            raise ValueError
    except (OSError, RuntimeError, ValueError):
        raise ValueError("Independent plan product or collection policy changed") from None
    corpus = corpus_receipt_v1(admission.data)
    if corpus.state != "present" or corpus.sha256 != plan.corpus_receipt_sha256:
        raise ValueError("Independent plan corpus could not be verified")


def freeze_independent_plan_admission(
    binding: ShardBinding,
    root: Path,
    package: Path,
    data: Path,
    *,
    public_files: frozenset[str],
) -> IndependentPlanAdmission:
    """Check the closed initial public whole-file pilot against an admitted plan.

    Do not expand an assignment, issue work, or interpret a planner client
    hash as provider identity. The caller has already enforced stock CLI and
    runtime-equivalence assertions. Local target admission follows separately.
    """
    plan = binding.plan
    selection = plan.selection
    if (
        plan.schema != INDEPENDENT_SCHEMA
        or plan.target_policy is None
        or plan.target_policy.slot_index is not None
        or plan.target_policy.intent_sha256 is not None
        or plan.vector_files
        or selection.isolation != "file"
        or selection.destructive
        or selection.ckr_strict
        or selection.match is not None
        or selection.marker is not None
        or selection.category is not None
        or selection.skip_slow
        or selection.only_slow
        or selection.disabled_baseline_sha256 is not None
        or plan.exclusions
        or plan.eligible != plan.selected
        or plan.selected != plan.admitted
        or not plan.admitted
        or not set(node.partition("::")[0] for node in plan.admitted) <= public_files
    ):
        raise ValueError("Independent plan must use the exact reviewed public whole-file scope")
    try:
        if not root.is_relative_to(package) or any(
            not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir()
            for path in (root, package, data)
        ):
            raise ValueError
        assignment = binding.plan.shards[binding.shard_index]
        files = tuple(root / name for name in assignment.files)
        if (
            not files
            or len(files) != len(set(files))
            or set(assignment.files) != {node.partition("::")[0] for node in assignment.nodeids}
            or any(
                not path.is_relative_to(root)
                or path.relative_to(root).as_posix() not in public_files
                or path.resolve(strict=True) != path
                or not path.is_file()
                for path in files
            )
        ):
            raise ValueError
    except (OSError, RuntimeError, ValueError):
        raise ValueError("Independent plan has an unconfirmed file or input root") from None
    admission = IndependentPlanAdmission(binding, root, package, data, files)
    verify_independent_plan_bookend(admission)
    return admission
