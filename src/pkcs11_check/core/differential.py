"""N-way differential cross-provider oracle.

For a DETERMINISTIC vector (a known-answer test - Wycheproof/ACVP/CCTV KATs), every
conformant provider must reach the same verdict. Running the same node-id across N
providers and flagging the odd-one-out is a low-false-positive finder: the minority on a
deterministic vector is a suspect (wrong crypto, a spurious rejection, or a crash). This
module is the pure agreement check; the CLI feeds it per-provider node-id -> outcome maps
from the pooled report artifacts. Capability skips are excluded (a legitimate provider
difference, not a crypto disagreement).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from pkcs11_check.core._report_records import _outcome_is_higher
from pkcs11_check.core.nodeids import name_across_runs, normalize_nodeid
from pkcs11_check.core.report_log import map_report_record_outcome
from pkcs11_check.provenance import data_commit

# Test-level (node-id) verdict -> broad comparison class. Distinct from
# compare_results.status_class, which maps unit-level statuses. "xfail" is kept its own
# class: on a deterministic KAT a clean deviation still disagrees with providers that passed.
_OUTCOME_CLASS: dict[str, str] = {
    "passed": "pass",
    "xpassed": "pass",
    "failed": "failure",
    "crashed": "failure",
    "timeout": "failure",
    "error": "failure",
    "xfailed": "xfail",
    "skipped": "skipped",
    "empty": "skipped",
    "crash_limited": "skipped",
    "escalated": "skipped",
}

# Classes that count as "the provider actually ran this vector" (a comparable verdict).
_ATTEMPTED_CLASSES = frozenset({"pass", "failure", "xfail"})

# Per-package identity: (name, repo, commit, archive_sha256, present,
# expected_include_sha256 | None, recorded_include_sha256 | None,
# recorded_commit | None, recorded_archive_sha256 | None). None is unknown
# (a pre-key receipt or an older shape without the key), never a value;
# "" is a KNOWN empty selection (EX4, same rule as shard merge).
type TestDataIdentity = tuple[
    str, str, str, str, bool, str | None, str | None, str | None, str | None
]
type ProvenanceFingerprint = tuple[str, bool, tuple[TestDataIdentity, ...]]


def provenance_fingerprint(payload: Mapping[str, Any]) -> ProvenanceFingerprint | None:
    """Return the comparable framework/test-data identity, or None if incomplete."""
    provenance = payload.get("provenance")
    if not isinstance(provenance, Mapping):
        return None
    framework = provenance.get("framework")
    test_data = provenance.get("test_data")
    if isinstance(framework, Mapping) and "used_versions" in framework:
        return None  # a resumed run: several versions, or one that is not recorded
    if not isinstance(framework, Mapping) or not isinstance(test_data, list) or not test_data:
        return None
    version = framework.get("version")
    dirty = framework.get("dirty")
    if not isinstance(version, str) or not version.strip() or dirty is not False:
        return None

    identities: list[TestDataIdentity] = []
    names: set[str] = set()
    for item in test_data:
        if not isinstance(item, Mapping):
            return None
        name = item.get("name")
        repo = item.get("repo")
        commit = item.get("commit")
        archive_sha256 = item.get("archive_sha256")
        present = item.get("present")
        if (
            "used_commits" in item
            or not isinstance(name, str)
            or not name.strip()
            or not isinstance(repo, str)
            or not repo.strip()
            or not isinstance(commit, str)
            or not commit.strip()
            or not isinstance(archive_sha256, str)
            or not archive_sha256.strip()
            or not isinstance(present, bool)
            or name in names
        ):
            return None
        names.add(name)
        expected = item.get("include_sha256")
        fetched = item.get("fetched")
        recorded = fetched.get("include_sha256") if isinstance(fetched, Mapping) else None
        # HX5: the expected (pin) and installed (receipt) identities
        # compare INDEPENDENTLY. commit/archive keep the pin (exact
        # match, as pre-GX4); the receipt's commit/archive ride
        # alongside under the unknown rule -- so a stale receipt can
        # neither erase a pin conflict (the GX4 override did) nor hide
        # a genuine install fork. Blank/non-string receipt fields read
        # as unknown, never as values.
        recorded_commit = data_commit(item)
        recorded_archive: str | None = None
        if isinstance(fetched, Mapping):
            fetched_archive = fetched.get("archive_sha256")
            if isinstance(fetched_archive, str) and fetched_archive.strip():
                recorded_archive = fetched_archive
        identities.append(
            (
                name,
                repo,
                commit,
                archive_sha256,
                present,
                expected if isinstance(expected, str) else None,
                recorded if isinstance(recorded, str) else None,
                recorded_commit,
                recorded_archive,
            )
        )
    return version, dirty, tuple(sorted(identities))


def provenance_fingerprints_agree(fingerprints: Iterable[ProvenanceFingerprint]) -> bool:
    """Whether provider fingerprints describe comparable test inputs (FX3).

    The base identity (framework version/dirty + per-package
    name/repo/commit/archive/present) must match exactly; the extraction
    selection identities (expected + recorded ``include_sha256``)
    compare under the shard merge's unknown rule (EX4): absent is
    unknown (merges), but two KNOWN values that differ (same archive,
    different selections = genuinely different test inputs) disagree.
    The known values collect across ALL sides, so an unknown third
    side never masks a conflict between two known ones. The ACTUAL
    installed identity (receipt commit/archive when known, else the
    pin) must match exactly across sides (GX4, restored by IX4): a
    stale receipt against an unknown side is a proven install fork,
    while a receipt matching the pin still merges.
    """
    fps = list(fingerprints)
    if not fps:
        return True
    if len({(fp[0], fp[1]) for fp in fps}) != 1:
        return False
    by_name = [{item[0]: item for item in fp[2]} for fp in fps]
    if len({frozenset(mapping) for mapping in by_name}) != 1:
        return False
    for name in by_name[0]:
        base = {(m[name][1], m[name][2], m[name][3], m[name][4]) for m in by_name}
        if len(base) != 1:
            return False
        if len({m[name][5] for m in by_name} - {None}) > 1:
            return False
        if len({m[name][6] for m in by_name} - {None}) > 1:
            return False
        # IX4: the ACTUAL installed identity per side is its receipt
        # when known, else its pin (the pin check above already forced
        # all pins equal). GX4's unknown-vs-known refusal is exactly
        # this: a stale receipt against a missing one forks the
        # actuals and refuses, while a receipt matching the pin
        # agrees with the unknown side's fallback. This subsumes
        # HX5's recorded-vs-recorded check (two known forks already
        # fork the actuals) without erasing the pin check.
        actual_commits = {m[name][7] if m[name][7] is not None else m[name][2] for m in by_name}
        if len(actual_commits) != 1:
            return False
        actual_archives = {m[name][8] if m[name][8] is not None else m[name][3] for m in by_name}
        if len(actual_archives) != 1:
            return False
    return True


@dataclass(frozen=True)
class ProviderDisagreement:
    """One node-id where providers that ran it did not reach the same verdict."""

    nodeid: str
    outcomes: dict[str, str]  # provider -> outcome class (only providers that attempted)
    majority: str  # the majority class, or "tie" when there is no single majority
    minority_providers: list[str]  # the odd ones out (all attempters when "tie")
    # Providers whose retained attempts disagreed with each other on this
    # node-id, even when the folded outcomes agree: intermittence is
    # evidence, never manufactured agreement.
    mixed_providers: tuple[str, ...] = ()


def _outcome_class(status: str) -> str:
    return _OUTCOME_CLASS.get(status, "unknown")


def _attempted_outcomes(
    per_provider_outcomes: Mapping[str, Mapping[str, str]], nodeid: str
) -> dict[str, str]:
    return {
        provider: outcome_class
        for provider, outcomes in per_provider_outcomes.items()
        if nodeid in outcomes
        and (outcome_class := _outcome_class(outcomes[nodeid])) in _ATTEMPTED_CLASSES
    }


def load_provider_attempts(
    records: Iterable[Mapping[str, Any]],
) -> tuple[dict[str, str], dict[str, frozenset[str]]]:
    """Fold one provider's records in a single streaming pass.

    Returns ``(outcomes, mixed)``: the node-id -> unified-outcome map
    and the per-node-id mixed-attempt evidence. Retained attempts of
    one node-id fold by the shared outcome priority (a failure is
    never overwritten by a later pass), uniformly across ``call`` and
    participating ``setup`` records — a retained setup failure is a
    failure-class attempt, so it both wins the fold over a pass and
    marks the node-id mixed. A test that only reached a ``setup``
    skip is recorded as skipped.
    """
    outcomes: dict[str, str] = {}
    classes_by_nodeid: dict[str, set[str]] = {}
    for rec in records:
        if rec.get("$report_type") != "TestReport":
            continue
        raw_nodeid = rec.get("nodeid")
        raw_outcome = rec.get("outcome")
        if not isinstance(raw_nodeid, str) or not isinstance(raw_outcome, str):
            continue
        nodeid = name_across_runs(raw_nodeid.strip())
        if not nodeid:
            continue
        when = rec.get("when")
        if when == "call":
            candidate = map_report_record_outcome(rec)
        elif when == "setup" and raw_outcome in {"failed", "skipped"}:
            candidate = map_report_record_outcome(rec)
        else:
            continue
        if _outcome_is_higher(candidate, outcomes.get(nodeid)):
            outcomes[nodeid] = candidate
        cls = _outcome_class(candidate)
        if cls in _ATTEMPTED_CLASSES:
            classes_by_nodeid.setdefault(nodeid, set()).add(cls)
    mixed = {
        nodeid: frozenset(classes)
        for nodeid, classes in classes_by_nodeid.items()
        if len(classes) > 1
    }
    return outcomes, mixed


def load_provider_outcomes(records: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    """Extract a node-id -> unified-outcome map from one provider's report.jsonl records.

    Uses the ``call`` phase outcome (with wasxfail mapping); a test that only reached a
    ``setup`` skip is recorded as skipped. Retained attempts of one node-id fold by
    the shared outcome priority (a failure is never overwritten by a later pass);
    use :func:`load_provider_mixed_attempts` for the per-attempt evidence.
    """
    outcomes, _mixed = load_provider_attempts(records)
    return outcomes


def load_provider_mixed_attempts(
    records: Iterable[Mapping[str, Any]],
) -> dict[str, frozenset[str]]:
    """Node-ids whose retained attempts reached different classes.

    Only attempted classes (pass/failure/xfail) count: a pass beside a
    skip is not intermittence. ``setup`` failures count as
    failure-class attempts beside a call-phase pass. The folded
    outcome lives in :func:`load_provider_outcomes`; this map
    preserves what the fold would otherwise erase.
    """
    _outcomes, mixed = load_provider_attempts(records)
    return mixed


def is_kat_nodeid(nodeid: str) -> bool:
    """Return whether nodeid belongs to an explicitly supported deterministic suite."""
    head = normalize_nodeid(nodeid).split("::", 1)[0]
    rooted = "/" + head.lstrip("/")
    if "/testcases/wycheproof/" in rooted or "/testcases/acvp/" in rooted:
        return True
    parent, separator, filename = rooted.rpartition("/")
    return (
        bool(separator)
        and parent.endswith("/testcases")
        and filename.startswith("test_cctv_")
        and filename.endswith(".py")
    )


def comparable_nodeids(
    per_provider_outcomes: Mapping[str, Mapping[str, str]],
    *,
    min_providers: int = 2,
    nodeid_filter: frozenset[str] | None = None,
) -> frozenset[str]:
    """Return node IDs attempted by at least ``min_providers`` providers."""
    all_nodeids = {nodeid for outcomes in per_provider_outcomes.values() for nodeid in outcomes}
    if nodeid_filter is not None:
        all_nodeids &= nodeid_filter
    return frozenset(
        nodeid
        for nodeid in all_nodeids
        if len(_attempted_outcomes(per_provider_outcomes, nodeid)) >= min_providers
    )


def comparison_components(
    per_provider_outcomes: Mapping[str, Mapping[str, str]],
    *,
    nodeids: Iterable[str],
) -> tuple[frozenset[str], ...]:
    """Return provider components joined by shared attempted node IDs."""
    adjacency: dict[str, set[str]] = {provider: set() for provider in per_provider_outcomes}
    for nodeid in nodeids:
        participants = set(_attempted_outcomes(per_provider_outcomes, nodeid))
        for provider in participants:
            adjacency[provider].update(participants - {provider})

    remaining = set(adjacency)
    components: list[frozenset[str]] = []
    while remaining:
        pending = [min(remaining)]
        component: set[str] = set()
        while pending:
            provider = pending.pop()
            if provider in component:
                continue
            component.add(provider)
            pending.extend(adjacency[provider] - component)
        remaining -= component
        components.append(frozenset(component))
    return tuple(sorted(components, key=lambda component: tuple(sorted(component))))


def find_disagreements(
    per_provider_outcomes: Mapping[str, Mapping[str, str]],
    *,
    min_providers: int = 2,
    nodeid_filter: frozenset[str] | None = None,
    per_provider_mixed: Mapping[str, Mapping[str, frozenset[str]]] | None = None,
) -> list[ProviderDisagreement]:
    """Flag node-ids where providers that ran them disagree on the verdict.

    Args:
        per_provider_outcomes: provider name -> {node-id -> raw outcome string}.
        min_providers: minimum providers that must have ATTEMPTED (non-skip) a node-id
            for it to be comparable.
        nodeid_filter: if given, only these node-ids are considered (e.g. restrict to
            deterministic KAT suites for soundness).

    Returns disagreements sorted by node-id.
    """
    disagreements: list[ProviderDisagreement] = []
    for nodeid in sorted(
        comparable_nodeids(
            per_provider_outcomes,
            min_providers=min_providers,
            nodeid_filter=nodeid_filter,
        )
    ):
        attempted = _attempted_outcomes(per_provider_outcomes, nodeid)
        mixed = tuple(
            sorted(
                provider
                for provider in attempted
                if per_provider_mixed is not None and nodeid in per_provider_mixed.get(provider, {})
            )
        )
        if len(set(attempted.values())) <= 1:
            if not mixed:
                continue  # unanimous verdict, clean attempts
            # Folded outcomes agree, but a provider's retained attempts
            # disagreed with each other: intermittence is disagreement
            # evidence, never manufactured agreement.
            disagreements.append(
                ProviderDisagreement(
                    nodeid=nodeid,
                    outcomes=dict(attempted),
                    majority=next(iter(set(attempted.values()))),
                    minority_providers=sorted(mixed),
                    mixed_providers=mixed,
                )
            )
            continue

        counts = Counter(attempted.values())
        top_count = counts.most_common(1)[0][1]
        majority_classes = [cls for cls, n in counts.items() if n == top_count]
        if len(majority_classes) == 1:
            majority = majority_classes[0]
            minority = sorted(p for p, c in attempted.items() if c != majority)
        else:
            majority = "tie"
            minority = sorted(attempted)
        disagreements.append(
            ProviderDisagreement(
                nodeid=nodeid,
                outcomes=dict(attempted),
                majority=majority,
                minority_providers=minority,
                mixed_providers=mixed,
            )
        )
    return disagreements
