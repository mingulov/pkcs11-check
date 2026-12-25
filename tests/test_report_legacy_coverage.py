"""S154 (lane-RED re-derived on base): legacy coverage schema reading."""

from __future__ import annotations

from pkcs11_check.report.capability import (
    advertised_not_operational,
    never_invoked_advertised,
    render_capability_gaps,
)
from pkcs11_check.report.health import coverage_funnel


def _cov(mech: dict[str, object]) -> dict[str, object]:
    return {"mechanism_coverage": mech}


def test_legacy_available_names_count_as_advertised() -> None:
    line = coverage_funnel(
        _cov({"available_names": ["CKM_SHA256"], "invoked_names": ["CKM_SHA256"]})
    )
    assert line is not None
    assert "advertised 1 -> invoked 1" in line
    assert "not advertised" not in line


def test_legacy_true_extra_still_surfaced() -> None:
    line = coverage_funnel(
        _cov(
            {
                "available_names": ["CKM_SHA256"],
                "invoked_names": ["CKM_SHA256", "CKM_SHA384"],
            }
        )
    )
    assert line is not None
    assert "+1 invoked not advertised" in line


def test_explicit_empty_advertised_is_measured_zero() -> None:
    line = coverage_funnel(
        _cov(
            {
                "advertised_names": [],
                "available_names": ["CKM_SHA256"],
                "invoked_names": ["CKM_SHA256"],
            }
        )
    )
    assert line is not None
    assert "advertised 0" in line


def test_absent_verdict_buckets_omit_counts() -> None:
    line = coverage_funnel(
        _cov({"available_names": ["CKM_SHA256"], "invoked_names": ["CKM_SHA256"]})
    )
    assert line is not None
    assert "accepted" not in line


def test_present_empty_verdict_buckets_keep_counts() -> None:
    line = coverage_funnel(
        _cov(
            {
                "advertised_names": ["CKM_SHA256"],
                "invoked_names": ["CKM_SHA256"],
                "accepted_names": [],
                "rejected_cleanly_names": [],
            }
        )
    )
    assert line is not None
    assert "accepted 0 (rejected 0)" in line


def test_legacy_limbo_uses_known_not_invoked_only() -> None:
    gaps = advertised_not_operational(
        {
            "available_names": ["CKM_SHA256", "CKM_SHA384"],
            "not_invoked_names": ["CKM_SHA384"],
        }
    )
    assert gaps["limbo"] == ["CKM_SHA384"]
    assert gaps["rejected_cleanly"] == []


def test_legacy_quality_spelling_available_uninvoked() -> None:
    findings = [
        {"mechanism": "CKM_SHA256", "available": True, "invoked": False},
        {"mechanism": "CKM_SHA384", "available": True, "invoked": True},
        {"mechanism": "CKM_SHA512", "available": True},
    ]
    assert never_invoked_advertised(findings) == ["CKM_SHA256"]


def test_funnel_renders_only_measured_verdict_buckets() -> None:
    """Tier-2 R1 F7: an unmeasured bucket prints nothing, not a zero."""
    accepted_only = coverage_funnel(
        _cov(
            {
                "advertised_names": ["CKM_SHA256"],
                "invoked_names": ["CKM_SHA256"],
                "accepted_names": ["CKM_SHA256"],
            }
        )
    )
    assert accepted_only is not None
    assert "accepted 1" in accepted_only
    assert "rejected" not in accepted_only
    rejected_only = coverage_funnel(
        _cov(
            {
                "advertised_names": ["CKM_SHA256"],
                "invoked_names": ["CKM_SHA256"],
                "rejected_cleanly_names": ["CKM_SHA256"],
            }
        )
    )
    assert rejected_only is not None
    assert "rejected 1" in rejected_only
    assert "accepted" not in rejected_only


def test_legacy_limbo_never_labeled_invoked() -> None:
    """Tier-2 R1 F7: explicit non-invocation survives the findings split."""
    mc = {
        "available_names": ["CKM_SHA256", "CKM_SHA384"],
        "not_invoked_names": ["CKM_SHA256", "CKM_SHA384"],
    }
    findings = [
        {"mechanism": "CKM_SHA256", "available": True, "invoked": False},
        {"mechanism": "CKM_SHA384", "available": True, "invoked": True},
    ]
    out = render_capability_gaps(mc, [], findings)
    assert "no test of this run called it" in out
    never_line = next(line for line in out.splitlines() if "no test of this run called it" in line)
    assert "CKM_SHA256" in never_line
    assert "CKM_SHA384" not in never_line
    # The findings claim invocation the coverage denies: uncertainty, and
    # no "invoked but" label anywhere for an explicitly never-invoked name.
    assert "the records disagree on whether it was called" in out
    uncertain_line = next(line for line in out.splitlines() if "the records disagree" in line)
    assert "CKM_SHA384" in uncertain_line
    assert "called, but neither accepted nor cleanly refused" not in out


def test_legacy_invoked_and_not_invoked_is_uncertain_without_sidecar() -> None:
    """Tier-2 R2: the coverage record's own lists disagree -> uncertain."""
    mc = {
        "available_names": ["CKM_SHA256", "CKM_SHA384"],
        "invoked_names": ["CKM_SHA384"],
        "not_invoked_names": ["CKM_SHA256", "CKM_SHA384"],
    }
    out = render_capability_gaps(mc, [], None)
    assert "the records disagree on whether it was called" in out
    uncertain_line = next(line for line in out.splitlines() if "the records disagree" in line)
    assert "CKM_SHA384" in uncertain_line
    never_line = next(line for line in out.splitlines() if "no test of this run called it" in line)
    assert "CKM_SHA256" in never_line
    assert "called, but neither accepted nor cleanly refused" not in out
    funnel = coverage_funnel(_cov(mc))
    assert funnel is not None
    assert "invoked 1" in funnel


def test_legacy_conflict_wins_over_sidecar_never() -> None:
    """Tier-2 R3: coverage-internal disagreement beats a sidecar never-claim; one row."""
    mc = {
        "available_names": ["CKM_SHA256", "CKM_SHA384"],
        "invoked_names": ["CKM_SHA384"],
        "not_invoked_names": ["CKM_SHA256", "CKM_SHA384"],
    }
    findings = [{"mechanism": "CKM_SHA384", "available": True, "invoked": False}]
    out = render_capability_gaps(mc, [], findings)
    never_line = next(line for line in out.splitlines() if "no test of this run called it" in line)
    assert "CKM_SHA384" not in never_line
    uncertain_line = next(line for line in out.splitlines() if "the records disagree" in line)
    assert "CKM_SHA384" in uncertain_line


def test_legacy_limbo_without_findings_reads_never_invoked() -> None:
    """No findings at all: the known not-invoked list still rules the label."""
    mc = {
        "available_names": ["CKM_SHA256", "CKM_SHA384"],
        "not_invoked_names": ["CKM_SHA256", "CKM_SHA384"],
    }
    out = render_capability_gaps(mc, [], None)
    assert "no test of this run called it (not a fault of the module) (2)" in out
    assert "called, but neither accepted nor cleanly refused" not in out
