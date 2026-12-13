"""Tests for pkcs11_check.report.correlate — cross-provider themes + enrichment."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.report.correlate import _mechanism_sort_label, correlate, enrich


def _group(**over: Any) -> dict[str, Any]:
    grp: dict[str, Any] = {
        "test_file": "tests/test_x.py",
        "reason": "accepted_invalid",
        "outcome": "fail",
        "severity": "CRITICAL",
        "kind": "crypto",
        "operation": "C_Verify",
        "mechanism": "CKM_ECDSA_SHA256",
        "expected_ckr": ["CKR_SIGNATURE_INVALID"],
        "actual_ckr": "CKR_OK",
        "spec_ref": "PKCS#11 v3.2",
        "summary": "ECDSA accepts invalid signature",
        "count": 5,
        "nodeids": [],
        "vector_ids": [],
        "sources": ["acvp"],
    }
    grp.update(over)
    return grp


def test_universal_theme_across_three_providers() -> None:
    pg = {
        "softhsm2": [_group()],
        "kryoptic": [_group()],
        "nss": [_group()],
    }
    result = correlate(pg)
    themes = result["universal_themes"]
    assert len(themes) == 1
    theme = themes[0]
    assert theme["providers"] == 3
    assert theme["reason"] == "accepted_invalid"
    assert theme["kind"] == "crypto"
    assert theme["mechanism"] == "CKM_ECDSA_SHA256"


def test_single_provider_outlier() -> None:
    pg = {
        "softhsm2": [_group(mechanism="CKM_RSA_PKCS")],
        "kryoptic": [_group(mechanism="CKM_AES_GCM")],
    }
    result = correlate(pg)
    assert result["universal_themes"] == []
    outliers = result["outliers"]
    assert len(outliers) == 2


def test_correlate_excludes_harness_errors_but_keeps_provider_evidence() -> None:
    harness = _group(
        reason="harness_error",
        outcome="fail",
        severity="HIGH",
        mechanism="CKM_HARNESS_ONLY",
    )
    unclassified = _group(
        reason="unclassified",
        outcome="fail",
        severity="HIGH",
        mechanism="CKM_UNCLASSIFIED",
    )
    xfail = _group(
        reason="not_operational",
        outcome="xfail",
        severity="LOW",
        mechanism="CKM_XFAIL",
    )

    result = correlate(
        {
            "provider-a": [harness, unclassified, xfail],
            "provider-b": [
                _group(
                    reason="harness_error",
                    outcome="fail",
                    severity="HIGH",
                    mechanism="CKM_HARNESS_ONLY",
                ),
                _group(
                    reason="unclassified",
                    outcome="fail",
                    severity="HIGH",
                    mechanism="CKM_UNCLASSIFIED",
                ),
                _group(
                    reason="not_operational",
                    outcome="xfail",
                    severity="LOW",
                    mechanism="CKM_XFAIL",
                ),
            ],
        }
    )

    universal = {(theme["reason"], theme["mechanism"]) for theme in result["universal_themes"]}
    assert ("harness_error", "CKM_HARNESS_ONLY") not in universal
    assert ("unclassified", "CKM_UNCLASSIFIED") in universal
    assert ("not_operational", "CKM_XFAIL") in universal


def test_enrich_default_fail_routing() -> None:
    groups = [_group()]
    enrich(groups, module_issues_text="", provider="softhsm2")
    g = groups[0]
    assert g["category"] == "PROVIDER_BUG"
    assert g["routing"] == "PROVIDER_REPORT"


def test_enrich_known_issue_match() -> None:
    groups = [_group(mechanism="CKM_ECDSA_SHA256", operation="C_Verify")]
    snippet = (
        "## SoftHSM2\n"
        "- ECDSA_SHA* accepts invalid signatures (ACVP SigVer): C_Verify with "
        "CKM_ECDSA_SHA256 accepts invalid vectors.\n"
    )
    enrich(groups, module_issues_text=snippet, provider="softhsm2")
    assert groups[0]["category"] == "KNOWN_ISSUE"
    # known issues route to docs, not a fresh provider report
    assert groups[0]["routing"] == "DOCS_ONLY"


def test_enrich_xfail_is_deviation() -> None:
    groups = [
        _group(
            reason="not_operational",
            outcome="xfail",
            severity="LOW",
            kind=None,
        )
    ]
    enrich(groups, module_issues_text="", provider="p")
    assert groups[0]["category"] == "deviation"


def test_enrich_harness_error_routes_to_harness() -> None:
    groups = [
        _group(
            reason="harness_error",
            outcome="fail",
            severity="HIGH",
            kind=None,
        )
    ]
    enrich(groups, module_issues_text="", provider="p")
    assert groups[0]["category"] == "HARNESS_OR_UNMIGRATED"
    assert groups[0]["routing"] == "HARNESS_FIX"


def test_enrich_soft_token_caveat_for_oracle() -> None:
    groups = [_group(reason="oracle", kind="crypto", severity="HIGH")]
    enrich(groups, module_issues_text="", provider="p")
    assert groups[0].get("soft_token_caveat") is True


def test_enrich_soft_token_caveat_not_set_for_crypto_accepted_invalid() -> None:
    # a real crypto break (accepting an invalid signature) must NOT be softened
    groups = [_group(reason="accepted_invalid", kind="crypto", severity="CRITICAL")]
    enrich(groups, module_issues_text="", provider="p")
    assert "soft_token_caveat" not in groups[0]


def test_enrich_xfail_honest_deviation_routes_to_investigate() -> None:
    groups = [_group(reason="honest_deviation", outcome="xfail", severity="LOW", kind=None)]
    enrich(groups, module_issues_text="", provider="p")
    assert groups[0]["routing"] == "INVESTIGATE"


def test_enrich_xfail_not_operational_routes_to_capability_audit() -> None:
    groups = [_group(reason="not_operational", outcome="xfail", severity="INFO", kind=None)]
    enrich(groups, module_issues_text="", provider="p")
    assert groups[0]["routing"] == "CAPABILITY_AUDIT"


def test_enrich_probe_incomplete_routes_to_evidence_rerun() -> None:
    """F14/P11C-0198-004: unresolved attribution is loud but never a provider
    bug recommendation."""
    groups = [
        _group(
            reason="probe_incomplete",
            outcome="fail",
            severity="HIGH",
            kind=None,
        )
    ]
    enrich(groups, module_issues_text="", provider="p")
    assert groups[0]["category"] == "UNRESOLVED_ATTRIBUTION"
    assert groups[0]["routing"] == "EVIDENCE_RERUN"
    assert groups[0]["outcome"] == "fail"
    assert groups[0]["severity"] == "HIGH"


def test_enrich_unclassified_routes_to_manual_review() -> None:
    """F14/P11C-0198-004: raw unclassified failures are migration backlog, not
    provider bugs."""
    groups = [
        _group(
            reason="unclassified",
            outcome="fail",
            severity="HIGH",
            kind=None,
        )
    ]
    enrich(groups, module_issues_text="", provider="p")
    assert groups[0]["category"] == "CLASSIFICATION_MIGRATION"
    assert groups[0]["routing"] == "MANUAL_REVIEW"
    assert groups[0]["outcome"] == "fail"
    assert groups[0]["severity"] == "HIGH"


def test_enrich_unresolved_reasons_are_not_known_issue_overridable() -> None:
    """F14/P11C-0198-004: neither probe_incomplete nor unclassified is eligible
    for a known-issue override to DOCS_ONLY, even on a mechanism match."""
    groups = [
        _group(
            reason="probe_incomplete",
            outcome="fail",
            severity="HIGH",
            kind=None,
            mechanism="CKM_ECDSA_SHA256",
            operation="C_Verify",
        ),
        _group(
            reason="unclassified",
            outcome="fail",
            severity="HIGH",
            kind=None,
            mechanism="CKM_ECDSA_SHA256",
            operation="C_Verify",
        ),
    ]
    snippet = (
        "## P\n- ECDSA_SHA* flake (ACVP SigVer): C_Verify with CKM_ECDSA_SHA256 sometimes flakes.\n"
    )
    enrich(groups, module_issues_text=snippet, provider="p")
    for g in groups:
        assert g["routing"] != "DOCS_ONLY"
        assert g["category"] != "KNOWN_ISSUE"
    assert groups[0]["routing"] == "EVIDENCE_RERUN"
    assert groups[1]["routing"] == "MANUAL_REVIEW"


def test_enrich_crash_still_routes_to_provider_report() -> None:
    """F14 loudness pin: real crash evidence keeps the provider route."""
    groups = [_group(reason="crash", outcome="fail", severity="HIGH", kind=None)]
    enrich(groups, module_issues_text="", provider="p")
    assert groups[0]["category"] == "PROVIDER_BUG"
    assert groups[0]["routing"] == "PROVIDER_REPORT"


def test_mechanism_sort_label_is_honest_about_missing_mechanism() -> None:
    """Readback attribution made readback records deliberately mechanism-free, so this
    is now common.

    Before the fix the sort key was ``str(e["mechanism"])``, which renders a mechanism-free
    record under the literal string "None" -- a dishonest label that also collides
    lexicographically between real mechanism names.
    """
    assert _mechanism_sort_label(None) == "(no mechanism)"
    assert _mechanism_sort_label(None) != "None"
    assert _mechanism_sort_label("CKM_AES_GCM") == "CKM_AES_GCM"


def test_universal_theme_sort_places_mechanism_free_entries_honestly() -> None:
    """Mutation: a mechanism-free universal theme sorted alongside two real mechanisms
    whose names straddle the literal word "None" alphabetically ("AES_..." < "None" <
    "RSA_..."). The old ``str(e["mechanism"])`` sort key would interleave the
    mechanism-free entry between them as if its mechanism were the word "None". The fixed
    sort key must not do that -- the mechanism-free entry must not land between them.
    """
    pg = {
        "softhsm2": [
            _group(reason="not_operational", mechanism="AES_MECH"),
            _group(reason="not_operational", mechanism=None),
            _group(reason="not_operational", mechanism="RSA_MECH"),
        ],
        "kryoptic": [
            _group(reason="not_operational", mechanism="AES_MECH"),
            _group(reason="not_operational", mechanism=None),
            _group(reason="not_operational", mechanism="RSA_MECH"),
        ],
    }
    result = correlate(pg)
    mechs = [theme["mechanism"] for theme in result["universal_themes"]]
    # Fixed sort key ("(no mechanism)" sorts before any uppercase mechanism name) puts the
    # mechanism-free entry first, NOT interleaved between AES_MECH and RSA_MECH the way the
    # old str(None) == "None" key would have (it sorts between "AES_MECH" and "RSA_MECH").
    assert mechs == [None, "AES_MECH", "RSA_MECH"]
    # The dict field itself stays a real None -- only the *sort key* is relabeled.
    assert None in mechs
    assert "None" not in mechs


@pytest.mark.parametrize(
    "heading",
    ["Demo-2", "Demo-1.2", "Demo-2.0.1", "Demo 1.2.3", "Demo"],
    ids=[
        "hyphen-int-version",
        "hyphen-dotted-version",
        "hyphen-triple-version",
        "space-version",
        "exact",
    ],
)
def test_enrich_version_suffix_heading_matches_provider(heading: str) -> None:
    """A plausible version suffix still names the provider."""
    groups = [_group(mechanism="CKM_ECDSA_SHA256", operation="C_Verify")]
    enrich(groups, module_issues_text=f"## {heading}\ncrypto issue in C_Verify\n", provider="Demo")
    assert groups[0]["category"] == "KNOWN_ISSUE"
    assert groups[0]["routing"] == "DOCS_ONLY"


@pytest.mark.parametrize(
    "heading",
    ["Demo-2FA", "Demo-dev", "Demo-2fa", "Demo-1.2-beta"],
    ids=["alnum-2fa", "alpha-dev", "alnum-lower", "version-plus-variant"],
)
def test_enrich_compound_suffix_heading_is_not_the_provider(heading: str) -> None:
    """An alphanumeric hyphen suffix is part of the name, not a version."""
    groups = [_group(mechanism="CKM_ECDSA_SHA256", operation="C_Verify")]
    enrich(groups, module_issues_text=f"## {heading}\ncrypto issue in C_Verify\n", provider="Demo")
    assert groups[0]["category"] == "PROVIDER_BUG"
    assert groups[0]["routing"] == "PROVIDER_REPORT"


def test_enrich_compound_heading_never_shadows_exact_provider_section() -> None:
    """A Demo-2FA section must not downgrade Demo, nor hide the real Demo section."""
    body = "crypto issue in C_Verify\n"
    groups = [_group(mechanism="CKM_ECDSA_SHA256", operation="C_Verify")]
    enrich(
        groups,
        module_issues_text=f"## Demo-2FA\n{body}## Demo\nunrelated notes\n",
        provider="Demo",
    )
    assert groups[0]["category"] == "PROVIDER_BUG"
    groups = [_group(mechanism="CKM_ECDSA_SHA256", operation="C_Verify")]
    enrich(
        groups,
        module_issues_text=f"## Demo-2FA\n{body}## Demo\n{body}",
        provider="Demo",
    )
    assert groups[0]["category"] == "KNOWN_ISSUE"
    # The compound name itself is a complete provider token for its own provider.
    groups = [_group(mechanism="CKM_ECDSA_SHA256", operation="C_Verify")]
    enrich(groups, module_issues_text=f"## Demo-2FA\n{body}", provider="Demo-2FA")
    assert groups[0]["category"] == "KNOWN_ISSUE"
