"""CKR digest census pins and the designated-assertion pilot arm.

The family proxy stays separately labelled: executed cases credit at
most one catalog row each (the executed-count cap), while the legacy
uncapped family reach is reported apart and never read as checks run.
The pilot arm (explicitly designated assertions on the three digest
init sites) is RED until run attribution exists to bind designations.
"""

from __future__ import annotations

import pytest

from pkcs11_check import classification
from pkcs11_check.compliance_report import _ckr_coverage_summary
from pkcs11_check.testcases.ckr._ckr_spec import CKR_DIGEST, assert_ckr

_DIGEST_SITES = (
    "init_mechanism_invalid",
    "init_encrypt_mechanism",
    "init_mechanism_param_invalid",
)


def test_catalog_census_total() -> None:
    summary = _ckr_coverage_summary()
    assert summary["total_specs"] == 869
    assert summary["tested"] == 0
    assert summary["untestable"] == 129
    assert summary["untested"] == 740


def test_single_executed_digest_case_credits_one_row() -> None:
    summary = _ckr_coverage_summary({"test_ckr_digest": {"passed": 1}})
    assert summary["tested"] == 1
    # Legacy uncapped reach stays separate from the capped credit.
    assert summary["family_reach"] == 53
    assert summary["tested"] < summary["family_reach"]


@pytest.mark.parametrize("site", _DIGEST_SITES)
@pytest.mark.parametrize("strict", [False, True], ids=("compat", "strict"))
def test_pilot_sites_declared_codes_return_cleanly(site: str, strict: bool) -> None:
    row = CKR_DIGEST[site]
    accepted = row.spec_ckr if isinstance(row.spec_ckr, tuple) else (row.spec_ckr,)
    classification.clear()
    try:
        assert_ckr(row, int(accepted[0]), strict)
        assert classification.get_records() == []
    finally:
        classification.clear()


@pytest.mark.xfail(
    strict=True,
    reason=(
        "pilot arm RED: no explicitly designated assertion counting for "
        "the digest sites exists until run attribution binds a reviewed "
        "(table, key, site) designation to trusted run evidence; the "
        "family proxy must not be read as executed checks."
    ),
)
def test_pilot_designated_assertions_are_counted() -> None:
    summary = _ckr_coverage_summary({"test_ckr_digest": {"passed": 3}})
    designated: object = summary.get("designated_pilot")
    assert designated == {site: 1 for site in _DIGEST_SITES}
