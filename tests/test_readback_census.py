"""Pinned whole-tree readback-attribution census.

A change detector, not a structural pin file: any drift in finding counts,
statuses, or digests fails here so a reviewer looks at what moved. Per-site
regression lives in the fake-driven behavior tests.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests._readback_census import CensusDigest, census_tree

_TESTCASES_ROOT = Path(__file__).resolve().parents[1] / "src/pkcs11_check/testcases"

_PINNED = CensusDigest(
    total=2459,
    candidate_total=1933,
    file_total=261,
    statuses=(
        ("explicit_mechanism_grouping", 782),
        ("explicit_mechanism_readback", 58),
        ("non_readback", 526),
        ("safe_mechanism_free_readback", 305),
        ("unresolved", 788),
        ("unsafe_inherited_readback", 0),
    ),
    state_statuses=(
        ("explicit_mechanism_grouping", 2102),
        ("explicit_mechanism_readback", 326),
        ("non_readback", 1701),
        ("safe_mechanism_free_readback", 3317),
        ("unresolved", 2524),
        ("unsafe_inherited_readback", 22),
    ),
    mixed_unsafe_states=22,
    digest="0f9fd17197f6c18f6b332adae1db4662f455f0334c1bb4b0c34d2c165abeb026",
    candidate_digest="73c31eb2744d7fd3aac2efbe2981bbf67e8fed961fe2921da1baa87afc5ef1f7",
    direct_emitter_census=(
        ("assert_correct", 283),
        ("classify", 595),
        ("fail_as", 488),
        ("record_as", 483),
        ("xfail_as", 399),
    ),
)


# Whole-tree scan (~17s on Linux, 2-3x on Windows runners):
# keep the repo-default timeout, not CI's 60s fail-fast cliff.
@pytest.mark.timeout(300)
def test_readback_census_matches_pinned_digest() -> None:
    assert census_tree(_TESTCASES_ROOT) == _PINNED
