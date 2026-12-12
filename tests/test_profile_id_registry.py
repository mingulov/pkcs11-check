"""PKCS #11 Profiles v3.2 OS section 2.3: recognize a profile before evaluating it."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pkcs11_check.compliance_profiles import PROFILE_TABLE, PROFILE_TEST_EXCLUDED
from pkcs11_check.raw.types_std import (
    CKP_AUTHENTICATION_TOKEN,
    CKP_BASELINE_PROVIDER,
    CKP_COMPLETE_PROVIDER,
    CKP_EXTENDED_PROVIDER,
    CKP_HKDF_TLS_TOKEN,
    CKP_PUBLIC_CERTIFICATES_TOKEN,
    CKP_VENDOR_DEFINED,
)
from pkcs11_check.testcases import test_profiles as probes
from tests._profile_inventory import Inventory


def _session(*ids: int, hkdf: bool = True) -> SimpleNamespace:
    return SimpleNamespace(
        raw=Inventory(ids),
        sh=7,
        has_mechanism=lambda name: hkdf and name in {"HKDF_DATA", "CKM_HKDF_DATA"},
    )


def _assert_read(session: SimpleNamespace) -> None:
    raw = session.raw
    assert raw.read == set(raw.objects)
    assert raw.closed >= 1 and raw.pending is None


@pytest.mark.parametrize(
    "profile",
    [
        pytest.param(CKP_BASELINE_PROVIDER, id="baseline"),
        pytest.param(CKP_EXTENDED_PROVIDER, id="extended"),
        pytest.param(CKP_AUTHENTICATION_TOKEN, id="authentication"),
        pytest.param(CKP_PUBLIC_CERTIFICATES_TOKEN, id="certificates"),
        pytest.param(CKP_COMPLETE_PROVIDER, id="complete"),
        pytest.param(CKP_HKDF_TLS_TOKEN, id="hkdf-tls"),
        pytest.param(CKP_VENDOR_DEFINED + 42, id="vendor"),
    ],
)
def test_profile_identity(profile: int) -> None:
    # Include the baseline alongside later profiles. This checks ID recognition only.
    ids = tuple(dict.fromkeys([int(CKP_BASELINE_PROVIDER), int(profile)]))
    session = _session(*ids)
    probes.TestProfileObjects().test_known_profile_ids(session)
    _assert_read(session)


@pytest.mark.parametrize("present", [True, False])
def test_hkdf_claim_remains_a_separate_check(present: bool) -> None:
    session = _session(CKP_BASELINE_PROVIDER, CKP_HKDF_TLS_TOKEN, hkdf=present)
    check = (
        probes.TestProfileBehavioralConformance().test_advertised_profiles_have_required_mechanisms
    )
    if present:
        check(session)
    else:
        with pytest.raises(pytest.xfail.Exception, match="CKM_HKDF_DATA"):
            check(session)
    _assert_read(session)


def test_known_profile_ids_match_behavior_tables() -> None:
    """Recognition is the table union: tabulated IDs plus explicitly unchecked standard IDs."""
    assert set(probes._KNOWN_PROFILE_IDS) == set(PROFILE_TABLE) | set(PROFILE_TEST_EXCLUDED)
