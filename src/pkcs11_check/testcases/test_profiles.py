"""PKCS#11 v3.0 profile object tests.

CKO_PROFILE objects are supported from PKCS#11 v3.0.  These objects expose
which conformance profiles a token claims to support.  Tests auto-skip on
v2.40 modules.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check.classification import classify
from pkcs11_check.raw.pack import template_from_dict
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_quietly,
    find_objects,
    find_objects_exhaustive,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_LABEL,
    CKA_MODIFIABLE,
    CKA_PRIVATE,
    CKA_PROFILE_ID,
    CKA_TOKEN,
    CKA_UNIQUE_ID,
    CKA_VALUE,
    CKO_DATA,
    CKO_PROFILE,
    CKP_AUTHENTICATION_TOKEN,
    CKP_BASELINE_PROVIDER,
    CKP_COMPLETE_PROVIDER,
    CKP_EXTENDED_PROVIDER,
    CKP_HKDF_TLS_TOKEN,
    CKP_PUBLIC_CERTIFICATES_TOKEN,
    CKP_VENDOR_DEFINED,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._import_negotiation import refuses_import
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases.conftest import reject_or_classify, skip_refused

# Known standard profile IDs (OASIS PKCS#11 Profiles v3.2, section 2.3):
# the behavior-table IDs plus Complete, which is recognized but deliberately
# excluded from behavioral conformance (PROFILE_TEST_EXCLUDED). This set must
# stay exactly the table union; tests/test_profile_id_registry.py pins that.
_KNOWN_PROFILE_IDS = {
    CKP_BASELINE_PROVIDER,
    CKP_EXTENDED_PROVIDER,
    CKP_AUTHENTICATION_TOKEN,
    CKP_PUBLIC_CERTIFICATES_TOKEN,
    CKP_COMPLETE_PROVIDER,
    CKP_HKDF_TLS_TOKEN,
}

pytestmark = [pytest.mark.object, pytest.mark.v30]


@pytest.fixture(autouse=True)
def _requires_v30(p11_interface_version: str) -> None:
    if p11_interface_version == "2.40":
        pytest.skip("CKO_PROFILE requires PKCS#11 v3.0+")


# Stack (normally zero or one deep) of call-time property recorders. The
# autouse fixture below appends to the running item's own
# ``user_properties`` list -- the same list pytest-reportlog serializes --
# instead of requesting pytest's ``record_property`` fixture, which warns
# (and errors under promotion) with ``junit_family=xunit2`` for every test
# in this module (tier-2 R1 F4). Direct non-pytest callers run with an
# empty stack and record nothing. A stack rather than a single slot so
# nested pytester-style runs cannot lose an outer recorder.
_property_recorder: list[Any] = []


@pytest.fixture(autouse=True)
def _install_property_recorder(request: pytest.FixtureRequest) -> Iterator[None]:
    node = request.node
    props = getattr(node, "user_properties", None)
    if props is None:
        props = node.user_properties = []

    def _record(name: str, value: Any) -> None:
        props.append((name, value))

    _property_recorder.append(_record)
    try:
        yield
    finally:
        _property_recorder.pop()


class TestProfileObjects:
    """Tests for CKO_PROFILE object enumeration (PKCS#11 v3.0+)."""

    def _get_profiles(self, rs: Any) -> list[int]:
        """Enumerate CKO_PROFILE objects.

        Exhaustive: callers treat the result as the full advertisement set, and
        a short page does not certify exhaustion (PKCS#11 v3.2, section 5.7.8).
        """
        try:
            return find_objects_exhaustive(
                rs.raw,
                rs.sh,
                template_from_dict({CKA_CLASS: CKO_PROFILE}),
            )
        except CkrAssertionError as exc:
            reject_or_classify(
                exc,
                (),
                label="CKO_PROFILE enumeration",
                kind="metadata",
                operation=exc.operation,
            )
            raise

    def test_profile_object_enumeration(self, p11_raw_session: Any) -> None:
        """Enumerate CKO_PROFILE objects without error."""
        profiles = self._get_profiles(p11_raw_session)
        assert isinstance(profiles, list)

    def test_profile_objects_have_profile_id(
        self,
        p11_raw_session: Any,
    ) -> None:
        """Each CKO_PROFILE object has a readable CKA_PROFILE_ID."""
        rs = p11_raw_session
        profiles = self._get_profiles(rs)
        if not profiles:
            pytest.skip("No CKO_PROFILE objects present")
        for prof in profiles:
            try:
                attrs = read_attributes(
                    rs.raw,
                    rs.sh,
                    prof,
                    [CKA_PROFILE_ID],
                )
                pid = attr_or_record(
                    attrs,
                    CKA_PROFILE_ID,
                    label="CKO_PROFILE:CKA_PROFILE_ID readback",
                    reason="not_operational",
                    inherit_mechanism=False,
                    strict_delivery=True,
                )
                if pid is MISSING_ATTRIBUTE:
                    continue
                assert pid is not None
            except CkrAssertionError as exc:
                reject_or_classify(
                    exc,
                    (),
                    label="CKO_PROFILE CKA_PROFILE_ID read",
                    kind="metadata",
                )

    def test_known_profile_ids(self, p11_raw_session: Any) -> None:
        """Profile IDs are known PKCS#11 values or vendor-defined."""
        rs = p11_raw_session
        profiles = self._get_profiles(rs)
        if not profiles:
            pytest.skip("No CKO_PROFILE objects present")
        for prof in profiles:
            try:
                attrs = read_attributes(rs.raw, rs.sh, prof, [CKA_PROFILE_ID])
            except CkrAssertionError as exc:
                reject_or_classify(
                    exc,
                    (),
                    label="CKO_PROFILE CKA_PROFILE_ID read",
                    kind="metadata",
                )
                raise
            raw_val = attr_or_record(
                attrs,
                CKA_PROFILE_ID,
                label="CKO_PROFILE:CKA_PROFILE_ID readback",
                reason="not_operational",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            if raw_val is MISSING_ATTRIBUTE:
                continue
            pid = (
                int.from_bytes(raw_val, byteorder=sys.byteorder)
                if isinstance(raw_val, bytes)
                else int(raw_val)
            )
            if pid < CKP_VENDOR_DEFINED:
                assert pid in _KNOWN_PROFILE_IDS, f"Unknown non-vendor profile ID 0x{pid:08X}"

    def test_baseline_or_extended_profile_present(
        self,
        p11_raw_session: Any,
    ) -> None:
        """Module advertises Baseline or Extended Provider profile."""
        rs = p11_raw_session
        profiles = self._get_profiles(rs)
        if not profiles:
            pytest.skip("No CKO_PROFILE objects present")
        pids: set[int] = set()
        pid_omitted = False
        for prof in profiles:
            try:
                attrs = read_attributes(rs.raw, rs.sh, prof, [CKA_PROFILE_ID])
            except CkrAssertionError as exc:
                reject_or_classify(
                    exc,
                    (),
                    label="CKO_PROFILE CKA_PROFILE_ID read",
                    kind="metadata",
                )
                raise
            raw_val = attr_or_record(
                attrs,
                CKA_PROFILE_ID,
                label="CKO_PROFILE:CKA_PROFILE_ID readback",
                reason="not_operational",
                inherit_mechanism=False,
                strict_delivery=True,
            )
            if raw_val is MISSING_ATTRIBUTE:
                pid_omitted = True
                continue
            pids.add(
                int.from_bytes(raw_val, byteorder=sys.byteorder)
                if isinstance(raw_val, bytes)
                else int(raw_val)
            )
        standard = {CKP_BASELINE_PROVIDER, CKP_EXTENDED_PROVIDER}
        # A CKA_PROFILE_ID omission disables only this "not advertised" conclusion --
        # with incomplete evidence we cannot tell whether the module simply does not
        # advertise Baseline/Extended, or advertises it via the very profile object(s)
        # whose id we could not read. The omission itself is already recorded above.
        if not pids & standard and not pid_omitted:
            classify(
                "honest_deviation",
                kind="metadata",
                label="CKO_PROFILE:baseline-or-extended",
                summary=(
                    "Module does not advertise Baseline or Extended Provider "
                    f"profile - profiles present: {[hex(p) for p in sorted(pids)]}"
                ),
            )


def _read_profile_ids(rs: Any) -> set[int]:
    """Enumerate CKO_PROFILE objects and return the set of their CKA_PROFILE_IDs.

    Read and enumeration failures remain visible findings. A profile object whose
    CKA_PROFILE_ID is omitted by the provider records a structured
    not_operational finding (via ``attr_or_record``) and is excluded from
    the returned set -- its identity cannot be determined, so it does not
    silently count toward "no profiles present". An empty result therefore does
    NOT by itself mean no profile objects exist -- see ``_read_profile_ids_detailed``
    for a variant that distinguishes the two cases for skip-message honesty.
    """
    pids, _any_omitted = _read_profile_ids_detailed(rs)
    return pids


def _read_profile_ids_detailed(rs: Any) -> tuple[set[int], bool]:
    """Like ``_read_profile_ids``, but also report whether any CKA_PROFILE_ID was
    omitted by the provider.

    The second element lets a caller distinguish "no CKO_PROFILE objects exist" from
    "CKO_PROFILE objects exist but their id could not be read" -- reporting the
    latter as "no objects present" would invent a finding from missing evidence.

    Exhaustive: a short page does not certify exhaustion (PKCS#11 v3.2,
    section 5.7.8), and callers make advertised-profile claims from the set.
    """
    try:
        handles = find_objects_exhaustive(
            rs.raw, rs.sh, template_from_dict({CKA_CLASS: CKO_PROFILE})
        )
    except CkrAssertionError as exc:
        reject_or_classify(
            exc,
            (),
            label="CKO_PROFILE enumeration",
            kind="metadata",
            operation=exc.operation,
        )
        raise

    pids: set[int] = set()
    any_omitted = False
    for h in handles:
        try:
            attrs = read_attributes(rs.raw, rs.sh, h, [CKA_PROFILE_ID])
        except CkrAssertionError as exc:
            reject_or_classify(
                exc,
                (),
                label="CKO_PROFILE CKA_PROFILE_ID read",
                kind="metadata",
            )
            raise
        raw_val = attr_or_record(
            attrs,
            CKA_PROFILE_ID,
            label="CKO_PROFILE:CKA_PROFILE_ID readback",
            reason="not_operational",
            inherit_mechanism=False,
            strict_delivery=True,
        )
        if raw_val is MISSING_ATTRIBUTE:
            any_omitted = True
            continue
        if isinstance(raw_val, bytes):
            pids.add(int.from_bytes(raw_val, byteorder=sys.byteorder))
        else:
            pids.add(int(raw_val))
    return pids, any_omitted


def _skip_reason_for_no_profile_ids(any_omitted: bool) -> str:
    """A truthful skip message for the "no readable CKA_PROFILE_ID" path.

    Objects may well have been present -- their id attribute simply wasn't
    readable -- so the message must not claim "no CKO_PROFILE objects present"
    unless that is actually what happened.
    """
    if any_omitted:
        return "CKO_PROFILE objects present but CKA_PROFILE_ID unreadable on all of them"
    return "No CKO_PROFILE objects present"


class TestProfileBehavioralConformance:
    """For each advertised CKO_PROFILE, verify the module supports the
    mandatory functions, object classes, and mechanisms the OASIS
    PKCS#11 Profiles v3.2 spec requires for that profile.

    A module that advertises CKP_BASELINE_PROVIDER but doesn't expose
    `C_GetSessionInfo` in its function list is non-conformant; this
    test surfaces such inconsistencies.

    Source: OASIS PKCS#11 Profiles v3.2 §5 (Base Profiles).
    """

    def test_advertised_profiles_have_required_functions(self, p11_raw_session: Any) -> None:
        """Every advertised profile's mandatory functions must be in the
        module's function list (`C_GetInterface`-resolved).

        The observed inventory is also attached as a call-time user property,
        so two runs with identical verdicts but different profile sets stay
        distinguishable in the raw report log. Computed from the one detailed
        read above: no extra inventory or attribute calls. The recorder comes
        from the module autouse fixture below; direct (non-pytest) callers
        have none installed, so they simply record no property.
        """
        from pkcs11_check.compliance_profiles import (
            PROFILE_TEST_EXCLUDED,
            STANDARD_PROFILE_IDS,
            lookup_profile,
        )

        rs = p11_raw_session
        pids, any_omitted = _read_profile_ids_detailed(rs)
        if _property_recorder:
            _property_recorder[-1](
                "pkcs11_profile_observed_v1",
                {
                    "scope": "observed-only",
                    "standard_ids": sorted(pids & STANDARD_PROFILE_IDS),
                    "other_distinct_ids": len(pids - STANDARD_PROFILE_IDS),
                    "omission_recorded": any_omitted,
                },
            )
        if not pids:
            pytest.skip(_skip_reason_for_no_profile_ids(any_omitted))

        available = set(rs.raw.available_function_names())
        failures: list[str] = []
        tested_any = False

        for pid in pids:
            if pid in PROFILE_TEST_EXCLUDED:
                continue
            profile = lookup_profile(pid)
            if profile is None:
                continue  # unknown / vendor profile — not our table to enforce
            tested_any = True

            missing = profile.required_functions - available
            # Authentication Token spec allows either C_Sign or
            # (C_SignUpdate + C_SignFinal) as the data-signing path; relax.
            if pid == 0x00000003:  # CKP_AUTHENTICATION_TOKEN
                if "C_Sign" in available or (
                    "C_SignUpdate" in available and "C_SignFinal" in available
                ):
                    pass  # signing path present in some form
                else:
                    missing = missing | {"C_Sign (or C_SignUpdate + C_SignFinal)"}

            if missing:
                failures.append(
                    f"{profile.profile_name} (0x{pid:08X}): missing required "
                    f"functions {sorted(missing)}"
                )

        if not tested_any:
            pytest.skip("No tabulated profile IDs advertised by module")
        if failures:
            # An advertised profile missing mandatory functions is
            # provider-incompleteness -> honest_deviation (noted xfail), not a hard
            # fail: the suite is provider-general with no single reference
            # implementation to declare the module broken (see Phase 5 P1a and
            # tests/test_profiles_classification.py).
            classify(
                "honest_deviation",
                kind="metadata",
                label="CKO_PROFILE:required-functions",
                summary="Profile conformance failures:\n  " + "\n  ".join(failures),
            )

    def test_advertised_profiles_have_required_mechanisms(self, p11_raw_session: Any) -> None:
        """Profiles that mandate specific mechanisms (HKDF TLS Token) must
        advertise them in C_GetMechanismList."""
        from pkcs11_check.compliance_profiles import (
            PROFILE_TEST_EXCLUDED,
            lookup_profile,
        )
        from pkcs11_check.raw.metadata_std import MECHANISM_NAMES

        rs = p11_raw_session
        pids, any_omitted = _read_profile_ids_detailed(rs)
        if not pids:
            pytest.skip(_skip_reason_for_no_profile_ids(any_omitted))

        failures: list[str] = []
        tested_any = False

        for pid in pids:
            if pid in PROFILE_TEST_EXCLUDED:
                continue
            profile = lookup_profile(pid)
            if profile is None or not profile.required_mechanisms:
                continue
            tested_any = True

            missing_mechs: list[str] = []
            for mech_id in profile.required_mechanisms:
                # has_mechanism takes short or full name
                mech_name = MECHANISM_NAMES.get(mech_id, f"0x{mech_id:08X}")
                short = mech_name.removeprefix("CKM_")
                if not (rs.has_mechanism(short) or rs.has_mechanism(mech_name)):
                    missing_mechs.append(mech_name)

            if missing_mechs:
                failures.append(
                    f"{profile.profile_name} (0x{pid:08X}): missing required "
                    f"mechanisms {missing_mechs}"
                )

        if not tested_any:
            pytest.skip(
                "No advertised profile mandates specific mechanisms "
                "(Baseline / Extended / Authentication / PublicCert all have "
                "'None specified' for mechs)"
            )
        if failures:
            # An advertised profile missing mandatory mechanisms is
            # provider-incompleteness -> honest_deviation (noted xfail), not a hard
            # fail: the suite is provider-general with no single reference
            # implementation to declare the module broken (see Phase 5 P1a and
            # tests/test_profiles_classification.py).
            classify(
                "honest_deviation",
                kind="metadata",
                label="CKO_PROFILE:required-mechanisms",
                summary="Profile mechanism-conformance failures:\n  " + "\n  ".join(failures),
            )

    def test_advertised_profiles_have_required_object_classes(self, p11_raw_session: Any) -> None:
        """Profiles that mandate specific object classes must be able to
        enumerate at least one object of each (where the class is
        token-resident by nature)."""
        from pkcs11_check.compliance_profiles import (
            PROFILE_TEST_EXCLUDED,
            lookup_profile,
        )
        from pkcs11_check.raw.types_std import (
            CKO_CERTIFICATE,
        )

        rs = p11_raw_session
        pids, any_omitted = _read_profile_ids_detailed(rs)
        if not pids:
            pytest.skip(_skip_reason_for_no_profile_ids(any_omitted))

        tested_any = False
        # We only check classes that are *required to be present* per the
        # profile semantics (e.g. Public Certificates Token requires at
        # least the existence of CKO_CERTIFICATE-class objects).  Object
        # classes that are "supported" but not "required to be present"
        # (e.g. CKO_PRIVATE_KEY for Authentication Token) are skipped —
        # the token might be unprovisioned.

        for pid in pids:
            if pid in PROFILE_TEST_EXCLUDED:
                continue
            profile = lookup_profile(pid)
            if profile is None:
                continue

            # Public Certificates Token: spec §5.5 requires certificates
            # to be present and publicly readable.
            if pid == 0x00000004:  # CKP_PUBLIC_CERTIFICATES_TOKEN
                tested_any = True
                try:
                    certs = find_objects(
                        rs.raw,
                        rs.sh,
                        template_from_dict({CKA_CLASS: CKO_CERTIFICATE}),
                    )
                except CkrAssertionError as exc:
                    # A clean enumeration error for an advertised profile is an
                    # advertised-but-not-operational read -> xfail (noted deviation).
                    reject_or_classify(
                        exc,
                        (),
                        kind="metadata",
                        label="CKP_PUBLIC_CERTIFICATES_TOKEN:C_FindObjects",
                    )
                if not certs:
                    # An advertised profile with no required objects present (e.g. an
                    # unprovisioned token) is a harmless honest deviation -> xfail.
                    classify(
                        "honest_deviation",
                        kind="metadata",
                        label="CKP_PUBLIC_CERTIFICATES_TOKEN:certificate-presence",
                        summary=(
                            "Public Certificates Token profile advertised, but "
                            "no CKO_CERTIFICATE objects are present on token. "
                            "Spec §5.5 requires certificates be present and "
                            "publicly readable."
                        ),
                    )

        if not tested_any:
            pytest.skip(
                "No advertised profile requires class-presence checks (only "
                "Public Certificates Token does)"
            )


class TestBaselineAttributes:
    """The attributes of the Baseline Provider profile (Profiles v3.2, section 5.1, condition 3).

    `compliance_profiles.BASELINE_ATTRIBUTES` says which objects have which attribute. The
    other profiles of the table build on Baseline, and the Complete Provider has all attributes.
    """

    def test_attributes_of_a_data_object(self, p11_raw_session: Any) -> None:
        """An own data object shows the attributes that the profile lists and that it has.

        CKA_ID needs a key or a certificate and CKA_PROFILE_ID a profile object, so they are not
        asked for here. The property of the test says so: this never proves the whole profile.
        """
        from pkcs11_check.compliance_profiles import (
            BASELINE_ATTRIBUTES,
            BASELINE_PROVIDER,
            STANDARD_PROFILE_IDS,
            lookup_profile,
        )
        from pkcs11_check.testcases import _profile_evidence as evidence

        rs = p11_raw_session
        pids, any_omitted = _read_profile_ids_detailed(rs)
        if not pids:
            pytest.skip(_skip_reason_for_no_profile_ids(any_omitted))
        if not pids & STANDARD_PROFILE_IDS:
            pytest.skip("the module advertises only profiles that the standard does not define")

        profiles = [lookup_profile(pid) or BASELINE_PROVIDER for pid in pids & STANDARD_PROFILE_IDS]
        required = frozenset[int]().union(*(each.required_attributes for each in profiles))

        def tell(shown: list[evidence.Shown]) -> None:
            if _property_recorder:
                _property_recorder[-1](
                    "pkcs11_baseline_attributes_v1",
                    {
                        "scope": "one session data object, not the whole profile",
                        "attributes": [each.as_property() for each in shown],
                        "other_requirements": evidence.other_requirements(
                            required, shown, BASELINE_ATTRIBUTES
                        ),
                    },
                )

        label = new_label()
        asked: dict[int, Any] = {
            CKA_CLASS: CKO_DATA,
            CKA_TOKEN: False,
            CKA_LABEL: label,
            CKA_VALUE: label[::-1],
        }
        expected: dict[int, Any] = {
            **asked,
            CKA_LABEL: label.decode(),
            CKA_PRIVATE: evidence.AnyValue(),
            CKA_MODIFIABLE: evidence.ByDefault(True),
            CKA_UNIQUE_ID: evidence.NotEmpty(),
        }
        try:
            handle = create_object(rs.raw, rs.sh, asked)
        except CkrAssertionError as exc:
            tell(evidence.without_object(BASELINE_ATTRIBUTES))
            if not refuses_import(exc.rv):
                raise
            skip_refused(
                exc.rv,
                "the module makes no data object, so its attributes are not known",
                label="Baseline Provider profile: data object",
                operation="C_CreateObject",
            )
        try:
            shown = evidence.examine(
                rs.raw,
                rs.sh,
                handle,
                BASELINE_ATTRIBUTES,
                CKO_DATA,
                expected,
                what="a data object",
            )
        except CkrAssertionError as exc:
            reject_or_classify(
                exc,
                (),
                label="Baseline Provider profile: attributes of a data object",
                kind="metadata",
                operation=exc.operation,
            )
            raise
        finally:
            destroy_quietly(rs.raw, rs.sh, handle)
        tell(shown)


class TestPublicCertificates:
    """Condition 8 of the Public Certificates Token profile (Profiles v3.2, section 5.5).

    A process of its own makes the objects and logs out, see `_public_certificates`. Only these
    objects are judged. Whether the token hides other certificates is said, and not judged.
    """

    def test_a_public_certificate_is_readable_without_login(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """A certificate is found and read in a session in which nobody is logged in."""
        from pkcs11_check.testcases._public_certificates import judge_certificate, public_view

        self._require_the_profile(p11_raw_session)
        facts = public_view(p11_raw_session, p11_config, pair=False)
        judge_certificate(self._told(facts, pair=False))

    def test_a_key_is_found_by_the_id_of_its_certificate(
        self, p11_raw_session: Any, p11_config: Any
    ) -> None:
        """Certificate and private key have one CKA_ID, and it finds a key without a login.

        The certificate is made for the public key that the module generated, so what belongs
        together is known and not concluded from the CKA_ID or a label. On a token that takes no
        key pair, one that it has already is known by the public key in the certificate.
        """
        from pkcs11_check.testcases._public_certificates import judge_pair, public_view

        self._require_the_profile(p11_raw_session)
        judge_pair(self._told(public_view(p11_raw_session, p11_config, pair=True), pair=True))

    @staticmethod
    def _require_the_profile(rs: Any) -> None:
        pids, any_omitted = _read_profile_ids_detailed(rs)
        if not pids:
            pytest.skip(_skip_reason_for_no_profile_ids(any_omitted))
        if CKP_PUBLIC_CERTIFICATES_TOKEN not in pids:
            pytest.skip("the module does not advertise the Public Certificates Token profile")

    @staticmethod
    def _told(facts: dict[str, Any], *, pair: bool) -> dict[str, Any]:
        from pkcs11_check.testcases._public_certificates import still_unknown

        if _property_recorder:
            scope = "the objects of this test; other certificates may be hidden"
            if facts["theirs"] and "ids" in facts["theirs"]:
                scope = "one certificate and its key that were on the token before"
            told = {"scope": scope, "unknown": still_unknown(facts, pair=pair), **facts}
            _property_recorder[-1]("pkcs11_public_certificates_v1", told)
        return facts
