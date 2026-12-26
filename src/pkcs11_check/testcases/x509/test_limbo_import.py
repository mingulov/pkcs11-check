"""X.509 limbo certificate import tests.

Tests certificate storage behavior of PKCS#11 modules against the x509-limbo
corpus.

Key design principle: certificates are imported in their REAL, unmodified state.
`import_cert_raw` sends the DER in `CKA_VALUE`. A module that parses it takes that alone;
the others also get the subject, issuer and serial number, copied from it byte by byte.
"""

from __future__ import annotations

from functools import partial
from typing import Any

import pytest

from pkcs11_check.classification import classify
from pkcs11_check.raw.recipes import destroy_quietly, read_attributes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_LABEL,
    CKA_TOKEN,
    CKA_TRUSTED,
    CKA_VALUE,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._import_negotiation import RefusalCodes
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._wrong_refusal import fail_if_it_happened, left_with_label
from pkcs11_check.testcases.conftest import (
    TRUSTED_USER_SET_REJECT_RVS,
    assert_correct,
    negative_rv_record,
)
from pkcs11_check.testcases.x509.conftest import (
    import_cert_raw,
    judge_refused_certificate,
    load_limbo_testcases,
    pem_to_der,
    portable_label,
    skip_unless_cert_storage,
)

pytestmark = [
    pytest.mark.cert,
    pytest.mark.object,
    pytest.mark.module_session_fast,
]

# After these the certificate is imported without CKA_TRUSTED.
_TRUSTED_FLAG_REFUSALS = RefusalCodes((*TRUSTED_USER_SET_REJECT_RVS, CKR_USER_NOT_LOGGED_IN))
# These may be about the flag: the import without it tells.
_WITHOUT_A_REASON = (CKR_FUNCTION_FAILED, CKR_GENERAL_ERROR)

_all_cases = load_limbo_testcases()


def _build_testcase_sample(
    cases: list[dict[str, Any]],
    bettertls_limit: int = 50,
) -> list[dict[str, Any]]:
    """Return all offline non-bettertls cases + a bettertls sample."""
    structured: list[dict[str, Any]] = []
    bettertls_success: list[dict[str, Any]] = []
    bettertls_failure: list[dict[str, Any]] = []

    for tc in cases:
        tc_id = tc["id"]
        if tc_id.startswith("online"):
            continue
        if tc_id.startswith("bettertls"):
            if tc.get("expected_result") == "SUCCESS":
                bettertls_success.append(tc)
            else:
                bettertls_failure.append(tc)
        else:
            structured.append(tc)

    half = bettertls_limit // 2
    step_s = max(1, len(bettertls_success) // half) if bettertls_success else 1
    step_f = max(1, len(bettertls_failure) // half) if bettertls_failure else 1
    bt_sample = bettertls_success[::step_s][:half] + bettertls_failure[::step_f][:half]
    return structured + bt_sample


_testcases = _build_testcase_sample(_all_cases)


def _build_failure_sample(
    cases: list[dict[str, Any]],
    bettertls_limit: int = 30,
) -> list[dict[str, Any]]:
    structured_failures: list[dict[str, Any]] = []
    bettertls_failures: list[dict[str, Any]] = []

    for tc in cases:
        if tc.get("expected_result") != "FAILURE":
            continue
        tc_id = tc["id"]
        if tc_id.startswith("online"):
            continue
        if tc_id.startswith("bettertls"):
            bettertls_failures.append(tc)
        else:
            structured_failures.append(tc)

    step = max(1, len(bettertls_failures) // bettertls_limit) if bettertls_failures else 1
    return structured_failures + bettertls_failures[::step][:bettertls_limit]


_failure_sample = _build_failure_sample(_all_cases)


class TestLimboCertImport:
    """Tests for importing certificates from x509-limbo."""

    @pytest.mark.parametrize("tc", _testcases, ids=lambda tc: tc["id"])
    def test_import_peer_cert(
        self,
        tc: dict[str, Any],
        p11_module_session: Any,
        limbo_available: Any,
    ) -> None:
        """Import the peer certificate as it is."""
        rs = p11_module_session
        skip_unless_cert_storage(rs)
        der = pem_to_der(tc["peer_certificate"])
        if not der:
            pytest.skip("Failed to decode peer certificate PEM")

        try:
            h = import_cert_raw(
                rs,
                der,
                extra_attrs={
                    CKA_LABEL: portable_label(tc["id"]),
                    CKA_TOKEN: False,
                },
            )
        except AssertionError as e:
            judge_refused_certificate(e, tc["id"], valid=tc["expected_result"] != "FAILURE")
            return
        try:
            # Sanity: label round-trips
            attrs = read_attributes(rs.raw, rs.sh, h, [CKA_LABEL])
            label = attr_or_record(
                attrs,
                CKA_LABEL,
                label="X509:CKA_LABEL round-trips on raw cert import",
                reason="not_operational",
                kind="metadata",
                inherit_mechanism=False,
            )
            if label is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=label,
                    expected=portable_label(tc["id"]),
                    label="X509:CKA_LABEL round-trips on raw cert import",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, h)

    @pytest.mark.parametrize(
        "tc",
        [t for t in _testcases if t.get("trusted_certs")],
        ids=lambda tc: f"{tc['id']}-trusted",
    )
    def test_import_trusted_certs(
        self,
        tc: dict[str, Any],
        p11_module_session: Any,
        limbo_available: Any,
    ) -> None:
        """Import trusted CA certificates from a limbo testcase."""
        rs = p11_module_session
        skip_unless_cert_storage(rs)
        for i, pem in enumerate(tc["trusted_certs"]):
            der = pem_to_der(pem)
            if not der:
                continue

            label = portable_label(f"{tc['id']}-ca-{i}")
            own = new_label().decode()  # to find what this test made
            h = None
            try:
                try:
                    h = import_cert_raw(
                        rs,
                        der,
                        extra_attrs={
                            CKA_LABEL: own,
                            CKA_TOKEN: False,
                            CKA_TRUSTED: True,
                        },
                    )
                except AssertionError as e:
                    if isinstance(e, CkrAssertionError) and (
                        e.rv in _TRUSTED_FLAG_REFUSALS or e.rv in _WITHOUT_A_REASON
                    ):
                        h = import_cert_raw(
                            rs,
                            der,
                            extra_attrs={
                                CKA_LABEL: own,
                                CKA_TOKEN: False,
                            },
                        )
                        what = "import of a certificate with CKA_TRUSTED=TRUE by a user"
                        if e.rv not in tuple(_TRUSTED_FLAG_REFUSALS):
                            fail_if_it_happened(
                                e.rv,
                                function="C_CreateObject",
                                label=what,
                                happened=partial(left_with_label, rs, own, h, CKA_TRUSTED),
                            )
                        # The same certificate works without the flag, so it was about that.
                        negative_rv_record(
                            e.rv,
                            _TRUSTED_FLAG_REFUSALS,
                            label=what,
                            kind="policy",
                            operation="C_CreateObject",
                        )
                    else:
                        raise

            except AssertionError as e:
                # Nobody says which certificate of a rejected chain is the bad one.
                judge_refused_certificate(e, label, valid=False)
            finally:
                if h is not None:
                    destroy_quietly(rs.raw, rs.sh, h)


@pytest.mark.parametrize("tc", _failure_sample, ids=lambda tc: tc["id"])
def test_import_limbo_failure_cert_raw(
    tc: dict[str, Any],
    p11_module_session: Any,
    limbo_available: Any,
) -> None:
    """Raw import of x509-limbo FAILURE certs."""
    rs = p11_module_session
    skip_unless_cert_storage(rs)
    der = pem_to_der(tc["peer_certificate"])
    if not der:
        pytest.skip("Failed to decode PEM")

    try:
        h = import_cert_raw(
            rs,
            der,
            extra_attrs={
                CKA_LABEL: portable_label(tc["id"]),
                CKA_TOKEN: False,
            },
        )
    except AssertionError as e:
        judge_refused_certificate(e, tc["id"], valid=False)
        return
    try:
        # Cert stored - verify VALUE round-trips
        attrs = read_attributes(rs.raw, rs.sh, h, [CKA_VALUE])
        stored_value = attr_or_record(
            attrs,
            CKA_VALUE,
            label=f"X509:CKA_VALUE round-trips on FAILURE cert import ({tc['id']})",
            reason="not_operational",
            kind="metadata",
            inherit_mechanism=False,
        )
        if stored_value is not MISSING_ATTRIBUTE and stored_value != der:
            classify(
                "self_contradiction",
                kind="metadata",
                summary=(
                    f"{tc['id']}: module stored modified cert bytes - "
                    f"CKA_VALUE mismatch ({len(stored_value)}B stored "
                    f"vs {len(der)}B sent)"
                ),
            )

    finally:
        destroy_quietly(rs.raw, rs.sh, h)
