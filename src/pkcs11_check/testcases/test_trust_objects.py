"""PKCS#11 trust object tests.

CKO_TRUST objects bind trusted usages (server auth, code signing, etc.) to
certificates.  Only some modules implement them; most modules will not
have any trust objects present.  Tests skip gracefully when none are found.

The tests of `TestOwnTrustObjects` make their own, for a certificate that does not exist, and
are skipped if the token takes none.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any, NoReturn

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID

from pkcs11_check.classification import (
    fail_as,
    raise_strongest,
    record_as,
    xfail_as,
)
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import attr_auto, attr_ulong, template
from pkcs11_check.raw.recipes import (
    copy_object,
    create_object,
    destroy_object,
    destroy_quietly,
    find_objects,
    read_attributes,
    set_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, is_undefined_ckr
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_HASH_OF_CERTIFICATE,
    CKA_ISSUER,
    CKA_MODIFIABLE,
    CKA_NAME_HASH_ALGORITHM,
    CKA_PRIVATE,
    CKA_SERIAL_NUMBER,
    CKA_TOKEN,
    CKA_TRUST_CLIENT_AUTH,
    CKA_TRUST_CODE_SIGNING,
    CKA_TRUST_EMAIL_PROTECTION,
    CKA_TRUST_SERVER_AUTH,
    CKM_SHA256,
    CKO_TRUST,
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKT_NOT_TRUSTED,
    CKT_TRUST_ANCHOR,
    CKT_TRUST_MUST_VERIFY_TRUST,
    CKT_TRUST_UNKNOWN,
    CKT_TRUSTED,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._error_tuples import TEMPLATE_ERRORS
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    negative_rv_record,
    reject_or_classify,
    skip_refused,
    skip_unless_create_object_supported,
)

pytestmark = [pytest.mark.object]

# Known CK_TRUST values
_KNOWN_TRUST_VALUES = {
    CKT_TRUST_UNKNOWN,
    CKT_TRUSTED,
    CKT_TRUST_ANCHOR,
    CKT_NOT_TRUSTED,
    CKT_TRUST_MUST_VERIFY_TRUST,
}

# The CKA_TRUST_* usage-attribute family (PKCS#11 v3.2 Table 25) this module reads.
# Bounds the Table-25-footnote-3 absent-default below to *only* these attributes --
# an explicit membership guard, not a file/provider/path allowlist -- so the default
# can never be misapplied to an unrelated attribute id.
_CKA_TRUST_USAGE_ATTRS = frozenset(
    {
        CKA_TRUST_SERVER_AUTH,
        CKA_TRUST_CLIENT_AUTH,
        CKA_TRUST_CODE_SIGNING,
        CKA_TRUST_EMAIL_PROTECTION,
    }
)


def _trust_usage_value_or_unknown(attrs: Mapping[int, Any], attr_id: int) -> tuple[bool, Any]:
    """Return an optional trust usage value with Table 25's absent default.

    PKCS#11 v3.2 Table 25 footnote 3 treats an absent ``CKA_TRUST_XXX`` as
    ``CKT_TRUST_UNKNOWN`` -- this IS the spec-defined case, not a deviation from
    it: v3.2 defines seven ``CKA_TRUST_*`` usages and no ``CKO_TRUST`` object sets
    all seven, so each is optional-with-default (the provider omits the key on
    ``CKR_ATTRIBUTE_TYPE_INVALID``/``CKR_ATTRIBUTE_SENSITIVE``, which is the
    conformant answer for an object that simply does not carry that usage). A
    membership guard (not ``attr_or_record()``) is used deliberately: recording
    this as a *classification* would manufacture a finding against a conformant
    provider -- unlike ``CKA_ISSUER``/``CKA_SERIAL_NUMBER`` elsewhere in this file,
    which ARE required for ``CKO_TRUST`` and so DO get recorded (and classified)
    on absence.

    The omission is still a real, non-gating cross-provider signal worth keeping
    (one provider advertising four usages versus zero is a genuine observable
    difference), so it is logged via ``compliance.note()`` -- the project's
    channel for a conformant-but-notable difference -- rather than dropped
    silently. Preserve the presence bit so an actual on-the-wire
    ``CKT_TRUST_UNKNOWN`` remains distinct from the spec-defined absent case.

    ``attr_id`` MUST be one of ``_CKA_TRUST_USAGE_ATTRS`` -- the spec default this
    function applies is defined only for that trust-usage-attribute family, never
    for an arbitrary attribute.
    """
    if attr_id not in _CKA_TRUST_USAGE_ATTRS:
        raise ValueError(
            "_trust_usage_value_or_unknown is bounded to the CKA_TRUST_* usage-attribute "
            f"family (Table 25); got attribute id 0x{attr_id:08X}"
        )
    if attr_id in attrs:
        return True, attrs[attr_id]
    attr_name = ATTR_NAMES.get(attr_id, f"0x{attr_id:08X}")
    note(
        f"CKO_TRUST object omits {attr_name} (PKCS#11 v3.2 Table 25 footnote 3: an "
        "absent trust usage attribute defaults to CKT_TRUST_UNKNOWN)",
        ComplianceLevel.STANDARD,
        reference="PKCS#11 v3.2 Table 25 footnote 3",
    )
    return False, CKT_TRUST_UNKNOWN


def _find_trust_objects(raw: Any, sh: int) -> list[int]:
    """Find CKO_TRUST objects, surfacing typed enumeration failures."""
    try:
        tmpl = template(attr_ulong(CKA_CLASS, CKO_TRUST))
        return find_objects(raw, sh, tmpl)
    except CkrAssertionError as exc:
        reject_or_classify(exc, (), label="CKO_TRUST enumeration", kind="metadata")
        raise


class TestTrustObjects:
    """Tests for CKO_TRUST object enumeration."""

    def test_trust_object_enumeration(self, p11_raw_session: Any) -> None:
        """Enumerate CKO_TRUST objects without error."""
        rs = p11_raw_session
        trusts = _find_trust_objects(rs.raw, rs.sh)
        assert isinstance(trusts, list)

    def test_trust_objects_have_issuer(self, p11_raw_session: Any) -> None:
        """Each CKO_TRUST object has a readable CKA_ISSUER (DER-encoded)."""
        rs = p11_raw_session
        trusts = _find_trust_objects(rs.raw, rs.sh)
        if not trusts:
            pytest.skip("No CKO_TRUST objects present")
        for h in trusts:
            try:
                attrs = read_attributes(rs.raw, rs.sh, h, [CKA_ISSUER])
            except CkrAssertionError as exc:
                reject_or_classify(
                    exc,
                    (),
                    label="CKO_TRUST CKA_ISSUER read",
                    kind="metadata",
                )
                raise
            issuer = attr_or_record(
                attrs,
                CKA_ISSUER,
                inherit_mechanism=False,
                label="CKO_TRUST CKA_ISSUER",
            )
            if issuer is MISSING_ATTRIBUTE:
                continue
            assert isinstance(issuer, bytes), f"Expected bytes ISSUER, got {type(issuer)}"

    def test_trust_objects_have_serial_number(self, p11_raw_session: Any) -> None:
        """Each CKO_TRUST object has a readable CKA_SERIAL_NUMBER."""
        rs = p11_raw_session
        trusts = _find_trust_objects(rs.raw, rs.sh)
        if not trusts:
            pytest.skip("No CKO_TRUST objects present")
        for h in trusts:
            try:
                attrs = read_attributes(rs.raw, rs.sh, h, [CKA_SERIAL_NUMBER])
            except CkrAssertionError as exc:
                reject_or_classify(
                    exc,
                    (),
                    label="CKO_TRUST CKA_SERIAL_NUMBER read",
                    kind="metadata",
                )
                raise
            serial = attr_or_record(
                attrs,
                CKA_SERIAL_NUMBER,
                inherit_mechanism=False,
                label="CKO_TRUST CKA_SERIAL_NUMBER",
            )
            if serial is MISSING_ATTRIBUTE:
                continue
            assert isinstance(serial, bytes), f"Expected bytes SERIAL_NUMBER, got {type(serial)}"

    def test_trust_server_auth_is_known_value(self, p11_raw_session: Any) -> None:
        """CKA_TRUST_SERVER_AUTH is a known CK_TRUST value if present."""
        rs = p11_raw_session
        trusts = _find_trust_objects(rs.raw, rs.sh)
        if not trusts:
            pytest.skip("No CKO_TRUST objects present")
        for h in trusts:
            try:
                attrs = read_attributes(rs.raw, rs.sh, h, [CKA_TRUST_SERVER_AUTH])
            except CkrAssertionError as exc:
                reject_or_classify(
                    exc,
                    (),
                    label="CKO_TRUST CKA_TRUST_SERVER_AUTH read",
                    kind="metadata",
                )
                raise
            present, val = _trust_usage_value_or_unknown(attrs, CKA_TRUST_SERVER_AUTH)
            if not present:
                continue  # Table 25 footnote 3: absent means CKT_TRUST_UNKNOWN
            assert val in _KNOWN_TRUST_VALUES, f"Unknown TRUST_SERVER_AUTH value 0x{val:08X}"

    def test_trust_usage_attributes_readable(self, p11_raw_session: Any) -> None:
        """Trust usage attributes are readable where present."""
        rs = p11_raw_session
        trust_attr_ids = [
            CKA_TRUST_SERVER_AUTH,
            CKA_TRUST_CLIENT_AUTH,
            CKA_TRUST_CODE_SIGNING,
            CKA_TRUST_EMAIL_PROTECTION,
        ]
        trusts = _find_trust_objects(rs.raw, rs.sh)
        if not trusts:
            pytest.skip("No CKO_TRUST objects present")
        h = trusts[0]
        read_count = 0
        for attr_id in trust_attr_ids:
            try:
                attrs = read_attributes(rs.raw, rs.sh, h, [attr_id])
            except CkrAssertionError as exc:
                reject_or_classify(
                    exc,
                    (),
                    label=f"CKO_TRUST usage attribute 0x{attr_id:08X} read",
                    kind="metadata",
                )
                raise
            present, val = _trust_usage_value_or_unknown(attrs, attr_id)
            if not present:
                continue  # Table 25 footnote 3: absent means CKT_TRUST_UNKNOWN
            assert val in _KNOWN_TRUST_VALUES, (
                f"Unknown trust value 0x{val:08X} for attr 0x{attr_id:08X}"
            )
            read_count += 1
        if read_count == 0:
            pytest.skip("No trust usage attributes readable on first trust object")


#: A trust object needs these two (Table 25, footnote 1).
_WHICH_CERTIFICATE = (CKA_ISSUER, CKA_SERIAL_NUMBER)
#: And these, if it says anything else than "not trusted" or "unknown" (footnote 2).
_HASH = (CKA_HASH_OF_CERTIFICATE, CKA_NAME_HASH_ALGORITHM)


def _new_trust() -> dict[int, Any]:
    """The attributes of a trust object for a certificate that exists nowhere.

    Each has a new issuer, because "each token should have no more than one trust object for a
    given certificate".
    """
    number = secrets.token_bytes(8)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"trust {number.hex()}")])
    return {
        CKA_CLASS: CKO_TRUST,
        CKA_TOKEN: False,
        CKA_ISSUER: issuer.public_bytes(),
        CKA_SERIAL_NUMBER: b"\x02\x09\x00" + number,
        CKA_HASH_OF_CERTIFICATE: hashlib.sha256(number).digest(),
        CKA_NAME_HASH_ALGORITHM: CKM_SHA256,
        CKA_TRUST_SERVER_AUTH: CKT_TRUST_ANCHOR,
        CKA_TRUST_CLIENT_AUTH: CKT_NOT_TRUSTED,
    }


def _distrusted() -> dict[int, Any]:
    """A trust object without the hash, which it does not need as long as it trusts nothing."""
    wanted = {each: value for each, value in _new_trust().items() if each not in _HASH}
    return wanted | {CKA_TRUST_SERVER_AUTH: CKT_NOT_TRUSTED}


#: The answers to a change that say that the object would not be right afterwards.
_MISSES_THE_HASH = (
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_ATTRIBUTE_VALUE_INVALID,
)


def _answer(call: Callable[[], object]) -> int:
    """The code of the call that refused, or CKR_OK."""
    try:
        call()
    except CkrAssertionError as refusal:
        return int(refusal.rv)
    return int(CKR_OK)


@contextmanager
def _trust_object(rs: Any, wanted: dict[int, Any]) -> Iterator[int]:
    """The object, as a session object, or in the token if the module wants that. Else skip."""
    handle = 0
    for in_token in (False, True):
        wanted[CKA_TOKEN] = in_token
        try:
            handle = create_object(rs.raw, rs.sh, wanted)
            break
        except CkrAssertionError as refusal:
            rv = refusal.rv
    if not handle:
        _skip(rv, "C_CreateObject", "the token takes no such trust object")
    try:
        yield handle
    finally:
        destroy_quietly(rs.raw, rs.sh, handle)


def _skip(rv: int, function: str, reason: str) -> NoReturn:
    label = f"{function} of a trust object"
    skip_refused(rv, f"{reason} ({ckr_name(rv)})", label=label, operation=function)


def _names(attributes: Any) -> str:
    return " and ".join(ATTR_NAMES[each] for each in attributes)


def _compare(rs: Any, handle: int, wanted: dict[int, Any], what: str) -> None:
    """Each attribute can be read and has the value that it should.

    A module that "cannot support the precise template" has to refuse it (PKCS#11 v3.2, 5.7.1).
    """
    has = read_attributes(rs.raw, rs.sh, handle, list(wanted))
    records = [
        record_as(
            "wrong_result" if attribute in has else "self_contradiction",
            kind="metadata",
            label=f"{what}: {ATTR_NAMES[attribute]}",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{what}: {ATTR_NAMES[attribute]} "
            + ("has another value than it should" if attribute in has else "cannot be read"),
        )
        for attribute, value in wanted.items()
        if attribute not in has or has[attribute] != value
    ]
    raise_strongest(records)


def _with_the_same_certificate(rs: Any, wanted: dict[int, Any]) -> list[int]:
    return find_objects(
        rs.raw,
        rs.sh,
        template(
            attr_ulong(CKA_CLASS, CKO_TRUST),
            *(attr_auto(each, wanted[each]) for each in _WHICH_CERTIFICATE),
        ),
    )


class TestOwnTrustObjects:
    """Trust objects that the test makes (PKCS#11 v3.2, 4.7)."""

    @pytest.fixture(autouse=True)
    def _skip_without_create_object(self, p11_raw_session: Any) -> None:
        skip_unless_create_object_supported(p11_raw_session)

    def test_create_find_and_destroy(self, p11_raw_session: Any) -> None:
        """It has what the template says, and the two defaults, and it is found by certificate."""
        rs = p11_raw_session
        wanted = _new_trust()
        with _trust_object(rs, wanted) as handle:
            _compare(rs, handle, wanted, "a new trust object")
            _compare(
                rs,
                handle,
                {CKA_MODIFIABLE: True, CKA_PRIVATE: False},
                "a new trust object without these two in its template",
            )
            if handle not in _with_the_same_certificate(rs, wanted):
                fail_as(
                    "self_contradiction",
                    kind="metadata",
                    label="search for a trust object",
                    operation="C_FindObjects",
                    summary="a new trust object is not found by its CKA_ISSUER and "
                    "CKA_SERIAL_NUMBER",
                )
            destroy_object(rs.raw, rs.sh, handle)
            if _with_the_same_certificate(rs, wanted):
                fail_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label="destroyed trust object",
                    operation="C_DestroyObject",
                    summary="C_DestroyObject returned CKR_OK, but the trust object is still found",
                )

    def test_change(self, p11_raw_session: Any) -> None:
        """A usage that was trusted is not trusted any more, or the module refuses the change."""
        rs = p11_raw_session
        wanted = _new_trust()
        new: dict[int, Any] = {CKA_TRUST_SERVER_AUTH: CKT_NOT_TRUSTED}
        with _trust_object(rs, wanted) as handle:
            try:
                set_attributes(rs.raw, rs.sh, handle, new)
            except CkrAssertionError as refusal:
                _compare(rs, handle, wanted, "a trust object after a refused change")
                _skip(refusal.rv, "C_SetAttributeValue", "the module changes no trust object")
            _compare(rs, handle, wanted | new, "a changed trust object")

    def test_copy(self, p11_raw_session: Any) -> None:
        """The copy is an object of its own. A module may refuse two for one certificate."""
        rs = p11_raw_session
        wanted = _new_trust()
        new: dict[int, Any] = {CKA_TRUST_SERVER_AUTH: CKT_NOT_TRUSTED}
        with _trust_object(rs, wanted) as handle:
            try:
                copy = copy_object(rs.raw, rs.sh, handle, new)
            except CkrAssertionError as refusal:
                _skip(refusal.rv, "C_CopyObject", "the module makes no such copy")
            try:
                _compare(rs, copy, wanted | new, "the copy of a trust object")
            finally:
                destroy_quietly(rs.raw, rs.sh, copy)
            _compare(rs, handle, wanted, "a trust object after its copy was changed and destroyed")

    @pytest.mark.parametrize(
        "missing",
        [
            pytest.param((CKA_ISSUER,), id="CKA_ISSUER"),
            pytest.param((CKA_SERIAL_NUMBER,), id="CKA_SERIAL_NUMBER"),
            pytest.param(_HASH, id="hash"),
        ],
    )
    def test_create_without(self, p11_raw_session: Any, missing: tuple[int, ...]) -> None:
        """They "MUST be specified when the object is created", so the template is incomplete."""
        rs = p11_raw_session
        wanted = _new_trust()
        with _trust_object(rs, wanted) as handle:
            destroy_object(rs.raw, rs.sh, handle)
        label = f"C_CreateObject of a trust object without {_names(missing)}"
        bad = {each: value for each, value in wanted.items() if each not in missing}
        try:
            made = create_object(rs.raw, rs.sh, bad)
        except CkrAssertionError as refusal:
            record = negative_rv_record(
                refusal.rv,
                TEMPLATE_ERRORS,
                label=label,
                kind="metadata",
                operation="C_CreateObject",
            )
            raise_strongest([record] if record else [])
            return
        destroy_quietly(rs.raw, rs.sh, made)
        fail_as(
            "accepted_invalid",
            kind="metadata",
            label=label,
            operation="C_CreateObject",
            inherit_mechanism=False,
            expected=CKR_TEMPLATE_INCOMPLETE,
            actual=CKR_OK,
            summary=f"{label}: accepted, but the object needs them (PKCS#11 v3.2, Table 25)",
        )

    def test_distrust_needs_no_hash(self, p11_raw_session: Any) -> None:
        """Without the hash, if "all trust attributes are CKT_TRUST_UNKNOWN, or CKT_NOT_TRUSTED".

        A token may have a requirement of its own. Then the template is "inconsistent" (PKCS#11
        v3.2, 4.1.1, item 5), and not incomplete: for the standard nothing is missing.
        """
        rs = p11_raw_session
        with _trust_object(rs, _new_trust()):
            pass
        wanted = _distrusted()
        refused = []
        for in_token in (False, True):
            try:
                made = create_object(rs.raw, rs.sh, wanted | {CKA_TOKEN: in_token})
            except CkrAssertionError as refusal:
                if is_undefined_ckr(refusal.rv):
                    raise
                refused.append(refusal.rv)
                continue
            destroy_quietly(rs.raw, rs.sh, made)
            return
        if CKR_TEMPLATE_INCONSISTENT in refused:
            note("the token wants a hash in each trust object", ComplianceLevel.STANDARD)
            return
        xfail_as(
            "honest_deviation",
            kind="metadata",
            label="C_CreateObject of a trust object that trusts nothing, without a hash",
            operation="C_CreateObject",
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=refused[0],
            summary=f"C_CreateObject refused a trust object without {_names(_HASH)} with "
            f"{ckr_name(refused[0])}. It trusts nothing, so nothing is missing (PKCS#11 v3.2, "
            "Table 25, footnote 2)",
        )

    def test_a_copy_follows_the_rules_of_a_new_object(self, p11_raw_session: Any) -> None:
        """The module judges a copy as it judges a new object and a change.

        The original trusts nothing and has no hash. The copy would be a trust anchor without a
        hash, so nobody could check which certificate is meant. PKCS#11 v3.2 has the same rules
        for a copy (4.1.3) and for a change (4.1.2), "except for the possibility of a template
        being incomplete". So a module that refuses the object and the change, but makes the copy,
        contradicts itself. One that looks at the hash only in C_CreateObject does not.
        """
        rs = p11_raw_session
        original = _distrusted()
        trusted: dict[int, Any] = {CKA_TRUST_SERVER_AUTH: CKT_TRUST_ANCHOR}
        with _trust_object(rs, original) as handle:
            other = _distrusted() | trusted | {CKA_TOKEN: original[CKA_TOKEN]}
            created = _answer(
                lambda: destroy_quietly(rs.raw, rs.sh, create_object(rs.raw, rs.sh, other))
            )
            if created == CKR_OK:
                pytest.skip("C_CreateObject takes a trust anchor without a hash as well")
            copied = _answer(
                lambda: destroy_quietly(rs.raw, rs.sh, copy_object(rs.raw, rs.sh, handle, trusted))
            )
            changed = _answer(lambda: set_attributes(rs.raw, rs.sh, handle, trusted))
        if copied != CKR_OK:
            # Some of them also say that there is one trust object for each certificate.
            expected = (*TEMPLATE_ERRORS, CKR_ATTRIBUTE_READ_ONLY, CKR_ACTION_PROHIBITED)
            classify_negative_rv(
                copied,
                expected,
                label="copy of a trust object as a trust anchor without a hash",
                operation="C_CopyObject",
                kind="metadata",
            )
            return
        told = (
            "C_CopyObject made a trust anchor without CKA_HASH_OF_CERTIFICATE. C_CreateObject "
            f"refuses such an object with {ckr_name(created)}, and C_SetAttributeValue answers "
            f"the same change with {ckr_name(changed)}"
        )
        if changed not in _MISSES_THE_HASH:
            note(told, ComplianceLevel.STANDARD)
            return
        fail_as(
            "self_contradiction",
            kind="metadata",
            label="copy of a trust object",
            operation="C_CopyObject",
            inherit_mechanism=False,
            expected=CKR_TEMPLATE_INCONSISTENT,
            actual=CKR_OK,
            summary=told,
        )
