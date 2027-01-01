"""Attribute template fuzzing tests.

Tests that malformed CK_ATTRIBUTE arrays don't crash the module.
Invalid attributes should return proper CKR error codes, not segfault.

Each except block lists ONLY the specific CKR codes that are valid
responses for that operation. Any unexpected error will fail the test.

References: Tookan paper, Mozilla common PKCS#11 problems, rep11.md Iteration 3.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from ctypes import byref
from functools import partial
from typing import Any

import pytest

from pkcs11_check.classification import (
    Classification,
    classify,
    fail_as,
    raise_strongest,
    record_as,
    set_params,
)
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import (
    PackedAttribute,
    attr_bool,
    attr_bytes,
    attr_ulong,
    template,
)
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_quietly,
    gen_aes_key,
    gen_rsa_keypair,
    read_attributes,
    set_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError, refusal_name
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_CLASS,
    CKA_END_DATE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_START_DATE,
    CKA_TOKEN,
    CKA_VALUE,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_MEMORY,
    CKR_DEVICE_REMOVED,
    CKR_KEY_SIZE_RANGE,
    CKR_OK,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TOKEN_NOT_PRESENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._closed_value import read_closed
from pkcs11_check.testcases._error_tuples import KEY_SIZE_ERRORS, TEMPLATE_ERRORS
from pkcs11_check.testcases._new_object_calls import CALLS, Call, opened
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._side_question import read_or_none
from pkcs11_check.testcases._well_formed import (
    AES_KEY,
    DATA_OBJECT,
    aes_key,
    require_import,
    skip_if_not_offered,
)
from pkcs11_check.testcases._wrong_refusal import fail_if_left_over
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    gen_aes_key_or_xfail,
    is_known_error,
    negative_rv_record,
    reject_or_classify,
    skip_refused,
    skip_unless_create_object_supported,
    skip_unless_mechanism,
)

pytestmark = pytest.mark.security


#: How a module may refuse a key of a wrong size, besides the codes about the template. The
#: request is bad, so the answer that a policy forbids such a key is right too.
_BAD_KEY_SIZE = frozenset({CKR_KEY_SIZE_RANGE, CKR_OPERATION_NOT_VALIDATED})


#: These say that the module or the session is gone, so they are no refusal of a template.
_NOT_ABOUT_THE_REQUEST = frozenset(
    {
        CKR_CRYPTOKI_NOT_INITIALIZED,
        CKR_DEVICE_REMOVED,
        CKR_SESSION_CLOSED,
        CKR_SESSION_HANDLE_INVALID,
        CKR_TOKEN_NOT_PRESENT,
    }
)


def _is_key_size_error(e: BaseException) -> bool:
    return is_known_error(e, KEY_SIZE_ERRORS)


def _judge_refusal(
    rs: Any,
    refusal: CkrAssertionError,
    template: dict[Any, Any],
    label: str,
    *more: Any,
    own: bytes | None = None,
) -> None:
    """Judge the refusal of a template that the module should refuse, or may refuse.

    A code about the template, or one of ``more``, is right. Another defined code is an
    expected failure. The refusal counts only if the module takes ``template``, which has
    no defect. Only the refused template had the label ``own``.
    """
    if refusal.rv in _NOT_ABOUT_THE_REQUEST:
        raise refusal
    if own is not None:
        fail_if_left_over(rs, refusal.rv, own, asked=f"C_CreateObject:{label}")
    reject_or_classify(
        refusal,
        {*TEMPLATE_ERRORS, *more},
        label=f"C_CreateObject:{label}",
        operation="C_CreateObject",
        kind="metadata",
    )
    what = "data object" if template is DATA_OBJECT else "AES key"
    require_import(rs, refusal.rv, template, what)


class TestMalformedAttributes:
    """Test that malformed attribute values are rejected gracefully."""

    @pytest.fixture(autouse=True)
    def _skip_if_no_create_object(self, p11_raw_session: Any) -> None:
        skip_unless_create_object_supported(p11_raw_session)

    def test_invalid_class_value(self, p11_raw_session: Any) -> None:
        """CKA_CLASS with invalid value must be rejected, not crash."""
        rs = p11_raw_session
        try:
            h = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_CLASS: 0x7EADBEEF,  # below the numbers of the vendors
                    CKA_LABEL: (own := new_label()),
                    CKA_TOKEN: False,
                },
            )
            destroy_quietly(rs.raw, rs.sh, h)
            classify(
                "accepted_invalid",
                kind="metadata",
                label="C_CreateObject:invalid CKA_CLASS",
                operation="C_CreateObject",
                summary="Module accepted invalid CKA_CLASS value 0x7EADBEEF",
            )
        except CkrAssertionError as e:
            _judge_refusal(rs, e, DATA_OBJECT, "invalid CKA_CLASS", own=own)

    def test_empty_value_on_aes_key(self, p11_raw_session: Any) -> None:
        """CKA_VALUE with empty bytes on AES key - must reject or accept."""
        rs = p11_raw_session
        try:
            h = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_CLASS: CKO_SECRET_KEY,
                    CKA_KEY_TYPE: CKK_AES,
                    CKA_VALUE: b"",
                    CKA_LABEL: (own := new_label()),
                    CKA_TOKEN: False,
                },
            )
            # Some modules accept an empty key value - key won't be usable but no crash
            assert h != 0
            destroy_quietly(rs.raw, rs.sh, h)
        except CkrAssertionError as e:
            _judge_refusal(rs, e, AES_KEY, "empty AES key value", *_BAD_KEY_SIZE, own=own)

    def test_wrong_size_aes_value(self, p11_raw_session: Any) -> None:
        """AES key with 7-byte VALUE (not 16/24/32) - must reject or accept."""
        rs = p11_raw_session
        try:
            h = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_CLASS: CKO_SECRET_KEY,
                    CKA_KEY_TYPE: CKK_AES,
                    CKA_VALUE: b"\x00" * 7,
                    CKA_LABEL: (own := new_label()),
                    CKA_TOKEN: False,
                },
            )
            assert h != 0
            destroy_quietly(rs.raw, rs.sh, h)
        except CkrAssertionError as e:
            _judge_refusal(
                rs,
                e,
                AES_KEY,
                "AES key value of 7 bytes",
                *_BAD_KEY_SIZE,
                CKR_DATA_LEN_RANGE,
                own=own,
            )

    def test_value_len_zero_on_rsa(self, p11_raw_session: Any) -> None:
        """CKA_VALUE_LEN=0 on RSA key generation must be rejected."""
        rs = p11_raw_session
        try:
            pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 0)
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
            classify(
                "accepted_invalid",
                kind="crypto",
                label="C_GenerateKeyPair:RSA key size 0",
                operation="C_GenerateKeyPair",
                summary="Module accepted RSA key size 0",
            )
        except AssertionError as e:
            if _is_key_size_error(e) or is_known_error(e, _BAD_KEY_SIZE):
                assert isinstance(e, CkrAssertionError)
                skip_if_not_offered(rs, e.rv, CKM_RSA_PKCS_KEY_PAIR_GEN)  # Correct rejection
            elif is_known_error(e, _NOT_ABOUT_THE_REQUEST):
                raise
            else:
                reject_or_classify(
                    e,
                    _BAD_KEY_SIZE,
                    label="C_GenerateKeyPair:RSA key size 0",
                    operation="C_GenerateKeyPair",
                    kind="crypto",
                )

    @pytest.mark.allocation_amplifying
    @pytest.mark.slow
    def test_negative_key_length(self, p11_raw_session: Any) -> None:
        """An impossible AES key length must be rejected."""
        rs = p11_raw_session
        try:
            key = gen_aes_key(rs.raw, rs.sh, 0xFFFFFFFF * 8)
        except CkrAssertionError as exc:
            reject_or_classify(
                exc,
                KEY_SIZE_ERRORS,
                label="C_GenerateKey impossible AES key length",
                kind="metadata",
            )
            skip_if_not_offered(rs, exc.rv, CKM_AES_KEY_GEN)
            return
        except (OverflowError, ValueError) as exc:
            pytest.skip(f"Host ABI cannot represent the oversized key-length probe: {exc}")
        if key:
            destroy_quietly(rs.raw, rs.sh, key)
        classify(
            "accepted_invalid",
            kind="metadata",
            label="C_GenerateKey impossible AES key length",
            operation="C_GenerateKey",
            summary="Module accepted an impossible 0xFFFFFFFF-byte AES key length",
        )

    def test_missing_class_attribute(self, p11_raw_session: Any) -> None:
        """Creating object without CKA_CLASS must fail."""
        rs = p11_raw_session
        try:
            h = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_LABEL: (own := new_label()),
                    CKA_VALUE: b"data",
                    CKA_TOKEN: False,
                },
            )
            destroy_quietly(rs.raw, rs.sh, h)
            classify(
                "accepted_invalid",
                kind="metadata",
                label="C_CreateObject:missing CKA_CLASS",
                operation="C_CreateObject",
                summary="Module accepted object without CKA_CLASS",
            )
        except CkrAssertionError as e:
            _judge_refusal(rs, e, DATA_OBJECT, "missing CKA_CLASS", own=own)

    def test_conflicting_class_and_keytype(self, p11_raw_session: Any) -> None:
        """DATA object with KEY_TYPE attribute must be rejected or ignored."""
        rs = p11_raw_session
        try:
            h = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_CLASS: CKO_DATA,
                    CKA_KEY_TYPE: CKK_AES,
                    CKA_VALUE: b"conflicting",
                    CKA_LABEL: (own := new_label()),
                    CKA_TOKEN: False,
                },
            )
            # If it succeeds, module ignores KEY_TYPE on DATA - acceptable
            assert h != 0
            destroy_quietly(rs.raw, rs.sh, h)
        except CkrAssertionError as e:
            _judge_refusal(rs, e, DATA_OBJECT, "data object with a key type", own=own)


class TestAttributeOfAnotherClass:
    """An attribute of the standard that an object of this class does not have.

    PKCS#11 v3.2 section 4.1.1 item 5: "trying to create a secret key object with an attribute
    which is appropriate for various types of public keys or private keys, but not for secret
    keys" is an inconsistent template, and the attempt "should fail". That does not depend on the
    token, as the next example there does. A module that leaves the attribute out is no better:
    if it "cannot support the precise template supplied to it, it will fail" (5.7.1).
    """

    @pytest.mark.parametrize(
        ("wanted", "attribute", "value"),
        [
            pytest.param(DATA_OBJECT, CKA_SIGN, True, id="data-object-with-CKA_SIGN"),
            pytest.param(AES_KEY, CKA_MODULUS, bytes([193] * 256), id="AES-key-with-CKA_MODULUS"),
        ],
    )
    def test_create_object(
        self, p11_raw_session: Any, wanted: Mapping[Any, Any], attribute: int, value: Any
    ) -> None:
        rs = p11_raw_session
        skip_unless_create_object_supported(rs)
        is_data = wanted is DATA_OBJECT
        good = DATA_OBJECT if is_data else aes_key(rs)
        what, name = "data object" if is_data else "AES key", ATTR_NAMES[attribute]
        bad = {**good, CKA_LABEL: (own := new_label()), attribute: value}
        try:
            handle = create_object(rs.raw, rs.sh, bad)
        except CkrAssertionError as refusal:
            _judge_refusal(rs, refusal, good, f"{what} with {name}", own=own)
            return
        shown = read_or_none(rs.raw, rs.sh, handle, attribute)
        destroy_quietly(rs.raw, rs.sh, handle)
        then = f"shows no {name}" if shown is None else f"has {name}"
        fail_as(
            "accepted_invalid",
            kind="metadata",
            label=f"C_CreateObject: {what} with {name}",
            operation="C_CreateObject",
            inherit_mechanism=False,
            expected=CKR_TEMPLATE_INCONSISTENT,
            actual=CKR_OK,
            summary=f"C_CreateObject accepted a template with {name}, which is no attribute of "
            f"this object ({what}). The new object {then}",
        )


#: No CK_DATE has another length.
_NO_DATE_LENGTH = {"7 bytes": b"2026010", "9 bytes": b"202601011"}
#: The month is "01" - "12" and the day "01" - "31", and "the fields hold numeric characters".
_NO_DATE = {"month 13": b"20261301", "day 32": b"20260132", "letters": b"2026JA01"}
#: Those of the certificate that goes with them, and right for a key too.
_DATES = {CKA_START_DATE: b"20200101", CKA_END_DATE: b"20300101"}


class TestBadDates:
    """CKA_START_DATE and CKA_END_DATE of an object with a value that is no CK_DATE.

    PKCS#11 v3.2 section 4.1.1 item 2: with an invalid value "the attempt should fail", and "the
    valid values for Cryptoki attributes are described in the Cryptoki specification". The
    description of CK_DATE has the length, the numbers of the months and days, and "numeric
    characters". That goes for changes (4.1.2) and copies (4.1.3) too. Zeros and spaces are left
    out, because they meant "no date" in old versions, and so is a day that only this month does
    not have. All keys and certificates have the two attributes.
    """

    @pytest.mark.parametrize("function", ["C_SetAttributeValue", *CALLS])
    def test_bad_date(self, p11_raw_session: Any, function: str) -> None:
        rs = p11_raw_session
        if function != "C_SetAttributeValue":
            with opened(rs, function) as call:
                self._judge_dates(rs, function, partial(_make_with_a_date, rs, call))
            return
        skip_unless_mechanism(rs, "AES_KEY_GEN")
        key = gen_aes_key_or_xfail(rs, attrs={CKA_TOKEN: False}, purpose="a key with dates")
        try:
            self._judge_dates(rs, function, partial(_change_a_date, rs, key))
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def _judge_dates(
        self, rs: Any, function: str, send: Callable[[int, bytes], tuple[int, bytes | None]]
    ) -> None:
        for attribute, date in _DATES.items():
            rv, _ = send(attribute, date)
            if rv != CKR_OK:
                label = f"{_in_words(function)} with a valid {ATTR_NAMES[attribute]}"
                reason = f"the module refuses {ATTR_NAMES[attribute]}, also with a valid date"
                if function == "C_SetAttributeValue":
                    note(
                        f"{ATTR_NAMES[attribute]} cannot be changed: {refusal_name(rv)}. The table "
                        "of the key attributes says that it may be modified. A token need not "
                        "support that, so look whether it is meant",
                        ComplianceLevel.STANDARD,
                        reference="PKCS#11 v3.2, table 26 with footnote 8, and section 4.1.2",
                    )
                skip_refused(rv, reason, label=label, operation=function.split("-")[0])
        bad = [(CKA_START_DATE, *each) for each in (_NO_DATE_LENGTH | _NO_DATE).items()]
        bad.append((CKA_END_DATE, "7 bytes", _NO_DATE_LENGTH["7 bytes"]))
        records = [_record_bad_date(function, *each, *send(each[0], each[2])) for each in bad]
        raise_strongest([each for each in records if each is not None])


def _in_words(call: str) -> str:
    """The name of one of `CALLS`, which may have the kind of the object after the function."""
    function, _, kind = call.partition("-")
    return f"{function} ({kind})" if kind else function


def _make_with_a_date(
    rs: Any, call: Call, attribute: int, value: bytes
) -> tuple[int, bytes | None]:
    """The answer of ``call`` to a date, and the date that the new object shows."""
    try:
        made = call.make({attribute: value})
    except CkrAssertionError as exc:
        return int(exc.rv), None
    try:
        return int(CKR_OK), read_or_none(rs.raw, rs.sh, made[0], attribute)
    finally:
        for handle in made:
            destroy_quietly(rs.raw, rs.sh, handle)


def _change_a_date(rs: Any, key: int, attribute: int, value: bytes) -> tuple[int, bytes | None]:
    """The same for C_SetAttributeValue on ``key``."""
    try:
        set_attributes(rs.raw, rs.sh, key, {attribute: value})
    except CkrAssertionError as exc:
        return int(exc.rv), None
    return int(CKR_OK), read_or_none(rs.raw, rs.sh, key, attribute)


def _record_bad_date(
    function: str, attribute: int, what: str, value: bytes, rv: int, shown: bytes | None
) -> Classification | None:
    """The verdict on the answer to a date that is none. ``shown`` is what the object has then."""
    label = f"{_in_words(function)} with {ATTR_NAMES[attribute]}: {what}"
    operation = function.split("-")[0]
    if rv != CKR_OK:
        return negative_rv_record(
            rv, TEMPLATE_ERRORS, label=label, kind="metadata", operation=operation
        )
    told = "no date" if not shown else "the same" if shown == value else f"{len(shown)} other bytes"
    return record_as(
        "accepted_invalid",
        kind="metadata",
        label=label,
        operation=operation,
        inherit_mechanism=False,
        expected=CKR_ATTRIBUTE_VALUE_INVALID,
        actual=rv,
        summary=f"{label}: accepted, but this is no CK_DATE. The object shows {told}",
    )


class TestLargeAttributes:
    """Test with oversized attribute values."""

    @pytest.fixture(autouse=True)
    def _skip_if_no_create_object(self, p11_raw_session: Any) -> None:
        skip_unless_create_object_supported(p11_raw_session)

    def test_large_label(self, p11_raw_session: Any) -> None:
        """Very long CKA_LABEL (10KB) - must not crash."""
        rs = p11_raw_session
        try:
            h = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_CLASS: CKO_DATA,
                    CKA_LABEL: "X" * 10240,
                    CKA_VALUE: b"big-label",
                    CKA_TOKEN: False,
                },
            )
            assert h != 0
            destroy_quietly(rs.raw, rs.sh, h)
        except CkrAssertionError as e:
            _judge_refusal(rs, e, DATA_OBJECT, "label of 10 KB", CKR_DEVICE_MEMORY)

    def test_large_value(self, p11_raw_session: Any) -> None:
        """Large CKA_VALUE (1MB) on data object - must not crash."""
        rs = p11_raw_session
        try:
            h = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_CLASS: CKO_DATA,
                    CKA_LABEL: (own := new_label()),
                    CKA_VALUE: b"\xab" * (1024 * 1024),
                    CKA_TOKEN: False,
                },
            )
            assert h != 0
            destroy_quietly(rs.raw, rs.sh, h)
        except CkrAssertionError as e:
            _judge_refusal(rs, e, DATA_OBJECT, "value of 1 MB", CKR_DEVICE_MEMORY, own=own)


class TestDuplicateAttributes:
    """A template that gives one attribute twice, with different values."""

    def test_create_key_normal(self, p11_raw_session: Any) -> None:
        """Baseline: normal AES key generation works."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(rs, 256, purpose="attribute-fuzz AES-256 baseline")
        assert key != 0
        destroy_quietly(rs.raw, rs.sh, key)

    @pytest.mark.parametrize("last", [False, True], ids=["true-then-false", "false-then-true"])
    def test_create_object_with_conflicting_values(self, p11_raw_session: Any, last: bool) -> None:
        """C_CreateObject with two different values for CKA_SENSITIVE.

        PKCS#11 v3.2 section 4.1.1 item 5 calls this template inconsistent and says that the
        attempt should fail with CKR_TEMPLATE_INCONSISTENT, so accepting it is a deviation.
        It is a failure only when the new key says that it is sensitive and shows its value.
        """
        rs = p11_raw_session
        skip_unless_create_object_supported(rs)
        label = "C_CreateObject with two values for CKA_SENSITIVE"
        set_params({"attribute": "CKA_SENSITIVE"})
        base = (
            attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_AES),
            attr_bytes(CKA_VALUE, bytes(range(16))),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_EXTRACTABLE, True),
        )
        first_value, last_value = (attr_bool(CKA_SENSITIVE, v) for v in (not last, last))

        def create(*attributes: PackedAttribute) -> tuple[int, int]:
            tmpl = template(*base, *attributes)
            handle = CK_OBJECT_HANDLE(0)
            rv = rs.raw.C_CreateObject(rs.sh, tmpl.ptr, tmpl.count, byref(handle))
            return rv, handle.value

        # Control: each value alone is a valid template.
        for attribute in (first_value, last_value):
            rv, key = create(attribute)
            if rv != CKR_OK:
                classify(
                    "not_operational",
                    label="AES key import",
                    operation="C_CreateObject",
                    expected=CKR_OK,
                    actual=rv,
                )
            destroy_quietly(rs.raw, rs.sh, key)

        rv, key = create(first_value, last_value)
        if rv != CKR_OK:
            classify_negative_rv(
                rv, (CKR_TEMPLATE_INCONSISTENT,), label=label, operation="C_CreateObject"
            )
            return
        try:
            attrs = read_attributes(rs.raw, rs.sh, key, [CKA_SENSITIVE])
            closed = read_closed(rs, key, CKA_VALUE)
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        sensitive = attr_or_record(
            attrs, CKA_SENSITIVE, label=label, inherit_mechanism=False, strict_delivery=True
        )
        value = attr_or_record(
            closed,
            CKA_VALUE,
            label=label,
            inherit_mechanism=False,
            strict_delivery=True,
            sensitive_is_conformant=True,
        )
        claimed = sensitive is not MISSING_ATTRIBUTE and sensitive is True
        # Any delivered byte is a leak; an empty value shows nothing.
        leaked = value is not MISSING_ATTRIBUTE and len(value) > 0
        classify(
            "self_contradiction" if claimed and leaked else "honest_deviation",
            kind="policy",
            label=label,
            operation="C_CreateObject",
            expected=CKR_TEMPLATE_INCONSISTENT,
            actual=rv,
        )
