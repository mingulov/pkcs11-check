"""Attribute template fuzzing tests.

Tests that malformed CK_ATTRIBUTE arrays don't crash the module.
Invalid attributes should return proper CKR error codes, not segfault.

Each except block lists ONLY the specific CKR codes that are valid
responses for that operation. Any unexpected error will fail the test.

References: Tookan paper, Mozilla common PKCS#11 problems, rep11.md Iteration 3.
"""

from __future__ import annotations

from ctypes import byref
from typing import Any

import pytest

from pkcs11_check.classification import classify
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
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_MEMORY,
    CKR_KEY_SIZE_RANGE,
    CKR_OK,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._closed_value import read_closed
from pkcs11_check.testcases._error_tuples import KEY_SIZE_ERRORS, TEMPLATE_ERRORS
from pkcs11_check.testcases._well_formed import (
    AES_KEY,
    DATA_OBJECT,
    require_import,
    skip_if_not_offered,
)
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    gen_aes_key_or_xfail,
    is_known_error,
    reject_or_classify,
    skip_unless_create_object_supported,
)

pytestmark = pytest.mark.security


#: How a module may refuse a key of a wrong size, besides the codes about the template. The
#: request is bad, so the answer that a policy forbids such a key is right too.
_BAD_KEY_SIZE = frozenset({CKR_KEY_SIZE_RANGE, CKR_OPERATION_NOT_VALIDATED})


def _is_template_error(e: BaseException) -> bool:
    return is_known_error(e, TEMPLATE_ERRORS)


def _is_key_size_error(e: BaseException) -> bool:
    return is_known_error(e, KEY_SIZE_ERRORS)


def _require_import(rs: Any, refusal: BaseException, template: dict[Any, Any]) -> None:
    """The refusal counts only if the module takes ``template``, which has no defect."""
    assert isinstance(refusal, CkrAssertionError)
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
                    CKA_CLASS: 0xDEADBEEF,
                    CKA_TOKEN: False,
                },
            )
            destroy_quietly(rs.raw, rs.sh, h)
            classify(
                "accepted_invalid",
                kind="metadata",
                label="C_CreateObject:invalid CKA_CLASS",
                operation="C_CreateObject",
                summary="Module accepted invalid CKA_CLASS value 0xDEADBEEF",
            )
        except AssertionError as e:
            if _is_template_error(e):
                _require_import(rs, e, DATA_OBJECT)  # Correct rejection
            else:
                raise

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
                    CKA_TOKEN: False,
                },
            )
            # Some modules accept an empty key value - key won't be usable but no crash
            assert h != 0
            destroy_quietly(rs.raw, rs.sh, h)
        except AssertionError as e:
            if _is_template_error(e) or is_known_error(e, _BAD_KEY_SIZE):
                _require_import(rs, e, AES_KEY)  # Correct to reject empty key value
            else:
                raise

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
                    CKA_TOKEN: False,
                },
            )
            assert h != 0
            destroy_quietly(rs.raw, rs.sh, h)
        except AssertionError as e:
            if _is_template_error(e) or is_known_error(e, _BAD_KEY_SIZE | {CKR_DATA_LEN_RANGE}):
                _require_import(rs, e, AES_KEY)  # Correct to reject wrong key size
            else:
                raise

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
            else:
                raise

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
                    CKA_LABEL: "no-class",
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
        except AssertionError as e:
            if _is_template_error(e):
                _require_import(rs, e, DATA_OBJECT)  # Correct rejection
            else:
                raise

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
                    CKA_TOKEN: False,
                },
            )
            # If it succeeds, module ignores KEY_TYPE on DATA - acceptable
            assert h != 0
            destroy_quietly(rs.raw, rs.sh, h)
        except AssertionError as e:
            if _is_template_error(e):
                _require_import(rs, e, DATA_OBJECT)  # Correct to reject this template
            else:
                raise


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
        except AssertionError as e:
            if _is_template_error(e) or is_known_error(e, {CKR_DEVICE_MEMORY}):
                _require_import(rs, e, DATA_OBJECT)  # Acceptable: reject large label
            else:
                raise

    def test_large_value(self, p11_raw_session: Any) -> None:
        """Large CKA_VALUE (1MB) on data object - must not crash."""
        rs = p11_raw_session
        try:
            h = create_object(
                rs.raw,
                rs.sh,
                {
                    CKA_CLASS: CKO_DATA,
                    CKA_LABEL: "big-value",
                    CKA_VALUE: b"\xab" * (1024 * 1024),
                    CKA_TOKEN: False,
                },
            )
            assert h != 0
            destroy_quietly(rs.raw, rs.sh, h)
        except AssertionError as e:
            if _is_template_error(e) or is_known_error(e, {CKR_DEVICE_MEMORY}):
                _require_import(rs, e, DATA_OBJECT)  # Acceptable: reject large value
            else:
                raise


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
