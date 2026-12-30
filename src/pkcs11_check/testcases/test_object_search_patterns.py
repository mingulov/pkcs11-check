"""Advanced object search pattern tests.

Tests FindObjects with various attribute combinations that real
applications use: CKA_ID matching, keypair ID linkage, multi-attribute
search, and type-specific filtering.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest

from pkcs11_check.raw.pack import attr_bytes, attr_ulong, template
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    find_object_witnesses,
    find_objects,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_START_DATE,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_VALUE_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._search_match import (
    check_search,
    check_selects,
    wanted_and_other,
)
from pkcs11_check.testcases.conftest import gen_aes_key_or_xfail, gen_rsa_keypair_or_xfail

pytestmark = pytest.mark.keymgmt


# Longer than what modules keep for an ID or a label: 64, 128, 255, 256 or 1024 bytes.
_LONG_VALUES = (65, 129, 257, 1025)


def _unique_id() -> bytes:
    return uuid.uuid4().bytes[:8]


class TestSearchByID:
    """Test FindObjects using CKA_ID attribute."""

    def test_find_key_by_id(self, p11_raw_session: Any) -> None:
        """A search by CKA_ID gives the key with this ID, and not the one with another ID."""
        rs = p11_raw_session
        ids = (_unique_id(), _unique_id())

        def make(index: int) -> int:
            return gen_aes_key_or_xfail(
                rs,
                128,
                attrs={CKA_ID: ids[index], CKA_LABEL: "id-search"},
                purpose="object search by CKA_ID",
            )

        with wanted_and_other(rs, make) as keys:
            check_selects(rs, CKA_ID, *ids, keys)

    def test_no_match_by_wrong_id(self, p11_raw_session: Any) -> None:
        """A CKA_ID that is only the start of the ID of a key finds nothing."""
        rs = p11_raw_session
        key_id = _unique_id()
        key = gen_aes_key_or_xfail(
            rs, 128, attrs={CKA_ID: key_id}, purpose="object search by a wrong CKA_ID"
        )
        try:
            found = find_objects(rs.raw, rs.sh, template(attr_bytes(CKA_ID, key_id[:-1])))
            assert len(found) == 0
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_search_by_id_and_class(self, p11_raw_session: Any) -> None:
        """Combined CKA_ID + CKA_CLASS search."""
        rs = p11_raw_session
        ids = (_unique_id(), _unique_id())

        def make(index: int) -> int:
            return gen_aes_key_or_xfail(
                rs,
                128,
                attrs={CKA_ID: ids[index]},
                purpose="object search by CKA_ID and class",
            )

        with wanted_and_other(rs, make) as keys:
            check_selects(rs, CKA_ID, *ids, keys, within={CKA_CLASS: CKO_SECRET_KEY})

    def test_find_private_key_by_date(self, p11_raw_session: Any) -> None:
        """A search compares the dates like every other attribute, also in a private object."""
        rs = p11_raw_session
        label, dates = f"dated-{uuid.uuid4().hex[:8]}", ("20260101", "20270101")

        def make(index: int) -> int:
            return gen_aes_key_or_xfail(
                rs,
                128,
                attrs={CKA_LABEL: label, CKA_PRIVATE: True, CKA_START_DATE: dates[index]},
                purpose="search by a date",
            )

        with wanted_and_other(rs, make) as keys:
            check_selects(rs, CKA_START_DATE, *dates, keys, within={CKA_LABEL: label})


_ID_AND_LABEL = pytest.mark.parametrize("attribute", [CKA_ID, CKA_LABEL], ids=["id", "label"])


class TestSearchByUnusualValues:
    """Values that a module may not be able to keep, or may take for the end of a text."""

    @_ID_AND_LABEL
    def test_a_value_longer_than_any_finds_nothing(
        self, p11_raw_session: Any, attribute: int
    ) -> None:
        """A search for a value that is too long for the module must not give other objects.

        A module that leaves such a value out of the comparison returns every object. It may
        say CKR_ATTRIBUTE_VALUE_INVALID instead, because no object can have this value.
        """
        rs = p11_raw_session
        value = _unique_id().hex().encode()
        key = gen_aes_key_or_xfail(
            rs, 128, attrs={attribute: value}, purpose="search for a value that is too long"
        )
        try:
            for length in _LONG_VALUES:
                try:
                    check_search(rs, attribute, value.ljust(length, b"x"), leaves_out=(key,))
                except CkrAssertionError as exc:
                    if exc.rv != CKR_ATTRIBUTE_VALUE_INVALID:
                        raise
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    @_ID_AND_LABEL
    def test_what_follows_a_zero_byte_counts(self, p11_raw_session: Any, attribute: int) -> None:
        """Two values that differ only after a zero byte are two values.

        CKA_ID is any array of bytes, and CKA_LABEL a text with a length, not with an end.
        """
        rs = p11_raw_session
        start = _unique_id().hex().encode() + b"\0"
        values = (start + b"one", start + b"two")

        def make(index: int) -> int:
            return gen_aes_key_or_xfail(
                rs,
                128,
                attrs={attribute: values[index]},
                purpose="search for a value with a zero byte",
            )

        with wanted_and_other(rs, make) as keys:
            check_selects(rs, attribute, *values, keys)
            made = [key for key in keys if key is not None]
            check_search(rs, attribute, start[:-1], leaves_out=made)


class TestKeypairIDLinkage:
    """Test that keypair pub/priv share the same CKA_ID."""

    def test_rsa_keypair_same_id(self, p11_raw_session: Any) -> None:
        """RSA keypair pub and priv have the same CKA_ID when set."""
        rs = p11_raw_session
        key_id = _unique_id()
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.SIGN,
            public_attrs={CKA_ID: key_id},
            private_attrs={CKA_ID: key_id},
        )
        try:
            pub_attrs = read_attributes(rs.raw, rs.sh, pub, [CKA_ID])
            priv_attrs = read_attributes(rs.raw, rs.sh, priv, [CKA_ID])
            pub_id = attr_or_record(
                pub_attrs,
                CKA_ID,
                label="RSA_keypair:CKA_ID linkage (public)",
                reason="not_operational",
                inherit_mechanism=False,
            )
            priv_id = attr_or_record(
                priv_attrs,
                CKA_ID,
                label="RSA_keypair:CKA_ID linkage (private)",
                reason="not_operational",
                inherit_mechanism=False,
            )
            # Decomposed so a present sibling's correctness is never hidden by the
            # other's absence: each independently verified equals key_id, which
            # (when both are present) implies pub_id == priv_id == key_id exactly
            # as the original chained comparison did.
            if pub_id is not MISSING_ATTRIBUTE:
                assert pub_id == key_id
            if priv_id is not MISSING_ATTRIBUTE:
                assert priv_id == key_id
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_find_keypair_by_id(self, p11_raw_session: Any) -> None:
        """Both pub and priv key findable by the shared CKA_ID."""
        rs = p11_raw_session
        key_id = _unique_id()
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.SIGN,
            public_attrs={CKA_ID: key_id},
            private_attrs={CKA_ID: key_id},
        )
        try:
            for asked, key, other in (
                (CKO_PUBLIC_KEY, pub, priv),
                (CKO_PRIVATE_KEY, priv, pub),
            ):
                check_search(
                    rs, CKA_CLASS, asked, finds=(key,), leaves_out=(other,), within={CKA_ID: key_id}
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_find_all_by_id(self, p11_raw_session: Any) -> None:
        """Searching by CKA_ID alone returns both pub and priv."""
        rs = p11_raw_session
        key_id = _unique_id()
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.SIGN,
            public_attrs={CKA_ID: key_id},
            private_attrs={CKA_ID: key_id},
        )
        try:
            tmpl = template(attr_bytes(CKA_ID, key_id))
            found = find_object_witnesses(rs.raw, rs.sh, tmpl, minimum=2)
            assert len(found) >= 2  # Both pub and priv
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestMultiAttributeSearch:
    """Test complex multi-attribute FindObjects queries."""

    def test_search_by_label_and_type(self, p11_raw_session: Any) -> None:
        """Search by label + key type."""
        rs = p11_raw_session
        label = f"multi-{uuid.uuid4().hex[:8]}"
        k1 = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_LABEL: label},
            purpose="multi-attribute object search",
        )
        k2 = 0
        try:
            k2 = gen_aes_key_or_xfail(
                rs,
                128,
                attrs={CKA_LABEL: label},
                purpose="multi-attribute object search",
            )
            tmpl = template(
                attr_bytes(CKA_LABEL, label.encode("utf-8")),
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
            )
            found = find_object_witnesses(rs.raw, rs.sh, tmpl, minimum=2)
            assert len(found) >= 2
        finally:
            destroy_quietly(rs.raw, rs.sh, k1)
            if k2:
                destroy_quietly(rs.raw, rs.sh, k2)

    def test_search_filters_correctly(self, p11_raw_session: Any) -> None:
        """Multi-attribute search excludes non-matching objects."""
        rs = p11_raw_session
        label = f"filter-{uuid.uuid4().hex[:8]}"
        key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_LABEL: label},
            purpose="object search filter setup",
        )
        try:
            # An AES key is neither a public key nor a generic secret key.
            for attribute, value in (
                (CKA_CLASS, CKO_PUBLIC_KEY),
                (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            ):
                check_search(rs, attribute, value, leaves_out=(key,), within={CKA_LABEL: label})
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
