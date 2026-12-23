"""Tests for PKCS#11 object search and enumeration (C_FindObjects)."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.pack import attr_bytes, attr_ulong, template
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    find_object_witnesses,
    find_objects,
    read_attributes,
)
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKK_AES,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._exact_search import observe_exact_search
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases.conftest import gen_aes_key_or_xfail, gen_rsa_keypair_or_xfail

pytestmark = pytest.mark.search


class TestObjectSearch:
    """Test C_FindObjectsInit / C_FindObjects / C_FindObjectsFinal."""

    def test_find_by_label(self, p11_raw_session: Any) -> None:
        """Find object by exact label match."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_LABEL: "search-label"},
            purpose="object search by label",
        )
        try:
            tmpl = template(attr_bytes(CKA_LABEL, b"search-label"))
            found = find_objects(rs.raw, rs.sh, tmpl)
            assert len(found) >= 1
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_label_search_returns_each_key_exactly_once(self, p11_raw_session: Any) -> None:
        """A label search returns the key with this label, once, and no other key.

        One label is the start of the other one. PKCS#11 v3.2 section 5.7.7: C_FindObjectsInit
        looks for objects "that match all attributes in the template" by exact comparison.
        """
        rs = p11_raw_session
        long_label = new_object_label()
        keys: dict[str, int] = {}
        try:
            for name in (long_label[:-2], long_label):
                keys[name] = gen_aes_key_or_xfail(
                    rs, 128, attrs={CKA_LABEL: name}, purpose="exact search by label"
                )
            for name, key in keys.items():
                which = "longer" if name == long_label else "shorter"
                label = f"C_FindObjects by the {which} of two labels"
                found = observe_exact_search(
                    rs, {CKA_LABEL: name}, label=label, known=keys.values()
                ).handles
                if found is not None and found != (key,):
                    C.record_as(
                        "self_contradiction",
                        kind="metadata",
                        label=label,
                        operation="C_FindObjects",
                        inherit_mechanism=False,
                        summary=f"{label}: expected only key {key}, found {list(found)}",
                        detail={"keys": list(keys.values()), "found": list(found)},
                    )
        finally:
            for key in keys.values():
                destroy_quietly(rs.raw, rs.sh, key)
        C.raise_strongest(C.get_records())

    def test_find_by_class(self, p11_raw_session: Any) -> None:
        """Find objects by class (SECRET_KEY)."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_LABEL: "search-class"},
            purpose="object search by class",
        )
        try:
            tmpl = template(attr_ulong(CKA_CLASS, CKO_SECRET_KEY))
            found = find_objects(rs.raw, rs.sh, tmpl)
            assert len(found) >= 1
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_find_by_multiple_attributes(self, p11_raw_session: Any) -> None:
        """Find objects matching multiple attributes."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_LABEL: "search-multi"},
            purpose="object search by multiple attributes",
        )
        try:
            tmpl = template(
                attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
                attr_bytes(CKA_LABEL, b"search-multi"),
                attr_ulong(CKA_KEY_TYPE, CKK_AES),
            )
            found = find_objects(rs.raw, rs.sh, tmpl)
            assert len(found) >= 1
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_find_nonexistent_returns_empty(self, p11_raw_session: Any) -> None:
        """Search for nonexistent label returns empty list."""
        rs = p11_raw_session
        tmpl = template(attr_bytes(CKA_LABEL, b"this-label-does-not-exist-12345"))
        found = find_objects(rs.raw, rs.sh, tmpl)
        assert len(found) == 0

    def test_find_all_objects(self, p11_raw_session: Any) -> None:
        """Empty template returns all visible objects."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_LABEL: "search-all"},
            purpose="object search with empty template",
        )
        try:
            found = find_objects(rs.raw, rs.sh, None)
            assert len(found) >= 1
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_find_many_objects(self, p11_raw_session: Any) -> None:
        """Create 50 objects and verify all are findable."""
        rs = p11_raw_session
        keys = []
        try:
            for i in range(50):
                k = gen_aes_key_or_xfail(
                    rs,
                    128,
                    attrs={CKA_LABEL: f"bulk-{i:03d}"},
                    purpose="bulk object search",
                )
                keys.append(k)
            tmpl = template(attr_ulong(CKA_CLASS, CKO_SECRET_KEY))
            found = find_object_witnesses(rs.raw, rs.sh, tmpl, target_handles=keys)
            found_labels = set()
            label_omitted = False
            for h in found:
                a = read_attributes(rs.raw, rs.sh, h, [CKA_LABEL])
                label = attr_or_record(
                    a,
                    CKA_LABEL,
                    label="C_FindObjects:CKA_LABEL readback",
                    inherit_mechanism=False,
                )
                if label is MISSING_ATTRIBUTE:
                    label_omitted = True
                    continue
                found_labels.add(label)
            # A missing CKA_LABEL readback disables only the completeness oracle below
            # (it cannot know which of the 50 requested labels the omitted handle held) --
            # the omission itself is already recorded above via attr_or_record.
            if not label_omitted:
                # Not the labels found: they may be those of the user.
                missing = {f"bulk-{i:03d}" for i in range(50)} - found_labels
                assert missing == set(), "objects missing from the search"
        finally:
            for k in keys:
                destroy_quietly(rs.raw, rs.sh, k)

    def test_find_after_destroy(self, p11_raw_session: Any) -> None:
        """Destroyed objects should not appear in search."""
        rs = p11_raw_session
        key = gen_aes_key_or_xfail(
            rs,
            128,
            attrs={CKA_LABEL: "search-destroy"},
            purpose="object search after destroy",
        )
        rs.raw.C_DestroyObject(rs.sh, key)
        tmpl = template(attr_bytes(CKA_LABEL, b"search-destroy"))
        found = find_objects(rs.raw, rs.sh, tmpl)
        assert len(found) == 0


class TestKeyPairSearch:
    """Test finding public/private key pairs."""

    def test_find_public_key(self, p11_raw_session: Any) -> None:
        """Find generated public key."""
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            tmpl = template(attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY))
            found = find_objects(rs.raw, rs.sh, tmpl)
            assert len(found) >= 1
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_find_private_key(self, p11_raw_session: Any) -> None:
        """Find generated private key."""
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
        try:
            tmpl = template(attr_ulong(CKA_CLASS, CKO_PRIVATE_KEY))
            found = find_objects(rs.raw, rs.sh, tmpl)
            assert len(found) >= 1
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
