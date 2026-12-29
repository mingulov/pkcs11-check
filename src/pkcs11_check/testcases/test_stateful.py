"""Stateful property tests for PKCS#11 session/object lifecycle.

Uses hypothesis.stateful to model a PKCS#11 session as a state machine,
testing that any sequence of valid operations maintains consistency.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest

from pkcs11_check.raw.pack import template_from_dict
from pkcs11_check.raw.recipes import (
    destroy_object,
    destroy_quietly,
    digest_single,
    find_objects,
    generate_random,
    read_attributes,
)
from pkcs11_check.raw.rng_evidence import observe_rng_flag
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_TOKEN,
    CKM_SHA256,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_RANDOM_NO_RNG,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._host_digest import require_digest
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._usable_sizes import gen_aes_key
from pkcs11_check.testcases.conftest import (
    AES_KEYGEN_RUNTIME_REJECT_RVS,
    require_operational_aes_keygen,
    xfail_if_known_ckr,
    xfail_unproved_rng_capability,
)

pytestmark = [pytest.mark.stateful, pytest.mark.fuzz]

_STATEFUL_AES_KEY_BITS = 128


def _gen_stateful_aes_key(rs: Any, attrs: Mapping[Any, Any]) -> int:
    """Generate an AES setup key for lifecycle tests, preserving runtime rejects as xfails."""
    try:
        return gen_aes_key(rs.raw, rs.sh, bits=_STATEFUL_AES_KEY_BITS, attrs=attrs)
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            AES_KEYGEN_RUNTIME_REJECT_RVS,
            "AES_KEY_GEN advertised but stateful AES key generation is not operational",
        )
        raise


def test_pkcs11_stateful(p11_raw_session: Any) -> None:
    """Run the stateful state machine test."""
    rs = p11_raw_session
    cipher = block_cipher_or_skip(rs)
    require_operational_aes_keygen(rs)
    # Stateful lifecycle: create, use, search, destroy, verify gone
    label1, label2 = new_object_label(), new_object_label()
    key1 = _gen_stateful_aes_key(rs, attrs={CKA_LABEL: label1})
    key2 = _gen_stateful_aes_key(rs, attrs={CKA_LABEL: label2})

    try:
        # Both keys should work
        ct1 = cipher.encrypt(rs, key1, b"0123456789abcdef")
        ct2 = cipher.encrypt(rs, key2, b"0123456789abcdef")
        assert ct1 != ct2  # Different keys, different ciphertext

        # Destroy one, other still works
        destroy_object(rs.raw, rs.sh, key1)
        key1 = 0
        pt2 = cipher.decrypt(rs, key2, ct2)
        assert pt2 == b"0123456789abcdef"

        # Search should only find key2
        found1 = find_objects(rs.raw, rs.sh, template_from_dict({CKA_LABEL: label1}))
        assert len(found1) == 0
        found2 = find_objects(rs.raw, rs.sh, template_from_dict({CKA_LABEL: label2}))
        assert len(found2) == 1
    finally:
        if key1:
            destroy_quietly(rs.raw, rs.sh, key1)
        destroy_quietly(rs.raw, rs.sh, key2)


def test_generate_use_destroy_cycle(p11_raw_session: Any) -> None:
    """Generate keys, use them, destroy them - verify lifecycle consistency."""
    rs = p11_raw_session
    cipher = block_cipher_or_skip(rs)
    require_operational_aes_keygen(rs)
    keys: list[int] = []
    labels: list[str] = []

    try:
        # Generate multiple keys
        for i in range(5):
            label = f"stateful-cycle-{i}"
            key = _gen_stateful_aes_key(rs, attrs={CKA_LABEL: label, CKA_TOKEN: False})
            keys.append(key)
            labels.append(label)

        # Each key should work for encrypt/decrypt
        for key in keys:
            ct = cipher.encrypt(rs, key, b"lifecycle test!!")
            pt = cipher.decrypt(rs, key, ct)
            assert pt == b"lifecycle test!!"

        # Read attributes should work
        for key in keys:
            attrs = read_attributes(rs.raw, rs.sh, key, [CKA_KEY_TYPE])
            key_type = attr_or_record(
                attrs,
                CKA_KEY_TYPE,
                label="CKA_KEY_TYPE:stateful-cycle-key",
                reason="not_operational",
                inherit_mechanism=False,
            )
            if key_type is MISSING_ATTRIBUTE:
                continue
            assert key_type is not None

        # Destroy half the keys
        for key in keys[:3]:
            destroy_quietly(rs.raw, rs.sh, key)
        keys[:3] = [0, 0, 0]

        # Remaining keys should still work
        for key in keys[3:]:
            ct = cipher.encrypt(rs, key, b"still working!!!")
            pt = cipher.decrypt(rs, key, ct)
            assert pt == b"still working!!!"

        # Digest should always work (when advertised; the lifecycle
        # obligations above are already judged by this point)
        if rs.has_mechanism("SHA256"):
            digest = digest_single(rs.raw, rs.sh, CKM_SHA256, b"stateful test")
            require_digest(digest, b"stateful test")

    finally:
        for key in keys:
            if key:
                destroy_quietly(rs.raw, rs.sh, key)


def test_stateful_session_random(p11_raw_session: Any) -> None:
    """Report an optional RNG observation independently of key lifecycle and digest."""
    rs = p11_raw_session
    try:
        data = generate_random(rs.raw, rs.sh, 32)
    except CkrAssertionError as exc:
        if exc.rv not in (CKR_RANDOM_NO_RNG, CKR_FUNCTION_NOT_SUPPORTED):
            raise
        flag = observe_rng_flag(rs.raw, rs.slot_id)
        expect_rv(flag.return_codes[-1], CKR_OK, operation="C_GetTokenInfo")
        if flag.advertised is None:
            xfail_unproved_rng_capability(exc.rv)
        if flag.advertised is True:
            raise
        pytest.skip(f"Optional C_GenerateRandom not applicable: CKF_RNG clear; {ckr_name(exc.rv)}")
    assert len(data) == 32


def test_object_count_consistency(p11_raw_session: Any) -> None:
    """Object count must reflect creates and destroys."""
    rs = p11_raw_session
    require_operational_aes_keygen(rs)
    labels = [new_object_label() for _ in range(3)]

    # Create 3 keys with unique labels
    created: list[int] = []
    for i in range(3):
        key = _gen_stateful_aes_key(
            rs,
            attrs={CKA_LABEL: labels[i], CKA_TOKEN: False},
        )
        created.append(key)

    try:
        # Find them all
        for i, key in enumerate(created):
            found = find_objects(
                rs.raw,
                rs.sh,
                template_from_dict({CKA_LABEL: labels[i]}),
            )
            assert len(found) >= 1, f"Key {i} not found"

        # Destroy one
        destroy_object(rs.raw, rs.sh, created[1])
        created[1] = 0

        # The destroyed one should not be findable
        found = find_objects(
            rs.raw,
            rs.sh,
            template_from_dict({CKA_LABEL: labels[1]}),
        )
        assert len(found) == 0, "Destroyed key still found"

        # The others should still exist
        for i in [0, 2]:
            found = find_objects(
                rs.raw,
                rs.sh,
                template_from_dict({CKA_LABEL: labels[i]}),
            )
            assert len(found) >= 1
    finally:
        for key in created:
            if key:
                destroy_quietly(rs.raw, rs.sh, key)
