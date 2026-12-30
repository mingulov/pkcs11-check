"""NIST ACVP RSA key generation test vectors (FIPS 186-4/5).

Tests RSA key pair generation using official NIST ACVP vectors:
- RSA-KeyGen-FIPS186-4: Key generation per FIPS 186-4
- RSA-KeyGen-FIPS186-5: Key generation per FIPS 186-5

Mechanism tested:
- CKM_RSA_PKCS_KEY_PAIR_GEN: RSA key pair generation

Test approach:
ACVP internalProjection.json contains deterministic key generation vectors
with seeds and expected key values. Since PKCS#11 does not support
deterministic key generation from external seeds, we:
1. Generate RSA key pairs with specified modulus lengths (2048, 3072, 4096)
2. Verify generated keys are valid (can sign/verify)
3. Check key attributes match expected specifications

The ACVP internal-projection seed and expected-key values are retained in the
loaded vectors, but current PKCS#11 key generation APIs cannot consume those
seeds. Repeated vectors with the same provider-visible modulus are therefore
collected and reported as skipped duplicates after the first representative.
Future PKCS#11 revisions could make these exact ACVP KeyGen checks possible by
standardizing deterministic validation inputs, but there is no portable API for
that today.

Note: FIPS 186-4/5 require specific prime generation methods (B.3.2, B.3.4,
provable primes, probable primes). PKCS#11 implementations may vary in
compliance with these specific methods.

Requires: pkcs11-check fetch-data acvp
"""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes

from pkcs11_check.classification import classify, fail_as, get_records, raise_for_record, xfail_as
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    get_mechanism_info,
    read_attributes,
    sign_single,
    verify_single,
)
from pkcs11_check.raw.types_std import (
    CKA_MODULUS,
    CKA_MODULUS_BITS,
    CKA_PUBLIC_EXPONENT,
    CKA_SIGN,
    CKA_VERIFY,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA256_RSA_PKCS,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    delivery_unproved,
    refusal_for,
)
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._key_pairs import gen_rsa_keypair
from pkcs11_check.testcases._local_verify import rsa_pkcs15_local
from pkcs11_check.testcases._rsa_export import read_rsa_public_key_or_xfail
from pkcs11_check.testcases.acvp._duplicates import skip_duplicate_pkcs11_input
from pkcs11_check.testcases.acvp.acvp_loader import ACVP_AVAILABLE
from pkcs11_check.testcases.acvp.rsa.base_loader import load_keygen_vectors, with_legacy_mark
from pkcs11_check.testcases.conftest import is_known_error, require_keygen_key_size

pytestmark = [pytest.mark.kat, pytest.mark.acvp, pytest.mark.key_is_a_means]

if not ACVP_AVAILABLE:
    pytest.skip(
        "ACVP vectors not cloned (run: pkcs11-check fetch-data acvp)",
        allow_module_level=True,
    )

_RSA_KEYGEN_VECTORS = load_keygen_vectors()

_RSA_KEYGEN_CAPABILITY_CKRS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
)


def _fail_rsa_keygen_leak(attrs: dict[int, Any], attr_id: int, vec_id: str, name: str) -> None:
    """Fail a proven refusal-with-data on one attribute, else return (F2/C3).

    Concrete refusal-with-data beats any mark yield: the module
    answered a refusal CKR yet real bytes are proven -- a
    self-contradiction that must fail, never yield honest_deviation
    alongside the mark. The leak records through the standard
    attr_or_record shape (identical to routing the same result there
    -- policy kind is the leak arm's own), and the terminal raises on
    that same record: no second record, no invented evidence.
    """
    leak = refusal_for(attrs, attr_id)
    if leak is None or leak.leaked_len is None:
        return
    before = len(get_records())
    attr_or_record(
        attrs,
        attr_id,
        label=f"{vec_id}:{name}",
        reason="not_operational",
        kind="policy",
        inherit_mechanism=False,
        strict_delivery=True,
    )
    fresh = get_records()[before:]
    assert len(fresh) == 1, f"leak grade recorded {len(fresh)} records"
    raise_for_record(fresh[0])


def _require_rsa_keygen_attribute(
    attrs: dict[int, Any],
    attr_id: int,
    vec_id: str,
    name: str,
    *,
    skipped_detail: dict[str, Any] | None = None,
) -> Any:
    """Return a generated RSA public-key attribute, or hard-fail its absence.

    A module that reports success generating the key and answering the
    attribute query, yet omits a required attribute from the readback, is
    self-contradicting: this is a metadata ``wrong_result`` failure, not
    missing evidence -- it must never be downgraded to an xfail.

    A present-but-unproved delivery is different evidence: the bytes
    exist but the read did not establish them, so they must neither be
    used nor condemned as omitted. That shape notes an honest-deviation
    xfail instead.

    Concrete refusal evidence grades before either yield (F2, the DSA
    R4-1 pattern): a refusal-with-data is a proved module
    self-contradiction that must fail, never yield on the mark.

    ``skipped_detail`` carries sibling marks the caller skipped over
    (DSA-style retained evidence); ``None`` keeps omission records
    byte-identical to the unmarked path.
    """
    _fail_rsa_keygen_leak(attrs, attr_id, vec_id, name)
    if delivery_unproved(attrs, attr_id):
        xfail_as(
            "honest_deviation",
            kind="metadata",
            label=f"{vec_id}:{name}",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{vec_id}: generated RSA public key {name} delivery unproved",
            detail={
                "attribute": {"name": name, "id": int(attr_id)},
                "unproved_delivery": True,
            },
        )
    if attr_id in attrs:
        return attrs[attr_id]
    fail_as(
        "wrong_result",
        kind="metadata",
        label=f"{vec_id}:{name}",
        operation="C_GetAttributeValue",
        inherit_mechanism=False,
        summary=f"{vec_id}: generated RSA public key omitted required {name}",
        detail=skipped_detail or None,
    )


def _require_signature_of_the_key(
    rs: Any, pub_key: int, data: bytes, sig: bytes, label: str
) -> None:
    """The public key that the token gives must verify the signature, on the host too."""
    public_key = read_rsa_public_key_or_xfail(rs, pub_key, label=label)
    if not rsa_pkcs15_local(public_key, data, sig, hashes.SHA256()):
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_Sign",
            mechanism="CKM_SHA256_RSA_PKCS",
            summary=(
                f"{label}: the signature does not verify with the public key that the token gives"
            ),
        )


class TestRsaKeyGen:
    """RSA key generation tests using ACVP vectors."""

    @pytest.mark.parametrize(
        "vec_id,vec", with_legacy_mark(_RSA_KEYGEN_VECTORS), ids=[v[0] for v in _RSA_KEYGEN_VECTORS]
    )
    def test_rsa_keygen_basic(
        self, p11_module_session: Any, vec_id: str, vec: dict[str, Any]
    ) -> None:
        """Test RSA keypair generation with basic sign/verify roundtrip."""
        rs = p11_module_session
        modulo = vec["modulo"]

        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported by module")
        if not rs.has_mechanism("SHA256_RSA_PKCS"):
            pytest.skip("CKM_SHA256_RSA_PKCS not supported by module")
        require_keygen_key_size(rs, "RSA_PKCS_KEY_PAIR_GEN", modulo, label=vec_id)
        skip_duplicate_pkcs11_input(vec, "RSA KeyGen")

        pub_key = priv_key = 0
        try:
            # Generate RSA key pair with specified modulus size
            pub_key, priv_key = gen_rsa_keypair(
                rs.raw,
                rs.sh,
                bits=modulo,
                exact=True,
                public_attrs={CKA_VERIFY: True},
                private_attrs={CKA_SIGN: True},
            )

            assert pub_key != 0, f"{vec_id}: Public key handle is zero"
            assert priv_key != 0, f"{vec_id}: Private key handle is zero"

            # Verify key works with a basic sign/verify operation
            test_msg = b"RSA KeyGen ACVP test vector"
            sig = sign_single(rs.raw, rs.sh, priv_key, CKM_SHA256_RSA_PKCS, test_msg)
            require_verified(
                verify_single(rs.raw, rs.sh, pub_key, CKM_SHA256_RSA_PKCS, test_msg, sig),
                mechanism=CKM_SHA256_RSA_PKCS,
                label=vec_id,
            )
            _require_signature_of_the_key(rs, pub_key, test_msg, sig, f"{vec_id}: generated key")

        except AssertionError as exc:
            if is_known_error(exc, _RSA_KEYGEN_CAPABILITY_CKRS):
                classify(
                    "not_operational",
                    kind="crypto",
                    label="CKM_RSA_PKCS_KEY_PAIR_GEN:keygen",
                    summary=f"Advertised RSA {modulo}-bit keygen/sign flow rejected: {exc}",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            if is_known_error(exc, {CKR_MECHANISM_INVALID, CKR_FUNCTION_NOT_SUPPORTED}):
                classify(
                    "not_operational",
                    kind="crypto",
                    label="CKM_RSA_PKCS_KEY_PAIR_GEN:keygen",
                    summary=f"CKM_RSA_PKCS_KEY_PAIR_GEN advertised but keygen failed: {exc}",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            raise
        finally:
            destroy_quietly(rs.raw, rs.sh, pub_key)
            destroy_quietly(rs.raw, rs.sh, priv_key)

    @pytest.mark.parametrize(
        "vec_id,vec", with_legacy_mark(_RSA_KEYGEN_VECTORS), ids=[v[0] for v in _RSA_KEYGEN_VECTORS]
    )
    def test_rsa_keygen_attributes(
        self, p11_module_session: Any, vec_id: str, vec: dict[str, Any]
    ) -> None:
        """Test RSA keypair attributes match expected specifications."""
        rs = p11_module_session
        modulo = vec["modulo"]

        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported by module")
        require_keygen_key_size(rs, "RSA_PKCS_KEY_PAIR_GEN", modulo, label=vec_id)
        skip_duplicate_pkcs11_input(vec, "RSA KeyGen")

        pub_key = priv_key = 0
        try:
            pub_key, priv_key = gen_rsa_keypair(
                rs.raw,
                rs.sh,
                bits=modulo,
                exact=True,
                public_attrs={CKA_VERIFY: True},
                private_attrs={CKA_SIGN: True},
            )

            # Read key attributes
            attrs = read_attributes(
                rs.raw, rs.sh, pub_key, [CKA_MODULUS_BITS, CKA_MODULUS, CKA_PUBLIC_EXPONENT]
            )

            # Severity-first: every check below that can run on clean
            # evidence runs BEFORE any unproved-delivery yield, so a
            # marked attr never hides a sibling failure. Marked attrs
            # read as MISSING here (their checks skip); the first
            # marked attr in attempt order yields after all clean
            # checks pass.
            bits_marked = delivery_unproved(attrs, CKA_MODULUS_BITS)
            mod_marked = delivery_unproved(attrs, CKA_MODULUS)
            exp_marked = delivery_unproved(attrs, CKA_PUBLIC_EXPONENT)
            # DSA-style retained evidence: every clean check below runs
            # with these attrs skipped, so each failure carries the
            # skipped marks in its detail (absent entirely when nothing
            # was skipped, keeping clean-path records byte-identical).
            skipped_unproved = [
                {"name": name, "id": int(attr_id)}
                for attr_id, name, marked in (
                    (CKA_MODULUS_BITS, "CKA_MODULUS_BITS", bits_marked),
                    (CKA_MODULUS, "CKA_MODULUS", mod_marked),
                    (CKA_PUBLIC_EXPONENT, "CKA_PUBLIC_EXPONENT", exp_marked),
                )
                if marked
            ]
            skipped_detail: dict[str, Any] = (
                {"unproved_attributes": skipped_unproved} if skipped_unproved else {}
            )

            if bits_marked:
                actual_bits = MISSING_ATTRIBUTE
            else:
                actual_bits = _require_rsa_keygen_attribute(
                    attrs,
                    CKA_MODULUS_BITS,
                    vec_id,
                    "CKA_MODULUS_BITS",
                    skipped_detail=skipped_detail,
                )
            if actual_bits is not MISSING_ATTRIBUTE:
                if isinstance(actual_bits, bool) or not isinstance(actual_bits, int):
                    fail_as(
                        "wrong_result",
                        kind="metadata",
                        label=f"{vec_id}:CKA_MODULUS_BITS",
                        operation="C_GetAttributeValue",
                        mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                        expected="int",
                        actual=type(actual_bits).__name__,
                        summary=f"{vec_id}: CKA_MODULUS_BITS has malformed readback",
                        detail=skipped_detail or None,
                    )
                if actual_bits != modulo:
                    fail_as(
                        "wrong_result",
                        kind="metadata",
                        label=f"{vec_id}:CKA_MODULUS_BITS",
                        operation="C_GetAttributeValue",
                        mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                        expected=f"{modulo} bits",
                        actual=f"{actual_bits} bits",
                        summary=(
                            f"{vec_id}: Modulus size mismatch: expected {modulo}, got {actual_bits}"
                        ),
                        detail=skipped_detail or None,
                    )

            if mod_marked:
                modulus = MISSING_ATTRIBUTE
            else:
                modulus = _require_rsa_keygen_attribute(
                    attrs, CKA_MODULUS, vec_id, "CKA_MODULUS", skipped_detail=skipped_detail
                )
            if modulus is not MISSING_ATTRIBUTE and (not isinstance(modulus, bytes) or not modulus):
                fail_as(
                    "wrong_result",
                    kind="metadata",
                    label=f"{vec_id}:CKA_MODULUS",
                    operation="C_GetAttributeValue",
                    mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                    expected="non-empty bytes",
                    actual=type(modulus).__name__,
                    summary=f"{vec_id}: CKA_MODULUS has malformed readback",
                    detail=skipped_detail or None,
                )

            if exp_marked:
                exp_val = MISSING_ATTRIBUTE
            else:
                exp_val = _require_rsa_keygen_attribute(
                    attrs,
                    CKA_PUBLIC_EXPONENT,
                    vec_id,
                    "CKA_PUBLIC_EXPONENT",
                    skipped_detail=skipped_detail,
                )
            if exp_val is not MISSING_ATTRIBUTE:
                if isinstance(exp_val, bytes) and exp_val:
                    actual_exp = int.from_bytes(exp_val, "big")
                elif isinstance(exp_val, int) and not isinstance(exp_val, bool):
                    actual_exp = exp_val
                else:
                    fail_as(
                        "wrong_result",
                        kind="metadata",
                        label=f"{vec_id}:CKA_PUBLIC_EXPONENT",
                        operation="C_GetAttributeValue",
                        mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                        expected="non-empty bytes or int",
                        actual=type(exp_val).__name__,
                        summary=f"{vec_id}: CKA_PUBLIC_EXPONENT has malformed readback",
                        detail=skipped_detail or None,
                    )

                # Public exponent should be odd and > 2 (FIPS 186-4/5 requirement).
                if actual_exp % 2 != 1:
                    fail_as(
                        "wrong_result",
                        kind="metadata",
                        label=f"{vec_id}:CKA_PUBLIC_EXPONENT",
                        operation="C_GetAttributeValue",
                        mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                        expected="odd integer",
                        actual=f"exponent {actual_exp}",
                        summary=f"{vec_id}: Public exponent must be odd",
                        detail=skipped_detail or None,
                    )
                if actual_exp <= 2:
                    fail_as(
                        "wrong_result",
                        kind="metadata",
                        label=f"{vec_id}:CKA_PUBLIC_EXPONENT",
                        operation="C_GetAttributeValue",
                        mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                        expected="> 2",
                        actual=f"exponent {actual_exp}",
                        summary=f"{vec_id}: Public exponent must be > 2",
                        detail=skipped_detail or None,
                    )
                if actual_exp >= (1 << 256):
                    fail_as(
                        "wrong_result",
                        kind="metadata",
                        label=f"{vec_id}:CKA_PUBLIC_EXPONENT",
                        operation="C_GetAttributeValue",
                        mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                        expected="< 2**256",
                        actual=f"exponent {actual_exp}",
                        summary=f"{vec_id}: Public exponent unreasonably large",
                        detail=skipped_detail or None,
                    )

            # All clean checks passed: scan ALL THREE attributes for
            # leaks BEFORE any yield (C3, the DSA R4-1 scan pattern) --
            # a refusal-with-data on a LATER marked attribute is a
            # proved self-contradiction that must fail leak-first,
            # never yield on an earlier mark. Then yield on the first
            # marked attr in attempt order (each _require call below
            # yields, since its attr is marked -- the omission path is
            # unreachable here).
            for leak_id, leak_name in (
                (CKA_MODULUS_BITS, "CKA_MODULUS_BITS"),
                (CKA_MODULUS, "CKA_MODULUS"),
                (CKA_PUBLIC_EXPONENT, "CKA_PUBLIC_EXPONENT"),
            ):
                _fail_rsa_keygen_leak(attrs, leak_id, vec_id, leak_name)
            if bits_marked:
                _require_rsa_keygen_attribute(attrs, CKA_MODULUS_BITS, vec_id, "CKA_MODULUS_BITS")
            elif mod_marked:
                _require_rsa_keygen_attribute(attrs, CKA_MODULUS, vec_id, "CKA_MODULUS")
            elif exp_marked:
                _require_rsa_keygen_attribute(
                    attrs, CKA_PUBLIC_EXPONENT, vec_id, "CKA_PUBLIC_EXPONENT"
                )

        except AssertionError as exc:
            if is_known_error(exc, _RSA_KEYGEN_CAPABILITY_CKRS):
                classify(
                    "not_operational",
                    kind="crypto",
                    label="CKM_RSA_PKCS_KEY_PAIR_GEN:key-attributes",
                    summary=f"Advertised RSA {modulo}-bit keygen/attribute flow rejected: {exc}",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            if is_known_error(exc, {CKR_MECHANISM_INVALID, CKR_FUNCTION_NOT_SUPPORTED}):
                classify(
                    "not_operational",
                    kind="crypto",
                    label="CKM_RSA_PKCS_KEY_PAIR_GEN:keygen",
                    summary=f"CKM_RSA_PKCS_KEY_PAIR_GEN advertised but keygen failed: {exc}",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            raise
        finally:
            destroy_quietly(rs.raw, rs.sh, pub_key)
            destroy_quietly(rs.raw, rs.sh, priv_key)


class TestRsaKeyGenBySize:
    """RSA key generation tests organized by modulus size."""

    @pytest.mark.parametrize("bits", [2048, 3072, 4096], ids=["2048", "3072", "4096"])
    def test_rsa_keygen_by_size(self, p11_module_session: Any, bits: int) -> None:
        """Test RSA key generation for specific modulus sizes."""
        rs = p11_module_session

        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not supported by module")
        if not rs.has_mechanism("SHA256_RSA_PKCS"):
            pytest.skip("CKM_SHA256_RSA_PKCS not supported by module")

        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_RSA_PKCS_KEY_PAIR_GEN)
        min_key_size = info.get("min_key_size", 0)
        max_key_size = info.get("max_key_size", 0)
        if bits < min_key_size or bits > max_key_size:
            pytest.skip(
                f"RSA {bits}-bit not supported (mechanism limits: {min_key_size}-{max_key_size})"
            )

        pub_key = priv_key = 0
        try:
            pub_key, priv_key = gen_rsa_keypair(
                rs.raw,
                rs.sh,
                bits=bits,
                exact=True,
                public_attrs={CKA_VERIFY: True},
                private_attrs={CKA_SIGN: True},
            )

            # Verify key works
            test_msg = f"RSA {bits}-bit test".encode()
            sig = sign_single(rs.raw, rs.sh, priv_key, CKM_SHA256_RSA_PKCS, test_msg)
            require_verified(
                verify_single(rs.raw, rs.sh, pub_key, CKM_SHA256_RSA_PKCS, test_msg, sig),
                mechanism=CKM_SHA256_RSA_PKCS,
                label=f"RSA {bits}-bit",
            )
            _require_signature_of_the_key(
                rs, pub_key, test_msg, sig, f"RSA {bits}-bit generated key"
            )

        except AssertionError as exc:
            if is_known_error(exc, _RSA_KEYGEN_CAPABILITY_CKRS):
                classify(
                    "not_operational",
                    kind="crypto",
                    label="CKM_RSA_PKCS_KEY_PAIR_GEN:keygen",
                    summary=f"Advertised RSA {bits}-bit keygen/sign flow rejected: {exc}",
                )
            if is_known_error(exc, {CKR_MECHANISM_INVALID, CKR_FUNCTION_NOT_SUPPORTED}):
                classify(
                    "not_operational",
                    kind="crypto",
                    label="CKM_RSA_PKCS_KEY_PAIR_GEN:keygen",
                    summary=f"CKM_RSA_PKCS_KEY_PAIR_GEN advertised but keygen failed: {exc}",
                )
            raise
        finally:
            destroy_quietly(rs.raw, rs.sh, pub_key)
            destroy_quietly(rs.raw, rs.sh, priv_key)
