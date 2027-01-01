"""Wycheproof ECDH key agreement vectors.

Exercises raw-point, ASN.1, PEM, and WebCrypto encodings across the
curve families that can be fed into the existing PKCS#11 derive path.
"""

from __future__ import annotations

from binascii import Error as BinasciiError
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import classify, set_params
from pkcs11_check.fixtures import discovery_epoch_for
from pkcs11_check.raw.pack import mech_ecdh
from pkcs11_check.raw.recipes import (
    derive_key,
    destroy_quietly,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKD_NULL,
    CKK_EC,
    CKK_GENERIC_SECRET,
    CKM_ECDH1_DERIVE,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DEVICE_ERROR,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_PUBLIC_KEY_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._announced_sizes import outside
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._operability import not_operational_reason
from pkcs11_check.testcases._provisioning import provision_ec_private_key
from pkcs11_check.testcases.conftest import (
    assert_correct,
    is_known_error,
    is_known_refusal,
    reject_or_classify,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.wycheproof._key_decoders import (
    decode_ec_private_scalar,
    decode_ec_public_point,
    ec_key_bits,
    ec_params_for_curve,
    ecdh_cofactor1_shared_x,
)
from pkcs11_check.testcases.wycheproof._origin import identified_rows

pytestmark = pytest.mark.wycheproof
REQUIRED_MECHANISMS = ["ECDH1_DERIVE"]

from pkcs11_check.testcases.data import WYCHEPROOF_DIR, load_json_cached  # noqa: E402

# Module-level cache of curves that failed C_CreateObject with a domain/curve error.
# Avoids thousands of redundant probe calls when a module does not support a curve.
# Entries are scoped by the session's discovery epoch (module instance,
# generation, slot): a verdict from one context must never skip a probe in
# another, e.g. after the module was reinitialized.
_UNSUPPORTED_CURVES: set[tuple[Any, str]] = set()


def _curve_scope(rs: Any) -> Any:
    """Discovery epoch for *rs*, also for a bare fake that has none itself."""
    epoch = getattr(rs, "discovery_epoch", None)
    if epoch is not None:
        return epoch
    return discovery_epoch_for(getattr(rs, "raw", None), getattr(rs, "slot_id", 0))


_CURVE_UNSUPPORTED_CKRS = (
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
)

_EC_PRIVATE_IMPORT_UNSUPPORTED_CKRS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_DEVICE_ERROR,
    CKR_KEY_SIZE_RANGE,
)

_ECDH_RUNTIME_REJECT_CKRS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)

# The peer point is carried in CK_ECDH1_DERIVE_PARAMS. PKCS#11 names a code of its own for a bad
# one, "in preference to CKR_MECHANISM_PARAM_INVALID". Keep the negative expectation spec-narrow.
_ECDH_NEGATIVE_REJECT_CKRS = (CKR_PUBLIC_KEY_INVALID, CKR_MECHANISM_PARAM_INVALID)

_ECDH_DECODE_ERRORS = (
    BinasciiError,
    KeyError,
    TypeError,
    ValueError,
)

_ECDH_FILES = [
    ("ecdh_brainpoolP224r1_test.json", "brainpoolP224r1", "asn"),
    ("ecdh_brainpoolP256r1_test.json", "brainpoolP256r1", "asn"),
    ("ecdh_brainpoolP320r1_test.json", "brainpoolP320r1", "asn"),
    ("ecdh_brainpoolP384r1_test.json", "brainpoolP384r1", "asn"),
    ("ecdh_brainpoolP512r1_test.json", "brainpoolP512r1", "asn"),
    ("ecdh_secp224r1_ecpoint_test.json", "secp224r1", "ecpoint"),
    ("ecdh_secp224r1_pem_test.json", "secp224r1", "pem"),
    ("ecdh_secp224r1_test.json", "secp224r1", "asn"),
    ("ecdh_secp256k1_test.json", "secp256k1", "asn"),
    ("ecdh_secp256k1_webcrypto_test.json", "P-256K", "webcrypto"),
    ("ecdh_secp256r1_ecpoint_test.json", "secp256r1", "ecpoint"),
    ("ecdh_secp256r1_pem_test.json", "secp256r1", "pem"),
    ("ecdh_secp256r1_test.json", "secp256r1", "asn"),
    ("ecdh_secp256r1_webcrypto_test.json", "P-256", "webcrypto"),
    ("ecdh_secp384r1_ecpoint_test.json", "secp384r1", "ecpoint"),
    ("ecdh_secp384r1_pem_test.json", "secp384r1", "pem"),
    ("ecdh_secp384r1_test.json", "secp384r1", "asn"),
    ("ecdh_secp384r1_webcrypto_test.json", "P-384", "webcrypto"),
    ("ecdh_secp521r1_ecpoint_test.json", "secp521r1", "ecpoint"),
    ("ecdh_secp521r1_pem_test.json", "secp521r1", "pem"),
    ("ecdh_secp521r1_test.json", "secp521r1", "asn"),
    ("ecdh_secp521r1_webcrypto_test.json", "P-521", "webcrypto"),
    ("ecdh_sect283k1_test.json", "sect283k1", "asn"),
    ("ecdh_sect283r1_test.json", "sect283r1", "asn"),
    ("ecdh_sect409k1_test.json", "sect409k1", "asn"),
    ("ecdh_sect409r1_test.json", "sect409r1", "asn"),
    ("ecdh_sect571k1_test.json", "sect571k1", "asn"),
    ("ecdh_sect571r1_test.json", "sect571r1", "asn"),
]


# Flags for vectors that test ASN.1/PEM container parsing, not the
# cryptographic operation. These are not testable through PKCS#11
# because C_CreateObject takes pre-extracted EC points and scalars,
# not SubjectPublicKeyInfo containers.
_UNTESTABLE_FLAGS = {"InvalidAsn", "InvalidPem"}


def _pkcs11_ecdh_fingerprint(test: dict[str, Any]) -> tuple[bytes, bytes, bytes, bytes, str] | None:
    """Return the PKCS#11-visible ECDH operation inputs for duplicate detection."""
    try:
        return (
            ec_params_for_curve(test["_curve"]),
            decode_ec_public_point(test["public"], test["_encoding"], test["_curve"]),
            decode_ec_private_scalar(test["private"], test["_encoding"], test["_curve"]),
            bytes.fromhex(test["shared"]),
            str(test["result"]),
        )
    except (KeyError, TypeError, ValueError, OverflowError):
        return None


def _load_ecdh_vectors() -> list[tuple[str, dict[str, Any]]]:
    """Load ECDH vectors across multiple input encodings."""
    vectors = []
    seen_pkcs11_inputs: dict[tuple[bytes, bytes, bytes, bytes, str], str] = {}
    for filename, curve, encoding_name in _ECDH_FILES:
        path = WYCHEPROOF_DIR / filename
        if not path.exists():
            continue
        data = load_json_cached(path)
        for group in data["testGroups"]:
            for test in identified_rows(path, group["tests"]):
                if _UNTESTABLE_FLAGS & set(test.get("flags", [])):
                    continue
                test["_group"] = {k: v for k, v in group.items() if k != "tests"}
                test["_curve"] = curve
                test["_encoding"] = encoding_name
                test["_file"] = filename
                vec_id = f"{filename}:tc{test['tcId']}-{test['result']}"
                fingerprint = _pkcs11_ecdh_fingerprint(test)
                if fingerprint is not None:
                    duplicate_of = seen_pkcs11_inputs.setdefault(fingerprint, vec_id)
                    if duplicate_of != vec_id:
                        test["_pkcs11_duplicate_of"] = duplicate_of
                vectors.append((vec_id, test))
    return vectors


_ALL_ECDH_VECTORS = _load_ecdh_vectors()


def _xfail_if_ecdh_runtime_reject(exc: AssertionError, label: str) -> NoReturn:
    """Classify advertised ECDH derive rejects as non-clean findings."""
    xfail_if_known_ckr(
        exc,
        _ECDH_RUNTIME_REJECT_CKRS,
        f"{label}: advertised ECDH derive is not operational",
    )
    raise exc


def _point_on_base_curve(point: bytes, curve_name: str) -> bool | None:
    """Whether ``point`` is a valid point on ``curve_name``.

    PKCS#11 CKM_ECDH1_DERIVE receives only the raw peer-point bytes plus the
    base key's curve -- it never sees the X.509 curve encoding. So a Wycheproof
    "invalid" vector whose invalidity is at the encoding layer
    (UnnamedCurve / ModifiedPrime / ModifiedGroup / WrongCurve where the point
    still lands on the base curve) is NOT an invalid-curve attack against the
    PKCS#11 path: the module derived correctly on an on-curve point. The genuine
    invalid-curve attack is only when the point is OFF the base curve.

    Returns True (on curve), False (off curve / unparseable -> a finding), or
    None when ``cryptography`` cannot represent the curve (cannot determine;
    the caller keeps the conservative finding). Uses cryptography's
    ``from_encoded_point``, which validates curve membership and never accepts
    an off-curve point -- so a real off-curve derive is never masked.
    """
    from cryptography.hazmat.primitives.asymmetric import ec

    curve_cls = getattr(ec, curve_name.upper(), None)
    if curve_cls is None or not isinstance(curve_cls, type):
        return None
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(curve_cls(), point)
        return True
    except (ValueError, TypeError):
        return False


def _private_scalar(vec: dict[str, Any], encoding: str, curve: str) -> bytes:
    """The private value, for a vector about a bad point with all its zeros in front.

    A module that refuses a short value never looks at the point. The valid vectors show that.
    """
    scalar = decode_ec_private_scalar(vec["private"], encoding, curve)
    full = (ec_key_bits(curve) + 7) // 8 if vec["result"] == "invalid" else 0
    return scalar.rjust(full, b"\0")


@pytest.mark.parametrize("vec_id,vec", _ALL_ECDH_VECTORS, ids=[v[0] for v in _ALL_ECDH_VECTORS])
def test_ecdh(p11_module_session: Any, p11_config: Any, vec_id: str, vec: dict[str, Any]) -> None:
    """ECDH key agreement from Wycheproof ecpoint vectors."""
    rs = p11_module_session
    if not rs.has_mechanism("ECDH1_DERIVE"):
        pytest.skip("ECDH1_DERIVE not supported")

    if duplicate_of := vec.get("_pkcs11_duplicate_of"):
        pytest.skip(f"Duplicate PKCS#11 ECDH operation input; representative: {duplicate_of}")

    curve = vec["_curve"]
    set_params({"curve": curve})
    encoding_name = vec["_encoding"]
    try:
        oid = ec_params_for_curve(curve)
    except _ECDH_DECODE_ERRORS:
        pytest.skip(f"No EC params mapping for curve {curve}")

    epoch = _curve_scope(rs)
    if (epoch, curve) in _UNSUPPORTED_CURVES:
        pytest.skip(f"Curve {curve} not supported (cached)")

    try:
        public_point = decode_ec_public_point(vec["public"], encoding_name, curve)
        private_scalar = _private_scalar(vec, encoding_name, curve)
    except _ECDH_DECODE_ERRORS as exc:
        pytest.skip(f"Cannot decode {encoding_name} ECDH vector: {type(exc).__name__}")
    shared_expected = bytes.fromhex(vec["shared"])
    result = vec["result"]

    label = vec_id
    if result == "invalid" and shared_expected:
        # Parameter-level invalidity (WrongCurve / UnnamedCurve with WrongOrder
        # or ModifiedPrime) lives in the vector's ASN.1 curve parameters.
        # CK_ECDH1_DERIVE_PARAMS carries only the raw public point -- the curve
        # comes from the private key -- so when that point is ON the private
        # key's (cofactor-1) curve, the module sees a fully valid derive and
        # deriving is correct, not an accepted invalid point. Reduce to a
        # positive check against the vector's shared secret: a module that
        # honored the attacker-declared parameters yields a different
        # x-coordinate and still fails the comparison below.
        if ecdh_cofactor1_shared_x(curve, public_point, private_scalar) == shared_expected:
            result = "valid"
            label = f"{vec_id} (reduced: invalidity not representable in CK_ECDH1_DERIVE_PARAMS)"

    key_bits = ec_key_bits(curve)

    # Import EC private key
    try:
        priv_key = provision_ec_private_key(
            rs,
            p11_config,
            ec_params=oid,
            value=private_scalar,
            key_type=CKK_EC,
            attrs={CKA_DERIVE: True},
            label="wycheproof ECDH KAT",
        )
    except AssertionError as exc:
        if is_known_error(exc, _CURVE_UNSUPPORTED_CKRS):
            _UNSUPPORTED_CURVES.difference_update(
                {entry for entry in _UNSUPPORTED_CURVES if entry[0] != epoch}
            )
            _UNSUPPORTED_CURVES.add((epoch, curve))
            pytest.skip(f"Cannot import EC private key for ECDH: {exc}")
        if isinstance(exc, CkrAssertionError) and is_known_refusal(
            exc, _EC_PRIVATE_IMPORT_UNSUPPORTED_CKRS
        ):
            # ECDH1_DERIVE is advertised (gate passed above) and some modules
            # operationally derive named-curve ECDH -- the canonical private-key
            # import of a VALID vector is the only gap. "Advertised but not
            # operational" -> xfail, not skip. The CKR_CURVE_NOT_SUPPORTED/DOMAIN
            # branch above keeps the genuine-absence skip; every result class uses this same
            # capability disposition.
            classify(
                "not_operational",
                label="ECDH:EC-private-import",
                summary=not_operational_reason("ECDH:EC-private-import", ckr_name(exc.rv)),
            )
        raise

    # Derive shared secret
    # ECDH1_DERIVE params: (kdf, shared_data, public_data)
    # KDF.NULL means raw ECDH (no KDF applied to output)
    ecdh_param = mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=public_point)
    derived_key = None
    try:
        try:
            derived_key = derive_key(
                rs.raw,
                rs.sh,
                priv_key,
                CKM_ECDH1_DERIVE,
                attrs={
                    CKA_CLASS: CKO_SECRET_KEY,
                    CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                    CKA_VALUE_LEN: key_bits // 8,
                    CKA_SENSITIVE: False,
                    CKA_EXTRACTABLE: True,
                    CKA_TOKEN: False,
                },
                mech_param=ecdh_param,
            )
        except AssertionError as exc:
            if result == "valid" or outside(rs, exc, "ECDH1_DERIVE"):
                _xfail_if_ecdh_runtime_reject(exc, label)  # not about the peer point
            if isinstance(exc, CkrAssertionError):
                reject_or_classify(exc, _ECDH_NEGATIVE_REJECT_CKRS, label=f"ECDH:{vec_id}")
                return
            raise

        # Extract the derived key value
        attrs = read_attributes(rs.raw, rs.sh, derived_key, [CKA_VALUE])
        shared = attr_or_record(
            attrs,
            CKA_VALUE,
            label=f"ECDH:{vec_id}",
            reason="not_operational",
            kind="metadata",
            inherit_mechanism=False,
        )
        if result in ("valid", "acceptable"):
            if shared is MISSING_ATTRIBUTE:
                return
            assert isinstance(shared, bytes)
            assert_correct(
                actual=shared,
                expected=shared_expected,
                label=f"ECDH:C_DeriveKey KAT {vec_id}",
                operation="C_DeriveKey",
                mechanism="CKM_ECDH1_DERIVE",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        elif result == "invalid":
            # Only an OFF-base-curve derive is the genuine invalid-curve attack.
            # If the peer point is on the base curve, the vector's invalidity is
            # at the X.509 encoding layer the raw PKCS#11 ECDH path never sees,
            # so a correct derive is not a finding (every careful provider does
            # this for those vectors). This determination needs only that
            # C_DeriveKey produced an object -- it does not depend on the
            # CKA_VALUE readback above, so it still runs when that readback
            # was unavailable.
            if _point_on_base_curve(public_point, curve) is True:
                return
            classify(
                "accepted_invalid",
                kind="crypto",
                label="ECDH",
                summary=(
                    f"ECDH derived a secret for {vec_id} from a peer point that is not on the "
                    f"base curve {curve} (invalid-curve attack: module skipped point validation)"
                ),
            )
    finally:
        if derived_key is not None:
            destroy_quietly(rs.raw, rs.sh, derived_key)
        destroy_quietly(rs.raw, rs.sh, priv_key)
