"""A refused key size that the token never offered.

C_GetMechanismInfo gives the smallest and the largest key of a mechanism. A token that says
"RSA from 2048 to 2048 bits" and refuses a key of 3072 bits keeps its word, so a test that needs
such a key does not apply. The call is always made: only a refusal is compared with the range,
which is wrong in some modules. A size within the range stays offered, whatever the token says.

The same goes for a type of key: if a token lists no mechanism that uses DSA keys and refuses to
import one, nothing that it offers is missing.

Of a curve a token can announce the size and the kind of its field, but not the curve itself. So
a refused one is a skip as well, and `test_code_for_a_refused_curve` judges the code for each.
"""

from __future__ import annotations

from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import classify
from pkcs11_check.fixtures import discovery_epoch_for
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.ec import WEIERSTRASS_CURVES, encode_named_curve_parameters
from pkcs11_check.raw.metadata_std import KEY_TYPE_NAMES
from pkcs11_check.raw.recipes import destroy_quietly, gen_ec_keypair
from pkcs11_check.raw.rv import CkrAssertionError, ObjectCall, SizeAsked, ckr_name, ever_accepted
from pkcs11_check.raw.types_std import (
    CKF_EC_F_2M,
    CKF_EC_F_P,
    CKK_AES,
    CKK_DES2,
    CKK_DH,
    CKK_DSA,
    CKK_EC,
    CKK_EC_EDWARDS,
    CKK_EC_MONTGOMERY,
    CKK_GENERIC_SECRET,
    CKK_RSA,
    CKK_X9_42_DH,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDSA,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_SIZE_RANGE,
    CKR_WRAPPING_KEY_SIZE_RANGE,
)
from pkcs11_check.testcases._capability import cached_info
from pkcs11_check.testcases._import_negotiation import refuses_import
from pkcs11_check.testcases._key_size_limits import uses_key_sizes
from pkcs11_check.testcases._side_question import note_fault
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY, get_config

#: The calls that have the size in a template, or the curve that stands for it.
_FROM_TEMPLATE = frozenset({"C_CreateObject", "C_GenerateKey", "C_GenerateKeyPair"})
#: The codes that name a curve. 6.3 wants the first one for a curve that the token does not have,
#: 5.1.6 has the second one for "invalid or unsupported domain parameters".
CURVE_REFUSALS = frozenset({CKR_CURVE_NOT_SUPPORTED, CKR_DOMAIN_PARAMS_INVALID})
_ABOUT_A_TEMPLATE = CURVE_REFUSALS | frozenset(
    {CKR_KEY_SIZE_RANGE, CKR_ATTRIBUTE_VALUE_INVALID, CKR_TEMPLATE_INCONSISTENT}
)
_ABOUT_A_KEY = frozenset(
    {CKR_KEY_SIZE_RANGE, CKR_WRAPPING_KEY_SIZE_RANGE, CKR_UNWRAPPING_KEY_SIZE_RANGE}
)
#: The standard counts these keys in bits. For the others it says bytes, but some modules give
#: bits, so a size is only outside if it is so in both. A key of an HMAC has any size, so there
#: both units could fit: "the supported range of CKM_SHA256_HMAC key sizes, in bytes" (6.22.6).
_IN_BITS = frozenset(int(each) for each in (CKK_RSA, CKK_EC, CKK_DSA, CKK_DH, CKK_X9_42_DH))
#: The sizes are 255 and 448 bits. Some modules count the bytes of the encoded point instead.
_IN_BITS_OF_A_POINT = frozenset({int(CKK_EC_EDWARDS), int(CKK_EC_MONTGOMERY)})
#: Mechanisms for other keys take these as well, so no list of mechanisms rules them out.
_FOR_OTHER_TYPES_TOO = frozenset({int(CKK_GENERIC_SECRET), int(CKK_DES2)})

#: What a test over several vectors says of one with a key that the token does not offer.
NOT_ANNOUNCED = "key size not announced by the token"

#: Whether a token makes keys on a curve, by discovery epoch and curve.
_MAKES_KEYS_ON: dict[tuple[Any, str], bool] = {}


def reset_announced_curves() -> None:
    """Test hook: forget on which curves the module makes keys."""
    _MAKES_KEYS_ON.clear()


def may_be_about_the_size(asked: SizeAsked, rv: int) -> bool:
    """Whether a module can say with ``rv`` that it does not take a key of this size."""
    if asked.curve is not None and rv in CURVE_REFUSALS | {CKR_FUNCTION_FAILED}:
        return True
    return rv in (_ABOUT_A_TEMPLATE if asked.function in _FROM_TEMPLATE else _ABOUT_A_KEY)


def never_offered(rs: Any, asked: SizeAsked, named: str | None = None) -> str | None:
    """Why a test with a key of the size ``asked`` does not apply, or None if it may.

    An import says nothing of a mechanism. Then it is the one that the test names, or else each
    that the token lists for such a key.
    """
    if asked.bits is None:
        return None
    ranges: list[str] = []
    try:
        for mechanism in _mechanisms(rs, asked, named):
            info = cached_info(rs, mechanism)
            low, high = int(info["min_key_size"]), int(info["max_key_size"])
            if asked.curve is not None and _has_prime_fields_only(rs, info, asked.curve):
                ranges.append(f"{ckm_name(mechanism)}: CKF_EC_F_2M is not set")
                continue
            if low == high == 0 or not uses_key_sizes(mechanism, high):
                continue  # it says nothing
            if not 0 < high >= low or _has(low, high, asked.bits, mechanism):
                return None
            ranges.append(f"{ckm_name(mechanism)}: {low} to {high}{_unit(mechanism)}")
    except (AttributeError, CkrAssertionError, NotImplementedError) as exc:
        note_fault(getattr(exc, "rv", None), "C_GetMechanismInfo", "which key sizes it offers")
        return None  # the token does not tell its sizes
    if not ranges:
        return None
    of_size = f"{asked.bits} bits" if asked.curve is None else f"{asked.bits} bits ({asked.curve})"
    return (
        f"{asked.function}: the token announces no key of {of_size} "
        f"({', '.join(ranges[:3])}{', ...' if len(ranges) > 3 else ''})"
    )


def why_never_offered(rs: Any, rv: int, asked: SizeAsked, named: str | None = None) -> str | None:
    """Why a test that needs the key ``asked``, refused with ``rv``, does not apply, or None."""
    if refuses_import(rv) and rv != CKR_FUNCTION_NOT_SUPPORTED:
        if (other_type := _type_never_offered(rs, asked)) is not None:
            return other_type
    if not may_be_about_the_size(asked, rv):
        return None
    return never_offered(rs, asked, named) or _curve_not_taken(rs, rv, asked)


def _curve_not_taken(rs: Any, rv: int, asked: SizeAsked) -> str | None:
    """The reason if a token refused a new key for its curve, which it could not announce."""
    curve = asked.curve
    if curve is None or curve not in WEIERSTRASS_CURVES:
        return None
    if asked.function not in _FROM_TEMPLATE or rv not in _ABOUT_A_TEMPLATE:
        return None  # it has the key, or gives no reason
    if any(isinstance(each, ObjectCall) and each.parameters == curve for each in ever_accepted):
        return None
    if asked.mechanism is None and _makes_keys_on(rs, curve):
        return None
    return f"{asked.function}: the token does not take the curve {curve} ({ckr_name(rv)})"


def _makes_keys_on(rs: Any, curve: str) -> bool:
    """Whether the token has the curve, so that it refused an import for another reason."""
    known = (discovery_epoch_for(rs.raw, int(rs.slot_id)), curve)
    if known not in _MAKES_KEYS_ON:
        try:
            pair = gen_ec_keypair(rs.raw, rs.sh, encode_named_curve_parameters(curve))
        except (AttributeError, CkrAssertionError, NotImplementedError) as exc:
            code = getattr(exc, "rv", None)
            note_fault(code, "C_GenerateKeyPair", f"whether it has the curve {curve}")
            _MAKES_KEYS_ON[known] = False
        else:
            for key in pair:
                destroy_quietly(rs.raw, rs.sh, key)
            _MAKES_KEYS_ON[known] = True
    return _MAKES_KEYS_ON[known]


def _has_prime_fields_only(rs: Any, info: dict[str, int], curve: str) -> bool:
    """Whether ``curve`` has a binary field, and the token sets CKF_EC_F_P without CKF_EC_F_2M.

    It "must set either or both of these flags for each EC mechanism" (6.3). For one that has
    neither, key generation and ECDSA tell.
    """
    both = CKF_EC_F_P | CKF_EC_F_2M
    if not curve.startswith("sect"):
        return False
    flags = info["flags"] & both
    for other in (CKM_EC_KEY_PAIR_GEN, CKM_ECDSA):
        if not flags and rs.advertised_mechanism_id(other) is not None:
            flags = cached_info(rs, other)["flags"] & both
    return flags == CKF_EC_F_P


def _type_never_offered(rs: Any, asked: SizeAsked) -> str | None:
    """The reason if the token lists no mechanism for the type of an imported key."""
    key_type = asked.key_type
    if asked.mechanism is not None or key_type is None or key_type in _FOR_OTHER_TYPES_TOO:
        return None
    if all(_type_of(mechanism) != key_type for mechanism in MECHANISM_REGISTRY):
        return None  # nothing is known about this type
    try:
        listed = [
            each for each in MECHANISM_REGISTRY if rs.advertised_mechanism_id(each) is not None
        ]
    except (AttributeError, AssertionError):
        return None  # the token does not tell its mechanisms
    if any(_type_of(each) == key_type for each in listed):
        return None
    if key_type == CKK_AES and any("_AES_" in ckm_name(each) for each in listed):
        return None  # it wraps with AES, for a key of another type
    name = KEY_TYPE_NAMES[key_type]
    return f"{asked.function}: the token lists no mechanism for {name}"


def skip_if_never_offered(rs: Any, rv: int, asked: SizeAsked) -> None:
    """Skip if the token never offered the key that it refused with ``rv``."""
    if text := why_never_offered(rs, rv, asked):
        pytest.skip(text)


def outside(rs: Any, exc: BaseException, named: str | None = None) -> str | None:
    """`never_offered` for the refusal ``exc``, for a test that goes on with other sizes."""
    if not isinstance(exc, CkrAssertionError) or exc.key_size is None:
        return None
    if not may_be_about_the_size(exc.key_size, exc.rv):
        return None
    text = never_offered(rs, exc.key_size, named)
    return None if text is None or exc.accepted_before else text


def classify_refused_before(refused: CkrAssertionError, summary: str) -> NoReturn:
    """Give a vector the verdict of an earlier one whose key the module refused with ``refused``.

    The refusal is handled once more, so the record knows the size and the code it was about.
    """
    try:
        raise refused.with_traceback(None)
    except CkrAssertionError:
        classify("not_operational", summary=summary)
        raise


def _type_of(mechanism: int) -> int | None:
    config = get_config(mechanism)
    return None if config is None or config.key_type is None else int(config.key_type)


def _mechanisms(rs: Any, asked: SizeAsked, named: str | None) -> list[int]:
    if asked.mechanism is not None:
        return [asked.mechanism]
    listed = [
        mechanism
        for mechanism in MECHANISM_REGISTRY
        if asked.key_type is not None
        and _type_of(mechanism) == asked.key_type
        and rs.advertised_mechanism_id(mechanism) is not None
    ]
    of_the_test = [each for each in listed if named and ckm_name(each) == ckm_name_of(named)]
    return of_the_test or listed


def ckm_name_of(name: str) -> str:
    return name if name.startswith("CKM_") else f"CKM_{name}"


def _unit(mechanism: int) -> str:
    return " bytes" if "_HMAC" in ckm_name(mechanism) else ""


def _has(low: int, high: int, bits: int, mechanism: int) -> bool:
    key_type = _type_of(mechanism)
    if key_type in _IN_BITS_OF_A_POINT:
        return any(low <= size <= high for size in (bits, bits // 8 * 8 + 8))
    units = (8,) if _unit(mechanism) else (1,) if key_type in _IN_BITS else (1, 8)
    return any(low * unit <= bits <= high * unit for unit in units)
