"""Shared fixtures and helpers for pkcs11-check PKCS#11 test cases.

Note: Static skips such as missing-module and destructive gating are handled in
plugin.py collection hooks. Dynamic version/mechanism skips are handled from the
collection-safe capability manifest before test setup.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, nullcontext
from typing import TYPE_CHECKING, Any, NoReturn

import pytest

if TYPE_CHECKING:
    from pkcs11_check.raw.recipes import RSAUsage
    from pkcs11_check.testcases._key_pairs import KeyUse

from pkcs11_check import classification as _classification
from pkcs11_check._plugin_state import Running
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.missing_functions import tag
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.recipes import destroy_quietly, observe_keys
from pkcs11_check.raw.rv import (
    ANY_OBJECT,
    Asked,
    CkrAssertionError,
    ObjectCall,
    ckr_name,
    ever_accepted,
    expect_rv,
    gives_no_reason,
    is_standard_ckr,
    is_undefined_ckr,
    is_vendor_defined_ckr,
    refusal_name,
    was_accepted,
)
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKK_EC,
    CKK_RSA,
    CKM,
    CKM_EC_EDWARDS_KEY_PAIR_GEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_ACTION_PROHIBITED,
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_REMOVED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_SESSION_READ_ONLY,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TOKEN_NOT_PRESENT,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)
from pkcs11_check.testcases import _parameter_sets
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE as _MISSING_ATTRIBUTE,
)
from pkcs11_check.testcases._attribute_values import attr_or_record as _attr_or_record
from pkcs11_check.testcases._capability import Capability, capability_for
from pkcs11_check.testcases._error_tuples import (
    MECH_PARAM_UNSUPPORTED_ERRORS,
    NO_ROOM_RVS,
    lists_refusal,
)
from pkcs11_check.testcases._genuine_data import (
    fail_if_called_invalid,
    may_be_refused,
    valid_key_inside,
)

# Import-negotiation machinery extracted to _import_negotiation.py (god-module split);
# re-exported (redundant `as` aliases mark intentional re-export) so the public API
# (`from ...conftest import create_object_negotiated, IMPORT_STORAGE_SHAPE_REJECTS, ...`)
# is unchanged.
from pkcs11_check.testcases._import_negotiation import (
    IMPORT_STORAGE_SHAPE_REJECTS as IMPORT_STORAGE_SHAPE_REJECTS,
)
from pkcs11_check.testcases._import_negotiation import (
    _storage_variants as _storage_variants,
)
from pkcs11_check.testcases._import_negotiation import (
    create_object_negotiated as create_object_negotiated,
)
from pkcs11_check.testcases._import_negotiation import (
    reset_import_negotiation_cache as reset_import_negotiation_cache,
)
from pkcs11_check.testcases._key_forms import set_key_is_a_means
from pkcs11_check.testcases._key_strength import KeyStrength

# Re-exported, so that `from ...conftest import skip_unless_mechanism` still works; new
# tests import these from _mechanism_requirements.
from pkcs11_check.testcases._mechanism_requirements import (
    FLAG_OF_FUNCTION,
    flag_is_set,
)
from pkcs11_check.testcases._mechanism_requirements import (
    needs_mechanism as needs_mechanism,
)
from pkcs11_check.testcases._mechanism_requirements import (
    skip_unless_mechanism as skip_unless_mechanism,
)
from pkcs11_check.testcases._mechanism_requirements import (
    skip_unless_mechanism_flag as skip_unless_mechanism_flag,
)
from pkcs11_check.testcases._operability import not_operational_reason
from pkcs11_check.testcases._probes.runner import set_test_timeout
from pkcs11_check.testcases._size_limit import is_judged_by_its_size, signs_no_such_length


def _test_time_limit(item: pytest.Item) -> float | None:
    """The time limit of one test, read the way pytest-timeout reads it."""
    marker = item.get_closest_marker("timeout")
    if marker is not None and (marker.args or "timeout" in marker.kwargs):
        value = marker.args[0] if marker.args else marker.kwargs["timeout"]
    else:
        value = item.config.getoption("timeout", None)
    try:
        return float(value) if value else None
    except (TypeError, ValueError):
        return None


def pytest_runtest_setup(item: pytest.Item) -> None:
    """Let the probes of this test end before the test does, and read what its keys are for."""
    set_test_timeout(_test_time_limit(item), str(item.path))
    set_key_is_a_means(item.get_closest_marker("key_is_a_means") is not None)


def set_vector_context_from_node(node: Any) -> None:
    """Set the classification source/vector_id context from a parametrized ``vec`` dict
    on a test node, if it carries ``_source``/``_vector_id``. Extracted from the autouse
    fixture so the selection logic is unit-testable without a live pytest run.
    """
    callspec = getattr(node, "callspec", None)
    if callspec is None:
        return
    for value in callspec.params.values():
        if isinstance(value, dict) and (value.get("_source") or value.get("_vector_id")):
            _classification.set_vector(value.get("_source"), value.get("_vector_id"))
            return


_KEY_STRENGTH = KeyStrength()


@pytest.fixture(autouse=True)
def _keys_as_strong_as_asked_for() -> Iterator[None]:
    """Compare each generated key and its signatures with the requested strength.

    And attach a parametrized vector's reproducer identity (source/vector_id) to every classify()
    the test emits - including the not_operational/xfail paths - without per-emission-site wiring.
    That is a no-op for tests with no vector-dict parameter; the classification context is reset
    per test by the plugin teardown (clear()). Both are here because each fixture costs time in
    every test.
    """
    set_vector_context_from_node(Running.test)
    with observe_keys(_KEY_STRENGTH):
        yield


# F-036: CKR_OPERATION_NOT_VALIDATED (the v3.2 sanctioned validation-policy
# refusal) is a setup-time xfail here, not a bare re-raise to the plugin's
# reserved backlog gate. The shared helper must NOT pass on it: when
# generation is merely setup, the downstream test was not exercised. Only
# the claim layer (claim_refusal_passes) passes on a sanctioned refusal.
AES_KEYGEN_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

KEYPAIR_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

# fw#124: boundary codes for "a USER session may not set CKA_TRUSTED"
# (SO-only attribute). Single owner shared by the CreateObject (CVE) and
# GenerateKey (access-levels) TRUSTED tests so they cannot drift apart.
# Each test keeps its path-specific extras alongside this core.
TRUSTED_USER_SET_REJECT_RVS = (
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

EC_CURVE_UNSUPPORTED_RVS = (
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
)

# Phase 5 P1b: clean codes a module may return at a cipher/MAC *use* site when
# the mechanism is advertised but not operational for the given key/params.
# A first (produce) leg returning one of these -> xfail (advertised-but-not-
# operational); a dependent roundtrip second leg (decrypt of a just-produced
# output) is NOT routed here -- that stays a hard failure (self-contradiction).
CIPHER_OP_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    # Clean length-range reject of spec-valid input (some modules reject CTR with a
    # 32B/17B payload, triage H5): advertised-but-not-operational deviation.
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)

# R2-4: the Init-staging subset. An Init call carries mechanism + key but no
# data, so it cannot judge data length: CKR_DATA_LEN_RANGE there is NOT a
# clean setup refusal (it fails loud, forcing length adjudication to the
# normative single-part point where the oracle lives). CKR_OPERATION_NOT_-
# VALIDATED joins instead: the v3.2 sanctioned validation-policy refusal
# (F-036) is clean at setup, like generation. Everything else mirrors the
# cipher-op set (xfail with the RV recorded, never a silent skip).
CIPHER_INIT_RUNTIME_REJECT_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OPERATION_NOT_VALIDATED,
)

# Clean codes a module may return at an HMAC *sign/verify* use site when the
# HMAC mechanism is advertised but the operation is not operational (some
# modules advertise CKM_SHA*_HMAC but C_Sign returns CKR_GENERAL_ERROR). A produce
# (sign) leg returning one of these -> xfail (advertised-but-not-operational);
# the cross-verify comparison against a reference MAC stays a hard failure.
# Mirrors the established local tuple in test_generic_secret.py (promoted here
# so the sign-op guard is shared, not duplicated per file).
HMAC_OP_RUNTIME_REJECT_RVS = (
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
)

# CKO_DATA C_CreateObject rejection codes returned by modules that do not
# implement free-form data-object storage (architectural absence — network/HSM
# tokens accept only key/certificate objects). PKCS#11 asks no token to store
# objects of every class. A setup site hitting one of
# these -> xfail (advertised-but-not-operational class); a test whose purpose
# is to assert CKO_DATA semantics should skip instead (genuine capability
# absence) via skip_if_data_objects_unsupported.
CKO_DATA_NOT_SUPPORTED_RVS: tuple[int, ...] = (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_TEMPLATE_INCONSISTENT,
)


def skip_unless_create_object_supported(rs: Any) -> None:
    """Skip a test that sends C_CreateObject something doubtful, unless there is such a function.

    A module may lack it as a whole and answer CKR_FUNCTION_NOT_SUPPORTED to everything. The
    test cannot tell that from an answer to its own request, so a trial import with an empty
    template asks first. A test with an ordinary, valid import needs no trial: a refusal of
    its import is compared with what the module accepted before, and is a skip if that is
    nothing of the kind.
    """
    from ctypes import byref

    from pkcs11_check.raw.types_std import CK_OBJECT_HANDLE

    if ANY_OBJECT in ever_accepted:
        return  # there is such a function: what it takes is for the test to find out
    handle = CK_OBJECT_HANDLE(0)
    if rs.raw.C_CreateObject(rs.sh, None, 0, byref(handle)) == int(CKR_FUNCTION_NOT_SUPPORTED):
        pytest.skip(f"Module does not implement C_CreateObject {tag(ObjectCall('C_CreateObject'))}")


def xfail_unproved_rng_capability(rv: int) -> NoReturn:
    """Record an inconclusive RNG advertisement check without claiming absence."""
    _classification.xfail_as(
        "honest_deviation",
        kind="metadata",
        label="CKF_RNG",
        operation="C_GenerateRandom",
        actual=rv,
        summary=f"CKF_RNG could not be established; C_GenerateRandom returned {ckr_name(rv)}",
    )


def skip_unless_generate_random_supported(rs: Any, length: int = 16) -> bytes:
    """Skip an absent RNG; expose contradictions from an advertised RNG.

    The probe draws *length* bytes: callers pass the size their measurement
    is about to request so a refusal describes that claimed size, never an
    unrelated probe size. Multi-size callers keep the 16-byte default.

    Returns the probe draw on success so a caller measuring output (nonzero,
    uniqueness) counts it as its first sample instead of discarding it: a
    token defective only on the first draw must not pass by discarding the
    evidence. Callers that only need the capability verdict ignore it.
    """
    from pkcs11_check.raw.rng_evidence import observe_rng_flag
    from pkcs11_check.raw.types_std import CK_BYTE, CKR_RANDOM_NO_RNG

    observed = observe_rng_flag(rs.raw, rs.slot_id)
    expect_rv(observed.return_codes[-1], CKR_OK, operation="C_GetTokenInfo")

    probe = (CK_BYTE * length)()
    rv = rs.raw.C_GenerateRandom(rs.sh, probe, length)
    if rv == int(CKR_OK):
        if observed.advertised is False:
            _classification.classify(
                "self_contradiction",
                kind="metadata",
                label="CKF_RNG",
                operation="C_GenerateRandom",
                actual=rv,
                summary="C_GenerateRandom succeeded but CKF_RNG is not set",
            )
        return bytes(probe)

    if observed.advertised is True:
        reason = (
            "not_operational"
            if is_standard_ckr(rv) or is_vendor_defined_ckr(rv)
            else "self_contradiction"
        )
        _classification.classify(
            reason,
            kind="metadata",
            label="CKF_RNG",
            operation="C_GenerateRandom",
            actual=rv,
            summary=f"CKF_RNG is set but C_GenerateRandom returned {ckr_name(rv)} "
            f"for {length} bytes",
        )

    if rv in (int(CKR_RANDOM_NO_RNG), int(CKR_FUNCTION_NOT_SUPPORTED)):
        if observed.advertised is False:
            pytest.skip(f"Module does not advertise an RNG: {ckr_name(rv)}")
        xfail_unproved_rng_capability(int(rv))
    expect_rv(rv, CKR_OK)
    return bytes(probe)  # unreachable unless expect_rv passes on an OK rv (handled above)


def skip_if_data_objects_unsupported(rs: Any) -> None:
    """Skip the current test if the module rejects CKO_DATA C_CreateObject.

    Use at the top of tests that exercise CKO_DATA semantics: a module that
    does not implement the data-object storage class rejects every create
    (several modules);
    this is a genuine capability absence and the right
    harness classification is ``skip``, not ``xfail``. Probe-style: tries a
    minimal CKO_DATA create and skips if it sees a CKO_DATA_NOT_SUPPORTED_RVS
    code; otherwise destroys the probe object and continues.
    """
    from pkcs11_check.raw.recipes import create_object, destroy_quietly
    from pkcs11_check.raw.types_std import CKO_DATA

    handle = 0
    try:
        handle = create_object(
            rs.raw,
            rs.sh,
            {
                CKA_CLASS: CKO_DATA,
                CKA_LABEL: b"p11chk-cko-data-probe",
                CKA_VALUE: b"probe",
                CKA_TOKEN: False,
            },
        )
    except CkrAssertionError as exc:
        if exc.rv in CKO_DATA_NOT_SUPPORTED_RVS:
            pytest.skip(f"Module does not support CKO_DATA storage: {ckr_name(exc.rv)}")
        raise
    finally:
        if handle:
            destroy_quietly(rs.raw, rs.sh, handle)


def resolve_mechanism_or_skip(name: str) -> CKM:
    """Resolve *name* to its declared mechanism code point, or skip.

    One explicit resolution step shared by callers that must pack the
    operator-declared (vendor-registered) or standard code point instead
    of a local constant: standard metadata wins, then the vendor
    extension registry. With no unambiguous mapping the caller declines
    via skip rather than guessing another mechanism's ID.
    """
    from pkcs11_check.raw.extensions import lookup_mechanism_id, standard_mechanism_id

    ckm_name = name if name.startswith("CKM_") else f"CKM_{name}"
    standard_id = standard_mechanism_id(ckm_name)
    if standard_id is not None:
        return CKM(standard_id, ckm_name)
    vendor_id = lookup_mechanism_id(ckm_name)
    if vendor_id is not None:
        return CKM(vendor_id, ckm_name)
    bare = ckm_name[4:]
    pytest.skip(
        f"{ckm_name}: no code point known to pkcs11-check "
        f"(pass --p11-vendor-mechanism {bare}=0x... for a vendor mechanism)"
    )


def keygen_key_size_supported(rs: Any, keygen_mech: str | int, bits: int) -> bool:
    """True iff the module advertises *keygen_mech* with min<=bits<=max.

    Reads ``C_GetMechanismInfo`` (via the merged ``get_mechanism_info`` recipe).
    *bits* is the key-size unit the mechanism's min/max range is expressed in:
    RSA modulus bits for ``*_RSA_*KEY_PAIR_GEN``; EC curve field bits (==
    ``cryptography`` ``curve.key_size``, e.g. P-521 -> 521, NOT coord_len*8) for
    ``EC_KEY_PAIR_GEN`` / ``ECDSA_KEY_PAIR_GEN``. Returns ``False`` only when the
    mechanism is not advertised, its name is unknown, or the size is out of
    range. An advertised mechanism-info failure remains visible.
    """
    from pkcs11_check.raw.recipes import get_mechanism_info

    # Resolve the str|int selector to one advertised CKM id before the
    # metadata query, so a numeric id is honored instead of failing the
    # name-only check unconditionally (zero stays a valid id).
    if hasattr(rs, "advertised_mechanism_id"):
        mech_int_opt = rs.advertised_mechanism_id(keygen_mech)
        if mech_int_opt is None:
            return False
        mech_int = int(mech_int_opt)
    elif not isinstance(keygen_mech, str) or not rs.has_mechanism(keygen_mech):
        # Duck-typed session without the shared selector (meta-test stubs):
        # keep the historical str-only boundary.
        return False
    else:
        from pkcs11_check.raw import types_std

        name = keygen_mech if keygen_mech.startswith("CKM_") else "CKM_" + keygen_mech
        mech_int_opt = getattr(types_std, name, None)
        if mech_int_opt is None:
            return False
        mech_int = int(mech_int_opt)

    info = get_mechanism_info(rs.raw, rs.slot_id, mech_int)
    return info["min_key_size"] <= bits <= info["max_key_size"]


def require_keygen_key_size(rs: Any, keygen_mech: str | int, bits: int, *, label: str) -> None:
    """Skip when *bits* is outside *keygen_mech*'s advertised key-size range.

    A size outside the module's advertised ``C_GetMechanismInfo`` min/max for the
    keygen mechanism is a genuine capability absence -- the one sanctioned skip
    category -- so the ACVP suite does not hard-fail a module (e.g. jcardsim,
    RSA_PKCS_KEY_PAIR_GEN min=max=2048) for refusing a size it never claimed to
    support. An in-range size that still cannot keygen is handled downstream as a
    ``not_operational`` xfail by the keygen-reject guards, not here.
    """
    if keygen_key_size_supported(rs, keygen_mech, bits):
        return
    pytest.skip(f"{label}: key size {bits} outside advertised range for {keygen_mech}")


def _states_bits(rs: Any, mechanism: str) -> bool:
    """Whether the key sizes of ``mechanism`` have the range of the generator that uses bits."""
    from pkcs11_check.raw.recipes import get_mechanism_info

    ids = [rs.advertised_mechanism_id(name) for name in (mechanism, "GENERIC_SECRET_KEY_GEN")]
    if None in ids:
        return False
    ranges = [get_mechanism_info(rs.raw, rs.slot_id, int(number)) for number in ids]
    return all(ranges[0][key] == ranges[1][key] for key in ("min_key_size", "max_key_size"))


def xfail_if_offered_size_refused(
    rs: Any, refusal: BaseException | None, mechanism: str, size: int
) -> None:
    """Expected failure if ``refusal`` is CKR_KEY_SIZE_RANGE for a key size that is offered.

    ``size`` is in bytes, and C_GetMechanismInfo may give the sizes of a MAC in bytes or in
    bits. Without the size in bytes, the range counts as bits only if the module gives the same
    one for CKM_GENERIC_SECRET_KEY_GEN, which PKCS#11 states in bits. If that is not so, a note
    says what cannot be decided. The refusal of any other size only says what the token does
    not do.
    """
    if getattr(refusal, "rv", None) != CKR_KEY_SIZE_RANGE:
        return
    offered = keygen_key_size_supported(rs, mechanism, size)
    if not offered and keygen_key_size_supported(rs, mechanism, size * 8):
        offered = _states_bits(rs, mechanism)
        if not offered:
            note(
                f"a {size}-byte key for CKM_{mechanism} was refused with CKR_KEY_SIZE_RANGE; the "
                "token offers that size only if its C_GetMechanismInfo counts in bits",
                ComplianceLevel.STANDARD,
                reference="PKCS#11 C_GetMechanismInfo",
            )
    if offered:
        label = f"import of a {size}-byte key for CKM_{mechanism}"
        _classification.xfail_as(
            "not_operational",
            label=label,
            operation="C_CreateObject",
            mechanism=f"CKM_{mechanism}",
            expected=CKR_OK,
            actual=CKR_KEY_SIZE_RANGE,
            summary=f"{label} was refused with CKR_KEY_SIZE_RANGE, but the token offers that size",
        )


def require_operational_aes_keygen(rs: Any, *, attrs: dict[Any, Any] | None = None) -> None:
    """Skip or xfail when AES_KEY_GEN cannot provide setup keys for a test.

    ``attrs`` go into the template of the trial key, for a session that cannot create
    every kind of object, such as one of the SO.
    """
    if not rs.has_mechanism("AES_KEY_GEN"):
        pytest.skip("AES_KEY_GEN not supported by module")

    from pkcs11_check.raw.recipes import destroy_quietly
    from pkcs11_check.raw.types_std import CKM_AES_KEY_GEN
    from pkcs11_check.testcases._usable_sizes import gen_aes_key
    from pkcs11_check.testcases._well_formed import remembered_request

    key = 0
    try:
        with remembered_request(rs.sh, int(CKM_AES_KEY_GEN), 128, templates=(attrs,)):
            key = gen_aes_key(rs.raw, rs.sh, 128, attrs=attrs)
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            AES_KEYGEN_RUNTIME_REJECT_RVS,
            "AES_KEY_GEN advertised but key generation is not operational",
        )
    finally:
        if key:
            destroy_quietly(rs.raw, rs.sh, key)


def has_function(rs: Any, function: str) -> bool:
    """Whether the function table of the module has ``function``."""
    names = getattr(rs.raw, "available_function_names", None)
    return not callable(names) or function in names()


def skip_without_function(rs: Any, function: str, mechanism: Any = None, flag: int = 0) -> NoReturn:
    """Skip because ``function`` is not implemented, unless the token offers it.

    ``flag`` is the CKF_ flag of C_GetMechanismInfo that promises ``function`` for
    ``mechanism``. A token that sets it contradicts itself. Only a function table too old to
    have the function at all proves nothing about the token.
    """
    from pkcs11_check import classification as C
    from pkcs11_check.raw.api import ckm_name

    tabled = getattr(rs.raw, "selected_function_list_names", None)
    too_old = callable(tabled) and function not in tabled() and not has_function(rs, function)
    if flag and not too_old and rs.has_mechanism_flag(mechanism, int(flag)):
        name = ckm_name(int(mechanism))
        C.xfail_as(
            "not_operational",
            label=f"{function} with {name}",
            operation=function,
            mechanism=name,
            summary=f"{function} is not implemented, but C_GetMechanismInfo offers it for {name}",
        )
    pytest.skip(f"{function} not supported by this module")


#: Codes by which a token can say that it does not do an operation with a mechanism.
_OPERATION_NOT_OFFERED_RVS = (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)


def skip_if_use_not_offered(rs: Any, exc: BaseException, mechanism: int, flag: int) -> None:
    """Skip after a refusal, if C_GetMechanismInfo does not offer that use of ``mechanism``.

    ``flag`` is the CKF_ flag of the refused function. A token need not do everything that a
    mechanism is good for. It is asked only now, so an operation that the token does without the
    flag is still judged by its result.
    """
    if isinstance(exc, CkrAssertionError) and exc.rv in _OPERATION_NOT_OFFERED_RVS:
        _skip_if_flag_is_missing(rs, mechanism, flag)


def _skip_if_flag_is_missing(rs: Any, mechanism: int, flag: int) -> None:
    """Skip only if the token says that ``flag`` is not set.

    If it does not say so, nothing is excused: the caller judges the refusal, and the tests of
    C_GetMechanismInfo judge its error.
    """
    if flag_is_set(rs, mechanism, flag) is False:
        skip_unless_mechanism_flag(rs, mechanism, flag)


def skip_if_start_refused(rs: Any, rv: int, function: str, mechanism: int) -> None:
    """Skip after ``function`` refused to start with ``rv``, if the flags do not offer that use.

    To be called after the call, never instead of it: a token that does the operation without
    the flag is judged by what it does. If it accepted this start earlier, it has the use, and
    the refusal is left to the caller as well.
    """
    flag = FLAG_OF_FUNCTION.get(function)
    if flag is None or rv not in _OPERATION_NOT_OFFERED_RVS:
        return
    start = Asked(function, int(mechanism))
    if start[:2] in ever_accepted:
        return
    if rv == CKR_MECHANISM_INVALID:
        was_accepted(start, rv)  # notes the assumption, for the comparison with earlier files
    _skip_if_flag_is_missing(rs, mechanism, int(flag))


def skip_if_start_not_offered(rs: Any, exc: BaseException, mechanism: int) -> None:
    """`skip_if_start_refused` for an ``exc`` of a test that may start several operations.

    A mechanism may be there for signatures or for wrapping only. A refusal by any other
    function is left to the caller.
    """
    if isinstance(exc, CkrAssertionError):
        skip_if_start_refused(rs, exc.rv, exc.called or exc.operation or "", mechanism)


def skip_without_dual_operations(raw: Any, slot_id: int, function: str, why: str) -> None:
    """Skip after ``function`` was refused, unless the token has CKF_DUAL_CRYPTO_OPERATIONS.

    A session need not do two operations at once; a token that does says so with this flag.
    """
    from ctypes import byref

    from pkcs11_check.raw.types_std import CK_TOKEN_INFO, CKF_DUAL_CRYPTO_OPERATIONS

    info = CK_TOKEN_INFO()
    expect_rv(raw.C_GetTokenInfo(slot_id, byref(info)), CKR_OK, operation="C_GetTokenInfo")
    if not info.flags & CKF_DUAL_CRYPTO_OPERATIONS:
        pytest.skip(
            f"{function} {why}: the token does not do two operations at once, and has no "
            "CKF_DUAL_CRYPTO_OPERATIONS"
        )


@contextmanager
def skip_if_not_implemented(
    rs: Any = None, function: str = "", mechanism: Any = None, flag: int = 0
) -> Iterator[None]:
    """Skip if a recipe finds that the module does not have an optional function.

    With ``function`` and its ``flag`` see :func:`skip_without_function`.
    """
    try:
        yield
    except NotImplementedError as exc:
        if function:
            skip_without_function(rs, function, mechanism, flag)
        pytest.skip(str(exc))


def require_mechanism_or_skip(session: Any, name: str) -> None:
    """Skip unless the module advertises *name*, naming the reason honestly.

    A skip on an unresolvable name is indistinguishable in reports from genuine
    lack of support (issue #22), so the two cases get different texts: when no
    code point is known to pkcs11-check at all -- neither standard metadata nor
    a vendor registration -- the skip says so and names the
    ``--p11-vendor-mechanism NAME=0xID`` feed instead of blaming the module.
    """
    if session.has_mechanism(name):
        return
    from pkcs11_check.raw.extensions import lookup_mechanism_id

    display = name if name.startswith("CKM_") else f"CKM_{name}"
    bare = name[4:] if name.startswith("CKM_") else name
    if lookup_mechanism_id(name) is None:
        from pkcs11_check.raw import types_std

        if getattr(types_std, display, None) is None:
            pytest.skip(
                f"{display}: no code point known to pkcs11-check "
                f"(pass --p11-vendor-mechanism {bare}=0x... for a vendor mechanism)"
            )
    pytest.skip(f"{display} not supported")


def gen_aes_key_or_xfail(
    rs: Any,
    bits: int = 128,
    attrs: Mapping[Any, Any] | None = None,
    *,
    purpose: str = "setup",
    sh: int | None = None,
    mechanism: int | None = None,
    mechanism_label: str = "AES_KEY_GEN",
    exact: bool = False,
) -> int:
    """Generate an AES key, xfail-ing explicit setup rejection CKRs.

    If the token has no AES keys of ``bits`` bits, the key has another size and a note says
    so (see ``_usable_sizes``). ``exact`` is for a test that is about this very size.

    ``sh`` overrides the session the key is generated in (defaults to ``rs.sh``);
    a few setup sites generate the key in a freshly opened session on the same
    token, where the advertised-but-not-operational reject is identical.

    ``mechanism`` overrides the keygen mechanism (defaults to ``CKM_AES_KEY_GEN``);
    used by tests that exercise CKM_GENERIC_SECRET_KEY_GEN via the same code path.
    The xfail tuple is the same — the advertised-but-not-operational reject set
    is identical across AES-class keygen mechanisms.
    """
    if not rs.has_mechanism(mechanism_label):
        pytest.skip(f"{mechanism_label} not supported by module")

    from pkcs11_check.raw.recipes import describe_request, gen_aes_key
    from pkcs11_check.raw.types_std import CKM_AES_KEY_GEN
    from pkcs11_check.testcases._key_forms import make_in_a_form
    from pkcs11_check.testcases._usable_sizes import AES, SIZES, remember_size, with_usable_size
    from pkcs11_check.testcases._well_formed import remembered_request

    session = rs.sh if sh is None else sh
    mech = CKM_AES_KEY_GEN if mechanism is None else mechanism
    kwargs: dict[str, Any] = {}
    if mechanism is not None:
        kwargs["mechanism"] = mech
    setup_message = (
        f"{mechanism_label} advertised but {bits}-bit key generation for {purpose} "
        "is not operational"
    )

    def generate(size: int) -> int:
        def make(more: Mapping[Any, Any]) -> int:
            asked_for = {**(attrs or {}), **more} if more else attrs
            with remembered_request(session, int(mech), size, templates=(asked_for,)):
                return gen_aes_key(rs.raw, session, size, attrs=asked_for, **kwargs)

        # With a label if need be, but on the token only if the test has the mark for it.
        return make_in_a_form(make, attrs or {}, mechanism=int(mech))

    asked = describe_request(attrs)
    try:
        if mech != CKM_AES_KEY_GEN or bits not in SIZES[AES]:
            return generate(bits)
        if exact:
            return remember_size(AES, bits, generate(bits), asked)
        return with_usable_size(
            AES,
            bits,
            generate,
            asked=asked,
            discard=lambda key: destroy_quietly(rs.raw, session, key),
        )[1]
    except CkrAssertionError as exc:
        # Keep the exact CKR gate provider-general, but preserve the positive
        # producer operation and mechanism when setup is cleanly refused.
        if lists_refusal(exc.rv, AES_KEYGEN_RUNTIME_REJECT_RVS):
            _classification.xfail_as(
                "not_operational",
                label=setup_message,
                operation="C_GenerateKey",
                mechanism=ckm_name(int(mech)),
                expected=CKR_OK,
                actual=exc.rv,
                summary=f"{setup_message}: {ckr_name(exc.rv)}",
            )
        raise
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            AES_KEYGEN_RUNTIME_REJECT_RVS,
            f"{mechanism_label} advertised but {bits}-bit key generation for {purpose} "
            "is not operational",
        )
    raise


def hmac_sign_or_xfail(
    rs: Any,
    key_handle: int,
    mechanism: int,
    data: bytes,
    *,
    label: str,
) -> bytes:
    """C_Sign an HMAC, skipping when not advertised, xfail-ing op rejects.

    label must be the mechanism name (e.g. "SHA256_HMAC") — it is used both
    for the has_mechanism gate and for the xfail/skip messages.

    Some modules advertise CKM_SHA*_HMAC yet C_Sign returns CKR_GENERAL_ERROR.
    * mechanism NOT advertised → pytest.skip (capability genuinely absent)
    * advertised + HMAC_OP_RUNTIME_REJECT_RVS → xfail (advertised-but-not-operational)
    * any other failure (incl. wrong-MAC comparison by the caller) → hard fail
    Provider-general: no provider identity consulted.
    """
    if not rs.has_mechanism(label):
        pytest.skip(f"{label} not advertised")

    from pkcs11_check.raw.recipes import sign_single

    try:
        return sign_single(rs.raw, rs.sh, key_handle, mechanism, data)
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            HMAC_OP_RUNTIME_REJECT_RVS,
            f"{label} advertised but sign is not operational",
        )
    raise


def unwrap_key_for_mechanism_roundtrip(
    rs: Any,
    p11_config: Any,
    *,
    unwrapping_key: int,
    wrapped_key: bytes,
    mechanism: Any,
    attrs: Mapping[Any, Any],
    mech_param: Any | None = None,
    value_len: int | None = None,
    purpose: str = "mechanism unwrap roundtrip",
    holds_valid_key: bool = True,
) -> int:
    """Unwrap for mechanism-level crypto checks, negotiating the accepted template.

    The canonical template (variant 0) carries CKA_CLASS, CKA_KEY_TYPE and whatever
    policy attributes the caller supplied. Both CKA_CLASS and CKA_KEY_TYPE are kept in
    every variant (some modules require CKA_CLASS on C_UnwrapKey and CKA_KEY_TYPE is
    spec-mandatory). What modules disagree on is the *policy* attributes: some strict
    modules reject CKA_EXTRACTABLE/CKA_SENSITIVE in an unwrap template
    (CKR_ATTRIBUTE_READ_ONLY) whereas lenient modules need CKA_EXTRACTABLE for the
    unwrapped value to be readable. So on a clean template-shape reject, a second
    variant drops those policy attributes. Provider-general: a module that accepts the
    policy attrs succeeds on variant 0 and never retries; no provider identity is
    consulted. (Probed 2026-06-09.)

    A module that calls the wrapped key invalid gives a wrong result. ``holds_valid_key=False``
    is for a changed wrapped key, or one with other parameters: the caller judges those.
    """
    from pkcs11_check.raw.recipes import unwrap_key
    from pkcs11_check.testcases._negotiation import negotiate_request, value_len_variant_allowed

    base = dict(attrs)
    variants = [base]
    relaxed = {k: v for k, v in base.items() if k not in (CKA_EXTRACTABLE, CKA_SENSITIVE)}
    if relaxed != base:
        variants.append(relaxed)
    if (
        value_len is not None
        and CKA_KEY_TYPE in base
        and value_len_variant_allowed(base[CKA_KEY_TYPE], int(mechanism))
    ):
        variants = [{**v, CKA_VALUE_LEN: value_len} for v in variants] + variants

    def attempt(delta: Mapping[Any, Any]) -> int:
        return unwrap_key(
            rs.raw,
            rs.sh,
            unwrapping_key,
            wrapped_key,
            mechanism,
            attrs=delta,
            mech_param=mech_param,
        )

    judged = valid_key_inside(purpose) if holds_valid_key else nullcontext()
    with judged:
        result, _idx = negotiate_request(attempt, variants, label=purpose)
    return result


def import_rsa_public_key_negotiated(
    rs: Any,
    *,
    n: bytes,
    e: bytes,
    attrs: Mapping[Any, Any] | None = None,
    purpose: str = "RSA public key import",
) -> int:
    """Import an RSA public key, negotiating storage-shape template requirements.

    Same canonical template as ``raw.recipes.import_rsa_public_key``; clean
    storage-shape rejects retry via ``create_object_negotiated`` variants.
    """
    base: dict[Any, Any] = {
        CKA_CLASS: CKO_PUBLIC_KEY,
        CKA_KEY_TYPE: CKK_RSA,
        CKA_TOKEN: False,
        CKA_MODULUS: n,
        CKA_PUBLIC_EXPONENT: e,
    }
    if attrs:
        base.update(attrs)
    return create_object_negotiated(rs, base, purpose=purpose)


def import_rsa_private_key_negotiated(
    rs: Any,
    *,
    n: bytes,
    e: bytes,
    d: bytes,
    p: bytes,
    q: bytes,
    dmp1: bytes,
    dmq1: bytes,
    iqmp: bytes,
    attrs: Mapping[Any, Any] | None = None,
    purpose: str = "RSA private key import",
    preserve_policy_attrs: bool = False,
) -> int:
    """Import an RSA private key from CRT components, negotiating storage shape.

    Same canonical template as ``raw.recipes.import_rsa_private_key``; clean
    storage-shape rejects retry via ``create_object_negotiated`` variants.
    ``preserve_policy_attrs`` keeps the requested CKA_SENSITIVE and
    CKA_EXTRACTABLE values on every retry variant.
    """
    from pkcs11_check.raw.types_std import (
        CKA_COEFFICIENT,
        CKA_EXPONENT_1,
        CKA_EXPONENT_2,
        CKA_PRIME_1,
        CKA_PRIME_2,
        CKA_PRIVATE_EXPONENT,
        CKO_PRIVATE_KEY,
    )

    base: dict[Any, Any] = {
        CKA_CLASS: CKO_PRIVATE_KEY,
        CKA_KEY_TYPE: CKK_RSA,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_MODULUS: n,
        CKA_PUBLIC_EXPONENT: e,
        CKA_PRIVATE_EXPONENT: d,
        CKA_PRIME_1: p,
        CKA_PRIME_2: q,
        CKA_EXPONENT_1: dmp1,
        CKA_EXPONENT_2: dmq1,
        CKA_COEFFICIENT: iqmp,
    }
    if attrs:
        base.update(attrs)
    return create_object_negotiated(
        rs, base, purpose=purpose, preserve_policy_attrs=preserve_policy_attrs
    )


def ec_public_key_binding_defect(rs: Any, handle: int, requested_params: bytes) -> str | None:
    """Effect-check a just-created EC public key: is it bound to the requested curve?

    Some modules accept a foreign-curve import with CKR_OK but bind the key to
    their only supported group (the object is then incoherent -- attribute readback
    returns CKR_OBJECT_HANDLE_INVALID -- or reports different CKA_EC_PARAMS).
    Verify the effect, not the return code:
    a CKR_OK whose object does not round-trip the requested curve is a defect.
    Returns None when coherent, else a reason string. KAT suites skip vectors of
    a defective curve (capability genuinely absent); the self-contradiction
    itself is surfaced by the dedicated object-coherence conformance test.
    """
    from pkcs11_check.raw.recipes import read_attributes

    try:
        attrs = read_attributes(rs.raw, rs.sh, handle, [int(CKA_EC_PARAMS)])
    except CkrAssertionError as exc:
        return f"object incoherent after CKR_OK create: {exc}"
    attr_id = int(CKA_EC_PARAMS)
    got = _attr_or_record(
        attrs,
        attr_id,
        label="EC public key CKA_EC_PARAMS",
        reason="honest_deviation",
        kind="metadata",
        inherit_mechanism=False,
    )
    if got is _MISSING_ATTRIBUTE:
        record = _classification.get_records()[-1]
        if record.detail is not None:
            record.detail["attribute"]["name"] = "CKA_EC_PARAMS"
            record.detail["producer_operation"] = "C_CreateObject"
        return "CKA_EC_PARAMS unavailable after CKR_OK create"
    if not isinstance(got, bytes) or not got:
        shape = "empty bytes" if isinstance(got, bytes) else type(got).__name__
        return (
            "object incoherent after CKR_OK create: malformed CKA_EC_PARAMS "
            f"(expected non-empty bytes, got {shape})"
        )
    if got != requested_params:
        return (
            f"module silently rebound curve: requested CKA_EC_PARAMS "
            f"{bytes(requested_params).hex()}, object reports {got.hex()}"
        )
    return None


def import_secret_key_negotiated(
    rs: Any,
    key_type: int,
    value: bytes,
    *,
    attrs: Mapping[Any, Any] | None = None,
    purpose: str = "secret key import",
    preserve_policy_attrs: bool = False,
    on_unsupported: Callable[[str, str], None] | None = None,
) -> int:
    """Import a secret key by value, negotiating storage-shape requirements.

    Same canonical template as ``raw.recipes.import_secret_key``; on a clean
    storage-shape reject it retries via ``create_object_negotiated`` variants
    (unique CKA_LABEL, then CKA_TOKEN=TRUE -- for label-keyed token-only stores).
    ``preserve_policy_attrs`` keeps the requested CKA_SENSITIVE and
    CKA_EXTRACTABLE values on every retry variant.
    """
    base: dict[Any, Any] = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: key_type,
        CKA_VALUE: value,
    }
    if attrs:
        base.update(attrs)
    return create_object_negotiated(
        rs,
        base,
        purpose=purpose,
        preserve_policy_attrs=preserve_policy_attrs,
        on_unsupported=on_unsupported,
    )


def import_ec_public_key_negotiated(
    rs: Any,
    *,
    ec_params: bytes,
    ec_point: bytes,
    key_type: int = int(CKK_EC),
    attrs: Mapping[Any, Any] | None = None,
    purpose: str = "EC public key import",
) -> int:
    """Import an EC public key, negotiating storage-shape template requirements.

    Same canonical template as ``raw.recipes.import_ec_public_key``; on a clean
    storage-shape reject it retries via ``create_object_negotiated`` variants.
    """
    base: dict[Any, Any] = {
        CKA_CLASS: CKO_PUBLIC_KEY,
        CKA_KEY_TYPE: key_type,
        CKA_TOKEN: False,
        CKA_EC_PARAMS: ec_params,
        CKA_EC_POINT: ec_point,
    }
    if attrs:
        base.update(attrs)
    return create_object_negotiated(rs, base, purpose=purpose)


def import_ec_private_key_negotiated(
    rs: Any,
    *,
    ec_params: bytes,
    value: bytes,
    key_type: int = int(CKK_EC),
    attrs: Mapping[Any, Any] | None = None,
    purpose: str = "EC private key import",
    preserve_policy_attrs: bool = False,
) -> int:
    """Import an EC/Edwards/Montgomery private key, negotiating storage-shape template
    requirements. Same canonical template as ``raw.recipes.import_ec_private_key``; on a
    clean storage-shape reject it retries via ``create_object_negotiated`` variants
    (and inherits the per-shape winner cache). ``preserve_policy_attrs`` keeps the
    requested CKA_SENSITIVE and CKA_EXTRACTABLE values on every retry variant."""
    from pkcs11_check.raw.types_std import CKO_PRIVATE_KEY

    base: dict[Any, Any] = {
        CKA_CLASS: CKO_PRIVATE_KEY,
        CKA_KEY_TYPE: key_type,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_EC_PARAMS: ec_params,
        CKA_VALUE: value,
    }
    if attrs:
        base.update(attrs)
    return create_object_negotiated(
        rs, base, purpose=purpose, preserve_policy_attrs=preserve_policy_attrs
    )


def gen_rsa_keypair_or_xfail(
    rs: Any,
    bits: int = 2048,
    needs: KeyUse | None = None,
    *,
    usage: RSAUsage | None = None,
    public_attrs: Mapping[Any, Any] | None = None,
    private_attrs: Mapping[Any, Any] | None = None,
    exact: bool = False,
) -> tuple[int, int]:
    """Generate an RSA keypair, xfail-ing explicit setup rejection CKRs.

    If the token has no RSA keys of ``bits`` bits, the pair has another size and a note says
    so (see ``_usable_sizes``). ``exact`` is for a test that is about this very size.

    ``needs`` is for a test that needs the pair only as a means: if the module cleanly
    refuses the template, the same one with only that use is tried (see ``_key_pairs``).

    ``usage`` declares the key's purpose (default: multi-purpose sign+decrypt).
    Pass ``RSAUsage.SIGN`` / ``RSAUsage.DECRYPT`` so single-purpose providers
    (Cloud-KMS-class) generate a usable key and the test actually runs, instead
    of the multi-purpose template being rejected and the whole test xfailing.
    A provider that genuinely cannot satisfy the requested single purpose still
    routes to xfail via KEYPAIR_RUNTIME_REJECT_RVS (provider-general).
    """
    if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
        pytest.skip("RSA_PKCS_KEY_PAIR_GEN not supported by module")

    from pkcs11_check.raw.recipes import RSAUsage, describe_request
    from pkcs11_check.testcases._key_pairs import discard_with, gen_rsa_keypair
    from pkcs11_check.testcases._usable_sizes import RSA, SIZES, remember_size, with_usable_size
    from pkcs11_check.testcases._well_formed import remembered_request

    asked_usage = RSAUsage.SIGN | RSAUsage.DECRYPT if usage is None else usage
    use = needs and needs.name

    def generate(size: int) -> tuple[int, int]:
        with remembered_request(
            rs.sh,
            int(CKM_RSA_PKCS_KEY_PAIR_GEN),
            size,
            use,
            asked_usage.value,
            templates=(public_attrs, private_attrs),
        ):
            return gen_rsa_keypair(
                rs.raw,
                rs.sh,
                size,
                needs,
                usage=asked_usage,
                public_attrs=public_attrs,
                private_attrs=private_attrs,
                exact=True,
            )

    asked = (use, asked_usage.value, describe_request(public_attrs, private_attrs))
    try:
        if bits not in SIZES[RSA]:
            return generate(bits)
        if exact:
            return remember_size(RSA, bits, generate(bits), asked)
        return with_usable_size(
            RSA, bits, generate, asked=asked, discard=discard_with(rs.raw, rs.sh)
        )[1]
    except CkrAssertionError as exc:
        if lists_refusal(exc.rv, KEYPAIR_RUNTIME_REJECT_RVS):
            _classification.xfail_as(
                "not_operational",
                label="RSA keypair setup",
                operation="C_GenerateKeyPair",
                mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
                expected=CKR_OK,
                actual=exc.rv,
                summary=(
                    f"advertised RSA keypair generation rejected setup: {ckr_name(exc.rv)}"
                    f"{asked_for(exc)}"
                ),
            )
        raise
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            KEYPAIR_RUNTIME_REJECT_RVS,
            "RSA_PKCS_KEY_PAIR_GEN advertised but keypair generation is not operational",
        )
    raise


def _gen_ec_keypair(
    rs: Any,
    curve_oid: bytes,
    public_attrs: Mapping[Any, Any] | None,
    private_attrs: Mapping[Any, Any] | None,
    needs: KeyUse | None,
) -> tuple[int, int]:
    from pkcs11_check.testcases._key_pairs import gen_ec_keypair
    from pkcs11_check.testcases._well_formed import remembered_request

    with remembered_request(
        rs.sh,
        int(CKM_EC_KEY_PAIR_GEN),
        curve_oid.hex(),
        needs and needs.name,
        templates=(public_attrs, private_attrs),
    ):
        return gen_ec_keypair(
            rs.raw,
            rs.sh,
            curve_oid,
            public_attrs=public_attrs,
            private_attrs=private_attrs,
            needs=needs,
        )


def gen_nist_keypair_or_xfail(
    rs: Any,
    public_attrs: Mapping[Any, Any] | None = None,
    private_attrs: Mapping[Any, Any] | None = None,
    *,
    needs: KeyUse | None = None,
    partner: int = 0,
) -> tuple[int, int]:
    """`gen_ec_keypair_or_xfail` on P-256, or else on P-384 or P-521: see ``_usable_sizes``.

    ``_ec_export.nist_curve`` tells the curve, for lengths and for an own calculation.
    ``partner`` is a key of another pair, whose curve this one needs: see ``with_usable_curve``.
    """
    from pkcs11_check.raw.recipes import describe_request
    from pkcs11_check.testcases._key_pairs import with_usable_curve

    _skip_without_ec_generation(rs)

    tried: list[bytes] = []

    def generate(oid: bytes) -> tuple[int, int]:
        tried.append(oid)
        return _gen_ec_keypair(rs, oid, public_attrs, private_attrs, needs)

    asked = (needs and needs.name, describe_request(public_attrs, private_attrs))
    try:
        return with_usable_curve(rs.raw, rs.sh, generate, asked, partner=partner)
    except AssertionError as exc:
        _judge_refused_ec_keypair(rs, exc, tried[0])  # the first refusal is raised


def _skip_without_ec_generation(rs: Any) -> None:
    if not (rs.has_mechanism("EC_KEY_PAIR_GEN") or rs.has_mechanism("ECDSA_KEY_PAIR_GEN")):
        pytest.skip("EC_KEY_PAIR_GEN not supported by module")


def gen_ec_keypair_or_xfail(
    rs: Any,
    curve_oid: bytes,
    public_attrs: Mapping[Any, Any] | None = None,
    private_attrs: Mapping[Any, Any] | None = None,
    *,
    needs: KeyUse | None = None,
) -> tuple[int, int]:
    """Generate an EC keypair, xfail-ing explicit setup rejection CKRs.

    ``needs``: as in ``gen_rsa_keypair_or_xfail``.
    """
    _skip_without_ec_generation(rs)
    try:
        return _gen_ec_keypair(rs, curve_oid, public_attrs, private_attrs, needs)
    except AssertionError as exc:
        _judge_refused_ec_keypair(rs, exc, curve_oid)


def _judge_refused_ec_keypair(rs: Any, exc: AssertionError, curve_oid: bytes) -> NoReturn:
    """End the test after ``exc``, which must be the exception that is being handled."""
    if not isinstance(exc, CkrAssertionError):
        xfail_if_known_ckr(
            exc,
            KEYPAIR_RUNTIME_REJECT_RVS,
            "EC_KEY_PAIR_GEN advertised but keypair generation is not operational",
        )
        raise exc
    if is_known_error(exc, EC_CURVE_UNSUPPORTED_RVS):
        baseline_exc = _plain_curve_gen_refusal(rs, curve_oid)
        if baseline_exc is None:
            raise CkrAssertionError(
                f"{exc} (baseline plain generation on the same curve succeeded)",
                exc.rv,
                getattr(exc, "operation", None),
            ) from exc
        if not is_known_error(baseline_exc, EC_CURVE_UNSUPPORTED_RVS):
            raise baseline_exc from exc
        pytest.skip(
            f"EC curve not supported by module: {ckr_name(exc.rv)} "
            f"(baseline refused: {ckr_name(baseline_exc.rv)})"
        )
    if lists_refusal(exc.rv, KEYPAIR_RUNTIME_REJECT_RVS):
        _classification.xfail_as(
            "not_operational",
            label="EC keypair setup",
            operation="C_GenerateKeyPair",
            mechanism="CKM_EC_KEY_PAIR_GEN",
            expected=CKR_OK,
            actual=exc.rv,
            summary=(
                f"advertised EC keypair generation rejected setup: {ckr_name(exc.rv)}"
                f"{asked_for(exc)}"
            ),
        )
    raise exc


def _plain_curve_gen_refusal(rs: Any, curve_oid: bytes) -> CkrAssertionError | None:
    """Refusing error of a bare EC generation, or None when it works (R2-6).

    A curve refusal with template extras is only attributable to the curve
    when the bare operation refuses too; a working baseline means the
    refusal is template-specific and stays loud. Baseline keys are
    destroyed; anything but a typed refusal propagates (confused
    situations stay loud). Callers gate the returned RV on the explicit
    curve set (R4-5): an unexpected baseline RV stays loud, never a skip.
    """
    from pkcs11_check.raw.recipes import destroy_quietly
    from pkcs11_check.testcases._key_pairs import gen_ec_keypair

    try:
        pub, priv = gen_ec_keypair(rs.raw, rs.sh, curve_oid)
    except CkrAssertionError as exc:
        return exc
    try:
        return None
    finally:
        destroy_quietly(rs.raw, rs.sh, pub)
        destroy_quietly(rs.raw, rs.sh, priv)


def _plain_edwards_gen_refusal(rs: Any, curve_oid: bytes) -> CkrAssertionError | None:
    """Refusing error of a bare Edwards generation, or None when it works (R4-5).

    Edwards twin of ``_plain_curve_gen_refusal``: same contract, same
    caller-side explicit-RV gate.
    """
    from pkcs11_check.raw.pack import attr_bytes
    from pkcs11_check.raw.recipes import destroy_quietly
    from pkcs11_check.testcases._key_forms import gen_keypair

    try:
        pub, priv = gen_keypair(
            rs.raw,
            rs.sh,
            int(CKM_EC_EDWARDS_KEY_PAIR_GEN),
            pub_base=[attr_bytes(CKA_EC_PARAMS, curve_oid)],
            priv_base=[],
            public_attrs={CKA_VERIFY: True},
            private_attrs={CKA_SIGN: True},
            pub_skip={CKA_EC_PARAMS},
        )
    except CkrAssertionError as exc:
        return exc
    try:
        return None
    finally:
        destroy_quietly(rs.raw, rs.sh, pub)
        destroy_quietly(rs.raw, rs.sh, priv)


def gen_edwards_keypair_or_xfail(
    rs: Any,
    curve_oid: bytes,
    public_attrs: Mapping[Any, Any] | None = None,
    private_attrs: Mapping[Any, Any] | None = None,
) -> tuple[int, int]:
    """Generate an Edwards-curve keypair, xfail-ing explicit setup rejects."""
    if not rs.has_mechanism("EC_EDWARDS_KEY_PAIR_GEN"):
        pytest.skip("EC_EDWARDS_KEY_PAIR_GEN not supported by module")

    from pkcs11_check.raw.pack import attr_bytes
    from pkcs11_check.testcases._key_forms import gen_keypair
    from pkcs11_check.testcases._well_formed import remembered_request

    pub_defaults: dict[Any, Any] = {CKA_VERIFY: True}
    priv_defaults: dict[Any, Any] = {CKA_SIGN: True}
    if public_attrs:
        pub_defaults.update(public_attrs)
    if private_attrs:
        priv_defaults.update(private_attrs)

    try:
        with remembered_request(
            rs.sh,
            int(CKM_EC_EDWARDS_KEY_PAIR_GEN),
            curve_oid.hex(),
            templates=(pub_defaults, priv_defaults),
        ):
            return gen_keypair(
                rs.raw,
                rs.sh,
                int(CKM_EC_EDWARDS_KEY_PAIR_GEN),
                pub_base=[attr_bytes(CKA_EC_PARAMS, curve_oid)],
                priv_base=[],
                public_attrs=pub_defaults,
                private_attrs=priv_defaults,
                pub_skip={CKA_EC_PARAMS},
            )
    except AssertionError as exc:
        if is_known_error(exc, EC_CURVE_UNSUPPORTED_RVS):
            baseline_exc = _plain_edwards_gen_refusal(rs, curve_oid)
            if baseline_exc is None:
                exc_rv = getattr(exc, "rv", None)
                assert isinstance(exc_rv, int)  # is_known_error matched a curve RV above
                raise CkrAssertionError(
                    f"{exc} (baseline plain generation on the same curve succeeded)",
                    exc_rv,
                    getattr(exc, "operation", None),
                ) from exc
            if not is_known_error(baseline_exc, EC_CURVE_UNSUPPORTED_RVS):
                raise baseline_exc from exc
            rv = getattr(exc, "rv", None)
            detail = ckr_name(rv) if rv is not None else str(exc)
            pytest.skip(
                f"Edwards curve not supported by module: {detail} "
                f"(baseline refused: {ckr_name(baseline_exc.rv)})"
            )
        xfail_if_known_ckr(
            exc,
            KEYPAIR_RUNTIME_REJECT_RVS,
            "EC_EDWARDS_KEY_PAIR_GEN advertised but keypair generation is not operational",
        )
    raise


def get_pin_bytes(p11_config: Any) -> bytes | None:
    """Extract PIN as bytes from config, or None if no PIN configured.

    An empty PIN is absent (B7), matching the model validator and the
    session fixtures: only a non-empty PIN logs in.
    """
    if p11_config.pin is None:
        return None
    pin = p11_config.pin
    pin_str = pin.get_secret_value() if hasattr(pin, "get_secret_value") else str(pin)
    if not pin_str:
        return None
    return pin_str.encode("utf-8")


def skip_if_token_write_protected(raw: Any, slot_id: int) -> None:
    """Skip test if the token is write-protected (cannot create token objects).

    A token that refused a read/write session is asked for the write itself: a refusal ends
    the test with the same skip, and an accepted write or a fault does not stay unseen.
    """
    from ctypes import byref

    from pkcs11_check.raw import write_protection
    from pkcs11_check.raw.types_std import CK_TOKEN_INFO, CKF_WRITE_PROTECTED, CKR_OK

    if write_protection.is_known(slot_id):
        return
    info = CK_TOKEN_INFO()
    rv = raw.C_GetTokenInfo(slot_id, byref(info))
    if rv != CKR_OK:
        what, function = "C_GetTokenInfo of the token", "C_GetTokenInfo"
        if gives_no_reason(rv):  # every module must serve this call
            negative_rv_record(rv, (CKR_OK,), label=what, operation=function)
        else:
            classify_refusal(rv, label=what, operation=function)
        return  # Can't determine, let the test try
    if info.flags & CKF_WRITE_PROTECTED:
        pytest.skip(f"{write_protection.REASON}, says its token info")


def is_known_error(
    exc: BaseException,
    error_rvs: set[Any] | frozenset[Any] | tuple[Any, ...],
) -> bool:
    """Return True if ``exc`` corresponds to one of ``error_rvs``.

    Only typed PKCS#11 return-value failures are eligible. Plain assertions
    mentioning a CKR name are harness/test failures and must remain visible.
    """
    return isinstance(exc, CkrAssertionError) and exc.rv in error_rvs


def is_known_refusal(
    exc: BaseException, refusal_rvs: set[Any] | frozenset[Any] | tuple[Any, ...]
) -> bool:
    """`is_known_error` for the refusal of a valid request, see `lists_refusal`.

    Do not use it before a skip, or where the module has to refuse the request: a
    vendor-defined code proves neither a missing feature nor the right reason.
    """
    return isinstance(exc, CkrAssertionError) and lists_refusal(exc.rv, refusal_rvs)


def _matched_ckr_name(exc: BaseException, known_ckrs: Any) -> str | None:
    """Return the CKR name that matched ``exc``, or None if no match.

    Only :class:`CkrAssertionError` carries trusted return-value identity.
    """
    if not isinstance(exc, CkrAssertionError) or not lists_refusal(exc.rv, known_ckrs):
        return None
    return ckr_name(exc.rv)


def asked_for(exc: BaseException) -> str:
    """The attributes of a refused key generation, as an addition to a text, or nothing."""
    from pkcs11_check.raw.recipes import ASKED_FOR

    notes = [note for note in getattr(exc, "__notes__", ()) if note.startswith(ASKED_FOR)]
    return f" ({notes[0]})" if notes else ""


def xfail_if_known_ckr(
    exc: Exception,
    known_ckrs: set[Any] | tuple[Any, ...] | frozenset[Any],
    msg: str,
    *,
    genuine: bool = True,
    holds_valid_key: bool = False,
) -> None:
    """xfail if ``exc`` corresponds to a known CKR, otherwise re-raise.

    Matches the ``CkrAssertionError.rv`` value, and a vendor-defined code where the list
    takes a refusal without a reason, see `lists_refusal`.

    Use this instead of ``except (AssertionError, Exception): pytest.xfail(...)``
    so that only specific CKR failures become expected failures, while
    Python coding bugs and wrong-output assertions propagate as real failures.

    Args:
        exc: The caught exception.
        known_ckrs: Iterable of CKR integer values to match against.
        msg: Message for pytest.xfail if a known CKR is matched.
        genuine: Whether the data of the request is right, as it is in a valid request. A
            code that calls it invalid is then a wrong result, in ``known_ckrs`` or not. False
            is for a request that the module may refuse, or has to: what worked before with
            other data says nothing about it, see `_genuine_data.may_be_refused`.
        holds_valid_key: See `_genuine_data.calls_data_invalid`.

    A valid request to sign that is refused with CKR_DATA_LEN_RANGE matches always, see
    `_size_limit.signs_no_such_length`. A valid request for a key of a parameter set that the
    token does not have is a skip, see `_parameter_sets`. Nothing matches a refusal for the
    length that `large_request` judges itself.
    """
    if is_judged_by_its_size(exc):
        raise exc
    if genuine:
        fail_if_called_invalid(exc, label=msg, holds_valid_key=holds_valid_key)
        if (absent := _parameter_sets.skip_reason(exc)) is not None:
            pytest.skip(absent)
    matched = _matched_ckr_name(exc, known_ckrs)
    if matched is None and genuine and signs_no_such_length(exc):
        matched = ckr_name(int(CKR_DATA_LEN_RANGE))
        msg = f"{msg} for a message of this length"
    if matched is not None:
        from pkcs11_check import classification as C

        if not genuine:
            may_be_refused(exc)
        rv = getattr(exc, "rv", None)
        C.classify(
            "not_operational",
            label=msg,
            actual=rv if rv is not None else matched,
            summary=f"{msg}: {matched}{asked_for(exc)}",
        )
        return  # classify() raises XFailed; defensive
    raise  # Not a known CKR -- propagate as real failure


class _NoSummarySentinel:
    """Sentinel type: no summary override -- use the per-arm default text.

    The negative-RV record form needs three summary modes: the raising form's
    per-arm texts (explicit for the accept/vendor/undefined arms, template for
    other clean rejects), template summaries for every arm, and one explicit
    string for every arm. ``None`` already means "template summary" in
    ``record_as``/``classify``, so a bare ``summary=None`` default cannot serve
    both the per-arm default and the template mode; this sentinel marks the
    per-arm default. It never crosses modules: callers select template mode
    with the public ``summary=None`` spelling.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return "_NO_SUMMARY"


_NO_SUMMARY = _NoSummarySentinel()


def _negative_rv_unexpected_arm(
    rv: int,
    expected_rvs: tuple[Any, ...] | set[Any] | frozenset[Any],
    *,
    label: str,
    kind: str | None,
) -> tuple[str, str | None, str | None]:
    """Pure decision for an unexpected reject (``rv`` is neither OK nor expected).

    Returns ``(reason, kind, default_summary)``: vendor-defined codes stay
    ``nonspec_reject`` xfails with explicit text, undefined CK_RV values are
    metadata ``self_contradiction`` fails with explicit text, and other clean
    rejects are ``nonspec_reject`` xfails with a template summary (``None``).
    """
    expected_names = [ckr_name(c) for c in expected_rvs]
    if is_vendor_defined_ckr(rv):
        return (
            "nonspec_reject",
            kind,
            f"{label}: rejected with vendor-defined CK_RV {ckr_name(rv)}, "
            f"expected {expected_names}",
        )
    if not is_standard_ckr(rv):
        # An undefined CK_RV is a return-value-contract violation: the module returned
        # a value outside the defined PKCS#11 CK_RV enum (metadata-class
        # self-inconsistency).  Force kind="metadata" so the verdict is fail/HIGH
        # (not escalated to CRITICAL by a crypto kind), and never emit the reserved
        # backlog-gate marker (that reason belongs only to the plugin runtime gate).
        return (
            "self_contradiction",
            "metadata",
            f"{label}: rejected with undefined CK_RV {ckr_name(rv)}, expected {expected_names}",
        )
    if not expected_names:
        return (
            "nonspec_reject",
            kind,
            f"{label}: refused with {ckr_name(rv)}, which does not fit this request",
        )
    return ("nonspec_reject", kind, None)


def _negative_rv_entry(
    reason: str,
    *,
    kind: str | None,
    label: str,
    operation: str | None,
    mechanism: str | None,
    expected: tuple[Any, ...],
    actual: object,
    summary: str | None,
) -> _classification.Classification:
    """Shared constructor: the ONE record call for every negative-RV arm.

    ``summary=None`` keeps the ``record_as`` meaning (template summary);
    explicit-text arms pass their strings. Returns the recorded
    classification; raising callers then raise it via ``raise_for_record``
    without re-recording, so emission stays exactly-once.
    """
    from pkcs11_check import classification as C

    return C.record_as(
        reason,
        kind=kind,
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=expected,
        actual=actual,
        summary=summary,
    )


def _says_write_protected_first(rv: int, expected_rvs: Any) -> bool:
    """Whether a write-protected token refused a write in a read-only session.

    v3.2, 5.1.6: CKR_TOKEN_WRITE_PROTECTED "has higher priority than CKR_SESSION_READ_ONLY".
    """
    from pkcs11_check.raw import write_protection

    return (
        rv == CKR_TOKEN_WRITE_PROTECTED
        and CKR_SESSION_READ_ONLY in expected_rvs
        and write_protection.refused_only_writes()
    )


def negative_rv_record(
    rv: int,
    expected_rvs: tuple[Any, ...] | set[Any] | frozenset[Any],
    *,
    label: str,
    allow_ok: bool = False,
    kind: str | None = None,
    operation: str | None = None,
    mechanism: str | None = None,
    summary: str | None | _NoSummarySentinel = _NO_SUMMARY,
) -> _classification.Classification | None:
    """Record-form negative classifier: return the record instead of raising.

    Mirrors ``classify_negative_rv`` arm for arm, but returns the
    ``Classification`` (already appended to the collector by ``record_as``) so
    deferred reducers can retain it and raise the terminal later via
    ``raise_for_record``. Returns ``None`` -- emitting nothing -- on the pass
    arm (``rv`` expected); ``allow_ok`` applies only to ``CKR_OK``.

    ``summary`` selects the per-arm text: the ``_NO_SUMMARY`` default reuses
    the raising form's texts, ``None`` selects template summaries for every
    arm (the deferred consumers' no-summary mode), and an explicit string
    overrides every arm.
    """
    if rv == CKR_OK:
        if allow_ok:
            return None
        accepted_summary: str | None
        if isinstance(summary, _NoSummarySentinel):
            accepted_summary = f"{label}: accepted invalid (CKR_OK) -- must reject"
        else:
            accepted_summary = summary
        return _negative_rv_entry(
            "accepted_invalid",
            kind=kind,
            label=label,
            operation=operation,
            mechanism=mechanism,
            expected=tuple(expected_rvs),
            actual=rv,
            summary=accepted_summary,
        )
    if rv in expected_rvs or _says_write_protected_first(rv, expected_rvs):
        return None
    reason, arm_kind, default_summary = _negative_rv_unexpected_arm(
        rv, expected_rvs, label=label, kind=kind
    )
    resolved = default_summary if isinstance(summary, _NoSummarySentinel) else summary
    return _negative_rv_entry(
        reason,
        kind=arm_kind,
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=tuple(expected_rvs),
        actual=rv,
        summary=resolved,
    )


def classify_negative_rv(
    rv: int,
    expected_rvs: tuple[Any, ...] | set[Any] | frozenset[Any],
    *,
    label: str,
    allow_ok: bool = False,
    kind: str | None = None,
    operation: str | None = None,
    mechanism: str | None = None,
) -> None:
    """Raw-rv negative classifier (provider-general 3-way).

    For negative ops at sites NOT in the ckr/ table that carry the raw return
    value directly:

    - ``CKR_OK`` -> ``fail`` (the module accepted an invalid/forbidden op),
      unless ``allow_ok`` is set for the rare case where success is tolerable.
    - ``rv in expected_rvs`` -> ``pass`` (spec-correct rejection).
    - any other clean reject code -> ``xfail`` (honest non-spec deviation,
      noted for later investigation).

    Per the classification model: only a crypto-correctness break or
    self-contradiction warrants ``fail``; a different honest reject code is
    ``xfail``. This helper decides direction by the model, never to silence a
    finding.

    ``operation``/``mechanism`` land on the emitted record, overriding any
    ambient context; when absent the ambient context still applies.
    """
    from pkcs11_check import classification as C

    record = negative_rv_record(
        rv,
        expected_rvs,
        label=label,
        allow_ok=allow_ok,
        kind=kind,
        operation=operation,
        mechanism=mechanism,
    )
    if record is not None:
        C.raise_for_record(record)


def fail_for_a_vendor_code(rv: int, expected: int, *, label: str, operation: str) -> None:
    """Fail if a vendor code came where a client needs exactly ``expected`` to go on.

    CKR_NO_EVENT, CKR_USER_ALREADY_LOGGED_IN and CKR_BUFFER_TOO_SMALL are no refusals but
    answers of a protocol. Call this before the test judges the other codes.
    """
    if is_vendor_defined_ckr(rv):
        _classification.fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=label,
            operation=operation,
            inherit_mechanism=False,
            expected=expected,
            actual=rv,
            summary=f"{label}: {operation} returned {refusal_name(rv)}, but a client needs "
            f"{ckr_name(int(expected))} to go on",
        )


# Errors of the module itself: none of them says anything about the request.
_MODULE_FAULT_RVS = (
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_REMOVED,
    CKR_GENERAL_ERROR,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TOKEN_NOT_PRESENT,
    *NO_ROOM_RVS,
)

# The refusals that a changed AEAD message gets.
AEAD_CHANGED_DATA_RVS = (
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
)


def is_refusal_without_a_reason(rv: int) -> bool:
    """An undefined code, or an error of the module: no sign that a change was detected."""
    return rv in _MODULE_FAULT_RVS or is_undefined_ckr(rv)


def classify_refusal(
    rv: int,
    expected_rvs: tuple[Any, ...] | set[Any] | frozenset[Any] = (),
    *,
    label: str,
    allow_ok: bool = False,
    kind: str | None = None,
    operation: str | None = None,
    mechanism: str | None = None,
    any_reason: bool = False,
) -> None:
    """Judge a call that had to be refused, where the exact code is not the question.

    Every standard code that can be about the request passes. ``CKR_OK``, an undefined code
    and an error of the module itself go to :func:`classify_negative_rv`. ``CKR_FUNCTION_FAILED``
    passes as well: correct modules use it when a lower layer only says "failed".

    A vendor code may mean "busy", so it does not prove that the module saw a wrong signature
    or a missing permission. It is recorded as an expected failure, and the test goes on to its
    other checks. With ``any_reason`` the test only wants to know that the module does not do
    something weak. Every refusal is right then, and a note names the vendor code.
    """
    if is_vendor_defined_ckr(rv):
        if any_reason:
            from pkcs11_check.compliance import ComplianceLevel, note

            note(f"refused with {refusal_name(rv)}", ComplianceLevel.VENDOR, test_id=label)
            return
        negative_rv_record(
            rv,
            expected_rvs,
            label=label,
            kind=kind,
            operation=operation,
            mechanism=mechanism,
            summary=f"{label}: refused with {refusal_name(rv)}, so the reason is unproven",
        )
        return
    if rv == CKR_OK or is_refusal_without_a_reason(rv):
        classify_negative_rv(
            rv,
            expected_rvs,
            label=label,
            allow_ok=allow_ok,
            kind=kind,
            operation=operation,
            mechanism=mechanism,
        )


def skip_refused(
    rv: int, reason: str, *, label: str, operation: str, mechanism: str | None = None
) -> NoReturn:
    """Skip because a request that a token may refuse was refused, or the test cannot go on.

    That needs a code that can be about the request. An undefined code is a failure. An error
    of the module itself, or one that gives no reason, is an expected failure: it does not show
    a missing feature.
    """
    from pkcs11_check import classification as C

    fault = is_refusal_without_a_reason(rv)
    if rv != CKR_OK and (fault or gives_no_reason(rv)):
        # The collector turns an undefined code into a failure.
        why = ", which is no refusal of the request" if fault else ""
        C.classify(
            "not_operational",
            label=label,
            operation=operation,
            mechanism=mechanism,
            inherit_mechanism=mechanism is not None,
            actual=rv,
            summary=f"{label}: {operation} returned {refusal_name(rv)}{why}",
        )
    pytest.skip(reason)


def assert_no_module_fault(rv: int, label: str, *, of_bad_request: bool = False) -> None:
    """An error that is not about the request is no answer to it: fail.

    CKR_FUNCTION_FAILED is a clean refusal that gives no reason, so it is none of these. The
    same is true of CKR_GENERAL_ERROR ``of_bad_request``, a request that the module has to
    refuse: the refusal is right and only the code is poor. The caller judges it afterwards.
    """
    if of_bad_request and rv == CKR_GENERAL_ERROR:
        return
    assert rv not in _MODULE_FAULT_RVS, (
        f"{label}: the module reports a fault of its own: {ckr_name(rv)}"
    )


def _classify_unexpected_clean_rv(
    rv: int,
    expected_rvs: tuple[Any, ...] | set[Any] | frozenset[Any],
    *,
    label: str,
    kind: str | None = None,
    operation: str | None = None,
    mechanism: str | None = None,
) -> None:
    from pkcs11_check import classification as C

    reason, arm_kind, default_summary = _negative_rv_unexpected_arm(
        rv, expected_rvs, label=label, kind=kind
    )
    record = _negative_rv_entry(
        reason,
        kind=arm_kind,
        label=label,
        operation=operation,
        mechanism=mechanism,
        expected=tuple(expected_rvs),
        actual=rv,
        summary=default_summary,
    )
    C.raise_for_record(record)


def reject_or_classify(
    exc: BaseException | None,
    expected_rvs: tuple[Any, ...] | set[Any] | frozenset[Any],
    *,
    label: str,
    kind: str | None = None,
    operation: str | None = None,
    mechanism: str | None = None,
) -> None:
    """Recipe-site negative classifier (exception-shaped, provider-general 3-way).

    For recipe call sites that *raise* a ``CkrAssertionError`` on reject and
    *return* on success (so there is no raw ``rv`` to inspect):

    - ``exc is None`` means the operation SUCCEEDED (accepted the invalid /
      forbidden input) -> ``fail``.
    - a caught error whose ``rv`` is in ``expected_rvs`` -> ``pass`` (spec-correct
      rejection).
    - any other clean reject code -> ``xfail`` (honest non-spec deviation).

    With no ``expected_rvs`` the request is a valid one: a code that calls its data invalid
    is a wrong result.

    Mirrors ``classify_negative_rv`` for the exception path, reusing
    ``is_known_error`` for the match. ``operation``/``mechanism`` land on the
    emitted record, overriding any ambient context.
    """
    from pkcs11_check import classification as C

    if exc is None:
        record = _negative_rv_entry(
            "accepted_invalid",
            kind=kind,
            label=label,
            operation=operation,
            mechanism=mechanism,
            expected=tuple(expected_rvs),
            actual="CKR_OK",
            summary=f"{label}: accepted invalid (CKR_OK) -- must reject",
        )
        C.raise_for_record(record)
        return
    if not isinstance(exc, CkrAssertionError):
        raise exc
    if is_known_error(exc, expected_rvs):
        return
    if not expected_rvs:
        fail_if_called_invalid(exc, label=label)
    _classify_unexpected_clean_rv(
        exc.rv,
        expected_rvs,
        label=label,
        kind=kind,
        operation=operation,
        mechanism=mechanism,
    )


def classify_policy_enforcement(*, claimed: bool, violated: bool, label: str) -> None:
    """Policy attribute/permission self-contradiction classifier.

    Args:
        claimed: the module reported the protective attribute back (e.g. a
            ``CKA_SENSITIVE=True`` key reads back ``CKA_SENSITIVE=True``).
        violated: the protection was breached (e.g. the sensitive value was
            readable, or an escalation was reflected).

    - not ``claimed`` -> ``xfail`` (honest non-support of an optional protection;
      provider-dependent, noted for later).
    - ``claimed`` and ``violated`` -> ``fail`` (the module claimed the protection
      then violated it -- a self-contradiction, broken for any provider).
    - ``claimed`` and not ``violated`` -> ``pass``.
    """
    from pkcs11_check import classification as C

    if claimed and not violated:
        return
    if not claimed:
        C.classify(
            "honest_deviation",
            kind="policy",
            label=label,
            summary=f"{label}: module does not claim the protection (honest non-support)",
        )
        return
    C.classify(
        "self_contradiction",
        kind="policy",
        label=label,
        summary=f"{label}: claimed the protection then violated it (self-contradiction)",
    )


def classify_lifecycle_refusal(rv: int, *, operation: str) -> None:
    """Report a lifecycle call, such as ``C_Finalize``, that had to succeed but did not.

    ``CKR_OK`` passes. A defined error is a clean refusal (``xfail``), and a
    value that is not a CK_RV fails.
    """
    record = lifecycle_refusal_record(rv, operation=operation)
    if record is not None:
        _classification.raise_for_record(record)


def lifecycle_refusal_record(rv: int, *, operation: str) -> _classification.Classification | None:
    """Record what :func:`classify_lifecycle_refusal` reports, without ending the test."""
    if rv == CKR_OK:
        return None
    defined = is_standard_ckr(rv) or is_vendor_defined_ckr(rv)
    return _classification.record_as(
        "not_operational" if defined else "self_contradiction",
        kind=None if defined else "metadata",
        label=operation,
        operation=operation,
        inherit_mechanism=False,
        expected=CKR_OK,
        actual=rv,
        summary=f"{operation} returned {ckr_name(rv)}; expected CKR_OK",
    )


def require_key_handle(handle: int) -> int:
    """Return the handle of a key that was just generated; handle 0 means there is none."""
    if handle == 0:
        _classification.fail_as(
            "self_contradiction",
            kind="lifecycle",
            label="C_GenerateKey",
            operation="C_GenerateKey",
            summary="C_GenerateKey returned CKR_OK with object handle 0, which is never valid",
        )
    return handle


def classify_lifecycle_effect(
    *, claimed_success: bool, effect_observed: bool, label: str, label_tells_all: bool = False
) -> None:
    """Lifecycle/state self-contradiction classifier.

    Args:
        claimed_success: the prior operation returned ``CKR_OK`` (e.g. a
            ``C_DestroyObject`` claimed the object destroyed, or a read-only
            ``C_SetAttributeValue`` claimed the write succeeded).
        effect_observed: the contradicting effect was seen (e.g. the destroyed
            object's tagged content survived, or the read-only value actually
            changed).
        label_tells_all: the label says already what contradicts what. The usual text speaks
            of claimed success, which is wrong after a call that returned an error.

    - not ``claimed_success`` -> ``xfail`` (prior op did not claim success; the
      module honestly declined, so no contradiction).
    - ``claimed_success`` and ``effect_observed`` -> ``fail`` (success claimed then
      contradicted -- a self-contradiction).
    - ``claimed_success`` and not ``effect_observed`` -> ``pass``.
    """
    from pkcs11_check import classification as C

    if claimed_success and not effect_observed:
        return
    if not claimed_success:
        C.classify(
            "honest_deviation",
            kind="lifecycle",
            label=label,
            summary=f"{label}: prior operation did not claim success",
        )
        return
    C.classify(
        "self_contradiction",
        kind="lifecycle",
        label=label,
        summary=label
        if label_tells_all
        else f"{label}: success claimed then contradicted (self-contradiction)",
    )


def classify_discrimination(*, valid_accepted: bool, invalid_outcome: Any, label: str) -> None:
    """Outcome-based discrimination classifier (Pillar 2, guardrails D1-D5).

    For integrity/forgery/type-confusion negative tests where the spec mandates no
    specific failure code: the verdict is the security EFFECT, not the CKR named.

    Args:
        valid_accepted: the un-tampered operation succeeded AND its result was verified
            (a real, material-checked positive leg). Advertised-but-not-operational
            positive legs are routed to xfail by the caller BEFORE this call (Pillar-2 D5); a
            ``False`` here means CKR_OK-but-wrong/unverifiable output -- a real break.
        invalid_outcome: the invalid leg's outcome -- either the caught exception, or the
            produced object (handle/bytes) when the module ACCEPTED the bad input.
            A ``CkrAssertionError`` (clean ``.rv``) -> rejected (any standard code, Pillar-2
            D3; see `classify_refusal` for a vendor code). Any other
            exception (no ``.rv``) -> re-raised (Pillar-2 D2: a harness/ctypes bug, not detection).
            A produced object (not an exception) -> accepted -> break.
    """
    if isinstance(invalid_outcome, CkrAssertionError):
        invalid_rejected = True
    elif isinstance(invalid_outcome, BaseException):
        raise invalid_outcome
    else:
        invalid_rejected = False

    if not valid_accepted:
        from pkcs11_check import classification as C

        C.classify(
            "accepted_invalid",
            kind="crypto",
            label=label,
            summary=(
                f"{label}: the valid/un-tampered operation did not verify -- cannot "
                "distinguish 'detected tampering' from 'cannot do the operation'"
            ),
        )
    if not invalid_rejected:
        from pkcs11_check import classification as C

        C.classify(
            "accepted_invalid",
            kind="crypto",
            label=label,
            summary=f"{label}: accepted the tampered/forged/confused input (security break)",
        )
    else:
        classify_refusal(invalid_outcome.rv, label=label, kind="crypto")


def destroy_returned_handles(rs: Any, *handles: int) -> None:
    """Destroy a sequence of object handles, silently skipping zeros and errors."""
    from pkcs11_check.raw.recipes import destroy_quietly

    for handle in handles:
        if handle:
            destroy_quietly(rs.raw, rs.sh, int(handle))


def skip_if_mech_param_unsupported(exc: BaseException, context: str) -> None:
    """pytest.skip if ``exc`` carries one of MECH_PARAM_UNSUPPORTED_ERRORS, else re-raise.

    Provider-generated IV / nonce / wrap-output parameter conventions are
    allowed to be rejected even when the base mechanism is advertised; this
    helper turns those rejections into a clean skip while letting other
    failures propagate as real findings.

    Prefers exact ``CkrAssertionError.rv`` matching when present (via
    ``is_known_error``).
    """
    if is_known_error(exc, MECH_PARAM_UNSUPPORTED_ERRORS):
        pytest.skip(f"{context} not supported: {exc}")
    raise exc


def assert_correct(
    *,
    actual: object,
    expected: object,
    label: str,
    operation: str | None = None,
    mechanism: str | None = None,
    source: str | None = None,
    vector_id: str | None = None,
    kind: str = "crypto",
    inherit_mechanism: bool = True,
    on_compared: Callable[[], None] | None = None,
    final_comparison: bool = True,
) -> None:
    """KAT correctness check: equal values pass; a mismatch is wrong_result.

    On mismatch, emits a ``wrong_result`` classification record and raises
    ``pytest.fail`` via :func:`pkcs11_check.classification.classify`. ``kind``
    selects the verdict family (default ``"crypto"`` -- the common case for KAT
    outputs; pass ``"metadata"`` for a non-crypto attribute-value verdict).
    Pass ``inherit_mechanism=False`` for mechanism-free readbacks so the
    record cannot inherit a stale mechanism from the calling test.
    When supplied, notify the caller once an equality decision exists,
    including a mismatch. In a chain, an intermediate match is not a
    terminal decision. A comparison that raises is not a decision.
    """
    from pkcs11_check import classification as C

    matches = bool(actual == expected)
    if on_compared is not None and (final_comparison or not matches):
        on_compared()
    if matches:
        return
    C.classify(
        "wrong_result",
        kind=kind,
        label=label,
        operation=operation,
        mechanism=mechanism,
        inherit_mechanism=inherit_mechanism,
        source=source,
        vector_id=vector_id,
        summary=f"{label}: output does not match known answer",
    )


# In-range advertised op that then refuses: the module advertised this exact
# size/mech and then said it cannot do it. Narrow on purpose -- GENERAL_ERROR /
# DEVICE_ERROR / wrong-output / crash are excluded and stay hard findings
# (DEVICE_ERROR can mask a crypto failure on some modules). Same narrow-explicit-reject-set
# pattern as _DIGEST_OP_REJECT_RVS (digest/test_sha3, test_crossverify).
_IN_RANGE_NOT_OPERATIONAL_RVS: tuple[int, ...] = (
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
)


def skip_unless_capability(
    rs: Any,
    mechanism: int,
    *,
    key_size: int | None = None,
    operation: int | None = None,
) -> None:
    """Skip a functional test when the (mechanism, key_size, operation) is not
    advertised IN_RANGE. Judged per (key_size, operation): a multi-size caller
    invokes this per size, so in-range sizes still run -- no wholesale skip.
    """
    verdict = capability_for(rs, mechanism, key_size=key_size, operation=operation)
    if verdict is Capability.IN_RANGE:
        return
    pytest.skip(
        f"{ckm_name(mechanism)} not advertised for "
        f"(key_size={key_size}, operation={operation}): {verdict.value}"
    )


def route_in_range_not_operational(
    exc: BaseException,
    *,
    label: str,
    mechanism: str,
    key_size: int | None,
    operation: str | None,
) -> None:
    """For an IN_RANGE op that then cleanly refused: route FNS/KEY_SIZE_RANGE/
    MECHANISM_INVALID to the advertised-but-not-operational xfail, carrying the
    capability verdict for the report audit. Any other code re-raises (finding).
    """
    rv = getattr(exc, "rv", None)
    if rv is None or rv not in _IN_RANGE_NOT_OPERATIONAL_RVS:
        raise exc
    from pkcs11_check import classification as C

    C.classify(
        "not_operational",
        label=not_operational_reason(label, ckr_name(rv)),
        operation=operation,
        mechanism=mechanism,
        actual=rv,
        summary=f"{label}: advertised IN_RANGE but not operational ({ckr_name(rv)})",
        detail={"capability_verdict": "IN_RANGE", "key_size": key_size},
    )
