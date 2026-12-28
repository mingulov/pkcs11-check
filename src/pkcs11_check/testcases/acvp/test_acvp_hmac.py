"""NIST ACVP HMAC test vectors - SHA-2, SHA-3 MACs.

Tests HMAC signature generation using official NIST ACVP vectors.
Requires: pkcs11-check fetch-data acvp

Skips gracefully if ACVP vectors not cloned or mechanism unavailable.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any, NoReturn

import pytest
from cryptography.hazmat.primitives import hashes, hmac

if TYPE_CHECKING:
    from pkcs11_check._vector_effect import VectorCase

from pkcs11_check.classification import set_mechanism, xfail_as
from pkcs11_check.raw.metadata_std import KEY_TYPE_NAMES
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    sign_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKK_GENERIC_SECRET,
    CKK_SHA3_224_HMAC,
    CKK_SHA3_256_HMAC,
    CKK_SHA3_384_HMAC,
    CKK_SHA3_512_HMAC,
    CKK_SHA224_HMAC,
    CKK_SHA256_HMAC,
    CKK_SHA384_HMAC,
    CKK_SHA512_224_HMAC,
    CKK_SHA512_256_HMAC,
    CKK_SHA512_HMAC,
    CKM_SHA3_224_HMAC,
    CKM_SHA3_256_HMAC,
    CKM_SHA3_384_HMAC,
    CKM_SHA3_512_HMAC,
    CKM_SHA224_HMAC,
    CKM_SHA256_HMAC,
    CKM_SHA384_HMAC,
    CKM_SHA512_224_HMAC,
    CKM_SHA512_256_HMAC,
    CKM_SHA512_HMAC,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._error_tuples import lists_refusal
from pkcs11_check.testcases.acvp.acvp_loader import ACVP_AVAILABLE, load_acvp_vectors
from pkcs11_check.testcases.conftest import (
    assert_correct,
    import_secret_key_negotiated,
)

pytestmark = [pytest.mark.kat, pytest.mark.acvp]

if not ACVP_AVAILABLE:
    pytest.skip(
        "ACVP vectors not cloned (run: pkcs11-check fetch-data acvp)",
        allow_module_level=True,
    )

# ACVP algorithm name -> (CKK key type, CKM mechanism, display name)
_ALG_MAP: dict[str, tuple[int, int, str]] = {
    # SHA-2 HMAC
    "HMAC-SHA2-224-2.0": (CKK_SHA224_HMAC, CKM_SHA224_HMAC, "SHA224_HMAC"),
    "HMAC-SHA2-256-2.0": (CKK_SHA256_HMAC, CKM_SHA256_HMAC, "SHA256_HMAC"),
    "HMAC-SHA2-384-2.0": (CKK_SHA384_HMAC, CKM_SHA384_HMAC, "SHA384_HMAC"),
    "HMAC-SHA2-512-2.0": (CKK_SHA512_HMAC, CKM_SHA512_HMAC, "SHA512_HMAC"),
    # Truncated SHA-2 HMAC (512 -> 224/256)
    "HMAC-SHA2-512-224-2.0": (
        CKK_SHA512_224_HMAC,
        CKM_SHA512_224_HMAC,
        "SHA512_224_HMAC",
    ),
    "HMAC-SHA2-512-256-2.0": (
        CKK_SHA512_256_HMAC,
        CKM_SHA512_256_HMAC,
        "SHA512_256_HMAC",
    ),
    # SHA-3 HMAC
    "HMAC-SHA3-224-2.0": (
        CKK_SHA3_224_HMAC,
        CKM_SHA3_224_HMAC,
        "SHA3_224_HMAC",
    ),
    "HMAC-SHA3-256-2.0": (
        CKK_SHA3_256_HMAC,
        CKM_SHA3_256_HMAC,
        "SHA3_256_HMAC",
    ),
    "HMAC-SHA3-384-2.0": (
        CKK_SHA3_384_HMAC,
        CKM_SHA3_384_HMAC,
        "SHA3_384_HMAC",
    ),
    "HMAC-SHA3-512-2.0": (
        CKK_SHA3_512_HMAC,
        CKM_SHA3_512_HMAC,
        "SHA3_512_HMAC",
    ),
}

_HOST_HASH: dict[str, hashes.HashAlgorithm] = {
    "SHA224_HMAC": hashes.SHA224(),
    "SHA256_HMAC": hashes.SHA256(),
    "SHA384_HMAC": hashes.SHA384(),
    "SHA512_HMAC": hashes.SHA512(),
    "SHA512_224_HMAC": hashes.SHA512_224(),
    "SHA512_256_HMAC": hashes.SHA512_256(),
    "SHA3_224_HMAC": hashes.SHA3_224(),
    "SHA3_256_HMAC": hashes.SHA3_256(),
    "SHA3_384_HMAC": hashes.SHA3_384(),
    "SHA3_512_HMAC": hashes.SHA3_512(),
}


def _whole_mac(vec: dict[str, Any]) -> bytes:
    """What the mechanism has to give: the bytes of the vector, and the rest of the MAC.

    A vector can have the first bytes only, but these mechanisms have no parameter and always
    give the whole MAC (PKCS#11 v3.2, 6.22.4). So a module that cuts it is wrong.
    """
    host = hmac.HMAC(vec["key"], _HOST_HASH[vec["mech_display"]])
    host.update(vec["msg"])
    given: bytes = vec["mac_expected"]
    return given + host.finalize()[len(given) :]


# Maximum vectors per algorithm (None = no limit)
_MAX_PER_ALG: int | None = None

# The broad set remains eligible for the historical not-operational
# verdict. It is not permission to repeat a potentially active operation.
_HMAC_REPORTED_REJECTIONS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
)
_HMAC_SETUP_RETRY_RVS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
)
_HMAC_INIT_RETRY_RVS = (CKR_KEY_SIZE_RANGE, CKR_KEY_TYPE_INCONSISTENT)


def _hmac_key_type_candidates(key_type: int) -> tuple[int, ...]:
    if int(key_type) == int(CKK_GENERIC_SECRET):
        return (int(CKK_GENERIC_SECRET),)
    return (int(key_type), int(CKK_GENERIC_SECRET))


def _hmac_setup_or_sign_refused(
    vec: dict[str, Any],
    exc: CkrAssertionError,
    key_type: int,
    *,
    operation: str,
    setup: bool,
) -> NoReturn:
    role = "import" if setup else "sign"
    key_name = KEY_TYPE_NAMES.get(key_type, f"key type {key_type:#x}")
    asked = f"a {key_name} key of {len(vec['key'])} bytes"
    if not setup:
        asked += f", a message of {len(vec['msg'])} bytes"
    xfail_as(
        "not_operational",
        kind="crypto",
        label=f"{vec['mech_display']}:{role}",
        operation=operation,
        expected=CKR_OK,
        actual=exc.rv,
        summary=f"{operation} for {vec['mech_display']} returned {ckr_name(exc.rv)}: {asked}",
        source=vec.get("_source"),
        vector_id=vec.get("_vector_id"),
        detail={"key_type": key_type, "reported_operation": exc.operation},
    )


def _sign_hmac_with_key_fallback(
    rs: Any,
    vec: dict[str, Any],
    *,
    on_first_attempt: Callable[[], None] | None = None,
    on_negotiation: Callable[[str, int, int], None] | None = None,
    on_unsupported: Callable[[str, str], None] | None = None,
) -> bytes:
    """Try another key type only after explicit clean setup or Init rejection."""
    candidates = _hmac_key_type_candidates(vec["key_type"])
    operation_started = False
    for i, key_type in enumerate(candidates):
        can_retry = i + 1 < len(candidates)
        try:
            key = import_secret_key_negotiated(
                rs,
                key_type,
                vec["key"],
                attrs={
                    CKA_SIGN: True,
                    CKA_TOKEN: False,
                    CKA_SENSITIVE: False,
                },
                purpose="ACVP HMAC key import",
                on_unsupported=None if operation_started else on_unsupported,
            )
        except CkrAssertionError as exc:
            if can_retry and exc.operation == "C_CreateObject" and exc.rv in _HMAC_SETUP_RETRY_RVS:
                if on_negotiation is not None:
                    on_negotiation("C_CreateObject", key_type, exc.rv)
                continue
            if exc.operation != "C_CreateObject" or not lists_refusal(
                exc.rv, _HMAC_REPORTED_REJECTIONS
            ):
                raise
            _hmac_setup_or_sign_refused(vec, exc, key_type, operation=exc.operation, setup=True)

        try:
            if not operation_started and on_first_attempt is not None:
                on_first_attempt()
            operation_started = True
            return sign_single(rs.raw, rs.sh, key, vec["mechanism"], vec["msg"])
        except CkrAssertionError as exc:
            if can_retry and exc.operation == "C_SignInit" and exc.rv in _HMAC_INIT_RETRY_RVS:
                if on_negotiation is not None:
                    on_negotiation("C_SignInit", key_type, exc.rv)
                continue
            # C_Sign (including its size query) and unowned stages may
            # already have started an operation. Never reattempt them.
            stage = exc.operation
            if (
                stage is None
                or stage not in ("C_SignInit", "C_Sign")
                or not lists_refusal(exc.rv, _HMAC_REPORTED_REJECTIONS)
            ):
                raise
            _hmac_setup_or_sign_refused(vec, exc, key_type, operation=stage, setup=False)
        finally:
            if key:
                destroy_quietly(rs.raw, rs.sh, key)

    raise AssertionError("HMAC key fallback exhausted without a terminal outcome")


def _load_hmac_vectors() -> list[tuple[str, dict[str, Any]]]:
    """Load HMAC ACVP vectors from all supported algorithms.

    Returns list of (vec_id, merged_dict) tuples.
    """
    all_vecs = []
    for alg_name, (key_type, mechanism, mech_display) in _ALG_MAP.items():
        vecs = load_acvp_vectors(alg_name)
        # Apply limit if set
        if _MAX_PER_ALG is not None:
            vecs = vecs[:_MAX_PER_ALG]
        for vec in vecs:
            inp = vec["input"]
            exp = vec["expected"]
            tc_id = inp.get("tcId", 0)
            # An explicit empty msg (msgLen=0) is a positive vector; an absent
            # or non-string msg, or an empty msg whose stated length is not
            # zero, is an inconsistent fixture, never a synthesized input.
            if "msg" not in inp or not isinstance(inp.get("msg"), str):
                raise ValueError(
                    f"ACVP HMAC msg missing or not a string for {alg_name} tcId={tc_id}"
                )
            if "msgLen" not in inp:
                raise ValueError(f"ACVP HMAC msgLen missing for {alg_name} tcId={tc_id}")
            msg_hex: str = inp["msg"]
            if not msg_hex and inp.get("msgLen") != 0:
                raise ValueError(
                    f"ACVP HMAC empty msg with msgLen={inp.get('msgLen')!r} "
                    f"for {alg_name} tcId={tc_id}"
                )
            # Key and mac get the same loud contract as msg: unlike msg, an
            # empty key or mac is never a restored positive vector, so it is
            # malformed too. Silent drops here would hide fixture corruption.
            if "key" not in inp or not isinstance(inp.get("key"), str):
                raise ValueError(
                    f"ACVP HMAC key missing or not a string for {alg_name} tcId={tc_id}"
                )
            key_hex: str = inp["key"]
            if not key_hex:
                raise ValueError(f"ACVP HMAC empty key for {alg_name} tcId={tc_id}")
            if "keyLen" not in inp:
                raise ValueError(f"ACVP HMAC keyLen missing for {alg_name} tcId={tc_id}")
            if "mac" not in exp or not isinstance(exp.get("mac"), str):
                raise ValueError(
                    f"ACVP HMAC mac missing or not a string for {alg_name} tcId={tc_id}"
                )
            mac_expected_hex: str = exp["mac"]
            if not mac_expected_hex:
                raise ValueError(f"ACVP HMAC empty mac for {alg_name} tcId={tc_id}")
            if "macLen" not in inp:
                raise ValueError(f"ACVP HMAC macLen missing for {alg_name} tcId={tc_id}")

            # Decoded lengths rule: bytes.fromhex ignores whitespace, so a
            # whitespace-only key/mac decodes empty, and a stated length in
            # bits must be a true int matching the decoded width. All three
            # lengths are required above whenever their data is carried, so
            # no default is invented here; an empty msg with msgLen=0 stays
            # a positive vector. Non-hex text raises naming the field,
            # algorithm, and tcId, never a bare fromhex error.
            field_bytes: dict[str, bytes] = {}
            for field, hex_text in (
                ("key", key_hex),
                ("msg", msg_hex),
                ("mac", mac_expected_hex),
            ):
                try:
                    field_bytes[field] = bytes.fromhex(hex_text)
                except ValueError as exc:
                    raise ValueError(
                        f"ACVP HMAC {field} is not valid hex for {alg_name} tcId={tc_id}"
                    ) from exc
            key_bytes = field_bytes["key"]
            if not key_bytes:
                raise ValueError(f"ACVP HMAC empty key for {alg_name} tcId={tc_id}")
            msg_bytes = field_bytes["msg"]
            mac_bytes = field_bytes["mac"]
            if not mac_bytes:
                raise ValueError(f"ACVP HMAC empty mac for {alg_name} tcId={tc_id}")
            for field, stated, decoded in (
                ("keyLen", inp["keyLen"], key_bytes),
                ("msgLen", inp["msgLen"], msg_bytes),
                ("macLen", inp["macLen"], mac_bytes),
            ):
                if isinstance(stated, bool) or not isinstance(stated, int):
                    raise ValueError(
                        f"ACVP HMAC {field}={stated!r} is not an int for {alg_name} tcId={tc_id}"
                    )
                if stated != len(decoded) * 8:
                    raise ValueError(
                        f"ACVP HMAC {field}={stated!r} contradicts decoded length "
                        f"{len(decoded) * 8} bits for {alg_name} tcId={tc_id}"
                    )
            key_len_bits = inp["keyLen"]
            mac_len_bits = inp["macLen"]

            merged = {
                "alg": alg_name,
                "key_type": key_type,
                "mechanism": mechanism,
                "mech_display": mech_display,
                "key": key_bytes,
                "key_len_bits": key_len_bits,
                "msg": msg_bytes,
                "mac_len_bits": mac_len_bits,
                "mac_expected": mac_bytes,
                "tc_id": tc_id,
                "_source": vec.get("_source"),
                "_vector_id": vec.get("_vector_id"),
            }
            vec_id = f"{alg_name}-tc{tc_id}"
            all_vecs.append((vec_id, merged))

    return all_vecs


_ALL_HMAC_VECTORS = _load_hmac_vectors()


# One independently imported input and one expected answer per node.
# Keep the entire negotiated fallback sequence inside its owning case.
@pytest.mark.independent_vector
@pytest.mark.parametrize("vec_id,vec", _ALL_HMAC_VECTORS, ids=[v[0] for v in _ALL_HMAC_VECTORS])
def test_acvp_hmac(
    p11_module_session: Any,
    vec_id: str,
    vec: dict[str, Any],
    p11_vector: VectorCase,
    request: pytest.FixtureRequest,
) -> None:
    """HMAC generation from NIST ACVP vectors.

    Tests that the PKCS#11 module can correctly compute HMAC MACs using
    standard SHA-2 and SHA-3 algorithms. A vector has the first macLen bits.
    """
    rs = p11_module_session
    if not rs.has_mechanism(vec["mech_display"]):
        p11_vector.unsupported_mechanism(vec["mech_display"], int(vec["mechanism"]))

    set_mechanism(vec["mech_display"], operation="C_Sign", expect_success=True)

    p11_vector.prepare()
    negotiation: list[dict[str, str | int]] = []

    def note(stage: str, key_type: int, rv: int) -> None:
        negotiation.append({"operation": stage, "key_type": key_type, "ckr": ckr_name(rv)})

    try:
        mac = _sign_hmac_with_key_fallback(
            rs,
            vec,
            on_first_attempt=p11_vector.begin,
            on_negotiation=note,
            on_unsupported=p11_vector.unsupported_function,
        )
    finally:
        if negotiation:
            request.node.user_properties.append(
                (
                    "pkcs11_acvp_hmac_key_negotiation_v1",
                    {"schema": 1, "vector_id": vec_id, "refused_attempts": negotiation},
                )
            )

    assert_correct(
        actual=mac,
        expected=_whole_mac(vec),
        label=f"{vec['mech_display']}:C_Sign KAT {vec_id}",
        operation="C_Sign",
        mechanism=vec["mech_display"],
        source=vec.get("_source"),
        vector_id=vec.get("_vector_id"),
        on_compared=p11_vector.checked,
    )
