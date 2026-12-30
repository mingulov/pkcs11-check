"""NIST ACVP signatures over a hashed message: HashSLH-DSA for each hash, contexts for both.

FIPS 204 section 5.4 and FIPS 205 section 10.2. The signature covers the context, so the same
signature is wrong under every other one. The mechanism that gets the digest and the one that
hashes the message itself have to accept the same signature.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.pack_mechanisms import mech_hash_sign_context, mech_sign_context
from pkcs11_check.raw.recipes import destroy_quietly, import_pqc_public_key, verify_single
from pkcs11_check.raw.types_std import (
    CKA_VERIFY,
    CKF_VERIFY,
    CKK_ML_DSA,
    CKK_SLH_DSA,
    CKM_HASH_ML_DSA,
    CKM_HASH_SLH_DSA,
    CKM_HASH_SLH_DSA_SHA3_224,
    CKM_HASH_SLH_DSA_SHA3_256,
    CKM_HASH_SLH_DSA_SHA3_384,
    CKM_HASH_SLH_DSA_SHA3_512,
    CKM_HASH_SLH_DSA_SHA224,
    CKM_HASH_SLH_DSA_SHA256,
    CKM_HASH_SLH_DSA_SHA384,
    CKM_HASH_SLH_DSA_SHA512,
    CKM_HASH_SLH_DSA_SHAKE128,
    CKM_HASH_SLH_DSA_SHAKE256,
    CKM_SHA3_224,
    CKM_SHA3_256,
    CKM_SHA3_384,
    CKM_SHA3_512,
    CKM_SHA224,
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
)
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._local_verify import ml_dsa_public_key_length
from pkcs11_check.testcases._parameter_sets import skip_if_never_offered
from pkcs11_check.testcases._signature_policy import (
    judge_refused_genuine,
    require_rejected,
    signature_rejected_or_xfail,
)
from pkcs11_check.testcases.acvp._mldsa_helpers import (
    _ML_DSA_PARAM_MAP,
    get_mldsa_mechanism,
)
from pkcs11_check.testcases.acvp.acvp_loader import (
    ACVP_AVAILABLE,
    load_acvp_vectors,
    require_explicit_test_passed,
)
from pkcs11_check.testcases.acvp.test_acvp_slhdsa import _PARAM_SET_MAP, _SLH_DSA_PUBKEY_LEN
from pkcs11_check.testcases.conftest import skip_unless_mechanism_flag

pytestmark = [pytest.mark.pqc, pytest.mark.kat, pytest.mark.acvp]

if not ACVP_AVAILABLE:
    pytest.skip(
        "ACVP vectors not cloned (run: pkcs11-check fetch-data acvp)", allow_module_level=True
    )

HASH_SLH_DSA_OF: dict[str, int] = {
    "SHA2-224": CKM_HASH_SLH_DSA_SHA224,
    "SHA2-256": CKM_HASH_SLH_DSA_SHA256,
    "SHA2-384": CKM_HASH_SLH_DSA_SHA384,
    "SHA2-512": CKM_HASH_SLH_DSA_SHA512,
    "SHA3-224": CKM_HASH_SLH_DSA_SHA3_224,
    "SHA3-256": CKM_HASH_SLH_DSA_SHA3_256,
    "SHA3-384": CKM_HASH_SLH_DSA_SHA3_384,
    "SHA3-512": CKM_HASH_SLH_DSA_SHA3_512,
    "SHAKE-128": CKM_HASH_SLH_DSA_SHAKE128,
    "SHAKE-256": CKM_HASH_SLH_DSA_SHAKE256,
}

#: The hashes that CKM_HASH_ML_DSA and CKM_HASH_SLH_DSA can name with a mechanism for digests.
DIGEST_OF: dict[str, tuple[int, Callable[[bytes], Any]]] = {
    "SHA2-224": (CKM_SHA224, hashlib.sha224),
    "SHA2-256": (CKM_SHA256, hashlib.sha256),
    "SHA2-384": (CKM_SHA384, hashlib.sha384),
    "SHA2-512": (CKM_SHA512, hashlib.sha512),
    "SHA3-224": (CKM_SHA3_224, hashlib.sha3_224),
    "SHA3-256": (CKM_SHA3_256, hashlib.sha3_256),
    "SHA3-384": (CKM_SHA3_384, hashlib.sha3_384),
    "SHA3-512": (CKM_SHA3_512, hashlib.sha3_512),
}


@dataclass(frozen=True)
class Signed:
    """One signature of NIST with its key."""

    vector_id: str
    source: str
    key_type: int
    parameter_set: int
    mechanism: int
    hash_name: str
    public_key: bytes
    message: bytes
    context: bytes
    signature: bytes
    valid: bool


def _hashed(vectors: list[dict[str, Any]]) -> list[Signed]:
    """The rows with a hashed message, the ones with the least data first."""
    found = []
    for vector in vectors:
        group, row = vector["group"], vector["input"]
        if group.get("preHash") != "preHash" or group.get("signatureInterface") != "external":
            continue
        name, answer = row["hashAlg"], vector["expected"]
        is_slh = group["parameterSet"].startswith("SLH")
        kind = "sigVer" if row.get("signature") else "sigGen"
        if name not in HASH_SLH_DSA_OF:
            continue  # PKCS#11 has no mechanism with SHA-512/224 or SHA-512/256
        # The private key of SLH-DSA ends with the public one.
        public_key = row.get("pk") or group.get("pk") or row["sk"][len(row["sk"]) // 2 :]
        sets = _PARAM_SET_MAP if is_slh else _ML_DSA_PARAM_MAP
        found.append(
            Signed(
                vector_id=f"{kind}-{group['parameterSet']}-{name}-tc{row['tcId']}",
                source=f"ACVP SLH-DSA-{kind}-FIPS205" if is_slh else f"ACVP ML-DSA-{kind}-FIPS204",
                key_type=CKK_SLH_DSA if is_slh else CKK_ML_DSA,
                parameter_set=sets[group["parameterSet"]],
                mechanism=HASH_SLH_DSA_OF[name] if is_slh else get_mldsa_mechanism(name),
                hash_name=name,
                public_key=bytes.fromhex(public_key),
                message=bytes.fromhex(row["message"]),
                context=bytes.fromhex(row.get("context", "")),
                signature=bytes.fromhex(row.get("signature") or answer["signature"]),
                valid=kind == "sigGen"
                or require_explicit_test_passed(f"{kind}-{name}", row["tcId"], answer),
            )
        )
    return sorted(found, key=lambda one: len(one.message) + len(one.signature))


def _one_of_each(rows: list[Signed]) -> list[Signed]:
    """A right and a wrong signature for each hash."""
    chosen = {(row.hash_name, row.valid): row for row in reversed(rows)}
    return sorted(chosen.values(), key=lambda row: (row.hash_name, not row.valid))


# Not every hash has a right signature among the rows for a verification.
_SLH_DSA = [
    *_hashed(load_acvp_vectors("SLH-DSA-sigVer-FIPS205")),
    *_hashed(load_acvp_vectors("SLH-DSA-sigGen-FIPS205")),
]
_ML_DSA = _hashed(load_acvp_vectors("ML-DSA-sigVer-FIPS204"))
#: One right signature with a context for each family.
_WITH_CONTEXT = [
    next(row for row in rows if row.valid and row.context and row.hash_name in DIGEST_OF)
    for rows in (_ML_DSA, _SLH_DSA)
    if rows
]


#: Bytes of the public keys of each parameter set.
ML_DSA_KEY_BYTES = frozenset(map(ml_dsa_public_key_length, _ML_DSA_PARAM_MAP.values()))
SLH_DSA_KEY_BYTES = frozenset(_SLH_DSA_PUBKEY_LEN.values())


def _require_mechanism(rs: Any, mechanism: int) -> None:
    if not rs.has_mechanism(str(mechanism).removeprefix("CKM_")):
        pytest.skip(f"{mechanism} not supported")
    skip_unless_mechanism_flag(rs, mechanism, int(CKF_VERIFY))


def _accepts(
    rs: Any,
    row: Signed,
    mechanism: int,
    data: bytes,
    parameter: PackedMechanism | None,
    *,
    genuine: bool,
) -> bool:
    try:
        key = import_pqc_public_key(
            rs.raw,
            rs.sh,
            key_type=row.key_type,
            value=row.public_key,
            parameter_set=row.parameter_set,
            attrs={CKA_VERIFY: True},
        )
    except AssertionError as exc:
        sizes = SLH_DSA_KEY_BYTES if row.key_type == CKK_SLH_DSA else ML_DSA_KEY_BYTES
        skip_if_never_offered(rs, mechanism, exc, len(row.public_key), sizes)
        raise
    try:
        return verify_single(
            rs.raw, rs.sh, key, mechanism, data, row.signature, mech_param=parameter
        )
    except AssertionError as exc:
        if genuine:
            judge_refused_genuine(exc, f"{mechanism}: ACVP signature", vector_id=row.vector_id)
        return signature_rejected_or_xfail(exc, f"{mechanism}: wrong signature")
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _parameter(mechanism: int, context: bytes) -> PackedMechanism | None:
    return mech_sign_context(mechanism, context=context) if context else None


@pytest.mark.parametrize("row", _one_of_each(_SLH_DSA), ids=lambda row: row.vector_id)
def test_hash_slh_dsa_verifies(p11_module_session: Any, row: Signed) -> None:
    rs, mechanism = p11_module_session, row.mechanism
    _require_mechanism(rs, mechanism)
    parameter = _parameter(mechanism, row.context)
    accepted = _accepts(rs, row, mechanism, row.message, parameter, genuine=row.valid)
    if row.valid:
        require_verified(
            accepted,
            mechanism=mechanism,
            made_by="NIST ACVP",
            source=row.source,
            vector_id=row.vector_id,
        )
    else:
        what = f"the wrong signature {row.vector_id}"
        require_rejected(accepted, what=what, mechanism=str(mechanism))


@pytest.mark.parametrize("other", ["no context", "another last byte"])
@pytest.mark.parametrize("row", _WITH_CONTEXT, ids=lambda row: row.vector_id)
def test_a_signature_is_wrong_under_another_context(
    p11_module_session: Any, row: Signed, other: str
) -> None:
    rs, mechanism = p11_module_session, row.mechanism
    _require_mechanism(rs, mechanism)
    changed = row.context[:-1] + bytes([row.context[-1] ^ 1])
    context = b"" if other == "no context" else changed
    parameter = _parameter(mechanism, context)
    accepted = _accepts(rs, row, mechanism, row.message, parameter, genuine=False)
    what = f"a signature with {other} instead of its context"
    require_rejected(accepted, what=what, mechanism=str(mechanism))


@pytest.mark.parametrize("row", _WITH_CONTEXT, ids=lambda row: row.vector_id)
def test_a_digest_verifies_like_its_message(p11_module_session: Any, row: Signed) -> None:
    rs = p11_module_session
    mechanism = CKM_HASH_SLH_DSA if row.key_type == CKK_SLH_DSA else CKM_HASH_ML_DSA
    _require_mechanism(rs, mechanism)
    digest, function = DIGEST_OF[row.hash_name]
    parameter = mech_hash_sign_context(mechanism, digest, context=row.context)
    data = function(row.message).digest()
    require_verified(
        _accepts(rs, row, mechanism, data, parameter, genuine=True),
        mechanism=mechanism,
        made_by="NIST ACVP",
        source=row.source,
        vector_id=row.vector_id,
    )
