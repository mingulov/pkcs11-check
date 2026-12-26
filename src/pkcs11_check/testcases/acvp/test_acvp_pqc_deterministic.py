"""The bytes of deterministic ML-DSA and SLH-DSA signatures, from NIST ACVP.

With CKH_DETERMINISTIC_REQUIRED the standards leave only one signature (FIPS 204 section 3.4,
FIPS 205 section 9.2). The other tests with these vectors take any signature that verifies.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw.pack_mechanisms import mech_sign_context
from pkcs11_check.raw.recipes import destroy_quietly, import_pqc_private_key, sign_single
from pkcs11_check.raw.types_std import (
    CKA_SIGN,
    CKF_SIGN,
    CKH_DETERMINISTIC_REQUIRED,
    CKK_ML_DSA,
    CKK_SLH_DSA,
    CKM_ML_DSA,
    CKM_SLH_DSA,
)
from pkcs11_check.testcases._known_answers import without_an_answer
from pkcs11_check.testcases.acvp._mldsa_helpers import _ML_DSA_PARAM_MAP
from pkcs11_check.testcases.acvp.acvp_loader import ACVP_AVAILABLE, load_acvp_vectors
from pkcs11_check.testcases.acvp.test_acvp_slhdsa import _PARAM_SET_MAP
from pkcs11_check.testcases.conftest import assert_correct, skip_unless_mechanism_flag

pytestmark = [pytest.mark.pqc, pytest.mark.kat, pytest.mark.acvp]

if not ACVP_AVAILABLE:
    pytest.skip(
        "ACVP vectors not cloned (run: pkcs11-check fetch-data acvp)", allow_module_level=True
    )

#: A small and a fast parameter set, one with each hash: a signature takes up to a second.
_SLH_DSA_SETS = ("SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHA2-256f")


def deterministic_rows(vectors: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    """The shortest message with a context for each parameter set."""
    chosen: dict[str, dict[str, Any]] = {}
    for vector in vectors:
        group, row = vector["group"], vector["input"]
        name = group["parameterSet"]
        if (
            group["deterministic"]
            and group["signatureInterface"] == "external"
            and group["preHash"] == "pure"
            and row["context"]
            and (name in _ML_DSA_PARAM_MAP or name in _SLH_DSA_SETS)
        ):
            now = chosen.get(name)
            if now is None or len(row["message"]) < len(now["input"]["message"]):
                chosen[name] = vector
    return sorted(chosen.items())


_ROWS = [
    *deterministic_rows(load_acvp_vectors("ML-DSA-sigGen-FIPS204")),
    *deterministic_rows(load_acvp_vectors("SLH-DSA-sigGen-FIPS205")),
]


@pytest.mark.parametrize(("name", "vector"), _ROWS, ids=[name for name, _ in _ROWS])
def test_deterministic_signature(
    p11_module_session: Any, name: str, vector: dict[str, Any]
) -> None:
    rs, row, is_ml = p11_module_session, vector["input"], name.startswith("ML-DSA")
    mechanism = CKM_ML_DSA if is_ml else CKM_SLH_DSA
    if not rs.has_mechanism(str(mechanism).removeprefix("CKM_")):
        pytest.skip(f"{mechanism} not supported")
    skip_unless_mechanism_flag(rs, mechanism, int(CKF_SIGN))
    key = import_pqc_private_key(
        rs.raw,
        rs.sh,
        key_type=CKK_ML_DSA if is_ml else CKK_SLH_DSA,
        value=bytes.fromhex(row["sk"]),
        parameter_set=_ML_DSA_PARAM_MAP[name] if is_ml else _PARAM_SET_MAP[name],
        attrs={CKA_SIGN: True},
    )
    try:
        with without_an_answer(f"{mechanism}: deterministic signature"):
            signature = sign_single(
                rs.raw,
                rs.sh,
                key,
                mechanism,
                bytes.fromhex(row["message"]),
                mech_param=mech_sign_context(
                    mechanism,
                    hedge=CKH_DETERMINISTIC_REQUIRED,
                    context=bytes.fromhex(row["context"]),
                ),
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    assert_correct(
        actual=signature,
        expected=bytes.fromhex(vector["expected"]["signature"]),
        label=f"{mechanism}: deterministic signature",
        operation="C_Sign",
        mechanism=str(mechanism),
        source=vector.get("_source", "NIST ACVP"),
        vector_id=f"{name}-tc{row['tcId']}",
    )
