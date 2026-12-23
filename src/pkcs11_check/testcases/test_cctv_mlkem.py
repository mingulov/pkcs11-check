"""CCTV ML-KEM edge-case vectors (FIPS 203).

* ``strcmp``: the re-encrypted ciphertext differs from the given one only after a zero byte,
  so a ``strcmp`` comparison misses the implicit rejection.
* ``unluckysample``: SampleNTT needs far more XOF output than usual.
* ``intermediate``: the published step-by-step example.
* ``modulus``: a bounded sample of encapsulation keys with one coefficient >= q, at positions
  and with values that the Wycheproof ``ModulusOverflow`` entries do not use.

Only ``dk``, ``c``, ``K`` and ``ek`` are read. The ``d`` and ``z`` values in these files are
older than the final standard (key generation now hashes ``d || k``), so a key derived from
them is a different key: they must not be used as ``CKA_SEED``.
"""

from __future__ import annotations

import gzip
from typing import Any

import pytest

from pkcs11_check.classification import set_params
from pkcs11_check.raw.recipes import destroy_quietly, import_pqc_private_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECAPSULATE,
    CKK_ML_KEM,
    CKP_ML_KEM_512,
    CKP_ML_KEM_768,
    CKP_ML_KEM_1024,
)
from pkcs11_check.testcases.conftest import reject_or_classify
from pkcs11_check.testcases.data import CCTV_DIR
from pkcs11_check.testcases.wycheproof.test_wycheproof_mlkem import _check_decapsulation
from pkcs11_check.testcases.wycheproof.test_wycheproof_mlkem_encaps_modulus import (
    _raw_ek_import_supported,
    _reject_modulus_overflow_ek,
)

pytestmark = [
    pytest.mark.pqc,
    pytest.mark.kat,
    pytest.mark.cctv,
    pytest.mark.module_session_fast,
]

REQUIRED_MECHANISMS = ["ML_KEM"]

_DIR = CCTV_DIR / "ML-KEM"
_PARAM_SETS = {512: CKP_ML_KEM_512, 768: CKP_ML_KEM_768, 1024: CKP_ML_KEM_1024}
_KINDS = ("strcmp", "unluckysample", "intermediate")
_MODULUS_SAMPLE = 8


def _load_decaps_vectors() -> list[tuple[str, dict[str, Any]]]:
    vectors = []
    for kind in _KINDS:
        for bits in _PARAM_SETS:
            path = _DIR / kind / f"ML-KEM-{bits}.txt"
            if not path.exists():
                continue
            fields = {}
            for line in path.read_text(encoding="utf-8").splitlines():
                name, sep, value = line.partition("=")
                if sep:
                    fields[name.strip()] = value.strip()
            vec_id = f"{kind}-ML-KEM-{bits}"
            vec = {name: bytes.fromhex(fields[name]) for name in ("dk", "c", "K")}
            vectors.append((vec_id, {**vec, "result": "valid", "_parameter_set": bits}))
    return vectors


def _load_modulus_sample() -> list[tuple[str, dict[str, Any]]]:
    """Take ``_MODULUS_SAMPLE`` evenly spaced keys per parameter set."""
    vectors: list[tuple[str, dict[str, Any]]] = []
    for bits in _PARAM_SETS:
        path = _DIR / "modulus" / f"ML-KEM-{bits}.txt.gz"
        if not path.exists():
            continue
        keys = gzip.decompress(path.read_bytes()).decode("ascii").split()
        for step in range(1, _MODULUS_SAMPLE + 1):
            line = step * len(keys) // (_MODULUS_SAMPLE + 1)
            vectors.append(
                (
                    f"ML-KEM-{bits}-line{line + 1}",
                    {"ek": bytes.fromhex(keys[line]), "_parameter_set": bits},
                )
            )
    return vectors


_DECAPS_VECTORS = _load_decaps_vectors()
_MODULUS_VECTORS = _load_modulus_sample()


@pytest.mark.needs_function("C_DecapsulateKey")
@pytest.mark.parametrize("vec_id,vec", _DECAPS_VECTORS, ids=[v[0] for v in _DECAPS_VECTORS])
def test_cctv_mlkem_decaps(vec_id: str, vec: dict[str, Any], p11_module_session: Any) -> None:
    """Import dk, decapsulate c, compare K."""
    rs = p11_module_session
    if not rs.has_mechanism("ML_KEM"):
        pytest.skip("ML_KEM not supported")
    bits = vec["_parameter_set"]
    set_params({"mlkem": str(bits)})

    try:
        priv = import_pqc_private_key(
            rs.raw,
            rs.sh,
            key_type=int(CKK_ML_KEM),
            value=vec["dk"],
            parameter_set=_PARAM_SETS[bits],
            attrs={CKA_DECAPSULATE: True},
        )
    except CkrAssertionError as exc:
        # A token may require CKA_SEED as well, which these vectors cannot give.
        reject_or_classify(
            exc,
            (),
            label=f"{vec_id}: ML-KEM private-key import with dk only",
            kind="lifecycle",
            operation="C_CreateObject",
            mechanism="CKM_ML_KEM",
        )
        return

    try:
        _check_decapsulation(rs, vec_id, vec, priv, vec["c"], vec["K"])
    finally:
        destroy_quietly(rs.raw, rs.sh, priv)


@pytest.mark.needs_function("C_EncapsulateKey")
@pytest.mark.parametrize("vec_id,vec", _MODULUS_VECTORS, ids=[v[0] for v in _MODULUS_VECTORS])
def test_cctv_mlkem_modulus(vec_id: str, vec: dict[str, Any], p11_module_session: Any) -> None:
    """A key with a coefficient >= q must be rejected."""
    rs = p11_module_session
    if not rs.has_mechanism("ML_KEM"):
        pytest.skip("ML_KEM not supported")
    bits = vec["_parameter_set"]
    set_params({"mlkem": str(bits)})
    if not _raw_ek_import_supported(rs, bits):
        pytest.skip("module does not support raw ML-KEM encapsulation-key import + encapsulate")
    _reject_modulus_overflow_ek(rs, bits, vec["ek"], f"ML-KEM-{bits} modulus check [{vec_id}]")
