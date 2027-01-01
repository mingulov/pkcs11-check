"""Key derivation of SP 800-108 against the vectors of NIST ACVP (KDF-1.0).

The set has far more vectors than a module needs. `why_not_expressible` names the ones that
the parameters of PKCS#11 cannot carry, and `choose` takes a small part of the others.
"""

from __future__ import annotations

import ctypes
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check.raw.pack import PackedMechanism, _mech_struct
from pkcs11_check.raw.recipes import derive_key, destroy_quietly, to_ubyte_buf
from pkcs11_check.raw.types_std import (
    CK_PRF_DATA_PARAM,
    CK_SP800_108_BYTE_ARRAY,
    CK_SP800_108_COUNTER,
    CK_SP800_108_COUNTER_FORMAT,
    CK_SP800_108_FEEDBACK_KDF_PARAMS,
    CK_SP800_108_ITERATION_VARIABLE,
    CK_SP800_108_KDF_PARAMS,
    CK_VOID_PTR,
    CKK_AES,
    CKK_DES3,
    CKK_GENERIC_SECRET,
    CKM_AES_CMAC,
    CKM_DES3_CMAC,
    CKM_SP800_108_COUNTER_KDF,
    CKM_SP800_108_DOUBLE_PIPELINE_KDF,
    CKM_SP800_108_FEEDBACK_KDF,
)
from pkcs11_check.testcases._known_answers import (
    HMAC_OF,
    check_derivation,
    derived_key_attrs,
    hash_choice,
    import_base_key,
    without_an_answer,
)
from pkcs11_check.testcases.acvp.acvp_loader import ACVP_AVAILABLE, load_acvp_vectors

pytestmark = [pytest.mark.kat, pytest.mark.acvp, pytest.mark.keymgmt]

if not ACVP_AVAILABLE:
    pytest.skip(
        "ACVP vectors not cloned (run: pkcs11-check fetch-data acvp)", allow_module_level=True
    )

MECHANISM_OF = {
    "counter": CKM_SP800_108_COUNTER_KDF,
    "feedback": CKM_SP800_108_FEEDBACK_KDF,
    "double pipeline iteration": CKM_SP800_108_DOUBLE_PIPELINE_KDF,
}

#: The mechanism of each pseudorandom function, the type of its key and the size of its output.
PRF_OF: dict[str, tuple[int, int, int]] = {
    "CMAC-AES128": (CKM_AES_CMAC, CKK_AES, 16),
    "CMAC-AES192": (CKM_AES_CMAC, CKK_AES, 16),
    "CMAC-AES256": (CKM_AES_CMAC, CKK_AES, 16),
    "CMAC-TDES": (CKM_DES3_CMAC, CKK_DES3, 8),
    **{
        f"HMAC-{name}": (HMAC_OF[name][0], CKK_GENERIC_SECRET, size)
        for name, size in (
            ("SHA-1", 20),
            ("SHA2-224", 28),
            ("SHA2-256", 32),
            ("SHA2-384", 48),
            ("SHA2-512", 64),
            ("SHA3-224", 28),
            ("SHA3-256", 32),
            ("SHA3-384", 48),
            ("SHA3-512", 64),
        )
    },
}

#: How many vectors `choose` takes for each mode.
CASES_FOR_A_MODE = 20

#: A part of the input of the pseudorandom function: its type, and bytes or a width in bits.
_Field = tuple[int, bytes | int | None]


@dataclass(frozen=True)
class KdfVector:
    """One vector of KDF-1.0."""

    vector_id: str
    mode: str
    prf: str
    place: str
    width: int
    break_bits: int
    key: bytes
    iv: bytes
    fixed: bytes
    output_bits: int
    output: bytes

    @property
    def layout(self) -> tuple[str, int]:
        """Where the counter is, and how wide it is in bits."""
        return self.place, self.width


def load_kdf_vectors() -> list[KdfVector]:
    return [
        KdfVector(
            vector_id=f"tc{row['tcId']}",
            mode=group["kdfMode"],
            prf=group["macMode"],
            place=group["counterLocation"],
            width=group.get("counterLength") or 0,
            break_bits=answer.get("breakLocation") or 0,
            key=bytes.fromhex(row["keyIn"]),
            iv=bytes.fromhex(row.get("iv", "")),
            fixed=bytes.fromhex(answer["fixedData"]),
            output_bits=group["keyOutLength"],
            output=bytes.fromhex(answer["keyOut"]),
        )
        for group, row, answer in (
            (vector["group"], vector["input"], vector["expected"])
            for vector in load_acvp_vectors("KDF-1.0")
        )
    ]


def why_not_expressible(vector: KdfVector) -> str | None:
    """Why C_DeriveKey cannot get this vector, or None if it can. The first reason counts."""
    if vector.prf not in PRF_OF:
        return "PKCS#11 does not list the pseudorandom function for these mechanisms"
    if vector.output_bits % 8:
        return "CKA_VALUE_LEN counts whole bytes, and the output has other bits"
    if vector.place == "middle fixed data" and vector.break_bits % 8:
        return "CK_SP800_108_BYTE_ARRAY has whole bytes, and the counter is inside of a byte"
    return None


def choose(vectors: Iterable[KdfVector]) -> list[KdfVector]:
    """A few vectors for each mode, with every counter layout and every function in them.

    Each step takes a pair of layout and function that is not there yet: the one whose layout,
    and then whose function, was used least. A pair gives the first vector whose key needs more
    than one block, so that the counter counts. Feedback has a starting value in every second
    pair, where the set offers it.
    """
    found: dict[str, dict[tuple[tuple[str, int], str], list[KdfVector]]] = {}
    for vector in vectors:
        if why_not_expressible(vector) or len(vector.output) <= PRF_OF[vector.prf][2]:
            continue
        pairs = found.setdefault(vector.mode, {})
        pairs.setdefault((vector.layout, vector.prf), []).append(vector)
    chosen = []
    for pairs in found.values():
        used: Counter[object] = Counter()
        left = sorted(pairs)
        for number in range(min(CASES_FOR_A_MODE, len(left))):
            pair = min(left, key=lambda pair: (used[pair[0]], used[pair[1]], pair))
            left.remove(pair)
            used.update(pair)
            with_iv = [vector for vector in pairs[pair] if bool(vector.iv) == (number % 2 == 0)]
            chosen.append((with_iv or pairs[pair])[0])
    return chosen


def fields(vector: KdfVector) -> list[_Field]:
    """The input of the pseudorandom function, in the order that the vector asks for."""
    fixed, place, width = vector.fixed, vector.place, vector.width
    if vector.mode == "counter":
        # Here the counter is the iteration variable.
        cut = {"before fixed data": 0, "after fixed data": len(fixed)}.get(place)
        if cut is None:
            cut = vector.break_bits // 8
        parts: list[_Field] = [
            (CK_SP800_108_BYTE_ARRAY, fixed[:cut]),
            (CK_SP800_108_ITERATION_VARIABLE, width),
            (CK_SP800_108_BYTE_ARRAY, fixed[cut:]),
        ]
        return [part for part in parts if part[1] != b""]
    parts = [(CK_SP800_108_ITERATION_VARIABLE, None), (CK_SP800_108_BYTE_ARRAY, fixed)]
    if place != "none":
        at = {"before iterator": 0, "before fixed data": 1, "after fixed data": 2}[place]
        parts.insert(at, (CK_SP800_108_COUNTER, width))
    return parts


def kdf_parameter(vector: KdfVector) -> PackedMechanism:
    keepalive: list[Any] = []
    parts, mechanism = fields(vector), MECHANISM_OF[vector.mode]
    data = (CK_PRF_DATA_PARAM * len(parts))()
    for target, (kind, content) in zip(data, parts, strict=True):
        target.type = kind
        if content is None:
            continue
        if isinstance(content, bytes):
            storage: Any = to_ubyte_buf(content)
        else:
            storage = CK_SP800_108_COUNTER_FORMAT()
            storage.bLittleEndian = 0
            storage.ulWidthInBits = content
        keepalive.append(storage)
        target.pValue = ctypes.cast(ctypes.pointer(storage), CK_VOID_PTR)
        target.ulValueLen = ctypes.sizeof(storage)
    feedback = vector.mode == "feedback"
    params = CK_SP800_108_FEEDBACK_KDF_PARAMS() if feedback else CK_SP800_108_KDF_PARAMS()
    params.prfType = PRF_OF[vector.prf][0]
    params.ulNumberOfDataParams = len(parts)
    params.pDataParams = ctypes.cast(data, CK_VOID_PTR)
    if vector.iv:
        start = to_ubyte_buf(vector.iv)
        keepalive.append(start)
        params.pIV = ctypes.cast(start, CK_VOID_PTR)
        params.ulIVLen = len(vector.iv)
    return _mech_struct(
        mechanism,
        params,
        "mech_sp800_108",
        [*keepalive, data],
        sub_mechanisms={"prfType": params.prfType},
    )


def _case_id(vector: KdfVector) -> str:
    place = vector.place.replace(" fixed data", "").replace(" ", "-")
    return f"{vector.mode.split()[0]}-{vector.prf}-{place}-{vector.width}-{vector.vector_id}"


@pytest.mark.parametrize("vector", choose(load_kdf_vectors()), ids=_case_id)
def test_sp800_108(p11_module_session: Any, vector: KdfVector) -> None:
    """The key is the one of the vector, for its function, its counter and its layout."""
    rs, mechanism = p11_module_session, MECHANISM_OF[vector.mode]
    if not rs.has_mechanism(str(mechanism).removeprefix("CKM_")):
        pytest.skip(f"{mechanism} not supported")
    base = import_base_key(rs, vector.key, PRF_OF[vector.prf][1])
    try:
        choice = hash_choice(vector.prf.removeprefix("HMAC-"), mechanism)
        label = f"{mechanism} with {vector.prf}, counter {vector.layout}"
        with without_an_answer(label, choice=choice):
            check_derivation(
                rs,
                lambda: derive_key(
                    rs.raw,
                    rs.sh,
                    base,
                    mechanism,
                    attrs=derived_key_attrs(len(vector.output)),
                    mech_param=kdf_parameter(vector),
                ),
                vector.output,
                mechanism=str(mechanism),
                source="ACVP KDF-1.0",
                vector_id=vector.vector_id,
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, base)
