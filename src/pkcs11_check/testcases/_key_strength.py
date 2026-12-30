"""Is a generated key as strong as the key that was asked for?

A module that ignores CKA_PARAMETER_SET or CKA_VALUE_LEN makes a working but weaker key: it
signs, verifies, encrypts and decrypts, so no roundtrip notices it. `KeyStrength` watches
every key that the recipes make for a test, and every signature made with such a key or with an
imported one.

The attribute is read back once per process, mechanism and value, because the module may be a
remote one. Only a right answer is remembered, so each test that got a wrong key says so. The
finding is recorded without ending the test: what it is about is still tested. Probe
processes do not check their keys, as they may not judge and may count their calls.
"""

from __future__ import annotations

import ctypes
import sys
from typing import Any

from pkcs11_check.classification import record_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.known_state import key_facts
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.same_object import read_with_code
from pkcs11_check.raw.types_std import (
    CKA_PARAMETER_SET,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_ML_DSA,
    CKK_SLH_DSA,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_SLH_DSA_KEY_PAIR_GEN,
    CKP_ML_DSA_44,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
    CKP_ML_KEM_512,
    CKP_ML_KEM_768,
    CKP_ML_KEM_1024,
    CKP_SLH_DSA_SHA2_128F,
    CKP_SLH_DSA_SHA2_128S,
    CKP_SLH_DSA_SHA2_192F,
    CKP_SLH_DSA_SHA2_192S,
    CKP_SLH_DSA_SHA2_256F,
    CKP_SLH_DSA_SHA2_256S,
    CKP_SLH_DSA_SHAKE_128F,
    CKP_SLH_DSA_SHAKE_128S,
    CKP_SLH_DSA_SHAKE_192F,
    CKP_SLH_DSA_SHAKE_192S,
    CKP_SLH_DSA_SHAKE_256F,
    CKP_SLH_DSA_SHAKE_256S,
)
from pkcs11_check.testcases._side_question import note_fault

#: Length of the public key and of a signature (FIPS 203 table 3, FIPS 204 table 2 and
#: FIPS 205 table 2), by the mechanism that makes the key and its parameter set.
_LENGTHS: dict[tuple[int, int], tuple[int, int | None]] = {
    (int(mechanism), int(parameter_set)): lengths
    for mechanism, sets in (
        (
            CKM_ML_KEM_KEY_PAIR_GEN,
            {
                CKP_ML_KEM_512: (800, None),
                CKP_ML_KEM_768: (1184, None),
                CKP_ML_KEM_1024: (1568, None),
            },
        ),
        (
            CKM_ML_DSA_KEY_PAIR_GEN,
            {
                CKP_ML_DSA_44: (1312, 2420),
                CKP_ML_DSA_65: (1952, 3309),
                CKP_ML_DSA_87: (2592, 4627),
            },
        ),
        (
            CKM_SLH_DSA_KEY_PAIR_GEN,
            {
                CKP_SLH_DSA_SHA2_128S: (32, 7856),
                CKP_SLH_DSA_SHAKE_128S: (32, 7856),
                CKP_SLH_DSA_SHA2_128F: (32, 17088),
                CKP_SLH_DSA_SHAKE_128F: (32, 17088),
                CKP_SLH_DSA_SHA2_192S: (48, 16224),
                CKP_SLH_DSA_SHAKE_192S: (48, 16224),
                CKP_SLH_DSA_SHA2_192F: (48, 35664),
                CKP_SLH_DSA_SHAKE_192F: (48, 35664),
                CKP_SLH_DSA_SHA2_256S: (64, 29792),
                CKP_SLH_DSA_SHAKE_256S: (64, 29792),
                CKP_SLH_DSA_SHA2_256F: (64, 49856),
                CKP_SLH_DSA_SHAKE_256F: (64, 49856),
            },
        ),
    )
    for parameter_set, lengths in sets.items()
}


#: An imported key has its type where a generated one has the mechanism that made it.
_MAKER = {
    int(CKK_ML_DSA): int(CKM_ML_DSA_KEY_PAIR_GEN),
    int(CKK_SLH_DSA): int(CKM_SLH_DSA_KEY_PAIR_GEN),
}


def _number(value: object) -> int | None:
    """A CK_ULONG from a template or from the module, or None if it is something else."""
    if isinstance(value, bytes) and len(value) == ctypes.sizeof(ctypes.c_ulong):
        return int.from_bytes(value, sys.byteorder)
    return value if isinstance(value, int) else None


class KeyStrength:
    """Compares generated keys and their signatures with what was asked for."""

    def __init__(self) -> None:
        self._settled: set[tuple[int, int, int]] = set()

    def made(
        self, raw: Any, session: int, key: int, mechanism: int, attribute: int, asked: object
    ) -> None:
        """``mechanism`` made ``key``, and its template had ``attribute`` = ``asked``."""
        wanted = _number(asked)
        if wanted is None or (mechanism, attribute, wanted) in self._settled:
            return
        name, about = ATTR_NAMES[attribute], ckm_name(mechanism)
        code, value = read_with_code(raw, session, key, attribute)
        told, codes = _number(value), [code]
        if told is None:
            # The length of the value says the same.
            name = f"length of the value (the module does not tell {name})"
            code, value = read_with_code(raw, session, key, int(CKA_VALUE))
            codes.append(code)
            told = None if value is None else len(value)
            if attribute == CKA_PARAMETER_SET:
                known = _LENGTHS.get((mechanism, wanted))
                wanted_told = known[0] if known else None
            else:
                wanted_told = wanted
        else:
            wanted_told = wanted
        question = "for the size of a key that it made"
        faults = [note_fault(each, "C_GetAttributeValue", question) for each in codes]
        if told is None and any(faults):
            return  # the next key is read again
        if told is None or wanted_told is None:
            note(
                f"{about}: the module does not tell {ATTR_NAMES[attribute]} or the value of the "
                "key it made, so nothing shows that the key is as strong as asked for",
                ComplianceLevel.STANDARD,
            )
        elif told != wanted_told:
            record_as(
                "wrong_result",
                kind="metadata",
                label=f"{about}: strength of the key",
                operation="C_GenerateKey" if attribute == CKA_VALUE_LEN else "C_GenerateKeyPair",
                mechanism=about,
                expected=str(wanted_told),
                actual=str(told),
                summary=f"{about} made another key than asked for: "
                f"{name} is {told} instead of {wanted_told}",
            )
            return
        self._settled.add((mechanism, attribute, wanted))

    def signed(self, key: int, signature: bytes) -> None:
        """``key`` made ``signature``. Its length tells the parameter set. Costs no call."""
        facts = key_facts.get(key)
        mechanism, parameter_set = (_number(facts[0]), _number(facts[2])) if facts else (None, None)
        if mechanism is None or parameter_set is None:
            return
        maker = _MAKER.get(mechanism, mechanism)
        _, length = _LENGTHS.get((maker, parameter_set), (0, None))
        if length is None or len(signature) == length:
            return
        about = ckm_name(maker)
        key_from = f"an imported {about.removesuffix('_KEY_PAIR_GEN').removeprefix('CKM_')} key"
        if maker == mechanism:
            key_from = f"a key from {about}"
        record_as(
            "wrong_result",
            kind="crypto",
            label=f"{about}: length of a signature",
            operation="C_Sign",
            expected=f"{length} bytes",
            actual=f"{len(signature)} bytes",
            summary=f"the signature of {key_from} with parameter set {parameter_set} "
            f"has {len(signature)} bytes instead of {length}",
        )
