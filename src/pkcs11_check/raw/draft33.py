"""Numbers of the draft of PKCS #11 3.3, which is not published yet.

They stand apart from the published standard (`types_std`), because a draft can change and a
module can use one of these numbers for something else. `USES` says what the draft does with a
mechanism; a module that announces another use means another mechanism.
"""

from __future__ import annotations

import ctypes

from pkcs11_check.raw.types_std import (
    CK_BBOOL,
    CK_MECHANISM_TYPE,
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA,
    CKF_ARRAY_ATTRIBUTE,
    CKF_DECAPSULATE,
    CKF_DECRYPT,
    CKF_DERIVE,
    CKF_DIGEST,
    CKF_ENCAPSULATE,
    CKF_ENCRYPT,
    CKF_GENERATE,
    CKF_GENERATE_KEY_PAIR,
    CKF_SIGN,
    CKF_SIGN_RECOVER,
    CKF_UNWRAP,
    CKF_VERIFY,
    CKF_VERIFY_RECOVER,
    CKF_WRAP,
    CKK,
    CKM,
    _CKStructure,
)

#: The state of 18 November 2026 in the OASIS repository of the standard.
SOURCE = "https://github.com/oasis-tcs/pkcs11/tree/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6"

#: Of a mechanism object: the same flags as in `CK_MECHANISM_INFO`, and an array of numbers.
CKA_FLAGS = CKA(0x638, "CKA_FLAGS")
CKA_SUPPORTED_PARAMETER_SETS = CKA(0x639, "CKA_SUPPORTED_PARAMETER_SETS")

#: In the published headers these two miss the mark of an attribute with templates.
CKA_ENCAPSULATE_TEMPLATE_33 = CKA(CKF_ARRAY_ATTRIBUTE | 0x62A, "CKA_ENCAPSULATE_TEMPLATE")
CKA_DECAPSULATE_TEMPLATE_33 = CKA(CKF_ARRAY_ATTRIBUTE | 0x62B, "CKA_DECAPSULATE_TEMPLATE")

CKK_COMP_KEM = CKK(0x4C, "CKK_COMP_KEM")
CKK_COMP_SIG = CKK(0x4D, "CKK_COMP_SIG")
CKK_KMAC = CKK(0x4E, "CKK_KMAC")
CKK_FRODOKEM = CKK(0x4F, "CKK_FRODOKEM")

CKM_KMAC128 = CKM(0x1E, "CKM_KMAC128")
CKM_KMAC256 = CKM(0x22, "CKM_KMAC256")
CKM_SHAKE_128 = CKM(0x2F, "CKM_SHAKE_128")
CKM_SHAKE_256 = CKM(0x35, "CKM_SHAKE_256")
CKM_IKE2_PRF_MULTI_KEY_DERIVE = CKM(0x54, "CKM_IKE2_PRF_MULTI_KEY_DERIVE")
CKM_IKE2_PRF_RESUME_DERIVE = CKM(0x55, "CKM_IKE2_PRF_RESUME_DERIVE")
CKM_ML_DSA_EXTERNAL_MU_GEN = CKM(0x403B, "CKM_ML_DSA_EXTERNAL_MU_GEN")
CKM_ML_DSA_EXTERNAL_MU = CKM(0x403C, "CKM_ML_DSA_EXTERNAL_MU")
CKM_COMP_SIG_KEY_PAIR_GEN = CKM(0x403D, "CKM_COMP_SIG_KEY_PAIR_GEN")
CKM_COMP_SIG = CKM(0x403E, "CKM_COMP_SIG")
CKM_COMP_SIG_EXTERNAL_HASH = CKM(0x403F, "CKM_COMP_SIG_EXTERNAL_HASH")
CKM_COMP_KEM_KEY_PAIR_GEN = CKM(0x4040, "CKM_COMP_KEM_KEY_PAIR_GEN")
CKM_COMP_KEM = CKM(0x4041, "CKM_COMP_KEM")
CKM_FRODOKEM_KEY_PAIR_GEN = CKM(0x4042, "CKM_FRODOKEM_KEY_PAIR_GEN")
CKM_FRODOKEM = CKM(0x4043, "CKM_FRODOKEM")


class CK_IKE2_PRF_RESUME_DERIVE_PARAMS(_CKStructure):  # noqa: N801
    """The parameter of `CKM_IKE2_PRF_RESUME_DERIVE`."""

    _fields_ = [
        ("prfMechanism", CK_MECHANISM_TYPE),
        ("pNi", ctypes.c_void_p),
        ("ulNiLen", CK_ULONG),
        ("pNr", ctypes.c_void_p),
        ("ulNrLen", CK_ULONG),
    ]


class CK_IKE2_PRF_MULTI_KEY_DERIVE_PARAMS(_CKStructure):  # noqa: N801
    """The parameter of `CKM_IKE2_PRF_MULTI_KEY_DERIVE`."""

    _fields_ = [
        ("prfMechanism", CK_MECHANISM_TYPE),
        ("bPrfPlus", CK_BBOOL),
        ("pNi", ctypes.c_void_p),
        ("ulNiLen", CK_ULONG),
        ("pNr", ctypes.c_void_p),
        ("ulNrLen", CK_ULONG),
        ("phSK", ctypes.POINTER(CK_OBJECT_HANDLE)),
        ("ulNumKeys", CK_ULONG),
    ]


class CK_SSH_KDF_PARAMS(_CKStructure):  # noqa: N801
    """The parameter of `CKM_SSH_KDF`, which has no number yet (pull request 125 of OASIS)."""

    _fields_ = [
        ("prfHashMechanism", CK_MECHANISM_TYPE),
        ("derivedKeyType", CK_ULONG),
        ("pExchangeHash", ctypes.c_void_p),
        ("ulExchangeHashLen", CK_ULONG),
        ("pSessionId", ctypes.c_void_p),
        ("ulSessionIdLen", CK_ULONG),
    ]


_MAC = CKF_SIGN | CKF_VERIFY
_PAIR = CKF_GENERATE_KEY_PAIR
_KEM = CKF_ENCAPSULATE | CKF_DECAPSULATE

#: Each mechanism of the draft with the flags of `CK_MECHANISM_INFO` that it can have. There is
#: no flag for the functions with an output of any length, so the ones for a digest stand for it.
USES: dict[CKM, int] = {
    CKM_KMAC128: _MAC | CKF_DIGEST,
    CKM_KMAC256: _MAC | CKF_DIGEST,
    CKM_SHAKE_128: CKF_DIGEST,
    CKM_SHAKE_256: CKF_DIGEST,
    CKM_IKE2_PRF_MULTI_KEY_DERIVE: CKF_DERIVE,
    CKM_IKE2_PRF_RESUME_DERIVE: CKF_DERIVE,
    CKM_ML_DSA_EXTERNAL_MU_GEN: CKF_DIGEST,
    CKM_ML_DSA_EXTERNAL_MU: _MAC,
    CKM_COMP_SIG_KEY_PAIR_GEN: _PAIR,
    CKM_COMP_SIG: _MAC,
    CKM_COMP_SIG_EXTERNAL_HASH: _MAC,
    CKM_COMP_KEM_KEY_PAIR_GEN: _PAIR,
    CKM_COMP_KEM: _KEM,
    CKM_FRODOKEM_KEY_PAIR_GEN: _PAIR,
    CKM_FRODOKEM: _KEM,
}
#: The same mechanisms by number, for reports.
DRAFT_MECHANISMS: dict[int, str] = {int(mechanism): str(mechanism) for mechanism in USES}

#: All flags that name a use of a mechanism.
_ANY_USE = (
    *(CKF_ENCRYPT, CKF_DECRYPT, CKF_DIGEST, CKF_SIGN, CKF_SIGN_RECOVER, CKF_VERIFY),
    *(CKF_VERIFY_RECOVER, CKF_GENERATE, CKF_GENERATE_KEY_PAIR, CKF_WRAP, CKF_UNWRAP),
    *(CKF_DERIVE, CKF_ENCAPSULATE, CKF_DECAPSULATE),
)

#: The first number that a vendor may use as it likes.
VENDOR_DEFINED = 0x80000000


def other_use(mechanism: CKM, flags: int) -> str | None:
    """The announced uses that *mechanism* cannot have in the draft, or None if all fit."""
    foreign = [str(flag) for flag in _ANY_USE if flags & flag and not USES[mechanism] & flag]
    return ", ".join(foreign) or None
