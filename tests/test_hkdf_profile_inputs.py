"""HKDF TLS Token profile inputs, pinned separately from generic HKDF.

The OASIS profile rows carry a pInfo-specific guarantee only when the
provider claims CKP_HKDF_TLS_TOKEN; the IETF rows are interoperability
controls whose encodings differ (length prefix and ``tls13 `` prefix).
All inputs here are local synthetic fixtures: a public 32-byte PRK and a
12-byte expand-only output, cross-checked two independent ways.
"""

from __future__ import annotations

import ctypes
import hmac

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from pkcs11_check.raw.pack import mech_hkdf
from pkcs11_check.raw.types_std import (
    CK_HKDF_PARAMS,
    CKF_HKDF_SALT_NULL,
    CKM_HKDF_DATA,
    CKM_SHA256,
)
from pkcs11_check.testcases import test_hkdf_data_kat as generic

_PRK = bytes(range(32))
_OUT_LEN = 12

# (is_oasis_profile_row, label, expected pInfo hex, expected output hex)
_ROWS = [
    pytest.param(True, b"iv", "000c746c7320697600", "509f20c69db1eafc418abd03", id="oasis-iv"),
    pytest.param(
        True,
        b"quic iv",
        "000c746c73207175696320697600",
        "5af160fbc9120e740adb0495",
        id="oasis-quic-iv",
    ),
    pytest.param(
        False,
        b"iv",
        "000c08746c73313320697600",
        "2f41c846a431a163814bcd71",
        id="ietf-tls13-iv",
    ),
    pytest.param(
        False,
        b"quic iv",
        "000c0d746c733133207175696320697600",
        "b5a994a325d611a996d7df60",
        id="ietf-quic-v1-iv",
    ),
    pytest.param(
        False,
        b"quicv2 iv",
        "000c0f746c7331332071756963763220697600",
        "ee842bc8fd496a925b823e4d",
        id="ietf-quic-v2-iv",
    ),
]


def _pinfo(is_oasis: bool, label: bytes) -> bytes:
    body = b"tls " + label if is_oasis else bytes([len(b"tls13 " + label)]) + b"tls13 " + label
    return _OUT_LEN.to_bytes(2, "big") + body + b"\x00"


@pytest.mark.parametrize(("is_oasis", "label", "pinfo_hex", "okm_hex"), _ROWS)
def test_profile_pinfo_packing_and_answer(
    is_oasis: bool, label: bytes, pinfo_hex: str, okm_hex: str
) -> None:
    info = _pinfo(is_oasis, label)
    assert info.hex() == pinfo_hex

    packed = mech_hkdf(
        CKM_HKDF_DATA,
        hash_mech=CKM_SHA256,
        extract=False,
        expand=True,
        salt=None,
        info=info,
    )
    assert packed.ck.mechanism == CKM_HKDF_DATA
    assert packed.ck.ulParameterLen == ctypes.sizeof(CK_HKDF_PARAMS)
    params = ctypes.cast(packed.ck.pParameter, ctypes.POINTER(CK_HKDF_PARAMS)).contents
    assert (params.bExtract, params.bExpand) == (0, 1)
    assert params.prfHashMechanism == CKM_SHA256
    assert params.ulSaltType == CKF_HKDF_SALT_NULL
    assert params.ulInfoLen == len(info)
    assert params.pInfo
    assert ctypes.string_at(params.pInfo, params.ulInfoLen) == info

    # One-block HKDF-Expand (RFC 5869 section 2.3), computed two ways.
    manual = hmac.digest(_PRK, info + b"\x01", "sha256")[:_OUT_LEN]
    library = HKDFExpand(algorithm=hashes.SHA256(), length=_OUT_LEN, info=info).derive(_PRK)
    assert manual == library == bytes.fromhex(okm_hex)

    # Product inputs are pinned independently of the local encoder above.
    (case,) = [row for row in generic._INFO_CASES if row.info == info]
    assert case.profile_literal is is_oasis
    assert case.answer == manual


def test_generic_hkdf_data_kat_stays_independent() -> None:
    """The pre-existing extract+expand sample still derives its answer."""
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=len(generic.RFC5869_OKM),
        salt=generic.RFC5869_SALT,
        info=generic.RFC5869_INFO,
    ).derive(generic.RFC5869_IKM)
    assert derived == generic.RFC5869_OKM
