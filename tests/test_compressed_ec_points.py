"""A public key may be told as a compressed point (PKCS#11 v3.2, sections 6.3.1 and 6.3.3).

The checks of this host read both forms, so a right key is no deviation and a wrong signature is
found with either of them.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from pkcs11_check import classification
from pkcs11_check.raw.types_std import CKA_EC_POINT, CKM_ECDSA
from pkcs11_check.testcases import _signature_schemes as schemes
from pkcs11_check.testcases import test_ec_curves as curves
from pkcs11_check.testcases._ec_export import nist_curve

_CURVES = curves._SUBGROUP_ORDER_CURVES
_DATA = b"a compressed point"


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _mirror(curve: Any, x: int, y: int) -> int:
    """The other y for this x."""
    prime = isinstance(curve.field, curves._PrimeField)
    return curve.field.p - y if prime else x ^ y


def _odd(curve: Any, x: int, y: int) -> int:
    """The bit in the first byte: of y, and with a binary field of y/x (SEC 1, 2.3.3)."""
    if isinstance(curve.field, curves._PrimeField):
        return y & 1
    f = curve.field
    return curves._gf2m_mul(y, curves._gf2m_inv(x, f.m, f.k), f.m, f.k) & 1


def _compressed(curve: Any, x: int, odd: int) -> bytes:
    return bytes([2 + odd]) + x.to_bytes(curve.field_width, "big")


def _der(point: bytes) -> bytes:
    return bytes([4, len(point)]) + point


@pytest.mark.parametrize("wrapped", [True, False])
@pytest.mark.parametrize("times", [1, 2, 3, 12345])
@pytest.mark.parametrize("curve", _CURVES, ids=lambda curve: curve.name)
def test_both_points_with_this_x_are_found(curve: Any, times: int, wrapped: bool) -> None:
    f, base = curve.field, (curve.gx, curve.gy)
    if isinstance(f, curves._PrimeField):
        point = curves._prime_mul(f.p, f.a, times, base)
    else:
        point = curves._binary_mul(f.m, f.k, f.a, times, base)
    assert point is not None
    x, y = point
    for each in (y, _mirror(curve, x, y)):
        told = _compressed(curve, x, _odd(curve, x, each))
        assert curves._parse_subgroup_point(_der(told) if wrapped else told, curve) == (x, each)


@pytest.mark.parametrize("curve", _CURVES, ids=lambda curve: curve.name)
def test_an_x_without_a_point_is_a_wrong_key(monkeypatch: pytest.MonkeyPatch, curve: Any) -> None:
    def solved(x: int) -> bool:
        point = curves._parse_subgroup_point(_compressed(curve, x, 0), curve)
        return curves._subgroup_on_curve(curve, *point)

    without = next(x for x in range(2, 50) if not solved(x))
    told = {CKA_EC_POINT: _der(_compressed(curve, without, 0))}
    monkeypatch.setattr(curves, "read_attributes", lambda *_args: told)
    with pytest.raises(pytest.fail.Exception):
        curves._read_subgroup_point_or_xfail(SimpleNamespace(raw=None, sh=1), 7, curve)
    assert [record.reason for record in classification.get_records()] == ["wrong_result"]


@pytest.mark.parametrize("curve", _CURVES, ids=lambda curve: curve.name)
def test_other_bytes_are_no_point(curve: Any) -> None:
    good = _compressed(curve, curve.gx, 0)
    for bad in (good[:-1], good + b"\0", b"\x05" + good[1:]):
        with pytest.raises(ValueError):
            curves._parse_subgroup_point(_der(bad), curve)


@pytest.mark.parametrize("wrapped", [True, False])
@pytest.mark.parametrize("form", ["CompressedPoint", "UncompressedPoint"])
def test_the_host_checks_with_either_form(
    monkeypatch: pytest.MonkeyPatch, form: str, wrapped: bool
) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    encoding = serialization.Encoding.X962
    point = key.public_key().public_bytes(encoding, getattr(serialization.PublicFormat, form))
    told = _der(point) if wrapped else point
    monkeypatch.setattr(schemes, "_told", lambda *_args: (told,))
    check = schemes._ecdsa_check(None, 7, nist_curve("secp256r1"))
    scheme = schemes.Scheme(int(CKM_ECDSA))
    digest = hashlib.sha256(_DATA).digest()
    signed = key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(signed)
    assert check(scheme, digest, r.to_bytes(32, "big") + s.to_bytes(32, "big")) is True
    assert check(scheme, digest, bytes(64)) is False
