"""The public key that CKM_PUB_KEY_FROM_PRIV_KEY gives may have its point in both forms."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pkcs11_check.raw.types_std import CKA_EC_POINT
from pkcs11_check.testcases import test_ec_known_answers as known


def _der(point: bytes) -> bytes:
    size = len(point)
    return b"\4" + (bytes([size]) if size < 128 else bytes([0x81, size])) + point


def _judge(monkeypatch: pytest.MonkeyPatch, curve: str, answer: bytes) -> None:
    """Run the test against a module that gives ``answer`` as the public point."""
    monkeypatch.setattr(known, "_import_private", lambda *_: 1)
    monkeypatch.setattr(known, "derive_key", lambda *_, **__: 2)
    monkeypatch.setattr(known, "read_attributes", lambda *_: {CKA_EC_POINT: answer})
    monkeypatch.setattr(known, "destroy_quietly", lambda *_: None)
    session = SimpleNamespace(raw=None, sh=3, has_mechanism=lambda _: True)
    known.test_public_key_from_a_private_key(session, None, curve)


def _point(curve: str, form: PublicFormat, more: int = 0) -> bytes:
    private = int(known.RFC5903[curve][0], 16) + more
    public = ec.derive_private_key(private, known._CURVES[curve]).public_key()
    return public.public_bytes(Encoding.X962, form)


@pytest.mark.parametrize("form", [PublicFormat.UncompressedPoint, PublicFormat.CompressedPoint])
@pytest.mark.parametrize("curve", known.RFC5903)
def test_both_forms_of_the_right_point_pass(
    monkeypatch: pytest.MonkeyPatch, curve: str, form: PublicFormat
) -> None:
    _judge(monkeypatch, curve, _der(_point(curve, form)))


@pytest.mark.parametrize("form", [PublicFormat.UncompressedPoint, PublicFormat.CompressedPoint])
@pytest.mark.parametrize("curve", known.RFC5903)
def test_another_point_fails_in_both_forms(
    monkeypatch: pytest.MonkeyPatch, curve: str, form: PublicFormat
) -> None:
    with pytest.raises(pytest.fail.Exception):
        _judge(monkeypatch, curve, _der(_point(curve, form, more=1)))


@pytest.mark.parametrize("curve", known.RFC5903)
def test_the_other_sign_and_a_point_without_der_fail(
    monkeypatch: pytest.MonkeyPatch, curve: str
) -> None:
    right = _point(curve, PublicFormat.CompressedPoint)
    for wrong in (_der(bytes([right[0] ^ 1]) + right[1:]), right, b""):
        with pytest.raises(pytest.fail.Exception):
            _judge(monkeypatch, curve, wrong)
