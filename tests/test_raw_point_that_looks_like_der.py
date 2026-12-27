"""ECDH with a raw peer point whose first bytes can be read as the header of a DER octet string."""

from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKA_VALUE, CKR_DOMAIN_PARAMS_INVALID, CKR_GENERAL_ERROR
from pkcs11_check.testcases import _known_answers
from pkcs11_check.testcases import test_ec_known_answers as tested

_Take = Callable[[bytes], bytes]


def _takes_raw(point: bytes) -> bytes:
    return point


def _strips_der_first(point: bytes) -> bytes:
    if point[0] == 4 and point[1] == len(point) - 2:
        raise CkrAssertionError("refused", CKR_GENERAL_ERROR, operation="C_DeriveKey")
    return point


def _refuses_the_curve(_point: bytes) -> bytes:
    raise CkrAssertionError("refused", CKR_DOMAIN_PARAMS_INVALID, operation="C_DeriveKey")


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Run the test on a module that takes the peer point as ``take`` says."""

    def with_module(curve: str, take: _Take, spoil: bytes = b"") -> list[bytes]:
        seen: list[bytes] = []
        keys: dict[int, bytes] = {}
        own: list[ec.EllipticCurvePrivateKey] = []

        def load(_rs: Any, _config: Any, _parameters: bytes, value: bytes) -> int:
            own.append(ec.derive_private_key(int.from_bytes(value, "big"), tested._CURVES[curve]))
            return 1

        def derive(*_args: Any, mech_param: Any, **_kwargs: Any) -> int:
            seen.append(mech_param)
            peer = ec.EllipticCurvePublicKey.from_encoded_point(
                tested._CURVES[curve], take(mech_param)
            )
            keys[len(keys) + 2] = own[0].exchange(ec.ECDH(), peer)[len(spoil) :] + spoil
            return len(keys) + 1

        monkeypatch.setattr(tested, "_import_private", load)
        monkeypatch.setattr(tested, "mech_ecdh", lambda *_a, public_data, **_k: public_data)
        monkeypatch.setattr(tested, "derive_key", derive)
        monkeypatch.setattr(tested, "destroy_quietly", lambda *_args: None)
        monkeypatch.setattr(_known_answers, "destroy_quietly", lambda *_args: None)
        monkeypatch.setattr(
            _known_answers, "read_attributes", lambda _r, _s, key, _t: {CKA_VALUE: keys[key]}
        )
        session = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
        tested.test_ecdh_with_a_raw_point_that_looks_like_der(session, None, curve)
        return seen

    return with_module


@pytest.mark.parametrize("curve", tested.LOOKS_LIKE_DER)
def test_the_second_point_is_raw_and_looks_like_der(run: Any, curve: str) -> None:
    ordinary, ambiguous = run(curve, _takes_raw)
    assert len(ordinary) == len(ambiguous) == 1 + 2 * tested._CURVES[curve].key_size // 8
    assert ambiguous[:2] == bytes((4, len(ambiguous) - 2))
    assert ordinary[1] != len(ordinary) - 2


def test_a_module_that_takes_it_for_der_is_noticed(run: Any) -> None:
    with pytest.raises(pytest.xfail.Exception, match="reads as DER"):
        run("secp224r1", _strips_der_first)


def test_a_module_without_the_curve_is_not_blamed_for_the_point(run: Any) -> None:
    with pytest.raises(pytest.xfail.Exception, match="an ordinary raw point"):
        run("secp224r1", _refuses_the_curve)


def test_a_wrong_secret_is_a_failure(run: Any) -> None:
    with pytest.raises(pytest.fail.Exception):
        run("secp224r1", _takes_raw, b"\0")
