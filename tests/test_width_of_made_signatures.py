"""A token makes signatures of one length only (PKCS#11 v3.2, 6.3.1).

"For signatures created by a token, the resulting signature is always of length 2 nLen." The
shorter forms of that section are only for a signature that a program passes to C_Verify.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, utils

from pkcs11_check import classification
from pkcs11_check.raw.types_std import CKM_ECDSA
from pkcs11_check.testcases import (
    _local_verify,
    test_crossverify,
    test_dsa_complete,
    test_ec_curves,
)
from pkcs11_check.testcases import _signature_schemes as schemes
from pkcs11_check.testcases import test_aes_kw_padding as padding
from pkcs11_check.testcases._ec_export import split_raw_ecdsa

_SESSION = SimpleNamespace(
    raw=object(),
    sh=1,
    slot_id=0,
    has_mechanism=lambda _name: True,
    has_mechanism_flag=lambda *_args: True,
)
_DATA = b"a message"

#: What a module can make of the numbers r and s, and the verdict: outcome, reason and kind.
_FORMS: dict[str, tuple[Callable[[int, int, int], bytes], tuple[str, str, str] | None]] = {
    "exact": (lambda r, s, n: r.to_bytes(n, "big") + s.to_bytes(n, "big"), None),
    "a zero before each": (
        lambda r, s, n: r.to_bytes(n + 1, "big") + s.to_bytes(n + 1, "big"),
        ("fail", "wrong_result", "crypto"),
    ),
    "a zero before s": (
        lambda r, s, n: r.to_bytes(n, "big") + s.to_bytes(n + 1, "big"),
        ("fail", "wrong_result", "crypto"),
    ),
    "DER": (
        lambda r, s, _n: utils.encode_dss_signature(r, s),
        ("xfail", "honest_deviation", "metadata"),
    ),
}
_forms = pytest.mark.parametrize("form", list(_FORMS))


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _check(form: str, run: Callable[[], object]) -> None:
    wanted = _FORMS[form][1]
    if wanted is None:
        run()
        assert not classification.get_records()
        return
    with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
        run()
    record = classification.get_records()[-1]
    assert (record.outcome, record.reason, record.kind) == wanted
    assert record.operation == "C_Sign"


def _made(key: ec.EllipticCurvePrivateKey, digest: bytes, algorithm: Any, form: str) -> bytes:
    r, s = utils.decode_dss_signature(key.sign(digest, ec.ECDSA(utils.Prehashed(algorithm))))
    return _FORMS[form][0](r, s, (key.curve.key_size + 7) // 8)


@_forms
def test_a_round_trip(monkeypatch: pytest.MonkeyPatch, form: str) -> None:
    key, digest = ec.generate_private_key(ec.SECP256R1()), bytes(range(32))
    signature = _made(key, digest, hashes.SHA256(), form)
    monkeypatch.setattr(_local_verify, "verify_single", lambda *_a, **_k: True)

    def local() -> bool:
        public = key.public_key()
        return _local_verify.ecdsa_local_prehashed(public, digest, signature, hashes.SHA256(), 32)

    def run() -> None:
        _local_verify.verify_roundtrip(
            _SESSION,
            mechanism=CKM_ECDSA,
            data=digest,
            signature=signature,
            local=local,
            module_pub_handle=7,
            label="ECDSA",
        )

    _check(form, run)


@_forms
def test_a_signature_scheme(form: str) -> None:
    key, digest = ec.generate_private_key(ec.SECP256R1()), bytes(range(32))
    signature = _made(key, digest, hashes.SHA256(), form)
    signer: Any = object.__new__(schemes.Signer)
    signer.key = lambda _scheme: SimpleNamespace(
        check=lambda *_a: bool(split_raw_ecdsa(signature, 32))
    )
    scheme = schemes.Scheme(int(CKM_ECDSA))
    _check(form, lambda: signer._host_accepts(scheme, digest, signature, "C_Sign", "a signature"))


def _of_module(module: Any, monkeypatch: pytest.MonkeyPatch, form: str, algorithm: Any) -> Any:
    """Let ``module`` find a key and a token that signs with it."""
    curve = ec.SECP384R1() if algorithm.name == "sha384" else ec.SECP256R1()
    key = ec.generate_private_key(curve)

    def sign(_raw: Any, _sh: Any, _key: Any, _mechanism: Any, digest: bytes, **_more: Any) -> bytes:
        return _made(key, digest, algorithm, form)

    monkeypatch.setattr(module, "sign_single", sign)
    monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(
        module, "read_ec_public_key_or_xfail", lambda *_a, **_k: key.public_key(), raising=False
    )
    return curve


@_forms
@pytest.mark.parametrize("name", ["test_ecdsa_p256", "test_ecdsa_p384"])
def test_the_cross_check(monkeypatch: pytest.MonkeyPatch, form: str, name: str) -> None:
    algorithm = hashes.SHA384() if name.endswith("384") else hashes.SHA256()
    _of_module(test_crossverify, monkeypatch, form, algorithm)
    monkeypatch.setattr(test_crossverify, "gen_ec_keypair", lambda *_a: (1, 2))
    _check(form, lambda: getattr(test_crossverify.TestECDSACrossVerify(), name)(_SESSION))


@_forms
def test_the_cross_check_of_each_curve(monkeypatch: pytest.MonkeyPatch, form: str) -> None:
    curve = _of_module(test_ec_curves, monkeypatch, form, hashes.SHA256())
    monkeypatch.setattr(test_ec_curves, "skip_unless_capability", lambda *_a, **_k: None)
    monkeypatch.setattr(test_ec_curves, "_try_gen_ec", lambda *_a: (1, 2))
    test = test_ec_curves.TestECDSACrossVerify().test_ecdsa_sign_p11_verify_crypto
    _check(form, lambda: test(_SESSION, "secp256r1", 32, curve, hashes.SHA256()))


@_forms
def test_an_unwrapped_key(monkeypatch: pytest.MonkeyPatch, form: str) -> None:
    def sign(_raw: Any, _sh: Any, _key: Any, _mechanism: Any, digest: bytes, **_more: Any) -> bytes:
        return _made(padding._EC_KEY, digest, hashes.SHA256(), form)

    test = padding.TestWrappedEcPrivateKey()
    monkeypatch.setattr(test, "_unwrap", lambda *_a: (0, 5), raising=False)
    monkeypatch.setattr(test, "_mechanism", lambda *_a: next(iter(padding.MECHANISM_NAMES)))
    monkeypatch.setattr(padding, "judge_valid_start", lambda *_a: None)
    monkeypatch.setattr(padding, "sign_single", sign)
    monkeypatch.setattr(padding, "destroy_quietly", lambda *_a: None)
    _check(form, lambda: test.test_unwrapped_key_signs(_SESSION, None, "plain"))


def test_dsa() -> None:
    key = dsa.generate_private_key(1024)
    public = key.public_key().public_numbers()
    numbers = public.parameter_numbers
    digest = bytes(range(20))
    sha1 = utils.Prehashed(hashes.SHA1())  # noqa: S303  # nosec B303
    r, s = utils.decode_dss_signature(key.sign(digest, sha1))
    for form, (build, wanted) in _FORMS.items():
        signature = build(r, s, 20)
        accepted = test_dsa_complete._is_dsa_signature(
            numbers.p, numbers.q, numbers.g, public.y, digest, signature
        )
        assert accepted is (wanted is None), form
