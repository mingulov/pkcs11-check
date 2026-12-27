"""CKR_PUBLIC_KEY_INVALID is a right answer to a bad public key, and a wrong one to a good key.

PKCS#11 names it for C_CreateObject, the start of a verification, and C_DeriveKey "in preference
to CKR_MECHANISM_PARAM_INVALID".
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.compliance import clear_notes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_PUBLIC_KEY_INVALID, CKR_VENDOR_DEFINED
from pkcs11_check.testcases import test_cctv_ed25519 as cctv
from pkcs11_check.testcases.acvp import test_acvp_eddsa as eddsa
from pkcs11_check.testcases.wycheproof import test_wycheproof_ecdh as ecdh
from pkcs11_check.testcases.wycheproof import test_wycheproof_x25519 as xdh
from tests.test_unnamed_refusals import outcome

SESSION = SimpleNamespace(
    raw=object(), sh=1, has_mechanism=lambda _name: True, has_mechanism_flag=lambda _m, _f: True
)
G = (
    "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    clear_notes()
    yield
    classification.clear()
    clear_notes()


def refuse(function: str, code: int = int(CKR_PUBLIC_KEY_INVALID)) -> Callable[..., Any]:
    def answer(*_args: Any, **_kwargs: Any) -> Any:
        raise CkrAssertionError("the key is refused", code, function)

    return answer


def _keyver(monkeypatch: pytest.MonkeyPatch, step: str, good: bool) -> None:
    monkeypatch.setattr(eddsa, "_select_eddsa_public_key_encoding_for_vector", lambda *_a: None)
    monkeypatch.setattr(eddsa, "destroy_quietly", lambda *_a: None)
    importer, verifier = refuse("C_CreateObject"), refuse("C_VerifyInit")
    if step == "C_VerifyInit":
        importer = lambda *_a, **_k: 1  # noqa: E731
    monkeypatch.setattr(eddsa, "import_eddsa_public_key_with_supported_encoding", importer)
    monkeypatch.setattr(eddsa, "verify_eddsa_signature_with_supported_params", verifier)
    vec = {"ec_params": b"p", "ec_point": b"q", "curve": "ED-25519", "expected_pass": good}
    eddsa.TestEdDsaKeyVer().test_eddsa_keyver(SESSION, SimpleNamespace(), "tc1", vec)


@pytest.mark.parametrize("step", ["C_CreateObject", "C_VerifyInit"])
def test_acvp_key_verification(monkeypatch: pytest.MonkeyPatch, step: str) -> None:
    assert outcome(lambda: _keyver(monkeypatch, step, good=False)) == "pass"
    assert outcome(lambda: _keyver(monkeypatch, step, good=True)) == "fail"


def _cctv(monkeypatch: pytest.MonkeyPatch, step: str, flags: list[str]) -> None:
    monkeypatch.setattr(cctv, "_der_point", {"ed25519": False})
    monkeypatch.setattr(cctv, "destroy_quietly", lambda *_a: None)
    importer, verifier = refuse("C_CreateObject"), refuse("C_VerifyInit")
    if step == "C_VerifyInit":
        importer = lambda *_a, **_k: 1  # noqa: E731
    monkeypatch.setattr(cctv, "provision_public_key", importer)
    monkeypatch.setattr(cctv, "verify_eddsa_signature_with_supported_params", verifier)
    vec = {"number": 999, "key": "00" * 32, "sig": "00" * 64, "msg": "text", "flags": flags}
    cctv.test_ed25519_cctv(vec, SESSION, None)


@pytest.mark.parametrize("step", ["C_CreateObject", "C_VerifyInit"])
@pytest.mark.parametrize("flag", ["low_order_A", "non_canonical_A", "low_order_component_A"])
def test_cctv_keys(monkeypatch: pytest.MonkeyPatch, step: str, flag: str) -> None:
    """The validation of X9.62 multiplies the point by the order of the group."""
    assert outcome(lambda: _cctv(monkeypatch, step, [flag])) == "pass"
    assert outcome(lambda: _cctv(monkeypatch, step, [])) == "fail"


def _derive(monkeypatch: pytest.MonkeyPatch, module: Any, result: str, code: int) -> None:
    # Another test of this process can have found out that "the module" has no such curve.
    memory = "_UNSUPPORTED_CURVES" if module is ecdh else "_UNSUPPORTED_CURVE_OIDS"
    monkeypatch.setattr(module, memory, set())
    monkeypatch.setattr(module, "provision_ec_private_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(module, "derive_key", refuse("C_DeriveKey", code))
    vec = {
        "_key_size": 32,
        "tcId": 1,
        "public": G[:-1] + "4" if module is ecdh else "00" * 32,
        "private": f"{2:064x}",
        "shared": "ab" * 32,
        "result": result,
        "flags": [],
        "_curve": "secp256r1" if module is ecdh else "curve25519",
        "_encoding": "ecpoint" if module is ecdh else "raw",
        "_file": "own",
        "_group": {},
        "_oid": xdh.X25519_OID,
    }
    (ecdh.test_ecdh if module is ecdh else xdh.test_xdh)(SESSION, SimpleNamespace(), "tc1", vec)


@pytest.mark.parametrize("module", [ecdh, xdh])
def test_the_other_public_key_of_a_key_agreement(
    monkeypatch: pytest.MonkeyPatch, module: Any
) -> None:
    def judged(result: str, code: int = int(CKR_PUBLIC_KEY_INVALID)) -> str:
        return outcome(lambda: _derive(monkeypatch, module, result, code))

    assert judged("invalid") == judged("acceptable") == "pass"
    assert judged("valid") == "fail"
    assert judged("invalid", int(CKR_VENDOR_DEFINED)) == "xfail"
