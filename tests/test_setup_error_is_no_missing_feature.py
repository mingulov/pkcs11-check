"""An error of the module during the setup is no sign of a missing feature or of protection."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKM_AES_OFB,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import (
    test_ec_import_coherence,
    test_key_lifecycle,
    test_nested_template_enforcement_extended,
)
from pkcs11_check.testcases.acvp.aes import base_runner_simple as mct
from pkcs11_check.testcases.security import (
    test_parameter_validation,
    test_tookan,
    test_unwrap_padding_oracle,
)

FAILS, XFAILS, SKIPS = pytest.fail.Exception, pytest.xfail.Exception, pytest.skip.Exception
UNDEFINED = 0x1234


def _outcome(call: Any) -> Any:
    try:
        call()
    except (FAILS, XFAILS, SKIPS) as exc:
        return type(exc)
    return None


def _token(function: str, code: int) -> Any:
    class Raw:
        def __getattr__(self, name: str) -> Any:
            return lambda *_args: code if name == function else int(CKR_OK)

    return SimpleNamespace(
        raw=Raw(),
        sh=1,
        slot_id=0,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda _name, _flag: True,
    )


def _refuse(code: int) -> Any:
    def call(*_args: Any, **_kwargs: Any) -> Any:
        raise CkrAssertionError("refused", code)

    return call


@pytest.mark.parametrize(
    ("code", "outcome"), [(CKR_GENERAL_ERROR, XFAILS), (CKR_CURVE_NOT_SUPPORTED, SKIPS)]
)
def test_curve(monkeypatch: pytest.MonkeyPatch, code: int, outcome: Any) -> None:
    token = _token("C_GenerateKeyPair", code)
    test = test_key_lifecycle.TestECKeyLifecycle().test_ec_export_import_verify
    assert _outcome(lambda: test(token)) is outcome


@pytest.mark.parametrize(("code", "outcome"), [(0x30, XFAILS), (CKR_CURVE_NOT_SUPPORTED, SKIPS)])
def test_curve_import(monkeypatch: pytest.MonkeyPatch, code: int, outcome: Any) -> None:
    module = test_ec_import_coherence
    monkeypatch.setattr(module, "skip_unless_create_object_supported", lambda _rs: None)
    monkeypatch.setattr(module, "import_ec_public_key_negotiated", _refuse(code))
    token = _token("", 0)
    test = module.test_ec_public_key_import_is_coherent
    assert _outcome(lambda: test(token, "secp256r1")) is outcome


@pytest.mark.parametrize(
    ("code", "outcome"), [(CKR_GENERAL_ERROR, XFAILS), (CKR_TEMPLATE_INCONSISTENT, SKIPS)]
)
def test_nested_template(code: int, outcome: Any) -> None:
    module = test_nested_template_enforcement_extended
    judge = module._skip_if_template_is_refused
    assert _outcome(lambda: judge(code, "CKA_UNWRAP_TEMPLATE", "C_GenerateKey")) is outcome


@pytest.mark.parametrize(
    ("code", "outcome"),
    [(UNDEFINED, FAILS), (CKR_GENERAL_ERROR, XFAILS), (CKR_TEMPLATE_INCONSISTENT, None)],
)
def test_low_rsa_exponent(monkeypatch: pytest.MonkeyPatch, code: int, outcome: Any) -> None:
    module = test_parameter_validation
    monkeypatch.setattr(module, "gen_rsa_keypair", _refuse(code))
    test = module.TestRsaExponent().test_rsa_weak_public_exponent
    assert _outcome(lambda: test(_token("", 0), 3)) is outcome


@pytest.mark.parametrize(
    ("first", "outcome"),
    [(UNDEFINED, FAILS), (CKR_GENERAL_ERROR, XFAILS), (CKR_TEMPLATE_INCONSISTENT, None)],
)
def test_unwrap_control(first: int, outcome: Any) -> None:
    """A later template that works answers a refusal of the first one, not an error."""
    module = test_unwrap_padding_oracle
    good = module._Attempt(int(CKR_OK), None, None)
    shown = module._control_to_judge(module._Attempt(first, None, None), good)
    assert _outcome(lambda: module._judge_control(shown, b"", when="before")) is outcome


@pytest.mark.parametrize("step", ["reference", "decrypt", "import", "candidate"])
@pytest.mark.parametrize("code", [CKR_GENERAL_ERROR, CKR_FUNCTION_NOT_SUPPORTED])
def test_wrap_then_decrypt(monkeypatch: pytest.MonkeyPatch, step: str, code: int) -> None:
    module = test_tookan
    encryptions: list[int] = []

    def encrypt(*_args: Any, **_kwargs: Any) -> bytes:
        encryptions.append(1)
        if step == ("reference" if len(encryptions) == 1 else "candidate"):
            _refuse(code)()
        return bytes([len(encryptions)]) * 32

    monkeypatch.setattr(module, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(module, "read_attributes", lambda *_a: {CKA_EXTRACTABLE: False})
    monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(module, "encrypt_single", encrypt)
    monkeypatch.setattr(module, "wrap_key", lambda *_a, **_k: bytes(16))
    for name, at in (("decrypt_single", "decrypt"), ("import_secret_key", "import")):
        value: Any = bytes(16) if at == "decrypt" else 2
        monkeypatch.setattr(
            module, name, _refuse(code) if step == at else lambda *_a, _v=value, **_k: _v
        )
    test = next(
        getattr(cls(), "test_cbc_wrap_then_decrypt_extraction_oracle")
        for cls in vars(module).values()
        if hasattr(cls, "test_cbc_wrap_then_decrypt_extraction_oracle")
    )
    clean = SKIPS if step == "reference" else None
    expected = XFAILS if code == CKR_GENERAL_ERROR else clean
    assert _outcome(lambda: test(_token("", 0))) is expected


@pytest.mark.parametrize("function", ["C_EncryptUpdate", "C_EncryptFinal"])
@pytest.mark.parametrize("wrong", [False, True])
def test_chain_in_parts(monkeypatch: pytest.MonkeyPatch, function: str, wrong: bool) -> None:
    """The error is reported once, and the vector is still checked by single calls."""
    data = bytes(16)
    monkeypatch.setattr(mct, "_MCT_ITERATIONS", 1)
    monkeypatch.setattr(mct, "_import_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(mct, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(mct, "_cancel_operation", lambda *_a: None)
    singles: list[int] = []

    def single(*_args: Any, **_kwargs: Any) -> bytes:
        singles.append(1)
        return b"x" * 16 if wrong else data

    monkeypatch.setattr(mct, "encrypt_single", single)

    def raw(name: str) -> Any:
        def call(*args: Any) -> int:
            if name == function:
                return int(CKR_GENERAL_ERROR)
            if name == "C_EncryptFinal":
                args[-1]._obj.value = 0
            elif name == "C_EncryptUpdate":
                args[-1]._obj.value = 16
            return int(CKR_OK)

        return call

    names = ("C_EncryptInit", "C_EncryptUpdate", "C_EncryptFinal")
    token = SimpleNamespace(
        raw=SimpleNamespace(**{name: raw(name) for name in names}),
        sh=1,
        has_mechanism=lambda _name: True,
    )
    block = {"key": data, "iv": data, "pt": data, "ct_expected": data, "block_index": 0}
    mct.reset_multipart_faults()

    def run() -> Any:
        return _outcome(
            lambda: mct.run_multiblock_encrypt_test(
                token, "v", {"blocks": [block]}, "AES_OFB", CKM_AES_OFB
            )
        )

    assert run() is (FAILS if wrong else XFAILS)
    assert "CKR_GENERAL_ERROR" in " ".join(str(r) for r in classification.get_records())
    assert run() is (FAILS if wrong else None)
    assert len(singles) == 2
