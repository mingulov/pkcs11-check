"""Meta-tests for the effect-based mechanism operability probe (triage H2).

The probe replaces per-CKR xfail allowlists in KAT runners: a mechanism is
classified by what it DID with one canonical known-answer operation, not by
which error code a vector run happened to return.

- canonical OK + correct output  -> OPERATIONAL: vector failures stay findings
  (only spec-legal parameter-shape rejects remain xfail)
- canonical clean CKR error      -> NOT_OPERATIONAL: advertised but not
  operational, vector clean errors xfail regardless of CKR (bouncyhsm CCM
  GENERAL_ERROR == kryoptic PARAM_INVALID; no provider identity, no allowlist)
- canonical OK + wrong output    -> WRONG_OUTPUT: crypto break; a refused vector
  fails with it
- canonical setup failed         -> INCONCLUSIVE: no mechanism evidence (e.g.
  the key import path is broken, see triage H6) -> legacy param-shape rules
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKG_MGF1_SHA1,
    CKG_MGF1_SHA256,
    CKM_RSA_PKCS_PSS,
    CKM_SHA256,
    CKM_SHA512_224,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases import _aes_operability as aes
from pkcs11_check.testcases import _rsa_pss_operability as pss
from pkcs11_check.testcases._operability import (
    Operability,
    OperabilityResult,
    classify_kat_clean_error,
    probe_operability,
    reset_operability_cache,
)
from pkcs11_check.testcases.acvp import test_acvp_rsa
from pkcs11_check.testcases.acvp.aes import base_runner_aead, test_gcm, test_wrap, test_xts
from pkcs11_check.testcases.wycheproof import test_wycheproof_chacha as chacha
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_oaep as oaep


@pytest.fixture(autouse=True)
def _fresh_cache() -> None:
    reset_operability_cache()


def _ckr(rv: int) -> CkrAssertionError:
    return CkrAssertionError(f"Unexpected CK_RV; rv={rv}", int(rv))


def _missing_host_hash(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    real_new = hashlib.new

    def _new(hash_name: str, *args: Any, **kwargs: Any) -> Any:
        if hash_name == name:
            raise ValueError(f"unsupported hash type {name}")
        return real_new(hash_name, *args, **kwargs)

    monkeypatch.setattr(hashlib, "new", _new)


def _oaep_probe_args(*, sha: str, mgf_sha: str) -> dict[str, Any]:
    return {
        "modulus": b"\x01" * 256,
        "pub_exponent": b"\x01\x00\x01",
        "sha": sha,
        "mgf_sha": mgf_sha,
        "hash_mech": int(CKM_SHA512_224),
        "mgf": int(CKG_MGF1_SHA1),
    }


class _RsaSession:
    raw = object()
    sh = 1

    def has_mechanism(self, _name: str) -> bool:
        return True


def _synthetic_oaep_vector(*, result: str, sha: str, mgf_sha: str) -> dict[str, Any]:
    key = {
        "modulus": "01" * 256,
        "publicExponent": "010001",
        "privateExponent": "01",
        "prime1": "01",
        "prime2": "01",
        "exponent1": "01",
        "exponent2": "01",
        "coefficient": "01",
    }
    return {
        "ct": "00",
        "msg": "",
        "result": result,
        "label": "",
        "_sha": sha,
        "_mgfSha": mgf_sha,
        "_group": {"privateKey": key},
    }


OPERATIONAL = OperabilityResult(Operability.OPERATIONAL, "canonical OK")
NOT_OPERATIONAL = OperabilityResult(Operability.NOT_OPERATIONAL, "canonical CKR_GENERAL_ERROR")
WRONG_OUTPUT = OperabilityResult(Operability.WRONG_OUTPUT, "canonical ct mismatch")
INCONCLUSIVE = OperabilityResult(Operability.INCONCLUSIVE, "canonical key import failed")


def test_probe_runs_once_per_key() -> None:
    calls = 0

    def probe() -> OperabilityResult:
        nonlocal calls
        calls += 1
        return OPERATIONAL

    assert probe_operability("AES_CCM:encrypt", probe) is OPERATIONAL
    assert probe_operability("AES_CCM:encrypt", probe) is OPERATIONAL
    assert calls == 1


def test_probe_keys_are_independent() -> None:
    assert probe_operability("a", lambda: OPERATIONAL).status is Operability.OPERATIONAL
    assert probe_operability("b", lambda: NOT_OPERATIONAL).status is Operability.NOT_OPERATIONAL


def test_not_operational_xfails_any_clean_ckr() -> None:
    """bouncyhsm CCM: every vector returns GENERAL_ERROR and the canonical does
    too -> xfail without any CKR allowlist."""
    with pytest.raises(pytest.xfail.Exception, match="advertised but not operational"):
        classify_kat_clean_error(
            _ckr(CKR_GENERAL_ERROR), result=NOT_OPERATIONAL, label="AES_CCM encrypt"
        )


def test_operational_param_shape_reject_is_xfail() -> None:
    """kryoptic CCM: canonical works, 7-byte-nonce vector cleanly rejected ->
    recorded deviation, not a hard fail."""
    with pytest.raises(pytest.xfail.Exception, match="cleanly rejected"):
        classify_kat_clean_error(
            _ckr(CKR_MECHANISM_PARAM_INVALID), result=OPERATIONAL, label="AES_CCM encrypt"
        )


def test_operational_clean_reject_is_recorded_deviation() -> None:
    """Per the classification model, a clean error on a positive op is an
    honest deviation (xfail) even when the canonical works — only wrong
    output, crashes and self-contradictions fail. (wolfpkcs11 rejects
    unaligned CTS input with ENCRYPTED_DATA_INVALID while aligned works.)"""
    with pytest.raises(pytest.xfail.Exception, match="cleanly rejected"):
        classify_kat_clean_error(
            _ckr(CKR_GENERAL_ERROR), result=OPERATIONAL, label="AES_CCM encrypt"
        )


def test_wrong_output_never_masks_vector_failures() -> None:
    """Canonical produced WRONG ciphertext: a crypto break. A refused vector fails
    with it; the refusal alone would end as an xfail."""
    exc = _ckr(CKR_MECHANISM_PARAM_INVALID)
    with pytest.raises(pytest.fail.Exception, match="canonical ct mismatch"):
        classify_kat_clean_error(exc, result=WRONG_OUTPUT, label="AES_GCM encrypt")
    assert [record.reason for record in get_records()] == ["wrong_result"]


def test_inconclusive_keeps_legacy_param_shape_rules() -> None:
    """Setup failure (e.g. broken import path, H6) is not mechanism evidence:
    param-shape rejects stay xfail, other CKRs stay findings. A verdict that valid
    data is invalid needs no other evidence."""
    with pytest.raises(pytest.xfail.Exception):
        classify_kat_clean_error(
            _ckr(CKR_MECHANISM_PARAM_INVALID), result=INCONCLUSIVE, label="AES_CCM encrypt"
        )
    with pytest.raises(CkrAssertionError):
        classify_kat_clean_error(
            _ckr(CKR_GENERAL_ERROR), result=INCONCLUSIVE, label="AES_CCM encrypt"
        )
    with pytest.raises(pytest.fail.Exception, match="called valid data invalid"):
        classify_kat_clean_error(
            _ckr(CKR_ENCRYPTED_DATA_INVALID), result=INCONCLUSIVE, label="AES_CCM decrypt"
        )


def test_param_shape_reject_set_is_request_shape_only() -> None:
    """PARAM_SHAPE_REJECTS must contain only request-shape codes (the module
    refused the call shape), never data-verdict or generic-failure codes that
    could mask a crypto break on an operational mechanism."""
    from pkcs11_check.raw.types_std import (
        CKR_ARGUMENTS_BAD,
        CKR_DEVICE_ERROR,
        CKR_ENCRYPTED_DATA_INVALID,
        CKR_FUNCTION_FAILED,
        CKR_MECHANISM_INVALID,
    )
    from pkcs11_check.testcases._operability import PARAM_SHAPE_REJECTS

    assert CKR_MECHANISM_INVALID in PARAM_SHAPE_REJECTS
    assert CKR_MECHANISM_PARAM_INVALID in PARAM_SHAPE_REJECTS
    assert CKR_ARGUMENTS_BAD in PARAM_SHAPE_REJECTS
    for forbidden in (
        CKR_ENCRYPTED_DATA_INVALID,
        CKR_GENERAL_ERROR,
        CKR_DEVICE_ERROR,
        CKR_FUNCTION_FAILED,
    ):
        assert forbidden not in PARAM_SHAPE_REJECTS


def test_non_ckr_assertion_errors_are_reraised() -> None:
    """A plain AssertionError (harness/ctypes bug) must never be read as
    'not operational'."""
    exc = AssertionError("packing bug")
    with pytest.raises(AssertionError) as ei:
        classify_kat_clean_error(exc, result=NOT_OPERATIONAL, label="AES_CCM encrypt")
    assert ei.value is exc


def test_oaep_combo_probe_classifies_by_canonical_effect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H3: opencryptoki rejects valid SHA-512/224 OAEP vectors with
    ENCRYPTED_DATA_INVALID. The combo probe decrypts a cryptography-made
    canonical ciphertext: clean reject -> NOT_OPERATIONAL; round-trip ->
    OPERATIONAL (so the vector rejection stays a finding)."""
    from cryptography.hazmat.primitives.asymmetric import rsa

    from pkcs11_check.raw.types_std import CKG_MGF1_SHA256, CKM_SHA256
    from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_oaep as oaep

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = priv.public_key().public_numbers()
    modulus = nums.n.to_bytes(256, "big")
    pub_exp = nums.e.to_bytes(3, "big")

    class _Rs:
        raw = object()
        sh = 1

    def _reject(*_a: object, **_k: object) -> bytes:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_ENCRYPTED_DATA_INVALID", int(CKR_ENCRYPTED_DATA_INVALID)
        )

    monkeypatch.setattr(oaep, "decrypt_single", _reject)
    res = oaep._oaep_combo_probe(
        _Rs(),
        7,
        modulus=modulus,
        pub_exponent=pub_exp,
        sha="SHA-256",
        mgf_sha="SHA-256",
        hash_mech=int(CKM_SHA256),
        mgf=int(CKG_MGF1_SHA256),
    )
    assert res.status is Operability.NOT_OPERATIONAL

    def _roundtrip(
        _raw: object, _sh: int, _key: int, _mech: object, ct: bytes, **_k: object
    ) -> bytes:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        return priv.decrypt(
            ct,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )

    monkeypatch.setattr(oaep, "decrypt_single", _roundtrip)
    res = oaep._oaep_combo_probe(
        _Rs(),
        7,
        modulus=modulus,
        pub_exponent=pub_exp,
        sha="SHA-256",
        mgf_sha="SHA-256",
        hash_mech=int(CKM_SHA256),
        mgf=int(CKG_MGF1_SHA256),
    )
    assert res.status is Operability.OPERATIONAL


def test_oaep_missing_primary_host_hash_is_inconclusive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _missing_host_hash(monkeypatch, "sha512_224")

    result = oaep._oaep_combo_probe(
        _RsaSession(),
        7,
        **_oaep_probe_args(sha="SHA-512/224", mgf_sha="SHA-1"),
    )

    assert result.status is Operability.INCONCLUSIVE
    assert result.detail == "host Python hashlib lacks SHA-512/224; provider was not probed"


def test_oaep_missing_mgf_host_hash_is_inconclusive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _missing_host_hash(monkeypatch, "sha512_224")

    result = oaep._oaep_combo_probe(
        _RsaSession(),
        7,
        **_oaep_probe_args(sha="SHA-1", mgf_sha="SHA-512/224"),
    )

    assert result.status is Operability.INCONCLUSIVE
    assert result.detail == "host Python hashlib lacks SHA-512/224; provider was not probed"


def test_missing_host_hash_does_not_call_provider_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _missing_host_hash(monkeypatch, "sha512_224")
    calls: list[tuple[object, ...]] = []

    def _decrypt(*args: object, **_kwargs: object) -> bytes:
        calls.append(args)
        raise AssertionError("canonical provider probe must not run")

    monkeypatch.setattr(oaep, "decrypt_single", _decrypt)

    result = oaep._oaep_combo_probe(
        _RsaSession(),
        7,
        **_oaep_probe_args(sha="SHA-512/224", mgf_sha="SHA-1"),
    )

    assert result.status is Operability.INCONCLUSIVE
    assert calls == []


def test_provider_observation_survives_later_inconclusive_oracle() -> None:
    key = "RSA_OAEP:SHA-512/224:SHA-1:decrypt"
    provider_result = OperabilityResult(Operability.NOT_OPERATIONAL, "provider rejected")
    host_result = OperabilityResult(
        Operability.INCONCLUSIVE,
        "host Python hashlib lacks SHA-512/224; provider was not probed",
    )
    calls = 0

    assert probe_operability(key, lambda: provider_result) is provider_result

    def _unexpected_reprobe() -> OperabilityResult:
        nonlocal calls
        calls += 1
        return host_result

    assert probe_operability(key, _unexpected_reprobe) is provider_result
    assert calls == 0


def test_supplied_oaep_vector_still_executes_without_host_oracle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _missing_host_hash(monkeypatch, "sha512_224")
    vec = _synthetic_oaep_vector(result="valid", sha="SHA-512/224", mgf_sha="SHA-1")
    supplied_calls: list[bytes] = []

    monkeypatch.setattr(oaep, "provision_rsa_private_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(oaep, "destroy_quietly", lambda *_a, **_k: None)

    def _decrypt(*args: object, **_kwargs: object) -> bytes:
        supplied_calls.append(args[4])
        raise _ckr(CKR_GENERAL_ERROR)

    monkeypatch.setattr(oaep, "decrypt_single", _decrypt)

    with pytest.raises(pytest.xfail.Exception):
        oaep.test_rsa_oaep(_RsaSession(), None, "synthetic-valid", vec)

    assert supplied_calls == [b"\x00"]


def test_original_vector_provider_response_survives_inconclusive_oracle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _missing_host_hash(monkeypatch, "sha512_224")
    vec = _synthetic_oaep_vector(result="valid", sha="SHA-512/224", mgf_sha="SHA-1")

    monkeypatch.setattr(oaep, "provision_rsa_private_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(oaep, "destroy_quietly", lambda *_a, **_k: None)

    def _decrypt(*_args: object, **_kwargs: object) -> bytes:
        raise _ckr(CKR_GENERAL_ERROR)

    monkeypatch.setattr(oaep, "decrypt_single", _decrypt)

    with pytest.raises(pytest.xfail.Exception):
        oaep.test_rsa_oaep(_RsaSession(), None, "synthetic-record", vec)

    records = get_records()
    assert len(records) == 1
    assert records[0].reason == "not_operational"
    assert records[0].actual_ckr == "CKR_GENERAL_ERROR"


def test_missing_host_hash_does_not_make_negative_reject_vacuous(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _missing_host_hash(monkeypatch, "sha512_224")
    vec = _synthetic_oaep_vector(result="invalid", sha="SHA-512/224", mgf_sha="SHA-1")
    calls = 0

    monkeypatch.setattr(oaep, "provision_rsa_private_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(oaep, "destroy_quietly", lambda *_a, **_k: None)

    def _decrypt(*_args: object, **_kwargs: object) -> bytes:
        nonlocal calls
        calls += 1
        raise _ckr(CKR_ENCRYPTED_DATA_INVALID)

    monkeypatch.setattr(oaep, "decrypt_single", _decrypt)

    oaep.test_rsa_oaep(_RsaSession(), None, "synthetic-invalid", vec)

    assert calls == 1
    assert get_records() == []


_MAKES_THE_KEY = {
    "AES-GCM": (base_runner_aead, "_import_aes_key"),
    "AES-CCM": (base_runner_aead, "_import_aes_key"),
    "AES-GCM-SIV": (test_gcm, "_import_aes_key"),
    "AES-KW": (test_wrap, "_import_aes_key"),
    "AES-XTS": (test_xts, "import_secret_key"),
    "RSA": (test_acvp_rsa, "import_rsa_public_key_negotiated"),
    "ChaCha20": (chacha, "import_secret_key_negotiated"),
    "XTS, short": (aes, "import_secret_key_negotiated"),
    "KW, unwrap": (aes, "import_secret_key_negotiated"),
    "PSS": (pss, "gen_rsa_keypair"),
    "PSS of a digest": (pss, "gen_rsa_keypair"),
}


def _control_without_a_key(name: str, rv: int, monkeypatch: pytest.MonkeyPatch) -> Any:
    def refuse(*_args: Any, **_kwargs: Any) -> int:
        raise _ckr(rv)

    module, function = _MAKES_THE_KEY[name]
    monkeypatch.setattr(module, function, refuse)
    monkeypatch.setattr(module, "destroy_quietly", lambda *_args: None)
    data: dict[str, Any] = {"key": bytes(16), "iv": bytes(12), "test_passed": True}
    monkeypatch.setattr(test_gcm, "_GCM_SIV_DECRYPT_VECTORS", [("one", data)])
    signature = {"mech_name": "SHA256_RSA_PKCS", "expected_pass": True, "n": bytes(256), "e": b"3"}
    monkeypatch.setattr(test_acvp_rsa, "_PKCS15_VER", [("one", signature)])
    monkeypatch.setattr(chacha, "_CHACHA_CANONICAL_VECTOR", {"key": "00" * 32})
    rs: Any = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    sha256, mgf = int(CKM_SHA256), int(CKG_MGF1_SHA256)
    return {
        "AES-GCM": lambda: base_runner_aead._aead_operability(rs, "AES_GCM", "encrypt"),
        "AES-CCM": lambda: base_runner_aead._aead_operability(rs, "AES_CCM", "decrypt"),
        "AES-GCM-SIV": lambda: test_gcm._gcm_siv_operability(rs),
        "AES-KW": lambda: test_wrap._wrap_operability(rs, "AES_KEY_WRAP", "encrypt"),
        "AES-XTS": lambda: test_xts._canonical_xts_probe(rs, "encrypt"),
        "RSA": lambda: test_acvp_rsa._pkcs15_sigver_operability(rs, "SHA256_RSA_PKCS", 2048),
        "ChaCha20": lambda: chacha._chacha_decrypt_operability(rs),
        "XTS, short": lambda: aes.xts_encrypt_operability(rs),
        "KW, unwrap": lambda: aes.kw_unwrap_operability(rs),
        "PSS": lambda: pss.pss_combo_operability(rs, int(CKM_RSA_PKCS_PSS), sha256, mgf, 32),
        "PSS of a digest": lambda: pss.pss_raw_operability(rs, sha256, mgf, 32, "SHA-256"),
    }[name]()


@pytest.mark.parametrize("name", _MAKES_THE_KEY)
def test_an_undefined_code_for_the_key_of_a_control_is_a_fault(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refused key says nothing about the mechanism. An undefined code is no refusal."""
    refused = _control_without_a_key(name, int(CKR_GENERAL_ERROR), monkeypatch)
    expected = "NOT_OPERATIONAL" if name == "AES-GCM-SIV" else "INCONCLUSIVE"
    assert refused.status is Operability[expected]
    reset_operability_cache()
    wrong = _control_without_a_key(name, 0x1234, monkeypatch)
    assert wrong.status is Operability.WRONG_OUTPUT and "undefined" in wrong.detail
    with pytest.raises(pytest.fail.Exception):
        classify_kat_clean_error(_ckr(CKR_MECHANISM_PARAM_INVALID), result=wrong, label="a vector")
