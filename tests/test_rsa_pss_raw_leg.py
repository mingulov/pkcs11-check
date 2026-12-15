"""Unit pins for the #153 raw-PSS leg (CKM_RSA_PKCS_PSS).

The digest mapping is the leg's correctness core: the module receives
the externally computed digest, so a wrong name -> hashlib mapping
would feed the wrong prehash and every vector would misbehave. Hash
names here use the Wycheproof group form (``vec["_sha"]``, e.g.
``"SHA-256"``) because that is what the leg passes in. The forced-tc3
pins prove the two issue-named vectors execute in the raw leg even
when deduped to their ``_params`` twins in the combined leg.
"""

import hashlib

import pytest

from pkcs11_check.testcases._rsa_pss_operability import raw_pss_digest
from pkcs11_check.testcases.wycheproof.test_wycheproof_rsa_pss import (
    _ALL_PSS_VECTORS,
    _RAW_PSS_VECTORS,
    _load_raw_pss_vectors,
)

_MSG = b"pkcs11-check raw-pss digest pin"

_HASH_PAIRS = [
    ("SHA-1", "sha1"),
    ("SHA-224", "sha224"),
    ("SHA-256", "sha256"),
    ("SHA-384", "sha384"),
    ("SHA-512", "sha512"),
    ("SHA3-224", "sha3_224"),
    ("SHA3-256", "sha3_256"),
    ("SHA3-384", "sha3_384"),
    ("SHA3-512", "sha3_512"),
]


@pytest.mark.parametrize(("wyc_name", "hashlib_name"), _HASH_PAIRS)
def test_raw_pss_digest_matches_hashlib(wyc_name: str, hashlib_name: str) -> None:
    assert raw_pss_digest(wyc_name, _MSG) == hashlib.new(hashlib_name, _MSG).digest()


def test_raw_pss_digest_empty_message() -> None:
    assert raw_pss_digest("SHA-256", b"") == hashlib.sha256(b"").digest()


def test_raw_pss_digest_unknown_name_raises() -> None:
    with pytest.raises(ValueError, match="unknown PSS hash name"):
        raw_pss_digest("MD5", _MSG)


_FORCED_TC3 = {
    "rsa_pss_2048_sha256_mgf1_0_test.json:tc3-valid",
    "rsa_pss_2048_sha256_mgf1_32_test.json:tc3-valid",
}


@pytest.mark.mixed_module_vectors
def test_raw_vectors_include_forced_tc3s() -> None:
    raw_ids = {vec_id for vec_id, _ in _RAW_PSS_VECTORS}
    assert _FORCED_TC3 <= raw_ids


def test_raw_leg_wiring_verifies_digest_with_raw_mechanism(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Wiring pin: the raw leg must verify the externally computed
    digest (not the message) under CKM_RSA_PKCS_PSS. A wiring swap
    (message instead of digest, combined mechanism) would pass the
    digest-mapping pins above and only fail against a live provider.
    """
    from pkcs11_check.raw.types_std import CKG_MGF1_SHA256, CKM_RSA_PKCS_PSS, CKM_SHA256
    from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_pss as pss_mod

    captured: dict[str, object] = {}

    def _fake_verify_single(
        raw: object, sh: object, key: object, mech: object, data: object, sig: object, **kw: object
    ) -> bool:
        captured.update(mech=mech, data=data, kw=kw)
        return True

    monkeypatch.setattr(pss_mod, "verify_single", _fake_verify_single)
    monkeypatch.setattr(pss_mod, "import_rsa_public_key_negotiated", lambda *a, **k: 7)
    monkeypatch.setattr(pss_mod, "destroy_quietly", lambda *a, **k: None)
    monkeypatch.setattr(pss_mod, "set_params", lambda *a, **k: None)
    monkeypatch.setattr(pss_mod, "get_session_info", lambda *a, **k: {})

    class _FakeRs:
        raw = object()
        sh = object()

        def has_mechanism(self, _name: str) -> bool:
            return True

    vec = {
        "msg": _MSG.hex(),
        "sig": "00" * 256,
        "result": "valid",
        "_sha": "SHA-256",
        "_mgf": int(CKG_MGF1_SHA256),
        "_hash_mech": int(CKM_SHA256),
        "_sLen": 32,
        "_mechanism": 0x43,  # combined; raw leg must NOT use this
        "_group": {"publicKey": {"modulus": "C1" * 128, "publicExponent": "010001"}},
    }
    pss_mod.test_rsa_pss_raw(_FakeRs(), "pin:tc-valid", vec)

    assert captured["mech"] == int(CKM_RSA_PKCS_PSS)
    assert captured["data"] == raw_pss_digest("SHA-256", _MSG)
    assert captured["data"] != _MSG
    assert captured["kw"].get("mech_param") is not None  # type: ignore[attr-defined]


def test_raw_leg_malformed_sig_never_imports_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """R6-F2: signature decoding happens before key import, so a
    malformed hex signature raises without importing (nothing to
    clean up, no leaked session object)."""
    from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_pss as pss_mod

    imports: list[object] = []

    def _fake_import(*a: object, **k: object) -> int:
        imports.append(a)
        return 7

    monkeypatch.setattr(pss_mod, "import_rsa_public_key_negotiated", _fake_import)

    class _FakeRs:
        raw = object()
        sh = object()

        def has_mechanism(self, _name: str) -> bool:
            return True

    vec = {
        "msg": _MSG.hex(),
        "sig": "not-hex!",
        "result": "valid",
        "_sha": "SHA-256",
        "_mgf": 0x41,
        "_hash_mech": 0x60,
        "_sLen": 32,
        "_mechanism": 0x43,
        "_group": {"publicKey": {"modulus": "C1" * 128, "publicExponent": "010001"}},
    }
    with pytest.raises(ValueError):
        pss_mod.test_rsa_pss_raw(_FakeRs(), "pin:tc-badsig", vec)  # type: ignore[arg-type]
    assert imports == []


def test_raw_leg_bad_salt_len_never_imports_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """R7-F2: PSS parameter packing also precedes key import, so a
    malformed sLen raises before any session object exists."""
    from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_pss as pss_mod

    imports: list[object] = []
    monkeypatch.setattr(
        pss_mod,
        "import_rsa_public_key_negotiated",
        lambda *a, **k: imports.append(a) or 7,
    )

    class _FakeRs:
        raw = object()
        sh = object()

        def has_mechanism(self, _name: str) -> bool:
            return True

    vec = {
        "msg": _MSG.hex(),
        "sig": "00" * 256,
        "result": "valid",
        "_sha": "SHA-256",
        "_mgf": 0x41,
        "_hash_mech": 0x60,
        "_sLen": "bad",
        "_mechanism": 0x43,
        "_group": {"publicKey": {"modulus": "C1" * 128, "publicExponent": "010001"}},
    }
    with pytest.raises(TypeError):
        pss_mod.test_rsa_pss_raw(_FakeRs(), "pin:tc-badsalt", vec)  # type: ignore[arg-type]
    assert imports == []


def test_combined_leg_bad_salt_len_never_imports_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R7-F2 (combined leg): same packing-before-import ordering."""
    from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_pss as pss_mod

    imports: list[object] = []
    monkeypatch.setattr(
        pss_mod,
        "import_rsa_public_key_negotiated",
        lambda *a, **k: imports.append(a) or 7,
    )

    class _FakeRs:
        raw = object()
        sh = object()

        def has_mechanism(self, _name: str) -> bool:
            return True

    vec = {
        "msg": _MSG.hex(),
        "sig": "00" * 256,
        "result": "valid",
        "_sha": "SHA-256",
        "_mgf": 0x41,
        "_hash_mech": 0x60,
        "_sLen": "bad",
        "_mechanism": 0x43,
        "_group": {"publicKey": {"modulus": "C1" * 128, "publicExponent": "010001"}},
    }
    with pytest.raises(TypeError):
        pss_mod.test_rsa_pss(_FakeRs(), "pin:tc-badsalt", vec)  # type: ignore[arg-type]
    assert imports == []


def test_raw_probe_signs_and_verifies_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    """Behavioral pin: pss_raw_operability's self-roundtrip feeds the
    externally computed digest (never the probe message) to both sign
    and verify under CKM_RSA_PKCS_PSS -- the property that makes the
    raw probe independent from the combined probe, which signs the
    message itself under the combined mechanism.
    """
    from pkcs11_check.raw.types_std import (
        CKG_MGF1_SHA256,
        CKM_RSA_PKCS_PSS,
        CKM_SHA256,
    )
    from pkcs11_check.testcases import _rsa_pss_operability as ops
    from pkcs11_check.testcases._operability import Operability, reset_operability_cache

    seen: dict[str, object] = {}

    def _fake_sign(
        raw: object, sh: object, key: object, mech: object, data: object, **kw: object
    ) -> bytes:
        seen["sign_mech"] = mech
        seen["sign_data"] = data
        return b"probe-sig"

    def _fake_verify(
        raw: object, sh: object, key: object, mech: object, data: object, sig: object, **kw: object
    ) -> bool:
        seen["verify_mech"] = mech
        seen["verify_data"] = data
        seen["verify_sig"] = sig
        return True

    monkeypatch.setattr(ops, "gen_rsa_keypair", lambda *a, **k: (11, 12))
    monkeypatch.setattr(ops, "sign_single", _fake_sign)
    monkeypatch.setattr(ops, "verify_single", _fake_verify)
    monkeypatch.setattr(ops, "destroy_quietly", lambda *a, **k: None)

    class _FakeRs:
        raw = object()
        sh = object()

    # Isolate the process-global operability cache so a repeated run
    # in this interpreter still executes the capture doubles.
    reset_operability_cache()
    probe = ops.pss_raw_operability(
        _FakeRs(),
        int(CKM_SHA256),
        int(CKG_MGF1_SHA256),
        33,
        "SHA-256",
    )
    result = probe  # pss_raw_operability returns the executed result
    assert result.status is Operability.OPERATIONAL
    expected = raw_pss_digest("SHA-256", ops._PSS_PROBE_MESSAGE)
    assert seen["sign_mech"] == int(CKM_RSA_PKCS_PSS)
    assert seen["verify_mech"] == int(CKM_RSA_PKCS_PSS)
    assert seen["sign_data"] == expected
    assert seen["verify_data"] == expected
    assert seen["sign_data"] != ops._PSS_PROBE_MESSAGE
    assert seen["verify_sig"] == b"probe-sig"
    reset_operability_cache()


def test_raw_leg_consults_raw_probe_not_combined(monkeypatch: pytest.MonkeyPatch) -> None:
    """Wiring pin: on a cleanly rejected invalid vector the raw leg
    consults pss_raw_operability (its own probe), never the combined
    probe. Swapping the leg's probe lambda would fail here even
    though the happy-path wiring test above stays green.
    """
    from pkcs11_check.raw.rv import CkrAssertionError
    from pkcs11_check.raw.types_std import (
        CKG_MGF1_SHA256,
        CKM_SHA256,
        CKR_SIGNATURE_INVALID,
    )
    from pkcs11_check.testcases._operability import Operability, OperabilityResult
    from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_pss as pss_mod

    calls: list[str] = []

    def _raw_probe(*_a: object) -> OperabilityResult:
        calls.append("raw")
        return OperabilityResult(Operability.OPERATIONAL, "raw probe consulted")

    def _combo_probe(*_a: object) -> OperabilityResult:
        calls.append("combined")
        raise AssertionError("combined probe must not be consulted by the raw leg")

    def _rejecting_verify(*_a: object, **_k: object) -> bool:
        raise CkrAssertionError("bad signature", int(CKR_SIGNATURE_INVALID), "C_Verify")

    monkeypatch.setattr(pss_mod, "verify_single", _rejecting_verify)
    monkeypatch.setattr(pss_mod, "pss_raw_operability", _raw_probe)
    monkeypatch.setattr(pss_mod, "pss_combo_operability", _combo_probe)
    monkeypatch.setattr(pss_mod, "import_rsa_public_key_negotiated", lambda *a, **k: 7)
    monkeypatch.setattr(pss_mod, "destroy_quietly", lambda *a, **k: None)
    monkeypatch.setattr(pss_mod, "set_params", lambda *a, **k: None)
    monkeypatch.setattr(pss_mod, "get_session_info", lambda *a, **k: {})

    class _FakeRs:
        raw = object()
        sh = object()

        def has_mechanism(self, _name: str) -> bool:
            return True

    vec = {
        "msg": _MSG.hex(),
        "sig": "00" * 256,
        "result": "invalid",
        "_sha": "SHA-256",
        "_mgf": int(CKG_MGF1_SHA256),
        "_hash_mech": int(CKM_SHA256),
        "_sLen": 32,
        "_mechanism": 0x43,
        "_group": {"publicKey": {"modulus": "C1" * 128, "publicExponent": "010001"}},
    }
    pss_mod.test_rsa_pss_raw(_FakeRs(), "pin:tc-invalid", vec)
    assert calls == ["raw"]


@pytest.mark.mixed_module_vectors
def test_raw_loader_idempotent_and_shaped() -> None:
    again = _load_raw_pss_vectors()
    assert again == _RAW_PSS_VECTORS
    raw_ids = [vec_id for vec_id, _ in again]
    assert len(raw_ids) == len(set(raw_ids))  # no duplicates
    for _, vec in again:
        assert vec["_sha"] in {wyc for wyc, _ in _HASH_PAIRS}
    # Every raw vector is a combined-leg vector (same signature, raw
    # mechanism + externally computed digest instead of the message).
    combined_ids = {vec_id for vec_id, _ in _ALL_PSS_VECTORS}
    assert set(raw_ids) <= combined_ids
