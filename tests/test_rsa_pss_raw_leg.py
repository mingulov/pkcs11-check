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
    from pkcs11_check.raw.types_std import CKM_RSA_PKCS_PSS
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
        "_mgf": 0x00000041,  # CKG_MGF1_SHA256
        "_hash_mech": 0x00000060,  # CKM_SHA256
        "_sLen": 32,
        "_mechanism": 0x43,  # combined; raw leg must NOT use this
        "_group": {"publicKey": {"modulus": "C1" * 128, "publicExponent": "010001"}},
    }
    pss_mod.test_rsa_pss_raw(_FakeRs(), "pin:tc-valid", vec)

    assert captured["mech"] == int(CKM_RSA_PKCS_PSS)
    assert captured["data"] == raw_pss_digest("SHA-256", _MSG)
    assert captured["data"] != _MSG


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
