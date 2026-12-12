"""One sign KAT may compare a fixed output or verify a known positive.

Only existing positive fixtures are used. Synthetic operation boundaries
return the fixture's answer; they do not execute or assess cryptography.
"""

from __future__ import annotations

from collections import Counter
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_mech_sign as sign
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog
from pkcs11_check.testcases.mechanism_selection import SIGN_VERIFY_ROUNDTRIP
from pkcs11_check.testcases.mechanism_vectors import load_positive_vectors


def _trace(name: str, patch: pytest.MonkeyPatch) -> Counter[str]:
    catalog = MechanismCatalog.from_manifest(
        SimpleNamespace(mechanism_info={name: {"flags": int(ck.CKF_SIGN | ck.CKF_VERIFY)}})
    )
    (entry,) = catalog.filter_for_scenario(SIGN_VERIFY_ROUNDTRIP)
    assert entry.mech_name == name
    cfg = entry.config
    assert cfg is not None and cfg.vector_file
    rows = load_positive_vectors(cfg.vector_file)
    assert rows
    events: Counter[str] = Counter()
    rs = SimpleNamespace(raw=object(), sh=1)

    def stub(label: str) -> Any:
        def record(*args: Any, **kw: Any) -> int:
            events[label] += 1
            return 2 if label == "public" else 1

        return record

    def vector(mid: int, data: bytes, index: int) -> bytes:
        row = rows[index]
        assert int(mid) == int(entry.mech_id) and data == bytes.fromhex(row["input_hex"])
        return bytes.fromhex(row["signature_hex"] if "signature_hex" in row else row["mac_hex"])

    def sign_one(raw: object, sh: int, key: int, mid: int, data: bytes, **kw: Any) -> bytes:
        answer = vector(mid, data, events["sign"])
        events["sign"] += 1
        return answer

    def verify(
        raw: object, sh: int, key: int, mid: int, data: bytes, result: bytes, **kw: Any
    ) -> bool:
        assert result == vector(mid, data, events["verify"])
        events["verify"] += 1
        return True

    compare = sign.assert_correct

    def check(**kw: Any) -> None:
        compare(**kw)
        events["compare"] += 1

    patch.setattr(sign, "import_secret_key_negotiated", stub("mac"))
    patch.setattr(sign, "provision_ec_private_key", stub("ec"))
    patch.setattr(sign, "provision_rsa_private_key", stub("rsa"))
    patch.setattr(sign, "import_rsa_public_key_negotiated", stub("public"))
    patch.setattr(sign, "destroy_quietly", stub("destroy"))
    patch.setattr(sign, "sign_single", sign_one)
    patch.setattr(sign, "verify_single", verify)
    patch.setattr(sign, "assert_correct", check)
    sign.TestMechSignKAT().test_kat_vector(rs, entry, None)
    return events


@pytest.mark.parametrize(
    "name",
    ["ECDSA_SHA256", "EDDSA", "SHA256_RSA_PKCS", "SHA256_RSA_PKCS_PSS", "SHA256_HMAC"],
)
def test_known_answer_has_oracle(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    try:
        calls = _trace(name, monkeypatch)
    except pytest.skip.Exception as exc:
        # A labelled absence of an oracle beats a misleading KAT pass.
        assert name in {"ECDSA_SHA256", "EDDSA"} and "known answer" in str(exc).lower()
        return
    assert calls["compare"] + calls["verify"] > 0, (
        "no comparison or reference verification: " + name
    )
