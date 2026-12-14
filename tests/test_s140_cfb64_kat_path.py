"""The generic encrypt KAT reaches an answer for AES-CFB64.

With the CFB64 vector file linked, the ordinary known-answer path must
compare all three rows instead of skipping for missing vectors. The
provider double answers from the SP 800-38A section 6.3 recurrence over
the AES block primitive and refuses any other width, so a wrong file or
link fails loudly rather than passing vacuously.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_mech_encrypt
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog
from pkcs11_check.testcases.mechanism_selection import ENCRYPT_ROUNDTRIP


def _cfb64_answer(key: bytes, iv: bytes, data: bytes) -> bytes:
    """One 64-bit-segment CFB encryption (SP 800-38A section 6.3)."""
    assert len(iv) == 16 and len(data) % 8 == 0
    block = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # nosec B305
    out = bytearray()
    state = iv
    for at in range(0, len(data), 8):
        stream = block.update(state)[:8]
        piece = bytes(a ^ b for a, b in zip(data[at : at + 8], stream))
        out += piece
        state = state[8:] + piece
    assert block.finalize() == b""
    return bytes(out)


def test_cfb64_kat_compares_all_three_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    profile = {
        "flags": int(ck.CKF_ENCRYPT | ck.CKF_DECRYPT),
        "min_key_size": 16,
        "max_key_size": 32,
    }
    manifest = SimpleNamespace(mechanism_info={"AES_CFB64": profile})
    (entry,) = MechanismCatalog.from_manifest(manifest).filter_for_scenario(ENCRYPT_ROUNDTRIP)
    assert entry.config is not None and entry.config.vector_file == "aes_cfb64.json"

    live: dict[int, bytes] = {}
    compared: list[int] = []

    def admit(rs: Any, kind: int, value: bytes, **_: Any) -> int:
        assert kind == int(ck.CKK_AES)
        handle = len(compared) + len(live) + 1
        live[handle] = value
        return handle

    def answer(
        raw: Any,
        sh: int,
        handle: int,
        mech: int,
        msg: bytes,
        *,
        mech_param: Any,
        **_: Any,
    ) -> bytes:
        assert mech == int(entry.mech_id)
        assert int(mech_param.ck.mechanism) == int(entry.mech_id)
        assert int(mech_param.ck.ulParameterLen) == 16
        compared.append(len(live[handle]) * 8)
        return _cfb64_answer(live[handle], bytes(mech_param.storage), msg)

    def dispose(raw: Any, sh: int, handle: int) -> None:
        live.pop(handle)

    monkeypatch.setattr(test_mech_encrypt, "import_secret_key_negotiated", admit)
    monkeypatch.setattr(test_mech_encrypt, "encrypt_single", answer)
    monkeypatch.setattr(test_mech_encrypt, "destroy_quietly", dispose)
    session = SimpleNamespace(sh=7, raw=object())
    try:
        test_mech_encrypt.TestMechEncryptKAT().test_kat_vector(session, entry)
    except pytest.skip.Exception as exc:
        pytest.fail(f"AES_CFB64: KAT skipped instead of comparing: {exc}")
    assert not live
    assert sorted(compared) == [128, 192, 256]
