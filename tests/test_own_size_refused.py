"""A module names the size of an output, and then refuses a buffer of just that size.

PKCS#11 v3.2 section 5.2: a query with NULL gives "a number of bytes which would suffice".
"""

from __future__ import annotations

from ctypes import string_at
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_operation_state, test_rsa_oaep, test_sign_recover


@pytest.mark.parametrize(
    ("parse", "operation"),
    [
        (test_sign_recover._ckr_records, "SignRecover"),
        (test_sign_recover._ckr_records, "VerifyRecover"),
        (test_operation_state._ckr_measurements, "GetState_data"),
    ],
)
def test_the_code_that_a_child_process_prints(parse: Any, operation: str) -> None:
    size = operation.replace("_data", "") + ("_len" if "_" in operation else "Len")
    for line, reason, outcome in (
        (f"CKR:{operation}:0x150", "self_contradiction", "fail"),
        (f"CKR:{operation}:0x30", "not_operational", "xfail"),
        (f"CKR:{size}:0x150", "not_operational", "xfail"),  # an answer to the query itself
    ):
        (record,) = parse(line, "probe")[0]
        assert (record.reason, record.outcome) == (reason, outcome), line
    assert (
        "of the size that it had just named" in parse(f"CKR:{operation}:0x150", "x")[0][0].summary
    )


class _Decrypts:
    def __init__(self, second: int) -> None:
        self.second = second

    def C_DecryptInit(self, *_: Any) -> int:  # noqa: N802
        return int(ck.CKR_OK)

    def C_Decrypt(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        assert len(string_at(data, size)) == 256
        if out is None:
            length._obj.value = 256
            return int(ck.CKR_OK)
        return self.second


@pytest.mark.parametrize(
    ("second", "outcome", "reason"),
    [
        (ck.CKR_BUFFER_TOO_SMALL, pytest.fail.Exception, "self_contradiction"),
        (ck.CKR_FUNCTION_FAILED, pytest.xfail.Exception, "not_operational"),
    ],
)
def test_oaep_decryption(
    monkeypatch: pytest.MonkeyPatch, second: int, outcome: type[BaseException], reason: str
) -> None:
    key = rsa.generate_private_key(65537, 2048).public_key()
    monkeypatch.setattr(test_rsa_oaep, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(test_rsa_oaep, "read_rsa_public_key_or_xfail", lambda *_a: key)
    monkeypatch.setattr(test_rsa_oaep, "destroy_quietly", lambda *_a: None)
    classification.clear()
    rs = SimpleNamespace(raw=_Decrypts(int(second)), sh=1, has_mechanism=lambda _n: True)
    with pytest.raises(outcome):
        test_rsa_oaep.TestRSAOAEPCrossVerify().test_encrypt_crypto_decrypt_p11(rs)
    assert classification.get_records()[-1].reason == reason
