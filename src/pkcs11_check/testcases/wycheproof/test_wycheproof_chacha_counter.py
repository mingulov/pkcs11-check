"""Wycheproof ChaCha20 vectors: the block counter carries, or comes to its end.

The variants with a nonce of 96 bits and a counter of 32, and with 192 and 64 bits (XChaCha20).
A lost carry uses a part of the key stream twice, which gives away both texts.

The file calls more blocks than the counter has values "invalid". PKCS#11 v3.2 tells a module to
refuse that with AES-CTR (section 6.11.3), but section 6.58.5 has no such rule for ChaCha20, so a
module that goes on is a noted deviation here and no failure.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import set_mechanism, set_params, xfail_as
from pkcs11_check.raw.pack import mech_chacha20
from pkcs11_check.raw.recipes import decrypt_single, destroy_quietly, encrypt_single
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKK_CHACHA20,
    CKM_CHACHA20,
    CKR_DATA_LEN_RANGE,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases._known_answers import nonce_choice, without_an_answer
from pkcs11_check.testcases.conftest import (
    assert_correct,
    import_secret_key_negotiated,
    reject_or_classify,
)
from pkcs11_check.testcases.data import WYCHEPROOF_DIR, load_json_cached
from pkcs11_check.testcases.wycheproof._origin import identified_rows

pytestmark = pytest.mark.wycheproof
REQUIRED_MECHANISMS = ["CHACHA20"]

VECTOR_FILE = WYCHEPROOF_DIR / "chacha20_counter_test.json"
_LENGTH_REFUSALS = (CKR_DATA_LEN_RANGE, CKR_ENCRYPTED_DATA_LEN_RANGE)


def _cases() -> list[dict[str, Any]]:
    if not VECTOR_FILE.exists():
        return []
    groups = load_json_cached(VECTOR_FILE)["testGroups"]
    return [case for group in groups for case in identified_rows(VECTOR_FILE, group["tests"])]


CASES = _cases()


@pytest.mark.parametrize("case", CASES, ids=lambda case: f"tc{case['tcId']}-{case['result']}")
def test_chacha20_counter(p11_module_session: Any, case: dict[str, Any]) -> None:
    rs = p11_module_session
    if not rs.has_mechanism("CHACHA20"):
        pytest.skip("CKM_CHACHA20 not supported")
    nonce, start = bytes.fromhex(case["iv"]), bytes.fromhex(case["initialCounter"])
    counter = int.from_bytes(start, "little")  # spec-mandated-le: RFC 8439 section 2.3
    text, answer = bytes.fromhex(case["msg"]), bytes.fromhex(case.get("ct", ""))
    valid = case["result"] == "valid"
    set_params({"cipher": "chacha20", "nonce_bits": str(len(nonce) * 8)})
    set_mechanism("CHACHA20", operation="C_Encrypt", expect_success=valid)
    key = import_secret_key_negotiated(
        rs,
        int(CKK_CHACHA20),
        bytes.fromhex(case["key"]),
        attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False, CKA_SENSITIVE: False},
    )
    name = f"CKM_CHACHA20, {len(nonce) * 8} bits of nonce, case {case['tcId']}"

    def run(function: Any, data: bytes) -> bytes:
        parameter = mech_chacha20(CKM_CHACHA20, nonce, counter, 32 if len(start) == 4 else 64)
        result: bytes = function(rs.raw, rs.sh, key, CKM_CHACHA20, data, mech_param=parameter)
        return result

    choice = nonce_choice(CKM_CHACHA20, 8 * len(nonce))
    try:
        if not valid:
            try:
                run(encrypt_single, text)
            except CkrAssertionError as exc:
                if choice is not None and exc.rv == CKR_MECHANISM_PARAM_INVALID:
                    with without_an_answer(name, choice=choice):
                        raise
                reject_or_classify(
                    exc,
                    _LENGTH_REFUSALS,
                    label=f"{name}: more blocks than the counter has values",
                )
                return
            xfail_as(
                "honest_deviation",
                label=f"{name}: end of the counter",
                operation="C_Encrypt",
                mechanism="CKM_CHACHA20",
                summary=f"{name}: C_Encrypt went on after the last value of the block counter",
                source=case.get("_source"),
                vector_id=case.get("_vector_id"),
            )
        for operation, function, data, expected in (
            ("C_Encrypt", encrypt_single, text, answer),
            ("C_Decrypt", decrypt_single, answer, text),
        ):
            # Who encrypts with such a nonce has to take it for the decryption too.
            only_here = choice if operation == "C_Encrypt" else None
            with without_an_answer(f"{name}: {operation}", *_LENGTH_REFUSALS, choice=only_here):
                result = run(function, data)
            assert_correct(
                actual=result,
                expected=expected,
                label=f"{name}: {operation}",
                operation=operation,
                mechanism="CKM_CHACHA20",
                source=case.get("_source"),
                vector_id=case.get("_vector_id"),
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
