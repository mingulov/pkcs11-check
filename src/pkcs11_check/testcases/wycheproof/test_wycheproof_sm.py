"""Wycheproof vectors for HMAC with SM3, and for SM4 in the modes GCM and CCM.

See `test_sm3_sm4.py` for how the module tells its numbers.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from pkcs11_check.classification import classify, set_mechanism, set_vector
from pkcs11_check.raw.pack import PackedMechanism, mech_ccm, mech_gcm, mech_ulong
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKF_VERIFY,
    CKK_GENERIC_SECRET,
    CKM,
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases._sm4_key import own_mechanism_or_skip, sm4_key
from pkcs11_check.testcases._unverified_plaintext import note_unverified_plaintext
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    assert_correct,
    import_secret_key_negotiated,
    reject_or_classify,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.data import WYCHEPROOF_DIR, load_json_cached
from pkcs11_check.testcases.wycheproof._origin import identified_rows

pytestmark = [pytest.mark.wycheproof, pytest.mark.key_is_a_means]

_REFUSED = (
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
)
_GENERAL = "SM3_HMAC_GENERAL"


def _load(name: str) -> list[Any]:
    path = WYCHEPROOF_DIR / name
    if not path.exists():
        return []
    return [
        pytest.param(group["tagSize"] // 8, test, id=f"{name}:tc{test['tcId']}-{test['result']}")
        for group in load_json_cached(path)["testGroups"]
        for test in identified_rows(path, group["tests"])
    ]


def _refused_or_unusable(
    exc: CkrAssertionError, is_right: bool, wanted: tuple[Any, ...], label: str
) -> None:
    """The verdict on an error: a right vector should work, and a changed one should not."""
    if is_right:
        xfail_if_known_ckr(
            exc, CIPHER_OP_RUNTIME_REJECT_RVS, f"{label}: the mechanism is not operational"
        )
        raise exc
    reject_or_classify(exc, wanted, label=label, kind="crypto")


@pytest.mark.parametrize("length,vector", _load("hmac_sm3_test.json"))
def test_sm3_hmac(p11_module_session: Any, length: int, vector: dict[str, Any]) -> None:
    """C_Verify takes each right MAC and none of the changed ones."""
    rs = p11_module_session
    mechanism = own_mechanism_or_skip(rs, "SM3_HMAC" if length == 32 else _GENERAL, CKF_VERIFY)
    is_right = vector["result"] == "valid"
    set_mechanism(str(mechanism), operation="C_Verify", expect_success=is_right)
    set_vector(vector.get("_source"), vector.get("_vector_id"))
    label = f"{mechanism}: tcId {vector['tcId']}"
    attrs = {CKA_SIGN: True, CKA_VERIFY: True, CKA_TOKEN: False, CKA_SENSITIVE: False}
    key = import_secret_key_negotiated(
        rs, CKK_GENERIC_SECRET, bytes.fromhex(vector["key"]), attrs=attrs, purpose="HMAC key"
    )
    data, mac = bytes.fromhex(vector["msg"]), bytes.fromhex(vector["tag"])
    param = None if length == 32 else mech_ulong(mechanism, length)
    try:
        taken = verify_single(rs.raw, rs.sh, key, mechanism, data, mac, mech_param=param)
    except CkrAssertionError as exc:
        wanted = (CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE)
        _refused_or_unusable(exc, is_right, wanted, label)
        return
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    if is_right and not taken:
        classify("wrong_result", kind="crypto", summary=f"{label}: a right MAC is called invalid")
    if taken and not is_right:
        classify("accepted_invalid", kind="crypto", summary=f"{label}: a changed MAC is accepted")


def _gcm(mechanism: CKM, vector: dict[str, Any], tag_length: int) -> PackedMechanism:
    iv, associated = bytes.fromhex(vector["iv"]), bytes.fromhex(vector["aad"])
    return mech_gcm(mechanism, iv, aad=associated or None, tag_bits=tag_length * 8)


def _ccm(mechanism: CKM, vector: dict[str, Any], tag_length: int) -> PackedMechanism:
    iv, associated = bytes.fromhex(vector["iv"]), bytes.fromhex(vector["aad"])
    size = len(vector["msg"]) // 2
    return mech_ccm(mechanism, iv, data_len=size, aad=associated or None, mac_len=tag_length)


_Pack = Callable[[CKM, dict[str, Any], int], PackedMechanism]


def _aead(rs: Any, name: str, pack: _Pack, tag_length: int, vector: dict[str, Any]) -> None:
    """Open the ciphertext, and for a right vector also make it."""
    is_right = vector["result"] == "valid"
    mechanism = own_mechanism_or_skip(rs, name, CKF_DECRYPT)
    set_vector(vector.get("_source"), vector.get("_vector_id"))
    label = f"{mechanism}: tcId {vector['tcId']}"
    message = bytes.fromhex(vector["msg"])
    sealed = bytes.fromhex(vector["ct"] + vector["tag"])
    steps: list[tuple[str, Any, bytes, bytes]]
    steps = [("C_Decrypt", decrypt_single, sealed, message)]
    if is_right and rs.has_mechanism_flag(name, CKF_ENCRYPT):
        steps.append(("C_Encrypt", encrypt_single, message, sealed))
    with sm4_key(rs, bytes.fromhex(vector["key"])) as key:
        for operation, use, given, wanted in steps:
            set_mechanism(str(mechanism), operation=operation, expect_success=is_right)
            packed = pack(mechanism, vector, tag_length)
            try:
                made = use(rs.raw, rs.sh, key, mechanism, given, mech_param=packed)
            except CkrAssertionError as exc:
                if not is_right:
                    note_unverified_plaintext(
                        exc, message, mechanism=str(mechanism), function=operation
                    )
                _refused_or_unusable(exc, is_right, _REFUSED, label)
                return
            if not is_right:
                classify(
                    "accepted_invalid",
                    kind="crypto",
                    summary=f"{label}: a changed ciphertext or tag is accepted",
                )
            assert_correct(
                actual=made,
                expected=wanted,
                label=label,
                operation=operation,
                mechanism=str(mechanism),
                source=vector.get("_source"),
                vector_id=vector.get("_vector_id"),
            )


@pytest.mark.parametrize("tag_length,vector", _load("sm4_gcm_test.json"))
def test_sm4_gcm(p11_module_session: Any, tag_length: int, vector: dict[str, Any]) -> None:
    """A right ciphertext is opened and made, a changed one is refused."""
    _aead(p11_module_session, "SM4_GCM", _gcm, tag_length, vector)


@pytest.mark.parametrize("tag_length,vector", _load("sm4_ccm_test.json"))
def test_sm4_ccm(p11_module_session: Any, tag_length: int, vector: dict[str, Any]) -> None:
    """A right ciphertext is opened and made, a changed one is refused."""
    _aead(p11_module_session, "SM4_CCM", _ccm, tag_length, vector)
