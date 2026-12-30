"""Wycheproof vectors for KMAC128 and KMAC256 (draft of PKCS#11 3.3)."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import classify, set_mechanism, set_vector
from pkcs11_check.raw.draft33 import CKM_KMAC128, CKM_KMAC256
from pkcs11_check.raw.pack import mech_kmac
from pkcs11_check.raw.recipes import destroy_quietly, verify_single
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKF_VERIFY,
    CKK_GENERIC_SECRET,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases._draft import draft_mechanism_or_skip
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    import_secret_key_negotiated,
    reject_or_classify,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.data import WYCHEPROOF_DIR, load_json_cached
from pkcs11_check.testcases.wycheproof._origin import identified_rows

pytestmark = pytest.mark.wycheproof

_FILES = {
    "kmac128_no_customization_test.json": (CKM_KMAC128, "KMAC_128"),
    "kmac256_no_customization_test.json": (CKM_KMAC256, "KMAC_256"),
}


def _load() -> list[Any]:
    vectors = []
    for name, (mechanism, own_name) in _FILES.items():
        path = WYCHEPROOF_DIR / name
        if not path.exists():
            continue
        for group in load_json_cached(path)["testGroups"]:
            for test in identified_rows(path, group["tests"]):
                case = (mechanism, own_name, group["tagSize"] // 8, test)
                vectors.append(pytest.param(*case, id=f"{name}:tc{test['tcId']}-{test['result']}"))
    return vectors


@pytest.mark.parametrize("mechanism,own_name,length,vector", _load())
def test_kmac_wycheproof(
    p11_module_session: Any, mechanism: Any, own_name: str, length: int, vector: dict[str, Any]
) -> None:
    """C_Verify takes each right MAC and none of the changed ones."""
    rs = p11_module_session
    offered = draft_mechanism_or_skip(rs, mechanism, own_name, use=CKF_VERIFY)
    is_right = vector["result"] == "valid"
    set_mechanism(str(offered), operation="C_Verify", expect_success=is_right)
    set_vector(vector.get("_source"), vector.get("_vector_id"))
    value = bytes.fromhex(vector["key"])
    label = f"{offered}: tcId {vector['tcId']}"
    attrs = {CKA_SIGN: True, CKA_VERIFY: True, CKA_TOKEN: False, CKA_SENSITIVE: False}
    key = import_secret_key_negotiated(
        rs, CKK_GENERIC_SECRET, value, attrs=attrs, purpose="KMAC key"
    )
    param = mech_kmac(offered, key_handle=key, mac_len=length)
    data, mac = bytes.fromhex(vector["msg"]), bytes.fromhex(vector["tag"])
    try:
        taken = verify_single(rs.raw, rs.sh, key, offered, data, mac, mech_param=param)
    except CkrAssertionError as exc:
        if is_right:
            xfail_if_known_ckr(
                exc, CIPHER_OP_RUNTIME_REJECT_RVS, f"{label}: the mechanism is not operational"
            )
            raise
        refused = (CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE)
        reject_or_classify(exc, refused, label=label, kind="crypto")
        return
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    if is_right and not taken:
        classify("wrong_result", kind="crypto", summary=f"{label}: a right MAC is called invalid")
    if taken and not is_right:
        classify("accepted_invalid", kind="crypto", summary=f"{label}: a changed MAC is accepted")
