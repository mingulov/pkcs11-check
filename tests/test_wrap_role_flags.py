"""The uses of a mechanism, by the tables "Mechanisms vs. Functions" of PKCS#11 v3.2."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pkcs11_check import compliance
from pkcs11_check.raw.types_std import (
    CKF_DECAPSULATE,
    CKF_DECRYPT,
    CKF_DERIVE,
    CKF_DIGEST,
    CKF_ENCAPSULATE,
    CKF_ENCRYPT,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_SIGN,
    CKF_SIGN_RECOVER,
    CKF_UNWRAP,
    CKF_VERIFY_RECOVER,
    CKF_WRAP,
)
from pkcs11_check.testcases import test_mech_flags
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog
from tests._skip_assert import assert_runs, assert_xfails


@pytest.mark.parametrize("name", ["KIP_WRAP", "GOSTR3410_KEY_WRAP"])
@pytest.mark.parametrize(
    ("flags", "missing"),
    [
        pytest.param(CKF_WRAP | CKF_UNWRAP, None, id="paired"),
        pytest.param(CKF_WRAP | CKF_DECRYPT, None, id="no-unwrap"),
        pytest.param(CKF_UNWRAP | CKF_DECRYPT, None, id="no-wrap"),
        pytest.param(CKF_DECRYPT, "'CKF_WRAP', 'CKF_UNWRAP'", id="neither"),
        pytest.param(CKF_WRAP | CKF_UNWRAP | CKF_DECRYPT, None, id="extra"),
    ],
)
def test_wrap_role_flag_report(name: str, flags: int, missing: str | None) -> None:
    manifest = SimpleNamespace(mechanism_info={name: {"flags": flags}})
    (entry,) = MechanismCatalog.from_manifest(manifest).all_entries()
    compare = test_mech_flags.TestMechFlags().test_expected_flags_present
    if missing is not None:
        with pytest.raises(pytest.xfail.Exception, match=missing):
            compare(SimpleNamespace(), entry)
        return
    try:
        compare(SimpleNamespace(), entry)
    except pytest.xfail.Exception as exc:
        pytest.fail(f"complete wrap/unwrap pair mislabeled: {exc}")


_RECOVER = CKF_SIGN_RECOVER | CKF_VERIFY_RECOVER
_KEM = CKF_ENCAPSULATE | CKF_DECAPSULATE


@pytest.mark.parametrize(
    ("name", "flags", "fine"),
    [
        ("RSA_PKCS", _RECOVER, True),
        ("RSA_X_509", _RECOVER, True),
        ("RSA_PKCS", _KEM, True),
        ("RSA_PKCS_OAEP", CKF_UNWRAP, True),
        ("AES_ECB", CKF_WRAP | CKF_UNWRAP, True),
        ("AES_CBC", CKF_UNWRAP, True),
        ("AES_GCM", CKF_MESSAGE_ENCRYPT | CKF_MESSAGE_DECRYPT, True),
        ("SHA256_HMAC", CKF_MESSAGE_SIGN, True),
        ("ECDH1_DERIVE", _KEM, True),
        ("RSA_PKCS", 0, False),
        ("RSA_PKCS_PSS", _RECOVER, False),
        ("RSA_PKCS", CKF_DIGEST | CKF_DERIVE, False),
        ("AES_ECB", _KEM, False),
        ("AES_ECB", CKF_SIGN | CKF_MESSAGE_SIGN, False),
        ("SHA256_HMAC", CKF_SIGN_RECOVER | CKF_ENCRYPT, False),
        ("SHA256", CKF_SIGN, False),
    ],
)
def test_one_allowed_use_is_enough(name: str, flags: int, fine: bool) -> None:
    """A token may offer only the use that few others offer. What is missing is still noted."""
    compliance.clear_notes()
    manifest = SimpleNamespace(mechanism_info={name: {"flags": int(flags)}})
    (entry,) = MechanismCatalog.from_manifest(manifest).all_entries()
    compare = test_mech_flags.TestMechFlags().test_expected_flags_present
    if fine:
        assert_runs(compare, SimpleNamespace(), entry)
    else:
        assert_xfails(compare, SimpleNamespace(), entry)
    assert len(compliance.get_notes()) == 1
    compliance.clear_notes()
