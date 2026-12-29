"""Registry expectations only: OS 3.2 Tables 235 and 247 describe applicable operations."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pkcs11_check.raw.types_std import CKF_DECRYPT, CKF_UNWRAP, CKF_WRAP
from pkcs11_check.testcases import test_mech_flags
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog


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
