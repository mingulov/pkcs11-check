"""A public key whose curve does not exist and that the module took is used once.

A module that stores such a key without a look at the curve may crash as soon as it uses it.
Reading the key back does not show that, and it is worse than the acceptance itself.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.security import test_curve_oid_confusion, test_cve_regression

_OK, _INVALID = int(ck.CKR_OK), int(ck.CKR_SIGNATURE_INVALID)


class _Session:
    """Takes every key; answers a verification with the given codes."""

    def __init__(self, init: int = _OK, verify: int = _INVALID, ecdsa: bool = True) -> None:
        self.init, self.verify, self.ecdsa = init, verify, ecdsa
        self.raw, self.sh, self.slot_id = self, 1, 0
        self.calls: list[str] = []

    def has_mechanism(self, name: str) -> bool:
        return self.ecdsa or name != "ECDSA"

    def C_VerifyInit(self, _sh: int, _mech: Any, key: int) -> int:  # noqa: N802
        assert key == 7
        self.calls.append("C_VerifyInit")
        return self.init

    def C_Verify(self, *_args: Any) -> int:  # noqa: N802
        self.calls.append("C_Verify")
        return self.verify


@pytest.fixture(autouse=True)
def _taken_and_kept(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    classification.clear()
    curve = test_curve_oid_confusion
    monkeypatch.setattr(curve, "import_ec_public_key_negotiated", lambda *_a, **_k: 7)
    monkeypatch.setattr(curve, "ec_public_key_binding_defect", lambda *_a: None)
    for module in (curve, test_cve_regression):
        monkeypatch.setattr(module, "destroy_quietly", lambda rs, *_a: rs.calls.append("destroy"))
    monkeypatch.setattr(test_cve_regression, "create_object", lambda *_a: 7)
    monkeypatch.setattr(test_cve_regression, "skip_unless_create_object_supported", lambda _rs: 0)
    yield
    classification.clear()


def _broken_name(rs: Any) -> None:
    test_curve_oid_confusion._probe_malformed_ec_params(rs, b"\x06\x01", b"\x04", "short name")


def _unknown_name(rs: Any) -> None:
    test_cve_regression.TestInvalidECCurve().test_import_ec_key_with_bad_oid(rs)


@pytest.mark.parametrize("run", [_broken_name, _unknown_name])
def test_an_accepted_key_is_used(run: Any) -> None:
    rs = _Session()
    with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
        run(rs)
    assert rs.calls == ["C_VerifyInit", "C_Verify", "destroy"]


@pytest.mark.parametrize("run", [_broken_name, _unknown_name])
def test_a_refusal_at_the_first_use_ends_it(run: Any) -> None:
    rs = _Session(init=int(ck.CKR_DOMAIN_PARAMS_INVALID))
    with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
        run(rs)
    assert rs.calls == ["C_VerifyInit", "destroy"]


@pytest.mark.parametrize("run", [_broken_name, _unknown_name])
def test_without_ecdsa_nothing_is_called(run: Any) -> None:
    rs = _Session(ecdsa=False)
    with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
        run(rs)
    assert rs.calls == ["destroy"]


def test_keeping_the_broken_name_stays_a_deviation() -> None:
    with pytest.raises(pytest.xfail.Exception, match="C?.*CKR_SIGNATURE_INVALID"):
        _broken_name(_Session())
    assert classification.get_records()[-1].reason == "honest_deviation"


@pytest.mark.parametrize("run", [_broken_name, _unknown_name])
def test_a_made_up_signature_that_verifies_is_a_failure(run: Any) -> None:
    with pytest.raises(pytest.fail.Exception, match="made-up signature"):
        run(_Session(verify=_OK))
    assert classification.get_records()[-1].reason == "accepted_invalid"


@pytest.mark.parametrize("run", [_broken_name, _unknown_name])
def test_an_undefined_code_at_the_first_use_is_a_failure(run: Any) -> None:
    with pytest.raises(pytest.fail.Exception):
        run(_Session(init=0x7FFF1234))
    assert any(r.operation == "C_VerifyInit" for r in classification.get_records())


def test_a_vendor_code_at_the_first_use_does_not_hide_the_acceptance() -> None:
    """The module took a curve that does not exist: that stays a failure, whatever comes next."""
    with pytest.raises(pytest.fail.Exception, match="must reject"):
        _unknown_name(_Session(init=0x80000001))
    assert classification.get_records()[-1].reason == "accepted_invalid"


def test_a_vendor_code_at_the_first_use_is_told() -> None:
    with pytest.raises(pytest.xfail.Exception, match="C_VerifyInit then gave .*80000001"):
        _broken_name(_Session(init=0x80000001))
    assert classification.get_records()[-1].reason == "honest_deviation"
