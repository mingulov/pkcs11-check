"""A TLS key without CKA_DERIVE or CKA_SIGN: only the right refusal passes, and with a control."""

from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_double_ratchet, test_sp800_108_kdf, test_ssl3, test_wtls
from pkcs11_check.testcases import test_tls12 as tls
from pkcs11_check.testcases._probes import tls12 as probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.conftest import is_known_refusal

NOT_PERMITTED = int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED)
OK = int(ck.CKR_OK)
CASES = {
    "derive_without_derive_attr": (ck.CKA_DERIVE, "test_derive_without_derive_attr"),
    "sign_without_sign_attr": (ck.CKA_SIGN, "test_sign_without_sign_attr"),
}


class Module:
    """Answers ``without`` for a key that lacks the attribute, ``control`` for one that has it."""

    def __init__(self, without: int, control: int, *, ignores: bool = False) -> None:
        self.without, self.control, self.ignores = without, control, ignores
        self.keys: dict[int, bool] = {}
        self.made = 0

    def add(self, allowed: bool) -> int:
        self.made += 1
        self.keys[self.made] = allowed or self.ignores
        return self.made

    def use(self, key: int) -> int:
        return self.control if self.keys[key] and not self.ignores else self.without


@pytest.fixture(autouse=True)
def _clean_records() -> None:
    C.clear()


def run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], case: str, module: Module
) -> None:
    attribute, test = CASES[case]

    def create(_sh: Any, attrs: Any, count: int, handle: Any) -> int:
        flags = {
            int(attrs[i].type): bytes(
                (ck.CK_BYTE * attrs[i].ulValueLen).from_address(attrs[i].pValue)
            )
            for i in range(count)
        }
        handle._obj.value = module.add(flags[int(attribute)] == b"\x01")
        return OK

    def derive(_sh: Any, _mech: Any, key: int, _attrs: Any, _count: int, made: Any) -> int:
        made._obj.value = module.add(True)
        return module.use(key)

    raw = SimpleNamespace(
        C_CreateObject=create,
        C_DeriveKey=derive,
        C_SignInit=lambda _sh, _mech, key: module.use(key),
        C_DestroyObject=lambda _sh, key: module.keys.pop(key) and OK,
    )
    monkeypatch.setattr(
        probe, "told_before_a_failure", lambda _ctx, key, _attribute: module.keys[key]
    )

    def launch(_name: str, params: dict[str, Any], **_options: Any) -> ProbeResult:
        probe._PROBES[params["probe"]](SimpleNamespace(raw=raw, sh=1))  # type: ignore[arg-type]
        return ProbeResult(0, capsys.readouterr().out, "")

    monkeypatch.setattr(tls, "run_probe", launch)
    monkeypatch.setattr(tls, "pin_from_config", lambda _config: None)
    rs = SimpleNamespace(has_mechanism=lambda _name: True)
    getattr(tls.TestTLSNegativeAttributes(), test)(SimpleNamespace(module="m.so"), rs)


@pytest.mark.parametrize("case", CASES)
def test_the_right_refusal_passes_with_a_control(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], case: str
) -> None:
    run(monkeypatch, capsys, case, Module(NOT_PERMITTED, OK))
    assert C.get_records() == []


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("code", [ck.CKR_KEY_NOT_WRAPPABLE, ck.CKR_KEY_TYPE_INCONSISTENT])
def test_another_refusal_is_noted(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], case: str, code: int
) -> None:
    with pytest.raises(pytest.xfail.Exception):
        run(monkeypatch, capsys, case, Module(int(code), OK))
    assert [record.reason for record in C.get_records()] == ["nonspec_reject"]


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("code", [NOT_PERMITTED, int(ck.CKR_KEY_TYPE_INCONSISTENT)])
def test_a_refused_control_shows_that_the_attribute_was_not_tested(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], case: str, code: int
) -> None:
    refused = int(ck.CKR_KEY_TYPE_INCONSISTENT)
    with pytest.raises(pytest.xfail.Exception, match="says nothing about the attribute"):
        run(monkeypatch, capsys, case, Module(code, refused))
    [record] = C.get_records()
    assert (record.reason, record.actual_ckr) == ("not_operational", "CKR_KEY_TYPE_INCONSISTENT")


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("control", [OK, int(ck.CKR_KEY_TYPE_INCONSISTENT)])
def test_an_undefined_code_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], case: str, control: int
) -> None:
    with pytest.raises(pytest.fail.Exception):
        run(monkeypatch, capsys, case, Module(0x7FFF1234, control))
    assert [record.reason for record in C.get_records()] == ["self_contradiction"]


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("ignores", [False, True])
def test_a_key_that_works_without_the_attribute_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], case: str, ignores: bool
) -> None:
    """If the module made the key with the attribute, C_CreateObject is to blame."""
    with pytest.raises(pytest.fail.Exception):
        run(monkeypatch, capsys, case, Module(OK, OK, ignores=ignores))
    [record] = C.get_records()
    assert (record.operation == "C_CreateObject") is ignores


@pytest.mark.parametrize(
    "listed",
    [
        tls._TLS_ERROR_RVS,
        test_wtls._WTLS_ERROR_RVS,
        test_ssl3._DERIVE_ERROR_RVS,
        test_ssl3._MAC_ERROR_RVS,
        test_sp800_108_kdf._DERIVE_ERROR_RVS,
        test_double_ratchet._RATCHET_ERROR_RVS,
    ],
)
@pytest.mark.parametrize("code", [ck.CKR_ARGUMENTS_BAD, ck.CKR_MECHANISM_PARAM_INVALID])
def test_both_codes_for_a_refused_parameter_are_a_missing_use(
    listed: set[Callable[..., Any]], code: int
) -> None:
    assert is_known_refusal(CkrAssertionError("refused", int(code)), listed)
    assert not is_known_refusal(CkrAssertionError("other", int(ck.CKR_DATA_INVALID)), listed)
