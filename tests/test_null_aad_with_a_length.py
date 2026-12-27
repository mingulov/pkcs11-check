# ruff: noqa: N802 - the functions of a module
"""GCM and CCM with a NULL AAD pointer and a length: the probe and its judge together."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases._probes import parameter_validation as probe
from pkcs11_check.testcases._probes.session import ProbeContext
from pkcs11_check.testcases.security import test_parameter_validation as subject
from tests._scripted_objects import ObjectStore, session

_PARAMS = {int(ck.CKM_AES_GCM): ck.CK_AES_GCM_PARAMS, int(ck.CKM_AES_CCM): ck.CK_AES_CCM_PARAMS}


class _Module(ObjectStore):
    """Refuses the NULL pointer in C_EncryptInit, or as the fault says."""

    def __init__(self, fault: str = "", answer: int = int(ck.CKR_MECHANISM_PARAM_INVALID)) -> None:
        super().__init__(fault)
        self.answer = answer
        self.bad = False

    def C_EncryptInit(self, _sh: int, mechanism: Any, _key: int) -> int:
        kind = _PARAMS[int(mechanism._obj.mechanism)]
        params = kind.from_address(mechanism._obj.pParameter)
        self.bad = not params.pAAD and params.ulAADLen > 0
        if self.fault == "refuses all":
            return self.answer
        return self.answer if self.bad and not self.fault else int(ck.CKR_OK)

    def C_Encrypt(self, _sh: int, _data: Any, size: int, _out: Any, length: Any) -> int:
        if self.bad and self.fault == "looks later":
            return self.answer
        length._obj.value = size + 16
        return int(ck.CKR_OK)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


@pytest.fixture(params=["gcm", "ccm"])
def run(request: Any, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> Callable[..., None]:
    def child(_probe: str, parameters: dict[str, Any], **_options: Any) -> Any:
        context: Any = ProbeContext(
            raw=module, sh=1, slot_id=0, cleanup=lambda: None, module_path=""
        )
        probe._main(context, parameters)
        return SimpleNamespace(returncode=0, stdout=capsys.readouterr().out, stderr="")

    module: Any = None

    def go(its: _Module, *absent: str) -> None:
        nonlocal module
        module = its
        rs = session(its)
        rs.has_mechanism = lambda name: name not in absent
        test = getattr(
            subject.TestGcmAadNullWithLength(),
            f"test_{request.param}_null_aad_pointer_nonzero_length",
        )
        try:
            test(rs, SimpleNamespace(module="module", slot=0, pin=None))
        finally:
            assert not its.objects

    monkeypatch.setattr(subject, "run_probe", child)
    return go


@pytest.mark.parametrize("fault", ["", "looks later"])
def test_a_refusal_passes_wherever_it_comes(run: Callable[..., None], fault: str) -> None:
    run(_Module(fault))
    assert classification.get_records() == []


def test_an_output_is_a_failure(run: Callable[..., None]) -> None:
    with pytest.raises(pytest.fail.Exception, match="accepted"):
        run(_Module("takes it"))


def test_another_code_is_a_deviation(run: Callable[..., None]) -> None:
    with pytest.raises(pytest.xfail.Exception):
        run(_Module(answer=int(ck.CKR_KEY_SIZE_RANGE)))


def test_a_module_that_refuses_every_aad_shows_nothing(run: Callable[..., None]) -> None:
    with pytest.raises(pytest.xfail.Exception, match="with valid input"):
        run(_Module("refuses all"))


def test_without_the_mode_nothing_is_tried(run: Callable[..., None]) -> None:
    with pytest.raises(pytest.skip.Exception, match="not supported"):
        run(_Module(), "AES_GCM", "AES_CCM")
