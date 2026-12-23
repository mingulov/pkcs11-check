"""The termination probes find a verification that stays active or accepts a wrong signature."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_SHA256_RSA_PKCS,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases import test_operation_termination as probes


class Module:
    """Rejects every malformed signature but those with a size in ``accepts``.

    ``leaks`` names the rejection that stays active.
    """

    def __init__(
        self,
        *,
        leaks: int | None = None,
        init: int = int(CKR_OK),
        accepts: tuple[int, ...] = (),
    ) -> None:
        self.leaks, self.init, self.accepts = leaks, init, accepts
        self.active = False
        self.seen: list[bytes] = []

    def C_VerifyInit(self, _session: int, _mech: Any, _key: int) -> int:  # noqa: N802
        if self.active:
            return int(CKR_OPERATION_ACTIVE)
        self.active = self.init == CKR_OK
        return self.init

    def C_Verify(self, _s: int, _d: Any, _n: int, sig: Any, size: int) -> int:  # noqa: N802
        self.seen.append(bytes(sig[:size]))
        answer = int(CKR_SIGNATURE_INVALID if size == 64 else CKR_SIGNATURE_LEN_RANGE)
        self.active = answer == self.leaks
        if size in self.accepts:
            self.active = False
            return int(CKR_OK)
        return answer

    def C_VerifyUpdate(self, _session: int, _data: Any, _size: int) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_VerifyFinal(self, session: int, sig: Any, size: int) -> int:  # noqa: N802
        return self.C_Verify(session, None, 0, sig, size)

    def C_SessionCancel(self, _session: int, _flags: int) -> int:  # noqa: N802
        return int(CKR_FUNCTION_NOT_SUPPORTED)


@pytest.fixture(autouse=True)
def _seams(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(probes, "skip_unless_create_object_supported", lambda _rs: None)
    monkeypatch.setattr(probes, "import_dsa_public_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(probes, "destroy_quietly", lambda *_a: None)
    classification.clear()
    yield
    classification.clear()


def run(module: Module, *mechanisms: str) -> None:
    offered = mechanisms or ("DSA_SHA256", "DSA")
    rs = SimpleNamespace(raw=module, sh=1, has_mechanism=lambda name: name in offered)
    probes.test_c_verify_terminates_after_rejected_dsa_signature(rs)


def verify(module: Module, function: str) -> None:
    rs, good, wrong = SimpleNamespace(raw=module, sh=1), b"\x01" * 64, b"\x02" * 64
    mechanism = int(CKM_SHA256_RSA_PKCS)
    if function == "C_Verify":
        probes._assert_verify_terminates(rs, 7, mechanism, b"text", good, wrong, "RSA")
    else:
        probes._assert_verify_final_terminates(rs, 7, mechanism, [b"te", b"xt"], good, wrong, "RSA")


@pytest.mark.parametrize("leaks", [int(CKR_SIGNATURE_INVALID), int(CKR_SIGNATURE_LEN_RANGE)])
@pytest.mark.parametrize("mechanism", ["DSA_SHA256", "DSA"])
def test_a_verification_left_active_is_a_lifecycle_failure(leaks: int, mechanism: str) -> None:
    with pytest.raises(pytest.fail.Exception, match="left the verify operation active"):
        run(Module(leaks=leaks), mechanism)
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("self_contradiction", "lifecycle")
    assert record.label.startswith("DSA:")


def test_a_module_that_ends_its_verifications_passes() -> None:
    module = Module()
    run(module)
    assert classification.get_records() == []
    assert {len(sig) for sig in module.seen} == {0, 63, 64, 66}


def test_unusable_or_absent_dsa_is_not_a_termination_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(pytest.skip.Exception):
        run(Module(), "ECDSA")
    with pytest.raises(pytest.xfail.Exception):
        run(Module(init=int(CKR_KEY_SIZE_RANGE)))

    def refuse(*_a: Any, **_k: Any) -> int:
        raise CkrAssertionError("C_CreateObject", int(CKR_KEY_SIZE_RANGE))

    monkeypatch.setattr(probes, "import_dsa_public_key", refuse)
    with pytest.raises(pytest.xfail.Exception):
        run(Module())


@pytest.mark.parametrize("function", ["C_Verify", "C_VerifyFinal"])
@pytest.mark.parametrize("accepts", [(64,), (63,), (66,), (0,), (0, 63, 64, 66)], ids=str)
def test_an_accepted_wrong_signature_fails(function: str, accepts: tuple[int, ...]) -> None:
    module = Module(accepts=accepts)
    with pytest.raises(pytest.fail.Exception, match=f"{function} accepted a wrong signature"):
        verify(module, function)
    records = classification.get_records()
    assert {(r.reason, r.kind, r.operation) for r in records} == {
        ("accepted_invalid", "crypto", function)
    }
    # The other variants are tried all the same: 5 of them, 2 with the size of the signature.
    assert {len(sig) for sig in module.seen} == {0, 63, 64, 66}


@pytest.mark.parametrize("function", ["C_Verify", "C_VerifyFinal"])
def test_a_verification_that_rejects_everything_passes(function: str) -> None:
    verify(Module(), function)
    assert classification.get_records() == []
