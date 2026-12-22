# ruff: noqa: N802
"""Inert known-field checks of the reconstructed target observation and binding."""

from ctypes import POINTER, addressof, cast, memmove
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.native_target_inventory import observe_target_metadata
from pkcs11_check.core.pkcs11_uri import parse_pkcs11_uri
from pkcs11_check.core.target_runtime import (
    TARGET_ATTEST_NONCE_ENV,
    TARGET_REQUEST_ENV,
    bind_request_module,
    check_child_target,
    child_target_environment,
    local_target_scope,
    observe_inventory_for_selector,
    private_target_request,
    read_child_target,
    require_request_module,
    seal_target,
)
from pkcs11_check.core.target_selection import TargetSelector, resolve_target
from pkcs11_check.raw.types_std import CK_TOKEN_INFO


class InertTarget:
    def __init__(
        self,
        *,
        token: bytes = b"Lab One",
        change: bool = False,
        firmware: tuple[int, int] | None = (0, 3),
        changing_firmware: bool = False,
    ) -> None:
        self.token = token
        self.change = change
        self.firmware = firmware
        self.changing_firmware = changing_firmware
        self.calls = 0

    def C_GetTokenInfo(self, slot_id: int, output: Any, /) -> int:
        assert slot_id == 0
        self.calls += 1
        info = cast(output, POINTER(CK_TOKEN_INFO)).contents
        label = self.token if self.calls == 1 or not self.change else b"OTHER"
        for name, value in (
            ("label", label),
            ("serialNumber", b"0010"),
            ("manufacturerID", b"L"),
            ("model", b"M"),
        ):
            member = getattr(CK_TOKEN_INFO, name)
            memmove(addressof(info) + member.offset, value.ljust(member.size, b" "), member.size)
        if self.firmware is not None:
            info.firmwareVersion.major = self.firmware[0]
            info.firmwareVersion.minor = self.firmware[1] + int(
                self.changing_firmware and self.calls == 2
            )
        return 0

    def C_GetSlotInfo(self, slot_id: int, output: Any, /) -> int:
        raise AssertionError("This selector does not request slot text")


def test_only_confirmed_whole_fields_qualify_for_matching() -> None:
    raw = InertTarget(change=True)
    observed = observe_target_metadata(raw, 0, include_slot=False)
    assert raw.calls == 2 and observed.token_ckrs == (0, 0)
    assert dict(observed.fields) == {"serial": "0010", "manufacturer": "L", "model": "M"}
    assert "0010" not in repr(observed)


@pytest.mark.parametrize(
    ("firmware", "changing", "expected"),
    [((0, 0), False, (0, 0)), ((0, 3), True, None), (None, False, None)],
)
def test_public_firmware_needs_both_existing_metadata_observations(
    firmware: tuple[int, int] | None,
    changing: bool,
    expected: tuple[int, int] | None,
) -> None:
    raw = InertTarget(firmware=firmware, changing_firmware=changing)
    observed = observe_target_metadata(raw, 0, include_slot=False, include_firmware=True)
    assert raw.calls == 2
    assert observed.token_firmware == expected


def test_parent_transfers_exact_ordinal_and_zero_without_mutating_caller() -> None:
    selector = TargetSelector(uri=parse_pkcs11_uri("pkcs11:slot-id=0"))
    request = private_target_request(selector)
    observed = resolve_target(
        selector, observe_inventory_for_selector(InertTarget(), [42, 0], selector)
    )
    proof = seal_target(request, observed)
    base = {
        TARGET_ATTEST_NONCE_ENV: "stale",
        TARGET_REQUEST_ENV.lower(): "unbound",
        "SAMPLE": "same",
    }
    assert child_target_environment(base) == {"SAMPLE": "same"}
    with local_target_scope(request, proof):
        transferred = read_child_target(child_target_environment(base))
        assert transferred == (request, proof)
        assert transferred is not None
        assert check_child_target(InertTarget(), [42, 0], 1, transferred).raw_id == 0
        with pytest.raises(ValueError, match="Bound target changed"):
            check_child_target(InertTarget(token=b"Different"), [42, 0], 1, transferred)
        with pytest.raises(ValueError, match="ordinal"):
            check_child_target(InertTarget(), [0, 42], 0, transferred)
    assert child_target_environment(base) == {"SAMPLE": "same"}


def test_selected_library_replacement_refuses_before_module_loading(tmp_path: Path) -> None:
    selected = tmp_path / "inert-library"
    selected.write_bytes(b"first")
    request = bind_request_module(private_target_request(TargetSelector(slot=0)), selected, "auto")
    require_request_module(request, selected, "auto")
    second = tmp_path / "replacement"
    second.write_bytes(b"first")
    second.replace(selected)
    with pytest.raises(ValueError, match="module or interface changed"):
        require_request_module(request, selected, "auto")


@pytest.mark.parametrize("changed", [False, True])
def test_fixture_only_publishes_actual_target_observation(
    tmp_path: Path, monkeypatch, changed
) -> None:
    from types import SimpleNamespace
    from unittest.mock import Mock

    from pkcs11_check import fixtures
    from pkcs11_check.config import P11TestConfig
    from pkcs11_check.core.private_target_attestation import (
        prepare_target_attestation,
        verify_target_attestation,
    )

    selector = TargetSelector(uri=parse_pkcs11_uri("pkcs11:slot-id=0"))
    intent = private_target_request(selector)
    observed = resolve_target(
        selector, observe_inventory_for_selector(InertTarget(), [42, 0], selector)
    )
    proof = seal_target(intent, observed)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    path = private / "target-attestation.json"
    ticket = prepare_target_attestation(path, (intent, proof))
    env = child_target_environment({}, binding=(intent, proof))
    env.update(ticket.environment())
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    raw = InertTarget(token=b"Different") if changed else InertTarget()
    fake = SimpleNamespace(
        raw=raw,
        bound_slot=None,
        get_slots=Mock(return_value=[SimpleNamespace(slot_id=42), SimpleNamespace(slot_id=0)]),
    )
    load = Mock(return_value=fake)
    monkeypatch.setattr(fixtures, "load_module", load)
    request = SimpleNamespace(config=SimpleNamespace(stash={}, getoption=Mock(return_value=None)))
    cfg = P11TestConfig(module=Path("inert"), slot=1)
    if changed:
        with pytest.raises(ValueError, match="Bound target changed"):
            fixtures.p11_module.__wrapped__(cfg, request)
        assert not path.exists()
    else:
        assert fixtures.p11_module.__wrapped__(cfg, request) is fake
        assert fake.bound_slot == (1, 0)
        assert len(verify_target_attestation(ticket)) == 64


def test_same_endpoint_cannot_validate_changed_selector_or_module_request(tmp_path: Path) -> None:
    from dataclasses import replace

    from pkcs11_check.core.target_runtime import verify_target

    selector = TargetSelector(uri=parse_pkcs11_uri("pkcs11:slot-id=0"))
    module = tmp_path / "inert-a"
    module.write_bytes(b"identity A")
    request = bind_request_module(private_target_request(selector), module, "auto")
    inventory = observe_inventory_for_selector(InertTarget(), [42, 0], selector)
    observed = resolve_target(selector, inventory)
    proof = seal_target(request, observed)
    other_selector = replace(request, selector=TargetSelector(slot=1))
    with pytest.raises(ValueError, match="Observation disagrees"):
        seal_target(other_selector, observed)
    with pytest.raises(ValueError, match="Bound target changed"):
        verify_target(other_selector, proof, inventory)
    other_module = tmp_path / "inert-b"
    other_module.write_bytes(b"identity B")
    with pytest.raises(ValueError, match="Bound target changed"):
        verify_target(bind_request_module(request, other_module, "auto"), proof, inventory)


@pytest.mark.parametrize("fresh", [False, True])
def test_guarded_login_never_opens_changed_target(monkeypatch, fresh: bool) -> None:
    from unittest.mock import Mock

    from pkcs11_check.core import doctor_probe
    from pkcs11_check.raw.api import RawPKCS11

    selector = TargetSelector(uri=parse_pkcs11_uri("pkcs11:slot-id=0"))
    intent = private_target_request(selector)
    observed = resolve_target(
        selector, observe_inventory_for_selector(InertTarget(), [42, 0], selector)
    )
    binding = (intent, seal_target(intent, observed))
    for k, v in child_target_environment({}, binding=binding).items():
        monkeypatch.setenv(k, v)
    fake = InertTarget(token=b"Different now")
    fake.C_Initialize = Mock(return_value=0)
    fake.C_Finalize = Mock(return_value=0)
    fake.C_OpenSession = Mock(side_effect=AssertionError("not a real or authorized open"))
    fake.C_Login = Mock(side_effect=AssertionError("no login may be attempted"))
    monkeypatch.setattr(RawPKCS11, "from_lib", Mock(return_value=fake))
    monkeypatch.setattr(doctor_probe, "observed_raw_positions", lambda _raw: ([42, 0], True))
    result = doctor_probe.probe_login(Path("inert"), "auto", 1, b"fake", fresh_public_session=fresh)
    assert result.status == "error"
    fake.C_OpenSession.assert_not_called()
    fake.C_Login.assert_not_called()
    fake.C_Finalize.assert_called_once_with(None)
