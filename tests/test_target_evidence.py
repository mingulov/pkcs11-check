"""Only native-shaped Python output arguments; no real token or credentials."""

from types import SimpleNamespace

import pytest

from pkcs11_check.raw import bootstrap
from pkcs11_check.raw import types_std as ck


class SlotList:
    def __init__(self, fills, count=2):
        self.fills = iter(fills)
        self.count = count

    def C_GetSlotList(self, present, out, count):  # noqa: N802
        if out is None:
            if self.count is not None:
                count._obj.value = self.count
        else:
            values = next(self.fills)
            count._obj.value = len(values)
            for i, value in enumerate(values):
                if value is not None:
                    out[i] = value
        return ck.CKR_OK


@pytest.mark.parametrize("value", [0, 23, int(ck.CK_UNAVAILABLE_INFORMATION)])
def test_select_written_slot_in_order_including_zero_and_prefill_collision(value):
    sample = [17, value]
    raw = SlotList([sample, sample])
    assert bootstrap.get_slot_ids(raw) == sample


@pytest.mark.parametrize(
    "samples",
    [([17, None], [17, None]), ([17, 0], [0, 17]), ([17, 23], [17]), ([17, 17], [17, 17])],
)
def test_never_select_uncertain_index(samples):
    with pytest.raises(ValueError, match="slot"):
        bootstrap.get_slot_ids(SlotList(samples))


def test_unwritten_count_is_not_an_empty_inventory():
    with pytest.raises(ValueError, match="slot"):
        bootstrap.get_slot_ids(SlotList([], count=None))
    assert bootstrap.get_slot_ids(SlotList([], count=0)) == []


def test_fresh_open_must_produce_a_handle():
    raw = SimpleNamespace(C_OpenSession=lambda *_: ck.CKR_OK)
    with pytest.raises(RuntimeError, match="handle"):
        bootstrap.open_session(raw, 0, ck.CKF_SERIAL_SESSION)


@pytest.mark.parametrize(
    "slot,state,auth_allowed", [(0, 0, True), (None, 0, False), (0, None, False), (0, 1, False)]
)
def test_user_login_requires_written_public_state_and_slot(slot, state, auth_allowed):
    from pkcs11_check.core.characterization.profile_auth import (
        ProfileAuthenticationError,
        attempt_profile_user_login,
    )

    calls = []

    def info(handle, out):
        if slot is not None:
            out._obj.slotID = slot
        if state is not None:
            out._obj.state = state
        out._obj.flags = ck.CKF_SERIAL_SESSION
        return ck.CKR_OK

    raw = SimpleNamespace(
        C_GetSessionInfo=info,
        C_Login=lambda *_: calls.append("login") or ck.CKR_OK,
        available_function_names=lambda: {"C_GetSessionInfo", "C_Login"},
    )
    if auth_allowed:
        assert attempt_profile_user_login(raw, 4, 0, b"fixture") == ck.CKR_OK
    else:
        with pytest.raises(ProfileAuthenticationError):
            attempt_profile_user_login(raw, 4, 0, b"fixture")
    assert calls == (["login"] if auth_allowed else [])


def test_safe_position_survives_an_unresolved_neighbour():
    with_hole = ([None, 42], [None, 42])
    positions = bootstrap.slot_positions(SlotList(with_hole))
    assert tuple(positions) == (None, 42)
    assert bootstrap.resolve_slot_id(positions, 1) == 42
    with pytest.raises(ValueError, match="not confirmed"):
        bootstrap.resolve_slot_id(positions, 0)


@pytest.mark.parametrize("fills", [([0], [0, 23]), ([0, 23], [0]), ([0], [0])])
def test_short_slot_fills_preserve_the_missing_position(fills):
    from pkcs11_check.core.characterization.inventory_capture import _all_slots

    positions = bootstrap.slot_positions(SlotList(fills))
    assert tuple(positions) == (0, None)
    assert bootstrap.resolve_slot_id(positions, 0) == 0
    wider = _all_slots(SlotList([[0, 23], [0, 23]]), positions)
    assert [row["token_present"] for row in wider["positions"]] == [True, None]


def test_slot_confirmation_cannot_certify_bytes_left_in_both_samples():
    import ctypes

    class Partial:
        calls = 0

        def C_GetSlotList(self, present, out, count):  # noqa: N802
            count._obj.value = 1
            if out is not None:
                # The two complementary static patterns A5 and 5A could agree
                # on a value that was never fully written in either sample.
                data = ctypes.cast(out, ctypes.POINTER(ctypes.c_ubyte))
                for i in range(ctypes.sizeof(ck.CK_ULONG)):
                    if i % 2 == self.calls:
                        data[i] = 0x5A if self.calls == 0 else 0xA5
                self.calls += 1
            return ck.CKR_OK

    with pytest.raises(ValueError, match="slot"):
        bootstrap.get_slot_ids(Partial())


def test_changed_slot_between_preflight_and_open_is_not_reselected(monkeypatch, tmp_path):
    from pkcs11_check.config import P11TestConfig
    from pkcs11_check.core.loader import P11Module
    from pkcs11_check.fixtures import _open_raw_session

    raw = SlotList([[23, 17], [23, 17]])
    opened = []
    raw.C_OpenSession = lambda *_: opened.append("open") or ck.CKR_OK
    module = P11Module(tmp_path / "module", raw)
    module.bound_slot = (1, 23)
    cfg = P11TestConfig(module=module.path, slot=1, pin=None, so_pin=None)
    monkeypatch.setattr("pkcs11_check.fixtures._apply_rv_trace", lambda *_: None)
    with pytest.raises(ValueError, match="changed"):
        _open_raw_session(module, cfg, public_only=True)
    assert not opened


def test_changed_slot_blocks_doctor_user_before_any_open(tmp_path, monkeypatch):
    from pkcs11_check.core.doctor_probe import probe_login
    from pkcs11_check.raw.api import RawPKCS11

    raw = SlotList([[23, 17], [23, 17]])
    raw.C_Initialize = lambda *_: ck.CKR_OK
    raw.C_Finalize = lambda *_: ck.CKR_OK
    opened = []
    raw.C_OpenSession = lambda *_: opened.append("open") or ck.CKR_OK
    monkeypatch.setattr(RawPKCS11, "from_lib", lambda *_a, **_kw: raw)
    result = probe_login(
        tmp_path / "module", "auto", 1, b"fixture", fresh_public_session=True, expected_slot_id=23
    )
    assert result.status == "error" and "changed" in result.detail
    assert not opened


def test_partial_open_handle_never_turns_into_an_owned_session():
    import ctypes

    def incomplete(_slot, _flags, _app, _notify, out):
        ctypes.cast(out, ctypes.POINTER(ctypes.c_ubyte))[0] = 17
        return ck.CKR_OK

    with pytest.raises(RuntimeError, match="handle"):
        bootstrap.open_session(SimpleNamespace(C_OpenSession=incomplete), 4, ck.CKF_SERIAL_SESSION)
