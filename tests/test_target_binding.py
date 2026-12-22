"""A URI selection is carried to other processes and re-confirmed before use."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import compliance_report, fixtures
from pkcs11_check.core import call_counters
from pkcs11_check.core.target_binding import (
    check_bound_target,
    encode_binding,
    select_by_uri,
    without_target_binding,
)
from pkcs11_check.core.target_selection import TargetSelectionError
from pkcs11_check.raw.bootstrap import (
    TARGET_BINDING_ENV,
    TargetNotConfirmedError,
    UnconfirmedSlotListError,
    get_slot_ids,
    slot_positions,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_DEVICE_ERROR, CKR_FUNCTION_FAILED
from tests._token_double import TokenDouble, token

URI = "pkcs11:token=Lab%20A;serial=000731"


def tokens() -> dict[int, dict[str, str]]:
    return {42: token("Lab B", "000730"), 7: token("Lab A", "000731")}


def bind(raw: TokenDouble, module: Path, uri: str = URI) -> str:
    index, identity = select_by_uri(raw, list(raw.tokens), uri)
    return encode_binding(uri, module, index, list(raw.tokens)[index], identity)


@pytest.fixture
def bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[TokenDouble, str, Path]:
    module = tmp_path / "module"
    module.write_bytes(b"x")
    raw = TokenDouble(tokens())
    binding = bind(raw, module)
    monkeypatch.setenv(TARGET_BINDING_ENV, binding)
    raw.token_reads.clear()
    return raw, binding, module


def test_selection_names_the_position_and_binding_holds_no_label_or_identity_text(
    bound: tuple[TokenDouble, str, Path],
) -> None:
    raw, binding, _module = bound
    data = json.loads(binding)
    assert (data["slot_index"], data["raw_id"]) == (1, 7)
    assert "Fixture" not in binding and "Demo" not in binding


def test_every_slot_list_read_reconfirms_the_bound_token(
    bound: tuple[TokenDouble, str, Path],
) -> None:
    raw = bound[0]
    assert get_slot_ids(raw) == [42, 7]
    assert get_slot_ids(raw) == [42, 7]
    assert raw.token_reads == [7, 7, 7, 7], "two reads of the bound slot per check"


def test_without_a_binding_no_token_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(TARGET_BINDING_ENV, raising=False)
    raw = TokenDouble(tokens())
    assert get_slot_ids(raw) == [42, 7]
    assert raw.call_log == ["C_GetSlotList", "C_GetSlotList", "C_GetSlotList"]


def test_all_slot_reads_are_not_a_selection(bound: tuple[TokenDouble, str, Path]) -> None:
    raw = bound[0]
    get_slot_ids(raw, token_present=False)
    assert raw.token_reads == []


@pytest.mark.parametrize(
    "change",
    [
        {42: token("Lab B", "000730"), 7: token("Lab A", "000999")},
        {42: token("Lab B", "000730"), 7: token("Lab C", "000731")},
        {42: token("Lab B", "000730"), 7: token("Lab A", "000731", model="Other")},
        {42: token("Lab B", "000730"), 7: token("Lab A", "000731", manufacturer="Other")},
        {42: token("Lab B", "000730"), 8: token("Lab A", "000731")},
        {7: token("Lab A", "000731"), 42: token("Lab B", "000730")},
        {42: token("Lab B", "000730")},
        {},
    ],
)
def test_a_changed_or_moved_token_is_refused(
    bound: tuple[TokenDouble, str, Path], change: dict[int, dict[str, str]]
) -> None:
    raw = bound[0]
    raw.tokens = change
    with pytest.raises(TargetNotConfirmedError) as err:
        get_slot_ids(raw)
    assert "000731" not in str(err.value) and "Lab" not in str(err.value)
    assert err.value.rv is None


def test_the_refusal_is_not_something_a_broad_handler_can_absorb(
    bound: tuple[TokenDouble, str, Path],
) -> None:
    """Many checks read a failure to reach the token as a capability gap."""
    raw = bound[0]
    raw.tokens = {}

    class Module:
        def get_slots(self, token_present: bool = False) -> list[int]:
            return get_slot_ids(raw, token_present=token_present)

    assert not issubclass(TargetNotConfirmedError, Exception)
    with pytest.raises(TargetNotConfirmedError):
        compliance_report._collect_mechanisms(Module())


def test_a_provider_error_keeps_its_return_value(bound: tuple[TokenDouble, str, Path]) -> None:
    raw = bound[0]
    raw.token_rv = int(CKR_DEVICE_ERROR)
    with pytest.raises(TargetNotConfirmedError) as err:
        get_slot_ids(raw)
    assert err.value.rv == int(CKR_DEVICE_ERROR)
    assert "C_GetTokenInfo" in str(err.value) and "CKR_DEVICE_ERROR" in str(err.value)
    # Setup handlers turn a CkrAssertionError into an expected failure.
    assert not isinstance(err.value, CkrAssertionError)


@pytest.mark.parametrize("function", ["C_GetTokenInfo", "C_GetSlotInfo"])
def test_a_missing_identity_function_never_reads_as_a_capability_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, function: str
) -> None:
    """An uncaught "C_X not available in this module" AttributeError becomes a skip."""
    module = tmp_path / "module"
    module.write_bytes(b"x")
    raw = TokenDouble({3: token("Lab A", "1")})
    monkeypatch.setenv(TARGET_BINDING_ENV, bind(raw, module, "pkcs11:slot-description=Bench"))

    def absent(*_args: Any) -> int:
        raise AttributeError(f"{function} not available in this module")

    setattr(raw, function, absent)
    with pytest.raises(TargetNotConfirmedError) as err:
        get_slot_ids(raw)
    assert err.value.__suppress_context__
    assert not str(err.value).endswith("not available in this module")


def test_an_unconfirmed_position_is_refused_the_same_way_as_without_a_uri(
    bound: tuple[TokenDouble, str, Path],
) -> None:
    raw = bound[0]
    raw.tokens = {42: token("Lab B", "000730"), 7: token("Lab A", "000731")}
    original = raw.C_GetSlotList
    calls: list[int] = []

    def unstable(present: int, slots: Any, count: Any) -> int:
        rv = original(present, slots, count)
        if slots is not None:
            calls.append(1)
            if len(calls) == 2:
                slots[0] = 99  # position 0 changes between the two reads
        return rv

    raw.C_GetSlotList = unstable  # type: ignore[method-assign]
    assert list(slot_positions(raw)) == [None, 7]
    calls.clear()
    with pytest.raises(UnconfirmedSlotListError):
        get_slot_ids(raw)


def test_a_partial_slot_list_still_has_its_target_position_rechecked(
    bound: tuple[TokenDouble, str, Path],
) -> None:
    raw = bound[0]
    # Position 0 will not confirm; another token now sits at the bound position 1.
    raw.tokens = {42: token("Lab B", "000730"), 7: token("Lab A", "replaced")}
    original = raw.C_GetSlotList
    calls: list[int] = []

    def unstable(present: int, slots: Any, count: Any) -> int:
        rv = original(present, slots, count)
        if slots is not None:
            calls.append(1)
            if len(calls) == 2:
                slots[0] = 99
        return rv

    raw.C_GetSlotList = unstable  # type: ignore[method-assign]
    with pytest.raises(TargetNotConfirmedError):
        slot_positions(raw)


def test_the_binding_applies_to_the_selected_module_only(
    bound: tuple[TokenDouble, str, Path], tmp_path: Path
) -> None:
    raw, _binding, module = bound
    other = tmp_path / "other-module"
    other.write_bytes(b"y")
    raw.tokens = {1: token("sacrificial", "1")}
    raw.library_path = str(other)  # type: ignore[attr-defined]
    assert get_slot_ids(raw) == [1]
    raw.library_path = str(module)  # type: ignore[attr-defined]
    with pytest.raises(TargetNotConfirmedError):
        get_slot_ids(raw)


def test_a_damaged_binding_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(TARGET_BINDING_ENV, "{not json")
    with pytest.raises(TargetNotConfirmedError):
        get_slot_ids(TokenDouble(tokens()))


def test_the_binding_is_explicit_and_threads_see_the_process_value(
    bound: tuple[TokenDouble, str, Path],
) -> None:
    raw, binding, _module = bound
    raw.tokens = {42: token("Lab B", "000730"), 7: token("Lab A", "other")}
    with pytest.raises(TargetNotConfirmedError):
        check_bound_target(raw, [42, 7], binding)

    errors: list[BaseException] = []

    def read() -> None:
        try:
            get_slot_ids(raw)
        except BaseException as exc:  # noqa: BLE001 - hand the refusal to the test thread
            errors.append(exc)

    worker = threading.Thread(target=read)
    worker.start()
    worker.join()
    assert len(errors) == 1 and isinstance(errors[0], TargetNotConfirmedError)


def test_a_sacrificial_token_scope_suspends_and_restores_the_binding(
    bound: tuple[TokenDouble, str, Path],
) -> None:
    raw, binding, _module = bound
    raw.tokens = {1: token("sacrificial", "1")}
    with without_target_binding():
        assert TARGET_BINDING_ENV not in os.environ
        assert get_slot_ids(raw) == [1]
    assert os.environ[TARGET_BINDING_ENV] == binding


def test_slot_attributes_are_reconfirmed_too(tmp_path: Path) -> None:
    module = tmp_path / "module"
    module.write_bytes(b"x")
    raw = TokenDouble({3: token("Lab A", "1")})
    binding = bind(raw, module, "pkcs11:slot-description=Bench")
    check_bound_target(raw, [3], binding)
    assert raw.slot_reads


def test_selection_refuses_a_token_without_confirmed_identity() -> None:
    raw = TokenDouble({3: token("Lab A", "1")})
    raw.token_rv = int(CKR_DEVICE_ERROR)
    with pytest.raises(TargetSelectionError) as err:
        select_by_uri(raw, [3], "pkcs11:slot-id=3")
    assert err.value.code == "unconfirmed"


class _Module:
    """The part of a loaded module that opening a session uses."""

    def __init__(self, raw: TokenDouble, restart: Any) -> None:
        self.raw = raw
        self.reinit_count = 0
        self._restart = restart

    def reinitialize(self, **_kw: object) -> None:
        self.reinit_count += 1
        self._restart()


class _Config:
    slot = 1
    pin = None
    rv_trace = False


def _open(module: _Module) -> Any:
    return fixtures._open_or_reinit(module, _Config(), public_only=True)  # type: ignore[arg-type]


def test_a_restarted_provider_is_reopened_after_the_token_is_confirmed_again(
    bound: tuple[TokenDouble, str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = bound[0]
    monkeypatch.setattr(fixtures.time, "sleep", lambda _delay: None)
    raw.token_rv = int(CKR_DEVICE_ERROR)
    module = _Module(raw, lambda: setattr(raw, "token_rv", 0))
    with pytest.warns(UserWarning, match="reconnected"):
        _, session, slot_id, logged_in = _open(module)
    assert (session, slot_id, logged_in, module.reinit_count) == (1, 7, False, 1)
    after_restart = raw.call_log[raw.call_log.index("C_GetTokenInfo") + 1 :]
    assert after_restart.index("C_GetTokenInfo") < after_restart.index("C_OpenSession")


def test_a_token_replaced_during_a_restart_is_never_opened(
    bound: tuple[TokenDouble, str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = bound[0]
    monkeypatch.setattr(fixtures.time, "sleep", lambda _delay: None)
    raw.token_rv = int(CKR_DEVICE_ERROR)

    def restart() -> None:
        raw.token_rv = 0
        raw.tokens = {42: token("Lab B", "000730"), 7: token("Lab A", "000999")}

    module = _Module(raw, restart)
    with pytest.raises(TargetNotConfirmedError) as err:
        _open(module)
    assert err.value.rv is None and module.reinit_count == 1
    assert "C_OpenSession" not in raw.call_log


def test_a_provider_error_that_is_no_restart_signature_is_not_retried(
    bound: tuple[TokenDouble, str, Path],
) -> None:
    raw = bound[0]
    raw.token_rv = int(CKR_FUNCTION_FAILED)
    module = _Module(raw, lambda: None)
    with pytest.raises(TargetNotConfirmedError) as err:
        _open(module)
    assert err.value.rv == int(CKR_FUNCTION_FAILED) and module.reinit_count == 0


def test_the_recheck_is_not_counted_as_the_calls_of_a_test(
    bound: tuple[TokenDouble, str, Path],
) -> None:
    raw = bound[0]
    buckets: list[str] = []
    raw.before_token_read = lambda _n: buckets.append(call_counters._resolve_bucket_locked(None))
    with call_counters.counted_bucket("test"):
        get_slot_ids(raw)
        assert call_counters._resolve_bucket_locked(None) == "test"
    assert buckets == ["session_provisioning"] * 2
