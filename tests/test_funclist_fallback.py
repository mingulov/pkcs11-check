"""C_* resolution falls back to CK_FUNCTION_LIST on discovery-only modules (fw#115).

Modules exporting only discovery symbols (e.g. Haskoki 0.6.5.0) have no
``C_Initialize`` / ``C_Finalize`` / ``C_GetInfo`` exports; direct ctypes
attribute access raises ``AttributeError`` before the probe reaches its
target call. The counting proxy falls back to the already-fetched
function list, so discovery-only modules behave exactly like exporting
ones (same calls, same recording). Direct hits never consult the list.

The fake lists below reuse two ABI facts already proven against real
modules by the raw CKR probes on every CI OS (slot indices + header
size); only the 3-line offset walk is reimplemented.

RED shape: most unit tests pin the new API (they fail pre-fix on the
missing ``func_list`` keyword). The behavioral RED — missing-export
``AttributeError`` fixed end to end through ``probe_main_raw`` — is
``test_probe_main_raw_wires_function_list`` below plus the Haskoki
0.6.5.0 live legs, which fail 11 strong pre-fix.
"""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core import call_counters
from pkcs11_check.raw.api import function_list_header_size
from pkcs11_check.raw.metadata_std import FUNCTION_INDICES
from pkcs11_check.testcases._probes import raw_session
from pkcs11_check.testcases._probes.initialize_args import _finalize_reserved_non_null, _null_args
from pkcs11_check.testcases._probes.mutex_callback_safety import (
    _create_returns_general_error,
    _lock_returns_general_error,
)

_PTR = ctypes.sizeof(ctypes.c_void_p)
_HEADER = function_list_header_size()
_NSLOTS = max(FUNCTION_INDICES.values()) + 1
_RV_FUNC = ctypes.CFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)


@pytest.fixture(autouse=True)
def _clean_counters() -> Iterator[None]:
    call_counters.reset_for_tests()
    yield
    call_counters.reset_for_tests()


@pytest.fixture(autouse=True)
def _probe_params_argument(monkeypatch: pytest.MonkeyPatch) -> None:
    """Direct probe calls must not depend on pytest's own command-line arguments."""
    monkeypatch.setattr(sys, "argv", ["raw-session-probe", "params.json"])


def _make_list(entries: dict[str, Callable[..., int] | None]) -> tuple[Any, list[Any]]:
    buf = (ctypes.c_ubyte * (_HEADER + _NSLOTS * _PTR))()
    keep: list[Any] = [buf]
    for name, fn in entries.items():
        if fn is None:
            continue  # leave the slot NULL
        cb = _RV_FUNC(fn)
        keep.append(cb)
        off = _HEADER + FUNCTION_INDICES[name] * _PTR
        addr = ctypes.cast(cb, ctypes.c_void_p).value
        assert addr is not None
        ctypes.cast(ctypes.addressof(buf) + off, ctypes.POINTER(ctypes.c_void_p))[0] = addr
    return buf, keep


def _recorder(rv: int, calls: list[tuple[str, tuple[Any, ...]]], tag: str) -> Callable[..., int]:
    def stub(*args: Any) -> int:
        calls.append((tag, args))
        return rv

    return stub


def _proxy(entries: dict[str, int | None]) -> tuple[Any, list[Any], list[Any]]:
    """Counting proxy over an export-less fake, holding a scripted list."""
    calls: list[tuple[str, tuple[Any, ...]]] = []
    stubs: dict[str, Callable[..., int] | None] = {}
    for name, rv in entries.items():
        stubs[name] = None if rv is None else _recorder(rv, calls, name)
    buf, keep = _make_list(stubs)
    lib = SimpleNamespace()
    proxy = raw_session._CountingCDLL(
        lib, module="test", func_list=ctypes.c_void_p(ctypes.addressof(buf))
    )
    keep.append(proxy)
    return proxy, calls, keep


def _direct_message(lib: Any, name: str) -> str:
    """The library's own AttributeError message for a missing attribute."""
    try:
        getattr(lib, name)
    except AttributeError as exc:
        return str(exc)
    raise AssertionError(f"{name} unexpectedly resolves on the bare fake")


def _recorded_entry(name: str) -> tuple[str, str, Any]:
    """(module key, bucket key, entry) for a recorded function, wherever filed."""
    snap = call_counters.serialize_current()
    for mod_key, mod in snap.get("by_module", {}).items():
        for bucket_key, bucket in mod.get("buckets", {}).items():
            if name in bucket.get("by_fn", {}):
                return mod_key, bucket_key, bucket["by_fn"][name]
    raise AssertionError(f"{name} not recorded")


def test_direct_hit_never_consults_list() -> None:
    """An exported symbol resolves directly even with NULL list slots."""
    direct_calls: list[Any] = []

    def direct(*args: Any) -> int:
        direct_calls.append(args)
        return 0

    lib = SimpleNamespace(C_Initialize=direct)
    buf, keep = _make_list({})
    proxy = raw_session._CountingCDLL(
        lib, module="test", func_list=ctypes.c_void_p(ctypes.addressof(buf))
    )
    c_init = proxy.C_Initialize
    c_init.restype = ctypes.c_ulong
    assert c_init(None) == 0
    assert len(direct_calls) == 1


def test_fallback_resolves_all_three() -> None:
    """fw#115: missing exports resolve through the function list."""
    proxy, calls, _keep = _proxy({"C_Initialize": 0xA0, "C_Finalize": 0xA1, "C_GetInfo": 0xA2})
    for name, want in (("C_Initialize", 0xA0), ("C_Finalize", 0xA1), ("C_GetInfo", 0xA2)):
        fn = getattr(proxy, name)
        fn.restype = ctypes.c_ulong
        fn.argtypes = [ctypes.c_void_p]
        assert fn(None) == want
    assert [tag for tag, _ in calls] == ["C_Initialize", "C_Finalize", "C_GetInfo"]


def test_null_slot_raises_original_error() -> None:
    """A NULL list entry keeps the library's own AttributeError, verbatim."""
    lib = SimpleNamespace()
    buf, keep = _make_list({"C_Initialize": None})
    proxy = raw_session._CountingCDLL(
        lib, module="test", func_list=ctypes.c_void_p(ctypes.addressof(buf))
    )
    want = _direct_message(lib, "C_Initialize")
    with pytest.raises(AttributeError) as exc:
        proxy.C_Initialize
    assert str(exc.value) == want


def test_null_list_raises_original_error() -> None:
    """A NULL list pointer keeps the library's own AttributeError."""
    lib = SimpleNamespace()
    proxy = raw_session._CountingCDLL(lib, module="test", func_list=ctypes.c_void_p(None))
    want = _direct_message(lib, "C_Initialize")
    with pytest.raises(AttributeError) as exc:
        proxy.C_Initialize
    assert str(exc.value) == want


def test_unknown_function_raises_original_error() -> None:
    """Names outside the metadata table keep the library's own error."""
    lib = SimpleNamespace()
    buf, keep = _make_list({})
    proxy = raw_session._CountingCDLL(
        lib, module="test", func_list=ctypes.c_void_p(ctypes.addressof(buf))
    )
    want = _direct_message(lib, "C_MadeUp")
    with pytest.raises(AttributeError) as exc:
        proxy.C_MadeUp
    assert str(exc.value) == want


def test_missing_plain_attr_propagates_verbatim() -> None:
    """Non-C_* misses keep the raw library's exact AttributeError."""
    lib = SimpleNamespace()
    proxy = raw_session._CountingCDLL(lib, module="test")
    want = _direct_message(lib, "plain_missing")
    with pytest.raises(AttributeError) as exc:
        proxy.plain_missing
    assert str(exc.value) == want


def test_no_list_behaves_as_before() -> None:
    """Without a list, a missing C_* keeps the library's own error."""
    lib = SimpleNamespace()
    proxy = raw_session._CountingCDLL(lib, module="test")
    want = _direct_message(lib, "C_Initialize")
    with pytest.raises(AttributeError) as exc:
        proxy.C_Initialize
    assert str(exc.value) == want


def test_fallback_routes_through_counting_wrapper() -> None:
    """Fallback-resolved calls are counted exactly like direct ones."""
    proxy, _, _keep = _proxy({"C_Initialize": 0})
    resolved = proxy.C_Initialize
    assert type(resolved).__name__ == "_CountingFuncPtr"
    assert resolved._name == "C_Initialize"


def test_fallback_counting_matches_direct_hit() -> None:
    """Direct and fallback legs record identical entries at identical addresses."""
    direct = SimpleNamespace(C_Initialize=_recorder(7, [], "direct"))
    proxy_direct = raw_session._CountingCDLL(direct, module="test")
    proxy_fb, _, _keep = _proxy({"C_Initialize": 7})
    call_counters.reset_for_tests()
    fn = proxy_direct.C_Initialize
    fn.restype = ctypes.c_ulong
    assert fn(None, bucket="setup_teardown") == 7
    direct_loc = _recorded_entry("C_Initialize")
    # Absolute attribution pin: both module and bucket keys are asserted, so
    # a fallback leg filing under a different module or bucket cannot hide
    # behind relative parity (the wrapper line is shared, but the pin holds
    # the recorded address, not just leg equality).
    assert direct_loc[0] == "test"
    assert direct_loc[1] == "setup_teardown"
    call_counters.reset_for_tests()
    fn = proxy_fb.C_Initialize
    fn.restype = ctypes.c_ulong
    fn.argtypes = [ctypes.c_void_p]
    assert fn(None, bucket="setup_teardown") == 7
    assert _recorded_entry("C_Initialize") == direct_loc


def test_probe_main_raw_wires_function_list_into_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """fw#115: probe_main_raw resolves a missing export through the list.

    End-to-end wiring pin with no real .so: a discovery-only fake lib
    plus a scripted list, driven through the real entry point. Fails
    pre-fix with the missing-export AttributeError.
    """
    lib = SimpleNamespace()
    buf, keep = _make_list(
        {
            "C_Initialize": _recorder(0, [], "init"),
            "C_Finalize": _recorder(0, [], "fini"),
        }
    )
    seen: dict[str, Any] = {}
    monkeypatch.setattr(
        raw_session.ProbeParams,
        "load",
        lambda _path: SimpleNamespace(module_path="fake.so", interface=None, extra={}),
    )
    monkeypatch.setattr(raw_session, "_load_cdll", lambda _path: lib)
    monkeypatch.setattr(
        raw_session,
        "_get_function_list",
        lambda _lib, module="": (ctypes.c_void_p(ctypes.addressof(buf)), 0),
    )

    def run(ctx: Any, _extra: dict[str, Any]) -> None:
        seen["ctx"] = ctx

    raw_session.probe_main_raw(run)
    ctx = seen["ctx"]
    assert ctx.func_list is not None
    c_init = ctx.lib.C_Initialize
    c_init.restype = ctypes.c_ulong
    c_init.argtypes = [ctypes.c_void_p]
    assert c_init(None) == 0


def test_null_args_probe_on_discovery_only_module(capsys: Any) -> None:
    """fw#115: init probe reaches its target call without exported symbols."""
    proxy, _, _keep = _proxy({"C_Initialize": 0, "C_Finalize": 0})
    _null_args(proxy)
    assert "RV=0x00000000" in capsys.readouterr().out


def test_create_probe_on_discovery_only_module(capsys: Any) -> None:
    """fw#115: failing-create probe resolves and reports through the list."""
    proxy, _, _keep = _proxy({"C_Initialize": 0, "C_Finalize": 0})
    _create_returns_general_error(proxy)
    assert "RV=0x00000000" in capsys.readouterr().out


def test_finalize_probe_on_discovery_only_module(capsys: Any) -> None:
    """fw#115: finalize probe resolves both entries through the list."""
    proxy, _, _keep = _proxy({"C_Initialize": 0, "C_Finalize": 0})
    _finalize_reserved_non_null(proxy)
    assert "RV=0x00000000" in capsys.readouterr().out


def test_lock_probe_uses_list_getinfo(capsys: Any) -> None:
    """fw#115: follow-up C_GetInfo also resolves through the list."""
    proxy, _, _keep = _proxy({"C_Initialize": 0, "C_Finalize": 0, "C_GetInfo": 0})
    _lock_returns_general_error(proxy)
    out = capsys.readouterr().out
    assert "INIT_RV=0x00000000" in out
    assert "CALL_RV=0x00000000" in out
