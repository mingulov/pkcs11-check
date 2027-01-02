"""Without `watch_reads` a read beside the data is no finding, and each write still is."""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from types import SimpleNamespace

import pytest
from test_watched_memory import (
    _PLACES,
    OK,
    SESSION,
    _address,
    _bytes,
    _digest,
    _module,
    _Read,
    _read_all,
    _writes,
    watched,
    why_not,
)
from test_watched_memory import _fresh as _fresh

from pkcs11_check import plugin
from pkcs11_check.cli import test_cmd
from pkcs11_check.raw import forbidden_pages, red_zones
from pkcs11_check.raw.types_std import CK_ULONG


@pytest.mark.parametrize("wanted", [True, False])
def test_reads_have_a_setting_of_their_own(wanted: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("P11TEST_WATCH_READS", str(int(wanted)))
    plugin._use_settings(SimpleNamespace(add_cleanup=lambda _end: None, stash={}))  # type: ignore[arg-type]
    for _ in range(red_zones._START_EVERY):
        _digest(lambda size: [(size, 1)])
    assert [each.how for each in red_zones.take_findings()] == ["read"] * (wanted and not why_not)


@watched
@pytest.mark.parametrize(("call", "content", "where"), _PLACES.values(), ids=_PLACES)
def test_without_reads_each_write_is_still_found(
    call: Callable[[_Read], bytes], content: bytes | None, where: str
) -> None:
    """Another process can read the memory, and no setting for that may hide damage."""
    red_zones.watch_memory(reads=False)
    for offset in (-1, 0):
        for _ in range(2 * red_zones._START_EVERY):
            call(lambda size, at=offset: [(at if at else size, 1)])
            assert not red_zones.take_findings()
            call(lambda size, at=offset: [(at if at else size, b"Z")])
            (finding,) = red_zones.take_findings()
            assert finding.how == "wrote"
            red_zones.end_of_test()


@watched
def test_without_reads_only_a_later_write_is_found() -> None:
    red_zones.watch_memory(reads=False)
    for what, found in ((1, []), (b"Z", ["wrote later"])):
        kept: list[int] = []
        _digest(lambda _size, kept=kept: [(0, 0)])
        raw = _module(
            C_Digest=lambda _s, data, _n, _o, _l, kept=kept: kept.append(_address(data)) or OK,
            C_Logout=lambda _s, kept=kept, what=what: _touch(kept[0], what),
        )
        raw.C_Digest(SESSION, _bytes(b"some data"), 9, None, ctypes.byref(CK_ULONG()))
        raw.C_Logout(SESSION)
        assert [each.how for each in red_zones.take_findings()] == found
        red_zones.end_of_test()


def _touch(address: int, what: int | bytes) -> int:
    _read_all(address, 0, lambda _size: [(0, what)])
    return OK


def test_without_reads_missing_output_is_still_found() -> None:
    red_zones.watch_memory(reads=False)
    out, length = (ctypes.c_ubyte * 32)(), CK_ULONG(32)
    _writes(16, 32).C_Digest(SESSION, _bytes(b"abc"), 3, out, ctypes.byref(length))
    assert [each.how for each in red_zones.take_findings()] == ["not written"]


def test_the_results_say_that_reads_were_not_looked_for(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(test_cmd, "_said_at_the_end", said := [])
    monkeypatch.setattr(forbidden_pages, "why_not", lambda: "")
    assert test_cmd._say_if_reads_are_not_seen(True, reads=False) == {"memory_watch": "writes"}
    assert test_cmd._say_if_reads_are_not_seen(False, reads=False) == {"memory_watch": "off"}
    assert not said


@pytest.mark.parametrize("reads", [True, False])
def test_a_probe_looks_for_the_same(reads: bool) -> None:
    red_zones.watch_memory(reads=reads)
    told = red_zones.environment()
    red_zones.watch_memory(False)
    with pytest.MonkeyPatch.context() as patch:
        for name, value in told.items():
            patch.setenv(name, value)
        red_zones.watch_like_parent()
    for _ in range(red_zones._START_EVERY):
        _digest(lambda size: [(size, 1)])
    assert len(red_zones.take_findings()) == (reads and not why_not)
