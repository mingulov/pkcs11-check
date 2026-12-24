"""Workers share one counters dir: another producer's writes are not a race here."""

from __future__ import annotations

import os
import warnings
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import _counters_durability as durability
from tests._durability_fakes import patch_durability
from tests.test_call_counters_durability import (
    _dead_pid_with_birth,
    _entry_only_block,
    _plant_producer,
)

_UUID = "a" * 32


def _write_during_listing(
    monkeypatch: pytest.MonkeyPatch, root: Path, name: str, *, once: bool = False
) -> None:
    """Put ``name`` into ``root`` each time its tmps are listed, as another writer would."""
    real = durability._list_tmp_paths
    ticks = [0]

    def _listing(directory: Path, prefix: str) -> Any:
        listed = real(directory, prefix)
        if Path(directory) == root and not (once and ticks[0]):
            ticks[0] += 1
            (root / name.format(ticks[0])).write_text("{torn", encoding="utf-8")
            # Coarse filesystem clocks may not move between two writes.
            os.utime(root, ns=(ticks[0] * 10**9, ticks[0] * 10**9))
        return listed

    patch_durability(monkeypatch, "_list_tmp_paths", _listing)


def _plant(root: Path) -> Path:
    pid, birth = _dead_pid_with_birth()
    planted = _plant_producer(
        root, uuid=_UUID, pid=pid, birth=birth, in_progress=_entry_only_block(2)
    )
    return Path(planted["sidecar"])


def test_another_producers_files_do_not_hold_a_sidecar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sidecar = _plant(tmp_path)
    _write_during_listing(monkeypatch, tmp_path, "other-{}.partial.json")

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert durability._prune_sidecar_tmps(sidecar, root=tmp_path) == (0, 0, False)


def test_an_own_tmp_arriving_during_the_check_still_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sidecar = _plant(tmp_path)
    _write_during_listing(monkeypatch, tmp_path, sidecar.name + ".tmp-late", once=True)

    with pytest.warns(UserWarning):
        _, _, hold = durability._prune_sidecar_tmps(sidecar, root=tmp_path)
    assert hold


def test_an_own_tmp_that_keeps_changing_names_is_a_race(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sidecar = _plant(tmp_path)
    _write_during_listing(monkeypatch, tmp_path, sidecar.name + ".tmp-{}")

    with pytest.warns(UserWarning, match="changed during the final check"):
        _, _, hold = durability._prune_sidecar_tmps(sidecar, root=tmp_path)
    assert hold


@pytest.mark.parametrize("primary", ["sidecar", "marker", "slot"])
def test_a_tmp_renamed_onto_a_primary_during_the_check_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, primary: str
) -> None:
    """Such a rewrite leaves no tmp name behind, only a different file."""
    if primary == "sidecar":
        path = target = _plant(tmp_path)
    else:
        path = tmp_path / "probe-consumed-aaaaaaaa-0-feedface.json"
        path.write_text("{}", encoding="utf-8")
        slot = durability._marker_slot_name(path.name)
        assert slot is not None
        target = path if primary == "marker" else tmp_path / slot
        target.write_text("{}", encoding="utf-8")
    real = durability._list_tmp_paths
    calls = [0]
    # The listings before the final check, then its first sample.
    skip = (2 if primary != "sidecar" else 1) + 1

    def _listing(directory: Path, prefix: Any) -> Any:
        calls[0] += 1
        if calls[0] == skip + 1:
            rewrite = target.with_name(target.name + ".tmp-new")
            rewrite.write_text('{"rewritten": true}', encoding="utf-8")
            os.replace(rewrite, target)
        return real(directory, prefix)

    patch_durability(monkeypatch, "_list_tmp_paths", _listing)
    with pytest.warns(UserWarning, match="changed during the final check"):
        _, _, hold = durability._prune_sidecar_tmps(path, {}, root=tmp_path)
    assert calls[0] > skip, "the rewrite landed (premise)"
    assert hold
