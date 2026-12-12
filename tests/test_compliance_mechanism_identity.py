"""Mechanism inventory follows real slot ordinals and numeric IDs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import loader
from pkcs11_check.raw.types_std import (
    CKM_AES_CBC,
    CKM_EC_KEY_PAIR_GEN,
    CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS,
    CKM_SHA256,
)
from tests._plain_cli_runner import PlainCliRunner


class _Inventory:
    interface_version = "3.2"

    def __init__(self, second: int) -> None:
        self.mechanisms = {7: int(CKM_SHA256), 191: int(second)}
        self.queried: list[int] = []

    def C_GetSlotList(self, present: int, dest: Any, count: Any) -> int:  # noqa: N802
        assert present
        count._obj.value = len(self.mechanisms)
        if dest is not None:
            for index, slot in enumerate(self.mechanisms):
                dest[index] = slot
        return 0

    def C_GetMechanismList(self, slot: int, dest: Any, count: Any) -> int:  # noqa: N802
        self.queried.append(int(slot))
        count._obj.value = 1
        if dest is not None:
            dest[0] = self.mechanisms[int(slot)]
        return 0


def _probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    inventory: _Inventory,
    index: int,
) -> Any:
    path = tmp_path / "offline.so"
    path.touch()
    module = loader.P11Module(path, inventory)  # type: ignore[arg-type]
    monkeypatch.setattr(loader, "load_module", lambda *a, **k: module)
    # Only the scripted Python inventory can be reached.
    monkeypatch.setattr(compliance_cmd, "_run_isolated", lambda fn, *a, **k: fn(*a, **k))
    return PlainCliRunner().invoke(
        app, ["compliance-report", "-m", str(path), "--slot", str(index)]
    )


def test_ec_keygen_numeric_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _probe(tmp_path, monkeypatch, _Inventory(CKM_EC_KEY_PAIR_GEN), 1)
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["mechanisms"]["EC_KEY_PAIR_GEN"] == "SUPPORTED"
    assert report["aggregate"]["mechanisms_supported"] == 1


def test_a_distinct_ec_id_does_not_imply_the_base_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _probe(tmp_path, monkeypatch, _Inventory(CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS), 1)
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["mechanisms"]["EC_KEY_PAIR_GEN"] == "NOT_SUPPORTED"


def test_negative_ordinal_never_probes_another_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inventory = _Inventory(CKM_AES_CBC)
    result = _probe(tmp_path, monkeypatch, inventory, -1)
    assert len(inventory.queried) == 0
    if result.exit_code == 0:
        assert set(json.loads(result.stdout)["mechanisms"].values()) == {"ERROR"}
    else:
        assert result.exit_code in {2, 3}


@pytest.mark.parametrize(("index", "slot", "name"), [(0, 7, "SHA256"), (1, 191, "AES_CBC")])
def test_valid_ordinals_choose_one_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, index: int, slot: int, name: str
) -> None:
    inventory = _Inventory(CKM_AES_CBC)
    result = _probe(tmp_path, monkeypatch, inventory, index)
    assert result.exit_code == 0, result.output
    assert set(inventory.queried) == {slot}
    report = json.loads(result.stdout)
    assert report["mechanisms"][name] == "SUPPORTED"
    assert report["aggregate"]["mechanisms_supported"] == 1
