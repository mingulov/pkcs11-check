"""A local counter error must not be attributed to an advertised mechanism (S68)."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from pkcs11_check.core import preflight
from pkcs11_check.core.call_counters import CounterPersistenceError

MECHANISMS = ("CKM_AES_ECB", "CKM_RSA_PKCS", "CKM_SHA256")


def _run(tmp_path: Path, failure: str, position: int = 1) -> preflight.CapabilityManifest:
    def failure_at(name: str) -> None:
        if name == failure:
            raise CounterPersistenceError("local counter unavailable")

    def get_info(mechanism: str) -> SimpleNamespace:
        if mechanism == MECHANISMS[position]:
            failure_at("info")
            if failure == "provider":
                raise RuntimeError("mechanism information unavailable")
        return SimpleNamespace(flags=1, min_key_length=16, max_key_length=32)

    def get_mechanisms() -> list[str]:
        failure_at("list")
        return list(MECHANISMS)

    def get_slots(*, token_present: bool) -> list[SimpleNamespace]:
        failure_at("slots")
        assert token_present
        return [SimpleNamespace(get_mechanism_info=get_info, get_mechanisms=get_mechanisms)]

    def finish() -> bool:
        failure_at("flush")
        return True

    module = SimpleNamespace(
        interface_version="3.2",
        owns_initialization=False,
        get_slots=get_slots,
        raw=SimpleNamespace(available_function_names=lambda: ["C_GetMechanismInfo"]),
    )
    result = tmp_path / "manifest.json"
    argv = ["preflight", "--module", "inert", "--output", str(result)]
    with (
        patch.object(preflight, "load_module", return_value=module),
        patch.object(preflight, "flush_counters", side_effect=finish),
        patch.object(sys, "argv", argv),
    ):
        preflight.main()
    return preflight.load_manifest(result)


@pytest.mark.parametrize("position", [0, 1, 2], ids=["first", "middle", "last"])
def test_accounting_error_inside_metadata_loop_is_a_harness_error(
    tmp_path: Path, position: int
) -> None:
    manifest = _run(tmp_path, "info", position)
    assert (manifest.status, manifest.reason) == ("error", "counter_persistence"), (
        "counter error attributed to mechanism"
    )
    assert "counter" in (manifest.error or "").lower()


@pytest.mark.parametrize("where", ["slots", "list", "flush"])
def test_accounting_error_at_other_census_stages(tmp_path: Path, where: str) -> None:
    manifest = _run(tmp_path, where)
    assert (manifest.status, manifest.reason) == ("error", "counter_persistence")


def test_ordinary_metadata_refusal_preserves_siblings(tmp_path: Path) -> None:
    manifest = _run(tmp_path, "provider")
    assert manifest.status == "ok" and manifest.reason is None
    assert manifest.mechanisms == sorted(MECHANISMS)
    assert "information unavailable" in manifest.mechanism_info[MECHANISMS[1]]["error"]
    assert [manifest.mechanism_info[m]["flags"] for m in MECHANISMS[::2]] == [1, 1]


def test_healthy_metadata_still_available(tmp_path: Path) -> None:
    manifest = _run(tmp_path, "none")
    assert manifest.status == "ok" and manifest.reason is None
    assert [manifest.mechanism_info[m]["flags"] for m in MECHANISMS] == [1, 1, 1]
