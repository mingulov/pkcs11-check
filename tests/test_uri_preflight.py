"""The preflight child resolves a URI once, to the slot position every later step uses."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import preflight
from pkcs11_check.core.preflight import (
    TARGET_REQUEST_ENV,
    CapabilityManifest,
    probe_capabilities,
    run_preflight_subprocess,
    save_manifest,
)
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_DEVICE_ERROR
from tests._token_double import TokenDouble, token

URI = "pkcs11:token=Lab%20A;serial=000731"


class _Slot:
    def __init__(self, slot_id: int, mechanism_rv: int = 0) -> None:
        self.slot_id = slot_id
        self.mechanism_rv = mechanism_rv

    def get_mechanisms(self) -> list[str]:
        if self.mechanism_rv:
            raise CkrAssertionError("C_GetMechanismList failed", self.mechanism_rv)
        return []


class _Module:
    interface_version = "2.40"
    owns_initialization = False

    def __init__(self, mechanism_rv: int = 0) -> None:
        self.raw = TokenDouble({42: token("Lab B", "000730"), 7: token("Lab A", "000731")})
        self.raw.available_function_names = lambda: []  # type: ignore[attr-defined]
        self.slots = [_Slot(42), _Slot(7, mechanism_rv)]

    def get_slots(self, token_present: bool = False) -> list[_Slot]:
        return self.slots


def _probe(monkeypatch: pytest.MonkeyPatch, module: _Module, uri: str | None) -> CapabilityManifest:
    monkeypatch.setattr(preflight, "load_module", lambda *_a, **_k: module)
    return probe_capabilities(Path("/nonexistent/module"), "auto", 0, target_uri=uri)


def test_a_uri_resolves_to_the_slot_position(monkeypatch: pytest.MonkeyPatch) -> None:
    manifest = _probe(monkeypatch, _Module(), URI)
    assert manifest.status == "ok", manifest.error
    assert (manifest.slot_index, manifest.selected_slot_id) == (1, 7)
    assert manifest.target_identity


@pytest.mark.parametrize(
    "uri", ["pkcs11:token=Absent", "pkcs11:manufacturer=Fixture", "pkcs11:slot-id=999"]
)
def test_an_unresolved_uri_never_falls_back_to_a_slot(
    monkeypatch: pytest.MonkeyPatch, uri: str
) -> None:
    manifest = _probe(monkeypatch, _Module(), uri)
    assert manifest.status == "error"
    assert manifest.target_identity is None and manifest.selected_slot_id is None
    # Profile discovery on a blocked selection would otherwise read slot position 0.
    assert manifest.profile_discovery_blocked is False
    assert "Absent" not in str(manifest.error)


def test_a_provider_refusal_on_the_selected_token_stays_as_with_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    by_uri = _probe(monkeypatch, _Module(int(CKR_DEVICE_ERROR)), URI)
    monkeypatch.setattr(preflight, "load_module", lambda *_a, **_k: _Module(int(CKR_DEVICE_ERROR)))
    by_slot = probe_capabilities(Path("/nonexistent/module"), "auto", 1)
    assert by_uri.profile_discovery_blocked is True
    assert {**asdict(by_uri), "target_identity": None} == asdict(by_slot)


def test_a_manifest_without_a_uri_is_written_as_before(tmp_path: Path) -> None:
    manifest = CapabilityManifest("ok", "m", "auto", "2.40", 0, 1, [])
    save_manifest(tmp_path / "manifest.json", manifest)
    assert "target_identity" not in json.loads(
        (tmp_path / "manifest.json").read_text(encoding="utf-8")
    )


def _run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, **kwargs: Any
) -> tuple[dict[str, str], CapabilityManifest, str]:
    seen: dict[str, str] = {}
    output = tmp_path / "manifest.json"

    class _Process:
        pid = None

        def __init__(self, _cmd: list[str], env: dict[str, str]) -> None:
            seen.update(env)
            identity = "0" * 64 if TARGET_REQUEST_ENV in env else None
            save_manifest(
                output,
                CapabilityManifest("ok", "m", "auto", "2.40", 1, 2, [], target_identity=identity),
            )

        def wait(self, timeout: float | None = None) -> int:
            return 0

    monkeypatch.setattr(preflight.subprocess, "Popen", _Process)
    manifest = run_preflight_subprocess(
        Path("m"), interface="auto", slot=0, timeout=5, output_path=output, **kwargs
    )
    return seen, manifest, output.read_text(encoding="utf-8")


def test_the_request_and_the_binding_travel_only_when_asked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(TARGET_REQUEST_ENV, "pkcs11:token=stale")
    monkeypatch.delenv(TARGET_BINDING_ENV, raising=False)
    env, manifest, _ = _run(monkeypatch, tmp_path)
    assert TARGET_REQUEST_ENV not in env and TARGET_BINDING_ENV not in env

    env, manifest, _ = _run(monkeypatch, tmp_path, target_binding="bound")
    assert env[TARGET_BINDING_ENV] == "bound" and TARGET_REQUEST_ENV not in env


def test_the_selection_request_ignores_an_inherited_binding_and_keeps_no_identity_on_disk(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(TARGET_BINDING_ENV, "stale")
    env, manifest, stored = _run(monkeypatch, tmp_path, target_uri=URI)
    assert env[TARGET_REQUEST_ENV] == URI and TARGET_BINDING_ENV not in env
    assert manifest.target_identity == "0" * 64
    assert "target_identity" not in stored and "0" * 64 not in stored


def test_the_child_entry_point_reads_the_request(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(preflight, "load_module", lambda *_a, **_k: _Module())
    monkeypatch.setenv(TARGET_REQUEST_ENV, URI)
    output = tmp_path / "manifest.json"
    monkeypatch.setattr(
        preflight.sys, "argv", ["preflight", "--module", "m", "--output", str(output)]
    )
    preflight.main()
    assert json.loads(output.read_text(encoding="utf-8"))["slot_index"] == 1
