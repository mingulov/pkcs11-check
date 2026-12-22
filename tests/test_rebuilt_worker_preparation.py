"""Recording-only checks for preparation of separate hypothetical resources."""

import json
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from pkcs11_check.core import preflight
from pkcs11_check.core.pkcs11_uri import parse_pkcs11_uri
from pkcs11_check.core.target_runtime import private_target_request, seal_target
from pkcs11_check.core.target_selection import (
    SlotObservation,
    TargetSelector,
    TokenInventory,
    resolve_target,
)
from pkcs11_check.core.worker_config import bind_worker_environments, parse_worker_config
from pkcs11_check.core.worker_preparation import prepare_local_workers
from tests.test_rebuilt_native_target import InertTarget

_CFG = """
[[worker]]
id = "A"
slot = 0
env = { FIXTURE_CONFIG = "one" }
pin_env = "PIN_ONE"

[[worker]]
id = "B"
uri = "pkcs11:slot-id=0"
env = { FIXTURE_CONFIG = "two" }
pin_env = "PIN_TWO"
"""


@pytest.mark.parametrize("aliases", [False, True])
def test_preparation_does_not_conflate_raw_zero_or_export_credentials(
    tmp_path: Path, aliases
) -> None:
    library = tmp_path / "inert"
    library.write_bytes(b"not a provider")
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    env = {"PIN_ONE": "fake-secret-A", "PIN_TWO": "fake-secret-B", "FIXTURE_CONFIG": "ambient"}
    workers = bind_worker_environments(parse_worker_config(_CFG), baseline=env, source_env=env)
    calls = []

    def recording(
        module, *, interface, output_path, target_request, provider_environment, **kwargs
    ):
        assert "P11TEST_PIN" not in provider_environment and "PIN_ONE" not in provider_environment
        assert provider_environment["PYTHONDONTWRITEBYTECODE"] == "1"
        assert provider_environment["PYTHONSAFEPATH"] == "1"
        endpoint = provider_environment["FIXTURE_CONFIG"]
        observed = resolve_target(
            target_request.selector, TokenInventory((SlotObservation(0, token=endpoint),))
        )
        output_path.write_bytes(b"synthetic")
        calls.append((endpoint, kwargs["alias_key"]))
        return preflight.CapabilityManifest(
            "ok",
            str(module),
            interface,
            "2.40",
            0,
            1,
            [],
            selected_slot_id=0,
            target_proof=seal_target(target_request, observed),
            local_alias_hint=sha256((endpoint if not aliases else "same").encode()).hexdigest(),
            local_target_cleanup_rv=0,
        )

    if aliases:
        with pytest.raises(ValueError, match="same target"):
            prepare_local_workers(library, "auto", workers, root, timeout=1, preflight=recording)
    else:
        made = prepare_local_workers(library, "auto", workers, root, timeout=1, preflight=recording)
        assert [x.binding[1].raw_id for x in made] == [0, 0]
        assert [x.environment(include_credentials=True)["P11TEST_PIN"] for x in made] == [
            "fake-secret-A",
            "fake-secret-B",
        ]
        assert "fake-secret" not in repr(made)
    assert [row[0] for row in calls] == ["one", "two"] and calls[0][1] == calls[1][1]


@pytest.mark.parametrize(
    ("owns", "ckr", "calls", "status"),
    [(True, 0, 1, "ok"), (True, 5, 1, "error"), (False, 0, 0, "error")],
)
def test_probe_finalizes_only_itself_and_preserves_known_numeric_cleanup(
    tmp_path: Path, monkeypatch, owns: bool, ckr: int, calls: int, status: str
) -> None:
    raw = InertTarget()
    raw.available_function_names = Mock(return_value=[])
    raw.C_Finalize = Mock(return_value=ckr)
    slot = SimpleNamespace(slot_id=0, get_mechanisms=Mock(return_value=[]))
    provider = SimpleNamespace(
        raw=raw,
        interface_version="2.40",
        owns_initialization=owns,
        get_slots=Mock(return_value=[slot]),
    )
    monkeypatch.setattr(preflight, "load_module", Mock(return_value=provider))
    selector = TargetSelector(uri=parse_pkcs11_uri("pkcs11:slot-id=0"))
    manifest = preflight.probe_capabilities(
        tmp_path / "inert.so",
        "auto",
        0,
        target_request=private_target_request(selector),
        alias_key=b"a" * 32,
    )
    assert raw.C_Finalize.call_args_list == ([((None,), {})] if calls else [])
    assert manifest.status == status
    assert manifest.local_target_cleanup_rv == (ckr if calls else None)
    if status == "ok":
        assert manifest.local_alias_hint is not None and manifest.selected_slot_id == 0
        assert manifest.local_token_model == "M" and manifest.local_token_firmware == (0, 3)
        assert raw.calls == 2
        path = tmp_path / "private.json"
        preflight.save_manifest(path, manifest)
        raw_json = path.read_text(encoding="utf-8")
        assert "0010" not in raw_json and "Lab One" not in raw_json and "pkcs11:" not in raw_json
        assert preflight.load_manifest(path) == manifest


def test_legacy_manifest_shape_has_no_private_new_fields(tmp_path: Path) -> None:
    target = tmp_path / "old.json"
    manifest = preflight.CapabilityManifest("ok", "inert", "auto", "2.40", 0, 1, [])
    preflight.save_manifest(target, manifest)
    obj = json.loads(target.read_bytes())
    assert {
        "target_proof",
        "local_alias_hint",
        "local_target_cleanup_rv",
        "local_token_model",
        "local_token_firmware",
    }.isdisjoint(obj)
    assert preflight.load_manifest(target) == manifest


def test_common_capabilities_require_observed_flags_not_their_default_values() -> None:
    from dataclasses import replace

    from pkcs11_check.core.worker_preparation import verify_worker_capabilities

    baseline = preflight.CapabilityManifest(
        "ok",
        "inert-a",
        "auto",
        "2.40",
        0,
        1,
        ["CKM_SHA256"],
        mechanism_info={"CKM_SHA256": {"flags": 0, "min_key_size": 0, "max_key_size": 0}},
    )
    equivalent = replace(baseline, module_path="inert-b")
    verified = verify_worker_capabilities((baseline, equivalent))
    assert verified.observed_flags and verified.observed_flags[0][1] == 0
    unknown = replace(
        baseline, mechanism_info={"CKM_SHA256": {"min_key_size": 0, "max_key_size": 0}}
    )
    with pytest.raises(ValueError, match="Worker 2 capability"):
        verify_worker_capabilities((baseline, unknown))
    with pytest.raises(ValueError, match="plan"):
        verify_worker_capabilities((unknown,), expected=verified)
    with pytest.raises(ValueError, match="not confirmed"):
        verify_worker_capabilities((replace(baseline, status="error"),))


def test_common_capabilities_refuse_bad_unregistered_metadata_and_global_errors() -> None:
    from dataclasses import replace

    from pkcs11_check.core.worker_preparation import verify_worker_capabilities

    baseline = preflight.CapabilityManifest(
        "ok",
        "inert-a",
        "auto",
        "2.40",
        0,
        1,
        ["CKM_UNREGISTERED_SAMPLE"],
        mechanism_info={"CKM_UNREGISTERED_SAMPLE": {"flags": 0}},
    )
    verified = verify_worker_capabilities((baseline,))
    for failed in (
        replace(
            baseline,
            mechanism_info={"CKM_UNREGISTERED_SAMPLE": {"error": "synthetic unavailable"}},
        ),
        replace(baseline, error="synthetic discovery diagnostic"),
        replace(baseline, mechanism_info=[]),  # type: ignore[arg-type]
    ):
        with pytest.raises(ValueError, match="Worker 2 capability observation was not confirmed"):
            verify_worker_capabilities((baseline, failed), expected=verified)
