"""Explicit disposable profiling guard; no provider code is loaded."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from pkcs11_check.raw.types_std import CKR_KEY_INDIGESTIBLE, CKR_OK


def test_receipt_is_not_an_ambient_pytest_option(tmp_path: Path) -> None:
    from pkcs11_check.core.characterization.disposable_admission import (
        AdmissionError,
        create_disposable_receipt,
        verify_disposable_receipt,
    )

    module = tmp_path / "inert-module"
    module.write_bytes(b"synthetic file not a provider")
    receipt = tmp_path / "receipt.json"
    create_disposable_receipt(receipt, module=module, slot=0, interface="2.40")
    proof = verify_disposable_receipt(receipt, module=module, slot=0, interface="2.40")
    proof.check_unchanged()
    if os.name == "posix":
        assert receipt.stat().st_mode & 0o077 == 0
    with pytest.raises(AdmissionError, match="does not match"):
        verify_disposable_receipt(receipt, module=module, slot=1, interface="2.40")
    module.write_bytes(b"synthetic replacement bytes")
    with pytest.raises(AdmissionError, match="changed"):
        proof.check_unchanged()
    with pytest.raises(AdmissionError, match="does not match"):
        verify_disposable_receipt(receipt, module=module, slot=0, interface="2.40")


def test_only_reviewed_profile_paths_are_allowed(tmp_path: Path) -> None:
    from pkcs11_check.core.characterization.disposable_admission import (
        AdmissionError,
        verify_profile_targets,
    )
    from pkcs11_check.core.test_selection import get_testcases_root

    root = get_testcases_root()
    safe = root / "characterization_disposable" / "probe_aes.py"
    verify_profile_targets([f"{safe}::test_aes_public_known_answer"])
    with pytest.raises(AdmissionError, match="dedicated"):
        verify_profile_targets([str(root / "test_mech_sign.py")])
    with pytest.raises(AdmissionError, match="dedicated"):
        verify_profile_targets([str(tmp_path / "probe_aes.py")])
    with pytest.raises(AdmissionError, match="explicit"):
        verify_profile_targets([])


def test_public_object_guard_refuses_token_templates_and_borrowed_handles() -> None:
    import ctypes
    from typing import Any, cast

    from pkcs11_check.core.characterization.disposable_admission import AdmissionError
    from pkcs11_check.raw.api import RawPKCS11
    from pkcs11_check.raw.pack import attr_bool, template
    from pkcs11_check.raw.types_std import CK_OBJECT_HANDLE, CKA_PRIVATE, CKA_TOKEN
    from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

    calls: list[str] = []

    class Inert:
        def C_CreateObject(self, *args: Any) -> int:  # noqa: N802
            calls.append("create")
            args[-1]._obj.value = 7
            return CKR_OK

        def C_DestroyObject(self, *args: Any) -> int:  # noqa: N802
            calls.append("destroy")
            return CKR_OK

    raw = SessionObjectGuard(cast(RawPKCS11, Inert()), session=41, slot=3)
    output = CK_OBJECT_HANDLE(0)
    unsafe = template(attr_bool(CKA_TOKEN, True), attr_bool(CKA_PRIVATE, False))
    with pytest.raises(AdmissionError, match="CKA_TOKEN.*false"):
        raw.C_CreateObject(41, unsafe.ptr, unsafe.count, ctypes.byref(output))
    with pytest.raises(AdmissionError, match="not allowed"):
        raw.C_Login(41, 0, None, 0)
    with pytest.raises(AdmissionError, match="not owned"):
        raw.C_DestroyObject(41, 90)
    assert calls == []
    safe = template(attr_bool(CKA_TOKEN, False), attr_bool(CKA_PRIVATE, False))
    assert raw.C_CreateObject(41, safe.ptr, safe.count, ctypes.byref(output)) == CKR_OK
    assert raw.C_DestroyObject(41, output.value) == CKR_OK
    assert calls == ["create", "destroy"]


def _native_child(tmp_path: Path, mode: str, *, addopts: str = ""):
    import json
    import subprocess
    import sys

    from pkcs11_check.core.characterization.disposable_admission import create_disposable_receipt
    from pkcs11_check.core.test_selection import get_testcases_root

    module = tmp_path / "inert-module"
    module.write_bytes(b"not a provider")
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    receipt, log, attempts = (
        tmp_path / name for name in ("receipt.json", "report.jsonl", "calls.json")
    )
    create_disposable_receipt(receipt, module=module, slot=0, interface="2.40")
    env = dict(os.environ, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", PYTHONDONTWRITEBYTECODE="1")
    env["PYTEST_ADDOPTS"] = addopts.format(receipt=receipt)
    env["P11TEST_PIN"] = env["P11TEST_SO_PIN"] = ""
    source = Path(__file__).with_name("profile_disposable_native_child.py")
    root = get_testcases_root() / "characterization_disposable"
    child = subprocess.run(
        [
            sys.executable,
            "-B",
            str(source),
            *map(str, (root, module, receipt, log, attempts)),
            mode,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    events = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    native = json.loads(attempts.read_text()) if attempts.exists() else {}
    return child, events, native.get("totals", {}), native.get("cases", {})


def test_all_existing_disposable_nodes_reach_native_fake_calls(tmp_path: Path) -> None:
    child, events, counts, traces = _native_child(tmp_path, "all")
    assert child.returncode == 0, (child.stdout, child.stderr)
    calls = [e for e in events if e.get("$report_type") == "TestReport" and e.get("when") == "call"]
    assert len({case["nodeid"] for case in calls}) == len(calls) == 88
    assert all(case["outcome"] == "passed" for case in calls)
    observations = [
        obs
        for case in calls
        for k, obs in case["user_properties"]
        if k == "pkcs11_characterization_v2"
    ]
    assert len(observations) == 88
    assert {item["operation"] for item in observations} >= {
        "C_Encrypt",
        "C_Decrypt",
        "C_Sign",
        "C_Verify",
        "C_WrapKey",
        "C_UnwrapKey",
        "C_DeriveKey",
        "C_GenerateKey",
    }
    assert any(o["oracle"] and o["oracle"]["comparison"] == "mismatch" for o in observations)
    assert any(o["behavior"] == "refused" for o in observations)
    assert counts["C_OpenSession"] == counts["C_GetSessionInfo"] == counts["C_CloseSession"] == 88
    assert counts["C_DestroyObject"] == sum(
        counts[n]
        for n in (
            "C_CreateObject",
            "C_UnwrapKey",
            "C_DeriveKey",
            "C_GenerateKey",
        )
    )
    assert counts.keys().isdisjoint({"C_Login", "C_Logout", "C_CloseAllSessions", "C_InitToken"})
    assert counts["C_Finalize"] == 1
    workflow = {
        "test_aes_wrap_external_rfc3394_answer": "C_WrapKey",
        "test_aes_unwrap_external_rfc3394_and_use_nonextractable_result": "C_UnwrapKey",
        "test_sha256_derive_full_width_and_use_nonextractable_result": "C_DeriveKey",
        "test_sp800_108_counter_derive_and_use_nonextractable_aes128": "C_DeriveKey",
        "test_ecdh_p256_null_kdf_derive_and_use_nonextractable_result": "C_DeriveKey",
        "test_aes_session_keygen_and_readback_public_attributes": "C_GenerateKey",
    }
    assert set(traces) == {case["nodeid"] for case in calls}
    for node, operations in traces.items():
        file, name = node.split("::", 1)
        probe = Path(file).stem
        if probe == "probe_aes":
            terminal = "C_Decrypt" if "[decrypt-" in name else "C_Encrypt"
        elif probe == "probe_key_workflows":
            terminal = workflow[name.split("[", 1)[0]]
        else:
            terminal = {
                "probe_cts": "C_Encrypt",
                "probe_mac": "C_Sign",
                "probe_sign": "C_Sign",
                "probe_verify": "C_Verify",
            }[probe]
        assert operations.count("C_OpenSession") == operations.count("C_GetSessionInfo") == 1
        assert operations.count("C_CloseSession") == 1 and operations[-1] == "C_CloseSession"
        assert (
            operations.index("C_GetSessionInfo")
            < operations.index(terminal)
            < operations.index("C_DestroyObject")
        )
        assert operations.count(terminal) >= (2 if probe == "probe_cts" else 1)


def test_direct_default_hold_and_ambient_reject_never_load_standin(tmp_path: Path) -> None:
    default = tmp_path / "default"
    default.mkdir()
    child, events, counts, traces = _native_child(default, "hold")
    assert child.returncode == 0, (child.stdout, child.stderr)
    assert not counts and traces and not any(traces.values())
    assert not any(e.get("when") == "call" for e in events)
    assert sum(e.get("when") == "setup" and e.get("outcome") == "skipped" for e in events) == 88
    ambient = tmp_path / "ambient"
    ambient.mkdir()
    child, events, counts, traces = _native_child(
        ambient,
        "hold",
        addopts="--p11-profile-disposable-receipt {receipt}",
    )
    assert child.returncode == 4, (child.stdout, child.stderr)
    assert "explicit native receipt" in child.stderr
    assert not counts and not traces and not any(e.get("when") == "call" for e in events)


@pytest.mark.parametrize("mode", ("logged-in", "close-failed"))
def test_fixture_incomplete_is_not_a_normal_completion(tmp_path: Path, mode: str) -> None:
    child, events, counts, traces = _native_child(tmp_path, mode)
    assert child.returncode == 1, (child.stdout, child.stderr)
    expected = "setup" if mode == "logged-in" else "teardown"
    assert any(e.get("when") == expected and e.get("outcome") == "failed" for e in events)
    assert counts["C_OpenSession"] == counts["C_CloseSession"] == 1
    assert "C_Login" not in counts and "C_Logout" not in counts
    assert len(traces) == 1 and next(iter(traces.values()))[-1] == "C_CloseSession"
    if mode == "logged-in":
        assert "C_CreateObject" not in counts


def test_unadvertised_is_a_call_skip_not_disposable_support(tmp_path: Path) -> None:
    child, events, counts, traces = _native_child(tmp_path, "unadvertised")
    assert child.returncode == 0, (child.stdout, child.stderr)
    (call,) = [row for row in events if row.get("when") == "call"]
    assert call["outcome"] == "skipped"
    assert all(prop[0] != "pkcs11_characterization_v2" for prop in call["user_properties"])
    assert "C_CreateObject" not in counts and "C_Encrypt" not in counts
    assert len(traces) == 1 and next(iter(traces.values()))[-1] == "C_CloseSession"


@pytest.mark.parametrize(
    ("mode", "comparison", "stage", "ckr", "behavior"),
    (
        ("digest-match", "match", "C_DigestFinal", CKR_OK, "returned"),
        ("digest-mismatch", "mismatch", "C_DigestFinal", CKR_OK, "returned"),
        ("digest-indigestible", "not_applicable", "C_DigestKey", CKR_KEY_INDIGESTIBLE, "rejected"),
    ),
)
def test_digest_key_workflow_observes_order_and_independent_oracle(
    tmp_path: Path, mode: str, comparison: str, stage: str, ckr: int, behavior: str
) -> None:
    child, events, counters, traces = _native_child(tmp_path, mode)
    assert child.returncode == 0, (child.stdout, child.stderr)
    calls = [line for line in events if line.get("when") == "call"]
    assert len(calls) == 2 and all(call["outcome"] == "passed" for call in calls)
    cases = {}
    for call in calls:
        (obs,) = [v for k, v in call["user_properties"] if k == "pkcs11_characterization_v2"]
        assert obs["operation"] == "C_DigestKey" and obs["mechanism"] == "CKM_SHA256"
        assert type(obs["ckr"]) is int and obs["ckr"] == ckr
        assert obs["behavior"] == behavior
        assert (
            obs["context"]["returned_stage"] == stage and obs["oracle"]["comparison"] == comparison
        )
        cases[obs["parameters"]["input_form"]] = (obs, traces[call["nodeid"]])
    assert set(cases) == {"key-only", "prefix-key-suffix"}
    first, single = cases["key-only"]
    second, mixed = cases["prefix-key-suffix"]
    assert first["oracle"]["id"] != second["oracle"]["id"]
    assert "C_DigestUpdate" not in single
    calls = [name for name in mixed if name.startswith("C_Digest")]
    tail = [] if mode == "digest-indigestible" else ["C_DigestUpdate", "C_DigestFinal"]
    assert calls == ["C_DigestInit", "C_DigestUpdate", "C_DigestKey", *tail]
    assert counters["C_CreateObject"] == counters["C_DestroyObject"] == 2
    assert "C_GetAttributeValue" not in counters and "C_Login" not in counters
