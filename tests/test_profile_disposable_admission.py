"""Explicit disposable profiling guard; no provider code is loaded."""

from __future__ import annotations

import os
import subprocess
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import CKR_KEY_INDIGESTIBLE, CKR_OK

# The inert "all" and "hold" subprocess modes intentionally cover the same
# fixed six-file fixture, not the entire native Profile catalogue.
_NATIVE_FIXTURE_FILES = {
    "probe_aes": 24,
    "probe_cts": 15,  # 3 encryption classifiers and 12 distinct decrypt inputs
    "probe_key_workflows": 8,
    "probe_mac": 8,
    "probe_sign": 21,
    "probe_verify": 47,
}
_NATIVE_FIXTURE_COUNT = sum(_NATIVE_FIXTURE_FILES.values())


def _fixture_counts(nodes) -> Counter[str]:
    return Counter(Path(node.split("::", 1)[0]).stem for node in nodes)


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
    from typing import cast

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


def _native_child(
    tmp_path: Path, mode: str, *, addopts: str = ""
) -> tuple[
    subprocess.CompletedProcess[str], list[dict[str, Any]], dict[str, int], dict[str, list[str]]
]:
    import json
    import sys

    from pkcs11_check.core.characterization.disposable_admission import create_disposable_receipt
    from pkcs11_check.core.test_selection import get_testcases_root

    module = tmp_path / "inert-module"
    module.write_bytes(b"not a provider")
    (tmp_path / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    receipt, log, attempts = (
        tmp_path / name for name in ("receipt.json", "report.jsonl", "calls.json")
    )
    interface = "3.0" if mode.startswith(("aead-", "message-", "hotp-")) else "2.40"
    if mode.startswith(("message-pq-", "verify-signature-")):
        interface = "3.2"
    create_disposable_receipt(receipt, module=module, slot=0, interface=interface)
    env = dict(
        os.environ,
        PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONIOENCODING="utf-8",
    )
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
        encoding="utf-8",
        check=False,
        timeout=30,
    )
    events = (
        [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        if log.exists()
        else []
    )
    native = json.loads(attempts.read_text(encoding="utf-8")) if attempts.exists() else {}
    # The reader and the requirements of an application count a result only if it is known how it
    # was checked.
    unknown = {
        value["oracle"]["id"]
        for event in events
        for name, value in event.get("user_properties", ())
        if name == "pkcs11_characterization_v2"
        and value["oracle"]
        and value["oracle"]["comparison"] == "match"
        and "check_method" not in value["parameters"]
    }
    assert unknown == set()
    return child, events, native.get("totals", {}), native.get("cases", {})


def test_all_existing_disposable_nodes_reach_native_fake_calls(tmp_path: Path) -> None:
    child, events, counts, traces = _native_child(tmp_path, "all")
    assert child.returncode == 0, (child.stdout, child.stderr)
    calls = [e for e in events if e.get("$report_type") == "TestReport" and e.get("when") == "call"]
    nodes = {case["nodeid"] for case in calls}
    assert len(nodes) == len(calls) == _NATIVE_FIXTURE_COUNT
    assert _fixture_counts(nodes) == _NATIVE_FIXTURE_FILES
    assert all(case["outcome"] == "passed" for case in calls)
    observations = [
        obs
        for case in calls
        for k, obs in case["user_properties"]
        if k == "pkcs11_characterization_v2"
    ]
    assert all(
        sum(k == "pkcs11_characterization_v2" for k, _ in case["user_properties"]) == 1
        for case in calls
    )
    assert len(observations) == _NATIVE_FIXTURE_COUNT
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
    assert (
        counts["C_OpenSession"]
        == counts["C_GetSessionInfo"]
        == counts["C_CloseSession"]
        == _NATIVE_FIXTURE_COUNT
    )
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
    assert set(traces) == nodes
    for node, operations in traces.items():
        file, name = node.split("::", 1)
        probe = Path(file).stem
        if probe == "probe_aes":
            terminal = "C_Decrypt" if "[decrypt-" in name else "C_Encrypt"
        elif probe == "probe_cts":
            classifier = name.startswith("test_aes_cts_variant[")
            assert classifier or name.startswith("test_aes_cts_decrypt_known_answer[")
            terminal = "C_Encrypt" if classifier else "C_Decrypt"
        elif probe == "probe_key_workflows":
            terminal = workflow[name.split("[", 1)[0]]
        else:
            terminal = {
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
        if probe == "probe_cts":
            assert operations.count(terminal) == (2 if classifier else 1)
        else:
            assert operations.count(terminal) >= 1


def test_direct_default_hold_and_ambient_reject_never_load_standin(tmp_path: Path) -> None:
    default = tmp_path / "default"
    default.mkdir()
    child, events, counts, traces = _native_child(default, "hold")
    assert child.returncode == 0, (child.stdout, child.stderr)
    assert not counts and traces and not any(traces.values())
    assert not any(e.get("when") == "call" for e in events)
    held = [
        e["nodeid"] for e in events if e.get("when") == "setup" and e.get("outcome") == "skipped"
    ]
    assert len(held) == _NATIVE_FIXTURE_COUNT
    assert set(held) == traces.keys() and _fixture_counts(held) == _NATIVE_FIXTURE_FILES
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


@pytest.mark.parametrize("mode", ("other-slot", "close-failed"))
def test_fixture_incomplete_is_not_a_normal_completion(tmp_path: Path, mode: str) -> None:
    child, events, counts, traces = _native_child(tmp_path, mode)
    assert child.returncode == 1, (child.stdout, child.stderr)
    expected = "setup" if mode == "other-slot" else "teardown"
    assert any(e.get("when") == expected and e.get("outcome") == "failed" for e in events)
    assert counts["C_OpenSession"] == counts["C_CloseSession"] == 1
    assert "C_Login" not in counts and "C_Logout" not in counts
    assert len(traces) == 1 and next(iter(traces.values()))[-1] == "C_CloseSession"
    if mode == "other-slot":
        assert "C_CreateObject" not in counts


@pytest.mark.skipif(os.name == "nt", reason="QEMU user emulation runs on Linux")
def test_a_module_under_emulation_is_admitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """fstat of QEMU user emulation gives whole seconds, and stat of the path nanoseconds."""
    from pkcs11_check.core.characterization import disposable_admission as admission

    module = tmp_path / "module.so"
    module.write_bytes(b"module")
    os.utime(module, ns=(1_700_000_000_123_456_789, 1_700_000_000_123_456_789))
    fstat = os.fstat

    def whole_seconds(fd: int) -> SimpleNamespace:
        info = fstat(fd)
        fields = {name: getattr(info, name) for name in ("st_mode", "st_dev", "st_ino", "st_size")}
        return SimpleNamespace(
            **fields,
            st_mtime_ns=info.st_mtime_ns // 10**9 * 10**9,
            st_ctime_ns=info.st_ctime_ns // 10**9 * 10**9,
        )

    with monkeypatch.context() as patch:
        patch.setattr(admission.os, "fstat", whole_seconds)
        path, _, stamp = admission._module_identity(module)
        found = admission.DisposableAdmission(path, 0, "auto", stamp)
        found.check_unchanged()
    os.utime(module, ns=(1_700_000_000_123_456_790, 1_700_000_000_123_456_790))
    with pytest.raises(admission.AdmissionError, match="changed after admission"):
        found.check_unchanged()


def test_a_module_that_claims_a_login_is_measured(tmp_path: Path) -> None:
    child, events, counts, _ = _native_child(tmp_path, "logged-in")
    assert child.returncode == 0, (child.stdout, child.stderr)
    assert any(e.get("when") == "call" and e.get("outcome") == "passed" for e in events)
    assert counts["C_CreateObject"] and "C_Login" not in counts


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


def test_aes_gcm_profile_crosses_operation_shapes_in_native_call(tmp_path: Path) -> None:
    from pkcs11_check.core.characterization.observation import valid_observation

    child, events, counts, traces = _native_child(tmp_path, "aead-match")
    assert child.returncode == 0, (child.stdout, child.stderr)
    calls = [event for event in events if event.get("when") == "call"]
    assert len(calls) == 8
    for call in calls:
        assert call["outcome"] == "passed"
        (obs,) = [
            value for key, value in call["user_properties"] if key == "pkcs11_characterization_v2"
        ]
        assert valid_observation(obs)
        assert obs["ckr"] == 0 and obs["oracle"]["comparison"] == "match"
        trace = traces[call["nodeid"]]
        assert trace.index(obs["context"]["returned_stage"]) < trace.index("C_DestroyObject")
        assert trace[-1] == "C_CloseSession"
    assert counts["C_CreateObject"] == counts["C_DestroyObject"] == 8
    assert counts["C_EncryptUpdate"] == counts["C_DecryptUpdate"] == 4
    assert counts["C_EncryptMessage"] == counts["C_DecryptMessage"] == 2
    assert counts.keys().isdisjoint({"C_Login", "C_Logout", "C_InitToken"})


@pytest.mark.parametrize(
    ("mode", "outcome", "behavior", "ckr", "comparison", "stage"),
    [
        ("aead-mismatch", "passed", "returned", 0, "mismatch", "C_MessageEncryptFinal"),
        ("aead-refused", "passed", "refused", 0x54, "not_applicable", "C_EncryptMessage"),
        ("aead-rejected", "passed", "rejected", 0x71, "not_applicable", "C_EncryptMessage"),
        ("aead-missing", "skipped", None, None, None, None),
        ("aead-unknown", "failed", None, None, None, None),
    ],
)
def test_aes_gcm_message_profile_exposes_native_measurement_semantics(
    tmp_path: Path,
    mode: str,
    outcome: str,
    behavior: str | None,
    ckr: int | None,
    comparison: str | None,
    stage: str | None,
) -> None:
    child, events, counts, _ = _native_child(tmp_path, mode)
    assert child.returncode == int(outcome == "failed"), (child.stdout, child.stderr)
    (call,) = [event for event in events if event.get("when") == "call"]
    assert call["outcome"] == outcome and "wasxfail" not in call
    props = [value for key, value in call["user_properties"] if key == "pkcs11_characterization_v2"]
    if behavior is None:
        assert not props
    else:
        (obs,) = props
        assert obs["operation"] == "C_EncryptMessage"
        assert obs["behavior"] == behavior and type(obs["ckr"]) is int and obs["ckr"] == ckr
        assert obs["oracle"]["comparison"] == comparison
        assert obs["context"]["returned_stage"] == stage
    assert counts["C_OpenSession"] == counts["C_CloseSession"] == 1
    if mode == "aead-unknown":
        [error] = [v for k, v in call["user_properties"] if k == "pkcs11_profile_error_v1"]
        assert error["ckr"] == 0x30 and error["stage"] == "C_EncryptMessage"
    if mode == "aead-missing":
        [reason] = [v for k, v in call["user_properties"] if k == "pkcs11_admission_v2"]
        assert reason["reason"] == "function_entry_point_unavailable"
        assert reason["prerequisite"] == "C_EncryptMessage"
        assert "C_CreateObject" not in counts
        assert "C_EncryptMessage" not in counts
    else:
        assert counts["C_CreateObject"] == counts["C_DestroyObject"] == 1


@pytest.mark.parametrize(
    ("mode", "ckr", "behavior"),
    [
        ("import-refused", 0x1B, "refused"),
        ("import-rejected", 0xD1, "rejected"),
        ("import-inconclusive", 0x30, None),
    ],
)
def test_import_prerequisite_keeps_measured_import_but_does_not_pass_planned_crypto(
    tmp_path: Path, mode: str, ckr: int, behavior: str | None
) -> None:
    child, events, counts, _ = _native_child(tmp_path, mode)
    assert child.returncode == int(behavior is None), (child.stdout, child.stderr)
    (call,) = [event for event in events if event.get("when") == "call"]
    assert call["outcome"] == ("failed" if behavior is None else "skipped")
    assert "wasxfail" not in call
    assert counts["C_CreateObject"] == counts["C_OpenSession"] == counts["C_CloseSession"] == 1
    assert counts.keys().isdisjoint({"C_DestroyObject", "C_SignInit", "C_Sign", "C_Login"})
    props = [value for key, value in call["user_properties"] if key == "pkcs11_characterization_v2"]
    if behavior is None:
        assert not props
        [error] = [v for k, v in call["user_properties"] if k == "pkcs11_profile_error_v1"]
        assert error["ckr"] == 0x30 and error["stage"] == "C_CreateObject"
        assert error["operation"] == "C_CreateObject" and error["mechanism_id"] is None
        return
    (obs,) = props
    assert obs["operation"] == obs["context"]["returned_stage"] == "C_CreateObject"
    assert obs["mechanism"] is None and obs["oracle"] is None
    assert obs["ckr"] == ckr and obs["behavior"] == behavior
    assert obs["context"]["call_shape"] == "single" and "advertised" not in obs["context"]
    assert obs["parameters"] == {
        "key_bits": 160,
        "key_usage": "sign",
        "key_encoding": "generic-secret",
    }


def test_shake_profile_derives_and_checks_nonextractable_aes_effect(tmp_path: Path) -> None:
    from pkcs11_check.core.characterization.observation import valid_observation

    child, events, counts, traces = _native_child(tmp_path, "xof-match")
    assert child.returncode == 0, (child.stdout, child.stderr)
    calls = [row for row in events if row.get("when") == "call"]
    assert len(calls) == 4 and all(row["outcome"] == "passed" for row in calls)
    tested = set()
    for call in calls:
        (obs,) = [
            value for key, value in call["user_properties"] if key == "pkcs11_characterization_v2"
        ]
        assert valid_observation(obs)
        assert obs["operation"] == "C_DeriveKey" and obs["oracle"]["comparison"] == "match"
        assert obs["context"]["returned_stage"] == "C_Encrypt"
        assert obs["parameters"]["check_method"] == "independent_implementation"
        tested.add((obs["mechanism"], obs["parameters"]["target_key_bits"]))
        trace = traces[call["nodeid"]]
        assert (
            trace.index("C_DeriveKey") < trace.index("C_Encrypt") < trace.index("C_DestroyObject")
        )
    assert tested == {
        (f"CKM_SHAKE_{bits}_KEY_DERIVATION", key_bits)
        for bits in (128, 256)
        for key_bits in (128, 256)
    }
    assert counts["C_DestroyObject"] == 8 and counts["C_CloseSession"] == 4
    assert "C_GetAttributeValue" not in counts
    assert not any(name.startswith("C_DigestXof") for name in counts)


@pytest.mark.parametrize(
    ("mode", "phase", "behavior", "ckr", "comparison", "stage"),
    [
        ("xof-mismatch", "passed", "returned", 0, "mismatch", "C_Encrypt"),
        ("xof-derive-refusal", "passed", "refused", 0x54, "not_applicable", "C_DeriveKey"),
        ("xof-effect-refusal", "passed", "refused", 0x54, "not_applicable", "C_Encrypt"),
    ],
)
def test_shake_profile_distinguishes_derive_from_effect(
    tmp_path: Path, mode: str, phase: str, behavior: str, ckr: int, comparison: str, stage: str
) -> None:
    child, events, counts, _ = _native_child(tmp_path, mode)
    assert child.returncode == int(phase == "failed"), (child.stdout, child.stderr)
    (call,) = [event for event in events if event.get("when") == "call"]
    assert call["outcome"] == phase
    (obs,) = [
        value for key, value in call["user_properties"] if key == "pkcs11_characterization_v2"
    ]
    assert obs["operation"] == "C_DeriveKey"
    assert obs["ckr"] == ckr and obs["behavior"] == behavior
    assert obs["oracle"]["comparison"] == comparison and obs["context"]["returned_stage"] == stage
    assert counts["C_CloseSession"] == counts["C_DeriveKey"] == 1
    if mode == "xof-derive-refusal":
        assert "C_Encrypt" not in counts and counts["C_DestroyObject"] == 1
    else:
        assert counts["C_Encrypt"] == 1 and counts["C_DestroyObject"] == 2


def test_ec_keypair_profile_checks_returned_public_key_and_effect(tmp_path: Path) -> None:
    from pkcs11_check.core.characterization.observation import valid_observation

    child, events, counts, traces = _native_child(tmp_path, "keypair-match")
    assert child.returncode == 0, (child.stdout, child.stderr)
    calls = [row for row in events if row.get("when") == "call"]
    assert len(calls) == 2 and all(row["outcome"] == "passed" for row in calls)
    curves = set()
    for call in calls:
        (obs,) = [
            value for key, value in call["user_properties"] if key == "pkcs11_characterization_v2"
        ]
        assert valid_observation(obs)
        assert obs["operation"] == "C_GenerateKeyPair" and obs["oracle"]["comparison"] == "match"
        assert obs["context"]["returned_stage"] == "C_Sign"
        curves.add(obs["parameters"]["curve"])
        trace = traces[call["nodeid"]]
        assert (
            trace.index("C_GenerateKeyPair")
            < trace.index("C_GetAttributeValue")
            < trace.index("C_Sign")
            < trace.index("C_DestroyObject")
        )
    assert curves == {"P-256", "P-384"}
    assert counts["C_DestroyObject"] == 4 and counts["C_CloseSession"] == 2
    assert counts.keys().isdisjoint({"C_CreateObject", "C_Login", "C_Logout"})


@pytest.mark.parametrize(
    ("mode", "behavior", "ckr", "comparison", "stage"),
    [
        ("keypair-mismatch", "returned", 0, "mismatch", "C_Sign"),
        ("keypair-refused", "rejected", 0x140, "not_applicable", "C_GenerateKeyPair"),
    ],
)
def test_ec_keypair_profile_reports_wrong_effect_and_curve_refusal(
    tmp_path: Path, mode: str, behavior: str, ckr: int, comparison: str, stage: str
) -> None:
    child, events, counts, _ = _native_child(tmp_path, mode)
    assert child.returncode == 0, (child.stdout, child.stderr)
    (call,) = [event for event in events if event.get("when") == "call"]
    assert call["outcome"] == "passed"
    (obs,) = [
        value for key, value in call["user_properties"] if key == "pkcs11_characterization_v2"
    ]
    assert obs["operation"] == "C_GenerateKeyPair"
    assert obs["ckr"] == ckr and obs["behavior"] == behavior
    assert obs["oracle"]["comparison"] == comparison and obs["context"]["returned_stage"] == stage
    assert counts["C_CloseSession"] == counts["C_GenerateKeyPair"] == 1
    if mode == "keypair-refused":
        assert counts.keys().isdisjoint({"C_GetAttributeValue", "C_Sign", "C_DestroyObject"})
    else:
        assert counts["C_DestroyObject"] == 2 and counts["C_Sign"] == 1


def test_disposable_guard_admits_only_its_generated_public_ec_point() -> None:
    from typing import cast

    from pkcs11_check.core.characterization.disposable_admission import AdmissionError
    from pkcs11_check.raw.api import RawPKCS11
    from pkcs11_check.raw.pack import attr_bytes, template
    from pkcs11_check.raw.recipes import gen_ec_keypair
    from pkcs11_check.raw.types_std import CKA_EC_POINT, CKA_PRIVATE, CKA_TOKEN, CKA_VALUE
    from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

    called: list[int] = []

    class Inert:
        def C_GenerateKeyPair(self, *args: Any) -> int:  # noqa: N802
            args[-2]._obj.value, args[-1]._obj.value = 21, 22
            return CKR_OK

        def C_GetAttributeValue(self, session: int, handle: int, *args: Any) -> int:  # noqa: N802
            assert session == 41
            called.append(handle)
            return CKR_OK

    guard = SessionObjectGuard(cast(RawPKCS11, Inert()), session=41, slot=3)
    public_template = {CKA_TOKEN: False, CKA_PRIVATE: False}
    pub, priv = gen_ec_keypair(
        cast(RawPKCS11, guard),
        41,
        bytes.fromhex("06082a8648ce3d030107"),
        public_attrs=public_template,
        private_attrs=public_template,
    )
    point = template(attr_bytes(CKA_EC_POINT, b""))
    value = template(attr_bytes(CKA_VALUE, b""))
    assert guard.C_GetAttributeValue(41, pub, point.ptr, point.count) == CKR_OK
    with pytest.raises(AdmissionError, match="reviewed public key metadata"):
        guard.C_GetAttributeValue(41, priv, point.ptr, point.count)
    with pytest.raises(AdmissionError, match="reviewed public key metadata"):
        guard.C_GetAttributeValue(41, pub, value.ptr, value.count)
    with pytest.raises(AdmissionError, match="not owned"):
        guard.C_GetAttributeValue(41, 99, point.ptr, point.count)
    assert called == [pub]


def test_extended_cipher_profiles_execute_all_pinned_positive_cases(tmp_path: Path) -> None:
    from collections import Counter

    from pkcs11_check.core.characterization.observation import valid_observation

    child, events, counts, traces = _native_child(tmp_path, "cipher-match")
    assert child.returncode == 0, (child.stdout, child.stderr)
    calls = [event for event in events if event.get("when") == "call"]
    assert len(calls) == 26 and all(case["outcome"] == "passed" for case in calls)
    exact: Counter[tuple[str, str]] = Counter()
    for call in calls:
        (obs,) = [
            value for key, value in call["user_properties"] if key == "pkcs11_characterization_v2"
        ]
        assert valid_observation(obs)
        assert obs["ckr"] == 0 and obs["oracle"]["comparison"] == "match"
        exact[obs["mechanism"], obs["operation"]] += 1
        trace = traces[call["nodeid"]]
        assert trace.index(obs["operation"]) < trace.index("C_DestroyObject")
    assert exact == {
        (mechanism, end): quantity
        for mechanism, quantity in {
            "CKM_AES_CBC_PAD": 3,
            "CKM_AES_CTR": 3,
            "CKM_AES_CCM": 6,
            "CKM_CHACHA20_POLY1305": 1,
        }.items()
        for end in ("C_Encrypt", "C_Decrypt")
    }
    assert counts["C_DestroyObject"] == counts["C_CreateObject"] == counts["C_CloseSession"] == 26


def test_aes_keygen_records_partial_evidence_if_metadata_was_not_delivered(tmp_path: Path) -> None:
    from pkcs11_check.core.characterization.observation import valid_observation

    child, events, counts, _ = _native_child(tmp_path, "keygen-attribute-undelivered")
    assert child.returncode == 1, (child.stdout, child.stderr)
    (case,) = [row for row in events if row.get("when") == "call"]
    assert case["outcome"] == "failed"
    (obs,) = [
        value for key, value in case["user_properties"] if key == "pkcs11_characterization_v2"
    ]
    assert valid_observation(obs)
    assert obs["operation"] == obs["context"]["returned_stage"] == "C_GenerateKey"
    assert obs["ckr"] == 0 and obs["context"]["completed_steps"] == 1
    assert obs["oracle"]["comparison"] == "not_applicable"
    assert counts["C_GenerateKey"] == counts["C_DestroyObject"] == counts["C_CloseSession"] == 1


@pytest.mark.parametrize(
    "mode,operation,stage,rv,completed",
    [
        ("keypair-init-refusal", "C_GenerateKeyPair", "C_SignInit", 0x54, 2),
        ("keypair-sign-refusal", "C_GenerateKeyPair", "C_Sign", 0x54, 2),
        ("keypair-sign-unknown", "C_GenerateKeyPair", "C_Sign", 0x80000022, 2),
        ("keypair-read-device", "C_GenerateKeyPair", "C_GetAttributeValue", 0x30, 1),
        ("keygen-read-device", "C_GenerateKey", "C_GetAttributeValue", 0x30, 1),
        ("xof-effect-refusal", "C_DeriveKey", "C_Encrypt", 0x54, 1),
        ("xof-effect-device", "C_DeriveKey", "C_Encrypt", 0x30, 1),
    ],
)
def test_secondary_stage_binds_partial_result_and_actual_rv(
    tmp_path, capsys, mode, operation, stage, rv, completed
):
    import json

    from pkcs11_check.report.profile import main

    child, events, counts, _ = _native_child(tmp_path, mode)
    failed = rv != 0x54
    assert child.returncode == int(failed), (child.stdout, child.stderr)
    assert counts["C_DestroyObject"] == (1 if mode.startswith("keygen-") else 2)
    assert counts[stage] == 1
    args = ["--report", str(tmp_path / "report.jsonl")]
    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    [attempt] = data["profiles"]["profile"]["attempts"]
    assert attempt["collection"] == ("failed" if failed else "passed")
    [result] = attempt["observations"]
    assert result["operation"] == operation and result["context"]["completed_steps"] == completed
    assert result["oracle"]["comparison"] == "not_applicable"
    if failed:
        diagnostic = attempt["measurement_error"]
        assert diagnostic["stage"] == stage and diagnostic["ckr"] == rv
        assert result["ckr"] == 0 and result["context"]["returned_stage"] == operation
    else:
        assert result["ckr"] == rv and result["behavior"] == "refused"
        assert result["context"]["returned_stage"] == stage
    for extra in ([], ["--summary"]):
        assert main([*args, *extra]) == 0
        text = capsys.readouterr().out
        assert stage in text and ckr_name(rv) in text
