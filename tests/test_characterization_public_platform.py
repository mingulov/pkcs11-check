"""Synthetic-only controls for public, read-only platform observations."""

from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization.fields import FIELD_PROPERTY, valid_fields
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_FUNCTION_NOT_SUPPORTED, CKR_OK, CKR_SESSION_COUNT
from pkcs11_check.testcases.characterization import _field_reads
from pkcs11_check.testcases.characterization import probe_public_platform as p


class Properties:
    def __init__(self):
        self.items = []

    def __call__(self, key, value):
        if key == FIELD_PROPERTY:
            assert valid_fields(value), value
        else:
            assert valid_observation(value), value
            self.items.append((key, value))


def test_library_version_records_public_fields_without_identifiers():
    props = Properties()

    def get_info(pointer):
        i = pointer._obj
        i.cryptokiVersion.major, i.cryptokiVersion.minor = 2, 40
        i.libraryVersion.major, i.libraryVersion.minor = 1, 7
        return int(CKR_OK)

    p.test_library_version(SimpleNamespace(raw=SimpleNamespace(C_GetInfo=get_info)), props)
    name, v = props.items[0]
    assert name == "pkcs11_characterization_v2"
    assert v["operation"] == "C_GetInfo" and v["ckr"] == 0
    assert v["context"]["cryptoki_major"] == 2 and v["context"]["cryptoki_minor"] == 40
    assert set(v["context"]).isdisjoint({"manufacturer", "description", "serial", "label"})


def test_slot_info_refusal_is_collected(monkeypatch):
    props = Properties()

    def refused(*args):
        return CKR_FUNCTION_NOT_SUPPORTED

    monkeypatch.setattr(_field_reads, "slot_positions", lambda raw: [17])
    p.test_slot_metadata(
        SimpleNamespace(
            raw=SimpleNamespace(C_GetSlotInfo=refused), check_selected_slot=lambda *a: None
        ),
        SimpleNamespace(slot=0),
        props,
    )
    assert props.items[0][1]["behavior"] == "refused"
    assert props.items[0][1]["ckr"] == int(CKR_FUNCTION_NOT_SUPPORTED)


def test_token_counts_are_exact_and_do_not_leak_identifiers(monkeypatch):
    props = Properties()

    def token_info(slot, pointer):
        i = pointer._obj
        i.flags = 1024
        i.ulMaxSessionCount = 0
        i.ulSessionCount = 3
        i.ulMaxRwSessionCount = 5
        i.ulRwSessionCount = 1
        return int(CKR_OK)

    monkeypatch.setattr(_field_reads, "slot_positions", lambda raw: [17])
    p.test_token_metadata(
        SimpleNamespace(
            raw=SimpleNamespace(C_GetTokenInfo=token_info), check_selected_slot=lambda *a: None
        ),
        SimpleNamespace(slot=0),
        props,
    )
    v = props.items[0][1]
    assert v["context"]["max_session_count"] == 0
    assert v["context"]["session_count"] == 3
    assert v["context"]["max_rw_session_count"] == 5
    assert set(v["context"]).isdisjoint({"serial", "label", "manufacturer", "slot_id"})


def test_session_limit_is_observed_rejection_not_pytest_failure(monkeypatch):
    props = Properties()

    def reject(*args):
        raise CkrAssertionError("synthetic", CKR_SESSION_COUNT, "C_OpenSession")

    monkeypatch.setattr(p, "open_session", reject)
    p.test_second_public_session(SimpleNamespace(raw=object(), slot_id=17, sh=5), props)
    assert props.items[0][1]["behavior"] == "rejected"
    assert props.items[0][1]["ckr"] == int(CKR_SESSION_COUNT)


def test_successful_session_is_closed_and_handle_not_emitted(monkeypatch):
    props = Properties()
    closed = []
    monkeypatch.setattr(p, "open_session", lambda *args: 456)
    monkeypatch.setattr(p, "close_session_quietly", lambda raw, h: closed.append(h) or int(CKR_OK))
    p.test_second_public_session(SimpleNamespace(raw=object(), slot_id=17, sh=5), props)
    assert closed == [456]
    assert [v["operation"] for _, v in props.items] == ["C_OpenSession", "C_CloseSession"]
    assert "456" not in repr(props.items)


def test_uncertain_or_failed_close_is_measurement_failure(monkeypatch):
    monkeypatch.setattr(p, "open_session", lambda *args: 456)
    monkeypatch.setattr(p, "close_session_quietly", lambda *args: None)
    with pytest.raises(RuntimeError, match="close"):
        p.test_second_public_session(SimpleNamespace(raw=object(), slot_id=17, sh=5), Properties())


def test_session_closed_if_property_recording_fails(monkeypatch):
    closed = []
    monkeypatch.setattr(p, "open_session", lambda *args: 456)
    monkeypatch.setattr(p, "close_session_quietly", lambda raw, h: closed.append(h) or int(CKR_OK))

    def fail(*args):
        raise ValueError("record failure")

    with pytest.raises(ValueError, match="record failure"):
        p.test_second_public_session(SimpleNamespace(raw=object(), slot_id=17, sh=5), fail)
    assert closed == [456]


def test_function_status_records_exact_return_code():
    props = Properties()
    raw = SimpleNamespace(
        available_function_names=lambda: {"C_GetFunctionStatus"}, C_GetFunctionStatus=lambda h: 0x51
    )
    p.test_function_status(SimpleNamespace(raw=raw, sh=77), props)
    v = props.items[0][1]
    assert v["operation"] == "C_GetFunctionStatus"
    assert v["ckr"] == 0x51 and v["behavior"] == "rejected"
    assert "77" not in repr(v)


def test_missing_function_pointer_does_not_invent_refusal():
    claims = []
    raw = SimpleNamespace(available_function_names=lambda: set())
    with pytest.raises(pytest.skip.Exception):
        p.test_function_status(SimpleNamespace(raw=raw, sh=77), lambda k, v: claims.append((k, v)))
    [(key, value)] = claims
    assert key == "pkcs11_admission_v2"
    assert value["prerequisite"] == "C_GetFunctionStatus"
    assert value["operation_attempted"] is False


def test_platform_receipts_survive_native_hook_and_reporter(tmp_path):
    import os
    import subprocess
    import sys

    from pkcs11_check.core.characterization.native_profile import profile_report

    child = r"""
import sys
from pathlib import Path
from types import SimpleNamespace
import pytest
from pkcs11_check import plugin
from pkcs11_check.testcases.characterization import _field_reads
from pkcs11_check.testcases.characterization import probe_public_platform as p

scenario, log, ini = sys.argv[1:]
@pytest.fixture
def p11_public_raw_session(monkeypatch):
    def info(ptr):
        ptr._obj.cryptokiVersion.major = 2
        ptr._obj.cryptokiVersion.minor = 40
        ptr._obj.libraryVersion.major = 1
        ptr._obj.libraryVersion.minor = 7
        return 0
    raw = SimpleNamespace(
        C_GetInfo=info, call_log={}, call_log_ok={},
        available_function_names=set, C_Finalize=lambda _: 0,
    )
    if scenario == 'closefail':
        monkeypatch.setattr(p, 'open_session', lambda *args: 456)
        monkeypatch.setattr(p, 'close_session_quietly', lambda *args: None)
    return SimpleNamespace(raw=raw, slot_id=17, sh=5)
plugin.p11_public_raw_session = p11_public_raw_session
plugin.p11_module = p11_public_raw_session
suffix = '::test_library_version' if scenario == 'version' else '::test_second_public_session'
node = str(Path(p.__file__)) + suffix
raise SystemExit(pytest.main([
    '-q', '-c', ini, '--rootdir', str(Path(p.__file__).parents[4]),
    '--confcutdir', str(Path(p.__file__).parent), '-p', 'no:cacheprovider',
    '-p', 'pytest_timeout', '-p', 'pkcs11_check.plugin', '-p', 'pytest_reportlog.plugin',
    '--p11-module', str(Path(ini).parent/'never-created.so'), '--report-log', log, node,
]))
"""
    ini = tmp_path / "pytest.ini"
    ini.write_text("[pytest]\n", encoding="utf-8")
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("P11TEST_", "PKCS11_CHECK_", "PYTEST_"))
    }
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    for scenario, expected_rc, expected_collection, operation in (
        ("version", 0, "passed", "C_GetInfo"),
        ("closefail", 1, "failed", "C_OpenSession"),
    ):
        report = tmp_path / (scenario + ".jsonl")
        proc = subprocess.run(
            [sys.executable, "-B", "-c", child, scenario, str(report), str(ini)],
            env=env,
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=30,
        )
        assert proc.returncode == expected_rc, (proc.stdout, proc.stderr)
        profile = profile_report(report)
        assert len(profile["attempts"]) == 1
        attempt = profile["attempts"][0]
        assert attempt["collection"] == expected_collection
        assert [x["operation"] for x in attempt["observations"]] == [operation]
        assert report.read_bytes().count(b"pkcs11_characterization_v2") >= 1
