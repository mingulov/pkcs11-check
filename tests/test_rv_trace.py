"""Meta-tests for the per-test CK_RV trace (PKCS11_CHECK_RV_TRACE / --p11-rv-trace).

These drive the *real* ``RawPKCS11._call`` choke point with stub ``_funcs`` so
they assert the exact trace the harness would attach to ``report.jsonl``'s
``user_properties``. See docs/rv-trace-design.md.
"""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from collections import Counter, defaultdict
from ctypes import byref
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CK_MECHANISM,
    CK_ULONG,
    CKF_END_OF_MESSAGE,
    CKM_AES_CBC,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA256,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
)


# The exact attribute set ``_call`` touches.  Building via ``object.__new__``
# bypasses ``__init__`` (which requires a real loaded module) so the test can
# exercise the genuine choke point with lambda stubs.
def _stub_raw(funcs: dict[str, Any]) -> RawPKCS11:
    raw = object.__new__(RawPKCS11)
    raw._funcs = dict(funcs)
    raw._lib = None
    raw._call_log = defaultdict(int)
    raw._call_log_ok = defaultdict(int)
    raw._used_mechanisms = set()
    raw._mechanism_counts = Counter()
    raw._rv_trace = None
    raw._rv_trace_total = 0
    return raw


def _mech(mech_id: int) -> Any:
    m = CK_MECHANISM()
    m.mechanism = mech_id
    return byref(m)


def _len_ptr() -> Any:
    return byref(CK_ULONG(0))


def test_rv_trace_captures_exact_sequence() -> None:
    # Non-output, mixed-mechanism functions so the entries are the pure core
    # schema (no in_len/out_len enrichment — those have dedicated tests below).
    raw = _stub_raw(
        {
            "C_EncryptInit": lambda *a: 0,
            "C_Logout": lambda *a: 0,
            "C_GetSessionInfo": lambda *a: 0x12345678,
        }
    )
    raw.enable_rv_trace()

    raw.C_EncryptInit(7, _mech(CKM_AES_CBC), 3)
    raw.C_Logout(7)
    raw.C_GetSessionInfo(7, None)

    assert raw.rv_trace == [
        {"i": 0, "fn": "C_EncryptInit", "mech": int(CKM_AES_CBC), "rv": 0, "rv_name": "CKR_OK"},
        {"i": 1, "fn": "C_Logout", "mech": None, "rv": 0, "rv_name": "CKR_OK"},
        {
            "i": 2,
            "fn": "C_GetSessionInfo",
            "mech": None,
            "rv": 0x12345678,
            "rv_name": "0x12345678",
        },
    ]
    assert raw.rv_trace_dropped == 0


def test_rv_trace_disabled_records_nothing() -> None:
    raw = _stub_raw({"C_Sign": lambda *a: 0})
    # tracing never enabled -> no buffer, nothing recorded
    raw.C_Sign(7, b"x", 1, None, _len_ptr())
    assert raw.rv_trace == []
    assert raw.rv_trace_dropped == 0


def test_rv_trace_never_leaks_secret_material() -> None:
    raw = _stub_raw(
        {
            "C_Login": lambda *a: 0,
            "C_GenerateKey": lambda *a: 0,
            "C_EncryptInit": lambda *a: 0,
            "C_Encrypt": lambda *a: 0,
        }
    )
    raw.enable_rv_trace()

    pin = b"S3CR3T-PIN-9999"
    key_material = b"K3Y-BYTES-AAAA"
    plaintext = b"PLAINTEXT-BBBB"

    raw.C_Login(7, 1, pin, len(pin))
    raw.C_GenerateKey(7, _mech(CKM_AES_CBC), key_material, len(key_material), _len_ptr())
    raw.C_EncryptInit(7, _mech(CKM_AES_CBC), 5)
    raw.C_Encrypt(7, plaintext, len(plaintext), None, _len_ptr())

    blob = json.dumps(raw.rv_trace)
    for secret in (pin, key_material, plaintext):
        assert secret.decode() not in blob

    whitelist = {"i", "fn", "mech", "rv", "rv_name", "in_len", "out_form", "out_cap", "out_len"}
    for entry in raw.rv_trace:
        assert set(entry) <= whitelist, entry
    # C_Login is recorded by name+rv only, never its PIN argument.
    assert any(e["fn"] == "C_Login" for e in raw.rv_trace)


def test_single_rv_change_is_localized() -> None:
    def build(sign_rv: int) -> list[dict[str, Any]]:
        raw = _stub_raw({"C_EncryptInit": lambda *a: 0, "C_Sign": lambda *a: sign_rv})
        raw.enable_rv_trace()
        raw.C_EncryptInit(7, _mech(CKM_AES_CBC), 3)
        raw.C_Sign(7, b"x", 1, None, _len_ptr())
        return raw.rv_trace

    baseline = build(int(CKR_OK))
    changed = build(int(CKR_SIGNATURE_INVALID))

    diffs = [(a, b) for a, b in zip(baseline, changed, strict=True) if a != b]
    assert len(diffs) == 1
    before, after = diffs[0]
    # The change is pinpointed to exactly (i, fn, mech) == (1, C_Sign, None).
    assert (before["i"], before["fn"], before["mech"]) == (1, "C_Sign", None)
    assert (after["i"], after["fn"], after["mech"]) == (1, "C_Sign", None)
    assert before["rv"] != after["rv"]


# --- integration wiring: teardown drain + config resolution ---------------


def _fake_item(raw: RawPKCS11, fixture: str = "p11_raw_session") -> Any:
    return SimpleNamespace(funcargs={fixture: SimpleNamespace(raw=raw)}, user_properties=[])


def test_drain_appends_trace_once_to_user_properties() -> None:
    from pkcs11_check.plugin import _drain_rv_trace

    raw = _stub_raw({"C_GetSessionInfo": lambda *a: 0})  # non-output -> pure core schema
    raw.enable_rv_trace()
    raw.C_GetSessionInfo(7, _len_ptr())

    item = _fake_item(raw)
    _drain_rv_trace(item)

    assert item.user_properties == [
        (
            "pkcs11_rv_trace",
            [{"i": 0, "fn": "C_GetSessionInfo", "mech": None, "rv": 0, "rv_name": "CKR_OK"}],
        )
    ]


def test_drain_is_noop_when_tracing_off() -> None:
    from pkcs11_check.plugin import _drain_rv_trace

    raw = _stub_raw({"C_Sign": lambda *a: 0})  # never enabled
    raw.C_Sign(7, b"x", 1, None, _len_ptr())

    item = _fake_item(raw)
    _drain_rv_trace(item)

    assert item.user_properties == []


def test_drain_records_dropped_in_compact_mode() -> None:
    from pkcs11_check.plugin import _drain_rv_trace

    raw = _stub_raw({"C_Sign": lambda *a: 0})
    raw.enable_rv_trace(maxlen=2)
    for _ in range(5):
        raw.C_Sign(7, b"x", 1, None, _len_ptr())

    item = _fake_item(raw)
    _drain_rv_trace(item)

    props = dict(item.user_properties)
    assert [e["i"] for e in props["pkcs11_rv_trace"]] == [3, 4]  # absolute tail indices
    assert props["pkcs11_rv_trace_dropped"] == 3


def test_resolve_compact_implies_enabled() -> None:
    from pkcs11_check.fixtures import _resolve_rv_trace

    assert _resolve_rv_trace(
        opt_trace=False, opt_compact=256, env_trace=None, env_compact=None
    ) == (
        True,
        256,
    )


def test_resolve_option_enables_full_capture() -> None:
    from pkcs11_check.fixtures import _resolve_rv_trace

    assert _resolve_rv_trace(
        opt_trace=True, opt_compact=None, env_trace=None, env_compact=None
    ) == (
        True,
        None,
    )


def test_resolve_env_bridge() -> None:
    from pkcs11_check.fixtures import _resolve_rv_trace

    assert _resolve_rv_trace(
        opt_trace=False, opt_compact=None, env_trace="1", env_compact="512"
    ) == (True, 512)


def test_resolve_off_by_default() -> None:
    from pkcs11_check.fixtures import _resolve_rv_trace

    assert _resolve_rv_trace(
        opt_trace=False, opt_compact=None, env_trace=None, env_compact=None
    ) == (False, None)


def test_resolve_nonsensical_compact_falls_back_to_full() -> None:
    from pkcs11_check.fixtures import _resolve_rv_trace

    # A negative/zero window is a user error -> enabled (they asked for tracing)
    # + full capture (None), never a deque(maxlen) ValueError in fixture setup.
    assert _resolve_rv_trace(opt_trace=False, opt_compact=-5, env_trace=None, env_compact=None) == (
        True,
        None,
    )
    assert _resolve_rv_trace(
        opt_trace=False, opt_compact=None, env_trace=None, env_compact="0"
    ) == (True, None)


def test_real_teardown_hook_drains_trace_for_testcase_item() -> None:
    """The actual pytest_runtest_teardown hook attaches the trace (gate + drain).

    Exercises the real hook: the _is_testcase_item gate, the independent drain,
    and coexistence with the coverage early-return (session=None). Proves the
    plumbing that lands the trace on the teardown report's user_properties.
    """
    from pathlib import Path

    from pkcs11_check import plugin

    raw = _stub_raw({"C_GetSessionInfo": lambda *a: 0})  # non-output -> pure core schema
    raw.enable_rv_trace()
    raw.C_GetSessionInfo(7, _len_ptr())

    item = SimpleNamespace(
        funcargs={"p11_raw_session": SimpleNamespace(raw=raw)},
        user_properties=[],
        path=Path("/repo/src/pkcs11_check/testcases/test_foo.py"),
        session=None,  # coverage drain returns early; rv-trace drain already ran
    )

    plugin.pytest_runtest_teardown(item, None)

    props = dict(item.user_properties)
    assert props["pkcs11_rv_trace"] == [
        {"i": 0, "fn": "C_GetSessionInfo", "mech": None, "rv": 0, "rv_name": "CKR_OK"}
    ]


def test_real_teardown_hook_records_nothing_when_off() -> None:
    """Off ⇒ the hook leaves user_properties empty (byte-identical report.jsonl)."""
    from pathlib import Path

    from pkcs11_check import plugin

    raw = _stub_raw({"C_Sign": lambda *a: 0})  # never enabled
    raw.C_Sign(7, b"x", 1, None, _len_ptr())

    item = SimpleNamespace(
        funcargs={"p11_raw_session": SimpleNamespace(raw=raw)},
        user_properties=[],
        path=Path("/repo/src/pkcs11_check/testcases/test_foo.py"),
        session=None,
    )

    plugin.pytest_runtest_teardown(item, None)

    assert item.user_properties == []


def test_failed_call_report_gets_rv_trace() -> None:
    from pathlib import Path

    from pkcs11_check import plugin

    raw = _stub_raw({"C_GetSessionInfo": lambda *a: int(CKR_FUNCTION_FAILED)})
    raw.enable_rv_trace()
    raw.C_GetSessionInfo(7, _len_ptr())

    item = SimpleNamespace(
        funcargs={"p11_raw_session": SimpleNamespace(raw=raw)},
        user_properties=[],
        path=Path("/repo/src/pkcs11_check/testcases/test_foo.py"),
    )
    report = SimpleNamespace(when="call", outcome="failed", user_properties=[])

    plugin._attach_rv_trace_to_report(item, report)

    assert dict(report.user_properties)["pkcs11_rv_trace"] == [
        {
            "i": 0,
            "fn": "C_GetSessionInfo",
            "mech": None,
            "rv": int(CKR_FUNCTION_FAILED),
            "rv_name": "CKR_FUNCTION_FAILED",
        }
    ]


def test_xfailed_call_report_gets_rv_trace() -> None:
    from pathlib import Path

    from pkcs11_check import plugin

    raw = _stub_raw({"C_GetSessionInfo": lambda *a: int(CKR_FUNCTION_FAILED)})
    raw.enable_rv_trace()
    raw.C_GetSessionInfo(7, _len_ptr())

    item = SimpleNamespace(
        funcargs={"p11_raw_session": SimpleNamespace(raw=raw)},
        user_properties=[],
        path=Path("/repo/src/pkcs11_check/testcases/test_foo.py"),
    )
    report = SimpleNamespace(
        when="call",
        outcome="skipped",
        wasxfail="known provider deviation",
        user_properties=[],
    )

    plugin._attach_rv_trace_to_report(item, report)

    assert dict(report.user_properties)["pkcs11_rv_trace"][0]["rv_name"] == "CKR_FUNCTION_FAILED"


def test_setup_failure_report_gets_p11_module_rv_trace() -> None:
    from pathlib import Path

    from pkcs11_check import plugin

    raw = _stub_raw({"C_GetSlotList": lambda *a: int(CKR_FUNCTION_FAILED)})
    raw.enable_rv_trace()
    raw.C_GetSlotList(True, None, _len_ptr())

    item = SimpleNamespace(
        funcargs={"p11_module": SimpleNamespace(raw=raw)},
        user_properties=[],
        path=Path("/repo/src/pkcs11_check/testcases/test_foo.py"),
    )
    report = SimpleNamespace(when="setup", outcome="failed", user_properties=[])

    plugin._attach_rv_trace_to_report(item, report)

    assert dict(report.user_properties)["pkcs11_rv_trace"][0]["fn"] == "C_GetSlotList"


def test_failed_subprocess_report_gets_stdout_rv_trace_marker() -> None:
    from pathlib import Path

    from pkcs11_check import plugin

    item = SimpleNamespace(
        funcargs={},
        user_properties=[],
        path=Path("/repo/src/pkcs11_check/testcases/test_foo.py"),
    )
    report = SimpleNamespace(
        when="call",
        outcome="failed",
        user_properties=[],
        longrepr={
            "reprcrash": {
                "message": (
                    "Failed: child failed\n"
                    'stdout: P11_RV_TRACE_JSON:[{"i":0,"fn":"C_Sign","mech":null,'
                    '"rv":48,"rv_name":"CKR_DEVICE_ERROR"}]\n'
                    "stderr: traceback"
                )
            }
        },
    )

    plugin._attach_rv_trace_to_report(item, report)

    props = dict(report.user_properties)
    assert props["pkcs11_rv_trace"] == [
        {"i": 0, "fn": "C_Sign", "mech": None, "rv": 48, "rv_name": "CKR_DEVICE_ERROR"}
    ]


def test_xfailed_subprocess_report_gets_recorded_child_rv_trace() -> None:
    from pathlib import Path

    from pkcs11_check import plugin
    from pkcs11_check.core.subprocess_trace import record_subprocess_rv_trace

    item = SimpleNamespace(
        funcargs={},
        user_properties=[],
        path=Path("/repo/src/pkcs11_check/testcases/test_child.py"),
    )
    report = SimpleNamespace(
        when="call",
        outcome="skipped",
        wasxfail="child classified provider behavior",
        user_properties=[],
        longrepr=None,
    )
    record_subprocess_rv_trace(
        'P11_RV_TRACE_JSON:[{"i":0,"fn":"C_Digest","mech":null,"rv":0,"rv_name":"CKR_OK"}]'
    )

    plugin._attach_rv_trace_to_report(item, report)

    assert dict(report.user_properties)["pkcs11_rv_trace"] == [
        {"i": 0, "fn": "C_Digest", "mech": None, "rv": 0, "rv_name": "CKR_OK"}
    ]


def test_xfailed_subprocess_report_prefers_child_trace_over_empty_parent_trace() -> None:
    from pathlib import Path

    from pkcs11_check import plugin
    from pkcs11_check.core.subprocess_trace import record_subprocess_rv_trace

    parent_raw = _stub_raw({})
    parent_raw.enable_rv_trace()
    item = SimpleNamespace(
        funcargs={"p11_module": SimpleNamespace(raw=parent_raw)},
        user_properties=[],
        path=Path("/repo/src/pkcs11_check/testcases/test_child.py"),
    )
    report = SimpleNamespace(
        when="call",
        outcome="skipped",
        wasxfail="child classified provider behavior",
        user_properties=[],
        longrepr=None,
    )
    record_subprocess_rv_trace(
        'P11_RV_TRACE_JSON:[{"i":0,"fn":"C_SignRecover","mech":3,"rv":0,"rv_name":"CKR_OK"}]'
    )

    plugin._attach_rv_trace_to_report(item, report)

    assert dict(report.user_properties)["pkcs11_rv_trace"] == [
        {"i": 0, "fn": "C_SignRecover", "mech": 3, "rv": 0, "rv_name": "CKR_OK"}
    ]


def test_report_marker_replaces_existing_empty_rv_trace() -> None:
    from pathlib import Path

    from pkcs11_check import plugin

    item = SimpleNamespace(
        funcargs={},
        user_properties=[],
        path=Path("/repo/src/pkcs11_check/testcases/test_child.py"),
    )
    report = SimpleNamespace(
        when="call",
        outcome="failed",
        user_properties=[("pkcs11_rv_trace", [])],
        longrepr={
            "reprcrash": {
                "message": (
                    "Failed: child failed\n"
                    'stdout: P11_RV_TRACE_JSON:[{"i":0,"fn":"C_GenerateKey",'
                    '"mech":4224,"rv":48,"rv_name":"CKR_DEVICE_ERROR"}]\n'
                )
            }
        },
    )

    plugin._attach_rv_trace_to_report(item, report)

    assert dict(report.user_properties)["pkcs11_rv_trace"] == [
        {
            "i": 0,
            "fn": "C_GenerateKey",
            "mech": 4224,
            "rv": 48,
            "rv_name": "CKR_DEVICE_ERROR",
        }
    ]


def test_previous_item_not_torn_down_setup_uses_last_failed_teardown_trace() -> None:
    from pathlib import Path

    from pkcs11_check import plugin

    trace = [
        {
            "i": 0,
            "fn": "C_SessionCancel",
            "mech": None,
            "rv": 48,
            "rv_name": "CKR_DEVICE_ERROR",
        }
    ]
    config = SimpleNamespace(stash={})
    item = SimpleNamespace(
        funcargs={},
        user_properties=[],
        path=Path("/repo/src/pkcs11_check/testcases/test_v30_session.py"),
        config=config,
    )
    teardown_report = SimpleNamespace(
        when="teardown",
        outcome="failed",
        user_properties=[("pkcs11_rv_trace", trace)],
        longrepr=None,
    )
    setup_report = SimpleNamespace(
        when="setup",
        outcome="failed",
        user_properties=[],
        longrepr={
            "reprcrash": {"message": "AssertionError: previous item was not torn down properly"}
        },
    )

    plugin._attach_rv_trace_to_report(item, teardown_report)
    plugin._attach_rv_trace_to_report(item, setup_report)

    assert dict(setup_report.user_properties)["pkcs11_rv_trace"] == trace


def test_open_raw_session_arms_trace_before_bootstrap() -> None:
    from pkcs11_check import fixtures
    from pkcs11_check.raw.rv import CkrAssertionError

    raw = _stub_raw({"C_GetSlotList": lambda *a: int(CKR_FUNCTION_FAILED)})
    p11_module = SimpleNamespace(raw=raw)
    p11_config = SimpleNamespace(rv_trace=True, rv_trace_compact=None, slot=None, pin=None)

    with pytest.raises(CkrAssertionError) as err:
        fixtures._open_raw_session(p11_module, p11_config)

    assert err.value.operation == "C_GetSlotList"
    assert err.value.rv == CKR_FUNCTION_FAILED
    assert raw.rv_trace[0]["fn"] == "C_GetSlotList"
    assert raw.rv_trace[0]["rv"] == CKR_FUNCTION_FAILED


def test_report_log_failed_call_record_contains_rv_trace(tmp_path: Path) -> None:
    test_dir = tmp_path / "src" / "pkcs11_check" / "testcases"
    test_dir.mkdir(parents=True)
    test_file = test_dir / "test_trace_failure.py"
    report_log = tmp_path / "report.jsonl"
    test_file.write_text(
        textwrap.dedent(
            """
            from collections import Counter, defaultdict
            from types import SimpleNamespace

            import pytest

            from pkcs11_check.raw.api import RawPKCS11
            from pkcs11_check.raw.types_std import CKR_FUNCTION_FAILED


            def _stub_raw():
                raw = object.__new__(RawPKCS11)
                raw._funcs = {"C_GetSessionInfo": lambda *a: int(CKR_FUNCTION_FAILED)}
                raw._lib = None
                raw._call_log = defaultdict(int)
                raw._call_log_ok = defaultdict(int)
                raw._used_mechanisms = set()
                raw._mechanism_counts = Counter()
                raw._rv_trace = None
                raw._rv_trace_total = 0
                raw.enable_rv_trace()
                return raw


            @pytest.fixture
            def p11_raw_session():
                return SimpleNamespace(raw=_stub_raw())


            def test_failure_has_trace(p11_raw_session):
                p11_raw_session.raw.C_GetSessionInfo(7, None)
                assert False
            """
        ),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "--report-log",
            str(report_log),
            "--p11-module",
            str(tmp_path / "fake-provider.so"),
            str(test_file),
        ],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
        encoding="utf-8",
    )

    assert proc.returncode == 1, proc.stdout
    call_reports = []
    for line in report_log.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if record.get("$report_type") == "TestReport" and record.get("when") == "call":
            call_reports.append(record)
    assert len(call_reports) == 1
    props = dict(call_reports[0]["user_properties"])
    assert props["pkcs11_rv_trace"] == [
        {
            "i": 0,
            "fn": "C_GetSessionInfo",
            "mech": None,
            "rv": int(CKR_FUNCTION_FAILED),
            "rv_name": "CKR_FUNCTION_FAILED",
        }
    ]


# --- Phase 3: out_len / in_len (best-effort, length-only) ------------------


def test_out_len_and_in_len_recorded_for_output_call() -> None:
    raw = _stub_raw({"C_Sign": lambda *a: 0})
    raw.enable_rv_trace()
    raw.C_Sign(7, b"data", 4, None, byref(CK_ULONG(48)))  # in_len=args[2]=4, out_len=48
    e = raw.rv_trace[0]
    assert e["in_len"] == 4
    assert e["out_len"] == 48


def test_out_len_absent_for_non_output_function() -> None:
    raw = _stub_raw({"C_GetSessionInfo": lambda *a: 0})
    raw.enable_rv_trace()
    raw.C_GetSessionInfo(7, byref(CK_ULONG(99)))  # readable ulong last arg, but not output
    e = raw.rv_trace[0]
    assert "out_len" not in e
    assert "in_len" not in e


def test_out_len_absent_for_derive_key_handle() -> None:
    """C_DeriveKey's last arg is a key HANDLE, not a length — never read as out_len."""
    raw = _stub_raw({"C_DeriveKey": lambda *a: 0})
    raw.enable_rv_trace()
    raw.C_DeriveKey(7, _mech(CKM_AES_CBC), 1, 0, byref(CK_ULONG(4242)))
    e = raw.rv_trace[0]
    assert e["mech"] == int(CKM_AES_CBC)  # mechanism still captured
    assert "out_len" not in e  # the 4242 handle must NOT be mislabeled


def test_out_len_only_on_ok_or_buffer_too_small() -> None:
    # hard error -> out_len absent (stale), but in_len (an input) still present
    raw = _stub_raw({"C_Sign": lambda *a: int(CKR_FUNCTION_FAILED)})
    raw.enable_rv_trace()
    raw.C_Sign(7, b"x", 1, None, byref(CK_ULONG(48)))
    e = raw.rv_trace[0]
    assert "out_len" not in e
    assert e["in_len"] == 1

    # CKR_BUFFER_TOO_SMALL sets the required length -> out_len present
    raw2 = _stub_raw({"C_Sign": lambda *a: int(CKR_BUFFER_TOO_SMALL)})
    raw2.enable_rv_trace()
    raw2.C_Sign(7, b"x", 1, None, byref(CK_ULONG(256)))
    assert raw2.rv_trace[0]["out_len"] == 256


@pytest.mark.parametrize(
    ("name", "next_part"),
    [
        ("C_EncryptMessage", False),
        ("C_DecryptMessage", False),
        ("C_EncryptMessageNext", True),
        ("C_DecryptMessageNext", True),
    ],
)
@pytest.mark.parametrize(
    ("rv", "written_length", "expected"),
    [(CKR_OK, 7, 7), (CKR_BUFFER_TOO_SMALL, 29, 29), (CKR_FUNCTION_FAILED, 11, None)],
)
def test_message_cipher_out_len_uses_the_returned_pointer_value(
    name: str, next_part: bool, rv: int, written_length: int, expected: int | None
) -> None:
    capacity = CK_ULONG(16)

    def message(*args: Any) -> int:
        length = args[6 if next_part else 8]._obj
        assert length is capacity and length.value == 16
        if next_part:
            assert args[7] == CKF_END_OF_MESSAGE
        length.value = written_length
        return int(rv)

    raw = _stub_raw({name: message})
    raw.enable_rv_trace()
    data = (b"payload", 7, (CK_BYTE * 16)(), byref(capacity))
    args = (*data, CKF_END_OF_MESSAGE) if next_part else (b"aad", 3, *data)
    assert getattr(raw, name)(7, None, 0, *args) == rv
    (entry,) = raw.rv_trace
    assert entry["fn"] == name and entry["rv"] == rv
    if expected is None:
        assert "out_len" not in entry
    else:
        assert entry["out_len"] == expected


@pytest.mark.parametrize("name", ["C_EncryptMessageBegin", "C_DecryptMessageBegin"])
def test_message_cipher_begin_has_no_output_length(name: str) -> None:
    raw = _stub_raw({name: lambda *_: CKR_OK})
    raw.enable_rv_trace()
    assert getattr(raw, name)(7, None, 0, b"aad", CK_ULONG(3)) == CKR_OK
    (entry,) = raw.rv_trace
    assert "out_len" not in entry


def test_output_len_funcs_covers_two_call_output_callers() -> None:
    """Drift guard: every _two_call_output caller must be in _OUTPUT_LEN_POINTER_ARG."""
    import pathlib
    import re

    import pkcs11_check.raw.recipes as recipes_mod
    from pkcs11_check.raw.api import _OUTPUT_LEN_POINTER_ARG

    src = pathlib.Path(recipes_mod.__file__).read_text(encoding="utf-8")
    direct_callers = set(re.findall(r'_two_call_output\(\s*raw,\s*"(C_\w+)"', src))
    assert direct_callers, "regex found no _two_call_output callers (pattern drift?)"
    # _multipart_output(raw, session, init_fn, update_fn, final_fn, ...): the
    # final_fn (3rd string) is also an output-producing call (C_EncryptFinal, ...).
    multipart_finals = set(
        re.findall(
            r'_multipart_output\(\s*raw,\s*session,\s*"C_\w+",\s*"C_\w+",\s*"(C_\w+)"',
            src,
        )
    )
    assert multipart_finals, "regex found no _multipart_output final_fn (pattern drift?)"
    missing = (direct_callers | multipart_finals) - set(_OUTPUT_LEN_POINTER_ARG)
    assert not missing, f"output-producing recipes missing from _OUTPUT_LEN_POINTER_ARG: {missing}"


# --- Sub-mechanism params (stacked mechanism config, deterministic) ---------


def test_mech_params_recorded_for_stacked_mechanism() -> None:
    from pkcs11_check.raw.pack import PackedMechanism

    raw = _stub_raw({"C_EncryptInit": lambda *a: 0})
    raw.enable_rv_trace()
    ck = CK_MECHANISM()
    ck.mechanism = CKM_RSA_PKCS_OAEP
    pm = PackedMechanism(ck, sub_mechanisms={"hashAlg": int(CKM_SHA256)})

    raw.C_EncryptInit(7, pm.byref(), 5)

    e = raw.rv_trace[0]
    assert e["mech"] == int(CKM_RSA_PKCS_OAEP)
    assert e["mech_params"] == {"hashAlg": int(CKM_SHA256)}


def test_mech_params_absent_for_simple_mechanism() -> None:
    raw = _stub_raw({"C_EncryptInit": lambda *a: 0})
    raw.enable_rv_trace()
    raw.C_EncryptInit(7, _mech(CKM_AES_CBC), 5)  # plain CK_MECHANISM, no sub-params
    assert "mech_params" not in raw.rv_trace[0]


# --- Phase 4: crash-survivable write-ahead journal -------------------------


def test_crash_journal_records_completed_calls(tmp_path: Path) -> None:
    from pkcs11_check.raw import api as rawapi

    jpath = tmp_path / "j.jsonl"
    raw = _stub_raw({"C_EncryptInit": lambda *a: 0, "C_GetSessionInfo": lambda *a: 0})
    raw._journal = rawapi._RvTraceJournal(str(jpath))

    raw.C_EncryptInit(7, _mech(CKM_AES_CBC), 5)
    raw.C_GetSessionInfo(7, None)

    done, incomplete = rawapi.read_crash_journal(jpath)
    assert [d["fn"] for d in done] == ["C_EncryptInit", "C_GetSessionInfo"]
    assert incomplete is None
    assert done[0]["mech"] == int(CKM_AES_CBC)
    assert done[0]["rv"] == 0 and done[0]["rv_name"] == "CKR_OK"


def test_crash_journal_recovers_last_call_before_crash(tmp_path: Path) -> None:
    from pkcs11_check.raw import api as rawapi

    def boom(*_a: Any) -> int:
        raise RuntimeError("segfault stand-in")  # the C_* call never returns

    jpath = tmp_path / "j.jsonl"
    raw = _stub_raw({"C_GetSessionInfo": lambda *a: 0, "C_Sign": boom})
    raw._journal = rawapi._RvTraceJournal(str(jpath))

    raw.C_GetSessionInfo(7, None)
    with pytest.raises(RuntimeError):
        raw.C_Sign(7, b"x", 1, None, _len_ptr())

    done, incomplete = rawapi.read_crash_journal(jpath)
    assert [d["fn"] for d in done] == ["C_GetSessionInfo"]  # only the call that returned
    assert incomplete is not None
    assert incomplete["fn"] == "C_Sign"  # the crashing call, recovered from the WAL


def test_crash_journal_tolerates_torn_final_line(tmp_path: Path) -> None:
    from pkcs11_check.raw import api as rawapi

    jpath = tmp_path / "j.jsonl"
    jpath.write_text(
        '{"ev": "call", "i": 0, "fn": "C_Sign", "mech": null}\n'
        '{"ev": "ret", "i": 0, "rv": 0, "rv_name": "CKR_OK"}\n'
        '{"ev": "call", "i": 1, "fn": "C_Dec',  # torn mid-write by the crash
        encoding="utf-8",
    )
    done, incomplete = rawapi.read_crash_journal(jpath)
    assert [d["fn"] for d in done] == ["C_Sign"]
    assert incomplete is None  # torn line is skipped, not crashed on


# --- Hardening: serialization round-trip + capture edge cases --------------


def test_trace_survives_reportlog_serialization_unchanged() -> None:
    """The rich nested trace is natively JSON-serializable, so reportlog's
    cleanup_unserializable is a no-op (it never str()-mangles our value)."""
    from pytest_reportlog.plugin import cleanup_unserializable

    from pkcs11_check.raw.pack import PackedMechanism

    raw = _stub_raw({"C_EncryptInit": lambda *a: 0, "C_Sign": lambda *a: 0})
    raw.enable_rv_trace()
    ck = CK_MECHANISM()
    ck.mechanism = CKM_RSA_PKCS_OAEP
    pm = PackedMechanism(ck, sub_mechanisms={"hashAlg": int(CKM_SHA256)})
    raw.C_EncryptInit(7, pm.byref(), 5)
    raw.C_Sign(7, b"data", 4, None, byref(CK_ULONG(48)))

    trace = raw.rv_trace
    assert any("mech_params" in e for e in trace)  # exercises every rich field
    assert any("in_len" in e and "out_len" in e for e in trace)

    payload = {"nodeid": "x", "user_properties": [["pkcs11_rv_trace", trace]]}
    assert cleanup_unserializable(payload) == payload  # nothing was str()-coerced
    assert json.loads(json.dumps(payload)) == payload  # round-trips faithfully


def test_mech_null_when_mechanism_arg_malformed() -> None:
    raw = _stub_raw({"C_EncryptInit": lambda *a: 0})
    raw.enable_rv_trace()
    raw.C_EncryptInit(7, 12345, 5)  # args[1] is a plain int -> no ._obj -> mech None
    e = raw.rv_trace[0]
    assert e["fn"] == "C_EncryptInit"
    assert e["mech"] is None


def test_reset_rv_trace_preserves_maxlen() -> None:
    raw = _stub_raw({"C_GetSessionInfo": lambda *a: 0})
    raw.enable_rv_trace(maxlen=2)
    for _ in range(5):
        raw.C_GetSessionInfo(7, None)
    assert len(raw.rv_trace) == 2
    assert raw.rv_trace_dropped == 3

    raw.reset_rv_trace()
    assert raw.rv_trace == []
    assert raw.rv_trace_dropped == 0

    for _ in range(5):
        raw.C_GetSessionInfo(7, None)
    assert len(raw.rv_trace) == 2  # ring-buffer window preserved across reset
    assert raw.rv_trace_dropped == 3


def test_compact_keeps_absolute_indices() -> None:
    raw = _stub_raw({"C_GetSessionInfo": lambda *a: 0})
    raw.enable_rv_trace(maxlen=3)
    for _ in range(10):
        raw.C_GetSessionInfo(7, None)
    assert [e["i"] for e in raw.rv_trace] == [7, 8, 9]  # absolute, not 0,1,2
    assert raw.rv_trace_dropped == 7


def test_journal_path_expands_pid_placeholder() -> None:
    import os

    from pkcs11_check.raw.api import _journal_path

    assert _journal_path("/tmp/rvj-{pid}.jsonl") == f"/tmp/rvj-{os.getpid()}.jsonl"
    assert _journal_path("/tmp/rvj.jsonl") == "/tmp/rvj.jsonl"  # no placeholder, unchanged


def test_crash_journal_survives_real_process_death(tmp_path: Path) -> None:
    """End-to-end: a real SIGABRT mid-call leaves the crashing call on disk."""
    import subprocess
    import sys

    jpath = tmp_path / "j.jsonl"
    script = (
        "import os\n"
        "from collections import Counter, defaultdict\n"
        "from pkcs11_check.raw.api import RawPKCS11, _RvTraceJournal\n"
        "raw = object.__new__(RawPKCS11)\n"
        "raw._funcs = {'C_GetInfo': lambda *a: 0, 'C_Sign': lambda *a: os.abort()}\n"
        "raw._lib = None\n"
        "raw._call_log = defaultdict(int)\n"
        "raw._call_log_ok = defaultdict(int)\n"
        "raw._used_mechanisms = set()\n"
        "raw._mechanism_counts = Counter()\n"
        "raw._rv_trace = None\n"
        "raw._rv_trace_total = 0\n"
        f"raw._journal = _RvTraceJournal({str(jpath)!r})\n"
        "raw.C_GetInfo(0)\n"
        "raw.C_Sign(7, b'x', 1, None, None)\n"  # os.abort() -> SIGABRT, never returns
    )
    result = subprocess.run([sys.executable, "-c", script], capture_output=True)
    assert result.returncode != 0  # the child died by signal

    from pkcs11_check.raw.api import read_crash_journal

    done, incomplete = read_crash_journal(jpath)
    assert [d["fn"] for d in done] == ["C_GetInfo"]  # the call that returned
    assert incomplete is not None
    assert incomplete["fn"] == "C_Sign"  # the crashing call, recovered after real death


def test_crash_journal_write_failure_is_plain_oserror(tmp_path: Path) -> None:
    from pkcs11_check.core._counters_durability import CounterPersistenceError
    from pkcs11_check.raw import api as rawapi

    jpath = tmp_path / "no-such-dir" / "j.jsonl"
    with pytest.raises(OSError) as excinfo:
        rawapi._RvTraceJournal(str(jpath))
    assert not isinstance(excinfo.value, CounterPersistenceError)


def test_crash_journal_fork_inherits_fd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    from pkcs11_check.raw import api as rawapi

    jpath = tmp_path / "j.jsonl"
    journal = rawapi._RvTraceJournal(str(jpath))
    journal.before("C_Sign", None, None, None)
    monkeypatch.setattr(os, "getpid", lambda: 99999999)
    journal.before("C_Encrypt", None, None, None)
    assert jpath.read_text(encoding="utf-8").count("\n") == 2


def test_a_trace_that_is_switched_off_leaves_nothing() -> None:
    raw = _stub_raw({"C_GetSessionInfo": lambda *a: int(CKR_OK)})
    raw.enable_rv_trace(maxlen=1)
    raw.C_GetSessionInfo(1, None)
    raw.C_GetSessionInfo(1, None)
    raw.disable_rv_trace()
    raw.C_GetSessionInfo(1, None)
    assert not raw.rv_trace_enabled
    assert (raw.rv_trace, raw.rv_trace_dropped) == ([], 0)
    raw.enable_rv_trace()
    raw.C_GetSessionInfo(1, None)
    assert [entry["i"] for entry in raw.rv_trace] == [0]


@pytest.mark.parametrize("wanted", [False, True])
def test_a_reset_point_follows_the_configuration(wanted: bool) -> None:
    from pkcs11_check import fixtures

    raw = _stub_raw({"C_GetSessionInfo": lambda *a: int(CKR_OK)})
    raw.enable_rv_trace()  # a test did this
    raw.C_GetSessionInfo(1, None)
    config: Any = SimpleNamespace(rv_trace=wanted, rv_trace_compact=2 if wanted else None)
    fixtures._apply_rv_trace(raw, config)
    assert raw.rv_trace_enabled is wanted
    for _ in range(3):
        raw.C_GetSessionInfo(1, None)
    assert len(raw.rv_trace) == (2 if wanted else 0)
    assert raw.rv_trace_dropped == (1 if wanted else 0)


def test_a_reset_point_takes_a_fake_without_a_trace() -> None:
    from pkcs11_check import fixtures

    config: Any = SimpleNamespace(rv_trace=False, rv_trace_compact=None)
    fixtures._apply_rv_trace(SimpleNamespace(), config)  # type: ignore[arg-type]


_TRACE_CONFTEST = """
from collections import Counter, defaultdict
from types import SimpleNamespace

import pytest

from pkcs11_check import fixtures
from pkcs11_check.raw.api import RawPKCS11


@pytest.fixture(scope="session")
def p11_module():
    raw = object.__new__(RawPKCS11)
    raw._funcs = {"C_GetSessionInfo": lambda *a: 0, "C_CloseSession": lambda *a: 0}
    raw._lib = None
    raw._call_log = defaultdict(int)
    raw._call_log_ok = defaultdict(int)
    raw._used_mechanisms = set()
    raw._mechanism_counts = Counter()
    raw._rv_trace = None
    raw._rv_trace_total = 0
    return SimpleNamespace(raw=raw)


@pytest.fixture(autouse=True)
def _no_real_session(monkeypatch):
    monkeypatch.setattr(
        fixtures, "_open_or_reinit", lambda module, config, **_kwargs: (module.raw, 1, 0, False)
    )
"""

_TRACE_TESTS = """
import pytest


@pytest.mark.parametrize("fails", [False, True])
def test_a_switches_it_on(p11_raw_session, fails):
    p11_raw_session.raw.enable_rv_trace()
    p11_raw_session.raw.C_GetSessionInfo(1, None)
    assert not fails


def test_b_uses_the_module_only(p11_module):
    p11_module.raw.C_GetSessionInfo(1, None)
    assert False


def test_c_has_a_session(p11_raw_session):
    p11_raw_session.raw.C_GetSessionInfo(1, None)
    p11_raw_session.raw.C_GetSessionInfo(1, None)
    assert False
"""


@pytest.mark.parametrize(
    ("option", "in_b", "in_c"),
    [((), None, None), (("--p11-rv-trace",), 1, 2), (("--p11-rv-trace-compact=1",), 1, 1)],
)
def test_the_trace_of_one_test_ends_with_it(
    tmp_path: Path, option: tuple[str, ...], in_b: int | None, in_c: int | None
) -> None:
    folder = tmp_path / "src" / "pkcs11_check" / "testcases"
    folder.mkdir(parents=True)
    (folder / "conftest.py").write_text(_TRACE_CONFTEST, encoding="utf-8")
    test_file = folder / "test_trace_of_one_test.py"
    test_file.write_text(_TRACE_TESTS, encoding="utf-8")
    log = tmp_path / "report.jsonl"
    command = [sys.executable, "-m", "pytest", "-q", "-p", "no:randomly", "-o", "addopts="]
    command += ["--report-log", str(log), "--p11-module", str(tmp_path / "none.so"), *option]
    proc = subprocess.run(
        [*command, str(test_file)],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
        encoding="utf-8",
    )
    assert "3 failed, 1 passed" in proc.stdout, proc.stdout
    traces: dict[str, list[list[str]]] = {}
    for line in log.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if record.get("$report_type") != "TestReport":
            continue
        name = record["nodeid"].split("::")[-1]
        for key, value in record["user_properties"]:
            if key == "pkcs11_rv_trace":
                traces.setdefault(name, []).append([entry["fn"] for entry in value])
    own = ["C_GetSessionInfo"]
    assert traces["test_a_switches_it_on[False]"] == [own]  # with the teardown
    assert own in traces["test_a_switches_it_on[True]"]  # with the failure
    for name, calls in (("test_b_uses_the_module_only", in_b), ("test_c_has_a_session", in_c)):
        if calls is None:
            assert name not in traces
        else:
            assert max(len(trace) for trace in traces[name]) >= calls
