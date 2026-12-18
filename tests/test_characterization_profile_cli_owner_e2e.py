"""Provider-free profile CLI -> native worker -> CTS report acceptance."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import pkcs11_check
from pkcs11_check.core.nodeids import testcases_tail as _case_tail
from pkcs11_check.raw.types_std import CKS_RO_USER_FUNCTIONS

# Only this exact, non-executable input can reach the test-only fake raw loader.
_INERT_MODULE = b"profile exact CTS and SHA stub, not an executable module\n"


@pytest.mark.parametrize(
    ("target", "credential_source", "auth"),
    [
        ("object", "none", "public"),
        ("object", "env", "good"),
        ("public", "toml", "good"),
        ("object", "cli", "good"),
        ("object", "env", "wrong"),
        ("object", "env", "locked"),
        ("object", "env", "already"),
        ("object", "env", "borrowed"),
        ("object", "env", "worker-refused"),
        ("object", "env", "worker-raised"),
        ("object", "env", "worker-lost"),
        ("object", "env", "worker-lost-empty"),
        ("object", "env", "nonauth-failed"),
    ],
)
def test_profile_cli_uses_only_owned_user_authentication_with_inert_callbacks(
    tmp_path: Path, target: str, credential_source: str, auth: str
) -> None:
    shim = tmp_path / "shim"
    shim.mkdir()
    source_file = Path(__file__).with_name("profile_cli_owner_sitecustomize.py")
    shutil.copyfile(source_file, shim / "sitecustomize.py")
    module = tmp_path / "not-a-provider"
    module.write_bytes(_INERT_MODULE)
    trace_path = tmp_path / "calls.jsonl"
    out = tmp_path / "output"
    source = Path(pkcs11_check.__file__).resolve().parents[1]
    inherited = {
        key: os.environ[key]
        for key in ("PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL", "TMP", "TEMP", "TMPDIR")
        if key in os.environ
    }
    controlled = dict(
        inherited,
        PYTHONPATH=os.pathsep.join(map(str, (shim, source))),
        HOME=str(tmp_path),
        USERPROFILE=str(tmp_path),
        P11_INERT_MODULE=str(module),
        P11_INERT_TRACE=str(trace_path),
        P11_INERT_AUTH_MODE=auth,
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONIOENCODING="utf-8",
    )
    pin = "fixture-correct-not-an-actual-pin"
    wrong = "fixture-rejected-not-an-actual-pin"
    so = "fixture-so-forbidden-not-an-actual-pin"
    override = []
    # Exercise mixed-case env plus a lower-precedence TOML value.
    if credential_source in {"env", "cli"}:
        controlled["p11test_pin"] = wrong if auth == "wrong" or credential_source == "cli" else pin
        (tmp_path / "pkcs11_check.toml").write_text(f'pin = "{so}"\n', encoding="utf-8")
    if credential_source == "toml":
        (tmp_path / "pkcs11_check.toml").write_text(
            f'pin = "{pin}"\nso_pin = "{so}"\n', encoding="utf-8"
        )
    if credential_source == "cli":
        override = ["--pin", pin]
    controlled["p11test_so_pin"] = so
    lost_worker = auth in {"worker-lost", "worker-lost-empty"}
    interrupted_auth = lost_worker or auth in {"worker-refused", "worker-raised"}
    if target == "object":
        selected = "testcases/characterization_disposable/probe_cts.py::test_aes_cts_variant[128]"
    else:
        selected = "testcases/characterization/probe_public_session.py::test_public_session_info"
    run = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "pkcs11_check",
            "profile",
            *(["--disposable"] if target == "object" else []),
            *override,
            "--slot",
            "0",
            "--interface",
            "2.40",
            "--target",
            selected,
            *(
                ["--target", selected.replace("[128]", "[192]")]
                if interrupted_auth or auth == "nonauth-failed"
                else []
            ),
            "--module",
            str(module),
            "--run-dir",
            str(out),
        ],
        cwd=tmp_path,
        env=controlled,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=90,
    )
    assert trace_path.is_file(), (run.stdout, run.stderr)
    records = [json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines()]
    probe_pids = {row["pid"] for row in records if row.get("role") == "login_preflight"}
    probe = [row for row in records if row["pid"] in probe_pids]
    assert not ({row["call"] for row in records} & {"C_CloseAllSessions", "C_InitToken"})
    for secret in (pin, wrong, so):
        assert secret not in run.stdout and secret not in run.stderr
        assert secret.encode() not in trace_path.read_bytes()
        for artifact in out.rglob("*"):
            if artifact.is_file():
                assert secret.encode() not in artifact.read_bytes(), artifact.name
    assert not list(out.glob("*receipt*"))
    if interrupted_auth:
        possible_rc = {1, 2} if auth == "worker-lost-empty" else {1}
        assert run.returncode in possible_rc, (run.stdout, run.stderr)
        assert len(probe_pids) == 1
        assert [row["call"] for row in probe].count("C_Logout") == 1
        workers = [row for row in records if row["pid"] not in probe_pids]
        assert sum(row["call"] == "C_Login" for row in workers) == 1
        assert sum(row["call"] == "C_CloseSession" for row in workers) == (0 if lost_worker else 1)
        assert not ({row["call"] for row in workers} & {"C_Logout", "C_CreateObject", "C_Encrypt"})
        saved = (out / "report.jsonl").read_text(encoding="utf-8")
        assert "unexpected fixture authentication exception" not in saved
        if auth == "worker-raised":
            assert "Profile USER session setup could not be verified" in saved
        assert ('"pkcs11_profile_user_setup_failed", true' in saved) is not lost_worker
        reported = {
            _case_tail(node)
            for line in saved.splitlines()
            if isinstance(row := json.loads(line), dict)
            for key in ("nodeid", "target")
            if isinstance(node := row.get(key), str)
        }
        assert selected in reported and selected.replace("[128]", "[192]") not in reported
        summary = json.loads((out / "results.json").read_text(encoding="utf-8"))
        assert summary["summary"]["incomplete"] is True
        assert summary["execution_limit"] == {
            "reason": "profile_authentication",
            "unstarted_units": 1,
        }
        return
    if auth == "nonauth-failed":
        assert run.returncode == 1, (run.stdout, run.stderr)
        assert len(probe_pids) == 1 and sum(row["call"] == "C_Login" for row in probe) == 1
        workers = [row for row in records if row["pid"] not in probe_pids]
        assert sum(row["call"] == "C_Login" for row in workers) == 2
        assert sum(row["call"] == "C_Logout" for row in workers) == 2
        raw = (out / "report.jsonl").read_text(encoding="utf-8")
        assert "pkcs11_profile_user_setup_failed" not in raw
        call_statuses = {
            row["nodeid"].split("::")[-1]: row["outcome"]
            for line in raw.splitlines()
            if (row := json.loads(line)).get("$report_type") == "TestReport"
            and row.get("when") == "call"
        }
        assert call_statuses == {
            "test_aes_cts_variant[128]": "failed",
            "test_aes_cts_variant[192]": "passed",
        }
        assert "execution_limit" not in json.loads(
            (out / "results.json").read_text(encoding="utf-8")
        )
        return
    if auth not in {"public", "good"}:
        assert run.returncode == 2, (run.stdout, run.stderr)
        assert len(probe_pids) == 1
        assert "C_CloseSession" in {row["call"] for row in probe}
        assert not ({row["call"] for row in records} & {"C_Logout", "C_CreateObject", "C_Encrypt"})
        assert sum(row["call"] == "C_Login" for row in records) == (0 if auth == "borrowed" else 1)
        assert not (out / "results.json").exists()
        return
    assert run.returncode == 0, (run.stdout, run.stderr)
    events = [
        json.loads(line) for line in (out / "report.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    calls = [
        row
        for row in events
        if row.get("$report_type") == "TestReport" and row.get("when") == "call"
    ]
    assert len(calls) == 1 and calls[0]["outcome"] == "passed"
    assert _case_tail(calls[0]["nodeid"]) == selected
    (measurement,) = [
        value for name, value in calls[0]["user_properties"] if name == "pkcs11_characterization_v2"
    ]
    assert measurement["ckr"] == 0 and measurement["behavior"] == "returned"
    assert measurement["oracle"]["comparison"] == "match"
    assert measurement["context"].get("user_authenticated") is (True if auth == "good" else None)
    if target == "object":
        assert measurement["operation"] == "C_Encrypt"
        assert measurement["mechanism"] == "CKM_AES_CTS"
        assert measurement["context"]["cts_variant"] == "CS3"
        assert measurement["parameters"]["cts_lengths"] == [32, 33]
        encryptions = [row for row in records if row["call"] == "C_Encrypt"]
        assert [o["input_bytes"] for o in encryptions] == [32, 33]
        assert len({row["pid"] for row in encryptions}) == 1
        worker = encryptions[0]["pid"]
        operations = [row["call"] for row in records if row["pid"] == worker]
        assert (
            operations.index("C_OpenSession")
            < operations.index("C_GetSessionInfo")
            < operations.index("C_CreateObject")
            < operations.index("C_Encrypt")
            < operations.index("C_DestroyObject")
            < operations.index("C_CloseSession")
        )
    else:
        assert measurement["operation"] == "C_GetSessionInfo"
        assert measurement["context"]["session_state"] == CKS_RO_USER_FUNCTIONS
        (worker,) = {
            row["pid"]
            for row in records
            if row["call"] == "C_GetSessionInfo" and row["pid"] not in probe_pids
        }
    if auth == "good":
        assert len(probe_pids) == 1
        for trace in (probe, [row for row in records if row["pid"] == worker]):
            auth_calls = [
                (row["call"], row.get("user"))
                for row in trace
                if row["call"]
                in {"C_OpenSession", "C_GetSessionInfo", "C_Login", "C_Logout", "C_CloseSession"}
            ]
            assert auth_calls[:4] == [
                ("C_OpenSession", None),
                ("C_GetSessionInfo", False),
                ("C_Login", None),
                ("C_GetSessionInfo", True),
            ]
            assert auth_calls[-2:] == [("C_Logout", None), ("C_CloseSession", None)]
        assert sum(row["call"] == "C_Login" for row in records) == 2
    else:
        assert not ({row["call"] for row in records} & {"C_Login", "C_Logout"})
    assert (out / "results.json").is_file()
    assert not list(out.glob("*receipt*"))
    assert module.read_bytes() == _INERT_MODULE
