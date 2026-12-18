"""Provider-free profile CLI -> native worker -> CTS report acceptance."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pkcs11_check

# Only this exact, non-executable input can reach the test-only fake raw loader.
_INERT_MODULE = b"profile exact CTS and SHA stub, not an executable module\n"


def test_profile_cli_executes_exact_disposable_cts_case_with_inert_callbacks(
    tmp_path: Path,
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
        PYTHONDONTWRITEBYTECODE="1",
    )
    selected = "testcases/characterization_disposable/probe_cts.py::test_aes_cts_variant[128]"
    run = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "pkcs11_check",
            "profile",
            "--disposable",
            "--slot",
            "0",
            "--interface",
            "2.40",
            "--target",
            selected,
            "--module",
            str(module),
            "--run-dir",
            str(out),
        ],
        cwd=tmp_path,
        env=controlled,
        capture_output=True,
        text=True,
        check=False,
        timeout=90,
    )
    assert run.returncode == 0, (run.stdout, run.stderr)
    events = [json.loads(line) for line in (out / "report.jsonl").read_text().splitlines()]
    calls = [
        row
        for row in events
        if row.get("$report_type") == "TestReport" and row.get("when") == "call"
    ]
    assert len(calls) == 1 and calls[0]["outcome"] == "passed"
    assert calls[0]["nodeid"].endswith(selected)
    (cts,) = [
        value for name, value in calls[0]["user_properties"] if name == "pkcs11_characterization_v2"
    ]
    assert (
        cts["ckr"] == 0 and cts["behavior"] == "returned" and cts["oracle"]["comparison"] == "match"
    )
    assert cts["operation"] == "C_Encrypt" and cts["mechanism"] == "CKM_AES_CTS"
    assert cts["context"]["cts_variant"] == "CS3" and cts["parameters"]["cts_lengths"] == [32, 33]
    records = [json.loads(line) for line in trace_path.read_text().splitlines()]
    encryptions = [row for row in records if row["call"] == "C_Encrypt"]
    assert [o["input_bytes"] for o in encryptions] == [32, 33]
    assert len({row["pid"] for row in encryptions}) == 1
    worker = encryptions[0]["pid"]
    operations = [row["call"] for row in records if row["pid"] == worker]
    assert (
        operations.index("C_OpenSession")
        < operations.index("C_GetSessionInfo")
        < operations.index("C_CreateObject")
    )
    assert (
        operations.index("C_CreateObject")
        < operations.index("C_Encrypt")
        < operations.index("C_DestroyObject")
        < operations.index("C_CloseSession")
    )
    assert not (
        {row["call"] for row in records}
        & {"C_Login", "C_Logout", "C_CloseAllSessions", "C_InitToken"}
    )
    assert (out / "results.json").is_file()
    assert not list(out.glob("*receipt*"))
    assert module.read_bytes() == _INERT_MODULE
