"""`pkcs11-check ci` on a real SoftHSM2, with fresh tokens for each test.

Set ``P11TEST_SOFTHSM2_MODULE`` to the library; ``softhsm2-util`` has to be beside it or in PATH.
SoftHSM2 writes much: give pytest a ``--basetemp`` in RAM.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core._secrets import SECRET_SETTINGS

MODULE = os.environ.get("P11TEST_SOFTHSM2_MODULE", "")
STAND_IN = Path(__file__).with_name("_ci_stand_in.py")
PIN, SO_PIN = "73914682", "55512399"
FEW = "--match=test_session_info"

pytestmark = pytest.mark.skipif(
    not MODULE or sys.platform == "win32", reason="P11TEST_SOFTHSM2_MODULE names no SoftHSM2"
)


def _util() -> str:
    beside = Path(MODULE).with_name("softhsm2-util")
    return str(beside) if beside.is_file() else str(shutil.which("softhsm2-util"))


def _token(folder: Path, name: str) -> Path:
    """A token of its own store. Return the configuration, with the folder as the user gave it."""
    (folder / name / "tokens").mkdir(parents=True)
    conf = folder / name / "softhsm2.conf"
    conf.write_text(
        f"directories.tokendir = {folder / name / 'tokens'}\nlog.level = ERROR\n", encoding="utf-8"
    )
    command = [_util(), "--module", MODULE, "--init-token", "--slot", "0", "--label", name]
    subprocess.run(
        [*command, "--pin", PIN, "--so-pin", SO_PIN],
        env={**os.environ, "SOFTHSM2_CONF": str(conf)},
        check=True,
        capture_output=True,
    )
    return conf


def _call(folder: Path, *arguments: str, **env: str) -> dict[str, Any]:
    own = {f"P11TEST_{name.upper()}" for name in SECRET_SETTINGS}
    clean = {name: value for name, value in os.environ.items() if name not in own}
    return {
        "args": [sys.executable, str(STAND_IN), "ci", "--output-dir=out", *arguments],
        "cwd": folder,
        "env": {**clean, "SOFTHSM2_CONF": "a/softhsm2.conf", "P11TEST_PIN": PIN, **env},
    }


def _ci(folder: Path, *arguments: str, code: int = 0, **env: str) -> dict[str, Any]:
    call = _call(folder, f"--module={MODULE}", *arguments, **env)
    run = subprocess.run(**call, capture_output=True, encoding="utf-8", timeout=900, check=False)
    assert run.returncode == code, run.stdout + run.stderr
    assert (folder / "out" / "log.txt").read_text(encoding="utf-8") == run.stdout
    for path in (folder / "out").rglob("*"):
        text = b"" if path.is_dir() else path.read_bytes()
        assert PIN.encode() not in text and SO_PIN.encode() not in text, path
    return _phases(folder)


def _phases(folder: Path) -> dict[str, Any]:
    noted = json.loads((folder / "out" / "ci.json").read_text(encoding="utf-8"))
    return {phase["name"]: phase for phase in noted["phases"]}


def _summary(folder: Path, name: str = "results.json") -> dict[str, Any]:
    saved = json.loads((folder / "out" / name).read_text(encoding="utf-8"))
    return dict(saved["summary"])


def test_one_token_with_a_relative_configuration(tmp_path: Path) -> None:
    _token(tmp_path, "a")
    phases = _ci(tmp_path, FEW)
    assert phases["test"]["status"] == "passed" and phases["test"]["seconds"] > 0
    assert _summary(tmp_path)["passed"] > 0 and _summary(tmp_path)["incomplete"] is False


def _three(folder: Path) -> None:
    lines = []
    for name in "abc":
        _token(folder, name)
        lines.append(
            f'[[worker]]\nid = "{name}"\nslot = 0\npin_env = "PIN_{name.upper()}"\n'
            f'env = {{ SOFTHSM2_CONF = "{name}/softhsm2.conf" }}\n'
        )
    (folder / "workers.toml").write_text("".join(lines), encoding="utf-8")


def test_three_workers_and_a_profile_of_the_first(tmp_path: Path) -> None:
    _three(tmp_path)
    phases = _ci(
        tmp_path,
        *("--worker-config=workers.toml", "--workers=3", "--profile=full"),
        "--match=test_session_info or test_slot",
        **{f"PIN_{name}": PIN for name in "ABC"},
        P11TEST_PIN="",
    )
    assert phases["test"]["status"] == phases["profile"]["status"] == "passed"
    saved = json.loads((tmp_path / "out" / "results.json").read_text(encoding="utf-8"))
    assert {row["id"] for row in saved["workers"]["targets"]} == set("abc")
    assert _summary(tmp_path, "profile/results.json")["incomplete"] is False


def test_a_wrong_pin_of_the_second_worker_is_tried_once(tmp_path: Path) -> None:
    _three(tmp_path)
    phases = _ci(
        tmp_path,
        *("--worker-config=workers.toml", "--workers=3", FEW),
        PIN_A=PIN,
        PIN_B="00000000",
        PIN_C=PIN,
        code=2,
    )
    assert phases["test"]["status"] == "failed"
    assert phases["test"]["message"].startswith("worker b: PIN incorrect for slot 0")
    assert "P11TEST_PIN" in phases["test"]["hint"]


@pytest.mark.parametrize(
    ("arguments", "env", "says", "advice"),
    [
        ([FEW], {"P11TEST_PIN": "00000000"}, "PIN incorrect for slot 0", "no second try"),
        ([FEW, "--slot=7"], {}, "7", "pkcs11-check info"),
        ([FEW], {"SOFTHSM2_CONF": "gone.conf"}, "C_Initialize failed", "configuration"),
        (["--match=no_such_test"], {}, "0 tests matched", "--match"),
        (["--marker=smoke and"], {}, "--marker cannot be read", "--marker"),
    ],
)
def test_the_reason_of_a_run_without_tests(
    tmp_path: Path, arguments: list[str], env: dict[str, str], says: str, advice: str
) -> None:
    _token(tmp_path, "a")
    phases = _ci(tmp_path, *arguments, "--profile=full", code=2, **env)
    assert phases["test"]["status"] == "failed"
    assert says in phases["test"]["message"] and advice in phases["test"]["hint"]
    assert phases["profile"]["status"] == "skipped"


def test_a_file_that_is_no_library(tmp_path: Path) -> None:
    (tmp_path / "text.so").write_text("this is no library", encoding="utf-8")
    phases = _ci(tmp_path, "--module=text.so", FEW, code=2)
    assert "text.so" in phases["test"]["message"]
    assert "--module" in phases["test"]["hint"]


def test_a_library_that_is_not_for_pkcs11(tmp_path: Path) -> None:
    import _cffi_backend  # any library that is there

    phases = _ci(tmp_path, f"--module={_cffi_backend.__file__}", FEW, code=2)
    assert "C_GetFunctionList" in phases["test"]["message"]
    assert "another library" in phases["test"]["hint"]


@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM"])
def test_an_interrupted_run_keeps_what_it_has(tmp_path: Path, name: str) -> None:
    _token(tmp_path, "a")
    call = _call(tmp_path, f"--module={MODULE}", "--match=session", "--profile=full")
    process = subprocess.Popen(**call, stdout=subprocess.PIPE, encoding="utf-8")
    assert process.stdout is not None
    for line in process.stdout:
        if line.startswith("PASSED "):
            break
    begin = time.monotonic()
    process.send_signal(getattr(signal, name))
    process.communicate(timeout=120)
    assert process.returncode == 2
    assert time.monotonic() - begin < 60
    phases = _phases(tmp_path)
    assert phases["test"]["status"] == "interrupted" and name in phases["test"]["message"]
    assert phases["profile"]["status"] == "skipped"
    summary = _summary(tmp_path)
    assert summary["incomplete"] is True and summary["total"] > 0


def test_a_token_that_was_replaced_before_the_profile_gets_no_login(tmp_path: Path) -> None:
    _token(tmp_path, "a")
    call = _call(tmp_path, f"--module={MODULE}", FEW, "--profile=full")
    process = subprocess.Popen(**call, stdout=subprocess.PIPE, encoding="utf-8")
    assert process.stdout is not None
    for line in process.stdout:
        if line.startswith("== test: done"):
            (tmp_path / "a").rename(tmp_path / "old")
            _token(tmp_path, "a")
            break
    process.communicate(timeout=300)
    assert process.returncode == 2
    phases = _phases(tmp_path)
    assert phases["test"]["status"] == "passed"
    assert phases["profile"]["status"] == "failed"
    assert "not the token that the tests ran on" in phases["profile"]["message"]
    journal = tmp_path / "out" / "profile" / "processes.jsonl"
    assert not journal.exists() or b'"C_Login"' not in journal.read_bytes()
