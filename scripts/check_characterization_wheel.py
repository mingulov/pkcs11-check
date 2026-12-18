"""Check the installed characterization wheel without loading a PKCS#11 module."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from importlib.metadata import distribution
from pathlib import Path

# sitecustomize is inherited by ordinary Python workers, not just the CLI parent.
# Loading the Python process itself (ctypes.PyDLL(None)) is harmless and permitted.
_TRIPWIRE = """
import os
import sys

def refuse(event, args):
    if event == "ctypes.dlopen" and args and args[0] is not None:
        os.write(2, b"wheel guard: unexpected explicit ctypes.dlopen\\n")
        os._exit(97)

sys.addaudithook(refuse)
"""
_REGULAR = "/testcases/characterization/"
_HELD = "/testcases/characterization_disposable/"


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(message)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-preview", type=int, required=True)
    options = parser.parse_args()
    dist = distribution("pkcs11-check")
    install = json.loads(dist.read_text("direct_url.json") or "{}")
    _check(
        install.get("url", "").endswith(".whl") and "archive_info" in install,
        "Install the local wheel explicitly (not an editable checkout).",
    )
    package = Path(dist.locate_file("pkcs11_check")).resolve(strict=True)
    executables = Path(sys.executable).parent
    cli = executables / "pkcs11-check"
    reporter = executables / "pkcs11-check-report"
    with tempfile.TemporaryDirectory(prefix="pkcs11-characterization-wheel-") as tmp:
        cwd = Path(tmp)
        (cwd / "sitecustomize.py").write_text(_TRIPWIRE, encoding="utf-8")
        env = {
            "PATH": os.defpath,
            "HOME": tmp,
            "LANG": "C.UTF-8",
            "PYTHONPATH": tmp,
            "PYTHONDONTWRITEBYTECODE": "1",
        }

        def run(*args: str | Path, expect: int = 0) -> str:
            out = subprocess.run(
                args, cwd=cwd, env=env, text=True, capture_output=True, timeout=90, check=False
            )
            _check(
                out.returncode == expect,
                f"{args[:3]} exited {out.returncode}, expected {expect}\n"
                f"{out.stdout}\n{out.stderr}",
            )
            return out.stdout + out.stderr

        resolved = run(sys.executable, "-c", "import pkcs11_check; print(pkcs11_check.__file__)")
        _check(Path(resolved.strip()).resolve().parent == package, "Wheel import was shadowed.")
        alarm = run(
            sys.executable, "-c", 'import ctypes; ctypes.CDLL("inert-no-provider")', expect=97
        )
        _check("wheel guard:" in alarm, "The provider-load tripwire is not active.")

        scoped: list[set[str]] = []
        for args, scope, expected in (
            ((), _REGULAR, 55),
            (("--disposable",), _HELD, options.expected_preview),
        ):
            ids = [
                "/" + line.rpartition(": ")[2].replace("\\", "/").lstrip("/")
                for line in run(cli, "characterize", *args, "--list").splitlines()
            ]
            _check(len(ids) == expected, f"{scope} discovery: got {len(ids)}, expected {expected}.")
            _check(
                len(set(ids)) == len(ids) and all(scope in node and "::" in node for node in ids),
                f"Duplicate or out-of-scope discovery for {scope}.",
            )
            scoped.append(set(ids))
        _check(scoped[0].isdisjoint(scoped[1]), "Default and disposable discoveries overlap.")
        ordinary = run(
            cli,
            "list-tests",
            "--marker",
            "not security",
            "--match",
            "test_encrypt or test_sign or test_digest",
        )
        _check("::" in ordinary, "Ordinary provider-free smoke collection is empty.")
        _check(
            all(
                scope not in "/" + line.replace("\\", "/")
                for scope in (_REGULAR, _HELD)
                for line in ordinary.splitlines()
            ),
            "Characterization leaked into ordinary smoke collection.",
        )

        attempted = cwd / "never-created"
        refusal = run(
            cli,
            "characterize",
            "--disposable",
            "--module",
            cwd / "inert.so",
            "--run-dir",
            attempted,
            expect=2,
        )
        _check("Disposable execution is not yet admitted" in refusal, "Wrong refusal reason.")
        _check(not attempted.exists(), "A refused run created native output.")
        fixture = run(cli, "characterize", "--disposable", "--rehearse-fixture")
        _check(
            "one synthetic fixture case executed; real disposable cases remain held" in fixture,
            "The installed inert fixture did not report a real rehearsal.",
        )
        invalid = run(
            cli,
            "characterize",
            "--disposable",
            "--rehearse-fixture",
            "--module",
            cwd / "inert.so",
            "--run-dir",
            attempted,
            expect=2,
        )
        _check("Fixture rehearsal accepts only" in invalid, "Rehearsal accepted a module request.")
        _check(not attempted.exists(), "A refused rehearsal created native output.")
        held = package / "testcases" / "characterization_disposable"
        probes = sorted(held.glob("probe_*.py"))
        held_tests = run(sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *probes)
        _check(
            f"{len(scoped[1])} skipped" in held_tests and " passed" not in held_tests,
            "Not all directly selected disposable tests were skipped.",
        )

        path = cwd / "synthetic-report.jsonl"
        events = (
            {"$report_type": "SessionStart"},
            {"$report_type": "SessionFinish", "exitstatus": 0},
        )
        path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
        profile = json.loads(run(reporter, "characterize", "--report", path, "--json"))
        _check(
            profile["schema"] == "pkcs11-check/native-comparison/1"
            and not profile["input_errors"]
            and profile["profiles"]["profile"]["attempts"] == [],
            "Saved report entry point changed the empty-evidence meaning.",
        )
        print(
            f"Installed wheel: {len(scoped[0])} default, {len(scoped[1])} preview-only; "
            f"{sum('::' in line for line in ordinary.splitlines())} ordinary smoke selections; "
            "one inert rehearsal; no explicit provider library loads."
        )


if __name__ == "__main__":
    main()
