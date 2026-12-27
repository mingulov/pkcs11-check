"""Verify installed feedback and Profile commands without loading a provider."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from importlib.metadata import distribution
from pathlib import Path

_TRIPWIRE = """
import os
import sys

def refuse(event, args):
    if sys.argv[1:] == ["feedback"] and event.startswith("socket."):
        os.write(2, b"wheel guard: unexpected network access\\n")
        os._exit(98)
    if event == "ctypes.dlopen" and args and args[0] is not None:
        os.write(2, b"wheel guard: unexpected explicit library load\\n")
        os._exit(97)

sys.addaudithook(refuse)
"""
_REGULAR = "/testcases/characterization/"
_DISPOSABLE = "/testcases/characterization_disposable/"


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(message)


def check_public_vectors(source: Path, installed: Path) -> None:
    """Listing alone would pass if a packaged known-answer file disappeared."""
    expected = {p.name for p in source.glob("public_*.json") if p.is_file()}
    actual = {p.name for p in installed.glob("public_*.json") if p.is_file()}
    _check(bool(expected), "No public Profile vectors in the source checkout.")
    _check(
        actual == expected,
        f"Installed public Profile vector set differs: {sorted(actual ^ expected)}",
    )
    for name in sorted(expected):
        _check(
            (source / name).read_bytes() == (installed / name).read_bytes(),
            f"Installed public Profile vector changed: {name}",
        )


def main() -> None:
    dist = distribution("pkcs11-check")
    direct_url = next(
        (
            entry
            for entry in dist.files or []
            if entry.name == "direct_url.json" and entry.parent.name.endswith(".dist-info")
        ),
        None,
    )
    install = json.loads(direct_url.locate().read_text(encoding="utf-8") if direct_url else "{}")
    _check(
        install.get("url", "").endswith(".whl") and "archive_info" in install,
        "Install the local wheel explicitly (not an editable checkout).",
    )
    package = Path(dist.locate_file("pkcs11_check")).resolve(strict=True)
    executables = Path(sys.executable).parent
    cli = executables / "pkcs11-check"
    reporter = executables / "pkcs11-check-report"

    with tempfile.TemporaryDirectory(prefix="pkcs11-profile-wheel-") as tmp:
        cwd = Path(tmp)
        (cwd / "sitecustomize.py").write_text(_TRIPWIRE, encoding="utf-8")
        env = {
            "PATH": os.defpath,
            "HOME": tmp,
            "LANG": "C.UTF-8",
            "PYTHONPATH": tmp,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONIOENCODING": "utf-8",
        }

        def run(*args: str | Path, expect: int = 0) -> subprocess.CompletedProcess[str]:
            out = subprocess.run(
                args,
                cwd=cwd,
                env=env,
                text=True,
                encoding="utf-8",
                capture_output=True,
                timeout=90,
                check=False,
            )
            _check(
                out.returncode == expect,
                f"{args[:3]} exited {out.returncode}, expected {expect}\n"
                f"{out.stdout}\n{out.stderr}",
            )
            return out

        resolved = run(sys.executable, "-c", "import pkcs11_check; print(pkcs11_check.__file__)")
        _check(
            Path(resolved.stdout.strip()).resolve().parent == package, "Wheel import was shadowed."
        )
        alarm = run(
            sys.executable, "-c", 'import ctypes; ctypes.CDLL("inert-no-provider")', expect=97
        )
        _check("wheel guard:" in alarm.stderr, "The provider-load tripwire is not active.")

        (cwd / "FEEDBACK.md").write_text("Wrong project", encoding="utf-8")
        source = Path(__file__).resolve().parents[1] / "FEEDBACK.md"
        guide = source.read_text(encoding="utf-8")
        feedback = run(cli, "feedback")
        _check(
            feedback.stdout == f"pkcs11-check {dist.version}\n\n{guide}" and not feedback.stderr,
            "The installed feedback command must print the version and bundled guide.",
        )

        def nodes(*options: str) -> set[str]:
            output = run(cli, "profile", *options, "--list").stdout
            names = [
                "/" + line.rpartition(": ")[2].replace("\\", "/").lstrip("/")
                for line in output.splitlines()
            ]
            _check(
                bool(names)
                and len(set(names)) == len(names)
                and all("::" in node for node in names),
                "Profile listing is empty or has duplicate/unparseable node IDs.",
            )
            return set(names)

        test_help = run(cli, "test", "--help").stdout
        _check(
            "--marker" in test_help and "--profile" not in test_help,
            "Ordinary test must keep its pytest marker selector, not add a Profile mode.",
        )
        run(cli, "test", "--profile", "--help", expect=2)

        ordinary = nodes()
        quick = nodes("--quick")
        full = nodes("--full", "--disposable")
        disposable = full - ordinary
        _check(
            ordinary == nodes("--full")
            and quick < ordinary < full
            and all(_REGULAR in n for n in ordinary)
            and all(_DISPOSABLE in n for n in disposable)
            and quick < nodes("--quick", "--disposable") < full,
            "Installed selection scopes changed.",
        )
        selected = nodes("--target", "testcases/characterization/probe_public_digest.py")
        _check(len(selected) == 2 and selected < ordinary, "Exact public digest selection changed.")
        native_files = run(
            sys.executable,
            "-c",
            "from pkcs11_check.core._unit_discovery import discover_pytest_units; "
            "from pkcs11_check.core.test_selection import get_testcases_root; "
            "r=get_testcases_root(); print(*discover_pytest_units([str(r)],r),sep='\\n')",
        ).stdout
        _check(
            bool(native_files.strip())
            and all(s not in native_files for s in (_REGULAR, _DISPOSABLE)),
            "A dedicated Profile file leaked into ordinary native discovery.",
        )
        underlying = package / "testcases" / "characterization_disposable"
        checkout = Path(__file__).resolve().parents[1] / "src" / "pkcs11_check"
        check_public_vectors(checkout / "testcases" / "characterization_disposable", underlying)
        direct = run(
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            *sorted(underlying.glob("probe_*.py")),
        ).stdout
        _check(
            f"{len(disposable)} skipped" in direct and " passed" not in direct,
            "Ordinary direct execution must not admit disposable Profile cases.",
        )

        path = cwd / "synthetic-report.jsonl"
        events = (
            {"$report_type": "SessionStart"},
            {"$report_type": "SessionFinish", "exitstatus": 0},
        )
        path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
        result = json.loads(run(reporter, "profile", "--report", path, "--json").stdout)
        _check(
            result["schema"] == "pkcs11-check/native-comparison/1"
            and not result["input_errors"]
            and result["profiles"]["profile"]["attempts"] == [],
            "Saved report entry point changed the empty-evidence meaning.",
        )
        print(
            f"Installed wheel: {len(ordinary)} read-only, {len(disposable)} explicitly selected "
            f"disposable, {len(quick)} quick read-only; no provider library loads."
        )


if __name__ == "__main__":
    main()
