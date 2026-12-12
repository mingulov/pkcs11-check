"""One exact local selector must not also remove its installed namesake."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

_LOCAL = "test_review_owner.py"
_SITE = "wheel/site-packages"
_PACKAGE = f"{_SITE}/pkcs11_check/testcases/{_LOCAL}"


def _stage(base: Path) -> None:
    source = Path(__file__).resolve().parents[1] / "src/pkcs11_check"
    site = base / _SITE
    shutil.copytree(source, site / "pkcs11_check", ignore=shutil.ignore_patterns("__pycache__"))
    # The isolated child discovers the pytest11 entry point by its registered name.
    meta = site / "pkcs11_check-0.0.0.dist-info"
    meta.mkdir()
    (meta / "METADATA").write_text("Name: pkcs11-check\nVersion: 0.0.0\n", encoding="ascii")
    (meta / "entry_points.txt").write_text(
        "[pytest11]\npkcs11-check = pkcs11_check.plugin\n", encoding="ascii"
    )
    (base / "pytest.ini").write_text("[pytest]\n", encoding="ascii")
    for path, owner in ((_LOCAL, "local"), (_PACKAGE, "package")):
        (base / path).write_text(
            "import os\nfrom pathlib import Path\n"
            f"def test_drop():\n    Path(os.environ['PROBE_DIR'], '{owner}-drop.hit').touch()\n"
            f"def test_keep():\n    Path(os.environ['PROBE_DIR'], '{owner}-keep.hit').touch()\n",
            encoding="ascii",
        )


@pytest.fixture(scope="module")
def _workspace(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp("owner")
    _stage(base)
    return base


def _child(profile: str, mode: str) -> None:
    from typer.testing import CliRunner

    import pkcs11_check
    from pkcs11_check.cli import test_cmd
    from pkcs11_check.cli.app import app
    from pkcs11_check.core.preflight import CapabilityManifest

    assert Path(pkcs11_check.__file__).resolve().parent == (Path(_SITE) / "pkcs11_check").resolve()
    dest = Path(os.environ["PROBE_DIR"])
    fake = dest / "not-a-module"
    fake.write_text("placeholder", encoding="ascii")

    def preflight(module: Path, **kw: Any) -> CapabilityManifest:
        kw["output_path"].write_text("{}", encoding="ascii")
        return CapabilityManifest(
            status="ok",
            module_path=str(module),
            requested_interface=kw["interface"],
            interface_version="3.2",
            slot_index=kw["slot"],
            slot_count=1,
            mechanisms=[],
        )

    runner = CliRunner()
    targets = [_LOCAL, _PACKAGE] if profile != "reverse" else [_PACKAGE, _LOCAL]
    producer = runner.invoke(app, ["list-tests", "--match", "test_drop", _LOCAL])
    assert producer.exit_code == 0, producer.output
    assert producer.stdout.splitlines() == [_LOCAL + "::test_drop"]
    baseline = dest / "disabled.txt"
    line = {
        "bare": producer.stdout,
        "reverse": producer.stdout,
        "absolute": Path(_LOCAL).resolve().as_posix() + "::test_drop\n",
        "package": _PACKAGE + "::test_drop\n",
        "empty": "",
    }[profile]
    baseline.write_text(line, encoding="utf-8")
    os.environ["P11TEST_DISABLED_TESTS_FILE"] = str(baseline)
    listing = runner.invoke(app, ["list-tests", *targets])
    assert listing.exit_code == 0, listing.output
    out = dest / "results.json"
    args = [
        "test",
        "--module",
        str(fake),
        "--isolation",
        mode,
        "--output",
        "json",
        "--output-file",
        str(out),
        "--state-file",
        str(dest / "state.json"),
        *targets,
    ]
    with (
        patch.object(test_cmd, "_collect_module_reported_info", return_value=None),
        patch.object(test_cmd, "run_preflight_subprocess", preflight),
    ):
        result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    body = json.loads(out.read_text(encoding="utf-8"))
    counts = body["summary"]
    entered = sorted(p.stem for p in dest.glob("*.hit"))
    records = [
        json.loads(s) for s in (dest / "report.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    calls = sorted(r["nodeid"] for r in records if r.get("when") == "call")
    assert len(entered) == counts["total"] == counts["passed"] == len(calls)
    assert not counts["incomplete"]
    owners = {_LOCAL: "local", _PACKAGE: "package"}
    assert sorted(owners[n.split("::")[0]] + "-" + n.split("::test_")[1] for n in calls) == entered
    print(json.dumps({"entered": entered, "listed": listing.stdout.splitlines()}))


def _sample(base: Path, dest: Path, profile: str, mode: str) -> dict[str, list[str]]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("PKCS11_", "P11TEST_", "PYTEST_", "XDG_"))
    }
    env.update(
        PYTHONPATH=str(base / _SITE),
        PYTHONDONTWRITEBYTECODE="1",
        PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
        PYTEST_ADDOPTS="-p pkcs11-check -p timeout -p pytest_reportlog",
        PKCS11_CHECK_DATA_DIR=str(dest / "inert"),
        PKCS11_CHECK_NO_COLLECTION_CACHE="1",
        HOME=str(dest),
        PROBE_DIR=str(dest),
    )
    result = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), profile, mode],
        cwd=base,
        env=env,
        encoding="utf-8",
        capture_output=True,
        timeout=90,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    value: dict[str, list[str]] = json.loads(result.stdout)
    return value


@pytest.mark.parametrize("profile", ["bare", "reverse", "absolute", "package", "empty"])
def test_one_exact_owner(_workspace: Path, tmp_path: Path, profile: str) -> None:
    row = _sample(_workspace, tmp_path, profile, "none")
    if profile in {"bare", "reverse"}:
        assert _PACKAGE + "::test_drop" in row["listed"]
    expected = ["local-keep", "package-keep"]
    if profile in {"bare", "reverse", "absolute", "empty"}:
        expected.append("package-drop")
    if profile in {"package", "empty"}:
        expected.append("local-drop")
    assert row["entered"] == sorted(expected)


if __name__ == "__main__":
    _child(sys.argv[1], sys.argv[2])
