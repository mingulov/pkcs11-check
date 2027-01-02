"""A run whose reports cannot be written ends with a reason, and its results are not lost."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

# Every process of the command gets the answer of a working module from the capability check.
SITE = """
import os
from pkcs11_check.core import preflight
from pkcs11_check.core.process_check import ProcessCheck
def ready(*args, **kwargs):
    # A worker's variables are in the environment, or an argument when its token is checked again.
    token = (kwargs.get("environment") or os.environ).get("DEMO_CONF")
    manifest = preflight.CapabilityManifest(
        status="ok", module_path="dummy.so", requested_interface="auto",
        interface_version="3.2", slot_index=0, slot_count=1, mechanisms=[], selected_slot_id=0,
        target_identity=token if kwargs.get("identify") else None,
    )
    preflight.save_manifest(kwargs["output_path"], manifest)
    yield
    return manifest
preflight.run_preflight_subprocess = ProcessCheck(ready)
"""
WORKERS = """
[[worker]]
id = "a"
slot = 0
env = { DEMO_CONF = "one" }
[[worker]]
id = "b"
slot = 0
env = { DEMO_CONF = "two" }
"""
# From the first use of ``name`` on, the command cannot write to any file, as on a full disk.
FULL = """
import resource, sys
from pkcs11_check.core import file_runner
def full(function):
    def call(*args, **kwargs):
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, resource.RLIM_INFINITY))
        return function(*args, **kwargs)
    return call
if "pkcs11_check" in sys.orig_argv:
    file_runner.{name} = full(file_runner.{name})
"""
# The folder of the reports loses its write permission while the last file runs.
READ_ONLY = "def test_last(): os.chmod({folder!r}, 0o555)\n"
RUNS = {
    "auto": ["--isolation", "auto"],
    "none": ["--isolation", "none"],
    "workers": ["--isolation", "auto", "--worker-config", "workers.toml", "--workers", "2"],
}
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions and limits")
as_user = pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="root may write everywhere"
)


@pytest.fixture()
def folder(tmp_path: Path) -> Path:
    (tmp_path / "site").mkdir()
    (tmp_path / "site" / "sitecustomize.py").write_text(SITE, encoding="utf-8")
    (tmp_path / "dummy.so").write_text("", encoding="utf-8")
    (tmp_path / "workers.toml").write_text(WORKERS, encoding="utf-8")
    (tmp_path / "test_a.py").write_text("def test_first(): pass\n", encoding="utf-8")
    (tmp_path / "test_b.py").write_text("def test_last(): pass\n", encoding="utf-8")
    return tmp_path


def command(folder: Path, *args: str, place: str = ".") -> tuple[list[str], dict[str, str]]:
    """The command for the two files, with the module and the results in ``place``."""
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join([str(folder / "site"), os.environ.get("PYTHONPATH", "")]),
        "PYTHONDONTWRITEBYTECODE": "1",
        "COLUMNS": "500",
    }
    argv = [sys.executable, "-m", "pkcs11_check", "test", "--module", f"{place}/dummy.so"]
    argv += [
        "-o",
        "json",
        "--output-file",
        f"{place}/out/results.json",
        *args,
        "test_a.py",
        "test_b.py",
    ]
    return argv, env


def _run(folder: Path, *args: str, place: str = ".") -> subprocess.CompletedProcess[str]:
    argv, env = command(folder, *args, place=place)
    # The limit is the point of these tests: such a run used to go on for ever.
    return subprocess.run(
        argv,
        cwd=folder,
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="backslashreplace",  # the C locale passes the bytes of a name on
        timeout=240,
        check=False,
    )


def _assert_explained(done: subprocess.CompletedProcess[str], reason: str) -> None:
    assert done.returncode == 1, done.stderr
    assert "Traceback" not in done.stderr
    lines = [line for line in done.stderr.splitlines() if reason in line]
    assert all(line.startswith(("Error: ", "Warning: ")) for line in lines), done.stderr
    assert any(line.startswith("Error: ") for line in lines), done.stderr
    assert "out/results.json" in done.stderr


def _assert_resumable(folder: Path, done: subprocess.CompletedProcess[str]) -> None:
    assert ".pkcs11-check-isolation-state.json" in done.stderr
    assert "--resume" in done.stderr
    again = _run(folder, "--isolation", "auto", "--resume")
    assert again.returncode == 0, again.stderr
    summary = json.loads((folder / "out" / "results.json").read_text(encoding="utf-8"))["summary"]
    assert (summary["passed"], summary["incomplete"]) == (2, False)


@as_user
@pytest.mark.parametrize("mode", RUNS)
def test_a_folder_that_became_read_only(folder: Path, mode: str) -> None:
    out = folder / "out"
    (folder / "test_b.py").write_text(
        "import os\n" + READ_ONLY.format(folder=str(out)), encoding="utf-8"
    )
    try:
        done = _run(folder, *RUNS[mode])
    finally:
        out.chmod(0o755)
    _assert_explained(done, "Permission denied")
    if mode == "auto":
        _assert_resumable(folder, done)
    elif mode == "workers":
        assert "report-records" in done.stderr
        assert "--resume" not in done.stderr  # it is refused with several workers


@pytest.mark.parametrize(
    ("mode", "name"),
    [
        ("auto", "_write_final_reports"),
        ("auto", "write_isolated_json_report"),
        ("workers", "write_isolated_json_report"),
    ],
)
def test_a_disk_that_is_full_at_the_end(folder: Path, mode: str, name: str) -> None:
    site = folder / "site" / "sitecustomize.py"
    site.write_text(SITE + FULL.replace("{name}", name), encoding="utf-8")
    done = _run(folder, *RUNS[mode])
    _assert_explained(done, "File too large")
    site.write_text(SITE, encoding="utf-8")
    if mode == "auto":
        _assert_resumable(folder, done)


@pytest.mark.parametrize("mode", ["auto", "workers"])
def test_a_disk_that_gets_full_during_the_run(folder: Path, mode: str) -> None:
    site = folder / "site" / "sitecustomize.py"
    site.write_text(SITE + FULL.replace("{name}", "_record_result"), encoding="utf-8")
    done = _run(folder, *RUNS[mode])
    assert done.returncode == 1, done.stderr
    assert "Traceback" not in done.stderr
    assert "File too large" in done.stderr


@as_user
@pytest.mark.parametrize("mode", ["auto", "none"])
def test_a_folder_that_was_read_only_from_the_start(folder: Path, mode: str) -> None:
    (folder / "out").mkdir(mode=0o555)
    done = _run(folder, *RUNS[mode])
    assert done.returncode == 2, done.stderr  # no test ran
    assert "Traceback" not in done.stderr
    assert "Permission denied" in done.stderr


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs a device that is always full")
@pytest.mark.parametrize("linked", [True, False])
def test_the_error_names_the_file_that_could_not_be_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, linked: bool
) -> None:
    from pkcs11_check.core import _file_replace

    report = tmp_path / "results.json"
    if linked:
        report.symlink_to("/dev/full")
    else:
        write = Path.write_text
        monkeypatch.setattr(
            Path, "write_text", lambda _path, text, **more: write(Path("/dev/full"), text, **more)
        )
    with pytest.raises(OSError) as failed:
        _file_replace.write_whole_text(report, "text")
    assert str(failed.value).endswith(f": {str(report)!r}")


@pytest.fixture()
def odd(folder: Path) -> str:
    """A folder with a byte in its name that is not UTF-8. Python knows it as ``\\udce9``."""
    name = os.fsdecode(b"caf\xe9")
    try:
        (folder / name).mkdir()
    except OSError:
        pytest.skip("this file system has only UTF-8 names")
    (folder / "dummy.so").rename(folder / name / "dummy.so")
    return name


def _tool(folder: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "pkcs11_check", *args],
        cwd=folder,
        env=command(folder)[1],
        capture_output=True,
        encoding="utf-8",
        errors="backslashreplace",  # the C locale passes the bytes of a name on
        timeout=240,
        check=False,
    )


@pytest.mark.parametrize("mode", RUNS)
def test_a_path_that_is_not_utf8_loses_no_result(folder: Path, odd: str, mode: str) -> None:
    (folder / "test_b.py").write_text(
        f"def test_last(): raise RuntimeError('in ' + {odd!a})\n", encoding="utf-8"
    )
    out = folder / odd / "out"
    args = [*RUNS[mode], "--junit-file", f"{odd}/out/junit.xml"]

    def results() -> dict[str, object]:
        # Every file is UTF-8, and a reader gets the real text back.
        assert "\\udce9" in (out / "junit.xml").read_text(encoding="utf-8")
        assert "\\udce9" in (out / "report.jsonl").read_text(encoding="utf-8")
        payload = json.loads((out / "results.json").read_text(encoding="utf-8"))
        assert f"RuntimeError: in {odd}" in json.dumps(payload, ensure_ascii=False)
        counted = payload["summary"]
        assert (counted["passed"], counted["failed"], counted["incomplete"]) == (1, 1, False)
        return dict(payload)

    done = _run(folder, *args, place=odd)
    assert done.returncode == 1, done.stderr
    first = results()
    if mode == "auto":
        again = _run(folder, *args, "--resume", place=odd)
        assert again.returncode == 1, again.stderr
        assert results()["units"] == first["units"]
        path = f"{odd}/out/results.json"
        same = _tool(folder, "compare-results", path, path)
        assert same.returncode == 0, same.stdout + same.stderr


def test_a_path_that_is_not_utf8_can_be_printed(folder: Path, odd: str) -> None:
    done = _tool(folder, "state", f"{odd}/missing.json")
    assert "UnicodeEncodeError" not in done.stderr
    # The real byte in the C locale, the escaped character everywhere else.
    said = done.stdout + done.stderr
    assert "caf\\xe9/missing.json" in said or "caf\\udce9/missing.json" in said


@pytest.mark.parametrize("name", ["junit.xml", "quality.json"])
def test_another_report_that_cannot_be_written(folder: Path, name: str) -> None:
    (folder / "out" / name / "taken").mkdir(parents=True)
    done = _run(folder, *RUNS["auto"], "--junit-file", "out/junit.xml")
    assert done.returncode in (1, 2), done.stderr
    assert "Traceback" not in done.stderr
    assert any(
        line.startswith("Error: ") and f"out/{name}" in line for line in done.stderr.splitlines()
    ), done.stderr


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs a device that is always full")
@pytest.mark.parametrize("mode", ["auto", "workers"])
def test_an_output_that_is_full_does_not_stop_the_tests(folder: Path, mode: str) -> None:
    argv, env = command(folder, *RUNS[mode])
    with open("/dev/full", "w", encoding="utf-8") as full:
        subprocess.run(
            argv,
            cwd=folder,
            env=env,
            stdout=full,
            stderr=subprocess.PIPE,
            timeout=240,
            check=False,
        )
    summary = json.loads((folder / "out" / "results.json").read_text(encoding="utf-8"))["summary"]
    assert (summary["passed"], summary["total"], summary["incomplete"]) == (2, 2, False)


def test_a_circle_of_errors_does_not_stop_the_command_from_ending(folder: Path) -> None:
    """The traceback of a wrong program must end too, whatever raised the error."""
    site = SITE + (
        "from pkcs11_check.core import file_runner\n"
        "def broken(*args, **kwargs):\n"
        "    first, second = RuntimeError('one'), RuntimeError('two')\n"
        "    first.__cause__, second.__context__ = second, first\n"
        "    raise first\n"
        "file_runner._write_final_reports = broken\n"
    )
    (folder / "site" / "sitecustomize.py").write_text(site, encoding="utf-8")
    done = _run(folder, "--isolation", "auto")
    assert done.returncode == 1
    assert "RuntimeError: one" in done.stderr
