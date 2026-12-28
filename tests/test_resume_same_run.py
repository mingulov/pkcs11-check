"""``--resume`` continues the saved run, and refuses a command that asks for another one."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli._resume import choice_of_run, why_not_the_saved_run
from pkcs11_check.cli.app import app
from pkcs11_check.core._run_state import load_run_state
from pkcs11_check.core._run_units import FileRunState
from pkcs11_check.core.preflight import CapabilityManifest, save_manifest
from tests._plain_cli_runner import PlainCliRunner

pytestmark = pytest.mark.timeout(300)


def ready(module: Path, *, output_path: Path, **options: Any) -> CapabilityManifest:
    """The answer of a working module to the capability check."""
    manifest = CapabilityManifest(
        status="ok",
        module_path=str(module),
        requested_interface="auto",
        interface_version="3.2",
        slot_index=options["slot"],
        slot_count=1,
        mechanisms=[],
    )
    save_manifest(output_path, manifest)
    return manifest


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Run the command on two small test files, in real test processes."""

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("P11TEST_PIN", raising=False)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", ready)
    (tmp_path / "module.so").write_bytes(b"")
    (tmp_path / "test_good.py").write_text("def test_good(): pass\n", encoding="utf-8")
    (tmp_path / "test_bad.py").write_text("def test_bad(): assert False\n", encoding="utf-8")

    def command(*args: str) -> tuple[int, str, dict[str, int]]:
        options = ["--module", "module.so", "--output", "json", "--output-file", "results.json"]
        result = PlainCliRunner().invoke(app, ["test", *options, *args], env={"COLUMNS": "1000"})
        assert (tmp_path / "results.json").exists(), result.output
        results = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
        return result.exit_code, result.output, results["summary"]

    return command


@pytest.mark.parametrize(
    ("args", "says"),
    [
        (["test_good.py", "test_bad.py"], "which did not run {0}test_bad.py; "),
        (["test_bad.py"], "which also ran {0}test_good.py and did not run {0}test_bad.py; "),
        (["--isolation", "file"], "which used --isolation auto (now --isolation file); "),
        (["--match", "good"], "which used no --match (now --match good); "),
        (["--skip-slow"], "which used no --skip-slow; "),
    ],
)
def test_another_choice_of_tests_is_refused(
    run: Any, tmp_path: Path, args: list[str], says: str
) -> None:
    assert run("test_good.py")[0] == 0
    saved = (tmp_path / ".pkcs11-check-isolation-state.json").read_bytes()
    code, output, _summary = run("--resume", *args)
    assert code == 2, output
    folder = str(tmp_path).replace("\\", "/") + "/"
    assert says.format(folder) in output
    assert "repeat the saved command, or start again without --resume" in output
    assert (tmp_path / ".pkcs11-check-isolation-state.json").read_bytes() == saved


def test_without_files_it_continues_the_saved_run(run: Any, tmp_path: Path) -> None:
    code, _output, _summary = run("--stop-on-failure", "test_bad.py", "test_good.py")
    assert code == 1
    code, output, summary = run("--resume")
    assert code == 1
    assert "(1/2 units pending)" in output
    assert (summary["passed"], summary["failed"], summary["total"]) == (1, 1, 2)


@pytest.mark.parametrize("again", [[], ["test_bad.py", "test_good.py"], ["absolute"]])
@pytest.mark.parametrize("isolation", ["file", "test"])
def test_it_also_continues_a_run_with_another_isolation(
    run: Any, tmp_path: Path, isolation: str, again: list[str]
) -> None:
    """The saved units have the spelling of the first command, whatever the second one has."""
    options = ("--isolation", isolation)
    code, output, _summary = run(*options, "--stop-on-failure", "test_bad.py", "test_good.py")
    assert code == 1, output
    if again == ["absolute"]:
        again = [os.path.join(tmp_path, name) for name in ("test_bad.py", "test_good.py")]
    code, output, summary = run(*options, "--resume", *again)
    assert code == 1, output
    assert (summary["passed"], summary["failed"], summary["total"]) == (1, 1, 2)


def test_the_same_files_in_another_order_or_folder_are_the_same_run(
    run: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert run("test_good.py", "test_bad.py")[0] == 1
    code, output, _summary = run("--resume", "test_bad.py", os.path.join(tmp_path, "test_good.py"))
    assert code == 1
    assert "Nothing to do" in output


def test_a_run_that_starts_with_resume_can_be_resumed(run: Any, tmp_path: Path) -> None:
    assert run("--resume", "test_good.py")[0] == 0
    state = load_run_state(tmp_path / ".pkcs11-check-isolation-state.json")
    assert state is not None and state.choice is not None
    assert run("--resume", "test_bad.py")[0] == 2


def _choice(*files: str) -> dict[str, Any]:
    return choice_of_run(isolation="auto", targets=files)


def test_some_files_of_a_run_of_all_files_are_another_run() -> None:
    state = FileRunState(["a.py"], "", [], choice=_choice())
    assert "all test files (now only some)" in str(why_not_the_saved_run(state, _choice("a.py")))
    assert why_not_the_saved_run(state, _choice()) is None


@pytest.mark.parametrize(
    ("files", "same"),
    [
        (["a.py", "b.py"], True),
        ([".", "sub"], False),
        (["."], True),
        ([], True),
        (["a.py"], False),
        (["a.py", "b.py", "c.py"], False),
    ],
)
def test_a_state_of_an_earlier_release_is_judged_by_its_units(files: list[str], same: bool) -> None:
    state = FileRunState(["a.py", "b.py::test_one"], "", [])
    assert (why_not_the_saved_run(state, _choice(*files)) is None) is same


def test_a_long_list_of_files_is_shortened() -> None:
    state = FileRunState([], "", [], choice=_choice(*(f"{n}.py" for n in range(8))))
    assert " and 2 more" in str(why_not_the_saved_run(state, _choice("0.py")))
