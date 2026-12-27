"""Which names a shard attempt folder accepts, and which ``--output-file`` may not take.

Four decisions read the names of the files a shard worker writes. They differ on purpose:
what a killed run may leave behind is not the same as what a caller may name. The table is
written by hand, not taken from the lists in the code.
"""

from __future__ import annotations

import io
from pathlib import Path
from types import SimpleNamespace

import pytest
import typer
from rich.console import Console

from pkcs11_check.cli import test_cmd as command
from pkcs11_check.cli.app import app
from pkcs11_check.core import file_runner
from pkcs11_check.core import shard_execution as shard
from pkcs11_check.core._run_guard import run_artifact_guard
from pkcs11_check.core._run_state import save_run_state
from pkcs11_check.core._run_units import FileRunState
from tests._plain_cli_runner import PlainCliRunner
from tests.test_shard_execution import HEX_B, _binding, _cli_root, _started

STATE = ".pkcs11-check-isolation-state.json"
_JOURNAL = f"{STATE}.{'0a' * 32}.recovery-counters.jsonl"

# Each row: may it lie beside a started receipt; may it lie in a folder without a receipt;
# is an output path that leads there refused; is it refused by its name before any work.
_OUTPUT = (True, False, True, True)
_LOCK = (True, True, True, True)
_LOCK_OF_NOTHING = (False, False, True, True)  # reserved, but no run takes this lock
_WRITER_TEMP = (True, True, True, False)
_TEMP = (True, True, False, False)
_COUNTERS = (True, False, False, False)
_FOREIGN = (False, False, False, False)

TABLE = {
    "outcomes.jsonl": _OUTPUT,
    "diagnostics.jsonl": _OUTPUT,
    "preflight-manifest.json": _OUTPUT,
    "pinned-pytest.ini": _OUTPUT,
    "report.jsonl": _OUTPUT,
    "quality.json": _OUTPUT,
    "coverage.json": _OUTPUT,
    "provisioning.json": _OUTPUT,
    "processes.jsonl": _OUTPUT,
    "shard-allowed": _OUTPUT,
    STATE: _OUTPUT,
    f"{STATE}.recovery.jsonl": _OUTPUT,
    f"{STATE}.collection.jsonl": _OUTPUT,
    f"{STATE}.preflight-counters.jsonl": _OUTPUT,
    f".{STATE}.report-records": _OUTPUT,
    # The usual result, and one that only this run is told to write.
    "results.json": (True, False, False, False),
    "mine.json": _FOREIGN,
    "report.jsonl.tmp": _WRITER_TEMP,
    f"{STATE}.tmp": _WRITER_TEMP,
    ".shard-receipt-a1b2.tmp": _TEMP,
    "results.json.tmp-12-0123abcd": _TEMP,
    "results.json.tmp-1x-0123abcd": _FOREIGN,
    "mine.json.tmp-12-0123abcd": _FOREIGN,
    "quality.json.tmp": _FOREIGN,
    f"{STATE}.counters": _COUNTERS,
    f"{STATE}.counters.0123abcd": _COUNTERS,
    f"{STATE}.counters.0123abcd.lock": _COUNTERS,
    f"{STATE}.counters.0123ABCD": _FOREIGN,
    _JOURNAL: _COUNTERS,
    f"{_JOURNAL}.lock": _FOREIGN,
    "results.json.lock": _LOCK,
    "report.jsonl.lock": _LOCK,
    "outcomes.jsonl.lock": _LOCK,
    "shard-receipt.json.lock": _LOCK,
    f"{STATE}.lock": _LOCK,
    "shard-allowed.lock": _LOCK_OF_NOTHING,
    f"{STATE}.recovery.jsonl.lock": _LOCK_OF_NOTHING,
    f".{STATE}.report-records.lock": _LOCK_OF_NOTHING,
    "report.jsonl.tmp.lock": (False, False, True, False),
    f"{STATE}.tmp.lock": (False, False, True, False),
    "mine.json.lock": _FOREIGN,
    "notes.txt": _FOREIGN,
}


@pytest.fixture
def binding(tmp_path: Path) -> shard.ShardBinding:
    return _binding(tmp_path)


def _start(binding: shard.ShardBinding, output: Path, *, resume: bool = False) -> tuple[int, str]:
    text = io.StringIO()
    code = command._run_planned_shard(
        binding=binding,
        module=output.with_name("no-module.so"),
        pin=None,
        so_pin=None,
        output_file=str(output),
        resume=resume,
        ignore_disabled_tests=False,
        started_at="2026-01-01T00:00:00+00:00",
        mono_start=0.0,
        console=Console(file=text, width=1000),
    )
    return code, text.getvalue()


def _wrote_before(folder: Path, name: str) -> None:
    """Save that the run of this attempt wrote the result of this name."""
    save_run_state(folder / STATE, FileRunState([], "", [], output_names=[name]))


def _may_lie_there(
    binding: shard.ShardBinding,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    *,
    started: bool,
    output: str,
) -> bool:
    folder = tmp_path / "attempt"
    folder.mkdir()
    if started:
        shard.write_shard_receipt(folder / "shard-receipt.json", _started(binding))
    (folder / name).write_text("", encoding="utf-8")
    if started and name == output != "results.json":
        _wrote_before(folder, name)
    admit = shard.admit_attempt_dir
    answers: list[bool] = []

    def record(*args: object, **options: object) -> str:
        try:
            answers.append(admit(*args, **options) == ("resume" if started else "new"))  # type: ignore[arg-type]
        except shard.ShardAdmissionError as refusal:
            assert "foreign entries" in str(refusal) and name in str(refusal)
            answers.append(False)
        raise shard.ShardAdmissionError("the question is answered")

    monkeypatch.setattr(shard, "admit_attempt_dir", record)
    # The content of a saved state is another check.
    monkeypatch.setattr(command, "_unusable_state_reason", lambda _path: None)
    code, text = _start(binding, folder / output, resume=started)
    assert code == 2 and "the question is answered" in text
    (answer,) = answers
    return answer


@pytest.mark.parametrize(("name", "row"), TABLE.items(), ids=list(TABLE))
def test_what_may_lie_beside_a_started_receipt(binding, tmp_path, monkeypatch, name, row) -> None:
    found = _may_lie_there(
        binding, tmp_path, monkeypatch, name, started=True, output="results.json"
    )
    assert found is row[0]


@pytest.mark.parametrize(("name", "row"), TABLE.items(), ids=list(TABLE))
def test_what_may_lie_in_a_folder_without_a_receipt(
    binding, tmp_path, monkeypatch, name, row
) -> None:
    found = _may_lie_there(
        binding, tmp_path, monkeypatch, name, started=False, output="results.json"
    )
    assert found is row[1]


@pytest.mark.parametrize(
    ("name", "beside_receipt", "in_new_folder"),
    [
        ("mine.json", True, False),
        ("mine.json.lock", True, True),
        ("mine.json.tmp-12-0123abcd", True, True),
        ("results.json", True, False),
        ("results.json.lock", True, True),
        ("results.json.tmp-12-0123abcd", False, False),
        ("other.json", False, False),
    ],
)
@pytest.mark.parametrize("started", [True, False], ids=["started", "new"])
def test_a_run_with_its_own_result_name_finds_its_own_files(
    binding, tmp_path, monkeypatch, name, beside_receipt, in_new_folder, started
) -> None:
    found = _may_lie_there(
        binding, tmp_path, monkeypatch, name, started=started, output="mine.json"
    )
    assert found is (beside_receipt if started else in_new_folder)


def _path_is_refused(
    binding: shard.ShardBinding, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> bool:
    began: list[bool] = []

    def begin(*_args: object) -> None:
        began.append(True)
        raise OSError("the first write of the run")

    monkeypatch.setattr(shard, "admit_attempt_dir", lambda *_args, **_options: "new")
    monkeypatch.setattr(shard, "write_shard_receipt", begin)
    try:
        code, text = _start(binding, tmp_path / "attempt" / name)
    except typer.Exit:
        assert began
        return False
    assert code == 2 and "resolves to a shard attempt artifact" in text and not began
    return True


@pytest.mark.parametrize(
    ("name", "row"),
    [*TABLE.items(), ("shard-receipt.json", _OUTPUT)],
    ids=[*TABLE, "shard-receipt.json"],
)
def test_which_output_paths_are_refused(binding, tmp_path, monkeypatch, name, row) -> None:
    assert _path_is_refused(binding, tmp_path, monkeypatch, name) is row[2]


def _name_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> bool:
    _cli_root(tmp_path, monkeypatch)
    started: list[str] = []

    def begin(**options: object) -> int:
        started.append(str(options["output_file"]))
        return 0

    monkeypatch.setattr(command, "_run_planned_shard", begin)
    output = tmp_path / "attempt" / name
    options = {
        "--module": "/nonexistent.so",
        "--shard-plan": str(tmp_path / "plan"),
        "--shard-index": "0",
        "--shard-attempt-id": "attempt-1",
        "--shard-resource-id": "runner-a",
        "--runtime-equivalence-sha256": HEX_B,
        "--isolation": "file",
        "--output": "json",
        "--output-file": str(output),
    }
    result = PlainCliRunner().invoke(
        app, ["test", *(word for pair in options.items() for word in pair)]
    )
    if not started:
        assert result.exit_code == 2, result.output
        assert "must not name a shard attempt artifact" in " ".join(result.output.split())
        return True
    assert (result.exit_code, started) == (0, [str(output)]), result.output
    return False


@pytest.mark.parametrize(
    ("name", "row"),
    [*TABLE.items(), ("shard-receipt.json", _OUTPUT)],
    ids=[*TABLE, "shard-receipt.json"],
)
def test_which_output_names_are_refused_before_any_work(
    binding, tmp_path, monkeypatch, name, row
) -> None:
    assert _name_is_refused(tmp_path, monkeypatch, name) is row[3]


def test_every_decision_sees_a_new_output(binding, tmp_path, monkeypatch) -> None:
    name = "new-output.json"
    monkeypatch.setattr(shard, "WORKER_OUTPUT_NAMES", shard.WORKER_OUTPUT_NAMES | {name})
    beside, fresh, path = (tmp_path / folder for folder in ("beside", "fresh", "path"))
    for folder in (beside, fresh, path):
        folder.mkdir()
    found = []
    for folder, started in ((beside, True), (fresh, False)):
        with monkeypatch.context() as patch:
            found.append(
                _may_lie_there(binding, folder, patch, name, started=started, output="results.json")
            )
    with monkeypatch.context() as patch:
        found.append(_path_is_refused(binding, path, patch, name))
    found.append(_name_is_refused(tmp_path, monkeypatch, name))
    assert tuple(found) == _OUTPUT


def _names(folder: Path) -> set[str]:
    return {entry.name for entry in folder.iterdir()} if folder.exists() else set()


def _begins(binding: shard.ShardBinding, output: Path, *, resume: bool = False) -> bool:
    """Whether the run gets past every refusal: this one then ends for want of a module."""
    code, text = _start(binding, output, resume=resume)
    assert code == 3 or "foreign entries" in text, text
    return code == 3


@pytest.mark.parametrize(
    "name", [name for name, row in TABLE.items() if row[2]] + ["shard-receipt.json"]
)
def test_a_refused_output_name_leaves_nothing_behind(binding, tmp_path, name) -> None:
    folder = tmp_path / "attempt"
    code, text = _start(binding, folder / name)
    assert code == 2 and "resolves to a shard attempt artifact" in text
    assert not folder.exists()
    assert _begins(binding, folder / "results.json")


@pytest.mark.parametrize("resume", [True, False], ids=["resume", "no-resume"])
def test_a_refused_attempt_folder_gets_no_lock_for_the_other_name(
    binding, tmp_path, resume
) -> None:
    folder = tmp_path / "attempt"
    shard.write_shard_receipt(folder / "shard-receipt.json", _started(binding))
    (folder / "mine.json").write_text("{}", encoding="utf-8")
    code, text = _start(binding, folder / "other.json", resume=resume)
    assert code == 2 and "foreign entries: ['mine.json']" in text
    assert "other.json.lock" not in _names(folder)
    _wrote_before(folder, "mine.json")
    assert _begins(binding, folder / "mine.json", resume=True)


def _foreign_state(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(file_runner, "_is_foreign_state", lambda *_args: True)


def _foreign_counters(monkeypatch: pytest.MonkeyPatch) -> None:
    saved = SimpleNamespace(counters_dir="/elsewhere")
    monkeypatch.setattr(file_runner, "_is_foreign_state", lambda *_args: False)
    monkeypatch.setattr(command, "load_run_state", lambda _path: saved)


def _failed_barrier(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(command, "prepare_resume", lambda *_args, **_options: {})


@pytest.mark.parametrize(
    ("spoil", "reason"),
    [
        (_foreign_state, "belongs to a different module run"),
        (_foreign_counters, "refusing to resume"),
        (_failed_barrier, "counter resume barrier failed"),
    ],
)
def test_a_refused_resume_leaves_no_lock_for_a_new_name(
    binding, tmp_path, monkeypatch, spoil, reason
) -> None:
    folder = tmp_path / "attempt"
    shard.write_shard_receipt(folder / "shard-receipt.json", _started(binding))
    module = folder / "no-module.so"  # the module path of _start
    with monkeypatch.context() as patch:
        patch.setattr(
            Path, "is_file", lambda path, _is_file=Path.is_file: path == module or _is_file(path)
        )
        patch.setattr(shard, "shard_file_sha256", lambda _path: binding.plan.module_sha256)
        spoil(patch)
        code, text = _start(binding, folder / "mine.json", resume=True)
    assert code == 2 and reason in text, text
    assert "mine.json.lock" not in _names(folder)
    assert _begins(binding, folder / "results.json", resume=True)


def test_a_busy_attempt_gets_no_lock_for_another_name(binding, tmp_path) -> None:
    folder = tmp_path / "attempt"
    # This name comes before the state file in the order in which locks are taken.
    with run_artifact_guard(folder / STATE):
        code, text = _start(binding, folder / ".a.json")
    assert code == 2 and "another run holds the artifact guard" in text
    assert _names(folder) == {f"{STATE}.lock"}


@pytest.mark.parametrize("started", [True, False], ids=["started", "new"])
def test_a_result_that_another_run_writes_is_still_refused(binding, tmp_path, started) -> None:
    folder = tmp_path / "attempt"
    if started:
        shard.write_shard_receipt(folder / "shard-receipt.json", _started(binding))
    with run_artifact_guard(folder / "mine.json"):
        code, text = _start(binding, folder / "mine.json", resume=started)
    assert code == 2 and "another run holds the artifact guard" in text
    assert ("shard-receipt.json" in _names(folder)) is started
    assert _begins(binding, folder / "mine.json", resume=started)
