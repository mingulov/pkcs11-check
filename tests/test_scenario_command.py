"""`pkcs11-check scenario`: child processes, the report, and the fetched archive."""

from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import fetch_cmd, scenario_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.scenario import runner as scenario_runner
from pkcs11_check.scenario import source
from pkcs11_check.scenario.report import VERSION, exit_code, text_lines
from pkcs11_check.scenario.runner import Target, TargetError, read_case
from tests import _scenario_module
from tests._plain_cli_runner import PlainCliRunner
from tests._scenario_module import PIN, SECRET
from tests.test_scenario_interpreter import (
    FIRST,
    OPEN_FIRST,
    SLOT_LIST,
    read_label,
    search,
    session_info,
    sign,
)
from tests.test_scenario_reader import OPEN, SESSION, document, pair

START, END = pair("C_Initialize"), pair("C_Finalize")
LOGIN = pair("C_Login", SESSION + '<UserType value="USER"/><Pin value="${Pin}"/>')
INFO = (START, SLOT_LIST, OPEN_FIRST, session_info(), END)


def target(tmp_path: Path, behaviour: str = "", **options: Any) -> Target:
    module = tmp_path / "module.bin"
    module.write_bytes(b"module")
    worker = (sys.executable, str(Path(_scenario_module.__file__)), behaviour)
    return Target(module, worker=worker, **options)


def run(goal: Target, *documents: bytes, **options: Any) -> dict[str, Any]:
    cases = []
    for number, data in enumerate(documents):
        path = goal.module.parent / f"case-{number}.xml"
        path.write_bytes(data)
        cases.append(read_case(path))
    return scenario_runner.run(goal, cases, **options)


def test_the_name_of_the_file_changes_nothing_and_an_expectation_names_its_step(
    tmp_path: Path,
) -> None:
    same = document(*INFO)
    wrong = document(START, SLOT_LIST, OPEN_FIRST, session_info("RO_PUBLIC_SESSION"), END)
    report = run(target(tmp_path), same, same, wrong)
    first, second, third = report["cases"]
    assert first | {"file": ""} == second | {"file": ""}
    assert first["verdict"] == "passed"
    assert third["verdict"] == "failed"
    assert third["reason"].startswith("step 5, C_GetSessionInfo: ")
    assert [step["status"] for step in third["steps"]].count("failed") == 1
    assert exit_code(report) == 1


@pytest.mark.parametrize(
    ("behaviour", "verdict"), [("abort", "crashed"), ("exit", "crashed"), ("hang", "hung")]
)
def test_the_end_of_the_process_belongs_to_the_step_that_was_running(
    tmp_path: Path, behaviour: str, verdict: str
) -> None:
    # The system may need a while to end a crashed process on a busy machine.
    limit = 15 if behaviour == "hang" else 120
    goal = target(tmp_path, f"C_GetSessionInfo={behaviour}", timeout=limit)
    report = run(goal, document(*INFO), document(START, END))
    case, other = report["cases"]
    assert case["verdict"] == verdict
    assert "step 5, C_GetSessionInfo" in case["reason"]
    assert [step["status"] for step in case["steps"]] == ["passed"] * 4 + [verdict, "not_run"]
    assert other["verdict"] == "passed"


@pytest.mark.parametrize("held", [2, 1000], ids=["for a moment", "for good"])
def test_a_file_that_the_ended_process_still_holds_does_not_end_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, held: int
) -> None:
    """On Windows a file cannot be removed while another process has it open."""
    tries = []
    unlink = Path.unlink

    def refuse(path: Path, *arguments: Any, **options: Any) -> None:
        if path.name == "progress.jsonl":
            tries.append(path)
            if len(tries) <= held:
                raise PermissionError(13, "used by another process")
        unlink(path, *arguments, **options)

    monkeypatch.setattr(Path, "unlink", refuse)
    monkeypatch.setattr(scenario_runner, "_FREE_SECONDS", 0.5)
    scenario_runner.remove_when_free(progress := tmp_path / "progress.jsonl")
    assert not tries  # It is not there.
    progress.touch()
    scenario_runner.remove_when_free(progress)
    assert progress.exists() == (held == 1000)
    assert len(tries) > 2


def test_a_crash_while_the_slot_is_looked_for_runs_no_scenario(tmp_path: Path) -> None:
    with pytest.raises(TargetError, match="C_GetSlotList"):
        run(target(tmp_path, "C_GetSlotList=abort"), document(*INFO))


def test_a_crash_after_the_last_call_names_no_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    child = scenario_runner._Child([{"slot_id": 1}], -11, False)
    monkeypatch.setattr(scenario_runner, "_start", lambda *_a, **_k: child)
    with pytest.raises(TargetError, match="after the last call") as caught:
        scenario_runner.find_slot(target(tmp_path, ""))
    assert "None" not in str(caught.value)


def test_only_a_wrong_choice_of_the_slot_is_a_mistake_in_the_options(tmp_path: Path) -> None:
    for behaviour, options, is_selection in (
        ("", {"slot": 7}, True),
        ("", {"uri": "pkcs11:token=no-such-token"}, True),
        ("C_GetSlotList=refuse", {}, False),
        ("C_GetSlotList=refuse", {"uri": "pkcs11:token=no-such-token"}, False),
    ):
        with pytest.raises(TargetError) as caught:
            run(target(tmp_path, behaviour, **options), document(*INFO))
        assert (behaviour, options, caught.value.is_selection) == (behaviour, options, is_selection)


def test_a_fault_of_the_command_is_no_verdict_about_the_module(tmp_path: Path) -> None:
    report = run(target(tmp_path, "C_GetSessionInfo=raise"), document(*INFO))
    assert report["cases"][0]["verdict"] == "error"
    assert PIN.decode() not in json.dumps(report)


def test_an_empty_second_search_is_reported_as_a_missing_object(tmp_path: Path) -> None:
    steps = (START, OPEN, search("a"), search("b"), sign(), END)
    case = run(target(tmp_path, "search=empty"), document(*steps))["cases"][0]
    assert case["verdict"] == "incomplete"
    assert case["reason"].startswith("step 7, C_FindObjects: the token has no object")


def test_missing_options_are_named_and_nothing_is_loaded(tmp_path: Path) -> None:
    goal = target(tmp_path, "C_Initialize=abort")
    init = pair("C_InitPIN", SESSION + '<Pin value="${Pin}"/>')
    template = '<Template><Attribute type="TOKEN" value="true"/></Template>'
    store = pair("C_CreateObject", SESSION + template)
    report = run(goal, document(OPEN, LOGIN), document(OPEN, init), document(OPEN, store))
    assert [case["verdict"] for case in report["cases"]] == ["incomplete"] * 3
    assert "C_CreateObject" in report["cases"][2]["reason"]
    assert "--destructive" in report["cases"][2]["reason"]
    assert "P11TEST_PIN" in report["cases"][0]["reason"]
    assert "--destructive" in report["cases"][1]["reason"]
    assert exit_code(report) == 1


def test_a_refused_pin_is_not_tried_again(tmp_path: Path) -> None:
    data = document(START, OPEN, LOGIN, END)
    first, second = run(target(tmp_path, pin=b"wrong"), data, data)["cases"]
    assert first["reason"].endswith("CKR_PIN_INCORRECT")
    assert {step["status"] for step in second["steps"]} == {"not_run"}


def test_no_pin_and_no_key_bytes_are_in_the_report(tmp_path: Path) -> None:
    template = '<Template><Attribute type="VALUE" {}/></Template>'
    wanted = "ab" * 32
    read = pair(
        "C_GetAttributeValue",
        SESSION + FIRST + template.format('length="64"'),
        template.format(f'value="{wanted}"'),
    )
    token = pair(
        "C_GetTokenInfo", '<SlotID value="7"/>', '<TokenInfo><Label value="other"/></TokenInfo>'
    )
    data = document(START, token, OPEN, LOGIN, search("a"), read, END)
    report = run(target(tmp_path, pin=PIN), data)
    text = json.dumps(report) + "\n".join(text_lines(report))
    assert report["cases"][0]["verdict"] == "passed"
    assert "TokenInfo.Label" in text
    for secret in (PIN.decode(), PIN.hex(), wanted[:8], SECRET.hex()[:8]):
        assert secret not in text


def _values(report: dict[str, Any]) -> list[tuple[str, str]]:
    steps = [step for case in report["cases"] for step in case["steps"]]
    rows = [row for step in steps for row in (*step["differences"], *step["variations"])]
    return [(row["expected"], row["observed"]) for row in rows if row["item"] != "return value"]


def test_the_report_does_not_tell_which_of_many_values_has_the_pin(tmp_path: Path) -> None:
    """One gap among many candidates would name the PIN."""
    guesses = ("guess-one", PIN.decode(), "guess-two")
    files = [document(START, OPEN, LOGIN, search("a"), read_label(each), END) for each in guesses]
    stored = [document(*INFO).replace(b"RW_PUBLIC", b"RO_PUBLIC")]
    report = run(target(tmp_path, pin=PIN), *files, *stored)
    assert set(_values(report)) == {("not shown", "not shown")}
    assert len(_values(report)) >= len(files + stored)
    assert report["values_hidden"] is True
    assert "no value is shown, because one of them contains a PIN" in "\n".join(text_lines(report))


def test_a_file_without_a_login_hides_the_pin_too(tmp_path: Path) -> None:
    token = pair(
        "C_GetTokenInfo", '<SlotID value="7"/>', '<TokenInfo><Label value="other"/></TokenInfo>'
    )
    data = document(START, token, END)
    for pins in ({"pin": PIN}, {"so_pin": PIN}):
        report = run(target(tmp_path, **pins), data)
        assert PIN.decode() not in json.dumps(report)
        assert report["values_hidden"] is True
    # Nobody gave a PIN: the label is a text like any other one.
    report = run(target(tmp_path), data)
    assert report["values_hidden"] is False
    assert _values(report) == [("'other'", f"'{PIN.decode()}'")]


def test_a_pin_across_the_end_of_a_shown_text_is_seen(tmp_path: Path) -> None:
    """The process that calls the module does not know this PIN: its file needs none."""
    pin = b"plainPIN7788990011"
    for place, hidden in ((72, True), (300, True), (None, False)):
        text = "x" * 400 if place is None else "x" * place + pin.decode() + "y" * 40
        data = document(START, OPEN, search("a"), read_label(text), END)
        report = run(target(tmp_path, pin=pin), data)
        said = json.dumps(report)
        assert report["values_hidden"] is hidden, place
        assert "plainPIN" not in said
        assert "x" * 81 not in said
        assert hidden or f"'{'x' * 80}...'" in said


def _read_id(expected: bytes) -> str:
    template = '<Template><Attribute type="ID" {}/></Template>'
    return pair(
        "C_GetAttributeValue",
        SESSION + FIRST + template.format('length="64"'),
        template.format(f'value="{expected.hex()}"'),
    )


@pytest.mark.parametrize("start", [0, 1, 12, 20])
def test_a_pin_in_public_bytes_is_seen(tmp_path: Path, start: int) -> None:
    """The report shows 16 bytes in hexadecimal. The file needs no PIN, so its process has none."""
    pin = SECRET[start : start + 8]  # the module has these bytes as the ID of the key
    data = document(START, OPEN, search("a"), _read_id(b"\0"), END)
    for pins in ({"pin": pin}, {"so_pin": pin}):
        report = run(target(tmp_path, **pins), data)
        assert report["values_hidden"] is True
        assert _values(report) == [("not shown", "not shown")]
    report = run(target(tmp_path, pin=b"another-one"), data)
    assert report["values_hidden"] is False
    assert _values(report) == [("00 (1 bytes)", f"{SECRET[:16].hex()}... (32 bytes)")]


def test_values_that_look_the_same_in_the_report_name_the_first_difference(tmp_path: Path) -> None:
    label = "a" + "x" * 98 + "y"  # the module has 99 times "x"
    ids = _read_id(SECRET[:20] + bytes(12))
    data = document(START, OPEN, search("a"), ids, read_label(label).replace('"64"', '"128"'), END)
    first, second = _values(run(target(tmp_path, "label=long"), data))
    assert first == (
        f"{SECRET[:16].hex()}... (32 bytes)",
        f"{SECRET[:16].hex()}... (32 bytes); first difference at byte 20",
    )
    shown = f"'a{'x' * 79}...'"
    assert second == (shown, f"{shown}; first difference at byte 99")


def test_a_refused_call_keeps_its_return_values_when_the_others_are_hidden(tmp_path: Path) -> None:
    label = document(START, OPEN, LOGIN, search("a"), read_label(PIN.decode()), END)
    refused = document(START, pair("C_Finalize", rv="GENERAL_ERROR"))
    case = run(target(tmp_path, pin=PIN), label, refused)["cases"][1]
    row = case["steps"][1]["differences"][0]
    assert (row["expected"], row["observed"]) == ("CKR_GENERAL_ERROR", "CKR_OK")


def test_a_wrong_file_is_an_error_of_the_file(tmp_path: Path) -> None:
    report = run(target(tmp_path), b"<PKCS11>", document(*INFO))
    assert [case["verdict"] for case in report["cases"]] == ["error", "passed"]
    assert exit_code(report) == 2


def command(*arguments: str) -> Any:
    return PlainCliRunner().invoke(app, ["scenario", *arguments])


def test_a_saved_report_shows_the_same_text_without_a_module(tmp_path: Path) -> None:
    report = run(
        target(tmp_path), document(*INFO), document(START, OPEN, search("a"), read_label("x"))
    )
    saved = tmp_path / "report.json"
    saved.write_text(json.dumps(report), encoding="utf-8")
    shown = command("--report", str(saved))
    assert shown.exit_code == 1
    assert shown.stdout.splitlines() == text_lines(report)
    assert "attribute LABEL: expected 'x', got 'public'" in shown.stdout
    again = command("--report", str(saved), "--output", "json")
    assert json.loads(again.stdout) == report
    copy = tmp_path / "copy.json"
    refused = command("--report", str(saved), "--output-file", str(copy))
    assert refused.exit_code == 2 and "--output-file" in refused.stderr
    assert not copy.exists()


def test_an_expected_refusal_stops_later_files_even_after_a_crash(tmp_path: Path) -> None:
    refusal = LOGIN.replace('rv="OK"', 'rv="PIN_INCORRECT"')
    first = document(START, OPEN, refusal, session_info_of_session(), END)
    goal = target(tmp_path, "C_GetSessionInfo=abort", pin=b"wrong", so_pin=b"officer")
    officer = LOGIN.replace('"USER"', '"SO"').replace('rv="OK"', 'rv="PIN_INCORRECT"')
    one, two, three = run(goal, first, first, document(START, OPEN, officer, END))["cases"]
    assert one["verdict"] == "crashed"
    assert two["verdict"] == "incomplete"
    assert {step["status"] for step in two["steps"]} == {"not_run"}
    assert three["verdict"] == "passed"


@pytest.mark.parametrize("behaviour", ["abort", "exit", "hang", "raise"])
def test_a_login_without_an_answer_is_not_made_again(tmp_path: Path, behaviour: str) -> None:
    data = document(START, OPEN, LOGIN, END)
    officer = document(START, OPEN, LOGIN.replace('"USER"', '"SO"'), END)
    goal = target(tmp_path, f"C_Login={behaviour}", pin=PIN, so_pin=PIN, timeout=6)
    one, two, three = run(goal, data, data, officer)["cases"]
    assert one["verdict"] in ("crashed", "hung", "error")
    assert two["verdict"] == "incomplete"
    assert {step["status"] for step in two["steps"]} == {"not_run"}
    assert three["verdict"] == one["verdict"]  # It has another PIN.


def test_a_login_that_worked_is_made_in_the_next_file(tmp_path: Path) -> None:
    data = document(START, OPEN, LOGIN, END)
    cases = run(target(tmp_path, pin=PIN), data, data)["cases"]
    assert [case["verdict"] for case in cases] == ["passed", "passed"]


def session_info_of_session() -> str:
    return pair("C_GetSessionInfo", SESSION)


def test_the_report_names_token_objects_after_a_crash(tmp_path: Path) -> None:
    template = '<Template><Attribute type="TOKEN" value="true"/></Template>'
    made = pair("C_CreateObject", SESSION + template, '<Object value="${Object}"/>')
    data = document(START, OPEN, made, session_info_of_session(), END)
    report = run(target(tmp_path, "C_GetSessionInfo=abort"), data, destructive=True)
    assert report["cases"][0]["objects_left"] == [
        {"step": 3, "call": "C_CreateObject", "item": "Object", "label": ""}
    ]
    assert "  may be left on the token: Object of step 3 (C_CreateObject)" in text_lines(report)


@pytest.mark.parametrize("destructive", [False, True])
def test_a_found_object_is_destroyed_only_with_the_option(
    tmp_path: Path, destructive: bool
) -> None:
    gone = pair("C_DestroyObject", SESSION + FIRST)
    report = run(
        target(tmp_path), document(START, OPEN, search("a"), gone, END), destructive=destructive
    )
    case = report["cases"][0]
    assert case["verdict"] == ("passed" if destructive else "incomplete")
    assert ("--destructive" in case["reason"]) is not destructive


@pytest.mark.parametrize(
    "change",
    [
        {"version": VERSION + 1},
        {"kind": "other"},
        {"cases": [{}]},
        {"cases": []},
        {"target": None},
    ],
)
def test_another_version_or_a_damaged_report_is_refused(
    tmp_path: Path, change: dict[str, Any]
) -> None:
    report = run(target(tmp_path), document(*INFO))
    saved = tmp_path / "report.json"
    saved.write_text(json.dumps(report | change), encoding="utf-8")
    assert command("--report", str(saved)).exit_code == 2


@pytest.mark.parametrize("status", ["not_run", "failed", None])
def test_a_report_that_calls_an_unfinished_case_passed_is_refused(
    tmp_path: Path, status: str | None
) -> None:
    report = run(target(tmp_path), document(*INFO))
    case = report["cases"][0]
    if status is None:
        case["steps"] = []
    else:
        case["steps"][2]["status"] = status
    saved = tmp_path / "report.json"
    saved.write_text(json.dumps(report), encoding="utf-8")
    result = command("--report", str(saved))
    assert result.exit_code == 2
    assert "is damaged" in result.stderr


def test_the_command_needs_a_file_and_a_module(tmp_path: Path) -> None:
    assert command().exit_code == 2
    case = tmp_path / "case.xml"
    case.write_bytes(document(*INFO))
    assert command(str(case)).exit_code == 2
    assert command(str(case), "--module", str(tmp_path / "none.so")).exit_code == 3
    broken = tmp_path / "broken.so"
    broken.write_bytes(b"not a library")
    result = command(str(case), "--module", str(broken))
    assert result.exit_code == 3
    assert "cannot be loaded" in result.stderr


@pytest.mark.parametrize(("options", "slot"), [((), 0), (("--slot", "2"), 2)])
@pytest.mark.parametrize("place", ["variable", "file"])
def test_only_the_option_chooses_the_slot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    place: str,
    options: tuple[str, ...],
    slot: int,
) -> None:
    """As for `doctor`, `test` and `profile`: no scenario reaches another token than they do."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("P11TEST_SLOT", raising=False)
    if place == "variable":
        monkeypatch.setenv("P11TEST_SLOT", "1")
    else:
        (tmp_path / "pkcs11_check.toml").write_text("slot = 1\n", encoding="utf-8")
    seen: list[Target] = []

    def stop(goal: Target, *_: Any, **__: Any) -> dict[str, Any]:
        seen.append(goal)
        raise TargetError("not needed here", is_selection=True)

    monkeypatch.setattr(scenario_cmd, "run", stop)
    case, module = tmp_path / "case.xml", tmp_path / "module.so"
    case.write_bytes(document(*INFO))
    module.write_bytes(b"module")
    result = command(str(case), "--module", str(module), *options)
    assert [goal.slot for goal in seen] == [slot]
    assert "only --slot applies" in result.stderr


def _case_and_module(tmp_path: Path) -> list[str]:
    case, module = tmp_path / "case.xml", tmp_path / "module.so"
    case.write_bytes(document(*INFO))
    module.write_bytes(b"module")
    return [str(case), "--module", str(module)]


def test_a_report_that_cannot_be_written_is_noticed_before_the_first_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_: Any, **__: Any) -> Any:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(scenario_cmd, "run", lambda *_, **__: pytest.fail("the module was used"))
    monkeypatch.setattr(scenario_cmd.tempfile, "NamedTemporaryFile", refuse)
    result = command(*_case_and_module(tmp_path), "--output-file", str(tmp_path / "report.json"))
    assert result.exit_code == 2
    assert "Permission denied" in result.stderr


def test_the_verdict_is_shown_although_the_report_cannot_be_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_: Any) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(scenario_cmd, "run", lambda *_, **__: {"the": "report"})
    monkeypatch.setattr(scenario_cmd, "_show", lambda report, _: scenario_cmd.typer.echo(report))
    monkeypatch.setattr(scenario_cmd.os, "replace", refuse)
    result = command(*_case_and_module(tmp_path), "--output-file", str(tmp_path / "report.json"))
    assert result.exit_code == 1
    assert "report" in result.stdout and "No space left on device" in result.stderr
    assert sorted(each.name for each in tmp_path.iterdir()) == ["case.xml", "module.so"]


# ---- the archive --------------------------------------------------------------------------------


@pytest.fixture
def archive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "made.zip"
    with zipfile.ZipFile(path, "w") as made:
        made.writestr("cases/one.xml", document(*INFO))
        made.writestr("standard.html", "notices")
    monkeypatch.setattr(source, "ARCHIVE_SHA256", hashlib.sha256(path.read_bytes()).hexdigest())
    return path


def fetch(monkeypatch: pytest.MonkeyPatch, archive: Path, data: Path) -> tuple[Any, list[str]]:
    urls: list[str] = []

    def download(url: str, dest: Path, _: str) -> None:
        urls.append(url)
        dest.write_bytes(archive.read_bytes())

    monkeypatch.setattr(fetch_cmd, "_download_with_progress", download)
    arguments = ["fetch-data", source.NAME, "--data-dir", str(data)]
    return PlainCliRunner().invoke(app, arguments), urls


def test_the_archive_is_fetched_once_and_a_case_names_its_source(
    tmp_path: Path, archive: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = tmp_path / "data"
    result, urls = fetch(monkeypatch, archive, data)
    assert result.exit_code == 0, result.output
    assert urls == [source.BASE_URL + source.ARCHIVE]
    assert "OASIS IPR Policy" in result.output
    assert fetch(monkeypatch, archive, data)[1] == []
    case = source.folder(data) / "cases" / "one.xml"
    record = run(target(tmp_path), case.read_bytes())["cases"][0]
    assert record["source"] is None  # A copy elsewhere: only its digest says what it is.
    found = source.describe(case.read_bytes(), case)
    assert found is not None
    assert (found["member"], found["archive_sha256"]) == ("cases/one.xml", source.ARCHIVE_SHA256)
    case.write_bytes(b"changed")
    assert source.describe(case.read_bytes(), case) is None
    assert fetch(monkeypatch, archive, data)[1] != []  # Repaired.
    assert case.read_bytes() == document(*INFO)


def test_another_archive_is_refused_and_leaves_nothing(
    tmp_path: Path, archive: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(source, "ARCHIVE_SHA256", "0" * 64)
    data = tmp_path / "data"
    result, _ = fetch(monkeypatch, archive, data)
    assert result.exit_code == 1
    assert "SHA-256 mismatch" in result.output
    assert not source.folder(data).exists()


def test_an_archive_cannot_write_outside_of_its_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "bad.zip"
    with zipfile.ZipFile(path, "w") as made:
        made.writestr("../outside.xml", "x")
    monkeypatch.setattr(source, "ARCHIVE_SHA256", hashlib.sha256(path.read_bytes()).hexdigest())
    result, _ = fetch(monkeypatch, path, tmp_path / "data")
    assert result.exit_code == 1
    assert not (tmp_path / "outside.xml").exists()


def test_the_example_of_the_documentation_runs(tmp_path: Path) -> None:
    text = (Path(__file__).parents[1] / "docs" / "scenarios.md").read_text(encoding="utf-8")
    example = text.split("```xml\n")[1].split("```")[0]
    changed = example.replace("RW_PUBLIC_SESSION", "RW_USER_FUNCTIONS")
    report = run(target(tmp_path), example.encode(), changed.encode())
    assert [case["verdict"] for case in report["cases"]] == ["passed", "failed"]
    assert report["cases"][1]["reason"].startswith("step 4, C_GetSessionInfo")
    shown = text.split("```text\n")[1].split("```")[0].splitlines()
    assert set(shown[1:]) <= set(text_lines(report))


def test_a_saved_report_cannot_control_the_terminal(tmp_path: Path) -> None:
    report = run(target(tmp_path), document(*INFO))
    report["cases"][0]["file"] = "k\u00e4se\u001b[31m.xml"
    shown = "\n".join(text_lines(report))
    assert "\u001b" not in shown
