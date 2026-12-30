"""Every file that pkcs11-check-report writes has one owner, whatever the providers are called."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import unquote

import pytest

import pkcs11_check.report.__main__ as report


def _log(folder: Path, stem: str, *, failed: bool = False) -> Path:
    note = {"outcome": "fail", "reason": "wrong_result", "kind": "crypto", "summary": stem}
    record = {
        "$report_type": "TestReport",
        "nodeid": f"test_demo.py::test_{stem}",
        "when": "call",
        "outcome": "failed" if failed else "passed",
        "user_properties": [["pkcs11_classification", [note]]] if failed else [],
    }
    path = folder / f"{stem}-log.jsonl"
    path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    return path


def _export(folder: Path, *names: str) -> int:
    args = ["--out", str(folder / "out")]
    for number, name in enumerate(names):
        args += ["--report-log", f"{name}={_log(folder, f'run{number}', failed=True)}"]
    return report.main(args)


def _files(folder: Path) -> dict[str, bytes]:
    return {str(p.relative_to(folder)): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


@pytest.mark.parametrize("reverse", [False, True], ids=["given", "reversed"])
@pytest.mark.parametrize(
    ("names", "owners", "path"),
    [
        (("demo", "demo.fail"), ("'demo'", "'demo.fail'"), "demo.fail.md"),
        (("demo", "demo.xfail"), ("'demo'", "'demo.xfail'"), "demo.xfail.md"),
        (("_index", "demo"), ("'_index'", "overview"), "_index.md"),
        (("_universal", "demo"), ("'_universal'", "overview"), "_universal.md"),
    ],
)
def test_names_that_share_a_file_are_refused_and_nothing_changes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    names: tuple[str, ...],
    owners: tuple[str, ...],
    path: str,
    reverse: bool,
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / path).write_text("from an earlier run", encoding="utf-8")
    before = _files(out)
    assert _export(tmp_path, *(reversed(names) if reverse else names)) == 2
    message = capsys.readouterr().err
    assert all(owner in message for owner in owners)
    assert repr(str(out / path)) in message
    assert _files(out) == before


@pytest.mark.parametrize("names", [("Demo", "demo"), ("caf\u00e9", "cafe\u0301")])
def test_the_file_system_decides_whether_two_spellings_are_one_name(
    tmp_path: Path, names: tuple[str, str]
) -> None:
    trial = tmp_path / "trial"
    trial.mkdir()
    try:
        for name in names:
            (trial / name).touch()
    except UnicodeEncodeError:
        pytest.skip("this locale has no such file names")
    distinct = len(list(trial.iterdir())) == 2
    assert _export(tmp_path, *names) == (0 if distinct else 2)
    assert len(_files(tmp_path / "out") if distinct else ()) == (10 if distinct else 0)
    assert not list(tmp_path.glob(".pkcs11-check-names-*"))


def test_spellings_that_are_one_name_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same on a file system that does not distinguish them, wherever this test runs."""
    monkeypatch.setattr(report, "_one_file_for_both", lambda *_: True)
    assert _export(tmp_path, "Demo", "demo") == 2
    assert "'Demo' and provider 'demo' would both write" in capsys.readouterr().err
    assert _export(tmp_path, "_INDEX", "demo") == 2
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("name", ["demo.fail", "_index", "module-2.6.1"])
def test_one_provider_can_have_any_of_these_names(tmp_path: Path, name: str) -> None:
    assert _export(tmp_path, name) == 0
    assert set(_files(tmp_path / "out")) == {
        f"{name}{ending}" for ending in (".md", ".fail.md", ".xfail.md", ".jsonl")
    }


def test_a_new_report_of_one_provider_says_that_the_comparison_is_old(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _export(tmp_path, "demo") == 0
    assert _export(tmp_path, "demo") == 0
    assert "comparison" not in capsys.readouterr().err
    assert _export(tmp_path, "demo", "other") == 0
    assert "comparison" not in capsys.readouterr().err
    assert _export(tmp_path, "demo") == 0
    assert "_index.md and _universal.md show an older comparison" in capsys.readouterr().err


@pytest.mark.parametrize("names", [("demo", "other"), ("demo", "demo.v2"), ("a b (1)", "50%#1")])
def test_links_lead_to_the_report_of_their_provider(tmp_path: Path, names: tuple[str, str]) -> None:
    assert _export(tmp_path, *names) == 0
    out = tmp_path / "out"
    assert len(_files(out)) == 10
    index = (out / "_index.md").read_text(encoding="utf-8")
    links = dict(re.findall(r"^\| \[(.+?)\]\(([^\s()]+)\) \|", index, flags=re.MULTILINE))
    assert set(links) == set(names)
    for name, link in links.items():
        text = (out / unquote(link)).read_text(encoding="utf-8")
        assert f"# {name} - conformance report" in text


@pytest.mark.parametrize("extra", [[], ["other"]], ids=["one", "two"])
def test_an_input_is_never_overwritten(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: list[str]
) -> None:
    log = _log(tmp_path, "run")
    log = log.rename(tmp_path / "report.jsonl")
    before = _files(tmp_path)
    args = ["--out", str(tmp_path), "--report-log", f"report={log}"]
    if extra:
        (tmp_path / "in").mkdir()
        args += ["--report-log", f"other={_log(tmp_path / 'in', 'other')}"]
        before = _files(tmp_path)
    assert report.main(args) == 2
    assert f"would overwrite the input {str(log)!r}" in capsys.readouterr().err
    assert _files(tmp_path) == before


def test_a_second_export_replaces_the_first_one(tmp_path: Path) -> None:
    assert _export(tmp_path, "demo", "other") == 0
    first = _files(tmp_path / "out")
    assert _export(tmp_path, "demo", "other") == 0
    assert _files(tmp_path / "out") == first


def _link(link: Path, target: Path, kind: str) -> None:
    try:
        if kind == "hard":
            os.link(target, link)
        else:
            link.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"this system makes no such link here: {exc}")


@pytest.mark.parametrize("kind", ["symbolic", "hard"])
@pytest.mark.parametrize("name", ["_index.md", "demo.md", "demo.fail.md", "demo.jsonl"])
@pytest.mark.parametrize("source", ["results.json", "quality.json", "run0-log.jsonl"])
def test_a_link_in_the_output_folder_does_not_lead_to_an_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], source: str, name: str, kind: str
) -> None:
    logs = [_log(tmp_path, "run0"), _log(tmp_path, "run1")]
    for each in ("results.json", "quality.json"):
        (tmp_path / each).write_text("{}", encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    _link(out / name, tmp_path / source, kind)
    before = _files(tmp_path)
    args = ["--out", str(out), "--results-json", f"demo={tmp_path / 'results.json'}"]
    args += ["--report-log", f"demo={logs[0]}", "--report-log", f"other={logs[1]}"]
    assert report.main(args) == 2
    assert "would overwrite the input" in capsys.readouterr().err
    assert _files(tmp_path) == before


@pytest.mark.parametrize("there", [True, False], ids=["there", "dangling"])
@pytest.mark.parametrize("target", ["other.md", "_index.md", "demo.fail.md"])
def test_two_outputs_are_never_one_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], target: str, there: bool
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    if there:
        (out / target).write_text("from an earlier run", encoding="utf-8")
    _link(out / "demo.md", out / target, "symbolic")
    before = _files(out)
    assert _export(tmp_path, "demo", "other") == 2
    assert "are the same file" in capsys.readouterr().err
    assert _files(out) == before


def test_other_links_in_the_output_folder_are_followed(tmp_path: Path) -> None:
    out, elsewhere = tmp_path / "out", tmp_path / "elsewhere.md"
    out.mkdir()
    elsewhere.write_text("old", encoding="utf-8")
    _link(out / "demo.md", elsewhere, "symbolic")
    for _ in range(2):
        assert _export(tmp_path, "demo") == 0
    assert "# demo - conformance report" in elsewhere.read_text(encoding="utf-8")
