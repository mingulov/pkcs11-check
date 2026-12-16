"""Tests for the list-tests node-id enumeration command."""

from __future__ import annotations

import io
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from pkcs11_check.cli import list_tests_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.disabled_baseline import resolve_disabled_nodeids
from tests._plain_cli_runner import PlainCliRunner

# Strips ANSI so assertions on message content hold regardless of the caller's
# terminal environment (FORCE_COLOR/TERM). See tests/_plain_cli_runner.py.
runner = PlainCliRunner()


def _args(**kw):
    base = dict(
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
    )
    base.update(kw)
    return list_tests_cmd._build_list_selection_args(**base)


def test_match_maps_to_dash_k() -> None:
    assert _args(match="tc249") == ["-k", "tc249"]


def test_marker_maps_to_dash_m() -> None:
    assert _args(marker="not slow") == ["-m", "not slow"]


def test_category_maps_to_dash_k_when_no_match() -> None:
    assert _args(category="encrypt") == ["-k", "encrypt"]


def test_match_beats_category() -> None:
    assert _args(match="tc249", category="encrypt") == ["-k", "tc249"]


def test_skip_slow_composes_via_combine_marker() -> None:
    assert _args(marker="acvp", skip_slow=True) == ["-m", "(acvp) and (not slow)"]


def test_module_adds_p11_trio() -> None:
    module = Path("/m.so")
    got = _args(module=module, match="x")
    # The module path is handed to pytest as a real filesystem path, so it is rendered in
    # OS-native form -- str(Path("/m.so")) is "\\m.so" on Windows. Unlike a node-id (which
    # is normalized to forward slashes for cross-platform comparison), this must stay
    # native, so derive the expectation instead of hardcoding the POSIX spelling.
    assert got == [
        "--p11-module",
        str(module),
        "--p11-interface",
        "auto",
        "--p11-slot",
        "0",
        "-k",
        "x",
    ]


def test_no_module_has_no_p11_module() -> None:
    assert "--p11-module" not in _args(match="x")


def test_enumerate_sorts_and_dedups(monkeypatch) -> None:
    monkeypatch.setattr(
        list_tests_cmd,
        "collect_pytest_nodeids_with_files",
        lambda targets, args, **kw: [
            ("b.py::t2", "b.py"),
            ("a.py::t1", "a.py"),
            ("b.py::t2", "b.py"),
        ],
    )
    got = list_tests_cmd.enumerate_nodeids(
        [],
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
    )
    assert got == ["a.py::t1", "b.py::t2"]


def test_enumerate_defaults_targets_to_testcases_dir(monkeypatch) -> None:
    seen = {}

    def _fake(targets, args, **kw):
        seen["targets"] = targets
        return []

    monkeypatch.setattr(list_tests_cmd, "collect_pytest_nodeids_with_files", _fake)
    list_tests_cmd.enumerate_nodeids(
        [],
        match="x",
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
    )
    assert seen["targets"] == [list_tests_cmd._TESTCASES_DIR]


def test_emit_nodeids_to_stdout_only(capsys) -> None:
    list_tests_cmd._emit_nodeids(["a.py::t1", "b.py::t2"])
    cap = capsys.readouterr()
    assert cap.out == "a.py::t1\nb.py::t2\n"
    assert cap.err == ""


@pytest.mark.parametrize("encoding", ["ascii", "latin-1", "utf-8", "utf-8-sig"])
def test_redirected_nodeids_round_trip_through_disabled_file(tmp_path: Path, encoding: str) -> None:
    nodeids = ["test_numbers.py::test_hyv\u00e4", "test_numbers.py::test_square[one]"]
    sink = io.BytesIO()
    path = tmp_path / "disabled.txt"
    with io.TextIOWrapper(sink, encoding=encoding, newline="\n") as stream:
        with redirect_stdout(stream):
            list_tests_cmd._emit_nodeids(nodeids)
        stream.flush()
        assert stream.encoding == encoding
        path.write_bytes(sink.getvalue())

    assert path.read_bytes() == ("\n".join(nodeids) + "\n").encode("utf-8")
    disabled, _ = resolve_disabled_nodeids(disabled_tests_file=path)
    assert disabled == set(nodeids)


def test_emit_nodeids_supports_text_only_capture() -> None:
    with redirect_stdout(io.StringIO()) as capture:
        list_tests_cmd._emit_nodeids(["test_numbers.py::test_hyv\u00e4"])
    assert capture.getvalue() == "test_numbers.py::test_hyv\u00e4\n"


def test_command_prints_nodeids_and_exits_zero(monkeypatch) -> None:
    monkeypatch.setattr(
        list_tests_cmd, "enumerate_nodeids", lambda *a, **k: ["a.py::t1", "b.py::t2"]
    )
    result = runner.invoke(app, ["list-tests", "--match", "t"])
    assert result.exit_code == 0
    assert "a.py::t1" in result.output
    assert "b.py::t2" in result.output


def test_command_zero_matches_exits_zero(monkeypatch) -> None:
    monkeypatch.setattr(list_tests_cmd, "enumerate_nodeids", lambda *a, **k: [])
    result = runner.invoke(app, ["list-tests", "--match", "nope"])
    assert result.exit_code == 0
    assert "0 node-ids matched" in result.output


def test_command_collection_error_exits_one(monkeypatch) -> None:
    def _boom(*a, **k):
        raise ValueError("pytest collection failed: boom")

    monkeypatch.setattr(list_tests_cmd, "enumerate_nodeids", _boom)
    result = runner.invoke(app, ["list-tests", "--match", "t"])
    assert result.exit_code == 1
    assert "boom" in result.output


def test_command_registered_help() -> None:
    result = runner.invoke(app, ["list-tests", "--help"])
    assert result.exit_code == 0
    assert "node-id" in result.output.lower() or "enumerate" in result.output.lower()


# --- 0.3.8 Task 2 slice 1: target smuggling RED ---


def test_command_atfile_target_never_smuggles_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier-2 N2: an `@file` target never expands; unresolvable errors loud.

    `@/abs` travels `./`-prefixed (it may name a relative `@`-dir
    target), so a stray-`@` absolute path fails collection LOUDLY
    instead of stripping to a silently-ignored file -- either way its
    bytes never parse as options (no phantom id).
    """
    (tmp_path / "test_demo.py").write_text(
        'print("diagnostic::message")\ndef test_case():\n    assert True\n',
        encoding="utf-8",
    )
    evil = tmp_path / "evil.txt"
    evil.write_text("-s\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["list-tests", f"@{evil}", "test_demo.py"])
    assert result.exit_code == 1
    assert "diagnostic::message" not in result.output


def test_command_dash_target_after_separator_fails_loud(tmp_path: Path, monkeypatch) -> None:
    """`-- -s` rides literal: loud file-not-found, never an option."""
    (tmp_path / "test_demo.py").write_text("def test_case():\n    assert True\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["list-tests", "--", "-s"])
    assert result.exit_code == 1
    assert "-s" in result.output


def test_command_bare_dash_target_is_usage_error(tmp_path: Path, monkeypatch) -> None:
    """Control: bare `-s` dies in Typer parsing (exit 2), pre and post."""
    (tmp_path / "test_demo.py").write_text("def test_case():\n    assert True\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["list-tests", "-s"])
    assert result.exit_code == 2
    assert "No such option" in result.output


def test_command_prefixed_evil_target_never_collects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reverse boundary: `./@evil`/`./-k` fail loud, never collected.

    If a future normalizer stripped `./`, these would smuggle; the pin
    guards the spelling end to end (tier-1 F6).
    """
    (tmp_path / "test_demo.py").write_text("def test_case():\n    assert True\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    for evil in ("./@evil", "./-k"):
        result = runner.invoke(app, ["list-tests", evil])
        assert result.exit_code != 0
        assert "test_demo.py::test_case" not in result.output


def test_enumerate_duplicate_targets_list_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Repeat targets collapse: each id listed once (refusal-guaranteed).

    Duplicates surviving refusal come from one file (contrapositive),
    so `set()` dedup is lossless (tier-1 F6).
    """
    (tmp_path / "test_demo.py").write_text("def test_case():\n    assert True\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert list_tests_cmd.enumerate_nodeids(
        ["test_demo.py", "test_demo.py"],
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
    ) == ["test_demo.py::test_case"]


def test_enumerate_disjoint_targets_both_survive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Disjoint targets: both files collected (Task-0 control, committed)."""
    for name in ("test_a.py", "test_b.py"):
        (tmp_path / name).write_text("def test_case():\n    assert True\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert list_tests_cmd.enumerate_nodeids(
        ["test_a.py", "test_b.py"],
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
    ) == ["test_a.py::test_case", "test_b.py::test_case"]


def test_enumerate_overlapping_dir_and_file_collect_both(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Overlapping dir+file: BOTH files collected (dir survives).

    "Explicit file wins" is FALSE (Task-0 control, committed): the dir
    target contributes its whole tree alongside the explicit file.
    """
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "test_one.py").write_text("def test_case():\n    assert True\n", encoding="utf-8")
    (pkg / "test_two.py").write_text("def test_case():\n    assert True\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert list_tests_cmd.enumerate_nodeids(
        ["pkg", "pkg/test_one.py"],
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
    ) == ["pkg/test_one.py::test_case", "pkg/test_two.py::test_case"]


def test_command_bracketed_cwd_skew_refuses_with_empty_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier-2 R5: live listing reaches the changed-head guard.

    Cwd inside a bracketed dir (pytest's rootdir via its ini) with
    unbracketed targets: pytest reports the healthy id relative to the
    bracketed rootdir while the outside file's absolute id forces
    fan-out, which re-roots the healthy head into a bracketed
    spelling. The guard refuses typed: exit 1, empty stdout, the
    typed error on stderr.
    """
    outer = tmp_path / "outer"
    brass = outer / "review[2]"
    brass.mkdir(parents=True)
    (brass / "test_ok.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    (brass / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    side = tmp_path / "side"
    side.mkdir()
    (side / "outside.py").write_text("def test_out(): pass\n", encoding="utf-8")
    monkeypatch.chdir(brass)
    # Relative outside arg: an absolute one breaks when the tmp root
    # itself contains a bracket (tier-2 R6). Whitespace-normalized
    # match: Rich wraps stderr at the terminal width (tier-2 R6).
    result = runner.invoke(app, ["list-tests", "..", ".", "../../side/outside.py"])
    assert result.exit_code == 1
    assert result.stdout == ""
    assert "bracketed ancestor" in " ".join(result.stderr.split())
