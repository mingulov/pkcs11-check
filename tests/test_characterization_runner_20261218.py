"""Opt-in native characterization execution, without a provider."""

from pathlib import Path
from unittest.mock import patch

from rich.text import Text
from typer.testing import CliRunner

from pkcs11_check.cli.app import app
from pkcs11_check.testcases.characterization import probe_files


def test_nested_probes_are_selected_but_non_probes_are_not(tmp_path: Path):
    root = tmp_path / "characterization"
    (root / "digests").mkdir(parents=True)
    (root / "probe_a.py").write_text("")
    (root / "digests" / "probe_b.py").write_text("")
    (root / "digests" / "test_ordinary.py").write_text("")
    assert [p.relative_to(root).as_posix() for p in probe_files(tmp_path)] == [
        "digests/probe_b.py",
        "probe_a.py",
    ]


def test_symlink_subdirectory_never_expands_suite(tmp_path: Path):
    root = tmp_path / "characterization"
    root.mkdir()
    (root / "probe_a.py").write_text("")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "probe_escape.py").write_text("")
    (root / "escape").symlink_to(outside, target_is_directory=True)
    try:
        got = probe_files(tmp_path)
    except ValueError:
        return
    assert got == [root / "probe_a.py"]


def test_large_suite_is_not_limited_to_twelve(tmp_path: Path):
    cases = [(str(i), f"testcases/characterization/probe_many.py::test_{i}") for i in range(13)]
    run = tmp_path / "run"

    def fake_native(args):
        if args[0] == "test":
            (run / "results.json").write_text("{}")
            (run / "report.jsonl").write_text('{"$report_type":"SessionStart"}\n')
        return 0

    with (
        patch("pkcs11_check.cli.characterize_native._discover", return_value=cases),
        patch("pkcs11_check.cli.characterize_native._native", side_effect=fake_native) as native,
    ):
        result = CliRunner().invoke(
            app, ["characterize", "--module", "inert.so", "--run-dir", str(run)]
        )
    assert result.exit_code == 0, (result.output, result.exception)
    assert native.call_count == 1
    assert (run / "report.jsonl").is_file()
    assert len((run / "case-nodeids.txt").read_text().splitlines()) == 13


def test_native_failure_retains_report_and_exit(tmp_path: Path):
    cases = [("one", "testcases/characterization/probe_a.py::test_a")]
    run = tmp_path / "run"

    def fake_native(args):
        (run / "report.jsonl").write_text('{"$report_type":"SessionStart"}\n')
        return 7

    with (
        patch("pkcs11_check.cli.characterize_native._discover", return_value=cases),
        patch("pkcs11_check.cli.characterize_native._native", side_effect=fake_native) as native,
    ):
        result = CliRunner().invoke(
            app, ["characterize", "--module", "inert.so", "--run-dir", str(run)]
        )
    assert result.exit_code == 7, (result.output, result.exception)
    assert native.call_count == 1
    assert (run / "report.jsonl").is_file()


def test_runner_forwards_isolation_and_timeout(tmp_path: Path):
    cases = [("one", "testcases/characterization/probe_a.py::test_a")]
    run = tmp_path / "run"

    def fake_native(args):
        (run / "results.json").write_text("{}")
        (run / "report.jsonl").write_text('{"$report_type":"SessionStart"}\n')
        return 0

    with (
        patch("pkcs11_check.cli.characterize_native._discover", return_value=cases),
        patch("pkcs11_check.cli.characterize_native._native", side_effect=fake_native) as native,
    ):
        result = CliRunner().invoke(
            app,
            [
                "characterize",
                "--module",
                "inert.so",
                "--run-dir",
                str(run),
                "--isolation",
                "test",
                "--timeout",
                "15",
            ],
        )
    assert result.exit_code == 0, (result.output, result.exception)
    args = native.call_args[0][0]
    assert args[args.index("--isolation") + 1] == "test"
    assert args[args.index("--timeout") + 1] == "15"


def test_manifest_native_root_and_wrong_subtree(tmp_path: Path):
    from pkcs11_check.core.test_selection import (
        CaseSelection,
        compute_batch_id,
        compute_collection_sha256,
    )

    root = tmp_path / "testcases"
    probe = root / "characterization" / "probe_a.py"
    probe.parent.mkdir(parents=True)
    probe.write_text("def test_a(): pass\n")
    source = "characterization/probe_a.py"
    nodeids = [source + "::test_a"]
    digest = compute_collection_sha256(nodeids)
    data = dict(
        schema=1,
        plan_id="a" * 64,
        source=source,
        source_collection_count=1,
        source_collection_sha256=digest,
        nodeids=nodeids,
        batch_id=compute_batch_id(
            source=source,
            source_collection_count=1,
            source_collection_sha256=digest,
            nodeids=nodeids,
        ),
    )
    assert CaseSelection.from_dict(data, testcases_root=root).source == source
    import pytest

    with pytest.raises(ValueError):
        CaseSelection.from_dict(data, testcases_root=probe.parent)


def test_runner_does_not_pass_empty_wrap_key(tmp_path: Path):
    cases = [("one", "testcases/characterization/probe_a.py::test_a")]
    run = tmp_path / "run"

    def fake_native(args):
        (run / "results.json").write_text("{}")
        (run / "report.jsonl").write_text('{"$report_type":"SessionStart"}\n')
        return 0

    with (
        patch("pkcs11_check.cli.characterize_native._discover", return_value=cases),
        patch("pkcs11_check.cli.characterize_native._native", side_effect=fake_native) as native,
    ):
        result = CliRunner().invoke(
            app, ["characterize", "--module", "inert.so", "--run-dir", str(run)]
        )
    assert result.exit_code == 0
    assert "--wrap-key-value" not in native.call_args[0][0]


def test_ambient_wrap_key_refused_before_native_execution(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("P11TEST_WRAP_KEY_VALUE", "11" * 16)
    cases = [("one", "testcases/characterization/probe_a.py::test_a")]
    with (
        patch("pkcs11_check.cli.characterize_native._discover", return_value=cases),
        patch("pkcs11_check.cli.characterize_native._native") as native,
    ):
        result = CliRunner().invoke(
            app, ["characterize", "--module", "inert.so", "--run-dir", str(tmp_path / "run")]
        )
    assert result.exit_code == 2
    assert "11" * 16 not in result.output
    native.assert_not_called()


def test_toml_wrap_key_refused_before_native_execution(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("P11TEST_WRAP_KEY_VALUE", raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pkcs11_check.toml").write_text('wrap_key_value = "' + "22" * 16 + '"\n')
    cases = [("one", "testcases/characterization/probe_a.py::test_a")]
    with (
        patch("pkcs11_check.cli.characterize_native._discover", return_value=cases),
        patch("pkcs11_check.cli.characterize_native._native") as native,
    ):
        result = CliRunner().invoke(
            app, ["characterize", "--module", "inert.so", "--run-dir", str(tmp_path / "run")]
        )
    assert result.exit_code == 2
    assert "22" * 16 not in result.output
    native.assert_not_called()


def test_native_documentation_points_to_external_reporter():
    root = Path(__file__).resolve().parents[1]
    content = (root / "docs/characterization-native.md").read_text(encoding="utf-8")
    assert "pkcs11-check-report characterize --report" in content
    assert "exported `evidence.jsonl`" not in content
    assert "The table answers two independent questions" not in content


def test_disposable_sibling_never_enters_default_probe_discovery(tmp_path: Path):
    public = tmp_path / "characterization"
    disposable = tmp_path / "characterization_disposable"
    public.mkdir()
    disposable.mkdir()
    (public / "probe_readonly.py").write_text("")
    (disposable / "probe_key_writing.py").write_text("")
    assert probe_files(tmp_path) == [public / "probe_readonly.py"]


def test_disposable_fixture_blocks_direct_pytest_without_admission(tmp_path: Path):
    import os
    import subprocess
    import sys

    from pkcs11_check.testcases import characterization_disposable

    group = tmp_path / "characterization_disposable"
    group.mkdir()
    source = Path(characterization_disposable.__file__).parent / "conftest.py"
    (group / "conftest.py").write_bytes(source.read_bytes())
    probe = group / "probe_objects.py"
    probe.write_text(
        "def test_no_provider_call(p11_characterization_disposable_session):\n"
        '    raise AssertionError("must not execute")\n'
    )
    env = dict(os.environ, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", PYTHONDONTWRITEBYTECODE="1")
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(probe)],
        cwd=tmp_path,
        env=env,
        text=True,
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "1 skipped" in result.stdout


def test_disposable_static_hold_runs_before_any_other_fixture(tmp_path: Path):
    import os
    import subprocess
    import sys

    from pkcs11_check.testcases import characterization_disposable

    group = tmp_path / "characterization_disposable"
    group.mkdir()
    source = Path(characterization_disposable.__file__).parent / "conftest.py"
    (group / "conftest.py").write_bytes(source.read_bytes())
    probe = group / "probe_objects.py"
    probe.write_text(
        "import pytest\n"
        "@pytest.fixture\n"
        'def dangerous_setup(): raise AssertionError("must not execute")\n'
        "def test_no_provider(dangerous_setup, p11_characterization_disposable_session): pass\n"
    )
    env = dict(os.environ, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", PYTHONDONTWRITEBYTECODE="1")
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(probe)],
        cwd=tmp_path,
        env=env,
        text=True,
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "1 skipped" in result.stdout


def test_disposable_explicit_preview_never_calls_native(monkeypatch, tmp_path: Path):
    disposable = tmp_path / "probe_objects.py"
    disposable.write_text("")
    with (
        patch(
            "pkcs11_check.cli.characterize_native.disposable_probe_files", return_value=[disposable]
        ),
        patch(
            "pkcs11_check.cli.characterize_native._discover",
            return_value=[("objects", "characterization_disposable/probe_objects.py::test_a")],
        ),
        patch("pkcs11_check.cli.characterize_native._native") as native,
    ):
        result = CliRunner().invoke(app, ["characterize", "--disposable", "--list"])
    assert result.exit_code == 0, (result.output, result.exception)
    assert "probe_objects.py" in result.output
    native.assert_not_called()


def test_disposable_real_execution_refused_before_any_native(tmp_path: Path):
    with patch("pkcs11_check.cli.characterize_native._native") as native:
        result = CliRunner().invoke(
            app,
            [
                "characterize",
                "--disposable",
                "--module",
                "inert.so",
                "--run-dir",
                str(tmp_path / "run"),
            ],
        )
    assert result.exit_code == 2, (result.output, result.exception)
    plain_message = Text.from_ansi(result.output).plain.replace("│", " ")
    assert "not yet admitted" in " ".join(plain_message.lower().split())
    native.assert_not_called()
    assert not (tmp_path / "run").exists()
