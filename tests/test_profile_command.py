"""Public Provider Behavior Profile routing; no real providers are used."""

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.nodeids import testcases_tail as _case_tail
from tests._child_crash import CRASH
from tests._plain_cli_runner import PIPED, PlainCliRunner, strip_ansi
from tests._profile_provider_audit import PROFILE_PROVIDER_AUDIT

_DIGEST = "testcases/characterization/probe_public_digest.py"
_SINGLE = f"{_DIGEST}::test_sha256_abc_single"
_STREAM = f"{_DIGEST}::test_sha256_abc_stream_1_2"
_CTS = "testcases/characterization_disposable/probe_cts.py::test_aes_cts_variant[128]"


def test_profile_lists_all_read_only_cases_without_a_module():
    result = PIPED.invoke(app, ["profile", "--list"])
    assert result.exit_code == 0, (result.output, result.exception)
    nodes = result.output.splitlines()
    assert len(nodes) == len(set(nodes)) == 77
    assert {
        _SINGLE,
        _STREAM,
        "testcases/characterization/probe_inventory.py::test_selected_slot_inventory",
        "testcases/characterization/probe_digest_families.py::test_digest_public_abc[single-ripemd160]",
    }.issubset(nodes)
    assert all(n.startswith("testcases/characterization/") for n in nodes)


def test_profile_explicit_target_ignore_match_and_no_expansion():
    result = PIPED.invoke(
        app, ["profile", "--list", "--target", _DIGEST, "--ignore", _STREAM, "--match", "single"]
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert result.output.splitlines() == [_SINGLE]
    invalid = PIPED.invoke(app, ["profile", "--list", "--target", "testcases/test_sign.py"])
    assert invalid.exit_code == 2 and "outside the dedicated Profiling suite" in invalid.output


def test_profile_builds_exact_native_invocation_and_preserves_partial_artifacts(tmp_path: Path):
    run = tmp_path / "run"
    raw = b'{"$report_type":"SessionStart"}\n'

    def fake_native(args):
        (run / "report.jsonl").write_bytes(raw)
        assert args[0] == "test"
        assert len(args[args.index("--") + 1 :]) == 1
        assert args[-1].endswith("probe_public_digest.py::test_sha256_abc_single")
        return 7

    with patch("pkcs11_check.cli.profile_cmd._native", side_effect=fake_native):
        result = PlainCliRunner().invoke(
            app,
            [
                "profile",
                "--module",
                "inert-unused.so",
                "--run-dir",
                str(run),
                "--target",
                _DIGEST,
                "--ignore",
                _STREAM,
            ],
        )
    assert result.exit_code == 7, (result.output, result.exception)
    assert (run / "case-nodeids.txt").read_text(encoding="utf-8").splitlines() == [_SINGLE]
    assert (run / "report.jsonl").read_bytes() == raw
    assert "1 of 1 planned cases have no matching native phase record" in result.output


@pytest.mark.parametrize(
    ("options", "whole"),
    [
        ([], True),
        (["--isolation", "test"], False),
        (["--budget", "600"], False),
        (["--ignore", _STREAM], False),
    ],
    ids=["usual", "a process for each case", "budget", "a part of the file"],
)
def test_the_cases_of_a_whole_file_run_in_one_process(tmp_path: Path, options, whole):
    """A process start takes longer than most cases, above all in an emulator."""
    from pkcs11_check.core.characterization.profile_selection import outside_profile_roster

    run = tmp_path / "run"

    def fake_native(args):
        targets = args[args.index("--") + 1 :]
        if whole:
            assert [Path(each).name for each in targets] == ["probe_public_digest.py"]
        else:
            assert targets and all("::" in each for each in targets)
        planned = (run / "case-nodeids.txt").read_text(encoding="utf-8").splitlines()
        later = f"{planned[0].partition('::')[0]}::test_added_later"
        assert outside_profile_roster([f"src/pkcs11_check/{planned[0]}", later]) == {later}
        return 7

    with patch("pkcs11_check.cli.profile_cmd._native", side_effect=fake_native):
        result = PlainCliRunner().invoke(
            app,
            ["profile", "--module", "inert-unused.so", "--run-dir", str(run)]
            + ["--target", _DIGEST, *options],
        )
    assert result.exit_code == 7, (result.output, result.exception)
    assert outside_profile_roster(["testcases/characterization/probe_x.py::test_x"]) == set()


def test_quick_is_a_distinct_fixed_breadth_sample():
    result = PIPED.invoke(app, ["profile", "--list", "--quick"])
    assert result.exit_code == 0, (result.output, result.exception)
    nodes = result.output.splitlines()
    assert len(set(nodes)) == 11
    assert len({n.split("::")[0] for n in nodes}) == 8
    assert {
        _SINGLE,
        _STREAM,
        "testcases/characterization/probe_inventory.py::test_selected_slot_inventory",
    }.issubset(nodes)
    both = PIPED.invoke(app, ["profile", "--list", "--quick", "--full"])
    assert both.exit_code == 2


def test_disposable_list_adds_but_does_not_admit_candidates(tmp_path: Path):
    listed = PIPED.invoke(app, ["profile", "--disposable", "--list"])
    assert listed.exit_code == 0, (listed.output, listed.exception)
    cases = listed.stdout.splitlines()
    read_only = {n for n in cases if n.startswith("testcases/characterization/")}
    session_objects = {n for n in cases if n.startswith("testcases/characterization_disposable/")}
    assert len(cases) == len(set(cases)) == len(read_only) + len(session_objects)
    assert len(read_only) == 77
    assert [Path(n.partition("::")[0]).parent.name for n in cases[:4]] == [
        "characterization",
        "characterization_disposable",
        "characterization",
        "characterization_disposable",
    ]
    assert {
        "probe_aead_message.py",
        "probe_cipher_modes.py",
        "probe_keypair.py",
        "probe_xof.py",
    } <= {Path(n.partition("::")[0]).name for n in session_objects}
    assert f"{len(session_objects)} session-object candidates require admission" in listed.stderr
    quick = PIPED.invoke(app, ["profile", "--disposable", "--quick", "--list"])
    assert quick.exit_code == 0, (quick.output, quick.exception)
    nodes = set(quick.stdout.splitlines())
    assert len(nodes) == 21 and _CTS in nodes
    markers = (
        "encrypt-aes_gcm_",
        "decrypt-aes_gcm_",
        "test_aes_session_keygen",
        "test_aes_wrap_",
        "test_aes_unwrap_",
        "test_sha256_derive_",
        "test_public_mac_",
        "test_eddsa_sign_",
        "test_rsa_pss_verify_",
    )
    for marker in markers:
        assert sum(marker in node for node in nodes) == 1
    run = tmp_path / "never-created"
    with patch("pkcs11_check.cli.profile_cmd._native") as native:
        refused = PlainCliRunner().invoke(
            app, ["profile", "--disposable", "--module", "inert-unused.so", "--run-dir", str(run)]
        )
    assert refused.exit_code == 2
    assert "--slot" in strip_ansi(refused.stderr)
    assert not run.exists()
    native.assert_not_called()


def test_disposable_native_receipt_is_private_scoped_and_transient(tmp_path: Path):
    from pkcs11_check.core.characterization.disposable_admission import verify_disposable_receipt

    run = tmp_path / "run"
    inert = tmp_path / "inert"
    inert.write_text("Non-ELF placeholder; no load attempted.", encoding="utf-8")
    raw = b'{"$report_type":"SessionStart"}\n'

    def fake_native(args):
        receipt = Path(args[args.index("--profile-disposable-receipt") + 1])
        assert receipt.parent == run
        verify_disposable_receipt(receipt, module=inert, slot=2, interface="2.40")
        assert args[args.index("--recover-mode") + 1] == "off"
        assert args[args.index("--pin") + 1] == ""
        assert args[args.index("--so-pin") + 1] == ""
        assert args[args.index("--isolation") + 1] == "auto"
        # Given, so that no variable and no file changes how much is measured.
        assert args[args.index("--max-crashes-per-file") + 1] == "10"
        assert len(args[args.index("--") + 1 :]) == 2
        assert {_case_tail(n) for n in args[-2:]} == {_CTS, _SINGLE}
        (run / "report.jsonl").write_bytes(raw)
        return 7

    with patch("pkcs11_check.cli.profile_cmd._native", side_effect=fake_native):
        result = PlainCliRunner().invoke(
            app,
            [
                "profile",
                "--disposable",
                "--module",
                str(inert),
                "--slot",
                "2",
                "--interface",
                "2.40",
                "--run-dir",
                str(run),
                "--target",
                _CTS,
                "--target",
                _SINGLE,
            ],
        )
    assert result.exit_code == 7, (result.output, result.exception)
    assert (run / "report.jsonl").read_bytes() == raw
    assert not (run / ".profile-disposable-receipt.json").exists()
    planned = json.loads((run / "profile-selection.json").read_text(encoding="utf-8"))
    assert (planned["read_only_selected"], planned["session_object_selected"]) == (1, 1)


def test_disposable_flag_does_not_expand_a_read_only_target(tmp_path: Path):
    run = tmp_path / "run"
    with patch("pkcs11_check.cli.profile_cmd._native", return_value=7) as native:
        result = PlainCliRunner().invoke(
            app,
            [
                "profile",
                "--disposable",
                "--module",
                "unused",
                "--run-dir",
                str(run),
                "--target",
                _SINGLE,
            ],
        )
    assert result.exit_code == 7, (result.output, result.exception)
    args = native.call_args.args[0]
    assert "--profile-disposable-receipt" not in args and _case_tail(args[-1]) == _SINGLE


def test_profile_refuses_inherited_selection_before_collecting(monkeypatch):
    monkeypatch.setenv("PKCS11_CHECK_SHARD_ALLOWED_NODEIDS", "untrusted-roster")
    with patch("pkcs11_check.cli.profile_cmd.collect_pytest_items_authoritative") as collect:
        result = PIPED.invoke(app, ["profile", "--list"])
    assert result.exit_code == 2
    collect.assert_not_called()


def _inert_preflight(module, *, interface, slot, output_path, **_kwargs):
    from pkcs11_check.core.preflight import CapabilityManifest, save_manifest

    manifest = CapabilityManifest(
        status="ok",
        module_path=str(module),
        requested_interface=interface,
        interface_version="2.40",
        slot_index=slot,
        slot_count=1,
        mechanisms=[],
    )
    save_manifest(output_path, manifest)
    return manifest


def _inert_run(tmp_path, monkeypatch, content: str) -> tuple[Path, Path]:
    """A folder with one test file, and a module that nothing may load: (file, module)."""
    from pkcs11_check.cli import profile_cmd, test_cmd
    from pkcs11_check.raw.api import RawPKCS11

    root = tmp_path / "testcases"
    folder = root / "characterization"
    folder.mkdir(parents=True)
    file = folder / "probe_selected.py"
    file.write_text(content, encoding="utf-8")
    inert = tmp_path / "inert-not-elf"
    inert.write_text("Only a placeholder to bind a synthetic preflight.", encoding="utf-8")
    guard = tmp_path / "audit"
    guard.mkdir()
    (guard / "sitecustomize.py").write_text(
        PROFILE_PROVIDER_AUDIT,
        encoding="utf-8",
    )
    monkeypatch.setenv("PYTHONPATH", str(guard) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    monkeypatch.setattr(profile_cmd, "get_testcases_root", lambda: root)
    monkeypatch.setenv("P11TEST_PIN", "fake-uppercase-pin")
    monkeypatch.setenv("p11test_so_pin", "fake-lowercase-pin")

    def no_pin_preflight(*args, **kwargs):
        assert not any(
            value
            for key, value in os.environ.items()
            if key.upper() in {"P11TEST_PIN", "P11TEST_SO_PIN"}
        ), "A standalone profile must suppress PINs before the native census."
        return _inert_preflight(*args, **kwargs)

    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", no_pin_preflight)
    monkeypatch.setattr(
        RawPKCS11,
        "from_lib",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("native load")),
    )
    return file, inert


@pytest.mark.parametrize("options", [[], ["--isolation", "test"]], ids=["usual", "test"])
def test_a_crash_ends_one_case_and_not_the_rest_of_its_file(tmp_path, monkeypatch, options):
    content = (
        "import os\n\n"
        "def test_a():\n    pass\n\n"
        f"def test_b():\n    {CRASH}\n\n"
        "def test_c():\n    pass\n"
    )
    _, inert = _inert_run(tmp_path, monkeypatch, content)
    run = tmp_path / "output"
    command = ["profile", "--module", str(inert), "--pin", "", "--run-dir", str(run), *options]
    result = PlainCliRunner().invoke(app, command)
    assert result.exit_code == 1, (result.output, result.exception)
    rows = [json.loads(line) for line in (run / "report.jsonl").open(encoding="utf-8")]
    ended = {
        row["nodeid"].rpartition("::")[2]: row["outcome"]
        for row in rows
        if row.get("$report_type") == "TestReport" and row["when"] == "call"
    }
    assert (ended["test_a"], ended["test_c"]) == ("passed", "passed"), ended
    assert ended.get("test_b") != "passed"
    totals = json.loads((run / "results.json").read_text(encoding="utf-8"))["summary"]
    assert not totals.get("incomplete"), totals


#: Loaded by each Python process of the run: a test folder of its own, and no module.
_OTHER_ROOT = """
import sys
from pathlib import Path

sys.path.insert(0, {repo!r})
from pkcs11_check.cli import profile_cmd, test_cmd
from tests.test_profile_command import _inert_preflight

profile_cmd.get_testcases_root = lambda: Path({root!r})
test_cmd.run_preflight_subprocess = _inert_preflight
"""


@pytest.mark.parametrize("crash", [False, True], ids=["whole", "crash"])
def test_one_process_can_run_a_whole_profile(tmp_path, monkeypatch, crash):
    """For a slow simulator. After a crash the reports still say what was measured."""
    end = CRASH if crash else "pass"
    each = "import os\n\ndef test_{}():\n    print('process', os.getpid(), 'end')\n    {}\n"
    file, inert = _inert_run(tmp_path, monkeypatch, each.format("a", "pass"))
    (file.parent / "probe_two.py").write_text(each.format("b", end), encoding="utf-8")
    (file.parent / "probe_with.py").write_text(each.format("c", "pass"), encoding="utf-8")
    guard = Path(os.environ["PYTHONPATH"].split(os.pathsep)[0]) / "sitecustomize.py"
    values = {"repo": str(Path(__file__).parents[1]), "root": str(file.parents[1])}
    guard.write_text(_OTHER_ROOT.format(**values), encoding="utf-8")
    run = tmp_path / "output"
    command = ["profile", "--module", str(inert), "--pin", "", "--run-dir", str(run)]
    done = subprocess.run(
        [sys.executable, "-m", "pkcs11_check", *command, "--isolation", "none"],
        capture_output=True,
        encoding="utf-8",
        timeout=240,
    )
    assert done.returncode == int(crash), done.stderr
    assert done.stdout.splitlines()[-1] == (
        f"Read all of it: pkcs11-check-report profile --summary --report {run / 'report.jsonl'}"
    )
    rows = [json.loads(line) for line in (run / "report.jsonl").open(encoding="utf-8")]
    ended = {
        row["nodeid"].rpartition("::")[2]: row
        for row in rows
        if row.get("$report_type") == "TestReport" and row["when"] == "call"
    }
    assert ended["test_a"]["outcome"] == "passed"
    assert ("test_c" in ended) is not crash
    printed = {str(dict(row["sections"])) for row in ended.values() if row["outcome"] == "passed"}
    assert len(printed) == 1 and "process" in printed.pop()
    totals = json.loads((run / "results.json").read_text(encoding="utf-8"))["summary"]
    assert (totals["passed"], totals.get("crashed", 0)) == ((1, 1) if crash else (3, 0))
    selection = json.loads((run / "profile-selection.json").read_text(encoding="utf-8"))
    assert selection["report"]["bytes"] == (run / "report.jsonl").stat().st_size
    again = PlainCliRunner().invoke(app, [*command, "--isolation", "none"])
    assert again.exit_code == 2 and "exists already" in again.output


@pytest.mark.parametrize("option", [["--budget", "60"], []], ids=["budget", "no-run-dir"])
def test_a_profile_in_one_process_says_what_it_needs(tmp_path, monkeypatch, option):
    _, inert = _inert_run(tmp_path, monkeypatch, "def test_a():\n    pass\n")
    place = ["--run-dir", str(tmp_path / "output")] if option else []
    command = ["profile", "--module", str(inert), "--pin", "", "--isolation", "none"]
    result = PlainCliRunner().invoke(app, [*command, *place, *option])
    assert result.exit_code == 2
    assert ("--budget" if option else "--run-dir") in result.output
    assert not (tmp_path / "output").exists()


def test_native_profile_does_not_run_node_added_after_initial_collection(tmp_path, monkeypatch):
    """Actual native test/child; only the capability probe is a synthetic receipt."""
    from pkcs11_check.cli import profile_cmd

    file, inert = _inert_run(tmp_path, monkeypatch, "def test_selected():\n    assert True\n")
    unintended = tmp_path / "unintended"
    invoke_native = profile_cmd._native

    def add_sibling_and_invoke(args):
        with file.open("a", encoding="utf-8") as fh:
            fh.write(
                "\ndef test_added_after_planning():\n"
                "    from pathlib import Path\n"
                f"    Path({str(unintended)!r}).touch()\n"
            )
        return invoke_native(args)

    monkeypatch.setattr(profile_cmd, "_native", add_sibling_and_invoke)
    run = tmp_path / "output"
    result = PlainCliRunner().invoke(
        app, ["profile", "--module", str(inert), "--pin", "", "--run-dir", str(run)]
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert os.environ["P11TEST_PIN"] == "fake-uppercase-pin"
    assert os.environ["p11test_so_pin"] == "fake-lowercase-pin"
    assert not unintended.exists()
    report = (run / "report.jsonl").read_text(encoding="utf-8")
    assert "::test_selected" in report and "::test_added_after_planning" not in report


def test_phase_hint_normalizes_short_and_installed_nodes(tmp_path, capsys):
    from pkcs11_check.cli.profile_cmd import _Case, _explain_unseen

    report = tmp_path / "report.jsonl"
    case = _Case(tmp_path / "probe_public_digest.py", _SINGLE.split("::")[-1], _SINGLE)
    for spelling in (_SINGLE, _SINGLE.removeprefix("testcases/"), "/installed/pkg/" + _SINGLE):
        report.write_text(
            json.dumps({"$report_type": "TestReport", "nodeid": spelling}) + "\n",
            encoding="utf-8",
        )
        _explain_unseen(report, [case])
        assert not capsys.readouterr().out
    report.write_text(
        "".join(
            json.dumps({"$report_type": "TestReport", "nodeid": f"/{root}/{_SINGLE}"}) + "\n"
            for root in ("checkout", "installed")
        ),
        encoding="utf-8",
    )
    _explain_unseen(report, [case])
    assert "ambiguous" in capsys.readouterr().out
    report.write_bytes(b" " * (1024**2 + 1))
    _explain_unseen(report, [case])
    assert "truncated" in capsys.readouterr().out


def test_binding_failure_preserves_raw_report_and_fails_successful_native_run(tmp_path):
    run = tmp_path / "run"
    raw = b'{"$report_type":"SessionStart"}\n'

    def fake_native(args):
        (run / "report.jsonl").write_bytes(raw)
        (run / "results.json").write_text("{}", encoding="utf-8")
        return 0

    with (
        patch("pkcs11_check.cli.profile_cmd._native", side_effect=fake_native),
        patch("pkcs11_check.cli.profile_cmd.bind_selection", side_effect=OSError("write failed")),
    ):
        result = PlainCliRunner().invoke(
            app,
            [
                "profile",
                "--module",
                "inert-unused.so",
                "--run-dir",
                str(run),
                "--target",
                _SINGLE,
            ],
        )
    assert result.exit_code == 2, (result.output, result.exception)
    assert "unbound" in result.output
    assert (run / "report.jsonl").read_bytes() == raw
    assert "report" not in json.loads((run / "profile-selection.json").read_text(encoding="utf-8"))


def test_explicit_all_slots_scope_is_read_only_scoped(tmp_path, monkeypatch):
    import os

    name = "PKCS11_CHECK_PROFILE_ALL_SLOTS"
    monkeypatch.setenv(name, "parent-inherited")
    for option in ([], ["--all-slots"]):
        run = tmp_path / ("all" if option else "default")

        def fake_native(args):
            assert os.environ.get(name) == ("1" if option else None)
            assert args[args.index("--slot") + 1] == "0"
            assert args[args.index("--pin") + 1] == ""
            assert len(args[args.index("--") + 1 :]) == 1
            (run / "report.jsonl").write_text('{"$report_type":"SessionStart"}\n', encoding="utf-8")
            (run / "results.json").write_text("{}", encoding="utf-8")
            return 0

        with patch("pkcs11_check.cli.profile_cmd._native", side_effect=fake_native):
            result = PlainCliRunner().invoke(
                app,
                [
                    "profile",
                    "--module",
                    "inert-unused.so",
                    *option,
                    "--pin",
                    "",
                    "--run-dir",
                    str(run),
                    "--target",
                    "testcases/characterization/probe_inventory.py::test_selected_slot_inventory",
                ],
            )
        assert result.exit_code == 0, (result.output, result.exception)
        assert os.environ.get(name) == "parent-inherited"
        planned = json.loads((run / "profile-selection.json").read_text(encoding="utf-8"))
        assert (planned.get("slot_inventory_scope") == "all") is bool(option)


def test_discovery_only_roster_counts_exact_cases_and_never_admits_session_actions():
    from pkcs11_check.core.characterization.profile_selection import SESSION_INDEPENDENT_NODES

    listed = PIPED.invoke(app, ["profile", "--list"])
    assert listed.exit_code == 0
    assert len(SESSION_INDEPENDENT_NODES) == 12
    assert SESSION_INDEPENDENT_NODES.keys() <= set(listed.output.splitlines())
    assert sum("test_advertised_digest_metadata[CKM_" in n for n in SESSION_INDEPENDENT_NODES) == 8
    for sensitive in (
        "test_second_public_session",
        "test_public_session_info",
        "test_sha256_abc_single",
    ):
        assert not any(n.endswith("::" + sensitive) for n in SESSION_INDEPENDENT_NODES)


@pytest.mark.parametrize(
    ("windows", "path", "shown"),
    (
        (False, "/run/report.jsonl", "/run/report.jsonl"),
        (False, "/my run/report.jsonl", "'/my run/report.jsonl'"),
        (True, r"C:\run\report.jsonl", r"C:\run\report.jsonl"),
        (True, r"C:\my run\report.jsonl", r'"C:\my run\report.jsonl"'),
    ),
)
def test_the_command_at_the_end_can_be_copied(windows: bool, path: str, shown: str) -> None:
    """cmd.exe takes single quotes as a part of the name."""
    from pkcs11_check.cli.profile_cmd import _argument

    assert _argument(path, windows=windows) == shown
