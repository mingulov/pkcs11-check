"""An ordinary interrupted calculation must not erase already returned inventory rows."""

import pytest

from pkcs11_check.cli import info_cmd


def stopped_after_row():
    header = info_cmd.ModuleInfo("local-fixture", "2.40", (), ())
    info_cmd._progress("header", header)
    info_cmd._progress("slot", info_cmd.SlotInfo(0, "first", True, None, None, ()))
    info_cmd._progress("names", ("DIGEST", "DIGEST"))
    info_cmd._progress("mechanism", (0, ("DIGEST", "0", "0")))
    raise ValueError("fixture stopped; no provider was called")


def healthy_after_row():
    header = info_cmd.ModuleInfo("local-fixture", "2.40", (), ())
    info_cmd._progress("header", header)
    return 17


def test_completed_prefix_survives_cooperative_child_error(capsys):
    with pytest.raises(info_cmd.InfoQueryError, match="fixture stopped") as got:
        info_cmd._run_isolated(stopped_after_row)
    assert got.value.prefix is not None
    assert got.value.prefix.slots[0].mechanisms == (
        ("DIGEST", "0", "0"),
        ("DIGEST", "unknown", "unknown"),
    )
    info_cmd._render_module_info(got.value.prefix, partial=True)
    assert "observed before interruption" in capsys.readouterr().out


def test_progress_does_not_replace_a_successful_final_answer():
    assert info_cmd._run_isolated(healthy_after_row) == 17


def test_partial_console_does_not_call_an_unfinished_enumeration_empty(tmp_path, monkeypatch):
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    marker = tmp_path / "ordinary-test-file"
    marker.touch()
    prefix = info_cmd.ModuleInfo(
        "local-fixture", "2.40", (), (info_cmd.SlotInfo(0, "observed", True, None, None, ()),)
    )

    def interrupted(*args, **more):
        raise info_cmd.InfoQueryError("ordinary interruption", prefix)

    monkeypatch.setattr(info_cmd, "_run_isolated", interrupted)
    result = PlainCliRunner().invoke(app, ["info", "--module", str(marker)])
    assert result.exit_code == 3
    assert "observed before interruption" in result.output
    assert "Mechanism rows received (0)" in result.output
    assert "ordinary interruption" in result.output


def exit_after_progress():
    import os

    info_cmd._progress("header", info_cmd.ModuleInfo("local-fixture", "2.40", (), ()))
    info_cmd._progress("slot", info_cmd.SlotInfo(0, "observed", True, None, None, ()))
    info_cmd._progress("names", tuple(f"M{i:05}" for i in range(12000)))
    os._exit(17)


def test_large_completed_progress_survives_immediate_exit():
    with pytest.raises(info_cmd.InfoQueryCrashError) as got:
        info_cmd._run_isolated(exit_after_progress, timeout=15)
    assert got.value.exitcode == 17
    assert got.value.prefix is not None
    assert len(got.value.prefix.slots[0].mechanisms) == 12000
