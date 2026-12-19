"""Existing plan -> workers -> separate merge using only public synthetic cases."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from pkcs11_check.cli import shard_cmd, test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import preflight
from pkcs11_check.core.shard_plan import load_shard_plan
from pkcs11_check.raw.api import RawPKCS11
from tests._plain_cli_runner import PlainCliRunner
from tests._profile_provider_audit import PROFILE_PROVIDER_AUDIT
from tests.test_profile_command import _inert_preflight
from tests.test_shard_planner import _planner_env as _planner_env

_RUNTIME = "b" * 64  # explicitly synthetic, no claim of provider equivalence


def _recorded_operations(path: Path) -> set[str]:
    return {
        value["operation"]
        for line in path.read_text(encoding="utf-8").splitlines()
        if (row := json.loads(line)).get("$report_type") == "TestReport"
        and row.get("when") == "call"
        for name, value in row.get("user_properties", [])
        if name == "pkcs11_characterization_v2"
    }


def _public_stub(name: str, operation: str, **fields: int) -> str:
    return (
        "from pkcs11_check.testcases.characterization._measure import emit\n"
        f"def {name}(p11_config, record_property):\n"
        "    assert not p11_config.pin and not p11_config.so_pin\n"
        f"    emit(record_property, operation={operation!r}, mechanism=None,\n"
        "         parameters={}, ckr=0, behavior='returned', oracle_id=None,\n"
        "         context={'profile':'common', 'fixture':'public_serial_session',\n"
        f"                  'call_shape':'single', 'returned_stage':{operation!r},\n"
        f"                  **{fields!r}}})\n"
    )


@pytest.fixture(autouse=True)
def _preserve_env():
    saved = dict(os.environ)
    yield
    os.environ.clear()
    os.environ.update(saved)


def test_native_profile_partition_keeps_originals_and_reports_absent_shard(
    _planner_env, monkeypatch
):
    """No provider native library is built or loaded in either worker."""
    root, module = _planner_env["tree"], _planner_env["module"]
    module.write_text("A synthetic module identity, deliberately not an ELF.", encoding="utf-8")
    folder = root / "characterization"
    folder.mkdir()
    tests = {
        "probe_first.py": (
            _public_stub("test_profile_first", "C_GetInfo", cryptoki_major=2, cryptoki_minor=40)
            + "def test_disabled():\n    raise AssertionError('disabled case executed')\n"
        ),
        "probe_second.py": _public_stub("test_profile_second", "C_GetSlotInfo", slot_flags=1),
        "probe_extra.py": "def test_profile_extra():\n    assert False\n",
    }
    for name, body in tests.items():
        (folder / name).write_text(body, encoding="utf-8")
    disabled = {"characterization/probe_first.py::test_disabled"}

    def configured_baseline(**_kwargs):
        return disabled, "synthetic-disabled-baseline"

    safe = _planner_env["root"] / "audit"
    safe.mkdir()
    (safe / "sitecustomize.py").write_text(
        PROFILE_PROVIDER_AUDIT,
        encoding="utf-8",
    )
    monkeypatch.setenv("PYTHONPATH", str(safe) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    monkeypatch.chdir(_planner_env["root"])
    Path("pkcs11_check.toml").write_text(
        'pin="fake-toml"\nso_pin="fake-so-toml"\n', encoding="utf-8"
    )
    monkeypatch.setenv("P11TEST_PIN", "fake-env")
    monkeypatch.setenv("p11test_so_pin", "fake-lower-case-env")

    census_calls = []

    def no_auth_preflight(*args, **kwargs):
        census_calls.append(True)
        assert not any(
            v for k, v in os.environ.items() if k.upper() in {"P11TEST_PIN", "P11TEST_SO_PIN"}
        ), "Read-only profile census must not pass PINs to provider subprocess"
        return _inert_preflight(*args, **kwargs)

    monkeypatch.setattr(preflight, "run_preflight_subprocess", no_auth_preflight)
    for cli in (shard_cmd, test_cmd):
        monkeypatch.setattr(cli, "get_testcases_root", lambda: root)
        monkeypatch.setattr(cli, "run_preflight_subprocess", no_auth_preflight)
        monkeypatch.setattr(cli, "resolve_disabled_nodeids", configured_baseline)
    monkeypatch.setattr(
        RawPKCS11,
        "from_lib",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("native load")),
    )

    runner = PlainCliRunner()
    plan = _planner_env["root"] / "profile-plan"
    common = ["--module", str(module), "--runtime-equivalence-sha256", _RUNTIME]
    result = runner.invoke(
        app,
        [
            "plan-shards",
            *common,
            "--shards",
            "2",
            "--whole-files",
            "--out",
            str(plan),
            "--profile-target",
            str(folder / "probe_first.py"),
            "--profile-target",
            str(folder / "probe_second.py"),
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    resolved = load_shard_plan(plan, testcases_root=root)
    expected = {
        "characterization/probe_first.py::test_profile_first",
        "characterization/probe_second.py::test_profile_second",
    }
    assert set(resolved.admitted) == expected
    assert dict(resolved.exclusions).keys() == disabled
    assert len(resolved.shards) == 2
    assert {node for s in resolved.shards for node in s.nodeids} == expected
    assert all(len(s.files) == len(s.nodeids) == 1 for s in resolved.shards)
    assert resolved.shards[0].files != resolved.shards[1].files

    refuses = _planner_env["root"] / "invalid-explicit-auth"
    result = runner.invoke(
        app,
        [
            "test",
            *common,
            "--shard-plan",
            str(plan),
            "--shard-index",
            "0",
            "--shard-attempt-id",
            "no-auth",
            "--shard-resource-id",
            "no-auth-resource",
            "--isolation",
            "file",
            "--recover-mode",
            "off",
            "--output",
            "json",
            "--output-file",
            str(refuses / "results.json"),
            "--pin",
            "fake-explicit",
        ],
    )
    assert result.exit_code == 2 and "forbid explicit PINs" in result.output
    assert len(census_calls) == 1 and not refuses.exists()

    runs: list[Path] = []
    for index in range(2):
        out = _planner_env["root"] / f"native-shard-{index}"
        result = runner.invoke(
            app,
            [
                "test",
                *common,
                "--shard-plan",
                str(plan),
                "--shard-index",
                str(index),
                "--shard-attempt-id",
                f"attempt-{index}",
                "--shard-resource-id",
                f"fake-resource-{index}",
                "--isolation",
                "file",
                "--recover-mode",
                "off",
                "--output",
                "json",
                "--output-file",
                str(out / "results.json"),
            ],
        )
        assert result.exit_code == 0, (result.output, result.exception)
        runs.append(out)

    assert len(census_calls) == 3
    assert os.environ["P11TEST_PIN"] == "fake-env"
    assert os.environ["p11test_so_pin"] == "fake-lower-case-env"
    raw = [(out / "report.jsonl").read_bytes() for out in runs]
    operations = [_recorded_operations(out / "report.jsonl") for out in runs]
    assert set.union(*operations) == {"C_GetInfo", "C_GetSlotInfo"}
    assert all(len(ops) == 1 for ops in operations)
    for out, assignment in zip(runs, resolved.shards, strict=True):
        outcome_ids = {
            json.loads(line)["nodeid"]
            for line in (out / "outcomes.jsonl").read_text(encoding="utf-8").splitlines()
        }
        assert outcome_ids == set(assignment.nodeids)
        assert not any(
            b"test_profile_extra" in (out / name).read_bytes()
            for name in ("report.jsonl", "outcomes.jsonl")
        )

    def merge(output: Path, inputs: list[Path]) -> int:
        result = runner.invoke(
            app,
            [
                "merge-shards",
                "--plan",
                str(plan),
                "--output",
                str(output),
                *map(str, inputs),
            ],
        )
        assert result.exception is None or isinstance(result.exception, SystemExit), result.output
        return result.exit_code

    complete = _planner_env["root"] / "merged"
    assert merge(complete, runs) == 0
    assert _recorded_operations(complete / "report.jsonl") == set.union(*operations)
    salvage = _planner_env["root"] / "salvage"
    assert merge(salvage, runs[:1]) == 1
    data = json.loads((salvage / "results.json").read_text(encoding="utf-8"))
    assert data["shards"]["plan"]["missing_shard_ids"] == [1]
    assert _recorded_operations(salvage / "report.jsonl") == operations[0]
    assert [(out / "report.jsonl").read_bytes() for out in runs] == raw
    refused = _planner_env["root"] / "refused"
    assert merge(refused, [runs[0], runs[0]]) == 2
    assert not refused.exists()


@pytest.mark.parametrize(
    "invalid",
    [
        "test_alpha.py",
        "characterization_disposable/probe_cts.py",
        "characterization/probe_real.py::test_real",
    ],
)
def test_profile_plan_rejects_nonfiles_before_preflight(_planner_env, monkeypatch, invalid):
    root, module = _planner_env["tree"], _planner_env["module"]
    monkeypatch.setattr(shard_cmd, "get_testcases_root", lambda: root)
    folder = root / "characterization"
    folder.mkdir()
    (folder / "probe_real.py").write_text("def test_real(): pass\n", encoding="utf-8")
    calls = []

    def never_preflight(*_args, **_kwargs):
        calls.append(True)
        raise AssertionError("Unexpected preflight")

    monkeypatch.setattr(shard_cmd, "run_preflight_subprocess", never_preflight)
    plan = _planner_env["root"] / "rejected"
    result = PlainCliRunner().invoke(
        app,
        [
            "plan-shards",
            "--module",
            str(module),
            "--runtime-equivalence-sha256",
            _RUNTIME,
            "--shards",
            "1",
            "--profile-target",
            str(root / invalid),
            "--out",
            str(plan),
        ],
    )
    assert result.exit_code == 2, (result.output, result.exception)
    assert not calls and not plan.exists()


def test_profile_plan_scope_refuses_mixed_or_disposable_files(tmp_path):
    from pkcs11_check.core.characterization.shard_scope import is_public_profile_plan

    folder = tmp_path / "characterization"
    folder.mkdir()
    (folder / "probe_checked.py").touch()
    ordinary = "test_ordinary.py::test_case"
    public = "characterization/probe_checked.py::test_case"
    disposable = "characterization_disposable/probe_objects.py::test_case"
    assert not is_public_profile_plan((ordinary,), tmp_path)
    assert is_public_profile_plan((public,), tmp_path)
    for nodes in ((ordinary, public), (public, disposable), (disposable,)):
        with pytest.raises(ValueError, match="cannot include"):
            is_public_profile_plan(nodes, tmp_path)


def _admission_stub(name: str, reason: str) -> str:
    return (
        "import pytest\n"
        "from pkcs11_check.core.characterization.admission import record_admission\n"
        f"def {name}(record_property):\n"
        "    record_admission(record_property, operation='C_Digest',\n"
        f"                     mechanism='CKM_SHA256', reason={reason!r})\n"
        "    pytest.skip('free text that differs from every other skip')\n"
    )


def test_planned_shards_keep_per_case_admission_reasons(_planner_env, monkeypatch):
    """Two planned cases skip for different admission reasons; neither is blended."""
    from pkcs11_check.core.characterization.native_profile import profile_report

    root, module = _planner_env["tree"], _planner_env["module"]
    module.write_text("A synthetic module identity, deliberately not an ELF.", encoding="utf-8")
    folder = root / "characterization"
    folder.mkdir()
    (folder / "probe_absent.py").write_text(
        _admission_stub("test_absent", "mechanism_not_advertised"), encoding="utf-8"
    )
    (folder / "probe_entry.py").write_text(
        _admission_stub("test_entry", "function_entry_point_unavailable"), encoding="utf-8"
    )
    (folder / "probe_plain.py").write_text(
        "import pytest\ndef test_plain():\n    pytest.skip('free text that differs')\n",
        encoding="utf-8",
    )
    safe = _planner_env["root"] / "audit"
    safe.mkdir()
    (safe / "sitecustomize.py").write_text(PROFILE_PROVIDER_AUDIT, encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", str(safe) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    monkeypatch.chdir(_planner_env["root"])
    for cli in (shard_cmd, test_cmd):
        monkeypatch.setattr(cli, "get_testcases_root", lambda: root)
        monkeypatch.setattr(cli, "run_preflight_subprocess", _inert_preflight)
        monkeypatch.setattr(cli, "resolve_disabled_nodeids", lambda **_k: (set(), "synthetic"))
    monkeypatch.setattr(preflight, "run_preflight_subprocess", _inert_preflight)
    monkeypatch.setattr(
        RawPKCS11,
        "from_lib",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("native load")),
    )
    runner = PlainCliRunner()
    plan = _planner_env["root"] / "admission-plan"
    common = ["--module", str(module), "--runtime-equivalence-sha256", _RUNTIME]
    result = runner.invoke(
        app,
        [
            "plan-shards",
            *common,
            "--shards",
            "3",
            "--whole-files",
            "--out",
            str(plan),
            *(
                arg
                for name in ("probe_absent", "probe_entry", "probe_plain")
                for arg in ("--profile-target", str(folder / f"{name}.py"))
            ),
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    runs: list[Path] = []
    for index in range(3):
        out = _planner_env["root"] / f"admission-shard-{index}"
        result = runner.invoke(
            app,
            [
                "test",
                *common,
                "--shard-plan",
                str(plan),
                "--shard-index",
                str(index),
                "--shard-attempt-id",
                f"attempt-{index}",
                "--shard-resource-id",
                f"fake-resource-{index}",
                "--isolation",
                "file",
                "--recover-mode",
                "off",
                "--output",
                "json",
                "--output-file",
                str(out / "results.json"),
            ],
        )
        assert result.exit_code == 0, (result.output, result.exception)
        runs.append(out)
    reasons: dict[str, str | None] = {}
    for out in runs:
        profile = profile_report(out / "report.jsonl")
        for attempt in profile["attempts"]:
            assert attempt["collection"] == "skipped" and attempt["observations"] == []
            admission = attempt["admission"]
            reasons[attempt["node"].rsplit("::", 1)[1]] = admission and admission["reason"]
    assert reasons == {
        "test_absent": "mechanism_not_advertised",
        "test_entry": "function_entry_point_unavailable",
        "test_plain": None,
    }
    merged = _planner_env["root"] / "admission-merged"
    result = runner.invoke(
        app, ["merge-shards", "--plan", str(plan), "--output", str(merged), *map(str, runs)]
    )
    assert result.exit_code == 0, (result.output, result.exception)
    unbound = profile_report(merged / "report.jsonl", merged_unbound=True)
    assert {
        a["node"].rsplit("::", 1)[1]: a["admission"] and a["admission"]["reason"]
        for a in unbound["attempts"]
    } == reasons
