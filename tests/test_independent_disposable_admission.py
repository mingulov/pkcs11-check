"""Provider-free control of separate ordinary disposable worker authority."""

import json
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from pkcs11_check.cli import _independent_test as pilot
from pkcs11_check.cli.app import app
from tests.test_independent_ordinary_cli import _launch

_AUTH_FILE = "characterization/worker_user_session.py"
_DATA_FILE = "characterization/worker_session_data.py"
_PIN_REF = "TEST_ONLY_DISPOSABLE_USER_PIN"
_FAKE_PIN = "test-only-path-absent"


def _configuration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, kind: str = "user"):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PYTHONPATH", raising=False)
    monkeypatch.delenv("PKCS11_CHECK_COUNTERS_FLUSH_K", raising=False)
    monkeypatch.setattr(pilot, "require_independent_installation", lambda: None)
    root = tmp_path / "source"
    (root / "characterization").mkdir(parents=True)
    for name in (_AUTH_FILE, _DATA_FILE, "characterization/probe_public_digest.py"):
        (root / name).write_text("assert 2 + 3 == 5\n", encoding="ascii")
    monkeypatch.setattr(pilot, "get_testcases_root", lambda: root)
    run = Mock(return_value=0)
    monkeypatch.setattr(pilot, "run_ordinary_independent_test", run)

    def never_spawn(*_args, **_kwargs):
        pytest.fail("This authority test must not dispatch a subprocess")

    monkeypatch.setattr(subprocess, "Popen", never_spawn)
    cli, out = _launch(tmp_path)
    record = tmp_path / "workers.toml"
    content = '[[worker]]\nid="lab"\nslot=0\n'
    if kind in {"user", "so", "missing", "empty"}:
        content += f'pin_env="{_PIN_REF}"\n'
    if kind == "so":
        content += 'so_pin_env="TEST_ONLY_DISPOSABLE_SO"\n'
    record.write_text(content, encoding="ascii")
    monkeypatch.delenv(_PIN_REF, raising=False)
    if kind in {"user", "so", "empty"}:
        monkeypatch.setenv(_PIN_REF, _FAKE_PIN if kind != "empty" else "")
    return cli, out, run


def test_disposable_flags_explicit_roster_and_credentials_do_not_leave_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cli, output, run = _configuration(tmp_path, monkeypatch)
    outcome = CliRunner().invoke(app, [*cli[:-1], "--worker-disposable", _AUTH_FILE, _DATA_FILE])
    assert outcome.exit_code == 0, outcome.output
    assert _FAKE_PIN not in outcome.output
    request = run.call_args.args[0]
    assert request.disposable_users is not None
    (worker,) = request.disposable_users
    assert worker.environment().get("P11TEST_PIN") is None
    assert _PIN_REF not in worker.environment(include_credentials=True)
    assert worker.environment(include_credentials=True)["P11TEST_PIN"] == _FAKE_PIN
    assert _FAKE_PIN not in repr(request)
    assert tuple(path.name for path in request.files) == (
        "worker_user_session.py",
        "worker_session_data.py",
    )
    assert not output.parent.exists()


@pytest.mark.parametrize(
    ("kind", "variants", "message"),
    [
        ("none", (), "USER PIN reference"),
        ("missing", (), "missing or invalid secret reference"),
        ("empty", (), "nonempty USER PIN"),
        ("so", (), "SO PIN"),
        ("user", ("--shard-plan", "never-open"), "unplanned"),
        ("user", ("--slot", "0"), "run-wide"),
        ("user", ("--match", "owned"), "not compatible"),
        ("user", ("--pin", "do-not-show"), "not compatible"),
        ("user", ("--drop-worker-config",), "requires --worker-config"),
        ("user", ("--public-file",), "reviewed disposable"),
    ],
)
def test_disposable_worker_refuses_before_work(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    variants: tuple[str, ...],
    message: str,
) -> None:
    cli, out, run = _configuration(tmp_path, monkeypatch, kind=kind)
    target = _AUTH_FILE
    cli.pop()
    if variants == ("--drop-worker-config",):
        pos = cli.index("--worker-config")
        del cli[pos : pos + 2]
    elif variants == ("--public-file",):
        target = "characterization/probe_public_digest.py"
    else:
        cli.extend(variants)
    result = CliRunner().invoke(app, [*cli, "--worker-disposable", target])
    assert result.exit_code == 2 and message in result.output, result.output
    assert _FAKE_PIN not in result.output and "do-not-show" not in result.output
    run.assert_not_called()
    assert not out.parent.exists()


@pytest.mark.parametrize("defect", (None, "missing", "duplicate", "foreign"))
def test_disposable_cleanup_requires_each_success_exactly_once(tmp_path: Path, defect: str | None):
    from pkcs11_check.core.cleanup_evidence import read_cleanup_evidence

    kinds = (
        "independent_session_data_destroy",
        "independent_user_logout",
        "session_close",
        "module_finalize",
    )
    observed = list(kinds)
    if defect == "missing":
        observed.remove("independent_user_logout")
    if defect == "duplicate":
        observed.append("independent_user_logout")
    rows = []
    for kind in observed:
        for phase in ("intent", "outcome"):
            row = {
                "schema": 1,
                "seq": len(rows) + 1,
                "kind": kind,
                "phase": phase,
                "pid": 53 if kind == "independent_user_logout" and defect == "foreign" else 23,
            }
            if phase == "outcome":
                row.update(rv=0, outcome="ok")
            rows.append(row)
    path = tmp_path / "cleanup.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="ascii")
    result = read_cleanup_evidence(path, owner_pid=23, required_once=kinds)
    assert result.present and result.contradictory is (defect is not None)


def test_public_owned_session_retains_durable_close_only_when_requested(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.core.cleanup_evidence import CLEANUP_EVIDENCE_ENV, read_cleanup_evidence
    from pkcs11_check.fixtures import _teardown_session

    target = tmp_path / "cleanup.jsonl"
    monkeypatch.setenv(CLEANUP_EVIDENCE_ENV, str(target))
    raw = Mock()
    raw.C_CloseSession.return_value = 0
    _teardown_session(raw, 7, False, fixture_name="inert")
    assert not target.exists()
    _teardown_session(raw, 8, False, fixture_name="inert", durable_close=True)
    state = read_cleanup_evidence(target)
    assert state.present and state.details["session_close"] == {"outcome": "ok", "rv": 0}
    assert [call.args for call in raw.C_CloseSession.call_args_list] == [(7,), (8,)]
