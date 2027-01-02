"""One planned shard whose files run on several independent targets."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import test_cmd
from pkcs11_check.core import preflight
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.process_check import ProcessCheck
from tests._child_crash import CRASH
from tests._process_checks import answering
from tests.test_shard_worker import (  # noqa: F401  # fixtures
    _build_plan,
    _invoke,
    _preserve_env,
    _receipt,
    qe3_so,
)

_FILES = {
    "test_a.py": "def test_ok(): pass  # as if it used the so_pin\n",
    "test_b.py": "def test_first(): pass\ndef test_wrong(): assert 0, 'finding'\n",
    "test_c.py": f"def test_ok(): pass\ndef test_crash(): {CRASH}\n",
    "test_d.py": "def test_ok(p11_module): assert p11_module\n",
    "test_e.py": (
        "import os\ndef test_target(record_property):\n"
        "    record_property('target', os.environ.get('DEMO_TARGET', 'none'))\n"
    ),
}


@pytest.fixture()
def plan(request: Any, tmp_path: Path, qe3_so: Path) -> Iterator[Any]:  # noqa: F811
    root = tmp_path / "root"
    root.mkdir()
    groups = []
    left_out = getattr(request, "param", None)
    destructive = left_out == "destructive"
    for name, body in _FILES.items():
        if name == left_out:
            continue
        (root / name).write_text(body, encoding="utf-8")
        tests = [part.split("(")[0] for part in body.split("def ")[1:]]
        groups.append((name, tuple(f"{name}::{test}" for test in tests)))
    _build_plan(
        tmp_path,
        qe3_so,
        root,
        nodes=tuple(node for _, nodes in groups for node in nodes),
        affinity_groups=tuple(groups),
        destructive=destructive,
    )

    def run(*extra: str) -> tuple[Any, Path]:
        result, attempt = _invoke(tmp_path, root, qe3_so, extra=extra)
        return result, attempt

    yield run


def _list(path: Path, *workers: str) -> list[str]:
    path.write_text("".join(f"[[worker]]\n{text}\n" for text in workers), encoding="utf-8")
    return ["--worker-config", str(path), "--workers", str(len(workers))]


def _worker(name: str, more: str = "independent = true") -> str:
    return f'id = "{name}"\nslot = 0\nenv = {{ DEMO_TARGET = "{name}" }}\n{more}'


def _rows(attempt: Path) -> list[dict[str, Any]]:
    text = (attempt / "outcomes.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines()]


@pytest.mark.parametrize(
    ("plan", "state", "tests"),
    [(None, "incomplete", 7), ("test_c.py", "completed", 5)],
    ids=["with-a-crash", "without"],
    indirect=["plan"],
)
def test_a_shard_has_the_same_outcomes_with_several_targets(
    tmp_path: Path, plan: Any, state: str, tests: int
) -> None:
    alone, attempt = plan()
    attempt = attempt.rename(tmp_path / "alone")
    shared, both = plan(*_list(tmp_path / "w.toml", _worker("a"), _worker("b"), _worker("c")))
    assert alone.exit_code == shared.exit_code == 1, shared.output
    assert _rows(attempt) == _rows(both) and len(_rows(both)) == tests
    receipts = [_receipt(attempt), _receipt(both)]
    assert receipts[0].state == receipts[1].state == state
    for name in (
        "terminal_reason",
        "public_exit_class",
        "worker_exit_code",
        "outcome_count",
        "unaccounted_nodeids",
    ):
        assert getattr(receipts[0], name) == getattr(receipts[1], name), name

    one, several = (
        json.loads((d / "results.json").read_text(encoding="utf-8")) for d in (attempt, both)
    )
    assert one["summary"] == several["summary"]
    assert [u["target"] for u in one["units"]] == [u["target"] for u in several["units"]]
    assert several["run"]["selection"]["workers"] == ["a", "b", "c"]
    ran = {t["id"]: [Path(u).name for u in t["units"]] for t in several["workers"]["targets"]}
    assert sorted(sum(ran.values(), [])) == [Path(u["target"]).name for u in one["units"]]
    (owner,) = [name for name, files in ran.items() if "test_e.py" in files]
    assert f'["target", "{owner}"]' in (both / "report.jsonl").read_text(encoding="utf-8")


@pytest.mark.parametrize("plan", ["test_c.py"], ids=["without-a-crash"], indirect=True)
def test_the_calls_of_every_look_at_a_target_are_counted(
    tmp_path: Path, plan: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: list[int] = []

    @ProcessCheck
    def look(*arguments: Any, **options: Any) -> Any:
        given = options.pop("on_start", None)

        def note(process: Any) -> None:
            started.append(process.pid)
            if given is not None:
                given(process)

        begun = original.begin(*arguments, on_start=note, **options)
        yield
        return begun.answer()

    original = preflight.run_preflight_subprocess
    for owner in (test_cmd, preflight):
        monkeypatch.setattr(owner, "run_preflight_subprocess", look)
    result, attempt = plan(*_list(tmp_path / "w.toml", _worker("a"), _worker("b")))
    assert result.exit_code == 1, result.output
    counted = json.loads((attempt / "results.json").read_text(encoding="utf-8"))["call_counters"]
    looks = [each for each in counted["by_process"] if each.get("role") == "preflight"]
    # At the start and at the end for each target, and after a failed file that was not the last.
    assert len(started) in (4, 5)
    assert counted["complete"] is True
    lines = (attempt / "processes.jsonl").read_text(encoding="utf-8").splitlines()
    rows = [json.loads(line) for line in lines]
    assert all(row["end"] == {"exit_code": 0} for row in rows)
    # Windows can give the number of an ended process to a new one. Then both share one entry of
    # ``by_process``, so all calls are compared, and not how many entries there are.
    seen = [row for row in rows if row["unit"] in ("preflight", "worker-check")]
    assert len(seen) == len(started) and all(row["calls"] for row in seen)
    assert {row["pid"] for row in seen} == {each["pid"] for each in looks}
    assert sum(row["calls"] for row in rows) == counted["total_calls"]
    # On Windows, ``started`` has the launchers of the virtual environment.
    assert os.name == "nt" or {row["pid"] for row in seen} == set(started)


@pytest.mark.parametrize(
    "second",
    ["slot = 0\nid = 'b'\nindependent = true", _worker("b", "")],
    ids=["same-token", "cannot-be-told-apart"],
)
def test_targets_that_are_not_separate_end_the_shard_before_a_test_runs(
    tmp_path: Path, plan: Any, second: str
) -> None:
    first = "slot = 0\nid = 'a'" if second.startswith("slot") else _worker("a", "")
    result, attempt = plan(*_list(tmp_path / "w.toml", first, second))
    assert result.exit_code == 2 and "workers a and b" in result.output
    assert _receipt(attempt).state == "incomplete"
    assert not (attempt / "outcomes.jsonl").exists()


@pytest.mark.parametrize(
    ("answers", "message", "tried"),
    [
        (["ok", "pin_incorrect"], "worker b: PIN incorrect for slot 0", 2),
        (["pin_incorrect"], "worker a: PIN incorrect for slot 0", 1),
        (["ok", "pin_locked"], "worker b: PIN locked for slot 0", 2),
        (["ok", "crashed"], "worker b: login probe crashed for slot 0", 2),
        (["ok", "write_protected"], "answer a login differently", 2),
        (["ok", "ok"], None, 2),
    ],
)
def test_a_shard_tries_every_pin_once_before_a_test_runs(
    tmp_path: Path,
    plan: Any,
    monkeypatch: pytest.MonkeyPatch,
    answers: list[str],
    message: str | None,
    tried: int,
) -> None:
    pins: list[bytes] = []

    def login(_module: Path, **options: Any) -> LoginProbe:
        pins.append(options["pin"])
        return LoginProbe(answers[len(pins) - 1])

    monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", answering(login))
    monkeypatch.setenv("DEMO_PIN_A", "1111")
    monkeypatch.setenv("DEMO_PIN_B", "2222")
    workers = [_worker(n, f'independent = true\npin_env = "DEMO_PIN_{n.upper()}"') for n in "ab"]
    result, attempt = plan(*_list(tmp_path / "w.toml", *workers))
    assert pins == [b"1111", b"2222"][:tried]
    if message is None:
        assert result.exit_code == 1 and (attempt / "outcomes.jsonl").exists()
        return
    assert result.exit_code == 2 and message in " ".join(result.output.split())
    assert _receipt(attempt).state == "incomplete" and not (attempt / "outcomes.jsonl").exists()


@pytest.mark.parametrize("plan", ["destructive"], indirect=True)
@pytest.mark.parametrize("user_pin", [True, False])
def test_a_shard_tries_the_so_pin_of_every_token_once(
    tmp_path: Path, plan: Any, monkeypatch: pytest.MonkeyPatch, user_pin: bool
) -> None:
    pins: list[tuple[bytes, bytes]] = []

    def login(_module: Path, **options: Any) -> LoginProbe:
        pins.append((options["pin"], options["so_pin"]))
        return LoginProbe("ok" if len(pins) == 1 else "so_pin_incorrect")

    monkeypatch.setattr(test_cmd, "run_login_probe_subprocess", answering(login))
    if user_pin:
        monkeypatch.setenv("P11TEST_PIN", "1111")
    else:
        monkeypatch.delenv("P11TEST_PIN", raising=False)
    more = 'independent = true\nso_pin_env = "DEMO_SO_'
    for name in "ab":
        monkeypatch.setenv(f"DEMO_SO_{name}", f"officer-{name}")
    workers = [_worker(name, f'{more}{name}"') for name in "ab"]
    result, attempt = plan(*_list(tmp_path / "w.toml", *workers), "--destructive")
    user = b"1111" if user_pin else b""
    assert pins == [(user, b"officer-a"), (user, b"officer-b")]
    assert result.exit_code == 2 and not (attempt / "outcomes.jsonl").exists()
    said = " ".join(result.output.split())
    assert "worker b: SO PIN incorrect for slot 0" in said and "officer" not in said


@pytest.mark.parametrize(
    ("second", "extra", "reason"),
    [
        ('id = "b"\nuri = "pkcs11:token=B"', [], "select tokens by slot"),
        ('id = "b"\nslot = 1\npin_env = "DEMO_ABSENT_PIN"', [], "DEMO_ABSENT_PIN is not set"),
        (_worker("b"), ["--resume"], "--resume cannot be used"),
    ],
)
def test_unusable_lists_are_refused_before_the_shard_starts(
    tmp_path: Path, plan: Any, second: str, extra: list[str], reason: str
) -> None:
    result, attempt = plan(*_list(tmp_path / "w.toml", _worker("a"), second), *extra)
    assert result.exit_code == 2 and reason in " ".join(result.output.split())
    assert not list(attempt.glob("*receipt*"))
