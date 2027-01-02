"""Workers change how long an isolated run takes, never what it reports.

Every comparison runs the real runner on real pytest child processes: once
without workers and once with several, over files that pass, fail, skip, crash,
hang and reach the crash limit.
"""

from __future__ import annotations

import io
import json
import os
import re
import signal
import subprocess
import sys
import textwrap
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check.core import file_order, file_runner
from pkcs11_check.core._run_units import IsolatedReportConfig
from pkcs11_check.core.file_order import is_large, longest_first
from pkcs11_check.core.merge import merge_results_payloads
from pkcs11_check.core.nodeids import testcases_tail as tail_of
from pkcs11_check.core.provider_workers import (
    RunWorker,
    WorkerLane,
    WorkerPool,
    worker_environment,
)
from pkcs11_check.core.recovery import build_recovery_config
from pkcs11_check.report.__main__ import main as report_main
from tests._child_crash import CRASH

# Every test starts many Python processes, which takes minutes on a slow Windows machine.
pytestmark = [pytest.mark.timeout(300), pytest.mark.independent_tests]

_FILES = {
    "test_a_mixed.py": """
        import pytest
        def test_pass(): print("hello from a")
        def test_fail(): assert 1 == 2, "real finding"
        def test_skip(): pytest.skip("absent capability")
        @pytest.mark.xfail(reason="known deviation", strict=False)
        def test_xfail(): assert False
        """,
    "test_b_crash_once.py": f"""
        def test_before(): pass
        def test_crash(): {CRASH}
        def test_after(): pass
        """,
    "test_c_crash_limit.py": f"""
        import pytest
        @pytest.mark.parametrize("n", range(4))
        def test_crash(n): {CRASH}
        def test_end(): pass
        """,
    "test_d_hang.py": """
        import time
        def test_quick(): pass
        def test_hang(): time.sleep(600)
        def test_later(): pass
        """,
    "test_e_plain.py": "def test_one(): pass\ndef test_two(): pass\n",
    "test_f_broken.py": "raise RuntimeError('cannot be imported')\n",
}


def _files(tmp_path: Path, names: list[str]) -> list[str]:
    folder = tmp_path / "suite"
    folder.mkdir()
    for name in names:
        (folder / name).write_text(textwrap.dedent(_FILES[name]), encoding="utf-8")
    return [str(folder / name) for name in names]


def _args(test_timeout: int) -> list[str]:
    return ["-q", "--tb=short", "-p", "no:cacheprovider", f"--timeout={test_timeout}"]


def _workers(count: int, test_timeout: int = 2, **env: str) -> list[RunWorker]:
    return [
        RunWorker(
            id=f"w{n}", pytest_args=tuple(_args(test_timeout)), env={"TARGET": f"t{n}", **env}
        )
        for n in range(count)
    ]


def _run(
    out: Path,
    units: list[str],
    *,
    workers: int,
    limit: int = 2,
    granularity: Any = "mixed",
    test_timeout: int = 2,
    targets: list[RunWorker] | None = None,
    earlier: dict[str, float] | None = None,
) -> tuple[int, dict[str, Any], list[dict[str, Any]], dict[str, Any], str]:
    out.mkdir()
    shown = io.StringIO()
    code = file_runner.run_isolated_pytest_units(
        list(units),
        _args(test_timeout),
        # Above the --timeout of a test: starting Python counts here, and on a busy
        # machine a quick file must not time out in one of two compared runs.
        timeout=20,
        state_file=out / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig("json", out / "results.json", out / "report.jsonl"),
        resume=False,
        stop_on_failure=False,
        console=Console(file=shown, width=10_000),
        granularity=granularity,
        max_crashes_per_file=limit,
        workers=targets or (_workers(workers, test_timeout) if workers else ()),
        prior_seconds=earlier,
    )
    records = [
        json.loads(line) for line in (out / "report.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    return (
        code,
        json.loads((out / "results.json").read_text(encoding="utf-8")),
        records,
        json.loads((out / "state.json").read_text(encoding="utf-8")),
        shown.getvalue().replace("\r\n", "\n"),  # a worker writes the line ends of the system
    )


_VOLATILE = re.compile(
    r"(duration|start|stop|created|time|pid|_at$|seconds|mono|fingerprint|run_id|observed_seq)"
)


def _stable(value: Any) -> Any:
    """Drop clocks, process ids and temporary file names; keep everything else."""
    if isinstance(value, dict):
        return {k: _stable(v) for k, v in value.items() if not _VOLATILE.search(k)}
    if isinstance(value, list):
        return [_stable(item) for item in value]
    if isinstance(value, str):
        value = re.sub(r"in \d+\.\d+s( \(\d+:\d+:\d+\))?", "in Ns", value)
        value = re.sub(r"0x[0-9a-f]{8,}", "0xN", value)  # thread ids in a crash trace
        # Which helper threads still live at a crash is chance, and their stacks decide which
        # part of the current thread's stack is left out of an excerpt: keep its first lines.
        value = re.sub(r"^Thread 0xN .*\n(?:  .*\n)+\n?", "", value, flags=re.MULTILINE)
        value = re.sub(
            r"(Current thread .*\n(?:  .*\n){2})"
            r"(?:(?:  .*|\[\.\.\. \d+ characters left out \.\.\.\]\n.*)\n)*",
            r"\1",
            value,
        )
        # The last lines of a stack say how its process was started: as a program or as a copy
        # of a prepared one (`fork_server`).
        value = re.sub(r"(\[\.\.\. )\d+( characters left out.*\n).*\n(?:  .*\n)*", r"\1N\2", value)
        # After a timeout; the line is filled up with ~, so its ends depend on the number.
        value = re.sub(r"~* (Stack of \S+) \(\d+\) ~*", r"~ \1 (N) ~", value)
        value = re.sub(r"pkcs11-check-logs-\w{8}", "logs", value)
        return re.sub(r"pkcs11-check-[\w-]+?-\w{8}\.(jsonl|txt)", r"tmp.\1", value)
    return value


def test_a_shorter_thread_number_is_no_difference() -> None:
    lines = [f"\n{f' Stack of MainThread ({n}) ':~^80}\n" for n in (812, 8123, 81234)]
    assert len(set(map(_stable, lines))) == 1


def test_a_helper_thread_that_still_lives_is_no_difference() -> None:
    def trace(helpers: int, name: str = "test_b.py") -> str:
        helper = (
            "Thread 0x000076d61e1ff6c0 (most recent call first):\n"
            + '  File "threading.py", line 1 in run\n' * 5
            + "\n"
        )
        stack = "".join(f'  File "{name}", line {n} in f\n' for n in range(200))
        return (
            "Fatal Python error: Aborted\n\n"
            + helper * helpers
            + "Current thread 0x000076d622223780 (most recent call first):\n"
            + stack
            + "\nExtension modules: _cffi_backend (total: 1)"
        )

    def excerpt(text: str) -> str:
        return f"{text[:1500]}\n[... {len(text) - 3000} characters left out ...]\n{text[-1500:]}"

    for shown in (str, excerpt):
        assert len({_stable(shown(trace(helpers))) for helpers in (0, 1, 2)}) == 1
        assert _stable(shown(trace(0))) != _stable(shown(trace(0, "test_c.py")))
        assert "Extension modules" in _stable(shown(trace(1)))


_SEVERAL = ["test_a_mixed.py", "test_c_crash_limit.py", "test_d_hang.py", "test_f_broken.py"]


@pytest.mark.parametrize(
    ("workers", "names", "last_first"),
    [
        (1, ["test_a_mixed.py", "test_b_crash_once.py"], False),
        (3, _SEVERAL, False),
        (3, _SEVERAL, True),
    ],
    ids=["one", "three", "three, from the last file on"],
)
def test_every_result_and_report_matches_a_run_without_workers(
    tmp_path: Path, workers: int, names: list[str], last_first: bool
) -> None:
    units = _files(tmp_path, names)
    names = [tail_of(file_runner._unit_file_key(unit)) for unit in units]
    earlier = {name: float(n) for n, name in enumerate(names)} if last_first else None
    plain = _run(tmp_path / "plain", units, workers=0, earlier=earlier)
    shared = _run(tmp_path / "shared", units, workers=workers, earlier=earlier)

    started = re.findall(r"worker w\d: started (.+)", shared[4])
    in_order = units[::-1] if last_first else units
    assert started[:workers] == in_order[:workers]
    number_of = {unit: int(n) for n, unit in re.findall(r"\[(\d+)/\d+\] (.+)", shared[4])}
    numbers = [number_of[unit] for unit in started]
    assert numbers[0] == 1 and numbers == sorted(set(numbers))
    assert plain[0] == shared[0] == 1
    block = shared[1].pop("workers")
    assert "workers" not in plain[1]
    assert _stable(shared[1]) == _stable(plain[1])
    assert _stable(shared[2]) == _stable(plain[2])
    assert _stable(shared[3]) == _stable(plain[3])
    summary = plain[1]["summary"]
    assert summary["crashed"] and bool(summary["timeout"]) is (workers == 3)
    assert block["count"] == workers
    ran = [unit for target in block["targets"] for unit in target["units"]]
    assert len(ran) == len(set(ran))
    limited = {r["target"] for r in shared[3]["results"] if r["status"] == "crash_limited"}
    assert set(ran) == set(shared[3]["units"]) - limited


def test_every_process_of_a_file_belongs_to_the_target_of_that_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The unit, the confirmation of a crash, retries and single tests alike."""
    folder = tmp_path / "suite"
    folder.mkdir()
    log = tmp_path / "log"
    log.mkdir()
    # Every process writes down which target its arguments and its environment name.
    (folder / "conftest.py").write_text(
        "import json, os, pathlib, sys\n"
        "def pytest_addoption(parser): parser.addoption('--own')\n"
        "def pytest_configure(config):\n"
        "    seen = [config.getoption('--own'), os.environ.get('TARGET'),\n"
        "            os.environ.get('PKCS11_CHECK_TARGET_BINDING'), os.environ.get('SECRET'),\n"
        "            ' '.join(sys.argv)]\n"
        f"    pathlib.Path({str(log)!r}, str(os.getpid())).write_text(\n"
        "        json.dumps(seen), encoding='utf-8')\n",
        encoding="utf-8",
    )
    # A file that dies while it is loaded is divided into single tests. The second one
    # dies only after that happened to the first, when its own place in the list has moved.
    single = tmp_path / "single"
    whole = "'--report-log' in sys.argv and not any('::' in a for a in sys.argv)"
    for name, wait in (("a", ""), ("b", f"while not os.path.exists({str(single)!r}): pass")):
        (folder / f"test_{name}.py").write_text(
            f"import os, sys, pytest\nif {whole}:\n    {wait or 'pass'}\n    {CRASH}\n"
            "@pytest.mark.parametrize('n', range(5))\n"
            f"def test_step(n): open({str(single)!r}, 'w').close()\n",
            encoding="utf-8",
        )
    (folder / "test_c_retries.py").write_text(
        "import pytest\n@pytest.mark.parametrize('n', range(4))\n"
        f"def test_step(n):\n    if n in (1, 2): {CRASH}\n",
        encoding="utf-8",
    )
    (folder / "test_z_hang.py").write_text(
        "import time\ndef test_ok(): pass\ndef test_hang(): time.sleep(600)\n", encoding="utf-8"
    )
    monkeypatch.setenv("SECRET", "of-the-first")
    units = [str(folder / f"test_{name}.py") for name in ("a", "b", "c_retries", "z_hang")]
    targets = [
        RunWorker(
            id=f"w{n}",
            pytest_args=(*_args(2), f"--own=t{n}"),
            env={
                "TARGET": f"t{n}",
                "PKCS11_CHECK_TARGET_BINDING": f"bound-{n}",
                "SECRET": "of-the-first" if n == 0 else None,
            },
        )
        for n in range(2)
    ]
    _, results, _, state, _ = _run(tmp_path / "out", units, workers=2, limit=0, targets=targets)
    owner = {
        Path(unit.split("::")[0]).name: target["id"][1:]
        for target in results["workers"]["targets"]
        for unit in target["units"]
    }
    seen = [json.loads(path.read_text(encoding="utf-8")) for path in log.iterdir()]
    assert owner["test_a.py"] != owner["test_b.py"]
    for own, target, binding, secret, command in seen:
        n = own[1:]
        assert (target, binding) == (own, f"bound-{n}"), command
        # The command that collects single tests names no file.
        assert {owner[name] for name in owner if name in command} <= {n}, command
        assert secret == ("of-the-first" if n == "0" else None), command
    # Dividing one file did not move the tests of another.
    files = [Path(unit.split("::")[0]).name for unit in state["units"]]
    assert files == sorted(files) and len(files) == 14 and len(seen) > len(files)
    steps = [unit.split("::")[1] for unit in state["units"] if "test_b.py::" in unit]
    assert steps == [f"test_step[{n}]" for n in range(5)]


def _suite(tmp_path: Path, count: int, body: str) -> list[str]:
    folder = tmp_path / "suite"
    folder.mkdir()
    for n in range(count):
        (folder / f"test_{n}.py").write_text(body, encoding="utf-8")
    return [str(folder / f"test_{n}.py") for n in range(count)]


def test_a_lost_target_gets_no_more_files_and_is_named(tmp_path: Path) -> None:
    # Target t1 is gone from the start. t0 waits for its first failure, so t1 does get a
    # file; everything after that must run on t0.
    gone = tmp_path / "gone"
    units = _suite(
        tmp_path,
        6,
        "import os, time\ndef test_it():\n"
        f"    path = {str(gone)!r}\n"
        "    if os.environ['TARGET'] == 't1':\n"
        "        open(path, 'w').close()\n        assert 0, 'no token'\n"
        "    while not os.path.exists(path): time.sleep(0.01)\n",
    )
    asked: list[str] = []

    def check(name: str, problem: str | None) -> Any:
        def ask(_on_start: Any) -> str | None:
            asked.append(name)
            return problem

        return ask

    targets = [
        RunWorker(
            id=f"w{n}",
            pytest_args=tuple(_args(15)),
            env={"TARGET": f"t{n}"},
            check=check(f"w{n}", problem),
        )
        for n, problem in enumerate([None, "slot is empty"])
    ]
    code, results, _, _, shown = _run(tmp_path / "out", units, workers=2, targets=targets)
    healthy, lost = results["workers"]["targets"]
    assert code == 1 and len(healthy["units"]) == 5 and "lost" not in healthy
    assert lost["lost"] == {"reason": "slot is empty", "unconfirmed_units": lost["units"]}
    assert len(lost["units"]) == 1 and results["summary"]["failed"] == 1
    assert results["summary"]["total"] == 6 and results["summary"]["incomplete"] is True
    assert results["lost_targets"] == [{"id": "w1", **lost["lost"]}]
    merged = merge_results_payloads([results, _run_without_loss(results)], coverage=None)
    assert merged["lost_targets"] == results["lost_targets"]
    both = [_run_without_loss(results), {**results, "units": []}]
    shards = [tmp_path / "shard-1", tmp_path / "shard-2"]
    named = merge_results_payloads(both, coverage=None, shard_dirs=shards)["lost_targets"]
    assert named == [{**results["lost_targets"][0], "shard": "shard-2"}]
    assert merged["summary"]["incomplete"] is True
    (tmp_path / "merged.json").write_text(json.dumps(merged), encoding="utf-8")
    log, out = next((tmp_path / "out").glob("*.jsonl")), tmp_path / "report"
    files = ["--report-log", f"demo={log}", "--results-json", f"demo={tmp_path / 'merged.json'}"]
    assert report_main([*files, "--out", str(out)]) == 0
    text = "".join(path.read_text(encoding="utf-8") for path in out.glob("*.md"))
    name = Path(lost["units"][0]).name
    assert "RESULTS CAN BE WRONG: the token of worker w1 was lost (slot is empty)" in text
    assert f"not from the module: {name}\n" in text
    assert "worker w1: target lost" in shown and "slot is empty" in shown
    assert asked.count("w1") == 1 and asked.count("w0") == 1  # w0: at its end only


def test_a_target_lost_without_a_failure_still_fails_the_run(tmp_path: Path) -> None:
    units = _suite(tmp_path, 2, "import pytest\ndef test_it(): pytest.skip('no token')\n")
    only = RunWorker("w0", tuple(_args(15)), {"TARGET": "t0"}, check=lambda _start: "gone")
    code, results, _, _, _ = _run(tmp_path / "out", units, workers=1, targets=[only])
    # The last worker goes on, as a run without workers does, but the loss is reported.
    (target,) = results["workers"]["targets"]
    assert code == 1 and target["units"] == units
    assert target["lost"] == {"reason": "gone", "unconfirmed_units": units}


@pytest.mark.parametrize("form", ["junit", "json"])
def test_junit_output_names_a_lost_target(tmp_path: Path, form: Any) -> None:
    (unit,) = _suite(tmp_path, 1, "def test_it(): pass\n")
    path, sidecar = tmp_path / "results", tmp_path / "sidecar.xml"
    code = file_runner.run_isolated_pytest_units(
        [unit],
        _args(15),
        timeout=20,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=IsolatedReportConfig(
            form, path, tmp_path / "report.jsonl", junit_path=sidecar if form == "json" else None
        ),
        resume=False,
        stop_on_failure=False,
        console=Console(file=io.StringIO()),
        workers=[RunWorker("w0", tuple(_args(15)), {}, check=lambda _start: "slot is empty")],
    )
    (error,) = ET.parse(path if form == "junit" else sidecar).iter("error")
    assert code == 1 and error.get("type") == "incomplete"
    assert "worker w0 was lost (slot is empty)" in str(error.get("message"))
    assert unit in str(error.get("message"))


def _run_without_loss(results: dict[str, Any]) -> dict[str, Any]:
    clean = {key: value for key, value in results.items() if key not in ("workers", "lost_targets")}
    return {**clean, "summary": {**results["summary"], "incomplete": False}, "units": []}


def test_the_last_target_runs_the_rest_when_all_are_lost(tmp_path: Path) -> None:
    units = _suite(tmp_path, 6, "def test_it(): assert 0, 'no token'\n")
    targets = [
        RunWorker(f"w{n}", tuple(_args(15)), {"TARGET": f"t{n}"}, check=lambda _start: "gone")
        for n in range(2)
    ]
    code, results, _, _, _ = _run(tmp_path / "out", units, workers=2, targets=targets)
    assert code == 1 and results["summary"]["failed"] == 6
    assert [entry["reason"] for entry in results["lost_targets"]] == ["gone", "gone"]


def test_only_files_after_the_last_confirmation_are_in_doubt(tmp_path: Path) -> None:
    ran = tmp_path / "ran"
    ran.touch()
    # The first target runs and fails two files while the second one is busy with its own.
    units = _suite(
        tmp_path,
        3,
        "import os, time\ndef test_it():\n"
        f"    path = {str(ran)!r}\n"
        "    if os.environ['TARGET'] == 't0':\n"
        "        open(path, 'a').write('x')\n        assert 0\n"
        "    while os.path.getsize(path) < 2: time.sleep(0.01)\n",
    )
    answers = [None, "gone"]
    targets = [
        RunWorker("w0", tuple(_args(15)), {"TARGET": "t0"}, check=lambda _start: answers.pop(0)),
        RunWorker("w1", tuple(_args(15)), {"TARGET": "t1"}),
    ]
    _, results, _, _, _ = _run(tmp_path / "out", units, workers=2, targets=targets)
    target = results["workers"]["targets"][0]
    assert len(target["units"]) == 2 and answers == []
    assert target["lost"]["unconfirmed_units"] == target["units"][1:]


def test_a_check_that_hangs_ends_with_the_run(tmp_path: Path) -> None:
    started = threading.Event()

    def hang(on_start: Any) -> str:
        process = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(45)"], start_new_session=True
        )
        on_start(process)
        started.set()
        return f"ended with {process.wait()}"

    def broken(_on_start: Any) -> str:
        assert started.wait(30)
        raise RuntimeError("harness defect")

    units = _suite(tmp_path, 2, "def test_it(): pass\n")
    targets = [
        RunWorker("w0", tuple(_args(15)), {"TARGET": "t0"}, check=hang),
        RunWorker("w1", tuple(_args(15)), {"TARGET": "t1"}, check=broken),
    ]
    with pytest.raises(RuntimeError, match="harness defect"):
        _run(tmp_path / "out", units, workers=2, targets=targets)


@pytest.mark.parametrize("limit", [1, 0], ids=["first-crash", "unlimited"])
def test_crash_limit_counts_the_same_with_workers(tmp_path: Path, limit: int) -> None:
    units = _files(tmp_path, ["test_c_crash_limit.py", "test_e_plain.py"])
    plain = _run(tmp_path / "plain", units, workers=0, limit=limit)
    shared = _run(tmp_path / "shared", units, workers=2, limit=limit)
    assert _stable(shared[3]) == _stable(plain[3])
    assert shared[1]["summary"] == plain[1]["summary"]


@pytest.mark.parametrize("granularity", ["file", "test"])
def test_a_file_stays_on_one_worker_in_order(tmp_path: Path, granularity: str) -> None:
    folder = tmp_path / "suite"
    folder.mkdir()
    # One file for each target: on Windows an append is two steps, so of two processes that
    # append to the same file at the same time one can overwrite the line of the other.
    order = tmp_path / "order"
    order.mkdir()
    units = []
    for name in "abc":
        path = folder / f"test_{name}.py"
        path.write_text(
            "import os, pathlib, time, pytest\n"
            "@pytest.mark.parametrize('n', range(3))\n"
            "def test_step(n):\n"
            f"    with (pathlib.Path({str(order)!r}) / os.environ['TARGET']).open('a') as f:\n"
            f"        f.write(f'{name} {{n}}\\n')\n"
            "    time.sleep(0.05)\n",
            encoding="utf-8",
        )
        units += (
            [str(path)] if granularity == "file" else [f"{path}::test_step[{n}]" for n in range(3)]
        )
    code, *_ = _run(tmp_path / "out", units, workers=2, granularity=granularity)
    assert code == 0
    seen = [
        [*line.split(), target.name]
        for target in order.iterdir()
        for line in target.read_text(encoding="utf-8").splitlines()
    ]
    assert len({target for _, _, target in seen}) > 1
    for name in "abc":
        steps = [(n, target) for file, n, target in seen if file == name]
        assert [n for n, _ in steps] == ["0", "1", "2"]
        assert len({target for _, target in steps}) == 1


def test_targets_work_at_the_same_time_and_never_share_one(tmp_path: Path) -> None:
    folder = tmp_path / "suite"
    folder.mkdir()
    marks = tmp_path / "marks"
    marks.mkdir()
    # The first two files wait for each other, so they pass only side by side. A file
    # that finds its own target in use fails.
    for n in range(4):
        (folder / f"test_{n}.py").write_text(
            "import os, pathlib, time\n"
            "def test_meet():\n"
            f"    marks = pathlib.Path({str(marks)!r})\n"
            "    busy = marks / ('busy-' + os.environ['TARGET'])\n"
            "    busy.touch(exist_ok=False)\n"
            f"    (marks / 'started-{n}').touch()\n"
            f"    while {n} < 2 and not (marks / 'started-{1 - n}').exists():\n"
            "        time.sleep(0.01)\n"
            "    busy.unlink()\n",
            encoding="utf-8",
        )
    units = [str(path) for path in sorted(folder.glob("test_*.py"))]
    assert _run(tmp_path / "out", units, workers=2, test_timeout=15)[0] == 0


def _schedule(
    units: list[str], *, workers: int, fails: str = "", turns: dict[str, int] | None = None
) -> tuple[int, int, list[str]]:
    """Let real workers take files that only need time.

    Returns how many ran at the same time, how many of those that need much memory, and the order.
    """
    pool = WorkerPool(
        [RunWorker(str(n), (), {}) for n in range(workers)],
        Console(file=io.StringIO()),
        kill_tree=lambda _: None,
        turns=turns,
    )
    running: set[str] = set()
    order: list[str] = []
    most = [0, 0]

    def drive(lane: WorkerLane) -> None:
        while (index := lane.next_index(units, units, [])) < len(units):
            unit = units[index]
            order.append(unit)
            running.add(unit)
            large = [each for each in running if is_large(each)]
            most[:] = max(most[0], len(running)), max(most[1], len(large))
            with lane.child_running():
                time.sleep(0.03)
            running.remove(unit)
            if unit == fails:
                raise OSError("this worker ends here")

    pool.run(drive)
    return most[0], most[1], order


_MUCH = [f"security/{name}" for name in sorted(file_order._LARGE)]


@pytest.mark.parametrize("known", [False, True], ids=["as listed", "longest first"])
@pytest.mark.parametrize("workers", [2, 5])
@pytest.mark.parametrize(
    "units",
    [
        _MUCH,
        [*_MUCH, *(f"test_{n}.py" for n in range(12))],
        [*(f"test_{n}.py" for n in range(12)), *_MUCH],
        [f"{name}::test_{n}" for name in _MUCH for n in range(3)],
        ["test_1.py", _MUCH[0], f"{_MUCH[1]}::test_1", "test_2.py", f"{_MUCH[1]}::test_2"],
    ],
    ids=["only these", "at the begin", "at the end", "single tests", "some of each"],
)
def test_never_do_two_files_that_need_much_memory_run_together(
    units: list[str], workers: int, known: bool
) -> None:
    turns = None
    if known:
        keys = [file_runner._unit_file_key(unit) for unit in units]
        turns = longest_first(keys, {}, dict.fromkeys(keys, 1))
    together, large, order = _schedule(units, workers=workers, turns=turns)
    assert large == 1
    assert sorted(order) == sorted(units)
    assert together > 1 or all(map(is_large, units))
    for name in _MUCH:  # the tests of a file stay in their order
        of_file = [unit for unit in order if unit.startswith(name)]
        assert of_file == sorted(of_file)


def test_nobody_waits_for_a_worker_that_has_ended() -> None:
    with pytest.raises(OSError, match="this worker ends here"):
        _schedule(_MUCH, workers=3, fails=_MUCH[0])


def test_two_files_that_need_much_memory_do_not_run_together(tmp_path: Path) -> None:
    folder, marks = tmp_path / "suite", tmp_path / "marks"
    folder.mkdir()
    marks.mkdir()
    # The first file runs until the small ones have started. The second would fail before that.
    names = ["digest_length_truncation", "output_length_truncation", "small", "other"]
    small = [str(marks / name) for name in names[2:]]
    for name in names:
        (folder / f"test_{name}.py").write_text(
            "import os, time\n"
            "def test_it():\n"
            f"    is_there = [os.path.exists(path) for path in {small}]\n"
            f"    assert {name != names[1]} or all(is_there)\n"
            f"    while {name == names[0]} and not all(map(os.path.exists, {small})):\n"
            "        time.sleep(0.01)\n"
            f"    open({str(marks / name)!r}, 'w').close()\n",
            encoding="utf-8",
        )
    units = [str(folder / f"test_{name}.py") for name in names]
    assert _run(tmp_path / "out", units, workers=2, test_timeout=15)[0] == 0


def test_the_files_that_need_much_memory_exist() -> None:
    testcases = Path(file_order.__file__).parents[1] / "testcases"
    assert {path.name for path in testcases.rglob("test_*.py")} >= file_order._LARGE


def test_output_of_a_unit_is_shown_whole(tmp_path: Path) -> None:
    folder = tmp_path / "suite"
    folder.mkdir()
    units = []
    for name in "ab":
        path = folder / f"test_{name}.py"
        path.write_text(
            "import time\ndef test_talk(capfd):\n    with capfd.disabled():\n"
            f"        for n in range(5): print('{name}-line', n, flush=True); time.sleep(0.1)\n",
            encoding="utf-8",
        )
        units.append(str(path))
    shown = _run(tmp_path / "out", units, workers=2)[4]
    order = re.findall(r"([ab])-line", shown)
    assert order in (list("aaaaabbbbb"), list("bbbbbaaaaa"))


def test_an_error_in_one_worker_stops_the_run_and_is_raised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    units = _files(tmp_path, ["test_d_hang.py", "test_e_plain.py"])
    real = file_runner._status_from_returncode

    def broken(returncode: int) -> Any:
        if returncode == 0:
            raise OSError("disk full")
        return real(returncode)

    monkeypatch.setattr(file_runner, "_status_from_returncode", broken)
    with pytest.raises(OSError, match="disk full"):
        _run(tmp_path / "out", units, workers=2, test_timeout=15)
    saved = json.loads((tmp_path / "out" / "state.json").read_text(encoding="utf-8"))
    assert saved["results"] == []  # the killed neighbour is not reported as a crash
    report = json.loads((tmp_path / "out" / "results.json").read_text(encoding="utf-8"))
    assert report["summary"]["incomplete"] is True and report["unfinished_units"] == 2


def test_only_units_without_a_result_are_unfinished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "suite"
    folder.mkdir()
    for n, body in enumerate(["pass", "assert 0", "pass"]):
        (folder / f"test_{n}.py").write_text(f"def test_it(): {body}\n", encoding="utf-8")
    real = file_runner._status_from_returncode

    def broken(returncode: int) -> Any:
        if returncode == 1:
            raise OSError("disk full")
        return real(returncode)

    monkeypatch.setattr(file_runner, "_status_from_returncode", broken)
    with pytest.raises(OSError, match="disk full"):
        _run(tmp_path / "out", [str(p) for p in sorted(folder.glob("*.py"))], workers=1)
    report = json.loads((tmp_path / "out" / "results.json").read_text(encoding="utf-8"))
    assert report["summary"]["passed"] == report["summary"]["total"] == 1
    assert report["unfinished_units"] == 2  # one was cut off, one never started


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_ctrl_c_ends_every_process_and_invents_no_crash(tmp_path: Path) -> None:
    folder = tmp_path / "suite"
    folder.mkdir()
    for n in range(3):
        (folder / f"test_{n}.py").write_text(
            "import os, pathlib, time\ndef test_wait():\n"
            f"    new = pathlib.Path({str(tmp_path)!r}, 'new-{n}')\n"
            "    new.write_text(str(os.getpid()))\n"
            f"    new.rename(new.with_name('pid-{n}'))\n"
            "    time.sleep(600)\n",
            encoding="utf-8",
        )
    script = tmp_path / "run.py"
    script.write_text(
        textwrap.dedent(f"""
        import sys
        from pathlib import Path
        from rich.console import Console
        from pkcs11_check.core import file_runner
        from pkcs11_check.core._run_units import IsolatedReportConfig
        from pkcs11_check.core.provider_workers import RunWorker
        out = Path({str(tmp_path)!r})
        args = ["-q", "-p", "no:cacheprovider"]
        try:
            file_runner.run_isolated_pytest_units(
                [str(p) for p in sorted((out / "suite").glob("test_*.py"))], args, timeout=600,
                state_file=out / "state.json", policy_file=None,
                report_config=IsolatedReportConfig("json", out / "results.json", out / "r.jsonl"),
                resume=False, stop_on_failure=False, console=Console(), granularity="file",
                workers=[RunWorker(id=f"w{{n}}", pytest_args=tuple(args), env={{}})
                         for n in range(2)],
            )
        except KeyboardInterrupt:
            sys.exit(77)
        """),
        encoding="utf-8",
    )
    run = subprocess.Popen(
        [sys.executable, str(script)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    try:
        deadline = time.monotonic() + 40
        while len(list(tmp_path.glob("pid-*"))) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        pids = [int(path.read_text(encoding="utf-8") or 0) for path in tmp_path.glob("pid-*")]
        assert len(pids) == 2
        run.send_signal(signal.SIGINT)
        output, _ = run.communicate(timeout=20)
    finally:
        run.kill()
    assert run.returncode == 77, output.decode()
    for pid in pids:
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    assert json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))["results"] == []
    report = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    summary = report["summary"]
    assert summary["crashed"] == summary["timeout"] == summary["total"] == 0
    assert summary["incomplete"] is True and report["unfinished_units"] == 3


@pytest.mark.parametrize(
    "change",
    [
        {"resume": True},
        {"stop_on_failure": True},
        {"recovery_config": build_recovery_config(mode="wait", recover_cmd=None)},
    ],
    ids=["resume", "stop-on-failure", "recovery"],
)
def test_unsupported_combinations_are_refused(tmp_path: Path, change: dict[str, Any]) -> None:
    options: dict[str, Any] = {"resume": False, "stop_on_failure": False, **change}
    with pytest.raises(ValueError, match="workers cannot"):
        file_runner.run_isolated_pytest_units(
            ["test_x.py"],
            [],
            timeout=3,
            state_file=tmp_path / "state.json",
            policy_file=None,
            report_config=None,
            console=Console(file=io.StringIO()),
            workers=_workers(2),
            **options,
        )
    assert not (tmp_path / "state.json").exists()


def test_worker_names_must_be_unique() -> None:
    worker = _workers(1)[0]
    with pytest.raises(ValueError, match="unique"):
        WorkerPool([worker, worker], Console(file=io.StringIO()), kill_tree=lambda _: None)


def test_a_test_process_knows_its_worker() -> None:
    """What one token accepted says nothing about another, so each worker has its own notes."""
    from types import SimpleNamespace

    worker: Any = SimpleNamespace(id="token-2", env={"P11TEST_PIN": "1", "HOME": None})
    merged = worker_environment({"PATH": "/bin", "HOME": "/root"}, worker)
    assert merged == {"PATH": "/bin", "P11TEST_PIN": "1", "PKCS11_CHECK_WORKER": "token-2"}
