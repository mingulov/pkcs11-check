"""Exercise the local example through its command line; never load a module."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux-only SoftHSM2 example")

SCRIPT = Path(__file__).resolve().parents[1] / "examples/ci/run-local-shards.py"
RUNTIME = "b" * 64
CORPUS = "c" * 64
# The runner's clock passes any limit as soon as the worker waits, however long it took to start.
EXPIRE = """
import runpy, subprocess, sys, time
from pathlib import Path

real, waiting = time.monotonic, Path(sys.argv[1])
time.monotonic = lambda: real() + 3600 * waiting.exists()
sys.argv = sys.argv[2:]
sys.path[0] = str(Path(sys.argv[0]).parent)
runpy.run_path(sys.argv[0], run_name="__main__")
"""
FAKE = r"""
import hashlib, json, os, signal, sys, time
from pathlib import Path

mode, root, n = MODE, Path(ROOT), WIDTH
a = sys.argv[1:]
def arg(name):
    return a[a.index(name) + 1]
def dump(path, obj):
    path.write_text(json.dumps(obj) + "\n", encoding="utf-8")
with (root / "trace").open("a", encoding="utf-8") as f:
    f.write(a[0] + "\n")
assert "PYTEST_ADDOPTS" not in os.environ
assert "P11TEST_SO_PIN" not in os.environ
assert "P11TEST_RECOVER_CMD" not in os.environ
assert not any(k.startswith("EXAMPLE_PIN_") for k in os.environ)
if a[0] != "test":
    assert "P11TEST_PIN" not in os.environ
if a == ["--version"]:
    print("pkcs11-check 0.5.0rc1")
elif a[0] == "fetch-data":
    assert "--verify-snapshot" in a
    print(json.dumps({"schema": 1, "status": "verified", "trust": "expected-receipt",
                      "corpus_receipt_sha256": arg("--expect-receipt")}))
elif a[0] == "plan-shards":
    assert arg("--match") == "test_acvp_hmac"
    d = Path(arg("--out")); d.mkdir()
    dump(d / "fixture.json", dict(
        schema=1, status="ok", plan_id="a"*64, transport_id="e"*64, review_required=[],
        counts=dict(selected=n, excluded=0, admitted=n, eligible=n, declared_vectors=n),
        jobs=[dict(shard_id=i, nodes=1, vector_nodes=1, node_digest=hex(i+7)[2:]*64)
              for i in range(n)],
        pool=dict(package_version="0.5.0rc1", requested_interface="auto", slot_selector_value=0,
                  isolation="file", destructive=False, ckr_strict=False,
                  module_sha256=hashlib.sha256(Path(arg("--module")).read_bytes()).hexdigest(),
                  runtime_equivalence_sha256=arg("--runtime-equivalence-sha256"),
                  corpus_receipt_sha256=CORPUS)))
elif a[0] == "inspect-plan":
    obj = json.loads((Path(a[1]) / "fixture.json").read_text(encoding="utf-8"))
    if mode == "wrong-inspect":
        obj["jobs"][1]["shard_id"] = 0
    print(json.dumps(obj))
elif a[0] == "test":
    i = int(arg("--shard-index"))
    attempt = Path(arg("--output-file")).parent
    t = json.loads((attempt.parent / f"ticket-{i}.json").read_text(encoding="utf-8"))
    assert (t["attempt_id"], t["resource_id"]) == (
        arg("--shard-attempt-id"), arg("--shard-resource-id"))
    assert arg("--match") == "test_acvp_hmac"
    assert "--pin" not in a and arg("--slot") == "0"
    assert os.environ["P11TEST_PIN"] == ("example-fixture-secret" if i == 0 else "")
    assert Path(os.environ["SOFTHSM2_CONF"]).name == f"store-{i}.conf"
    assert Path.cwd() != attempt and Path(os.environ["TMPDIR"]).parent == Path.cwd()
    if i == 1 and mode == "missing":
        sys.exit(2)
    if mode == "all-missing":
        sys.exit(2)
    if i == 0 and mode in {"interrupted", "cancelled", "forced"}:
        if mode == "forced":
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            dump(attempt / "shard-receipt.json", dict(t, state="started"))
        try:
            (root / "worker-waiting").touch()
            time.sleep(20)
        except KeyboardInterrupt:
            sys.exit(1)  # cooperative CLI-level interrupt, not a fatal signal
    if mode == "concurrent":
        # Coordination only among our own fake processes. Two must
        # overlap; resource three cannot start until one has finished.
        (root / f"active-{i}").touch()
        if i < 2:
            deadline = time.monotonic() + 8  # the runner stops us after 10
            while not (root / f"active-{1-i}").exists() and time.monotonic() < deadline:
                time.sleep(.01)
            assert (root / f"active-{1-i}").exists()
        else:
            assert any((root / f"finished-{j}").exists() for j in (0, 1))
    if i == 0 and mode == "secret-console":
        print("example-fixture-", end="", flush=True)
        time.sleep(0.10)
        print("secret", flush=True)
    t["expected_digest"] = hex(i+7)[2:]*64
    t.update(schema=2, state="completed", expected_count=1, completion_evidence="complete",
             cleanup_evidence="verified", worker_exit_code=0)
    if i == 0 and mode == "source-failure":
        t["worker_exit_code"] = 1  # valid completed findings, evaluated even if reduction exits 0
    if i == 0 and mode in {"stock-unknown", "stock-failed", "stock-verified", "started-only"}:
        verdict = mode.removeprefix("stock-")
        t.update(state="incomplete", cleanup_evidence=verdict,
                 completion_evidence="prefix", worker_exit_code=1)
        if mode == "started-only":
            t.update(state="started", cleanup_evidence="unknown", worker_exit_code=None)
    dump(attempt / "shard-receipt.json", t)
    (root / f"finished-{i}").touch()
    sys.exit(int(i == 0 and mode in {
        "source-failure", "stock-unknown", "stock-failed", "stock-verified", "started-only",
    }))
elif a[0] == "merge-shards":
    index = json.loads(Path(arg("--expect-receipts")).read_text(encoding="utf-8"))
    dirs = [Path(p) for p in a[1:a.index("--plan")]]
    assert "--case-junit" in a
    assert (index["schema"], index["plan_id"], index["transport_id"]) == (1, "a"*64, "e"*64)
    assert [r["shard_id"] for r in index["shards"]] == list(range(n))
    supplied = {}
    for d in dirs:
        raw = (d / "shard-receipt.json").read_bytes()
        r = json.loads(raw)
        supplied[r["shard_id"]] = r
        recorded = index["shards"][r["shard_id"]]
        assert recorded["receipt_sha256"] == hashlib.sha256(raw).hexdigest()
        assert (recorded["attempt_id"], recorded["resource_id"]) == (
            r["attempt_id"], r["resource_id"])
    complete_candidate = (len(supplied) == n and mode != "source-failure"
                          and all(r["state"] == "completed" for r in supplied.values()))
    assert ("--record-vector-checks" in a) == complete_candidate
    assert ("--require-vectors" in a) == complete_candidate
    if complete_candidate:
        assert arg("--require-vectors") == "applicable"
    d = Path(arg("--output"))
    d.mkdir()
    missing = sorted(set(range(n)) - supplied.keys())
    dump(d / "results.json", dict(summary=dict(incomplete=bool(missing)),
        shards=dict(plan=dict(missing_shard_ids=missing))))
    sys.exit(int(bool(missing) or any(r["state"] != "completed" for r in supplied.values())))
else:
    raise AssertionError("unexpected command")
"""


def fixture(tmp_path: Path, mode: str) -> tuple[list[str], dict[str, str], Path]:
    n = 3 if mode == "concurrent" else 2
    checker = tmp_path / "fake"
    checker.write_text(
        f"#!{sys.executable}\nMODE={mode!r}\nROOT={str(tmp_path)!r}\n"
        f"CORPUS={CORPUS!r}\nWIDTH={n!r}\n" + FAKE,
        encoding="utf-8",
    )
    checker.chmod(0o700)
    module = tmp_path / "inert-module"
    module.write_bytes(b"not a module")
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    out = tmp_path / "out"
    expire = ["-c", EXPIRE, str(tmp_path / "worker-waiting")]
    argv = [
        sys.executable,
        *(expire if mode in {"interrupted", "forced"} else []),
        str(SCRIPT),
        "--checker",
        str(checker),
        "--checker-version",
        "0.5.0rc1",
        "--module",
        str(module),
        "--data-dir",
        str(corpus),
        "--expect-receipt",
        CORPUS,
        "--runtime-equivalence-sha256",
        RUNTIME,
        "--out",
        str(out),
        "--confirm-independent-disposable",
        "--match",
        "test_acvp_hmac",
        "--max-admitted",
        "9",
        "--max-active",
        "2" if mode == "concurrent" else "1",
        "--timeout",
        "10",
    ]
    for i in range(n):
        key = "EXAMPLE_PIN_A" if i == 0 else "-"
        store = tmp_path / f"state-{i}"
        store.mkdir(mode=0o700)
        conf = tmp_path / f"store-{i}.conf"
        conf.write_text(
            f"directories.tokendir = {store}\nobjectstore.backend = file\n", encoding="utf-8"
        )
        conf.chmod(0o600)
        argv.extend(("--resource", f"fixture-{i}", str(conf), key))
    env = os.environ | dict(
        EXAMPLE_PIN_A="example-fixture-secret",
        P11TEST_PIN="ambient-pin",
        P11TEST_SO_PIN="unused-so",
        P11TEST_RECOVER_CMD="not-used",
        PYTEST_ADDOPTS="ignored",
    )
    return argv, env, out


def launch(argv: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv, env=env, capture_output=True, encoding="utf-8", timeout=50, check=False
    )


@pytest.mark.parametrize(
    "mode,expected,missing",
    [
        ("clean", 0, []),
        ("secret-console", 0, []),
        ("missing", 2, [1]),
        ("all-missing", 2, [0, 1]),
        ("source-failure", 1, []),
        ("interrupted", 1, [0, 1]),
        ("forced", 2, [0, 1]),
        ("concurrent", 0, []),
    ],
)
def test_local_launch_retains_stock_outcomes(
    tmp_path: Path,
    mode: str,
    expected: int,
    missing: list[int],
) -> None:
    argv, env, out = fixture(tmp_path, mode)
    result = launch(argv, env)
    assert result.returncode == expected, result.stderr + result.stdout
    trace = (tmp_path / "trace").read_text(encoding="utf-8").splitlines()
    assert trace[:4] == ["--version", "fetch-data", "plan-shards", "inspect-plan"]
    children = (
        1 if mode in {"interrupted", "forced", "all-missing"} else 3 if mode == "concurrent" else 2
    )
    assert trace[4:] == ["test"] * children + ["merge-shards"]
    assert (
        json.loads((out / "merged/results.json").read_bytes())["shards"]["plan"][
            "missing_shard_ids"
        ]
        == missing
    )
    status = json.loads((out / "run-status.json").read_bytes())
    assert status["exit_code"] == expected
    assert (out.stat().st_mode & 0o777) == 0o700
    if mode in {"interrupted", "forced"}:
        assert not (out / "ticket-1.json").exists()
        assert status["workers"][0]["interruption"] == "timeout"
        assert status["workers"][0]["cleanup_unknown"] is True
        assert status["workers"][0]["process_cleanup_unknown"] is (mode == "forced")
        assert status["workers"][0]["resource_cleanup"] == "unknown"
        assert "do not reuse" in result.stderr
    if mode == "forced":
        assert (out / "attempt-0/shard-receipt.json").is_file()
        assert "do not reuse" in result.stderr
        index = json.loads((out / "expected-receipts.json").read_bytes())
        assert index["shards"][0]["receipt_sha256"] is None
    for path in out.rglob("*"):
        if path.is_file():
            assert b"example-fixture-secret" not in path.read_bytes()
    assert "example-fixture-secret" not in result.stdout + result.stderr


@pytest.mark.parametrize(
    "mode", ["wrong-inspect", "same-store", "store-hardlink", "busy", "nonplain-store"]
)
def test_local_launch_rejects_unproven_inputs_before_dispatch(
    tmp_path: Path,
    mode: str,
) -> None:
    argv, env, out = fixture(tmp_path, mode)
    held = None
    if mode == "same-store":
        (tmp_path / "store-1.conf").write_bytes((tmp_path / "store-0.conf").read_bytes())
    if mode == "nonplain-store":
        store = tmp_path / "store with spaces"
        (tmp_path / "state-1").rename(store)
        (tmp_path / "store-1.conf").write_text(
            f"directories.tokendir = {store}\nobjectstore.backend = file\n", encoding="utf-8"
        )
    if mode == "store-hardlink":
        f = tmp_path / "state-0/file"
        f.write_bytes(b"ordinary fixture bytes")
        os.link(f, tmp_path / "state-1/file")
    if mode == "busy":
        import fcntl

        held = os.open(tmp_path / "state-1", os.O_RDONLY)
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        result = launch(argv, env)
    finally:
        if held is not None:
            os.close(held)
    assert result.returncode == 2
    assert not list(out.glob("ticket-*.json"))
    if mode == "wrong-inspect":
        assert (tmp_path / "trace").read_text(encoding="utf-8").splitlines() == [
            "--version",
            "fetch-data",
            "plan-shards",
            "inspect-plan",
        ]
    else:
        assert not (tmp_path / "trace").exists()


def test_cancellation_reaps_owned_worker_and_reduces_missed_jobs(tmp_path: Path) -> None:
    argv, env, out = fixture(tmp_path, "cancelled")
    with subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as runner:
        try:
            deadline = time.monotonic() + 30  # five interpreters start one after the other
            while not (tmp_path / "worker-waiting").exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert (tmp_path / "worker-waiting").is_file()
            runner.send_signal(signal.SIGTERM)
            stdout, stderr = runner.communicate(timeout=10)
        finally:
            if runner.poll() is None:
                runner.kill()
                runner.wait()
    assert runner.returncode == 1, stdout + stderr
    status = json.loads((out / "run-status.json").read_bytes())
    assert [w["interruption"] for w in status["workers"]] == ["cancelled", "not issued"]
    assert status["workers"][0]["returncode"] == 1
    assert (out / "merged/results.json").is_file()


@pytest.mark.parametrize(
    "mode,cleanup,expected,dispatch",
    [
        ("stock-unknown", "unknown", 1, 1),
        ("stock-failed", "failed", 2, 1),
        ("stock-verified", "verified", 1, 2),
        ("started-only", "unknown", 1, 1),
    ],
)
def test_original_stock_receipt_controls_reuse_and_is_still_salvaged(
    tmp_path: Path,
    mode: str,
    cleanup: str,
    expected: int,
    dispatch: int,
) -> None:
    argv, env, out = fixture(tmp_path, mode)
    result = launch(argv, env)
    assert result.returncode == expected, result.stderr + result.stdout
    status = json.loads((out / "run-status.json").read_bytes())
    worker = status["workers"][0]
    assert worker["returncode"] == 1
    assert worker["process_cleanup_unknown"] is False
    assert worker["resource_cleanup"] == cleanup
    assert worker["cleanup_unknown"] is (cleanup != "verified")
    assert ("do not reuse" in result.stderr) is (cleanup != "verified")
    trace = (tmp_path / "trace").read_text(encoding="utf-8").splitlines()
    assert trace[4:] == ["test"] * dispatch + ["merge-shards"]
    index = json.loads((out / "expected-receipts.json").read_bytes())
    assert index["shards"][0]["receipt_sha256"] is not None
    reduced = json.loads((out / "merged/results.json").read_bytes())
    assert reduced["shards"]["plan"]["missing_shard_ids"] == ([1] if dispatch == 1 else [])


def test_local_launch_checks_the_requested_version_before_planning(tmp_path: Path) -> None:
    argv, env, _ = fixture(tmp_path, "clean")
    argv[argv.index("--checker-version") + 1] = "0.5.0"
    assert launch(argv, env).returncode == 2
    assert (tmp_path / "trace").read_text(encoding="utf-8").splitlines() == ["--version"]


@pytest.mark.parametrize("name", ["github-actions.yml", "gitlab-ci.yml"])
def test_a_shard_without_a_pin_is_not_green(name: str) -> None:
    """A run for a fork has no secrets, and without a PIN most tests are only skipped."""
    text = (SCRIPT.parent / name).read_text(encoding="utf-8")
    shard = text[: text.index("pkcs11-check test ")]
    assert ': "${P11TEST_PIN:?' in shard
