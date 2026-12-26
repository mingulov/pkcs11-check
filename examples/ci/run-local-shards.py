#!/usr/bin/env python3
"""Run the HMAC selection on 2–3 prepared, equivalent SoftHSM2 stores (Linux).

Use only independent disposable resources, with no external users. This example
does not provision or reset anything. Directory locks protect only cooperating
launchers; confirm cleanup before reuse after any uncertain or forced stop.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
import uuid
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack
from pathlib import Path
from threading import Event
from typing import NamedTuple

if sys.platform == "linux":
    import fcntl

MATCH = "test_acvp_hmac"
SHA = re.compile(r"[a-f0-9]{64}\Z")
LIMIT = 16 * 1024 * 1024


class RefusedError(ValueError):
    """Fixed diagnostic safe to display."""


def need(ok, message):
    if not ok:
        raise RefusedError(message)


def separate(a, b):
    return not (a.is_relative_to(b) or b.is_relative_to(a))


def identity(path, directory):
    s = path.lstat()
    correct_kind = stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)
    need(path.resolve(strict=True) == path and correct_kind and s.st_uid == os.geteuid()
         and s.st_mode & 0o077 == 0 and (directory or s.st_nlink == 1),
         "resource paths must be canonical, private and free of file aliases")
    return s.st_dev, s.st_ino


def bounded(path, limit=LIMIT):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    need(len(raw) <= limit, "evidence or configuration exceeds the example's size limit")
    return raw


def durable(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, sort_keys=True, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    sync_dir(path.parent)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Resource(NamedTuple):
    label: str
    config: Path
    store: Path
    store_id: tuple[int, int]
    config_sha: str
    pin_env: str

    def pin(self):
        value = "" if self.pin_env == "-" else os.environ.get(self.pin_env, "")
        need(self.pin_env == "-" or bool(value), "assigned PIN variable is unset or empty")
        return value


def resource(label, conf, pin_env):
    need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", label), "invalid resource ID")
    need(pin_env == "-" or (
        re.fullmatch(r"[A-Z_][A-Z_0-9]*", pin_env)
        and pin_env not in {"PATH", "HOME", "LANG", "LC_ALL"}
        and not pin_env.startswith(("P11TEST_", "PKCS11_CHECK_", "PYTHON", "PYTEST", "SOFTHSM"))
    ), "use a dedicated PIN environment variable name or '-'")
    conf = Path(conf)
    identity(conf, False)
    raw = bounded(conf, 8192)
    entries = [line.partition("=") for line in raw.decode().splitlines()
               if line.strip() and not line.lstrip().startswith("#")]
    settings = {k.strip(): v.strip() for k, sep, v in entries if sep and v.strip()}
    need(len(entries) == 2 and settings.keys() == {"directories.tokendir", "objectstore.backend"}
         and settings["objectstore.backend"] == "file", "unsupported two-line SoftHSM2 config")
    name = settings["directories.tokendir"]
    store = Path(name)
    need(re.fullmatch(r"/[A-Za-z0-9._/-]+", name) and str(store) == name,
         "use a plain canonical absolute token-store path")
    return Resource(label, conf, store, identity(store, True), hashlib.sha256(raw).hexdigest(),
                    pin_env)


def lock_store(stack, r):
    fd = os.open(r.store, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    stack.callback(os.close, fd)
    s = os.fstat(fd)
    need((s.st_dev, s.st_ino) == r.store_id, "store changed before lease")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise RefusedError("resource busy in a cooperating local launcher") from None
    # Stat entries only; never open files in a token store.
    seen, todo = set(), [r.store]
    while todo:
        d = todo.pop()
        key = identity(d, True)
        need(key not in seen and key[0] == r.store_id[0] and not d.is_mount(),
             "resource tree contains an alias or mounted directory")
        seen.add(key)
        for path in d.iterdir():
            if stat.S_ISDIR(path.lstat().st_mode):
                todo.append(path)
            else:
                need(identity(path, False)[0] == key[0], "resource file filesystem mismatch")


def actor(ns, name, args, cancelled, *, config=None, pin=None, halt=None):
    """Wait for one owned CLI. Delegate pytest child containment to its stock SIGINT handler."""
    work = ns.out / name
    work.mkdir(mode=0o700)
    for sub in ("tmp", "home", "cache"):
        (work / sub).mkdir()
    env = dict(PATH=os.defpath, LANG="C.UTF-8", HOME=str(work / "home"),
               TMPDIR=str(work / "tmp"), XDG_CACHE_HOME=str(work / "cache"),
               PKCS11_CHECK_DATA_DIR=str(ns.data_dir), PYTHONDONTWRITEBYTECODE="1")
    if config is not None:
        env["SOFTHSM2_CONF"] = str(config)
    if pin is not None:
        env["P11TEST_PIN"] = pin
    capture = work / "stdout"
    started = time.monotonic()
    stop, unknown = None, False
    with ExitStack() as stack:
        # Keep stock attempt artifacts, but do not capture raw console with a PIN.
        stdout = subprocess.DEVNULL if pin else stack.enter_context(capture.open("xb"))
        stderr = subprocess.DEVNULL if pin else stack.enter_context((work / "stderr").open("xb"))
        need(not cancelled.is_set() and (halt is None or not halt.is_set()),
             "cancelled before child handoff")
        with subprocess.Popen([str(ns.checker), *args], cwd=work, env=env, stdin=subprocess.DEVNULL,
                              stdout=stdout, stderr=stderr, start_new_session=True) as proc:
            while proc.poll() is None:
                now = time.monotonic()
                if cancelled.is_set() or now - started >= ns.timeout:
                    stop = "cancelled" if cancelled.is_set() else "timeout"
                    if halt is not None:
                        halt.set()
                    proc.send_signal(signal.SIGINT)
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        proc.wait()
                        unknown = True
                    break
                time.sleep(0.02)
            code = proc.returncode
    unknown |= code < 0
    status = dict(returncode=code, interruption=stop, cleanup_unknown=bool(unknown),
                  elapsed_seconds=time.monotonic() - started)
    if unknown:
        message = f"{name}: cleanup unknown; do not reuse before operator confirmation"
        print(message, file=sys.stderr)
    durable(work / "status.json", status)
    return status, capture


def reduce_status(status):
    return 2 if status["interruption"] or status["returncode"] < 0 else status["returncode"]


def verified_plan(ns, raw, module_sha):
    p = json.loads(raw)
    need(p["schema"] == 1 and p["status"] == "ok" and p["review_required"] == []
         and all(SHA.fullmatch(p[k]) for k in ("plan_id", "transport_id")),
         "inspect-plan did not verify an expected plan")
    expected = dict(module_sha256=module_sha, package_version=ns.checker_version, requested_interface="auto",
                    slot_selector_value=0, isolation="file", destructive=False, ckr_strict=False,
                    corpus_receipt_sha256=ns.expect_receipt,
                    runtime_equivalence_sha256=ns.runtime_equivalence_sha256)
    pool = p["pool"]
    need(isinstance(pool, dict) and all(type(pool.get(k)) is type(v) and pool[k] == v
                                       for k, v in expected.items()),
         "inspect-plan pool bindings do not match")
    counts, jobs = p["counts"], p["jobs"]
    admitted = counts["admitted"]
    need(all(type(counts.get(k)) is int and counts[k] >= 0
             for k in ("eligible", "selected", "excluded", "admitted", "declared_vectors"))
         and 0 < admitted <= ns.max_admitted and admitted == counts["declared_vectors"]
         and admitted + counts["excluded"] == counts["selected"] <= counts["eligible"],
         "inspect-plan roster is empty, unexpected or over budget")
    need(all(type(j["shard_id"]) is int and type(j["nodes"]) is int and j["nodes"] > 0
             and j["vector_nodes"] == j["nodes"] for j in jobs)
         and sorted(j["shard_id"] for j in jobs) == list(range(len(ns.resource)))
         and sum(j["nodes"] for j in jobs) == admitted, "inspect-plan jobs do not match the roster")
    return {k: p[k] for k in ("plan_id", "transport_id")}


def worker(ns, plan, common, r, row, ids, cancelled, halt):
    i = row["shard_id"]
    attempt = ns.out / f"attempt-{i}"
    need(resource(r.label, str(r.config), r.pin_env) == r, "store binding changed before dispatch")
    pin = r.pin()
    need(not cancelled.is_set() and not halt.is_set(), "cancelled before ticket issuance")
    attempt.mkdir(mode=0o700)
    ticket = dict(shard_id=i, attempt_id=uuid.uuid4().hex, resource_id=r.label)
    durable(ns.out / f"ticket-{i}.json", ticket | ids)
    row.update(ticket)
    status, _ = actor(ns, f"worker-{i}", [
        "test", *common, "--shard-plan", str(plan), "--shard-index", str(i),
        "--shard-attempt-id", row["attempt_id"], "--shard-resource-id", r.label,
        "--output", "json", "--output-file", str(attempt / "results.json"),
    ], cancelled, config=r.config, pin=pin, halt=halt)
    status["process_cleanup_unknown"] = status["cleanup_unknown"]
    status["resource_cleanup"] = "unknown"
    received, complete = None, False
    receipt = attempt / "shard-receipt.json"
    try:
        # Only a stable local handback can be reduced; keep any uncertain
        # directory in place without passing changing bytes to stock merge.
        if not status["process_cleanup_unknown"] and os.path.lexists(receipt):
            need(stat.S_ISREG(receipt.lstat().st_mode), "non-file receipt kept out of strict merge")
            raw = bounded(receipt)
            row["receipt_sha256"] = hashlib.sha256(raw).hexdigest()
            received = attempt
            complete = classify_cleanup(raw, status, ticket | ids)
    except (OSError, RefusedError):
        status["receipt_error"] = True
    status["cleanup_unknown"] |= status["resource_cleanup"] != "verified"
    if status["cleanup_unknown"] and not status["process_cleanup_unknown"]:
        print(f"shard {i}: resource cleanup unconfirmed; do not reuse before operator confirmation",
              file=sys.stderr)
    return status, received, complete


def unique_fields(pairs):
    fields = dict(pairs)
    need(len(fields) == len(pairs), "duplicate receipt fields")
    return fields


def reject_constant(_):
    raise RefusedError("nonfinite receipt value")


def classify_cleanup(raw, status, expected):
    # This gate decides whether to issue further work, not whether to accept
    # a receipt. Preserve malformed bytes so the stock merger can refuse them.
    try:
        record = json.loads(raw, object_pairs_hook=unique_fields, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        return False
    if (isinstance(record, dict) and record.get("schema") == 2
        and record.get("state") in ("completed", "incomplete")
        and record.get("worker_exit_code") == status["returncode"]
        and all(type(record.get(k)) is type(v) and record[k] == v for k, v in expected.items())
        and record.get("cleanup_evidence") in ("verified", "failed", "unknown")
    ):
        status["resource_cleanup"] = record["cleanup_evidence"]
        return (record["state"] == "completed" and status["resource_cleanup"] == "verified"
                and status["returncode"] == 0 and not status["interruption"])
    return False


def execute(ns, resources, cancelled):
    plan = ns.out / "plan"
    common = ["--module", str(ns.module), "--interface", "auto", "--slot", "0",
              "--isolation", "file", "--match", MATCH,
              "--runtime-equivalence-sha256", ns.runtime_equivalence_sha256]
    with ns.module.open("rb") as stream:
        module_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    for stage, args, cfg in (
        ("version", ["--version"], None),
        ("snapshot", ["fetch-data", "--verify-snapshot", "--data-dir", str(ns.data_dir),
                      "--expect-receipt", ns.expect_receipt], None),
        ("planning", ["plan-shards", *common, "--shards", str(len(resources)),
                      "--out", str(plan)], resources[0].config),
        ("inspection", ["inspect-plan", str(plan)], None),
    ):
        need(not cancelled.is_set(), "interrupted before dispatch")
        if stage == "planning":
            r = resources[0]
            need(resource(r.label, str(r.config), r.pin_env) == r, "store changed before planning")
        status, path = actor(ns, stage, args, cancelled, config=cfg)
        need(reduce_status(status) == 0, f"{stage} refused or interrupted; no worker started")
        if stage == "version":
            need(bounded(path, 1024).strip() == f"pkcs11-check {ns.checker_version}".encode(),
                 "checker does not match --checker-version")
        elif stage == "snapshot":
            snapshot = json.loads(bounded(path))
            need(snapshot["status"] == "verified" and snapshot["trust"] == "expected-receipt"
                 and snapshot["corpus_receipt_sha256"] == ns.expect_receipt,
                 "offline snapshot receipt did not match")
    ids = verified_plan(ns, bounded(path), module_sha)
    rows = [dict(shard_id=i, attempt_id=None, resource_id=None, receipt_sha256=None)
            for i in range(len(resources))]
    statuses, received, ready = {}, {}, set()
    halt, next_i = Event(), 0
    with ThreadPoolExecutor(max_workers=ns.max_active) as pool:
        active = {}
        while active or (next_i < len(resources) and not (cancelled.is_set() or halt.is_set())):
            while (next_i < len(resources) and len(active) < ns.max_active
                   and not (cancelled.is_set() or halt.is_set())):
                i = next_i
                next_i += 1
                future = pool.submit(
                    worker, ns, plan, common, resources[i], rows[i], ids, cancelled, halt
                )
                active[future] = i
            if not active:
                break
            done, _ = wait(active, return_when=FIRST_COMPLETED)
            for future in done:
                i = active.pop(future)
                try:
                    status, attempt, good = future.result()
                except (OSError, ValueError, RecursionError):
                    status, attempt, good = dict(
                        returncode=None, interruption="local refusal", cleanup_unknown=False
                    ), None, False
                statuses[i] = dict(shard_id=i, **status)
                if status["interruption"] or status["cleanup_unknown"]:
                    halt.set()
                if attempt is not None:
                    received[i] = attempt
                if good:
                    ready.add(i)
    index = ns.out / "expected-receipts.json"
    durable(index, dict(schema=1, **ids, shards=rows))
    args = ["merge-shards", *(str(received[i]) for i in sorted(received)), "--plan", str(plan),
            "--expect-receipts", str(index), "--case-junit", "--output", str(ns.out / "merged")]
    if len(ready) == len(resources):
        args.extend(("--require-vectors", "applicable", "--record-vector-checks"))
    # Reduce once even after cancellation, including valid zero-receipt salvage.
    status, _ = actor(ns, "reduction", args, Event() if cancelled.is_set() else cancelled)
    rc = reduce_status(status)
    bad = any(
        w.get("process_cleanup_unknown") or w.get("receipt_error")
        or w.get("resource_cleanup") == "failed" or w["returncode"] in (None, 2, 3)
        for w in statuses.values()
    )
    result = 2 if rc >= 2 or bad else int(bool(rc or cancelled.is_set() or len(ready) != len(rows)))
    workers = [statuses.get(i, dict(shard_id=i, returncode=None, interruption="not issued",
                                   cleanup_unknown=False)) for i in range(len(rows))]
    durable(ns.out / "run-status.json", dict(**ids, workers=workers, merge_returncode=rc,
                                            exit_code=result))
    print(f"Local sharding exit {result}; inspect private run-status.json and merge evidence.")
    return result


def arguments():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--checker-version", required=True, help="exact installed pkcs11-check version")
    for name in ("checker", "module", "data-dir", "out"):
        p.add_argument(f"--{name}", type=Path, required=True)
    for name in ("expect-receipt", "runtime-equivalence-sha256"):
        p.add_argument(f"--{name}", required=True)
    p.add_argument("--resource", nargs=3, metavar=("ID", "CONFIG", "PIN_ENV"), action="append",
                   required=True, help="repeat 2–3 times, PIN_ENV can be '-' for no PIN")
    p.add_argument("--confirm-independent-disposable", action="store_true", required=True)
    p.add_argument("--match", choices=[MATCH], required=True)
    p.add_argument("--max-admitted", type=int, required=True)
    p.add_argument("--max-active", type=int, default=1)
    p.add_argument("--timeout", type=int, default=600, help="per CLI actor deadline in seconds")
    return p.parse_args()


def run(ns):
    need(sys.platform == "linux", "only Linux is supported")
    need(2 <= len(ns.resource) <= 3 and 1 <= ns.max_active <= len(ns.resource)
         and 1 <= ns.max_admitted <= 10000 and 1 <= ns.timeout <= 3600,
         "use 2–3 resources, valid local width, 1–10000 cases and 1–3600 seconds")
    need(SHA.fullmatch(ns.expect_receipt) and SHA.fullmatch(ns.runtime_equivalence_sha256),
         "both trusted digests must be lowercase SHA-256")
    need(ns.checker.is_absolute() and ns.module.is_absolute(),
         "use absolute checker and module paths")
    need(not os.path.lexists(ns.out), "output directory must be fresh")
    ns.checker, ns.module, ns.data_dir = (
        p.resolve(strict=True) for p in (ns.checker, ns.module, ns.data_dir)
    )
    ns.out = ns.out.resolve()
    need(ns.checker.is_file() and os.access(ns.checker, os.X_OK)
         and ns.module.is_file() and ns.data_dir.is_dir(), "checker, module or corpus unavailable")
    resources = [resource(*r) for r in ns.resource]
    need(all(len({getattr(r, field) for r in resources}) == len(resources)
             for field in ("label", "config", "store_id")),
         "duplicate resource label, config or backing directory")
    mutable = [ns.out, *(r.store for r in resources)]
    readonly = [ns.checker, ns.module, ns.data_dir, *(r.config for r in resources)]
    need(all(separate(a, b) for i, a in enumerate(mutable) for b in mutable[i + 1:] + readonly),
         "stores, corpus, configs, executable inputs and output must be disjoint")
    cancelled = Event()
    with ExitStack() as stack:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous = signal.signal(sig, lambda *_: cancelled.set())
            stack.callback(signal.signal, sig, previous)
        for r in sorted(resources, key=lambda x: x.store_id):
            r.pin()
            lock_store(stack, r)
        ns.out.mkdir(mode=0o700)
        sync_dir(ns.out.parent)
        return execute(ns, resources, cancelled)


def main():
    os.umask(0o077)
    try:
        return run(arguments())
    except RefusedError as exc:
        print(f"Local sharding refused: {exc}.", file=sys.stderr)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print("Local sharding refused: local input or I/O error; keep partial evidence.",
              file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
