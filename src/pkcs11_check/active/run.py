"""One child per run; one absolute wall deadline, bounded output and typed partials."""

from __future__ import annotations

import json
import os
import selectors
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import BinaryIO

from .fixture import command
from .isolation import FixtureUnavailableError
from .metadata_schedule import JOURNAL_NAMED, JOURNAL_V1, validate_targets
from .receipt import Receipt
from .schema import Profile, Strategy


class Journal:
    """Exclusive append-only lifecycle record, committed an event at a time."""

    def __init__(self, path: str | Path | None, header: object) -> None:
        self.socket: BinaryIO | None = None
        self.failed = False
        if path is not None:
            name = Path(path)
            parent = os.open(name.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                fd = os.open(
                    name.name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=parent,
                )
                try:
                    self.socket = os.fdopen(fd, "wb", buffering=0)
                except BaseException:
                    os.close(fd)
                    raise
                try:
                    self.put(["header", header])
                    # An fsynced header alone cannot pin a newly created name.
                    os.fsync(parent)
                except BaseException:
                    self.close()
                    raise
            finally:
                os.close(parent)

    def put(self, row: object) -> None:
        if self.socket is None or self.failed:
            return
        frame = memoryview((json.dumps(row, separators=(",", ":")) + "\n").encode())
        try:
            while frame:
                written = self.socket.write(frame)
                if written is None or not 0 < written <= len(frame):
                    raise OSError("incomplete journal write")
                frame = frame[written:]
            os.fsync(self.socket.fileno())
        except BaseException:
            # Leave any incomplete bytes as an uncertain tail. In particular,
            # do not append a misleading stop record in the caller's finally.
            self.failed = True
            raise

    def close(self) -> None:
        if self.socket:
            self.socket.close()


def stream(
    argv: Sequence[str],
    deadline: float,
    dispatch: Callable[[object], None],
    pass_fds: tuple[int, ...] = (),
) -> str:
    from pkcs11_check.core.characterization.codec import decode_value

    if time.monotonic() >= deadline:
        return "deadline"
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        close_fds=True,
        start_new_session=True,
        env={},
        pass_fds=pass_fds,
    )
    assert proc.stdout is not None
    data = b""
    total = 0
    reason = "worker-finished"
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not sel.select(left):
                    reason = "deadline"
                    break
                chunk = os.read(proc.stdout.fileno(), 8192)
                if not chunk:
                    break
                total += len(chunk)
                data += chunk
                if total > 256 << 10 or len(data) > 96 << 10:
                    reason = "output-limit"
                    break
                while b"\n" in data:
                    record, data = data.split(b"\n", 1)
                    try:
                        dispatch(decode_value(record))
                    except (ValueError, TypeError, KeyError, IndexError, RecursionError):
                        reason = "invalid-worker-event"
                        break
                if reason != "worker-finished":
                    break
        if reason == "worker-finished":
            if data:
                reason = "truncated-worker-event"
            try:
                status = proc.wait(timeout=max(0.001, deadline - time.monotonic()))
                if status != 0:
                    reason = "worker-failed"
            except subprocess.TimeoutExpired:
                reason = "deadline"
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=2)
        proc.stdout.close()
    return reason


def run(
    module: Path | str,
    *,
    active: bool = False,
    seconds: int = 300,
    ceiling: int = 6,
    slot: int = 0,
    strategy: Strategy = "breadth",
    expected: str = "",
    journal: Path | None = None,
    on_progress: Callable[[Profile], None] | None = None,
    fixture: str = "standard",
    resume_journal: Path | None = None,
    fixture_store: Path | None = None,
    info_limit: int = 0,
    info_targets: tuple[int, ...] | None = None,
    accept_uncertain: bool = False,
) -> Profile:
    if not (1 <= seconds <= 300 and 0 <= slot <= 31 and 0 <= ceiling <= 6):
        raise ValueError("outside supported budget")
    if expected and (len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected)):
        raise ValueError("expected lowercase SHA-256")
    if type(info_limit) is not int or not 0 <= info_limit <= 16:
        raise ValueError("outside supported metadata limit")
    if info_targets is not None:
        if active or info_limit != 0 or resume_journal is not None:
            raise ValueError("Named metadata reads need passive mode without a prefix limit.")
        info_targets = validate_targets(info_targets)
        info_limit = len(info_targets)
    continuation = None
    mask = 0
    if accept_uncertain and (resume_journal is None or not active):
        from .continuation import ResumePolicyError

        raise ResumePolicyError(
            "Use --accept-uncertain-tail only with --active and --resume-journal."
        )
    if resume_journal is not None:
        if not active:
            raise ValueError("resume requires explicit active mode")
        from .catalog import CASES
        from .continuation import from_previous
        from .recovery import recover

        expected, continuation = from_previous(
            recover(resume_journal),
            slot=slot,
            fixture=fixture,
            expected=expected,
            accept_uncertain=accept_uncertain,
        )
        mask = sum(1 << i for i, c in enumerate(CASES) if c.case_id in continuation["not_repeated"])
    start = time.monotonic()
    report = Receipt(
        digest=None,
        active=active,
        seconds=seconds,
        ceiling=ceiling,
        slot=slot,
        strategy=strategy,
        continuation=continuation,
        info_limit=info_limit,
        info_targets=info_targets,
    )
    j = Journal(
        journal,
        dict(
            schema=JOURNAL_V1 if info_targets is None else JOURNAL_NAMED,
            run_id=report.data["run_id"],
            active=active,
            seconds=seconds,
            ceiling=ceiling,
            slot=slot,
            strategy=strategy,
            producer=report.data["producer"],
            evidence_origin=report.data["evidence_origin"],
            info_limit=info_limit,
            continuation=continuation,
            **({"info_targets": list(info_targets)} if info_targets is not None else {}),
        ),
    )
    reason = "worker-not-started"
    try:

        def dispatch(e: object) -> None:
            if not isinstance(e, list):
                raise ValueError("invalid bounded worker event")
            report.read(e)
            j.put(["event", e])
            if on_progress and e[0] in ("inventory", "finish"):
                on_progress(report.data)

        if sys.platform != "linux":
            raise FixtureUnavailableError("unsupported-platform")
        from .store import sealed_store

        if bool(fixture_store) != (fixture == "softhsm-readonly"):
            raise FixtureUnavailableError("specify-disposable-fixture-store")
        with sealed_store(fixture_store) as pins:
            args = command(
                Path(module).resolve(strict=True),
                "active" if active else "passive",
                strategy,
                ceiling,
                seconds,
                slot,
                expected,
                fixture,
                mask,
                pins,
                info_limit=info_limit,
                info_targets=info_targets,
            )
            reason = stream(args, start + seconds, dispatch, pass_fds=tuple(fd for fd, _ in pins))
        if not report.ready and reason == "worker-failed":
            reason = "fixture-startup-unavailable"
    except (FileNotFoundError, PermissionError, FixtureUnavailableError) as exc:
        reason = (
            str(exc)
            if isinstance(exc, FixtureUnavailableError)
            else "module-or-runtime-unavailable"
        )
    except KeyboardInterrupt:
        reason = "interrupted"
    finally:
        result = report.end(reason)
        result["elapsed_ms"] = round((time.monotonic() - start) * 1000)
        try:
            j.put(["stop", result["stop_reason"], result["elapsed_ms"]])
        finally:
            j.close()
    return result


def summary(d: Profile, *, examples: bool = True) -> list[str]:
    advertised = d["advertised"]
    rows = [
        f"Mode: {d['mode']}. Selected present-slot index: {d['slot_index']}.",
        (
            "Advertised mechanisms: unavailable."
            if advertised is None
            else f"Advertised mechanisms: {len(advertised)}. Not proof of operation support."
        ),
    ]
    from .highlights import inventory_sample, metadata_sample, named_coverage
    from .views import describe, table_lines

    minimal = describe(d, [])
    totals = minimal["totals"]
    if examples:
        rows.extend(inventory_sample(d))
    rows.extend(table_lines(d))
    rows.extend(named_coverage(d))
    if examples:
        rows.extend(metadata_sample(d))
    if totals["advertised_distinct"] is not None:
        rows.append(
            f"{totals['advertised_without_attempt']} of {totals['advertised_distinct']} distinct "
            "advertised mechanisms had no operation attempted in this run."
        )
    reference = minimal["reader_recipe_coverage"]
    if reference and reference["declared_ids_with_reader_recipe"]:
        rows.append(
            f"Reader has parameter recipes for {reference['declared_ids_with_reader_recipe']} "
            f"advertised IDs across {len(reference['styles'])} styles. These are not measurements."
        )
    rows.append("Use --inventory for all names, or --mechanism CKM_SHA256 for exact workflows.")
    if d["evidence_origin"] == "synthetic-example":
        rows.insert(0, "Synthetic example. No real provider was measured.")
    if d.get("continuation"):
        rows.append(
            "Recorded prior starts were not repeated or counted here. The token can differ."
        )
        if d["continuation"].get("uncertain_tail") or d["continuation"].get("ancestry_uncertain"):
            rows.append(
                "An operator accepted an uncertain source tail. Unrecorded digest calls may repeat."
            )
    for a in d["attempts"]:
        rows.append(f"  {a['case_id']}: {a['status']}")
    n = len(d["attempts"])
    forms = "workflow" if n == 1 else "workflows"
    rows.append(f"{n} digest {forms} started; {len(d['not_attempted'])} catalog cases not started.")
    elapsed = d.get("elapsed_ms")
    timing = f"{elapsed} ms" if elapsed is not None else "elapsed time not recorded"
    rows.append(f"Run: {d['status']} ({d['stop_reason']}); {timing}.")
    pending = minimal["remaining_questions"]
    if pending["state"] == "questions-available" and "mechanism_info_ids" not in d["budget"]:
        opts = pending["candidates"]
        first = next((x for x in opts if x["dimension"] == "other-call-shape"), opts[0])
        rows.append(
            f"Open catalog question: {first['case_id']} ({first['dimension']}). "
            "Projection only, for the captured inventory; no new check was run."
        )
    elif pending["state"] in {"review-capture", "review-adverse-or-incomplete"}:
        rows.append("Review the incomplete or adverse observation before planning another run.")
    if (
        d["mode"] == "passive"
        and pending["state"] == "questions-available"
        and "mechanism_info_ids" not in d["budget"]
    ):
        rows.append("For public digest checks in this isolated software fixture, add --active.")
    return rows
