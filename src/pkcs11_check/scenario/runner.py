"""Run scenarios against a module, each in a process of its own, and collect the report."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check import __version__
from pkcs11_check.core.child_output import child_output
from pkcs11_check.core.crash_codes import death_text, is_crash_returncode, is_external_kill
from pkcs11_check.core.preflight import preflight_child_env
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.scenario import source
from pkcs11_check.scenario.interpreter import SO, USER
from pkcs11_check.scenario.plan import Plan, make_plan
from pkcs11_check.scenario.reader import MAX_FILE, ScenarioError
from pkcs11_check.scenario.report import KIND, VERSION
from pkcs11_check.scenario.values import NOT_SHOWN, readable, shorten
from pkcs11_check.scenario.worker import PIN_ENV, SO_PIN_ENV

_WORKER = (sys.executable, "-m", "pkcs11_check.scenario.worker")


class TargetError(Exception):
    """The module or its token cannot be used, so no scenario was run."""

    def __init__(self, message: str, *, is_selection: bool) -> None:
        super().__init__(message)
        #: The module works, but the options do not name one token.
        self.is_selection = is_selection


@dataclass(frozen=True)
class Target:
    module: Path
    interface: str = "auto"
    slot: int = 0
    uri: str | None = None
    pin: bytes | None = None
    so_pin: bytes | None = None
    timeout: int = 300
    worker: Sequence[str] = _WORKER


@dataclass(frozen=True)
class Slot:
    slot_id: int
    index: int
    token_slots: tuple[int, ...]
    interface: str


@dataclass
class _Child:
    lines: list[dict[str, Any]]
    returncode: int | None
    timed_out: bool

    def last(self, key: str) -> Any:
        return next((line[key] for line in reversed(self.lines) if key in line), None)

    @property
    def crash_code(self) -> int | None:
        if (code := self.last("crash")) is not None:
            return int(code)
        return self.returncode if is_crash_returncode(self.returncode) else None


#: How long to wait for the files of a process that was ended.
_FREE_SECONDS = 10.0


def remove_when_free(path: Path) -> None:
    """Remove a file that an ended process may still have open for a moment, as on Windows.

    There the program of a virtual environment only starts the real one, which ends a little later.
    A file that stays in use must not cost the results of the run.
    """
    limit = time.monotonic() + stretched(_FREE_SECONDS)
    while path.exists():
        try:
            path.unlink()
        except PermissionError:
            if time.monotonic() > limit:
                return
            time.sleep(0.05)


def _start(
    target: Target, request: dict[str, Any], pins: tuple[bytes | None, bytes | None]
) -> _Child:
    env = preflight_child_env(None)
    for name, pin in zip((PIN_ENV, SO_PIN_ENV), pins, strict=True):
        env[name] = (pin or b"").decode("utf-8", "surrogateescape")
    with tempfile.TemporaryDirectory(
        prefix="pkcs11-check-scenario-", ignore_cleanup_errors=True
    ) as folder:
        progress = Path(folder) / "progress.jsonl"
        progress.touch()
        data = request.pop("data", None)
        scenario = None
        if data is not None:
            # The bytes that were checked and hashed, not the file, which may change.
            copy = Path(folder) / "scenario.xml"
            copy.write_bytes(data)
            scenario = str(copy)
        request |= {
            "module": str(target.module),
            "interface": target.interface,
            "progress": str(progress),
            "scenario": scenario,
        }
        path = Path(folder) / "request.json"
        path.write_text(json.dumps(request), encoding="utf-8")
        # What the module prints may be secret, so it is not kept.
        with child_output() as files:
            process = subprocess.Popen(
                [*target.worker, str(path)],
                stdin=subprocess.DEVNULL,
                stdout=files.stdout,
                stderr=files.stderr,
                env=env,
            )
            timed_out = False
            try:
                process.wait(timeout=target.timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                process.kill()
                process.wait()
            except BaseException:
                process.kill()
                process.wait()
                raise
        lines = []
        for line in progress.read_text(encoding="ascii", errors="replace").splitlines():
            try:
                lines.append(json.loads(line))
            except ValueError:
                continue  # The process ended while it wrote this line.
        remove_when_free(progress)
    return _Child(lines, process.returncode, timed_out)


def find_slot(target: Target) -> Slot:
    """Load the module once and find the token of the options."""
    child = _start(target, {"slot": target.slot, "uri": target.uri}, (None, None))
    if (problem := child.last("problem")) is not None:
        raise TargetError(problem, is_selection=bool(child.last("is_selection")))
    call = (child.lines[-1].get("call") if child.lines else None) or "after the last call"
    if child.timed_out:
        text = f"no answer within {target.timeout} s ({call})"
        raise TargetError(text, is_selection=False)
    if child.crash_code is not None:
        text = f"the process {death_text(child.crash_code)} ({call})"
        raise TargetError(text, is_selection=False)
    if child.returncode or child.last("slot_id") is None:
        text = f"the process ended without an answer ({child.last('internal') or call})"
        raise TargetError(text, is_selection=False)
    return Slot(
        child.last("slot_id"),
        child.last("slot"),
        tuple(child.last("token_slots")),
        child.last("interface"),
    )


@dataclass
class Case:
    """One file: read and checked, but not run yet."""

    path: Path
    data: bytes
    plan: Plan | None
    error: str = ""

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def read_case(path: Path) -> Case:
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_FILE + 1)
    except OSError as exc:
        return Case(path, b"", None, f"cannot be read: {exc.strerror or type(exc).__name__}")
    try:
        return Case(path, data, make_plan(data))
    except ScenarioError as exc:
        return Case(path, data, None, str(exc))


def missing_option(plan: Plan, target: Target, destructive: bool) -> str:
    """What the options have to give before this scenario can run, or nothing."""
    if plan.destructive and not destructive:
        return (
            f"{', '.join(plan.destructive)} would change the token (a new object can take the "
            "place of another one): give --destructive to allow it"
        )
    if plan.needs_pin and not target.pin:
        return "needs the user PIN: set P11TEST_PIN or give --pin"
    if plan.needs_so_pin and not target.so_pin:
        return "needs the SO PIN: set P11TEST_SO_PIN or give --so-pin"
    return ""


def _case_record(case: Case, verdict: str, reason: str) -> dict[str, Any]:
    steps = []
    for step in case.plan.steps if case.plan else ():
        steps.append(
            {
                "step": step.index,
                "line": step.line,
                "call": step.function,
                "status": "not_run",
                "reason": "",
                "expected_rv": ckr_name(step.rv),
                "rv": None,
                "checked": 0,
                "differences": [],
                "variations": [],
            }
        )
    return {
        "file": case.path.name,
        "sha256": case.digest,
        "source": source.describe(case.data, case.path) if case.data else None,
        "verdict": verdict,
        "reason": reason,
        "objects_left": [],
        "steps": steps,
    }


def _run_case(
    target: Target, slot: Slot, case: Case, refused: set[str], *, exact: bool, destructive: bool
) -> dict[str, Any]:
    """The record of a case. ``refused`` gets the users whose PIN was not accepted."""
    assert case.plan is not None
    record = _case_record(case, "passed", "")
    request = {
        "data": case.data,
        "slot_id": slot.slot_id,
        "token_slots": slot.token_slots,
        "exact": exact,
        "destructive": destructive,
        "refused": sorted(refused),
    }
    pins = (
        target.pin if case.plan.needs_pin else None,
        target.so_pin if case.plan.needs_so_pin else None,
    )
    child = _start(target, request, pins)
    for line in child.lines:
        if (finished := line.get("finished")) is not None:
            record["steps"][finished["step"] - 1] |= finished
    # Written before and after each call with a PIN, so a crash in it leaves the user here.
    for line in child.lines:
        if "pin_tried" in line:
            refused.add(line["pin_tried"])
        elif "pin_usable" in line:
            refused.discard(line["pin_usable"])
    record["objects_left"] = objects_left(child.lines)
    _judge(record, child, target.timeout)
    return record


def objects_left(lines: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """The token objects that the scenario made and nobody removed."""
    found: dict[tuple[int, str], dict[str, Any]] = {}
    for line in lines:
        if (made := line.get("object_made")) is not None:
            found[made["step"], made["item"]] = made
        elif (gone := line.get("object_removed")) is not None:
            found.pop((gone["step"], gone["item"]), None)
        elif "token_cleared" in line:
            found.clear()
    return list(found.values())


def _shows_a_pin(text: str, pins: Sequence[bytes]) -> bool:
    """Whether a value from `show` has one of ``pins`` in it, as a text or in hexadecimal."""
    if text.startswith("'"):
        said = [pin.decode("utf-8", "backslashreplace") for pin in pins]
        return any(readable(pin, len(pin)) in text for pin in said)
    return any(pin.hex() in text for pin in pins)


def _hide_values(records: Sequence[dict[str, Any]], target: Target) -> bool:
    """Show no value at all if one of them has a PIN in it, and cut long texts after this check.

    A file can try many texts. If only the one with the PIN were hidden, the report would tell its
    author which it is. The child process knows only the PINs that its file needs, so all of them
    are looked for here.
    """
    steps = [step for record in records for step in record["steps"]]
    rows = [row for step in steps for row in (*step["differences"], *step["variations"])]
    made = [each for record in records for each in record["objects_left"]]
    pins = [pin for pin in (target.pin, target.so_pin) if pin]
    texts = [row[side] for row in rows for side in ("expected", "observed")]
    texts += [each["label"] for each in made]
    if not any(text == NOT_SHOWN or _shows_a_pin(text, pins) for text in texts):
        for row in rows:
            row["expected"], row["observed"] = shorten(row["expected"]), shorten(row["observed"])
        for each in made:
            each["label"] = shorten(each["label"])
        return False
    for row in rows:
        if row["item"] != "return value":
            row["expected"] = row["observed"] = NOT_SHOWN
    for each in made:
        each["label"] = NOT_SHOWN
    return True


def _judge(record: dict[str, Any], child: _Child, timeout: int) -> None:
    ended = _ending(child, timeout)
    if ended is not None:
        verdict, reason = ended
        last = child.lines[-1] if child.lines else {}
        call = last.get("call")
        number = last.get("running") or 0
        if number and record["steps"][number - 1]["status"] == "not_run":
            record["steps"][number - 1] |= {"status": verdict, "reason": reason}
            where = f"step {number}, {record['steps'][number - 1]['call']}"
            if call != record["steps"][number - 1]["call"]:
                where += f" (additional call {call})"
        elif child.last("done"):
            where = "after the last call, when the process ended"
        else:
            where = f"outside of the steps ({call or 'between two calls'})"
        record["verdict"], record["reason"] = verdict, f"{reason}: {where}"
        return
    if (problem := child.last("problem")) is not None:
        record["verdict"], record["reason"] = "incomplete", problem
        return
    # The strongest finding of the steps names the verdict.
    for verdict in ("failed", "error", "incomplete", "skipped"):
        step = next((each for each in record["steps"] if each["status"] == verdict), None)
        if step is not None:
            record["verdict"] = verdict
            record["reason"] = f"step {step['step']}, {step['call']}: {step['reason']}"
            return


def _ending(child: _Child, timeout: int) -> tuple[str, str] | None:
    """How the process ended, if not by itself after its work."""
    if child.timed_out:
        return "hung", f"no answer within {timeout} s"
    if child.crash_code is not None:
        if is_external_kill(child.crash_code):
            return "incomplete", f"the process {death_text(child.crash_code)}"
        return "crashed", f"the process {death_text(child.crash_code)}"
    if child.last("problem") is not None:
        return None
    if (internal := child.last("internal")) is not None:
        return "error", f"this command failed with {internal}"
    if not child.last("done"):
        return "crashed", f"the module ended the process with exit code {child.returncode}"
    return None


def run(
    target: Target,
    cases: Sequence[Case],
    *,
    exact: bool = False,
    destructive: bool = False,
    on_case: Callable[[dict[str, Any]], None] = lambda _: None,
) -> dict[str, Any]:
    """Run all cases and return the report. Raises `TargetError` before the first one."""
    ready = [c for c in cases if c.plan and not missing_option(c.plan, target, destructive)]
    slot = find_slot(target) if ready else None
    records = []
    refused: set[str] = set()
    for case in cases:
        if case.plan is None:
            record = _case_record(case, "error", case.error)
        elif reason := missing_option(case.plan, target, destructive):
            record = _case_record(case, "incomplete", reason)
        elif (case.plan.needs_pin and USER in refused) or (
            case.plan.needs_so_pin and SO in refused
        ):
            # Each more try could lock the token.
            record = _case_record(case, "incomplete", "the PIN was not accepted before")
        else:
            assert slot is not None
            record = _run_case(target, slot, case, refused, exact=exact, destructive=destructive)
        records.append(record)
        on_case(record)
    return {
        "kind": KIND,
        "version": VERSION,
        "tool_version": __version__,
        "target": {
            "module": target.module.name,
            "module_sha256": _file_digest(target.module),
            "interface": slot.interface if slot else None,
            "slot": slot.index if slot else None,
        },
        "values_hidden": _hide_values(records, target),
        "options": {"exact": exact, "destructive": destructive, "timeout": target.timeout},
        "cases": records,
    }


def _file_digest(path: Path) -> str | None:
    try:
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError:
        return None
