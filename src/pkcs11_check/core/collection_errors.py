"""Self-describing diagnostics for a failed pytest collection (GH #3).

Two collectors run pytest to enumerate tests: ``collection.py`` (item metadata, used by
``test``) and ``_unit_discovery.py`` (node-ids, used by ``list-tests``). Both used to
report a failure as

    pytest metadata collection failed: <stderr or stdout>

which drops one of the two streams and says nothing about the environment. A user hit
"ERROR: found no collectors for ...\\testcases" on Windows and neither of us could tell
whether the path was missing, unreadable, empty, or fine -- the run could not start and
the tool could not say why. This module builds one message that answers those questions
up front, so the next report arrives diagnosable.
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from pkcs11_check.core._file_replace import replace_when_free
from pkcs11_check.core._secrets import redact_secret_args
from pkcs11_check.core.child_progress import CUT_OFF_TYPE
from pkcs11_check.core.report_log import SessionCompletionTracker

_MAX_STREAM = 4000


def collection_failure_sidecar_path(state_file: Path) -> Path:
    """Return the durable collection-attempt source beside a runner state file."""
    return state_file.with_name(f"{state_file.name}.collection.jsonl")


def ensure_failed_collection_report(
    path: Path,
    *,
    target: str | None,
    status: str,
    returncode: int,
    stdout: str,
    stderr: str,
) -> bool:
    """Append one collection record when pytest failed before reportlog emitted evidence."""
    if status != "failed" or returncode == 0:
        return False

    diagnostic = (
        "\n".join([*_stream_excerpt("stderr", stderr), *_stream_excerpt("stdout", stdout)])
        if stderr.strip() or stdout.strip()
        else f"pytest unit {target or '<collection>'} failed with exit code {returncode}"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    record_target = target or "<collection>"
    record_line = (
        json.dumps(
            {
                "$report_type": "CollectReport",
                "nodeid": record_target,
                "when": "collect",
                "outcome": "failed",
                "longrepr": diagnostic,
                "source": "runner-fallback",
            }
        )
        + "\n"
    )
    completion = SessionCompletionTracker()
    existing_collection = False
    existing_test = False
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            inserted = False
            try:
                source = path.open("rb")
            except OSError:
                source = None
            if source is not None:
                with source:
                    # Binary iteration splits on b"\n" before any decoding, so
                    # one corrupt byte costs exactly its own line (which is
                    # still copied through verbatim) instead of aborting the
                    # whole copy with UnicodeDecodeError.
                    for raw_bytes in source:
                        try:
                            raw_line = raw_bytes.decode("utf-8")
                        except UnicodeDecodeError:
                            completion.invalidate()
                            temporary.write(raw_bytes)
                            continue
                        parsed: object | None = None
                        if raw_line.strip():
                            try:
                                parsed = json.loads(raw_line)
                            except (json.JSONDecodeError, RecursionError):
                                completion.invalidate()
                            else:
                                if isinstance(parsed, dict):
                                    completion.observe(parsed)
                                    report_type = parsed.get("$report_type")
                                    if (
                                        report_type == "CollectReport"
                                        and parsed.get("outcome") == "failed"
                                        and (
                                            target != "<collection>"
                                            or not parsed.get("nodeid")
                                            or parsed.get("nodeid") == target
                                        )
                                        and (
                                            parsed.get("source") != "runner-fallback"
                                            or parsed.get("longrepr") == diagnostic
                                        )
                                    ):
                                        existing_collection = True
                                    elif report_type == "TestReport" and target != "<collection>":
                                        # Per-unit logs belong to one fresh pytest invocation.
                                        # pytest's rootdir can make its nodeid path unrelated to
                                        # the command-line spelling, but any TestReport proves
                                        # that this invocation reached test execution.
                                        existing_test = True
                                    elif report_type == CUT_OFF_TYPE:
                                        # Something ended the process. That is no
                                        # collection error if a test was running or
                                        # the module had control.
                                        existing_test = existing_test or bool(
                                            parsed.get("nodeid") or parsed.get("module_loaded")
                                        )
                                else:
                                    completion.invalidate()
                        if not inserted:
                            if (
                                isinstance(parsed, dict)
                                and parsed.get("$report_type") == "SessionFinish"
                                and parsed.get("exitstatus") == returncode
                            ):
                                temporary.write(record_line.encode("utf-8"))
                                inserted = True
                        temporary.write(raw_bytes)
            if existing_collection or existing_test:
                return False
            if (
                target != "<collection>"
                and returncode in {1, 2, 3, 4}
                and not (
                    returncode in {0, 1, 5}
                    and completion.complete
                    and completion.starts == 1
                    and completion.finishes == 1
                    and completion.single_exitstatus == returncode
                )
            ):
                return False
            if not inserted:
                temporary.write(record_line.encode("utf-8"))
        assert temporary_path is not None
        replace_when_free(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
    return True


def _describe_target(raw_target: str) -> str:
    """One line on a collection target: does it exist, is it readable, what is in it."""
    # A node-id target ("file.py::test") only makes sense as its file part on disk.
    path = Path(raw_target.split("::", 1)[0])
    try:
        if not path.exists():
            return f"  {raw_target}: does not exist"
        if path.is_file():
            return f"  {raw_target}: file, {path.stat().st_size} bytes"
        test_files = list(path.rglob("test_*.py"))
        readable = "readable" if _is_readable(path) else "NOT READABLE"
        return f"  {raw_target}: directory, {readable}, {len(test_files)} test_*.py files"
    except OSError as exc:
        # Permission denied, a vanished mount, an AV/indexer lock on Windows: all are
        # answers to "why did collection fail", so report rather than swallow.
        return f"  {raw_target}: cannot stat ({type(exc).__name__}: {exc})"


def _is_readable(path: Path) -> bool:
    try:
        next(path.iterdir(), None)
    except OSError:
        return False
    return True


#: How pytest prints the exit that the plugin requests for a module without an answer.
_PREFLIGHT_FAILURE = re.compile(
    r"^E\s+(?:_pytest\.outcomes\.)?Exit: (PKCS#11 preflight .+)$", re.MULTILINE
)


#: A line of the listing: the ID of a test that was collected before pytest gave up.
_LISTED_TEST = re.compile(r"^(?!ERROR|FAILED)(?:[A-Za-z]:)?\S[^:]*\.py::.*\n?", re.MULTILINE)


def _stream_excerpt(label: str, text: str) -> list[str]:
    text, listed = _LISTED_TEST.subn("", text)
    if listed:
        label += f" (without the IDs of {listed} tests)"
    stripped = text.strip()
    if not stripped:
        return [f"{label}: (empty)"]
    if len(stripped) > _MAX_STREAM:
        omitted = len(stripped) - _MAX_STREAM
        half = _MAX_STREAM // 2
        # Head AND tail: a traceback's exception is on the last line.
        stripped = f"{stripped[:half]}\n... [{omitted} chars omitted] ...\n{stripped[-half:]}"
    return [f"{label}:", stripped]


def collection_failure_message(
    *,
    returncode: int,
    stdout: str,
    stderr: str,
    targets: Sequence[str],
    pytest_args: Sequence[str],
) -> str:
    """Build a collection-failure message that explains itself.

    Reports BOTH streams (pytest writes collection errors to stdout, so an
    ``stderr or stdout`` choice loses them), the exit code, every target with whether it
    exists / is readable / holds test files, the pytest arguments, and the interpreter.
    When the module could not be asked for its mechanisms, that alone is the reason.
    """
    if reason := _PREFLIGHT_FAILURE.search(stdout):
        return f"the tests cannot be collected with this module. {reason[1].strip()}"
    # What pytest says about a wrong option or path, first: the rest is long.
    reasons = re.findall(r"^ERROR: (.+)$", stderr, re.MULTILINE)
    target_lines = [_describe_target(target) for target in targets] or ["  (none given)"]
    lines = [
        f"pytest collection failed with exit code {returncode}.",
        *reasons,
        "",
        "targets:",
        *target_lines,
        "",
        f"pytest args: {redact_secret_args(pytest_args)}",
        f"interpreter: {sys.executable}",
        f"cwd: {Path.cwd()}",
        "",
        *_stream_excerpt("stdout", stdout),
        *_stream_excerpt("stderr", stderr),
        "",
        "If the target looks fine, retry with PKCS11_CHECK_NO_COLLECTION_CACHE=1 to rule "
        "out the collection cache.",
    ]
    return "\n".join(lines)
