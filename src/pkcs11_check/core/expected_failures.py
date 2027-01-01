"""Post-run review of known case findings. Never changes selection or raw verdicts."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import tomllib
from collections import Counter
from collections.abc import Collection, Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.classification import derive_verdict
from pkcs11_check.core._secrets import FREE_TEXTS
from pkcs11_check.core._settings_text import settings_text
from pkcs11_check.core.child_progress import CUT_OFF_TYPE
from pkcs11_check.core.nodeids import testcases_tail
from pkcs11_check.core.report_log import (
    SessionCompletionTracker,
    lifecycle_failed,
    logical_test_vote,
    map_report_record_outcome,
    marker_attempt_scope,
    outcome_is_higher,
    user_property_values,
)
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS
from pkcs11_check.core.shard_plan import _strict_parse_json
from pkcs11_check.core.vector_partition import vector_id

# Explicit opt-in vocabulary: adding a new reason must not make unclassified failures or
# incomplete observations into reviewable gaps. "crash" is the crash of a probe process, which
# the test saw. A test process that crashed leaves no complete record, so nothing matches it.
_REASONS = frozenset(
    {
        "not_operational",
        "nonspec_reject",
        "honest_deviation",
        "undeclared_capability",
        "self_contradiction",
        "wrong_result",
        "accepted_invalid",
        "crash",
    }
)
_TEXT = ("kind", "mechanism", "operation", "actual_ckr", "source", "vector_id")
_FIELDS = ("reason", *_TEXT, "params", "expected_ckr")


@dataclass(frozen=True)
class Policy:
    source: Path
    sha256: str
    cases: dict[str, dict[str, Any]]


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and value.isprintable()


def _same_name(nodeid: str) -> str:
    """The name without the way to the suite: a merged plan leaves out ``testcases/`` too."""
    return testcases_tail(nodeid).removeprefix("testcases/")


def _signature(row: dict[str, Any], label: str) -> None:
    """Refuse a description of one failure that no record could match."""
    reason = row.get("reason")
    if not isinstance(reason, str) or reason not in _REASONS:
        raise ValueError(f"{label}: expected a reviewable classification reason")
    if any(key in row and not _text(row[key]) for key in _TEXT):
        raise ValueError(f"{label}: classification labels must be nonempty text")
    expected, params = row.get("expected_ckr", []), row.get("params", {})
    if not isinstance(expected, list) or not all(_text(val) for val in expected):
        raise ValueError(f"{label}: expected_ckr must be an array of names")
    if not isinstance(params, dict) or not all(_text(k) and _text(v) for k, v in params.items()):
        raise ValueError(f"{label}: params must map names to strings")


def _ways(case: dict[str, Any]) -> list[dict[str, Any]]:
    """The failures of an entry. A test of a race can fail in another way from run to run."""
    first = {key: case[key] for key in (*_FIELDS, "and") if key in case}
    return [first, *case.get("or", [])]


def _tables(row: dict[str, Any], name: str, allowed: tuple[str, ...], label: str) -> list[Any]:
    """The ``[[...]]`` tables ``name`` of ``row``, each the description of one finding."""
    if name not in row:
        return []
    tables = row[name]
    if (
        not isinstance(tables, list)
        or not tables
        or not all(isinstance(each, dict) and set(each) <= set(allowed) for each in tables)
    ):
        where = f"[[case.{name}]]"
        raise ValueError(f"{label}: expected {where} tables with the fields of a failure")
    for each in tables:
        _signature(each, f"{label}, {name}")
    return tables


def _entry(row: Any, number: int) -> str:
    label = f"expected failures: case {number}"
    if not isinstance(row, dict) or set(row) - {"nodeid", "note", "or", "and", *_FIELDS}:
        raise ValueError(f"{label}: expected a case table with known keys")
    if not _text(row.get("nodeid")) or not _text(row.get("note")):
        raise ValueError(f"{label}: provide a full nodeid and a nonempty note")
    node = _same_name(row["nodeid"])
    head, _, name = node.partition("::")
    if not head.endswith(".py") or not name.strip() or node.strip() != node:
        raise ValueError(f"{label}: expected a full .py::test nodeid")
    _signature(row, label)
    _tables(row, "and", _FIELDS, label)
    for other in _tables(row, "or", (*_FIELDS, "and"), label):
        _tables(other, "and", _FIELDS, f"{label}, or")
    ways = _ways(row)
    if any(way in ways[:at] for at, way in enumerate(ways)):
        raise ValueError(f"{label}: the same failure is there twice")
    return node


def load_policy(path: Path) -> Policy:
    """Read once. Omitted signature fields must be absent, never wildcards."""
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("expected failures: policy exceeds 1 MiB")
    try:
        doc = tomllib.loads(settings_text(raw))
    except UnicodeDecodeError:
        raise ValueError("expected failures: the list is not UTF-8 text") from None
    rows = doc.get("case")
    if (
        set(doc) != {"version", "case"}
        or type(doc["version"]) is not int
        or doc["version"] != 1
        or not isinstance(rows, list)
        or not rows
    ):
        raise ValueError("expected failures: provide version = 1 and [[case]] entries")
    cases: dict[str, dict[str, Any]] = {}
    for i, row in enumerate(rows, 1):
        key = _entry(row, i)
        if key in cases:
            raise ValueError(f"expected failures: duplicate nodeid at case {i}")
        cases[key] = row
    return Policy(path, hashlib.sha256(raw).hexdigest(), cases)


def _classifications(report: dict[str, Any]) -> list[Any] | None:
    """Reject damaged or duplicate properties rather than electing the first value."""
    props = report.get("user_properties", [])
    if not isinstance(props, list):
        return None
    found: list[Any] | None = None
    for pair in props:
        if not isinstance(pair, list) or len(pair) != 2 or not isinstance(pair[0], str):
            return None
        if pair[0] == "pkcs11_classification":
            if found is not None or not isinstance(pair[1], list):
                return None
            found = pair[1]
    return found or []


def _positive_evidence(report: dict[str, Any]) -> bool:
    """Ordinary pytest pass, or the checked effect of a declared vector."""
    proofs = user_property_values(report, "pkcs11_vector")
    if not proofs:
        return True
    try:
        expected = vector_id(report["nodeid"])
    except ValueError:
        return False
    return (
        len(proofs) == 1
        and isinstance(proofs[0], dict)
        and type(proofs[0].get("schema")) is int
        and proofs[0] == {"schema": 1, "id": expected, "stage": "checked", "reason": None}
    )


def _same(recorded: Any, expected: Any) -> bool:
    """Compare a recorded field. A PIN can be a usual number and is hidden in the report."""
    if isinstance(recorded, str) and isinstance(expected, str):
        first, *between = recorded.split("<redacted>")
        if not between:
            return recorded == expected
        last = between.pop()
        if not expected.startswith(first):
            return False
        end = len(first)
        for part in between:
            # A marker stands for at least one character.
            if (start := expected.find(part, end + 1)) < 0:
                return False
            end = start + len(part)
        return end < len(expected) - len(last) and expected.endswith(last)
    if isinstance(recorded, dict) and isinstance(expected, dict):
        return recorded.keys() == expected.keys() and all(
            _same(value, expected[key]) for key, value in recorded.items()
        )
    return bool(recorded == expected)


_HEX_VALUE = re.compile(r"(?:[0-9a-f]{2}){8,}")


def _by_length(shown: Any) -> Any:
    """What of a compared value can be the same in the next run: only its length.

    A round trip with a new key gives other bytes each time. The report shows them as hex digits
    or as a Python literal. Anything else, such as a return code, stays as it is.
    """
    if isinstance(shown, list):
        return [_by_length(each) for each in shown]
    if not isinstance(shown, str):
        return shown
    if _HEX_VALUE.fullmatch(shown):
        return len(shown) // 2
    if shown[:2] in ("b'", 'b"'):
        with suppress(ValueError, SyntaxError):
            value = ast.literal_eval(shown)
            if isinstance(value, bytes) and len(value) >= 8:
                return len(value)
    return shown


def _findings(classes: list[Any]) -> list[Any]:
    """The records that are findings. A permitted refusal is none (`sanctioned_refusal`)."""
    return [row for row in classes if not isinstance(row, dict) or row.get("outcome") != "pass"]


def _is_the_way(findings: list[Any], way: dict[str, Any], observed: str) -> bool:
    """Whether a test with ``findings`` failed in this ``way``: with all of them and no other."""
    wanted = [way, *way.get("and", [])]
    verdicts = {derive_verdict(each["reason"], each.get("kind"))[0] for each in wanted}
    if len(findings) != len(wanted) or observed != ("failed" if "fail" in verdicts else "xfailed"):
        return False
    for row in findings:
        fits = next((at for at, each in enumerate(wanted) if _matches(row, each)), None)
        if fits is None:
            return False
        del wanted[fits]
    return True


_IN_WORDS = ("reason", "kind", "operation", "mechanism", "actual_ckr")


def _in_words(row: Any, ways: list[dict[str, Any]]) -> str:
    """What was found, and the fields of the nearest listed finding that are different.

    A field that is not in the first words comes with its value, so that it can be listed.
    """
    if not isinstance(row, dict):
        return "a damaged record"
    parts = (row.get(key) for key in _IN_WORDS)
    words = " ".join(part for part in parts if isinstance(part, str) and part)
    listed = [each for way in ways for each in (way, *way.get("and", []))]
    fields = min((_differences(row, each) for each in listed), key=len)
    told = [key if key in _IN_WORDS else f"{key} = {row.get(key)}" for key in fields]
    return f"{words}, not as listed: {', '.join(told)}" if told else words


def _differences(row: dict[str, Any], case: dict[str, Any]) -> list[str]:
    """The fields of the finding ``row`` that are not as the entry ``case`` says."""
    if row.get("source") is None and row.get("vector_id") is None:  # no known answer
        row, case = (
            {**each, **{key: _by_length(each.get(key)) for key in ("actual_ckr", "expected_ckr")}}
            for each in (row, case)
        )
    return [
        key
        for key in _FIELDS
        if not (
            _same(row.get(key), case.get(key))
            if key in FREE_TEXTS
            else row.get(key) == case.get(key)
        )
    ]


def _matches(row: Any, case: dict[str, Any]) -> bool:
    if not isinstance(row, dict):
        return False
    verdict, severity = derive_verdict(case["reason"], case.get("kind"))
    return (
        type(row.get("schema")) is int
        and row["schema"] == 1
        and row.get("outcome") == verdict
        and row.get("severity") == severity
        and not _differences(row, case)
    )


@dataclass
class _Case:
    """Only one complete, unambiguous ordinary occurrence can earn a match."""

    scope: tuple[int, str] | None = None
    step: int = 0
    ambiguous: bool = False
    observed: str | None = None
    decision: str = "not_observed"
    found: tuple[str, ...] = ()

    def observe(self, epoch: int, row: dict[str, Any], case: dict[str, Any]) -> None:
        scope = (epoch, row["nodeid"])
        if self.scope is None:
            self.scope = scope
        phase = row.get("when")
        mapped = map_report_record_outcome(row)
        vote = logical_test_vote(phase, mapped)
        if vote and outcome_is_higher(vote, self.observed):
            self.observed = vote
        if (
            self.scope != scope
            or self.step >= 3
            or phase != ("setup", "call", "teardown")[self.step]
        ):
            self.ambiguous = True
            return
        self.step += 1
        classes = _classifications(row)
        marker = row.get("wasxfail")
        if (
            classes is None
            or row.get("lifecycle") is not None
            or (marker is not None and (not isinstance(marker, str) or not marker.strip()))
        ):
            self.ambiguous = True
        elif phase != "call":
            if phase == "setup" and mapped == "skipped" and not classes:
                self.decision = "skipped"
                self.step = 2  # pytest omits the call
            elif mapped != "passed" or classes:
                self.ambiguous = True
        elif mapped == "skipped" and not classes:
            self.decision = "skipped"
        elif mapped == "passed" and not classes:
            self.decision = "now_passing" if _positive_evidence(row) else "ambiguous"
        elif any(_is_the_way(_findings(classes), way, mapped) for way in _ways(case)):
            self.decision = "expected"
        else:
            self.decision = "changed"
            ways = _ways(case)
            self.found = tuple(_in_words(row, ways) for row in _findings(classes))

    def result(self) -> str:
        if self.ambiguous or self.step not in (0, 3):
            return "ambiguous"
        return self.decision


def _summary_allows(summary: Mapping[str, Any], needed: Counter[str]) -> bool:
    if summary.get("incomplete") is not False:
        return False
    total = 0
    for key in RESULT_OUTCOME_KEYS:
        count = summary.get(key, 0)
        if type(count) is not int or count < needed[key]:
            return False
        total += count
    return type(summary.get("total")) is int and summary["total"] == total


def review_problem(block: Mapping[str, Any], *, fail_on_now_passing: bool) -> str | None:
    """Why an opt-in review blocks the run, independent of the raw outcomes."""
    if block["status"] != "reviewed":
        return "expected failures review unverified"
    if fail_on_now_passing and any(c["decision"] == "now_passing" for c in block["cases"]):
        return "expected failure now passing"
    return None


def review_report(policy: Policy, report: Path, summary: Mapping[str, Any]) -> dict[str, Any]:
    """Review the producing run's own stream. Not a verdict on the whole run.

    Memory is proportional to the policy, apart from the current record and
    session tracker. Never retain traces, longrepr text or unrelated test IDs.
    """
    seen = {key: _Case() for key in policy.cases}
    digest = hashlib.sha256()
    sessions = SessionCompletionTracker()
    epoch = 0
    launch = True
    by_the_runner = False
    explained = 0
    died: set[object] = set()
    previous: Any = None
    with report.open("rb") as stream:
        for line in stream:
            digest.update(line)
            if not line.strip():
                continue
            try:
                row = _strict_parse_json(line, "report")
            except (ValueError, RecursionError):
                sessions.invalidate()
                continue
            if not isinstance(row, dict):
                sessions.invalidate()
                continue
            kind = row.get("$report_type")
            if kind == "SessionStart" and previous == "IsolatedUnitReport" and launch:
                sessions.process_is_over()  # the runner starts the next one only then
            if kind == CUT_OFF_TYPE:  # The runner says which test ran when the process ended.
                before = sessions.cut_off
                sessions.process_is_over()
                explained += sessions.cut_off - before
                died.add(row.get("nodeid"))
            previous = kind
            by_the_runner |= kind == "IsolatedUnitReport"
            sessions.observe(row)
            if lifecycle_failed(row) or (
                kind == "SessionFinish" and row.get("exitstatus") not in (0, 1)
            ):
                sessions.invalidate()
            if kind == "SessionStart":
                launch = True  # inline reports need no unit marker
            elif kind == "IsolatedUnitReport":
                target, attempt = marker_attempt_scope(row)
                if not target.strip() or attempt is None or attempt < 0:
                    sessions.invalidate()
                # A static skip or recovery supplement can carry metadata,
                # but neither launched pytest. Never match a case there.
                launch = (
                    row.get("supplement", False) is False
                    and "reason" not in row
                    and "skipped" not in row
                )
            elif kind == "TestReport" and not launch:
                sessions.invalidate()
            if kind in ("SessionStart", "SessionFinish", "IsolatedUnitReport"):
                epoch += 1
            if kind == "TestReport" and isinstance(row.get("nodeid"), str):
                node = _same_name(row["nodeid"])
                if node in seen:
                    seen[node].observe(epoch, row, policy.cases[node])

    needed = Counter(
        c.observed
        for c in seen.values()
        if c.observed is not None and c.result() in ("expected", "now_passing")
    )
    if by_the_runner:
        sessions.process_is_over()
    valid = (
        sessions.complete
        and _summary_allows(summary, needed)
        # A process that crashed leaves an open session. The run must have counted each test
        # that did it: one that crashes again on its own has two sessions.
        and sessions.cut_off - explained + len(died)
        <= summary.get("crashed", 0) + summary.get("timeout", 0)
    )
    cases = [
        {
            **case,
            "observed": seen[node].observed,
            "decision": seen[node].result() if valid else "unverified",
            **({"found": list(seen[node].found)} if valid and seen[node].found else {}),
        }
        for node, case in policy.cases.items()
    ]
    return {
        "schema": 1,
        "status": "reviewed" if valid else "unverified",
        "policy_sha256": policy.sha256,
        "report_sha256": digest.hexdigest(),
        "cases": cases,
        "remaining": {k: summary.get(k, 0) - needed[k] for k in ("failed", "xfailed")}
        if valid
        else None,
    }


_NOT_REVIEWED = "not reviewed yet"
_TO_BEGIN_WITH = """\
# The failed tests of one run, for --known-failures.
# Write into each `note` why the failure is accepted. Delete those that are not.
# A deviation (xfailed) can be in the list too, in the same form. It is not written here.
version = 1
"""


def write_starter(report: Path, target: Path, listed: Collection[str] = ()) -> tuple[int, int]:
    """Write the failed tests of ``report`` as a list to begin with, if there is one.

    Return how many it has, and how many such a list cannot name: those without a
    classification. ``listed`` has the tests of the list in use.
    """
    failed: dict[str, list[Any] | None] = {}
    with report.open("rb") as stream:
        for line in stream:
            # A report has hundreds of megabytes, nearly all of it about other tests.
            if b'"failed"' not in line or not isinstance(row := _record(line), dict):
                continue
            node = row.get("nodeid")
            if isinstance(node, str) and map_report_record_outcome(row) in ("failed", "error"):
                is_call = row.get("when") == "call" and node not in failed
                failed[node] = _classifications(row) if is_call else None
    entries = []
    fresh = {node: found for node, found in failed.items() if _same_name(node) not in listed}
    for node, found in fresh.items():
        if text := _starter_entry(testcases_tail(node), _findings(found or [])):
            entries.append(text)
    if entries:
        target.write_text("\n".join((_TO_BEGIN_WITH, *entries)), encoding="utf-8", newline="\n")
    return len(entries), len(fresh) - len(entries)


def _record(line: bytes) -> Any:
    try:
        return _strict_parse_json(line, "report")
    except (ValueError, RecursionError):
        return None


def _starter_entry(node: str, findings: list[Any]) -> str:
    """One ``[[case]]``, or nothing if a list may not have it."""
    if not findings or not all(isinstance(each, dict) for each in findings):
        return ""
    ways = [{key: each[key] for key in _FIELDS if each.get(key) is not None} for each in findings]
    case = {"nodeid": node, "note": _NOT_REVIEWED, **ways[0]}
    try:
        _entry({**case, **({"and": ways[1:]} if ways[1:] else {})}, 1)
    except ValueError:
        return ""
    lines = []
    for each in findings:
        words = " ".join(str(each.get("summary", "")).split())
        lines.append(f"# {words if len(words) <= 300 else words[:299] + '…'}")
    for name, way in [("case", case), *(("case.and", way) for way in ways[1:])]:
        lines += [f"[[{name}]]", *(f"{key} = {_toml(value)}" for key, value in way.items())]
    return "\n".join(lines) + "\n"


def _toml(value: Any) -> str:
    """A text, a list or a table of texts. Their form in JSON is that of TOML."""
    if isinstance(value, dict):
        pairs = (f"{_toml(key)} = {_toml(text)}" for key, text in value.items())
        return f"{{ {', '.join(pairs)} }}"
    return json.dumps(value, ensure_ascii=False)
