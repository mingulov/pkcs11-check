"""Bind a standalone Profile's planned roster to exact retained report bytes."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path, PurePath
from typing import Any, Literal

from pkcs11_check.core.characterization.codec import (
    HEX,
    ProfileError,
    count,
    decode,
    keep,
    open_regular,
    read_file,
    require,
)
from pkcs11_check.core.characterization.fields import DIGEST_METADATA_MECHANISMS
from pkcs11_check.core.nodeids import testcases_tail

SELECTION_SCHEMA = "pkcs11-check/profile-selection/1"
SELECTION_FILE = "profile-selection.json"
ROSTER_FILE = "case-nodeids.txt"
_DISPOSABLE = "testcases/characterization_disposable/"
_NODE = re.compile(
    r"testcases/(?:characterization|characterization_disposable)/probe_\w+\.py::[^\x00-\x1f\x7f]+"
)
_MAX_NODE_BYTES = 64 * 1024


_NATIVE_PYTEST_ROOT_ARGS: ContextVar[tuple[str, ...]] = ContextVar(
    "profile_native_pytest_root_args", default=()
)


def profile_pytest_args(testcases_root: PurePath) -> tuple[str, ...]:
    """The pytest settings of a Profile: its own ones, never those of the user's project.

    Left alone, pytest looks for them above every path in its command line, so also above the
    folder for the results. A ``pytest.ini`` or ``pyproject.toml`` there becomes its root. If this
    package lies in another tree, a case is then named ``::test_x``, without its file, and the
    plan has no such case. If it lies in the same tree, ``addopts`` and the like apply to it.
    """
    package = testcases_root.parent
    return (
        f"--config-file={Path(__file__).resolve().with_name('profile.ini')}",
        f"--rootdir={package}",
        f"--confcutdir={package}",
    )


@contextmanager
def profile_pytest_root(testcases_root: PurePath) -> Iterator[None]:
    """Give the test processes of this Profile the settings of :func:`profile_pytest_args`."""
    token = _NATIVE_PYTEST_ROOT_ARGS.set(profile_pytest_args(testcases_root))
    try:
        yield
    finally:
        _NATIVE_PYTEST_ROOT_ARGS.reset(token)


def native_profile_pytest_root_args() -> tuple[str, ...]:
    """Return only the internal Profile's optional root binding, never a caller flag."""
    return _NATIVE_PYTEST_ROOT_ARGS.get()


_WIDE_SLOT_SCOPE_ENV = "PKCS11_CHECK_PROFILE_ALL_SLOTS"


@contextmanager
def profile_slot_scope(all_slots: bool) -> Iterator[None]:
    """Pass only this invocation's explicit all-slot inventory opt-in to children."""
    previous = os.environ.pop(_WIDE_SLOT_SCOPE_ENV, None)
    if all_slots:
        os.environ[_WIDE_SLOT_SCOPE_ENV] = "1"
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop(_WIDE_SLOT_SCOPE_ENV, None)
        else:
            os.environ[_WIDE_SLOT_SCOPE_ENV] = previous


_ROSTER_ENV = "PKCS11_CHECK_PROFILE_ROSTER"


@contextmanager
def profile_roster_scope(roster: Path) -> Iterator[None]:
    """Let the test processes of this invocation run no case that ``roster`` does not name."""
    previous = os.environ.get(_ROSTER_ENV)
    os.environ[_ROSTER_ENV] = str(roster)
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop(_ROSTER_ENV, None)
        else:
            os.environ[_ROSTER_ENV] = previous


def outside_profile_roster(nodeids: Iterable[str]) -> set[str]:
    """The collected cases that the plan of this Profile does not have; none without a plan.

    A test process gets a file by its name. Its collection can find more cases than the plan,
    for example if the file has changed since then.
    """
    if (roster := os.environ.get(_ROSTER_ENV)) is None:
        return set()
    planned = set(Path(roster).read_text(encoding="utf-8").splitlines())
    return {nodeid for nodeid in nodeids if profile_node(nodeid) not in planned}


def wider_slot_inventory_requested() -> bool:
    return os.environ.get(_WIDE_SLOT_SCOPE_ENV) == "1"


_DIGEST_METADATA_NODE = (
    "testcases/characterization/probe_mechanism_metadata.py::test_advertised_digest_metadata"
)


SESSION_INDEPENDENT_NODES: dict[str, Literal["module", "verified_slot"]] = {
    "testcases/characterization/probe_public_platform.py::test_library_version": "module",
    "testcases/characterization/probe_public_platform.py::test_slot_metadata": "verified_slot",
    "testcases/characterization/probe_public_platform.py::test_token_metadata": "verified_slot",
    "testcases/characterization/probe_inventory.py::test_selected_slot_inventory": "module",
    **{
        f"{_DIGEST_METADATA_NODE}[{mechanism}]": "verified_slot"
        for mechanism in DIGEST_METADATA_MECHANISMS
    },
}


def profile_node(node: str) -> str:
    """Normalize native/installed Profile node spellings to the selection roster."""
    normalized = testcases_tail(node)
    if normalized.startswith(("characterization/", "characterization_disposable/")):
        return f"testcases/{normalized}"
    return normalized


def bind_selection(path: Path, planned: dict[str, Any], report: Path) -> None:
    """Finalize only the existing sidecar, after native return (also on partial runs)."""
    with open_regular(report) as stream:
        sha256 = hashlib.sha256()
        size = 0
        while block := stream.read(1024**2):
            sha256.update(block)
            size += len(block)
    updated = {**planned, "report": {"sha256": sha256.hexdigest(), "bytes": size}}
    name = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, delete=False) as stream:
            name = Path(stream.name)
            stream.write((json.dumps(updated, sort_keys=True) + "\n").encode("utf-8"))
        os.replace(name, path)
    finally:
        if name is not None:
            name.unlink(missing_ok=True)


def read_bound_selection(path: Path, source: Mapping[str, Any]) -> frozenset[str]:
    """Match one original raw report and its roster, not a provider identity or shard set."""
    require(
        source.get("phase_binding") == "recorded-segment",
        "Selection needs an original report with recorded phase binding.",
    )
    planned = decode(read_file(path, 1024**2))
    report = planned.get("report")
    report_sha = keep(report.get("sha256"), HEX) if isinstance(report, dict) else None
    require(
        planned.get("schema") == SELECTION_SCHEMA and planned.get("status") == "planned",
        "Expected a standalone Profile selection sidecar.",
    )
    require(
        isinstance(report, dict)
        and report_sha is not None
        and report_sha == source.get("sha256")
        and count(report.get("bytes"))
        and report["bytes"] == source.get("bytes"),
        "Selection is not bound to the exact supplied report bytes.",
    )
    checksum = keep(planned.get("roster_sha256"), HEX)
    selected = planned.get("selected")
    public = planned.get("read_only_selected")
    disposable = planned.get("session_object_selected")
    require(
        checksum is not None and count(selected) and count(public) and count(disposable),
        "Invalid planned Profile roster counts or checksum.",
    )
    assert isinstance(selected, int) and isinstance(public, int) and isinstance(disposable, int)
    require(
        selected > 0 and public + disposable == selected, "Invalid planned Profile roster counts."
    )
    sha = hashlib.sha256()
    nodes: set[str] = set()
    object_count = 0
    try:
        with open_regular(path.with_name(ROSTER_FILE)) as stream:
            while line := stream.readline(_MAX_NODE_BYTES + 1):
                require(
                    len(line) <= _MAX_NODE_BYTES and line.endswith(b"\n"),
                    "Invalid planned Profile roster line.",
                )
                sha.update(line)
                node = line[:-1].decode("utf-8")
                require(
                    bool(_NODE.fullmatch(node)) and node not in nodes,
                    "Expected distinct dedicated Profile node IDs in the roster.",
                )
                nodes.add(node)
                object_count += node.startswith(_DISPOSABLE)
                require(len(nodes) <= selected, "Planned Profile roster count does not match.")
    except UnicodeError:
        raise ProfileError("Expected a UTF-8 Profile roster.") from None
    require(
        sha.hexdigest() == checksum and len(nodes) == selected and object_count == disposable,
        "Planned Profile roster checksum or counts do not match.",
    )
    return frozenset(nodes)


def _case_cell(attempts: list[dict[str, Any]]) -> dict[str, Any]:
    with_receipt = [attempt for attempt in attempts if attempt["observations"]]
    if any(attempt["collection"] == "passed" for attempt in with_receipt):
        state = "measured"
    elif any(attempt["phases"].get("call") != "skipped" for attempt in with_receipt):
        state = "partial-observation"
    elif with_receipt:
        state = "prerequisite-only"
    else:
        state = "not-measured"
    cell: dict[str, Any] = {
        "state": state,
        "collections": sorted({a["collection"] for a in attempts}),
    }
    # An explained non-attempt is still not a measurement; the reason rides beside it
    # only when every recorded attempt of the case carries the same one.
    reasons = {a["admission"]["reason"] if a.get("admission") else None for a in attempts}
    if state == "not-measured" and len(reasons) == 1 and None not in reasons:
        cell["not_attempted_reason"] = reasons.pop()
    return cell


def compare_selections(
    plans: Mapping[str, frozenset[str]], views: Mapping[str, dict[str, Any] | None]
) -> dict[str, Any] | None:
    """Project case coverage without joining the separate observed-parameter matrix."""
    if not plans:
        return None
    per_case: dict[str, dict[str, dict[str, Any]]] = {}
    summaries: dict[str, dict[str, Any]] = {}
    for label, plan in plans.items():
        attempts: dict[str, list[dict[str, Any]]] = defaultdict(list)
        view = views[label]
        assert view is not None
        for attempt in view["attempts"]:
            node = profile_node(attempt["node"])
            if node in plan:
                attempts[node].append(attempt)
        cases: dict[str, dict[str, Any]] = {}
        evidence = {"retained": 0, "no_retained_attempt": 0, "ambiguous": 0}
        for node in plan:
            rows = attempts.get(node, [])
            # A normalized tail cannot disambiguate distinct recorded source
            # nodes. Preserve the lack of attribution, not an inferred outcome.
            if len({r["node"] for r in rows}) > 1:
                cases[node] = {**_case_cell([]), "attribution": "ambiguous-native-node"}
                evidence["ambiguous"] += 1
            else:
                cases[node] = _case_cell(rows)
                evidence["retained" if rows else "no_retained_attempt"] += 1
        per_case[label] = cases
        summaries[label] = {
            "selected": len(plan),
            "case_states": dict(sorted(Counter(case["state"] for case in cases.values()).items())),
            "case_evidence": evidence,
        }
    return {
        "bound_profiles": sorted(plans),
        "plan_summary": summaries,
        "rows": [
            {
                "node": node,
                "profiles": {
                    label: (
                        None
                        if label not in plans
                        else per_case[label][node]
                        if node in plans[label]
                        else {"state": "not-selected", "collections": []}
                    )
                    for label in views
                },
            }
            for node in sorted(set().union(*plans.values()))
        ],
    }
