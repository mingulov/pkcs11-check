"""Run one part of the meta-test suite: ``pytest tests/ --ci-part=1/2``.

CI runs the parts side by side. The part of a test is a hash of its file path, so a file
stays together and a new file needs no entry anywhere. A file with the module mark
``independent_tests`` is divided by the hash of each test id instead; give it only to a
slow file whose tests do not depend on each other. Without the option everything runs.

``python -m tests._ci_parts 2`` checks that the parts of the real collection are exactly
the whole of it.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from _pytest.terminal import TerminalReporter

MARK = "independent_tests"
_COUNTS: pytest.StashKey[tuple[int, int]] = pytest.StashKey()
_OUTPUT = "ci_part_counts"
_REPO = Path(__file__).resolve().parents[1]


def part_of(nodeid: str, *, independent: bool, parts: int) -> int:
    """Part (from 1) of one test; the same on every platform and Python version."""
    key = nodeid if independent else nodeid.partition("::")[0]
    digest = hashlib.sha256(key.encode("utf-8", "surrogatepass")).digest()
    return int.from_bytes(digest[:8], "big") % parts + 1


def _parse_part(value: str) -> tuple[int, int]:
    found = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", value)
    if found is None or int(found[1]) > int(found[2]):
        raise argparse.ArgumentTypeError(f"expected PART/PARTS with PART <= PARTS, got {value!r}")
    return int(found[1]), int(found[2])


@pytest.hookimpl(specname="pytest_addoption")
def pytest_addoption_ci_part(parser: pytest.Parser) -> None:
    parser.addoption("--ci-part", type=_parse_part, help="run one part of the suite, e.g. 1/2")


@pytest.hookimpl(specname="pytest_configure")
def pytest_configure_ci_part(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers", f"{MARK}: module mark; CI may run the tests of this file in different jobs"
    )


@pytest.hookimpl(trylast=True, specname="pytest_collection_modifyitems")
def pytest_collection_modifyitems_ci_part(config: pytest.Config, items: list[pytest.Item]) -> None:
    selected = config.getoption("--ci-part")
    if selected is None:
        return
    index, parts = selected
    kept: list[pytest.Item] = []
    others: list[pytest.Item] = []
    for item in items:
        independent = item.get_closest_marker(MARK) is not None
        mine = part_of(item.nodeid, independent=independent, parts=parts) == index
        (kept if mine else others).append(item)
    config.stash[_COUNTS] = (len(kept), len(items))
    if (output := getattr(config, "workeroutput", None)) is not None:
        output[_OUTPUT] = [len(kept), len(items)]
    config.hook.pytest_deselected(items=others)
    items[:] = kept


@pytest.hookimpl(optionalhook=True, specname="pytest_testnodedown")
def pytest_testnodedown_ci_part(node: Any, error: object | None) -> None:
    counts = getattr(node, "workeroutput", {}).get(_OUTPUT)
    if counts:
        node.config.stash[_COUNTS] = (counts[0], counts[1])


@pytest.hookimpl(specname="pytest_report_header")
def pytest_report_header_ci_part(config: pytest.Config) -> str | None:
    selected = config.getoption("--ci-part")
    return None if selected is None else f"meta-test part {selected[0]} of {selected[1]}"


@pytest.hookimpl(specname="pytest_terminal_summary")
def pytest_terminal_summary_ci_part(
    terminalreporter: TerminalReporter, config: pytest.Config
) -> None:
    selected = config.getoption("--ci-part")
    if selected is not None and _COUNTS in config.stash:
        kept, total = config.stash[_COUNTS]
        terminalreporter.write_line(
            f"meta-test part {selected[0]}/{selected[1]}: {kept} of {total} tests"
        )


def problems(full: list[str], parts: list[list[str]]) -> list[str]:
    """Why the parts are not exactly the full collection; empty when they are."""
    found = [f"part {n} has no tests" for n, ids in enumerate(parts, 1) if not ids]
    whole, divided = Counter(full), Counter(nodeid for ids in parts for nodeid in ids)
    for label, ids in (
        ("not in any part", whole - divided),
        ("more than once in the parts, or not in the full collection", divided - whole),
    ):
        if ids:
            found.append(f"{sum(ids.values())} tests {label}, e.g. {sorted(ids)[:3]}")
    return found


def _collect(*arguments: str) -> list[str]:
    command = [sys.executable, "-m", "pytest", "tests/", "--collect-only", "-q"]
    command += ["-o", "addopts=", "-p", "no:cacheprovider", *arguments]
    result = subprocess.run(
        command, cwd=_REPO, capture_output=True, encoding="utf-8", errors="replace", timeout=600
    )
    if result.returncode != 0:
        raise SystemExit(f"collection failed:\n{result.stdout}\n{result.stderr}")
    return [line for line in result.stdout.splitlines() if line.startswith("tests/")]


def main(arguments: list[str]) -> int:
    count = int(arguments[0])
    full = _collect()
    parts = [_collect(f"--ci-part={index}/{count}") for index in range(1, count + 1)]
    sys.stdout.write(f"full: {len(full)} tests; parts: {[len(ids) for ids in parts]}\n")
    found = problems(full, parts)
    for line in found:
        sys.stdout.write(f"{line}\n")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
