"""CI gate: a run that passed far fewer tests than it should must not look green.

A lost directory, a wrong selector or a provider that exposes nothing turns a job
into a fast success. Reads either a JUnit XML of pytest (``--junitxml``) or the
``results.json`` of ``pkcs11-check test`` and requires at least MINIMUM passed tests.

Usage: python scripts/check_run_floor.py FILE MINIMUM
"""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ElementTree
from pathlib import Path


def passed_tests(path: Path) -> int:
    if path.suffix == ".json":
        return int(json.loads(path.read_bytes())["summary"]["passed"])
    suites = list(ElementTree.parse(path).getroot().iter("testsuite"))
    if not suites:
        raise ValueError(f"no test suite in {path}")
    return sum(
        int(suite.attrib["tests"])
        - sum(int(suite.attrib[key]) for key in ("failures", "errors", "skipped"))
        for suite in suites
    )


def main(arguments: list[str]) -> int:
    path, minimum = Path(arguments[0]), int(arguments[1])
    passed = passed_tests(path)
    if passed < minimum:
        print(f"::error::only {passed} tests passed, expected at least {minimum}")
        return 1
    print(f"{passed} tests passed (at least {minimum} expected)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
