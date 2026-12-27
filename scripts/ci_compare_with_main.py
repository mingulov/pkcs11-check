"""Show what changed in the results of a module since the last green run of main.

    ci_compare_with_main.py BEFORE FOLDER...

Each FOLDER has the ``results.json`` and ``report.jsonl`` of one module, and BEFORE has a
folder of the same name with those of main. The gate of the job does not see that a test
which passed before is xfailed or skipped now; here it is shown. It never fails the job,
because a change of a test does the same as a change of the module.
Afterwards BEFORE has the results of this run, for the job to keep if it is one of main.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

_FILES = ("results.json", "report.jsonl")
_SAID = {0: "", 1: "some tests do not pass any more, see the comparison with main"}


def _compare(before: Path, now: Path) -> tuple[str, str]:
    """The text to show, and the warning or nothing."""
    if not (now / _FILES[0]).is_file():
        return "this run left no results", ""
    if not (before / _FILES[0]).is_file():
        return "there are no earlier results of main", ""
    command = [sys.executable, "-m", "pkcs11_check", "compare-results"]
    done = subprocess.run(
        [*command, str(before / _FILES[0]), str(now / _FILES[0])],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return done.stdout.strip(), _SAID.get(done.returncode, "could not be compared with main")


def main(arguments: list[str]) -> int:
    before_all, *folders = map(Path, arguments)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    for now in folders:
        before = before_all / now.name
        text, warning = _compare(before, now)
        print(f"{now.name}:\n{text}")
        if warning:
            print(f"::warning title={now.name}::{warning}")
        if summary:
            with open(summary, "a", encoding="utf-8") as page:
                page.write(f"### {now.name}, compared with main\n\n```text\n{text}\n```\n\n")
        if (now / _FILES[0]).is_file():
            before.mkdir(parents=True, exist_ok=True)
            for name in _FILES:
                # A log of another run would give wrong names.
                (before / name).unlink(missing_ok=True)
                if (now / name).is_file():
                    shutil.copyfile(now / name, before / name)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
