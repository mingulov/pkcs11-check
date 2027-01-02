"""Which test file a free worker takes next: the longest first.

A long file that starts last keeps one worker busy while the others have nothing left to do. How
long a file takes depends on the module, so the times come from the report of an earlier run.
Without one the number of its tests is the best guess.

Only the start of a file follows this order. Its tests stay together and keep their own order,
and the results are in the usual order of the files. A run with one worker does not use this.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from pathlib import PurePath

from pkcs11_check.core.nodeids import testcases_tail

#: The tests in these files give a module more than 4 GiB, and it may copy that several times: up
#: to 21 GB for one call. Two such files together could take all memory of the computer, so a worker
#: that finds nothing else to do waits for the other one.
_LARGE = frozenset(
    f"test_{name}.py"
    for name in (
        "digest_length_truncation",
        "large_output_buffer",
        "output_length_truncation",
        "random_length_truncation",
        "scalar_attr_length_extended",
    )
)


#: These have few tests, but one of them can take long: it gives the module gigabytes of zeros,
#: or asks it for new DSA parameters.
_FEW_LONG_TESTS = frozenset(
    {"test_arithmetic_overflow.py", "test_dsa_complete.py", "test_ffi_length_boundary.py"}
)


def is_large(unit: str) -> bool:
    return PurePath(unit.split("::", 1)[0]).name in _LARGE


def longest_first(
    files: Iterable[str], earlier: Mapping[str, float], tests: Mapping[str, int]
) -> dict[str, int]:
    """The turn of each file of a run, 0 is the first.

    ``earlier`` has seconds, by the name that `testcases_tail` gives a file. ``tests`` has how many
    tests were found in a file.
    """
    files = list(dict.fromkeys(files))
    seconds = {file: earlier[name] for file in files if (name := testcases_tail(file)) in earlier}
    counted = [file for file in seconds if tests.get(file)]
    of_a_test = 1.0
    if counted and any(seconds[file] for file in counted):
        of_a_test = sum(seconds[file] for file in counted) / sum(tests[file] for file in counted)

    def expected(file: str) -> float:
        if file in seconds:
            return seconds[file]
        # What is not known starts at once: if it is short after all, nothing is lost.
        tells = not is_large(file) and PurePath(file).name not in _FEW_LONG_TESTS
        return tests[file] * of_a_test if tests.get(file) and tells else math.inf

    length = {file: expected(file) for file in files}
    # Large ones run one after another, so the first of them stands for all that wait behind it.
    behind = 0.0
    for file in sorted(filter(is_large, reversed(files)), key=lambda file: length[file]):
        behind += length[file]
        length[file] = behind
    # Files that are equally long stay as they are listed.
    order = sorted(files, key=lambda file: length[file], reverse=True)
    return {file: turn for turn, file in enumerate(order)}
