"""The meta-test files that can behave differently on another platform, chosen by rule.

The jobs for Windows ARM64 and for a 32-bit process run these instead of the whole
suite, which the Linux, Windows x64 and macOS jobs already run. A file belongs when it
is in the Windows contract selection (``_windows_contract_files.txt``) or a word of its
name names what differs between platforms, so a new test needs no entry.

``python -m tests._platform_files {layout,platform}`` prints the files.
"""

from __future__ import annotations

import sys
from pathlib import Path

_TESTS = Path(__file__).resolve().parent
#: ctypes layouts, integer widths, memory pages and natively built modules: they follow the
#: word size.
LAYOUT_WORDS = frozenset(
    {"abi", "ctypes", "layout", "native", "pack", "struct", "width", "windows"}
    # The call layer, which gives a module copies of the memory of a test.
    | {"arguments", "shapes", "zones"}
    | {"memory", "pages"}
)
#: What additionally follows the operating system: processes, files and text.
OS_WORDS = frozenset(
    {"crash", "encoding", "path", "paths", "shard", "subprocess", "worker", "workers"}
)
_WORDS = {"layout": LAYOUT_WORDS, "platform": LAYOUT_WORDS | OS_WORDS}
#: Rules over the text of the whole source tree. They find the same on every platform, and
#: a 32-bit Python needs minutes for them (parsing takes five times as long), so the
#: 32-bit job leaves them to the others.
SOURCE_SCANS = frozenset(
    {
        "tests/test_no_implicit_text_encoding.py",
        "tests/test_no_literal_width_ulong_params.py",
        "tests/test_platform_width_guard.py",
    }
)


def platform_files(selection: str, tests: Path = _TESTS) -> list[str]:
    words = _WORDS[selection]
    contracts = (tests / "_windows_contract_files.txt").read_text(encoding="utf-8").split()
    named = {
        f"tests/{path.relative_to(tests).as_posix()}"
        for path in tests.rglob("test_*.py")
        if words.intersection(path.stem.split("_"))
    }
    left_out = SOURCE_SCANS if selection == "layout" else frozenset()
    return sorted(named.union(contracts) - left_out)


if __name__ == "__main__":
    print("\n".join(platform_files(sys.argv[1])))
