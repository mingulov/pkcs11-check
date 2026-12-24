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
#: ctypes layouts, integer widths and natively built modules: they follow the word size.
LAYOUT_WORDS = frozenset(
    {"abi", "ctypes", "layout", "native", "pack", "struct", "width", "windows"}
)
#: What additionally follows the operating system: processes, files and text.
OS_WORDS = frozenset(
    {"crash", "encoding", "path", "paths", "shard", "subprocess", "worker", "workers"}
)
_WORDS = {"layout": LAYOUT_WORDS, "platform": LAYOUT_WORDS | OS_WORDS}


def platform_files(selection: str) -> list[str]:
    words = _WORDS[selection]
    contracts = (_TESTS / "_windows_contract_files.txt").read_text(encoding="utf-8").split()
    named = {
        f"tests/{path.name}"
        for path in _TESTS.glob("test_*.py")
        if words.intersection(path.stem.split("_"))
    }
    return sorted(named.union(contracts))


if __name__ == "__main__":
    print("\n".join(platform_files(sys.argv[1])))
