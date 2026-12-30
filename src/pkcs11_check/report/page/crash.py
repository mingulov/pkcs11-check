"""What a process left when it died in the module: why, where in the module, and its last words."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from pkcs11_check.core.process_log import said_not_returned

#: How many files of a stack and how many lines of the process are on the page.
_FILES = 6
_WORDS = 3
_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-_])")
_REASON = re.compile(
    r"(?:Fatal Python error|Windows fatal exception): (?P<said>.+)"
    r"|The module ended the test process with (?P<code>exit code -?\d+)"
    r"|The test process was killed from outside with (?P<signal>signal .+?)\.?$"
)
# The C stack as Python 3.14 writes it, and as the sanitizers of GCC and Clang write it.
_FRAME = re.compile(r'\s*Binary file "(?P<file>[^"]*)", at (?P<name>\S+) \[0x[0-9a-f]+\]')
_CHECKED_FRAME = re.compile(
    r"\s*#\d+ 0x[0-9a-f]+ (?:in (?P<name>\S+) )?(?P<file>[^\s()]+|\([^\s()]+\))"
)
# The interpreter, which called the module through ctypes, and which writes the stack at the end.
_OURS = re.compile(r"ctypes|libffi|_cffi|python", re.IGNORECASE)
# The C library above the place of the crash: the signal, `abort` and the like.
_SYSTEM = re.compile(r"libc[.-]|libpthread|ld-musl|libsystem_|ntdll|kernelbase", re.IGNORECASE)
# What the interpreter says about itself.
_STACK = re.compile(
    r'\s*(?:Binary file "|File ".*", line \d+|<truncated rest|Extension modules:|Current thread'
    r"|Thread 0x|#\d+ 0x|=+$|=+ .* =+$|note: run with "
    # What pytest says before a test.
    r"|collected \d|platform |rootdir: |plugins: |configfile: |\S*testcases/)"
)


@dataclass(frozen=True)
class Death:
    """The end of a process. Each part can be unknown."""

    #: The call that had not returned, with its mechanism, such as ``C_Sign (CKM_RSA_PKCS)``.
    call: str = ""
    reason: str = ""
    #: The innermost places first: the name of the file, and the function in it.
    places: list[tuple[str, str]] = field(default_factory=list)
    words: list[str] = field(default_factory=list)
    #: Something else ended the process, often the system for lack of memory.
    killed: bool = False


def _places(lines: list[str]) -> list[tuple[str, str]]:
    """The part of the first C stack that is in the module and in the libraries it uses."""
    found: list[tuple[str, str]] = []
    started = False
    for line in lines:
        frame = _FRAME.match(line) or _CHECKED_FRAME.match(line)
        if frame is None:
            if started:
                break
            continue
        started = True
        file = re.split(r"[\\/]", frame["file"].strip("()"))[-1]
        if _OURS.search(file):
            if found:
                break
        elif found or not _SYSTEM.match(file):
            found.append((file, frame["name"] or ""))
    return found


def death_of(text: str) -> Death:
    """Read the text of a test whose process died."""
    call = said_not_returned(text)
    lines = _ESCAPE.sub("", text).splitlines()
    known = next((one for one in map(_REASON.search, lines) if one), None)
    reason = next((one for one in known.groups() if one), "") if known else ""
    words = [
        line.strip()
        for line in lines
        if line.strip()
        and not _STACK.match(line)
        and not _REASON.search(line)
        and not (call and call in line and said_not_returned(line))
    ]
    killed = bool(known and known["signal"])
    return Death(call, reason, _places(lines), list(dict.fromkeys(words))[:_WORDS], killed)


def places_text(places: list[tuple[str, str]]) -> str:
    """The way from the crash up to the called function. Each file has its name once."""
    groups: list[tuple[str, list[str]]] = []
    for file, name in places:
        if not groups or groups[-1][0] != file:
            groups.append((file, []))
        groups[-1][1].append(name)
    parts = []
    for file, names in groups[:_FILES]:
        # The first ones say where it is, and the last one is how the code came in.
        shown = names if len(names) <= 3 else [*names[:2], "…", names[-1]]
        parts.append(" ← ".join([f"{file}: {shown[0]}", *shown[1:]]))
    return " ← ".join([*parts, "…"] if len(groups) > _FILES else parts)


def symbol_of(places: list[tuple[str, str]]) -> str:
    """The innermost function that has a name. An offset alone differs from crash to crash."""
    known = (name.partition("+")[0] for _, name in places)
    return next((name for name in known if name), "")
