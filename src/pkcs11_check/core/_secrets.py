"""Central secret-handling policy: values that must never appear in output.

Argv side (this module): :data:`SECRET_ARGV_FLAGS` names the pytest flags
whose values are secrets, and :func:`redact_secret_args` replaces those values
with ``<redacted>``. Every renderer of pytest args — diagnostics, fingerprints,
logs — must pass args through it. Env side: ``_REDACTED_ENV_KEYS`` in
``_run_state`` (fingerprint snapshots, diagnostics). Text side: :func:`hide_pins` for what a
module or a test process printed.

Leaf module by design (no framework imports): renderers anywhere in the
package can use it without import cycles.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from functools import lru_cache
from typing import Any, NamedTuple

#: pytest flags whose values are secrets (framework- or user-supplied).
SECRET_ARGV_FLAGS = frozenset({"--p11-pin", "--p11-so-pin", "--p11-wrap-key-value"})

#: Settings whose values are secrets. The variable of each has ``P11TEST_`` before the name.
SECRET_SETTINGS = ("pin", "so_pin", "other_pin", "other_so_pin", "wrap_key_value")


def redact_secret_args(args: Sequence[str]) -> list[str]:
    """Replace secret flag values with ``<redacted>``, preserving arg shape.

    Both ``--flag value`` and ``--flag=value`` forms are handled; a trailing
    bare secret flag (no value) is kept as-is. Token count and order are
    preserved so redacted command lines stay structurally reproducible.
    """
    redacted: list[str] = []
    redact_next = False
    for arg in args:
        if redact_next:
            redacted.append("<redacted>")
            redact_next = False
            continue
        flag, eq, _value = arg.partition("=")
        if eq and flag in SECRET_ARGV_FLAGS:
            redacted.append(f"{flag}=<redacted>")
            continue
        redacted.append(arg)
        if arg in SECRET_ARGV_FLAGS:
            redact_next = True
    return redacted


class Secret(NamedTuple):
    """A PIN or a key of the user."""

    text: str
    #: What the module gets, and what a dump shows.
    data: bytes
    #: The digits of a key can come back in small or capital letters.
    any_case: bool = False


def secret_values(env: Mapping[str, str], toml: Mapping[str, Any] | None = None) -> set[Secret]:
    """The PINs and keys of the user in the variables and in the settings file.

    One with less than four characters does not count: it is a part of nearly every text.
    """
    variables = {name.upper(): value for name, value in env.items()}
    found: set[Secret] = set()
    for name in SECRET_SETTINGS:
        for value in (variables.get(f"P11TEST_{name.upper()}"), (toml or {}).get(name)):
            if not isinstance(value, str) or len(value) < 4:
                continue
            is_key = name == "wrap_key_value"
            # Without UTF-8 in the environment, the bytes of a letter are broken characters.
            data = value.encode("utf-8", "surrogateescape" if _is_from_bytes(value) else _KEEP)
            text = data.decode("utf-8", "replace")
            if is_key:
                with suppress(ValueError):  # it should be hexadecimal digits
                    data = bytes.fromhex(value)
            found.add(Secret(text, data, is_key))
    return found


def _is_from_bytes(value: str) -> bool:
    """Whether each broken character stands for one byte, as in a variable."""
    try:
        value.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return False
    return True


_KEEP = "surrogatepass"  # a text with broken characters goes to bytes and back unchanged
_HIDDEN = b"<redacted>"
_LETTERS = rb"0-9A-Za-z\x80-\xff"
#: How a module for Windows can write besides UTF-8: in wide characters, or in the code page of
#: the computer. All are tried everywhere, because a log can come from another computer.
_WIDE = ("utf-16-le", "utf-16-be")
_CODE_PAGES = tuple(
    f"cp{number}"
    for number in (437, 737, 775, 850, 852, 855, 857, 860, 861, 862, 863, 864, 865, 866, 869)
    + (874, 932, 936, 949, 950, *range(1250, 1259))
)
_ESCAPE = rb"\\{1,4}"  # each quotation of a quotation doubles the backslash
_BETWEEN_BYTES = rb"[ \t]{0,3}(?:[,:;|-][ \t]{0,3})?(?:0x|" + _ESCAPE + rb"x)?"
_SEPARATOR = re.compile(_BETWEEN_BYTES)
#: The end of a line, of another escape or of a color code. Its last letter is no part of a word.
_AFTER_AN_ESCAPE = (
    rb"(?:"
    + rb"|".join(
        rb"(?<=" + end + rb")"
        for end in (
            rb"\\[abefnrtv0]",
            rb"\\x[0-9A-Fa-f]{2}",
            rb"\\[0-3][0-7]{2}",
            *(
                before + digits + rb"m"
                for before in (rb"\[", rb";")
                for digits in (rb"", rb"\d", rb"\d\d")
            ),
        )
    )
    + rb")"
)
_NEW_LINE = re.compile(rb"\r?\n|" + _ESCAPE + rb"(?:r" + _ESCAPE + rb")?n")
_BYTE = re.compile(rb"[0-9A-Fa-f]{2}")
_TRACEBACK = b"Traceback (most recent call last)"
_ADDRESS = 60  # the most characters before the first byte in a line of a dump


def _character(character: str) -> bytes:
    """A pattern for ``character`` as it is and as a quoted text or a log shows it."""
    data = character.encode("utf-8", _KEEP)
    plain = re.escape(data)
    if character.isascii() and character.isalnum():
        return plain
    forms = [
        rb"\\{0,4}" + plain,
        b"".join(_ESCAPE + rb"x(?i:%02x)" % each for each in data),
        b"".join(_ESCAPE + rb"%03o" % each for each in data),
        rb"\\{0,3}(?i:" + re.escape(json.dumps(character)[1:-1].encode()) + rb")",
    ]
    if not character.isascii():
        replaced = "\N{REPLACEMENT CHARACTER}".encode()
        forms.append(re.escape(data.decode("latin-1").encode()))
        forms.append(rb"(?:[.?]|" + replaced + rb"){1,%d}" % len(data))
    return rb"(?:" + b"|".join(forms) + rb")"


def _encoded(text: str, encodings: Iterable[str]) -> Iterator[bytes]:
    """``text`` in each encoding that has all its letters, if it is not as in UTF-8."""
    plain = text.encode("utf-8", _KEEP)
    for encoding in encodings:
        with suppress(UnicodeEncodeError):
            data = text.encode(encoding, _KEEP if encoding in _WIDE else "strict")
            if data != plain:
                yield data


def _as_shown(data: bytes) -> bytes:
    """A pattern for ``data`` as it is, and after it was read as UTF-8 or Latin-1 or quoted."""
    replaced = "\N{REPLACEMENT CHARACTER}".encode()
    return b"".join(
        re.escape(each)
        if each.isalnum()
        else rb"(?:%b|%b%b)"
        % (
            re.escape(each)
            + (b"|" + each.decode("latin-1").encode() + b"|" + replaced if each > b"\x7f" else b""),
            _ESCAPE,
            rb"x(?i:%02x)" % each[0],
        )
        for each in (data[at : at + 1] for at in range(len(data)))
    )


def _in_a_line(data: bytes) -> bytes:
    """A pattern for a dump of ``data`` without the end of a line in it."""
    return rb"(?i:" + _BETWEEN_BYTES.join(rb"%02x" % each for each in data) + rb")"


def _not_beside(secret: Secret) -> bytes:
    """What no letter of a longer word can be: a number can be a part of another one, and a
    word a part of a name. Empty if the secret is long or has special characters."""
    if not secret.text.isalnum() or (len(secret.text) >= 8 and not secret.text.isalpha()):
        return b""
    return rb"[" + _LETTERS + (rb"]" if secret.text.isdigit() else rb"_]")


def _pattern_of(secret: Secret) -> bytes:
    text = b"".join(map(_character, secret.text))
    if secret.any_case:
        text = rb"(?i:" + text + rb")"
    text = (
        rb"(?:"
        + b"|".join([text, *map(_as_shown, set(_encoded(secret.text, _CODE_PAGES)))])
        + rb")"
    )
    if letter := _not_beside(secret):
        text = rb"(?:(?<!" + letter + rb")|" + _AFTER_AN_ESCAPE + rb")" + text
        text += rb"(?!" + letter + rb")"
    return text + rb"|" + _in_a_line(secret.data)


def _wide_pattern_of(secret: Secret) -> bytes:
    """A pattern for ``secret`` in UTF-16 with the low or the high byte first."""
    low, high = (_as_shown(data) for data in _encoded(secret.text, _WIDE))
    if secret.any_case:
        low, high = rb"(?i:" + low + rb")", rb"(?i:" + high + rb")"
    if letter := _not_beside(secret):
        color = rb"(?<=[\[;0-9]\x00m)"  # its last letter is no part of a word
        quoted = rb"(?<=[\[;0-9]\\x00m)"
        low = rb"(?:(?<!" + letter + rb"\x00)|(?<=[\[;0-9]\x00m\x00))" + low
        low += rb"(?!" + letter + rb")"
        mark = rb"(?<=\xfe\xff)"  # the first two bytes of a text
        first = rb"(?<!" + letter + rb")"
        before = rb"|".join([first, color, quoted, mark, _AFTER_AN_ESCAPE])
        high = rb"(?:" + before + rb")" + high + rb"(?!\x00" + letter + rb")"
    return low + rb"|" + high


def _can_be_wide(data: bytes, secrets: Iterable[Secret]) -> bool:
    """Whether UTF-16 can be in ``data``, without a slow search. Each letter of Western Europe
    has a zero byte there, but those of other alphabets have none."""
    return (
        b"\0" in data
        or rb"\x00" in data
        or any(min(secret.text, default="") > "\xff" for secret in secrets)
    )


@lru_cache(maxsize=16)
def _pattern(secrets: frozenset[Secret], wide: bool = False) -> re.Pattern[bytes]:
    """All in one, the longest first: one PIN can be a part of another one."""
    longest_first = sorted(secrets, key=lambda secret: (-len(secret.text), secret.text))
    return re.compile(rb"|".join(map(_wide_pattern_of if wide else _pattern_of, longest_first)))


@lru_cache(maxsize=16)
def _neighbors(data: bytes) -> re.Pattern[bytes]:
    """Two bytes of ``data`` in one line. Each dump of it in lines has one of these pairs:
    with eight bytes or more in a line, not all three can be broken."""
    pairs = {data[:2], data[1:3], data[-2:]}
    return re.compile(rb"|".join(map(_in_a_line, sorted(pairs))))


def _places(data: bytes, secrets: Collection[Secret]) -> list[tuple[int, int]]:
    """Where the secrets are, in order and without overlaps."""
    found = [
        place.span()
        for place in _pattern(frozenset(secrets)).finditer(data)
        if not _is_ours(data, *place.span())
    ]
    if _can_be_wide(data, secrets):
        found += [hit.span() for hit in _pattern(frozenset(secrets), wide=True).finditer(data)]
    for secret in secrets:
        found += _dumps_in_lines(data, secret.data)
    places: list[tuple[int, int]] = []
    for start, end in sorted(found):
        if places and start < places[-1][1]:
            places[-1] = places[-1][0], max(end, places[-1][1])
        else:
            places.append((start, end))
    return places


def _dumps_in_lines(data: bytes, wanted: bytes) -> Iterator[tuple[int, int]]:
    """Dumps in which a line ends inside ``wanted``, with the text beside the bytes."""
    hits = [hit.start() for hit in _neighbors(wanted).finditer(data)]
    if not hits:
        return
    breaks = [place.span() for place in _NEW_LINE.finditer(data)]
    starts = [0, *(end for _, end in breaks)]
    ends = [*(start for start, _ in breaks), len(data)]
    around = len(wanted) // 8 + 2  # lines before and after a hit that can have the rest
    parts: list[tuple[int, int]] = []
    for line in sorted({bisect_right(starts, hit) - 1 for hit in hits}):
        first, last = max(0, line - around), min(len(starts), line + around + 1)
        if parts and first <= parts[-1][1]:
            parts[-1] = parts[-1][0], last
        else:
            parts.append((first, last))
    for first, last in parts:
        if last - first > 1:
            lines = list(zip(starts[first:last], ends[first:last], strict=True))
            yield from _across_lines(data, lines, wanted)


def _across_lines(
    data: bytes, lines: Sequence[tuple[int, int]], wanted: bytes
) -> Iterator[tuple[int, int]]:
    """Follow ``wanted`` from byte to byte and from line to line.

    Each table says for a number of bytes that agree where the first of them is. What looks like
    a byte at the end of a line can be the text beside the dump, so the next line can go on after
    any byte of this one.
    """
    before: dict[int, int] = {}
    for line_start, line_end in lines:
        in_line: dict[int, int] = {}
        last: dict[int, int] = {}
        last_end = line_start
        for byte in _BYTE.finditer(data, line_start, line_end):
            value = int(byte[0], 16)
            now: dict[int, int] = {}
            if byte.start() - line_start <= _ADDRESS:
                now = {size + 1: at for size, at in before.items() if wanted[size] == value}
            if last and _SEPARATOR.fullmatch(data, last_end, byte.start()):
                now |= {size + 1: at for size, at in last.items() if wanted[size] == value}
            if value == wanted[0]:
                now[1] = byte.start()
            if (start := now.pop(len(wanted), line_start)) < line_start:
                yield start, line_end
            in_line = now | in_line
            last, last_end = now, byte.end()
        before = in_line


#: A piece of a path or a test ID. A single colon and an escaped line end are no part of it.
_NAME = rb"(?:[^\s\"'=,;():|\\]|::|\\(?!r?\\?n))*"
_NAME_BEFORE, _NAME_AFTER = re.compile(_NAME + rb"\Z"), re.compile(_NAME)


def _is_ours(data: bytes, start: int, end: int) -> bool:
    """Whether this is a word of a path or a test ID (``data/test_a.py::test_b[data]``), or of
    the line that shows an error in Python. Both are read by a program later."""
    word = data[start:end]
    if not word.isalnum() or (len(word) >= 8 and not word.isalpha()):
        return False
    if data[max(0, start - 1) : start].isalnum():  # the end of an escape, see the pattern
        return False
    line = data.rfind(_TRACEBACK, max(0, start - len(_TRACEBACK)), end + len(_TRACEBACK))
    if line != -1 and line <= start and end <= line + len(_TRACEBACK):
        return True
    before = _NAME_BEFORE.search(data, max(0, start - 300), start)
    after = _NAME_AFTER.match(data, end, end + 300)
    assert before is not None and after is not None
    return b".py" in before[0] + b" " + after[0]


def hide_pins(text: str, secrets: Collection[Secret]) -> str:
    """``text`` with ``<redacted>`` instead of each of the ``secrets``.

    A module can print the PIN that it got, and its output goes into the reports. It can also
    print the bytes as a dump, or special characters as an escape. A short PIN of digits only
    counts where no other letter or digit is beside it, because 1234 is also a part of many
    numbers. One that is a word does not count inside a name or a path: these are our own.
    """
    if not secrets:
        return text
    data = text.encode("utf-8", _KEEP)
    hidden = _hide(data, _places(data, secrets))
    return text if hidden is data else hidden.decode("utf-8", _KEEP)


def _hide(data: bytes, places: Iterable[tuple[int, int]]) -> bytes:
    parts, at = [], 0
    for start, end in places:
        parts += [data[at:start], _HIDDEN]
        at = end
    return b"".join([*parts, data[at:]]) if parts else data


class HideInParts:
    """:func:`hide_pins` for the live output, which comes in parts that can end inside a PIN.

    The end of a part that could begin a PIN waits for the next part, and so do the last lines
    of a dump. All else is shown at once.
    """

    #: Three bytes, alone or in groups as ``xxd`` shows them.
    _DUMP_LINE = re.compile(
        rb"(?<![0-9A-WYZa-wyz])(?:[0-9A-Fa-f]{2}[ \t:,;|-]{0,6}(?:0x|\\x)?){3}"
        rb"|(?:\\x[0-9A-Fa-f]{2}){3}"
    )
    _IN_A_DUMP = b"0123456789abcdefABCDEFxX\\ \t,:;|-"
    _MOST = 8192  # of a long dump; a PIN is much shorter

    def __init__(self, secrets: Collection[Secret]) -> None:
        self._secrets = secrets
        self._texts = [secret.text.encode("utf-8", "surrogateescape") for secret in secrets]
        #: Each in all encodings. The digits of a key can come in small or capital letters.
        self._begins: set[bytes] = set()
        for secret, text in zip(secrets, self._texts, strict=True):
            forms = {text, *_encoded(secret.text, _WIDE + _CODE_PAGES)}
            self._begins |= {form.lower() for form in forms} if secret.any_case else forms
        #: The first bytes and the most length of a text that a log can show with escapes.
        self._escaped = [
            (text[:1], 12 * len(text))
            for secret, text in zip(secrets, self._texts, strict=True)
            if not (secret.text.isascii() and secret.text.isalnum())
        ]
        self._longest_dump = max((16 * len(secret.data) for secret in secrets), default=0)
        self._held = b""

    def feed(self, part: bytes) -> bytes:
        """What to show now."""
        if not self._secrets:
            return part
        data = self._held + part
        cut, places = self._possible_begin(data), []
        for start, end in _places(data, self._secrets):
            if end > cut:
                if start < len(data) - 2 * self._MOST:  # one repeated byte: hide it so far
                    places.append((start, cut))
                else:
                    cut = min(cut, start)
                break
            places.append((start, end))
        self._held = data[cut:]
        return _hide(data[:cut], places)

    def finish(self) -> bytes:
        """The rest, at the end of the output."""
        rest, self._held = self._held, b""
        return _hide(rest, _places(rest, self._secrets)) if self._secrets else rest

    def _possible_begin(self, data: bytes) -> int:
        """Where something begins that can become a PIN with the next part."""
        cut = len(data)
        last = data[-max(map(len, self._begins), default=1) :]
        small = last.lower()
        for text in self._begins:
            for size in range(min(len(text) - 1, len(data)), 0, -1):
                if last.endswith(text[:size]) or small.endswith(text[:size]):
                    cut = min(cut, len(data) - size)
                    break
        for first, length in self._escaped:
            window = max(0, len(data) - length)
            starts = [at for byte in (first, b"\\") if (at := data.find(byte, window)) != -1]
            cut = min([cut, *starts])
        end = data[max(0, len(data) - self._longest_dump) :]
        dump = end[len(end.rstrip(self._IN_A_DUMP)) :].lstrip(b" \t,:;|-")
        cut = min(cut, len(data) - len(dump))
        line = data.rfind(b"\n") + 1
        if self._DUMP_LINE.search(data, line):
            cut = min(cut, line)
        while line and len(data) - line < self._MOST:
            before = data.rfind(b"\n", 0, line - 1) + 1
            if not self._DUMP_LINE.search(data, before, line):
                break
            cut, line = min(cut, before), before
        return max(cut, len(data) - 2 * self._MOST)


#: Fields of our records that can have the output of a module in them. The others have names,
#: test IDs and fixed words, which are compared later.
FREE_TEXTS = frozenset(
    {"description", "detail", "error", "label", "message", "note", "output", "stderr", "stdout"}
    | {"summary", "text", "params", "actual_ckr", "expected_ckr"}
)


def hide_pins_in_properties(
    properties: Iterable[tuple[str, Any]], secrets: Collection[Secret]
) -> list[tuple[str, Any]]:
    """The records of a test for the report, without the PINs. Names of fields stay."""
    return [
        (name, _hide_in(value, secrets, everywhere=not str(name).startswith("pkcs11_")))
        for name, value in properties
    ]


def _hide_in(value: Any, secrets: Collection[Secret], *, everywhere: bool) -> Any:
    if isinstance(value, str):
        return hide_pins(value, secrets) if everywhere else value
    if isinstance(value, dict):
        return {
            name: _hide_in(each, secrets, everywhere=everywhere or name in FREE_TEXTS)
            for name, each in value.items()
        }
    if type(value) in (list, tuple):
        return type(value)(_hide_in(each, secrets, everywhere=everywhere) for each in value)
    return value
