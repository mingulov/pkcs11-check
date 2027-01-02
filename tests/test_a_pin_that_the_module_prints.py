"""What a module prints goes into the reports, but a PIN of the user does not."""

from __future__ import annotations

import dataclasses
import json
import re
import time
from collections.abc import Collection
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.classification import Classification
from pkcs11_check.compliance import ComplianceNote
from pkcs11_check.core import _secrets
from pkcs11_check.core._secrets import (
    HideInParts,
    Secret,
    hide_pins,
    hide_pins_in_properties,
    secret_values,
)
from pkcs11_check.core.time_factor import stretched
from tests.test_process_log_cli import _run

_PIN, _SO_PIN = "Echo-48291", "77345"
_BODY = f"""
import os

from pkcs11_check.classification import classify

def test_two(request):
    os.write(2, b"module: login with {_PIN}, then {_SO_PIN}; length 1{_SO_PIN}\\n")
    print("module: pin={_PIN} so_pin={_SO_PIN}")
    record = {{"text": "{_PIN}", "so": "C_InitToken {_SO_PIN}"}}
    request.node.user_properties.append(("own", [record]))
    ENDING
"""
_BOTH = f"{_PIN}, SO {_SO_PIN}"
_ENDINGS = {
    "passes": ("pass", 0),
    "fails": (f'raise AssertionError("refused for {_BOTH}")', 1),
    "is judged": (
        f'classify("wrong_result", kind="crypto", summary="it said {_BOTH}")',
        1,
    ),
    "deviates": (f'classify("honest_deviation", summary="it said {_BOTH}")', 0),
}


def _options(source: str, folder: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[str, ...]:
    for name in ("P11TEST_PIN", "P11TEST_SO_PIN"):
        monkeypatch.delenv(name, raising=False)
    if source == "option":
        return "--pin", _PIN, "--so-pin", _SO_PIN
    if source == "variable":
        monkeypatch.setenv("P11TEST_PIN", _PIN)
        monkeypatch.setenv("P11TEST_SO_PIN", _SO_PIN)
    else:
        settings = f'pin = "{_PIN}"\nso_pin = "{_SO_PIN}"\n'
        (folder / "pkcs11_check.toml").write_text(settings, encoding="utf-8")
    return ()


@pytest.mark.parametrize(
    ("isolation", "ending", "source"),
    [
        (isolation, ending, ("option", "variable", "file")[(i + j) % 3])
        for i, isolation in enumerate(("none", "file", "test"))
        for j, ending in enumerate(_ENDINGS)
    ],
)
def test_no_file_of_a_run_has_a_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolation: str, ending: str, source: str
) -> None:
    args = _options(source, tmp_path, monkeypatch)
    args += ("--isolation", isolation, "-o", "json", "--output-file", "out/results.json")
    code, exit_code = _ENDINGS[ending]
    done, _log = _run(tmp_path, _BODY.replace("ENDING", code), *args)
    assert done.returncode == exit_code, done.stdout + done.stderr

    texts = {"console": done.stdout + done.stderr} | {
        path.relative_to(tmp_path).as_posix(): path.read_bytes().decode("utf-8", "replace")
        for path in tmp_path.rglob("*")
        if path.is_file() and path.name not in ("test_a.py", "pkcs11_check.toml")
    }
    line = f"module: login with <redacted>, then <redacted>; length 1{_SO_PIN}"
    assert line in texts["out/report.jsonl"]
    assert '"text": "<redacted>"' in texts["out/report.jsonl"]
    assert code == "pass" or re.search("(said|for) <redacted>", texts["out/report.jsonl"])
    assert [name for name, text in texts.items() if _PIN in text] == []
    alone = re.compile(rf"(?<![0-9]){_SO_PIN}(?![0-9])")
    assert [name for name, text in texts.items() if alone.search(text)] == []


@pytest.mark.parametrize(
    ("pin", "text", "wanted"),
    [
        (
            "1234",
            "PIN 1234, handle 0x12345678, 12341234",
            "PIN <redacted>, handle 0x12345678, 12341234",
        ),
        ("1234", "pin=1234\npin:'1234'", "pin=<redacted>\npin:'<redacted>'"),
        ("correct horse", "xcorrect horsex", "x<redacted>x"),
        ("a.b*cdef", "a.b*cdef axb*cdef", "<redacted> axb*cdef"),
        ("пароль12", "login пароль12", "login <redacted>"),
        ("", "nothing", "nothing"),
        ("7", "7 keys", "7 keys"),
    ],
)
def test_which_text_is_a_pin(pin: str, text: str, wanted: str) -> None:
    """A short PIN of digits is part of many numbers, so it counts only alone."""
    assert hide_pins(text, secret_values({"P11TEST_PIN": pin})) == wanted
    assert hide_pins(text, secret_values({"p11test_other_so_pin": pin})) == wanted
    assert hide_pins(text, secret_values({}, {"so_pin": pin})) == wanted
    assert hide_pins(text, secret_values({"PIN": pin, "P11TEST_SLOT": pin}, {"slot": pin})) == text


def _pins(*pins: str) -> Collection[Secret]:
    return [secret for pin in pins for secret in secret_values({"P11TEST_PIN": pin})]


@pytest.mark.parametrize("pin", ["secret", "test", "session", "pkcs11", "password"])
def test_a_pin_that_is_an_ordinary_word_changes_no_name(pin: str) -> None:
    """Such a word is in our own names, too, and a changed name is another test."""
    secrets = _pins(pin)
    for name in (
        f"test_{pin}_key.py",
        f"tests/{pin}/test_a.py::TestA::test_b[{pin}-1]",
        f"src\\{pin}\\test_a.py:12: in test_{pin}",
        f"my{pin}",
        f"{pin}s",
    ):
        assert hide_pins(name, secrets) == name
    for text in (f"login with {pin}", f"pin={pin};", f"'{pin}'", f"user:{pin}\n", f"({pin})"):
        assert hide_pins(text, secrets) == text.replace(pin, "<redacted>")


@pytest.mark.parametrize("pin", ["1234", "secret", "Passwort", "Echo-48291"])
@pytest.mark.parametrize(
    "before",
    [
        r"out\n",
        r"out\r\n",
        r"a\\n",
        r"\t",
        r"\x00",
        "\x1b[31m",
        "\x1b[1;32m",
        r"\x1b[0m",
        r"\033[7m",
    ],
)
def test_a_pin_after_an_escape_is_no_part_of_a_word(pin: str, before: str) -> None:
    """The last letter of the escape is beside the PIN, for example the n of a line end."""
    assert hide_pins(f"{before}{pin}\\n", _pins(pin)) == f"{before}<redacted>\\n"
    assert hide_pins(f"x/test_a.py{before}{pin}", _pins(pin)) == f"x/test_a.py{before}<redacted>"


def test_only_a_word_can_be_a_part_of_a_path() -> None:
    for text in ("a/test_a.py:12:Echo-48291", "a/test_a.py:Echo-48291:", "test_a.py|Echo-48291"):
        assert hide_pins(text, _pins("Echo-48291")) == text.replace("Echo-48291", "<redacted>")
    assert hide_pins("test_a.py:31323334 test_a.py:1234", _pins("1234")) == (
        "test_a.py:<redacted> test_a.py:<redacted>"
    )
    for name in ("t/test_a.py::test_b[1234]", "t/1234/test_a.py:7", r"C:\t\1234\test_a.py:7"):
        assert hide_pins(name, _pins("1234")) == name


def test_a_pin_in_an_environment_without_utf_8() -> None:
    """Python then gives the bytes of a letter as broken characters."""
    broken = "Pässword-7".encode().decode("ascii", "surrogateescape")
    for text in ("a Pässword-7", "a " + "Pässword-7".encode().hex()):
        assert hide_pins(text, _pins(broken)) == "a <redacted>"
    live = HideInParts(_pins(broken))
    assert live.feed("a Pässword-7 b\n".encode()) + live.finish() == b"a <redacted> b\n"


def test_each_field_of_a_record_is_a_name_or_a_free_text() -> None:
    """A new field with text of a module must not go into the report with the PIN in it."""
    names = {"reason", "outcome", "severity", "kind", "operation", "mechanism", "spec_ref"}
    names |= {"source", "vector_id", "schema", "level", "reference", "test_id"}
    names |= {"call"}  # Its function, answer and mechanism: names or numbers.
    records = (Classification, ComplianceNote)
    fields = {field.name for record in records for field in dataclasses.fields(record)}
    assert fields - _secrets.FREE_TEXTS == names


@pytest.mark.parametrize("pin", ["most", "recent", "call", "last", "Traceback"])
def test_the_first_line_of_a_traceback_stays(pin: str) -> None:
    """Without it, an error in Python would count as a crash of the module."""
    line = "Traceback (most recent call last):"
    assert hide_pins(f"{line}\n  the {pin} one", _pins(pin)) == f"{line}\n  the <redacted> one"


_WORDS = """
import pytest
from pkcs11_check.classification import classify

@pytest.mark.parametrize("word", ["secret", "test", "call", "pkcs11", "passed"])
def test_secret_call(word, request):
    print("module: login with PIN")
    record = {"nodeid": request.node.nodeid, "file": "test_a.py", "error": "a login with PIN"}
    request.node.user_properties.append(("pkcs11_test_call", record))

def test_that_fails():
    classify("wrong_result", kind="crypto", summary="a login with PIN")
"""


def _results(folder: Path, pin: str, isolation: str) -> tuple[Any, ...]:
    folder.mkdir()
    args = ("--isolation", isolation, "--pin", pin, "-o", "json", "--output-file")
    done, _log = _run(folder, _WORDS.replace("PIN", pin), *args, "out/results.json")
    summary = json.loads((folder / "out/results.json").read_text(encoding="utf-8"))["summary"]
    log = (folder / "out/report.jsonl").read_text(encoding="utf-8")
    assert f"login with {pin}" not in log + done.stdout + done.stderr
    assert "login with <redacted>" in log
    tests = [
        [record[name] for name in ("nodeid", "when", "outcome", "user_properties")]
        for record in map(json.loads, log.splitlines())
        if record["$report_type"] == "TestReport"
    ]
    # Times, process IDs and the folder are other ones in each run.
    tests = re.sub(r"[0-9]+(\.[0-9]+)?(e-[0-9]+)?", "0", json.dumps(tests))
    numbers = {name: number for name, number in summary.items() if isinstance(number, int)}
    return done.returncode, "INCOMPLETE" in done.stdout, numbers, tests


@pytest.mark.timeout(300)  # seven whole runs; close to CI's 60s ceiling on Windows
@pytest.mark.parametrize("isolation", ["file", "none"])
def test_a_run_with_a_word_as_the_pin_has_the_same_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolation: str
) -> None:
    """Else it ends as incomplete, or its tests are not those of the expected failures."""
    monkeypatch.delenv("P11TEST_PIN", raising=False)
    usual = _results(tmp_path / "0", "8421-9", isolation)
    assert usual[:2] == (1, False)
    assert '["pkcs0_classification", [{' in usual[3]
    for number, pin in enumerate(("secret", "test", "call", "pkcs11", "passed", "crypto"), 1):
        assert _results(tmp_path / str(number), pin, isolation) == usual


_LONG = "Horse-77-with-a-long-name"
_WITH_ESCAPES = 'H\N{LATIN SMALL LETTER O WITH DIAERESIS}rse "7'


def _dump(data: bytes, *, address: str = "    {:08x}  ", wide: int = 16) -> str:
    """As the usual logs of calls show bytes: an address, the bytes, and their text beside."""
    lines = []
    for at in range(0, len(data), wide):
        part = data[at : at + wide]
        text = "".join(chr(each) if 32 <= each < 127 else "." for each in part)
        lines.append(f"{address.format(at)}{part.hex(' ').upper():<{3 * wide}} {text}\n")
    return "".join(lines)


@pytest.mark.parametrize("before", [0, 3, 15])
@pytest.mark.parametrize("pin", [_LONG, "correct horse battery staple, and more", "1234567890" * 5])
@pytest.mark.parametrize(
    ("address", "wide"), [("    {:08x}  ", 16), ("{:04X}: ", 8), ("", 16), ("0x{:x} | ", 32)]
)
def test_a_dump_of_several_lines(pin: str, before: int, address: str, wide: int) -> None:
    """Neither the bytes nor the text beside them stay, wherever a line ends inside the PIN."""
    dump = _dump(b"\x05" * before + pin.encode(), address=address, wide=wide)
    text = f"[in] pPin / {len(pin)}\n{dump}Returned: 0 CKR_OK\n"
    for shown in (text, repr(text)):  # a message can have the output in quotation marks
        hidden = hide_pins(shown, _pins(pin))
        assert "<redacted>" in hidden
        assert hidden.startswith(shown[:12])
        assert "Returned: 0 CKR_OK" in hidden
        for size in range(0, len(pin) - 7):
            assert pin[size : size + 8] not in hidden
            assert pin[size : size + 8].encode().hex(" ").upper() not in hidden


@pytest.mark.parametrize("separator", ["", " ", "  ", ":", ", ", "-", ",0x", ", 0x", "\\x"])
def test_bytes_with_another_separator(separator: str) -> None:
    for pin in ("1234", _LONG):
        dump = separator.join(f"{each:02x}" for each in pin.encode())
        assert hide_pins(f"pin: 0x{dump}; end", _pins(pin)) == "pin: 0x<redacted>; end"


@pytest.mark.parametrize(
    "shown",
    [
        r'"H\xC3\xB6rse \"7"',
        r'"H\xc3\xb6rse "7"',
        r'"H\303\266rse \"7"',
        r'"H\u00f6rse \"7"',
        r'"H\\xc3\\xb6rse \\"7"',
        '"H..rse "7"',
        '"H\N{REPLACEMENT CHARACTER}rse "7"',
    ],
)
def test_a_pin_with_escaped_characters(shown: str) -> None:
    hidden = hide_pins(
        f"pPin = (9) {shown} end", _pins('H\N{LATIN SMALL LETTER O WITH DIAERESIS}rse "7')
    )
    assert hidden == 'pPin = (9) "<redacted>" end'


def test_other_bytes_stay() -> None:
    text = _dump(bytes(range(256)) * 3)
    assert hide_pins(text, _pins(_LONG, "1239", 'q"z7')) == text


def test_a_longer_pin_goes_first() -> None:
    pins = _pins("secret-1", "secret-1-and-more")
    assert hide_pins("secret-1-and-more secret-1", pins) == "<redacted> <redacted>"


@pytest.mark.parametrize("name", ["PIN", "SO_PIN", "OTHER_PIN", "OTHER_SO_PIN"])
def test_each_pin_counts(name: str) -> None:
    for secrets in (
        secret_values({f"P11TEST_{name}": "5678"}),
        secret_values({}, {name.lower(): "5678"}),
    ):
        assert hide_pins("for 5678.", secrets) == "for <redacted>."


@pytest.mark.parametrize("name", ["PIN", "SO_PIN", "OTHER_PIN", "OTHER_SO_PIN"])
@pytest.mark.parametrize("pin", ["1234", "Zo-é/horse"])
def test_a_pin_in_a_dump_counts(name: str, pin: str) -> None:
    """A log of the calls can show the bytes of a PIN."""
    secrets = secret_values({f"P11TEST_{name}": pin})
    data = pin.encode()
    for dump in (data.hex(), data.hex().upper(), data.hex(" "), data.hex(" ").upper()):
        assert hide_pins(f"pPin = 0x{dump} / {len(pin)}", secrets) == (
            f"pPin = 0x<redacted> / {len(pin)}"
        )


def test_a_wrap_key_counts_in_capital_letters_too() -> None:
    key = "00aAbBcCdDeEfF99"
    secrets = secret_values({"P11TEST_WRAP_KEY_VALUE": key})
    spaced = bytes.fromhex(key).hex(" ")
    for text in (key, key.lower(), key.upper(), spaced, spaced.upper()):
        assert hide_pins(f"kek={text};", secrets) == "kek=<redacted>;"


def test_a_wrap_key_that_is_no_hexadecimal_text_counts_as_it_is() -> None:
    """The settings refuse it later, with an error of their own."""
    secrets = secret_values({"P11TEST_WRAP_KEY_VALUE": "not-a-key"})
    assert hide_pins("not-a-key NOT-A-KEY", secrets) == "<redacted> <redacted>"


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be", "cp1251", "cp866"])
@pytest.mark.parametrize("pin", ["1234", "geheim12", "\u043f\u0430\u0440\u043e\u043b\u044c"])
def test_a_pin_from_windows_that_was_read_as_utf_8(pin: str, encoding: str) -> None:
    """The output of a probe is in the message of a test, as text or quoted."""
    secrets = secret_values({"P11TEST_PIN": pin})
    printed = f"login {pin}".encode(encoding)
    secret = pin.encode(encoding)
    for shown, secret_as_shown in (
        (printed.decode("utf-8", "replace"), secret.decode("utf-8", "replace")),
        (repr(printed), repr(secret)[2:-1]),
        (repr(printed.decode("latin-1")), repr(secret.decode("latin-1"))[1:-1]),
    ):
        assert secret_as_shown in shown
        hidden = hide_pins(shown, secrets)
        assert secret_as_shown not in hidden, shown
        assert "<redacted>" in hidden


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_a_wide_number_with_the_digits_of_the_pin_stays(encoding: str) -> None:
    secrets = secret_values({"P11TEST_PIN": "1234"})
    for text in ("x 91234 y", "x 12345 y", "x a1234 y"):
        data = text.encode(encoding)
        hider = HideInParts(secrets)
        assert hider.feed(data) + hider.finish() == data


def _in_parts(data: bytes, secrets: Any, size: int) -> bytes:
    hider = HideInParts(secrets)
    parts = [hider.feed(data[at : at + size]) for at in range(0, len(data), size)]
    return b"".join([*parts, hider.finish()])


@pytest.mark.parametrize("size", [3, 100])
@pytest.mark.parametrize("encoding", ["utf-8", "utf-16-le", "utf-16-be"])
@pytest.mark.parametrize("key", ["00ffaa11bb22cc33", "00FFAA11BB22CC33", "00ffAA11bb22CC33"])
def test_a_wrap_key_in_other_letters_and_encodings(key: str, encoding: str, size: int) -> None:
    secrets = secret_values({"P11TEST_WRAP_KEY_VALUE": "00ffaa11BB22cc33"})
    shown = _in_parts(f"key {key} end".encode(encoding), secrets, size)
    assert key.encode(encoding) not in shown and b"<redacted>" in shown


@pytest.mark.parametrize("size", [3, 100])
@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
@pytest.mark.parametrize("before", ["", "\ufeff", "\x1b[31m", "\x1b[0;1m", "\n", "pin=", "\u044f "])
@pytest.mark.parametrize("pin", ["1234", "secret", "\u043f\u0430\u0440\u043e\u043b\u044c"])
def test_what_can_be_before_a_wide_pin(pin: str, before: str, encoding: str, size: int) -> None:
    secrets = secret_values({"P11TEST_PIN": pin})
    shown = _in_parts(f"{before}{pin}".encode(encoding), secrets, size)
    assert pin.encode(encoding) not in shown and b"<redacted>" in shown
    quoted = repr(f"{before}{pin}".encode(encoding))
    assert "<redacted>" in hide_pins(quoted, secrets), quoted


def test_a_pin_that_is_the_same_in_both_orders_of_bytes() -> None:
    pin = "\u0101" * 4
    assert hide_pins(f"a\0b {pin} c", secret_values({"P11TEST_PIN": pin})) == "a\0b <redacted> c"


@pytest.mark.parametrize("size", [1, 2, 3, 5, 7, 11, 64])
def test_a_pin_in_two_parts_of_the_output(size: int) -> None:
    """The live output comes in parts that can end inside a PIN."""
    text = f"dots .... pin={_PIN} so={_SO_PIN} Echo-4 end Echo-".encode()
    live = HideInParts(_pins(_PIN, _SO_PIN))
    parts = [live.feed(text[at : at + size]) for at in range(0, len(text), size)]
    shown = b"".join([*parts, live.finish()])
    assert shown == b"dots .... pin=<redacted> so=<redacted> Echo-4 end Echo-"


@pytest.mark.parametrize("size", [1, 2, 7, 16, 50, 71])
@pytest.mark.parametrize("pin", [_LONG, _WITH_ESCAPES, "0000"])
def test_a_dump_in_parts_of_the_output(pin: str, size: int) -> None:
    escaped = pin.encode().decode("latin-1").encode("ascii", "backslashreplace").decode()
    dump = f"dots ....\n[in] pPin\n{_dump(pin.encode())}Returned\n"
    text = f"{dump}pin={escaped} end {pin}!\n....".encode()
    live = HideInParts(_pins(pin))
    shown = b"".join(
        [*(live.feed(text[at : at + size]) for at in range(0, len(text), size)), live.finish()]
    )
    assert shown == hide_pins(text.decode(), _pins(pin)).encode()
    assert shown.startswith(b"dots ....\n[in] pPin\n")
    assert shown.endswith(b"Returned\npin=<redacted> end <redacted>!\n....")


@pytest.mark.parametrize("size", [1, 2, 7, 16, 50, 71])
@pytest.mark.parametrize(
    ("group", "prefix", "between"),
    [(2, "", " "), (4, "", " "), (8, "", " ")]
    + [(1, "0x", ", "), (1, "0x", ","), (1, "0x", " "), (1, "\\x", ", "), (1, "\\x", "")],
)
def test_a_dump_in_other_forms_in_parts_of_the_output(
    group: int, prefix: str, between: str, size: int
) -> None:
    """A PIN that begins on one line of ``xxd``, or of an array in C, and ends on the next."""
    data = b"\x00" * 11 + _PIN.encode() + b"\x00" * 12
    lines = [data[at : at + 16].hex() for at in range(0, len(data), 16)]
    dump = "".join(
        between.join(prefix + line[at : at + 2 * group] for at in range(0, len(line), 2 * group))
        + f"{between.strip()}\n"
        for line in lines
    )
    text = f"dots\n{dump}end\n".encode()
    live = HideInParts(_pins(_PIN))
    parts = [live.feed(text[at : at + size]) for at in range(0, len(text), size)]
    shown = b"".join([*parts, live.finish()])
    assert shown == hide_pins(text.decode(), _pins(_PIN)).encode()
    assert b"<redacted>" in shown


def test_a_lot_of_output_is_not_kept_back() -> None:
    live = HideInParts(_pins(_LONG))
    dump = _dump(b"\xaa" * 100_000).encode()
    assert len(live.feed(dump)) > len(dump) - 10_000
    begin = time.monotonic()
    zeros = HideInParts(_pins("0000"))
    for _ in range(60):
        zeros.feed(b"0" * 8192)
    zeros.finish()
    ones = HideInParts(_pins("1111"))
    dump = _dump(b"1" * 100_000).encode()
    shown = [ones.feed(dump[at : at + 8192]) for at in range(0, len(dump), 8192)]
    assert len(ones.finish()) < 100  # what waited was hidden, too
    assert b"31 31" not in b"".join(shown)
    assert time.monotonic() - begin < stretched(10)


def test_output_that_begins_no_pin_is_shown_at_once() -> None:
    live = HideInParts(_pins(_PIN))
    assert live.feed(b"....") == b"...."
    assert HideInParts([]).feed(b"\xff\x00 bytes") == b"\xff\x00 bytes"


def test_only_free_texts_of_a_record_change() -> None:
    """Names, test IDs and fixed words are compared later, with a list or with another run."""
    fixed = {"nodeid": "test", "reason": "test", "kind": "test", "vector_id": ["test"]}
    record = {**fixed, "summary": "test said test", "detail": {"test": ["a test", 1, None]}}
    properties = [("pkcs11_test", [record]), ("pkcs11_test", "test"), ("test", {"a": "test"})]
    assert hide_pins_in_properties(properties, _pins("test")) == [
        (
            "pkcs11_test",
            [
                {
                    **fixed,
                    "summary": "<redacted> said <redacted>",
                    "detail": {"test": ["a <redacted>", 1, None]},
                }
            ],
        ),
        ("pkcs11_test", "test"),
        ("test", {"a": "<redacted>"}),
    ]
