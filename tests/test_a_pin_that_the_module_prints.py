"""What a module prints goes into the reports, but a PIN of the user does not."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from pkcs11_check.core._secrets import hide_pins, hide_pins_in, secret_values
from tests.test_process_log_cli import _run

_PIN, _SO_PIN = "Echo-48291", "77345"
_BODY = f"""
import os

from pkcs11_check.classification import classify

def test_two(request):
    os.write(2, b"module: login with {_PIN}, then {_SO_PIN}; length 1{_SO_PIN}\\n")
    print("module: pin={_PIN}")
    request.node.user_properties.append(("own", [{{"text": "{_PIN}"}}]))
    ENDING
"""
_ENDINGS = {
    "passes": ("pass", 0),
    "fails": (f'raise AssertionError("refused for {_PIN}")', 1),
    "is judged": (f'classify("wrong_result", kind="crypto", summary="it said {_PIN}")', 1),
    "deviates": (f'classify("honest_deviation", summary="it said {_PIN}")', 0),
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
        str(path.relative_to(tmp_path)): path.read_bytes().decode("utf-8", "replace")
        for path in tmp_path.rglob("*")
        if path.is_file() and path.name not in ("test_a.py", "pkcs11_check.toml")
    }
    line = f"module: login with <redacted>, then <redacted>; length 1{_SO_PIN}"
    assert line in texts["out/report.jsonl"]
    assert '"text": "<redacted>"' in texts["out/report.jsonl"]
    assert code == "pass" or re.search("(said|for) <redacted>", texts["out/report.jsonl"])
    assert [name for name, text in texts.items() if _PIN in text] == []
    assert [name for name, text in texts.items() if f"then {_SO_PIN}" in text] == []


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


def test_a_longer_pin_goes_first() -> None:
    pins = {"secret-1", "secret-1-and-more"}
    assert hide_pins("secret-1-and-more secret-1", pins) == "<redacted> <redacted>"


def test_the_shape_of_a_record_stays() -> None:
    record = [("own", {"1234": ["pin 1234", 1234, None, ("1234",)]}), ["1234", True]]
    assert hide_pins_in(record, {"1234"}) == [
        ("own", {"1234": ["pin <redacted>", 1234, None, ("<redacted>",)]}),
        ["<redacted>", True],
    ]
