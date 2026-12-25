"""A module that writes to stdout does not change what a probe process reports."""

from __future__ import annotations

import io
import subprocess
import sys
from contextlib import redirect_stdout

import pytest

from pkcs11_check.raw import probe_lines
from pkcs11_check.testcases import _subprocess_result as result

_MISSING = "AttributeError: C_Test not available in this module"


def _probe(body: str) -> subprocess.CompletedProcess[bytes]:
    """A probe process. ``module`` writes to its stdout like a module: past Python."""
    start = """
import os, sys
from pkcs11_check.raw import probe_lines
def module(text):
    os.write(1, text)
print("before", flush=True)
probe_lines.listen()
"""
    command = [sys.executable, "-u", "-c", start + body]
    return subprocess.run(command, capture_output=True, check=False, timeout=60)


@pytest.mark.parametrize(
    "noise",
    [b"debug: hello\n", b"no end of line", b"\r\nwindows\r\n", b"rv=5 ", b"END:7\n", b"\xff"],
)
def test_the_text_of_a_module_gets_into_no_answer(noise: bytes) -> None:
    done = _probe(
        f"noise = {noise!r}\n"
        "module(noise)\n"
        "print('rv=0')\n"
        "module(noise)\n"
        "probe_lines.tell('END:', ['C_Sign', 1])\n"
        "module(noise)\n"
    )
    assert done.returncode == 0
    said = done.stdout.decode().splitlines()
    assert said == ["before", "rv=0", 'END:["C_Sign", 1]']
    assert done.stderr.count(noise) == 3


def test_what_was_said_before_a_crash_is_there() -> None:
    """No buffer is lost, and the text of the module is where a reader looks for it."""
    done = _probe(
        "module(b'the module has a problem')\n"
        "print('rv=0', end='')\n"
        "print('n\\xe9', file=sys.stderr, flush=True)\n"
        "os._exit(3)\n"
    )
    assert done.returncode == 3 and done.stdout.splitlines() == [b"before", b"rv=0"]
    assert b"the module has a problem" in done.stderr


def test_a_child_of_the_probe_gets_the_other_output_too() -> None:
    done = _probe(
        "import subprocess\n"
        "subprocess.run([sys.executable, '-c', 'print(\"rv=1\")'], check=True)\n"
        "print('rv=0')\n"
    )
    assert done.stdout.split() == [b"before", b"rv=0"] and b"rv=1" in done.stderr


def test_a_test_that_replaced_the_output_keeps_it() -> None:
    with redirect_stdout(io.StringIO()) as out:
        probe_lines.listen()
        print("rv=0")
    assert out.getvalue() == "rv=0\n"


def _said(*lines: str) -> str:
    with redirect_stdout(io.StringIO()) as out:
        for line in lines:
            if line == "END":
                probe_lines.tell("END:", ["C_Sign", 1])
            else:
                print(line)
    return out.getvalue()


@pytest.mark.parametrize(
    ("lines", "alone"),
    [
        (("END",), True),
        (("", "END", "P11_RV_TRACE_JSON:[]"), True),
        (("MATCH:0", "END"), False),
        (("END", "MATCH:0"), False),
        (("END", "END"), False),
        ((), False),
    ],
)
def test_an_observation_of_the_probe_is_one(lines: tuple[str, ...], alone: bool) -> None:
    assert probe_lines.take_only("END:", _said(*lines)) == (["C_Sign", 1] if alone else None)


def test_the_other_output_stays_as_it_is() -> None:
    assert probe_lines.take("LINE:", 'a\nLINE:{"a": 1}\nb\n') == ([{"a": 1}], "a\nb\n")
    assert probe_lines.take("LINE:", "one\r\nLINE:1\r\ntwo") == ([1], "one\r\ntwo")


def test_a_line_that_a_crash_cut_off_is_left_out() -> None:
    assert probe_lines.take("LINE:", 'x\nLINE:{"a"') == ([], "x\n")


@pytest.mark.parametrize(
    ("before", "after", "missing"),
    [
        ("", "", True),
        ("unfinished ", "text of the module at its end\n  more\n", True),
        (
            "",
            "\nDuring handling ...\nTraceback (most recent call last):\n  x\nValueError: x\n",
            False,
        ),
    ],
)
def test_a_missing_function_is_known_whatever_the_module_writes(
    before: str, after: str, missing: bool
) -> None:
    said = f"{before}Traceback (most recent call last):\n  File x\n    call()\n{_MISSING}\n{after}"
    assert result._is_dispatcher_capability_error(said) is missing
