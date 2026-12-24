"""A module that writes to stdout does not change what a probe process reports."""

from __future__ import annotations

import io
from collections.abc import Iterator
from contextlib import contextmanager, redirect_stdout

import pytest

from pkcs11_check.raw import probe_lines


@contextmanager
def _probe() -> Iterator[io.StringIO]:
    """The stdout of a probe process. What the module writes gets there past Python."""
    with redirect_stdout(io.StringIO()) as out:
        probe_lines.listen()
        yield out


@pytest.mark.parametrize("noise", ["", "debug: hello\n", "no end of line", "\r\nwindows\r\n"])
def test_the_text_of_a_module_is_no_observation(noise: str) -> None:
    with _probe() as out:
        out.write(noise)
        probe_lines.tell("END:", ["C_Sign", 1])
        out.write(noise)
        probe_lines.tell_if_alone("END:")
    assert probe_lines.take_only("END:", out.getvalue()) == ["C_Sign", 1]


@pytest.mark.parametrize("first", [True, False])
def test_an_observation_of_the_probe_is_one(first: bool) -> None:
    with _probe() as out:
        if first:
            print("MATCH:0")
        probe_lines.tell("END:", ["C_Sign", 1])
        if not first:
            print("MATCH:0")
        probe_lines.tell_if_alone("END:")
    assert probe_lines.take_only("END:", out.getvalue()) is None


def test_the_trace_of_the_calls_is_no_observation() -> None:
    with _probe() as out:
        probe_lines.tell("END:", 1)
        probe_lines.tell_if_alone("END:")
        print("P11_RV_TRACE_JSON:[]")
    assert probe_lines.take_only("END:", out.getvalue()) == 1


def test_two_such_lines_say_nothing() -> None:
    with _probe() as out:
        probe_lines.tell("END:", 1)
        probe_lines.tell("END:", 2)
        probe_lines.tell_if_alone("END:")
    assert probe_lines.take_only("END:", out.getvalue()) is None


def test_the_other_output_stays_as_it_is() -> None:
    with _probe() as out:
        print("CKR:0x0")
        probe_lines.tell("LINE:", {"a": 1})
        print("CKR:0x5")
    told, rest = probe_lines.take("LINE:", out.getvalue())
    assert told == [{"a": 1}]
    assert rest == "CKR:0x0\nCKR:0x5\n"
    assert probe_lines.take("LINE:", "one\nLINE:1\ntwo") == ([1], "one\ntwo")


def test_a_line_that_a_crash_cut_off_is_left_out() -> None:
    assert probe_lines.take("LINE:", 'x\nLINE:{"a"') == ([], "x\n")
