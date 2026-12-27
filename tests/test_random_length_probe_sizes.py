"""The probe for random lengths works for each length, and still sees what was not written.

`_login_state` asks it for a few bytes, the security test for more than 4 GiB. A module that
gives fewer bytes than it says is found wherever a sample fits into the output.
"""

from __future__ import annotations

import ctypes
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKR_OK, CKR_USER_NOT_LOGGED_IN
from pkcs11_check.testcases._probes import random_length

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the region needs POSIX mmap")

_OFFSET = random_length._PROBE_OFFSET
_SAMPLE = random_length._SAMPLE_SIZE


def _run(length: int, *, written: int, rv: int = int(CKR_OK)) -> None:
    """Ask the probe for ``length`` bytes from a module that writes ``written``."""

    def generate(_sh: int, view: Any, asked: int) -> int:
        assert asked == length
        ctypes.memset(ctypes.addressof(view), 0xA5, written)
        return rv

    ctx: Any = SimpleNamespace(raw=SimpleNamespace(C_GenerateRandom=generate), sh=1)
    random_length._run_generate_random(ctx, {"length": length})


@pytest.mark.parametrize(
    "length", [0, 1, 4, _SAMPLE - 1, _SAMPLE, _OFFSET, _OFFSET + 1, _OFFSET + _SAMPLE, 1 << 25]
)
def test_an_honest_module_is_not_underfilled(
    length: int, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(length, written=length)
    out = capsys.readouterr().out.splitlines()
    assert "GENRAND_RV:0x00000000" in out
    assert "UNDERFILL:1" not in out


@pytest.mark.parametrize("length", [0, 4, 1 << 25])
def test_a_refusal_is_told_for_each_length(length: int, capsys: pytest.CaptureFixture[str]) -> None:
    _run(length, written=0, rv=int(CKR_USER_NOT_LOGGED_IN))
    assert f"GENRAND_RV:0x{int(CKR_USER_NOT_LOGGED_IN):08x}" in capsys.readouterr().out.splitlines()


@pytest.mark.parametrize("length", [_SAMPLE, _OFFSET, _OFFSET + _SAMPLE, 1 << 25])
def test_a_module_that_writes_less_is_still_found(
    length: int, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(length, written=8)
    assert "UNDERFILL:1" in capsys.readouterr().out.splitlines()


@pytest.mark.parametrize("length", [0, 4, _SAMPLE - 1])
def test_nothing_is_said_about_an_output_too_short_for_a_sample(
    length: int, capsys: pytest.CaptureFixture[str]
) -> None:
    _run(length, written=0)
    assert "UNDERFILL" not in capsys.readouterr().out
