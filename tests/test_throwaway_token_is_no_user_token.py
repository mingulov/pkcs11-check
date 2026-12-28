"""A test that initializes a token sends nothing if the token may be one of the user.

If ``PKCS11_CHECK_TOKEN_CONF_ENV`` has a typing error, the command makes its token and the module
still reads the configuration of the user. Its first token is then the user's own one.
"""

from __future__ import annotations

import ctypes
import os
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import (
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_TOKEN_NOT_PRESENT,
    CKR_TOKEN_NOT_RECOGNIZED,
)
from pkcs11_check.testcases import _throwaway_token as throwaway
from pkcs11_check.testcases._probes import shown_tokens
from tests._skip_assert import assert_skips

CONF = "PKCS11_CHECK_OWN_TEST_CONF"
CONFIG = SimpleNamespace(interface="2.40")
CAPABILITY = throwaway.ThrowawayCapability("m.so", "mint", CONF)


def _module_shows(
    monkeypatch: pytest.MonkeyPatch, *, usual: list[str] | None, throwaway_conf: list[str] | None
) -> None:
    """The tokens with the configuration of the user, and with the one of the command."""
    monkeypatch.delenv(CONF, raising=False)

    def shown(module_path: str, config: object) -> list[str] | None:
        assert (module_path, config) == ("m.so", CONFIG)
        return throwaway_conf if CONF in os.environ else usual

    monkeypatch.setattr(throwaway, "shown_tokens", shown)


@pytest.mark.parametrize(
    ("usual", "with_conf"),
    [
        (["mine"], ["new"]),
        (["mine", ""], ["new", ""]),  # "": a free token without a name
        (["mine", ""], [""]),  # nothing is initialized there yet
        ([], ["new"]),
        (["mine"], []),
    ],
)
def test_a_new_token_is_used(
    monkeypatch: pytest.MonkeyPatch, usual: list[str], with_conf: list[str]
) -> None:
    _module_shows(monkeypatch, usual=usual, throwaway_conf=with_conf)
    with throwaway.throwaway_conf_env(CAPABILITY, "conf", p11_config=CONFIG):
        assert os.environ[CONF] == "conf"
    assert CONF not in os.environ


@pytest.mark.parametrize(
    ("usual", "with_conf", "why"),
    [
        (["mine"], ["mine"], "also shows without"),  # the variable has no effect
        (["mine", ""], ["mine", ""], "also shows without"),
        (["mine"], ["new", "mine"], "also shows without"),  # after C_InitToken it can be first
        ([""], [""], "also shows without"),  # nobody can tell them apart
        (None, ["new"], "does not say"),
        (["mine"], None, "does not say"),
    ],
)
def test_nothing_is_sent_to_a_token_that_may_be_the_users(
    monkeypatch: pytest.MonkeyPatch,
    usual: list[str] | None,
    with_conf: list[str] | None,
    why: str,
) -> None:
    _module_shows(monkeypatch, usual=usual, throwaway_conf=with_conf)

    def enter() -> None:
        with throwaway.throwaway_conf_env(CAPABILITY, "conf", p11_config=CONFIG):
            pytest.fail("a test got the token")

    reason = str(assert_skips(enter))
    assert why in reason
    assert "PKCS11_CHECK_TOKEN_CONF_ENV" in reason
    assert CONF not in os.environ


def test_the_module_is_asked_through_the_chosen_interface(monkeypatch: pytest.MonkeyPatch) -> None:
    def run_probe(name: str, params: dict[str, str], **options: object) -> SimpleNamespace:
        assert (name, params["module_path"]) == ("shown_tokens", "m.so")
        assert options["interface"] == "2.40"
        return SimpleNamespace(returncode=0, stdout="TOKEN:ab\nEND\n", stderr="")

    monkeypatch.setattr(throwaway, "run_probe", run_probe)
    assert throwaway.shown_tokens("m.so", CONFIG) == ["ab"]


class _Raw:
    """Each token is a label and a serial number, or the code of a refusal."""

    def __init__(self, *tokens: tuple[bytes, bytes] | int, second_answer: int = CKR_OK) -> None:
        self.tokens, self.second_answer = tokens, int(second_answer)

    def C_GetSlotList(self, _present: int, slots: Any, count: Any) -> int:  # noqa: N802
        count._obj.value = len(self.tokens)
        if slots is None:
            return int(CKR_OK)
        if self.second_answer == int(CKR_OK):
            for index in range(len(self.tokens)):
                slots[index] = index + 5
        return self.second_answer

    def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        token = self.tokens[slot - 5]
        if isinstance(token, int):
            return token
        for name, text, width in (("label", token[0], 32), ("serialNumber", token[1], 16)):
            field = getattr(info._obj, name)
            ctypes.memmove(field, text.ljust(width), width)
        return int(CKR_OK)


def _child(capsys: pytest.CaptureFixture[str], raw: _Raw) -> list[str] | None:
    shown_tokens.show(SimpleNamespace(raw=raw), {})
    return shown_tokens.read_answer(0, capsys.readouterr().out)


def test_the_child_tells_tokens_apart(capsys: pytest.CaptureFixture[str]) -> None:
    one, other = (b"lab", b"1"), (b"lab", b"2")
    first = _child(capsys, _Raw(one, other, (b"", b"")))
    assert first is not None
    assert len(set(first)) == 3
    assert first[2] == ""
    assert _child(capsys, _Raw(other, one)) == [first[1], first[0]]
    assert _child(capsys, _Raw()) == []


def test_texts_that_are_filled_up_with_zeros_tell_tokens_apart_too(
    capsys: pytest.CaptureFixture[str],
) -> None:
    one, other = (b"lab".ljust(32, b"\0"), b"1".ljust(16, b"\0")), (b"\0" * 32, b"\0" * 16)
    answer = _child(capsys, _Raw(one, other))
    assert answer is not None
    assert answer[0]
    assert answer[1] == ""


@pytest.mark.parametrize("code", [CKR_TOKEN_NOT_PRESENT, CKR_TOKEN_NOT_RECOGNIZED])
def test_a_slot_without_a_usable_token_is_no_token(
    capsys: pytest.CaptureFixture[str], code: int
) -> None:
    answer = _child(capsys, _Raw(int(code), (b"lab", b"1")))
    assert answer is not None
    assert len(answer) == 1


@pytest.mark.parametrize(
    "raw",
    [
        _Raw((b"lab", b"1"), int(CKR_DEVICE_ERROR)),
        _Raw((b"lab", b"1"), second_answer=int(CKR_FUNCTION_FAILED)),
        _Raw((b"lab", b"1"), second_answer=int(CKR_BUFFER_TOO_SMALL)),
    ],
    ids=["token-info", "slot-list", "one-slot-more"],
)
def test_a_question_without_an_answer(capsys: pytest.CaptureFixture[str], raw: _Raw) -> None:
    assert _child(capsys, raw) is None


@pytest.mark.parametrize(
    ("code", "out", "tokens"),
    [
        (0, "SETUP_XFAIL:C_Initialize rejected with CKR_GENERAL_ERROR\n", []),
        (0, "TOKEN:ab\n", None),  # the end is missing
        (-11, "TOKEN:ab\nEND\n", None),
        (0, "TOKEN:ab\nTOKEN:\nEND\n", ["ab", ""]),
    ],
)
def test_the_answer_of_the_child(code: int, out: str, tokens: list[str] | None) -> None:
    assert shown_tokens.read_answer(code, out) == tokens
