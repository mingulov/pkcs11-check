"""Tests that need any cipher run on a module without AES-ECB, and say so."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _block_cipher
from pkcs11_check.testcases._block_cipher import (
    AES_ECB,
    block_cipher_or_skip,
    probe_block_cipher,
)

_PROBES = Path(_block_cipher.__file__).parent / "_probes"


@pytest.fixture(autouse=True)
def _fresh_notes() -> Any:
    compliance.clear_notes()
    yield
    compliance.clear_notes()


_ENC, _DEC = int(ck.CKF_ENCRYPT), int(ck.CKF_DECRYPT)


def _session(*names: str, **flags: int) -> Any:
    """A token that lists ``names``; each can do both, or what ``flags`` says for it."""
    return SimpleNamespace(
        has_mechanism=lambda name: name in names,
        has_mechanism_flag=lambda name, flag: bool(flags.get(name, _ENC | _DEC) & flag),
        sh=1,
        raw=None,
    )


@pytest.mark.parametrize(
    ("ecb", "cbc", "wanted"),
    [
        (_ENC | _DEC, _ENC | _DEC, "AES_ECB"),
        (_DEC, _ENC | _DEC, "AES_CBC"),
        (_ENC, _ENC | _DEC, "AES_CBC"),
        (_DEC, _ENC, "AES_CBC"),
        (_ENC, _DEC, "AES_ECB"),
        (0, 0, "AES_ECB"),  # a module that forgets its flags may still work
    ],
)
def test_the_usual_mode_can_do_most_and_does_not_depend_on_other_tests(
    monkeypatch: pytest.MonkeyPatch, ecb: int, cbc: int, wanted: str
) -> None:
    """A probe that is told nothing, and one that runs after any other test, use the same."""
    from pkcs11_check.testcases._probes import session

    token = _session("AES_ECB", "AES_CBC", AES_ECB=ecb, AES_CBC=cbc)
    able = {int(ck.CKM_AES_ECB): ecb, int(ck.CKM_AES_CBC): cbc}
    monkeypatch.setattr(session, "mechanism_advertised", lambda _ctx, _mech: True)
    monkeypatch.setattr(session, "mechanism_can", lambda _ctx, m, flag: bool(able[m] & flag))
    for flag in (_ENC, _DEC, _ENC | _DEC):
        try:
            block_cipher_or_skip(token, flag)
        except pytest.skip.Exception:
            pass
        assert _block_cipher.known_choice() is None
    assert probe_block_cipher(SimpleNamespace()).name == wanted  # type: ignore[arg-type]
    assert block_cipher_or_skip(token).name == _block_cipher.known_choice() == wanted


def test_one_mode_costs_no_further_question() -> None:
    token = _session("AES_CBC")
    token.has_mechanism_flag = None  # a call would raise
    assert block_cipher_or_skip(token).name == "AES_CBC"


def test_a_module_with_ecb_sees_ecb_and_no_note() -> None:
    assert block_cipher_or_skip(_session("AES_CBC", "AES_ECB")) is AES_ECB
    assert compliance.get_notes() == []
    assert AES_ECB.packed().ck.ulParameterLen == 0


def test_a_module_without_ecb_uses_cbc_and_says_so_once() -> None:
    for _ in range(3):
        mode = block_cipher_or_skip(_session("AES_CBC"))
    assert mode.mechanism == ck.CKM_AES_CBC and mode.packed().ck.ulParameterLen == 16
    (only,) = compliance.get_notes()
    assert "does not offer AES_ECB" in only.description and "AES_CBC" in only.description


def test_a_module_without_any_mode_is_skipped_with_every_name() -> None:
    with pytest.raises(pytest.skip.Exception, match="AES_ECB, AES_CBC not supported"):
        block_cipher_or_skip(_session("AES_GCM"))


@pytest.mark.parametrize(
    ("offered", "wanted"),
    [
        ({ck.CKM_AES_ECB, ck.CKM_AES_CBC}, ck.CKM_AES_ECB),
        ({ck.CKM_AES_CBC}, ck.CKM_AES_CBC),
        (set(), ck.CKM_AES_ECB),  # the parent has skipped; the module then refuses the mode
    ],
)
def test_a_probe_process_makes_the_same_choice(
    monkeypatch: pytest.MonkeyPatch, offered: set[int], wanted: int
) -> None:
    from pkcs11_check.testcases._probes import session

    monkeypatch.setattr(session, "mechanism_advertised", lambda _ctx, mech: mech in offered)
    monkeypatch.setattr(session, "mechanism_can", lambda *_args: True)
    assert probe_block_cipher(SimpleNamespace()).mechanism == wanted  # type: ignore[arg-type]


def test_a_mode_that_cannot_do_what_the_test_needs_is_passed_over() -> None:
    both = _session("AES_ECB", "AES_CBC", AES_ECB=_DEC)
    assert block_cipher_or_skip(both, int(ck.CKF_DECRYPT)) is AES_ECB
    assert block_cipher_or_skip(both, int(ck.CKF_ENCRYPT)).mechanism == ck.CKM_AES_CBC
    with pytest.raises(pytest.skip.Exception):
        block_cipher_or_skip(_session("AES_ECB", AES_ECB=_DEC), int(ck.CKF_ENCRYPT))


@pytest.mark.parametrize("name", ["AES_ECB", "AES_CBC"])
def test_a_probe_that_was_told_the_mode_asks_nothing(
    name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    ctx: Any = SimpleNamespace(block_cipher=name)  # no module: any call would raise
    assert probe_block_cipher(ctx).name == name
    # Every test that did not use the usual mode says so, not only the first one.
    said = "" if name == "AES_ECB" else f"{_block_cipher.CHOICE_PREFIX}{name}\n"
    assert capsys.readouterr().out == said


@pytest.mark.parametrize("name", ["AES_ECB", "AES_CBC"])
def test_the_choice_of_a_probe_is_kept_and_noted(name: str) -> None:
    out = f"SETUP_RV:C_GenerateKey:0\n{_block_cipher.CHOICE_PREFIX}{name}\nOK\n"
    assert _block_cipher.known_choice() is None
    assert _block_cipher.take_choice_of_probe(out) == "SETUP_RV:C_GenerateKey:0\nOK\n"
    assert _block_cipher.known_choice() == name
    assert len(compliance.get_notes()) == (name != "AES_ECB")


def test_the_choice_travels_to_the_next_probe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from pkcs11_check.testcases._probes import runner

    sent: list[dict[str, Any]] = []

    def dump(params: Any) -> dict[str, Any]:
        sent.append(dict(params))
        raise RuntimeError("stop before the launch")

    monkeypatch.setattr(runner.ProbeParams, "dump", dump)
    for names in ((), ("AES_CBC",)):
        if names:
            block_cipher_or_skip(_session(*names))
        with pytest.raises(RuntimeError, match="stop before"):
            runner.run_probe("session", {"module_path": "x"})
    assert [params.get("block_cipher") for params in sent] == [None, "AES_CBC"]


def test_a_failed_list_query_keeps_the_first_choice() -> None:
    from pkcs11_check.testcases._probes.session import ProbeContext

    raw: Any = SimpleNamespace(
        C_GetMechanismList=lambda *_args: ck.CKR_DEVICE_ERROR,
        C_GetMechanismInfo=lambda *_args: ck.CKR_DEVICE_ERROR,
    )
    ctx = ProbeContext(raw=raw, sh=1, slot_id=0, cleanup=lambda: None, module_path="")
    assert probe_block_cipher(ctx) is AES_ECB


def test_the_chosen_mode_reaches_the_module(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[Any, ...]] = []

    def record(_raw: Any, sh: int, key: int, mech: int, data: bytes, *, mech_param: Any) -> bytes:
        calls.append((sh, key, mech, mech_param is not None))
        return data

    monkeypatch.setattr(_block_cipher, "encrypt_single", record)
    monkeypatch.setattr(_block_cipher, "decrypt_single", record)
    ecb, cbc = block_cipher_or_skip(_session("AES_ECB")), block_cipher_or_skip(_session("AES_CBC"))
    ecb.encrypt(_session(), 7, bytes(16))
    cbc.decrypt(_session(), 7, bytes(16), session=9)
    assert calls == [(1, 7, ck.CKM_AES_ECB, False), (9, 7, ck.CKM_AES_CBC, True)]


def test_probes_that_name_ecb_are_about_ecb() -> None:
    """Pinned, and only to go down: a probe that names AES-ECB needs a module that offers it."""
    names = {
        path.name: len(
            re.findall(r"CKM_AES_ECB(?!,?$)", path.read_text(encoding="utf-8"), re.MULTILINE)
        )
        for path in _PROBES.glob("*.py")
    }
    # Zero length per mode; key policy; a sign, verify or KEM call with a cipher; unwrap by mode.
    assert {name: n for name, n in names.items() if n} == {
        "api_boundary.py": 1,
        "ckr_raw_attrs.py": 2,
        "ckr_raw_state.py": 1,
        "ckr_v30_raw.py": 2,
        "ckr_v32_raw.py": 5,
        "operation_state_uaf.py": 3,
        "secret_key_value_len.py": 2,
    }
