"""Runtime classification meta-tests for test_mech_flags flag probes (F-009).

The minimal probe (handle 0, NULL params) cannot carry a FAIL
self-contradiction alone: a lie-RV (CKR_MECHANISM_INVALID /
CKR_FUNCTION_NOT_SUPPORTED) must be strengthened with a valid-key retry:

- retry with a valid key + recipe params also returns a lie-RV -> ``fail``
  (strong operational evidence, summary cites the valid key);
- retry succeeds -> ``pass`` (flag claim holds; the minimal rejection was a
  degenerate-input artifact);
- retry returns another reject -> ``xfail`` (inconclusive, both kept);
- no valid key provisionable (unregistered mechanism, domain params,
  keygen rejected) -> ``xfail`` retaining the minimal rejection.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check import classification
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.types_std import (
    CKF_ENCRYPT,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_AES,
    CKM_AES_ECB,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases import test_mech_flags as tmf


def _entry(config: Any) -> SimpleNamespace:
    return SimpleNamespace(
        mech_name="AES_ECB",
        mech_id=int(CKM_AES_ECB),
        info_error=None,
        flags=int(CKF_ENCRYPT),
        min_key_size=128,
        max_key_size=256,
        config=config,
    )


def _run_encrypt(
    monkeypatch: pytest.MonkeyPatch,
    *,
    minimal_rv: int | None,
    retry_rv: int | None = None,
    config: Any = SimpleNamespace(),
    provision_keys: tuple[int, int | None] = (11, None),
) -> None:
    scripted = [minimal_rv] if retry_rv is None else [minimal_rv, retry_rv]
    queue = [int(v) for v in scripted if v is not None]

    def _init(*args: Any, **kwargs: Any) -> int:
        return queue.pop(0)

    raw = SimpleNamespace(
        C_EncryptInit=_init,
        C_EncryptFinal=lambda *_a, **_k: int(CKR_OK),
    )
    if minimal_rv is None:
        raw = SimpleNamespace(C_EncryptFinal=lambda *_a, **_k: int(CKR_OK))
    monkeypatch.setattr(
        tmf, "generate_key_for_encrypt", lambda *_a, **_k: provision_keys, raising=False
    )
    monkeypatch.setattr(tmf, "make_mech_param_or_skip", lambda *_a, **_k: None, raising=False)
    monkeypatch.setattr(tmf, "destroy_quietly", lambda *_a, **_k: None, raising=False)
    tmf.TestMechFlagBehavioralConformance().test_encrypt_flag_callable(
        SimpleNamespace(raw=raw, sh=1), _entry(config)
    )


def test_minimal_lie_retry_lie_fails_with_valid_key_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-009: lie-RV on the valid-key retry is strong -> fail citing the key."""
    with pytest.raises(Failed, match="valid key") as ei:
        _run_encrypt(
            monkeypatch,
            minimal_rv=int(CKR_MECHANISM_INVALID),
            retry_rv=int(CKR_MECHANISM_INVALID),
        )
    assert not isinstance(ei.value, XFailed)


def test_minimal_lie_retry_ok_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-009: retry success proves the flag honest -> pass."""
    _run_encrypt(
        monkeypatch,
        minimal_rv=int(CKR_MECHANISM_INVALID),
        retry_rv=int(CKR_OK),
    )


def test_minimal_lie_unprovisionable_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-009: no registry config -> cannot strengthen -> xfail, never fail."""
    with pytest.raises(pytest.xfail.Exception):
        _run_encrypt(
            monkeypatch,
            minimal_rv=int(CKR_MECHANISM_INVALID),
            config=None,
        )


def test_minimal_lie_retry_other_reject_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-009: inconclusive retry -> xfail retaining both observations."""
    with pytest.raises(pytest.xfail.Exception):
        _run_encrypt(
            monkeypatch,
            minimal_rv=int(CKR_MECHANISM_INVALID),
            retry_rv=int(CKR_FUNCTION_FAILED),
        )


def test_minimal_key_reject_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Non-lie minimal rejection still passes (mech accepted, key irrelevant)."""
    _run_encrypt(monkeypatch, minimal_rv=int(CKR_KEY_HANDLE_INVALID))


def test_missing_function_contradicts_the_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """The mechanism advertises an operation that the function list does not have."""
    with pytest.raises(pytest.xfail.Exception, match="no C_EncryptInit"):
        _run_encrypt(monkeypatch, minimal_rv=None)


class _MessageRaw:
    """The four Init functions answer ``init_rvs`` in turn, and Final takes only the session."""

    def __init__(self, init_name: str, *init_rvs: int) -> None:
        self.final_calls = 0
        answers = iter(init_rvs)
        if init_rvs:
            setattr(self, init_name, lambda _sh, _mech, _key: int(next(answers)))
        setattr(self, init_name.replace("Init", "Final"), self._final)

    def _final(self, _sh: int) -> int:
        self.final_calls += 1
        return int(CKR_OK)


_MESSAGE_CASES = [
    (CKF_MESSAGE_ENCRYPT, "C_MessageEncryptInit", "encrypt"),
    (CKF_MESSAGE_DECRYPT, "C_MessageDecryptInit", "decrypt"),
    (CKF_MESSAGE_SIGN, "C_MessageSignInit", "sign"),
    (CKF_MESSAGE_VERIFY, "C_MessageVerifyInit", "verify"),
]


def _run_message(
    monkeypatch: pytest.MonkeyPatch, case: tuple[int, str, Any], *rvs: int, flags: int | None = None
) -> _MessageRaw:
    flag, init_name, role = case
    raw = _MessageRaw(init_name, *rvs)
    for name in ("generate_key_for_encrypt", "generate_key_for_sign"):
        monkeypatch.setattr(tmf, name, lambda *_a, **_k: (11, None))
    monkeypatch.setattr(tmf, "_message_init_mech_or_skip", lambda _entry: mech_simple(CKM_AES_ECB))
    monkeypatch.setattr(tmf, "destroy_quietly", lambda *_a, **_k: None)
    entry = _entry(SimpleNamespace())
    entry.flags = int(flag) if flags is None else flags
    tmf.TestMechFlagBehavioralConformance().test_message_flag_callable(
        SimpleNamespace(raw=raw, sh=1), entry, int(flag), init_name, role
    )
    return raw


@pytest.mark.parametrize("case", _MESSAGE_CASES, ids=[case[1] for case in _MESSAGE_CASES])
def test_message_flags(monkeypatch: pytest.MonkeyPatch, case: tuple[int, str, Any]) -> None:
    refused, stub = int(CKR_KEY_HANDLE_INVALID), int(CKR_FUNCTION_NOT_SUPPORTED)
    assert _run_message(monkeypatch, case, refused).final_calls == 0
    assert _run_message(monkeypatch, case, int(CKR_OK)).final_calls == 1
    assert _run_message(monkeypatch, case, stub, int(CKR_OK)).final_calls == 1
    with pytest.raises(pytest.skip.Exception, match=f"{case[1]} is missing"):
        _run_message(monkeypatch, case)
    with pytest.raises(pytest.skip.Exception, match="not advertised"):
        _run_message(monkeypatch, case, flags=0)
    with pytest.raises(Failed, match="valid key") as stub_failure:
        _run_message(monkeypatch, case, stub, stub)
    assert not isinstance(stub_failure.value, XFailed)


def test_a_message_init_without_a_key_gets_its_parameter(monkeypatch: pytest.MonkeyPatch) -> None:
    """v3.2, section 6.13.2: "The mechanism parameter is passed to all three of these"."""
    entry = SimpleNamespace(mech_id=CKM_AES_ECB, mech_name="AES_ECB", config=object())
    packed = mech_simple(CKM_AES_ECB)
    monkeypatch.setattr(tmf, "_message_init_mech_or_skip", lambda _entry: packed)
    given = tmf._message_mechanism(entry)  # type: ignore[arg-type]
    assert given is packed

    def no_recipe(_entry: Any) -> Any:
        pytest.skip("no registry config")

    monkeypatch.setattr(tmf, "_message_init_mech_or_skip", no_recipe)
    assert tmf._message_mechanism(entry).byref()._obj.mechanism == CKM_AES_ECB  # type: ignore[arg-type]


@pytest.mark.parametrize("flag", [case[0] for case in tmf._MESSAGE_INITS])
def test_missing_message_functions_are_reported_once(flag: int) -> None:
    functions = tmf._FLAG_FUNCTIONS[int(flag)]
    session: Any = SimpleNamespace(
        raw=SimpleNamespace(missing_function_list_names=lambda: {functions[1]}),
        mechanisms=frozenset({"AES_GCM", "AES_CCM"}),
        has_mechanism_flag=lambda _name, asked: int(asked) == int(flag),
    )
    classification.clear()
    with pytest.raises(pytest.xfail.Exception):
        tmf.TestMechFlagBehavioralConformance().test_functions_of_the_flags_exist(session)
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("not_operational", functions[1])


_LONE_WRAP_FLAGS = [(CKF_WRAP, "C_WrapKey"), (CKF_UNWRAP, "C_UnwrapKey")]


def _run_lone_wrap_flag(
    monkeypatch: pytest.MonkeyPatch, function: str, *rvs: int, flags: int, key_type: Any = CKK_AES
) -> list[int]:
    """Run the test on a module that answers ``rvs`` in turn; return the keys that it got."""
    answers = iter(rvs)
    used: list[int] = []

    def wrap(_sh: int, _mechanism: Any, key: int, *_rest: Any) -> int:
        used.append(key)
        return int(next(answers))

    monkeypatch.setattr(tmf, "gen_symmetric_key", lambda *_a, **_k: 11)
    monkeypatch.setattr(tmf, "_build_target_aes_key", lambda *_a: 12)
    monkeypatch.setattr(tmf, "_make_wrap_mech_param", lambda *_a: None)
    monkeypatch.setattr(tmf, "destroy_quietly", lambda *_a: None)
    entry = _entry(SimpleNamespace(key_type=key_type, input_constraint=None))
    entry.flags = int(flags)
    raw = SimpleNamespace(**({function: wrap} if rvs else {}))
    tmf.TestMechFlagBehavioralConformance().test_lone_wrap_flag_callable(
        SimpleNamespace(raw=raw, sh=1), entry
    )
    return used


@pytest.mark.parametrize(("flag", "function"), _LONE_WRAP_FLAGS)
def test_lone_wrap_flag(monkeypatch: pytest.MonkeyPatch, flag: int, function: str) -> None:
    refused, stub = int(CKR_KEY_HANDLE_INVALID), int(CKR_MECHANISM_INVALID)
    assert _run_lone_wrap_flag(monkeypatch, function, refused, flags=flag) == [0]
    # A wrap asks for the length first.
    retry = _run_lone_wrap_flag(monkeypatch, function, stub, int(CKR_OK), int(CKR_OK), flags=flag)
    assert set(retry) == {0, 11}
    with pytest.raises(Failed, match="with a valid key"):
        _run_lone_wrap_flag(monkeypatch, function, stub, stub, flags=flag)
    with pytest.raises(pytest.xfail.Exception, match="no valid key"):
        _run_lone_wrap_flag(monkeypatch, function, stub, flags=flag, key_type=None)
    with pytest.raises(pytest.xfail.Exception, match=f"no {function}"):
        _run_lone_wrap_flag(monkeypatch, function, flags=flag)


@pytest.mark.parametrize(("flag", "function"), _LONE_WRAP_FLAGS)
def test_a_wrap_without_a_key_must_not_work(
    monkeypatch: pytest.MonkeyPatch, flag: int, function: str
) -> None:
    with pytest.raises(Failed):
        _run_lone_wrap_flag(monkeypatch, function, int(CKR_OK), int(CKR_OK), flags=flag)


def test_a_wrap_round_trip_needs_no_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.skip.Exception, match="wraps and unwraps"):
        _run_lone_wrap_flag(monkeypatch, "C_WrapKey", flags=CKF_WRAP | CKF_UNWRAP)
    with pytest.raises(pytest.skip.Exception, match="not advertised"):
        _run_lone_wrap_flag(monkeypatch, "C_WrapKey", flags=0)
