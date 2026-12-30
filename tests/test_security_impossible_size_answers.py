"""The answer to an impossible size is judged, not only that the module survived it.

Inputs that no memory can back stay observations (see test_honest_region_contract.py).
"""

from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.core.time_factor import MEMORY_NOTE
from pkcs11_check.raw import types_std as t
from pkcs11_check.testcases._probes import arithmetic_overflow as probe
from pkcs11_check.testcases._probes._progress import Progress
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._subprocess_preamble import (
    SUBPROCESS_TIMEOUT_MARKER,
    SUBPROCESS_TIMEOUT_RC,
)
from pkcs11_check.testcases.security import test_arithmetic_overflow as subject
from tests._skip_assert import assert_runs, assert_xfails
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True

_UNDEFINED = 0x1234
_COUNT = 0x100000000


class _Session:
    raw = SimpleNamespace(available_function_names=lambda: {"C_EncapsulateKey", "C_DecapsulateKey"})
    sh = 1

    def has_mechanism(self, _name: str) -> bool:
        return True

    def has_mechanism_flag(self, _name: str, _flag: int) -> bool:
        return True


_RS = _Session()
_CFG = SimpleNamespace(module="module", slot=0, pin=None)


def _data(function: str) -> Callable[[], None]:
    test = subject.TestDataLengthOverflow().test_data_length_overflow
    return lambda: test(_RS, _CFG, 0x80000000, function, f"{function}Init")


def _template(op: str) -> Callable[[], None]:
    test = subject.TestTemplateCountOverflow().test_template_count_overflow
    return lambda: test(_RS, _CFG, _COUNT, op)


def _object(op: str) -> Callable[[], None]:
    test = (
        subject.TestTemplateCountOverflowValidHandles()
    ).test_template_count_overflow_with_valid_object_handle
    return lambda: test(_CFG, _COUNT, op)


def _kem(op: str) -> Callable[[], None]:
    test = subject.TestKemTemplateCountOverflow().test_kem_output_template_count_overflow
    return lambda: test(_RS, _CFG, _COUNT, op)


def _derive() -> None:
    cls = subject.TestDeriveTemplateCountOverflowValidBase()
    cls.test_derive_key_template_count_overflow_with_valid_base_key(_RS, _CFG, _COUNT)


def _parameter() -> None:
    cls = subject.TestMechanismParamLengthOverflow()
    cls.test_mechanism_param_length_overflow(_RS, _CFG, "AES_CBC", "CKM_AES_CBC", 16)


def _tag_bits(bits: int) -> Callable[[], None]:
    return lambda: subject.TestGcmTagBitsOverflow().test_gcm_tag_bits_overflow(_RS, _CFG, bits)


def _salt() -> None:
    subject.TestPssSaltLengthOverflow().test_pss_salt_length_overflow(_RS, _CFG, 0xFFFFFFFF)


def _key_size(name: str) -> Callable[[], None]:
    test = subject.TestKeyValueLenOverflow().test_key_value_len_overflow
    return lambda: test(_RS, _CFG, f"{name}_KEY_GEN", f"CKM_{name}_KEY_GEN")


def _value_length(op: str) -> Callable[[], None]:
    test = subject.TestAttributeValueLenOverflow().test_attribute_value_len_overflow
    return lambda: test(_CFG, op)


def _key_pair() -> None:
    subject.TestGenerateKeyPairCountOverflow().test_generate_key_pair_count_overflow(
        _RS, _CFG, "pub"
    )


# name -> (test, a right answer, whether CKR_OK is right as well)
_CASES: dict[str, tuple[Callable[[], None], int, bool]] = {
    "encrypt": (_data("C_Encrypt"), t.CKR_BUFFER_TOO_SMALL, False),
    "decrypt": (_data("C_Decrypt"), t.CKR_ENCRYPTED_DATA_LEN_RANGE, False),
    "parameter": (_parameter, t.CKR_MECHANISM_PARAM_INVALID, False),
    "tag_bits": (_tag_bits(0xFFFFFFFF), t.CKR_MECHANISM_PARAM_INVALID, False),
    "salt": (_salt, t.CKR_MECHANISM_PARAM_INVALID, False),
    "create": (_template("C_CreateObject"), t.CKR_TEMPLATE_INCONSISTENT, False),
    "generate": (_template("C_GenerateKey"), t.CKR_HOST_MEMORY, False),
    # An empty value matches no object, which is a search like any other.
    "find": (_template("C_FindObjectsInit"), t.CKR_ATTRIBUTE_VALUE_INVALID, True),
    "set_no_object": (_template("C_SetAttributeValue"), t.CKR_OBJECT_HANDLE_INVALID, False),
    "unwrap": (_template("C_UnwrapKey"), t.CKR_WRAPPED_KEY_INVALID, False),
    # An attribute without a buffer asks for the length.
    "get": (_object("C_GetAttributeValue"), t.CKR_ARGUMENTS_BAD, True),
    "set": (_object("C_SetAttributeValue"), t.CKR_ATTRIBUTE_READ_ONLY, False),
    "copy": (_object("C_CopyObject"), t.CKR_TEMPLATE_INCONSISTENT, False),
    "derive": (_derive, t.CKR_TEMPLATE_INCOMPLETE, False),
    # The test passes no ciphertext buffer, so the call asks for the length.
    "encapsulate": (_kem("C_EncapsulateKey"), t.CKR_TEMPLATE_INCONSISTENT, True),
    "decapsulate": (_kem("C_DecapsulateKey"), t.CKR_TEMPLATE_INCONSISTENT, False),
    "des3_size": (_key_size("DES3"), t.CKR_ATTRIBUTE_TYPE_INVALID, False),
    # The buffer is as long as the call says.
    "value_get": (_value_length("C_GetAttributeValue"), t.CKR_ARGUMENTS_BAD, True),
    "value_set": (_value_length("C_SetAttributeValue"), t.CKR_ATTRIBUTE_VALUE_INVALID, False),
    "value_create": (_value_length("C_CreateObject"), t.CKR_ATTRIBUTE_VALUE_INVALID, False),
    "key_pair": (_key_pair, t.CKR_TEMPLATE_INCONSISTENT, False),
}


def _answer(monkeypatch: pytest.MonkeyPatch, stdout: str) -> None:
    monkeypatch.setattr(subject, "gen_aes_key_or_xfail", lambda *_a, **_k: 1)
    monkeypatch.setattr(subject, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(subject, "destroy_returned_handles", lambda *_a: None)
    monkeypatch.setattr(subject, "run_probe", lambda *_a, **_k: ProbeResult(0, stdout, ""))


@pytest.mark.parametrize("name", _CASES)
def test_right_answer_passes(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    test, right, may_accept = _CASES[name]
    _answer(monkeypatch, f"rv={int(right)}\n")
    assert_runs(test)
    if may_accept:
        _answer(monkeypatch, "rv=0\n")
        assert_runs(test)


@pytest.mark.parametrize("name", [name for name, case in _CASES.items() if not case[2]])
def test_accepted_size_fails(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _answer(monkeypatch, "rv=0\n")
    C.clear()
    # The key type fixes the length of a DES3 key, so nothing got a wrong size there.
    ignored = name == "des3_size"
    with pytest.raises(pytest.fail.Exception, match="ignored" if ignored else "accepted invalid"):
        assert_runs(_CASES[name][0])
    found = C.strongest_record(C.get_records())
    assert found is not None and found.outcome == "fail"
    assert found.severity == ("MEDIUM" if ignored else "CRITICAL")


#: The templates that really have 2**32 attributes. A module may read and copy each of them.
_TRUE_LISTS = ["create", "generate", "find", "set_no_object", "unwrap", "get", "set", "copy"]
_TRUE_LISTS += ["derive", "encapsulate", "decapsulate", "key_pair"]


@pytest.mark.parametrize("name", _CASES)
def test_only_a_true_list_may_take_all_memory(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    ended = (
        "_P11CHECK_PROBE_PROGRESS:C_X had been running for 4 s\n_P11CHECK_PROBE_PHASE:"
        f"large request\n_P11CHECK_PROBE_LIMIT:it was ended after 4 s of 60 s, {MEMORY_NOTE} "
        f"2539 MiB of memory\n{SUBPROCESS_TIMEOUT_MARKER}:4s\n"
    )
    _answer(monkeypatch, "")
    result = ProbeResult(SUBPROCESS_TIMEOUT_RC, "", ended)
    monkeypatch.setattr(subject, "run_probe", lambda *_a, **_k: result)
    assert outcome(_CASES[name][0]) == ("pass" if name in _TRUE_LISTS else "fail")


@pytest.mark.parametrize("name", _CASES)
@pytest.mark.parametrize(
    ("reached", "goes_on"), [(50 << 30, True), (4 << 20, False), (None, False)], ids=str
)
def test_only_a_module_that_still_reads_a_true_list_may_take_its_time(
    name: str, reached: int | None, goes_on: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """2**32 attributes take longer than the time of a probe. A call that hangs reads none."""
    ended = f"_P11CHECK_PROBE_PHASE:large request\n{SUBPROCESS_TIMEOUT_MARKER}:60s\n"
    if reached is not None:
        doing = Progress(seconds=7.0, cpu_seconds=7.0, memory_bytes=0, reached_bytes=reached)
        ended = f"_P11CHECK_PROBE_PROGRESS:C_X had been running for 60 s; {doing}\n{ended}"
    _answer(monkeypatch, "")
    result = ProbeResult(SUBPROCESS_TIMEOUT_RC, "", ended)
    monkeypatch.setattr(subject, "run_probe", lambda *_a, **_k: result)
    assert outcome(_CASES[name][0]) == ("pass" if goes_on and name in _TRUE_LISTS else "fail")


@pytest.mark.parametrize(("told", "wanted"), [(0, "pass"), (2**64 - 1, "fail")])
def test_the_first_attribute_shows_a_count_that_was_cut(
    told: int, wanted: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """2**32 attributes are none for a module that keeps 32 bits of the count."""
    _answer(monkeypatch, f"rv=0\nclass_of_the_object={told}\n")
    assert outcome(_object("C_GetAttributeValue")) == wanted


def test_a_crash_after_the_answer_is_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    """The module may accept the size, and only then use the memory that it did not get."""
    crashed = ProbeResult(-11, "rv=0\n", "")
    monkeypatch.setattr(subject, "run_probe", lambda *_a, **_k: crashed)
    C.clear()
    # "signal 11", or on Windows an exception with its number.
    with pytest.raises(pytest.fail.Exception, match="module crashed with"):
        assert_runs(_key_size("DES3"))


@pytest.mark.parametrize("name", _CASES)
def test_undefined_code_fails(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _answer(monkeypatch, f"rv={_UNDEFINED}\n")
    with pytest.raises(pytest.fail.Exception, match="undefined"):
        assert_runs(_CASES[name][0])


@pytest.mark.parametrize("name", _CASES)
def test_missing_answer_fails(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    _answer(monkeypatch, "")
    with pytest.raises(AssertionError, match="did not report"):
        assert_runs(_CASES[name][0])


def test_unbacked_input_stays_an_observation(monkeypatch: pytest.MonkeyPatch) -> None:
    _answer(monkeypatch, f"HOSTILE_CALLER:C_CreateObject unbacked\nrv={_UNDEFINED}\n")
    assert_runs(_template("C_CreateObject"))


@pytest.mark.parametrize("test", [_key_size("AES"), _tag_bits(0x8000000000000000)])
def test_input_of_another_test_is_judged_only_there(
    test: Callable[[], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    _answer(monkeypatch, "rv=0\n")
    assert_runs(test)


def test_refused_start_is_no_answer_to_the_length(monkeypatch: pytest.MonkeyPatch) -> None:
    _answer(monkeypatch, f"init_rv={int(t.CKR_KEY_SIZE_RANGE)}\n")
    assert_xfails(_data("C_Encrypt"), match="C_EncryptInit refused a valid request")
    _answer(monkeypatch, f"init_rv={int(t.CKR_DEVICE_ERROR)}\n")
    with pytest.raises(AssertionError, match="C_EncryptInit answered a valid request"):
        assert_runs(_data("C_Encrypt"))


class _Raw:
    """A module that starts every operation, or answers the start with ``init_rv``."""

    def __init__(self, init_rv: int = 0) -> None:
        self.calls: list[str] = []
        self.init_rv = init_rv

    def __getattr__(self, name: str) -> Callable[..., int]:
        def call(*_a: Any) -> int:
            self.calls.append(name)
            # As the real dispatcher does: a number that prints its name.
            return self.init_rv if name.endswith("Init") else t.CKR_MECHANISM_PARAM_INVALID

        return call


@pytest.mark.parametrize(
    ("run", "extra", "function"),
    [
        (probe._run_gcm_tag_bits_overflow, {"tag_bits": 0xFFFFFFFF}, "C_Encrypt"),
        (probe._run_pss_salt_length_overflow, {"salt_len": 0xFFFFFFFF}, "C_Sign"),
    ],
)
def test_check_may_come_with_the_data(
    run: Callable[..., None],
    extra: dict[str, Any],
    function: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(probe, "gen_aes_key", lambda *_a, **_k: 3)
    monkeypatch.setattr(probe, "gen_rsa_keypair", lambda *_a, **_k: (3, 4))
    monkeypatch.setattr(probe, "destroy_quietly", lambda *_a: None)
    late = _Raw()
    run(SimpleNamespace(raw=late, sh=1), extra)
    assert late.calls == [f"{function}Init", function]
    assert f"rv={int(t.CKR_MECHANISM_PARAM_INVALID)}" in capsys.readouterr().out.splitlines()
    early = _Raw(t.CKR_ARGUMENTS_BAD)
    run(SimpleNamespace(raw=early, sh=1), extra)
    assert early.calls == [f"{function}Init"]
    assert f"rv={int(t.CKR_ARGUMENTS_BAD)}" in capsys.readouterr().out.splitlines()
