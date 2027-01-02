"""A refusal counts only if the module takes the well-formed form of the request."""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw import rv as raw_rv
from pkcs11_check.raw.recipes import describe_request
from pkcs11_check.raw.rv import Asked, CkrAssertionError, note_accepted
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CKA_VALUE,
    CKF_RNG,
    CKM_AES_CBC,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_RANDOM_NO_RNG,
    CKR_RANDOM_SEED_NOT_SUPPORTED,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import _well_formed as wf
from pkcs11_check.testcases import test_access as access
from pkcs11_check.testcases import test_attribute_fuzz as attribute_fuzz
from pkcs11_check.testcases._probes import ffi_null_pointer as null_probe
from pkcs11_check.testcases._probes.session import ProbeContext
from pkcs11_check.testcases.ckr import test_ckr_random as ckr_random
from pkcs11_check.testcases.ckr import test_ckr_wrap as ckr_wrap
from pkcs11_check.testcases.security import test_ec_missing_params as ec_missing
from pkcs11_check.testcases.security import test_ffi_null_pointer as null_pointer
from pkcs11_check.testcases.security import test_random_length_truncation as truncation

SKIP, XFAIL, FAIL = pytest.skip.Exception, pytest.xfail.Exception, pytest.fail.Exception


class _Module:
    """A module that gives one code for each kind of request and counts the calls."""

    def __init__(self, *, rng: int = CKR_OK, create: int = CKR_OK, flags: int = CKF_RNG) -> None:
        self.rng, self.create, self.flags = int(rng), int(create), int(flags)
        self.calls: list[str] = []

    def C_GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        self.calls.append("C_GetTokenInfo")
        info._obj.flags = self.flags
        return int(CKR_OK)

    def C_GenerateRandom(self, _sh: int, _buf: Any, _length: Any) -> int:  # noqa: N802
        self.calls.append("C_GenerateRandom")
        return self.rng

    def C_SeedRandom(self, _sh: int, _buf: Any, _length: Any) -> int:  # noqa: N802
        self.calls.append("C_SeedRandom")
        return self.rng

    def C_CreateObject(self, _sh: int, _attributes: Any, _count: int, handle: Any) -> int:  # noqa: N802
        self.calls.append("C_CreateObject")
        if self.create == CKR_OK:
            handle._obj.value = 5
        return self.create

    def C_DestroyObject(self, *_args: Any) -> int:  # noqa: N802
        self.calls.append("C_DestroyObject")
        return int(CKR_OK)


def _rs(module: Any, *mechanisms: str) -> Any:
    return SimpleNamespace(
        raw=module, sh=1, slot_id=0, has_mechanism=lambda name: name in mechanisms
    )


# --- import -----------------------------------------------------------------


def test_refusal_counts_after_one_control_import() -> None:
    module = _Module()
    for _ in range(3):
        wf.require_import(_rs(module), CKR_TEMPLATE_INCONSISTENT, wf.AES_KEY, "AES key")
    assert module.calls == ["C_CreateObject", "C_DestroyObject"]


def test_known_import_needs_no_call() -> None:
    raw_rv.ever_accepted.add(("C_CreateObject", describe_request(wf.AES_KEY)))
    module = _Module(create=CKR_TEMPLATE_INCONSISTENT)
    wf.require_import(_rs(module), CKR_TEMPLATE_INCONSISTENT, wf.AES_KEY, "AES key")
    assert module.calls == []


def test_module_that_refuses_every_import_is_an_expected_failure() -> None:
    module = _Module(create=CKR_TEMPLATE_INCONSISTENT)
    for _ in range(3):
        with pytest.raises(XFAIL, match="shows nothing"):
            wf.require_import(_rs(module), CKR_TEMPLATE_INCONSISTENT, wf.AES_KEY, "AES key")
    assert module.calls == ["C_CreateObject"]
    assert {record.reason for record in get_records()} == {"not_operational"}


def test_module_without_create_object_is_a_skip() -> None:
    module = _Module(create=CKR_FUNCTION_NOT_SUPPORTED)
    with pytest.raises(SKIP, match="C_CreateObject is not supported"):
        wf.require_import(_rs(module), CKR_FUNCTION_NOT_SUPPORTED, wf.AES_KEY, "AES key")


@pytest.mark.parametrize("code", [CKR_DEVICE_ERROR, CKR_GENERAL_ERROR, 0x7FFF0001])
def test_broken_control_is_not_excused(code: int) -> None:
    with pytest.raises(CkrAssertionError):
        wf.require_import(_rs(_Module(create=code)), CKR_ARGUMENTS_BAD, wf.AES_KEY, "AES key")


@pytest.mark.parametrize("code", [CKR_OK, CKR_DEVICE_ERROR, 0x7FFF0001])
def test_what_is_no_refusal_gets_no_control(code: int) -> None:
    module = _Module(create=CKR_TEMPLATE_INCONSISTENT, rng=CKR_RANDOM_NO_RNG, flags=0)
    wf.require_import(_rs(module), code, wf.AES_KEY, "AES key")
    wf.require_generator(_rs(module), code)
    wf.require_mechanism(_rs(module), code, "C_EncryptInit", CKM_AES_CBC, lambda: 1 // 0)
    assert module.calls == []


# --- generator --------------------------------------------------------------


def test_generator_control_is_asked_once() -> None:
    module = _Module()
    for _ in range(3):
        wf.require_generator(_rs(module), CKR_ARGUMENTS_BAD)
    assert module.calls == ["C_GenerateRandom"]


def test_known_generator_needs_no_call() -> None:
    note_accepted(Asked("C_GenerateRandom", None))
    module = _Module()
    wf.require_generator(_rs(module), CKR_ARGUMENTS_BAD)
    assert module.calls == []


@pytest.mark.parametrize("function", ["C_GenerateRandom", "C_SeedRandom"])
@pytest.mark.parametrize("bad", [CKR_RANDOM_NO_RNG, CKR_ARGUMENTS_BAD])
def test_token_without_generator_is_a_skip(function: str, bad: int) -> None:
    module = _Module(rng=CKR_RANDOM_NO_RNG, flags=0)
    with pytest.raises(SKIP, match="CKF_RNG is not set"):
        wf.require_generator(_rs(module), bad, function)


def test_advertised_generator_that_refuses_is_an_expected_failure() -> None:
    with pytest.raises(XFAIL, match="shows nothing"):
        wf.require_generator(_rs(_Module(rng=CKR_RANDOM_NO_RNG)), CKR_ARGUMENTS_BAD)


def test_generator_without_seed_is_a_skip() -> None:
    module = _Module(rng=CKR_RANDOM_SEED_NOT_SUPPORTED)
    with pytest.raises(SKIP, match="takes no seed"):
        wf.require_generator(_rs(module), CKR_RANDOM_SEED_NOT_SUPPORTED, "C_SeedRandom")


# --- mechanism --------------------------------------------------------------


def test_mechanism_control() -> None:
    def ask(answer: int, *offered: str) -> None:
        wf.reset_well_formed_cache()
        wf.require_mechanism(
            _rs(None, *offered),
            CKR_MECHANISM_PARAM_INVALID,
            "C_EncryptInit",
            CKM_AES_CBC,
            lambda: int(answer),
        )

    ask(CKR_OK, "AES_CBC")
    with pytest.raises(XFAIL, match="shows nothing"):
        ask(CKR_MECHANISM_INVALID, "AES_CBC")
    with pytest.raises(SKIP, match="CKM_AES_CBC not supported"):
        ask(CKR_OK)
    note_accepted(Asked("C_EncryptInit", int(CKM_AES_CBC)))
    ask(CKR_MECHANISM_INVALID, "AES_CBC")


# --- the tests that use it --------------------------------------------------


@pytest.mark.parametrize(
    "run",
    [
        lambda rs: ckr_random.TestSeedRandomErrors().test_seed_random(rs),
        lambda rs: ckr_random.TestGenerateRandomErrors().test_generate_random_zero(rs),
        lambda rs: ckr_random.TestGenerateRandomErrors().test_generate_random_large(rs),
    ],
    ids=["seed", "zero", "large"],
)
def test_no_generator_answer_depends_on_the_token_flag(run: Any) -> None:
    with pytest.raises(SKIP, match="CKF_RNG is not set"):
        run(_rs(_Module(rng=CKR_RANDOM_NO_RNG, flags=0)))
    wf.reset_well_formed_cache()
    with pytest.raises(XFAIL):
        run(_rs(_Module(rng=CKR_RANDOM_NO_RNG)))


def _oversized(monkeypatch: pytest.MonkeyPatch, stdout: str, module: _Module) -> None:
    result = SimpleNamespace(returncode=0, stdout=stdout, stderr="", observation=None)
    monkeypatch.setattr(truncation, "run_probe", lambda *_a, **_k: result)
    config: Any = SimpleNamespace(module="fake", slot=0, pin=None)
    test = truncation.TestGenerateRandomLengthTruncation()
    test.test_generate_random_oversized_length_rejects_or_honors(config, _rs(module))


def test_oversized_random_request(monkeypatch: pytest.MonkeyPatch) -> None:
    no_generator = f"GENRAND_RV:{int(CKR_RANDOM_NO_RNG):#x}\n"
    absent = _Module(rng=CKR_RANDOM_NO_RNG, flags=0)
    with pytest.raises(SKIP, match="CKF_RNG is not set"):
        _oversized(monkeypatch, no_generator, absent)
    # Accepted bad input fails, whatever the control would say, and without asking it.
    absent.calls.clear()
    with pytest.raises(FAIL):
        _oversized(monkeypatch, "GENRAND_RV:0x0\nUNDERFILL:1\n", absent)
    assert absent.calls == []
    wf.reset_well_formed_cache()
    with pytest.raises(XFAIL):  # the token has a generator, so this is the wrong code
        _oversized(monkeypatch, no_generator, _Module())
    _oversized(monkeypatch, f"GENRAND_RV:{int(CKR_ARGUMENTS_BAD):#x}\n", _Module())


@pytest.mark.parametrize("which", ["seed", "generate"])
def test_null_buffer_probe_reports_a_code_the_test_can_read(
    which: str, capsys: pytest.CaptureFixture[str]
) -> None:
    raw: Any = _Module()
    raw.rng = CKR_RANDOM_NO_RNG  # the real wrapper returns codes that print as names
    context = ProbeContext(raw, 1, 0, lambda: None, "fake")
    getattr(null_probe, f"_run_{which}_random")(context, {})
    assert null_pointer._target_rv(capsys.readouterr().out) == CKR_RANDOM_NO_RNG


def test_ec_key_without_curve(monkeypatch: pytest.MonkeyPatch) -> None:
    def run(code: int, module: _Module) -> None:
        stdout = f"CREATE_RV:{int(code):#x}\n"
        result = SimpleNamespace(returncode=0, stdout=stdout, stderr="", observation=None)
        monkeypatch.setattr(ec_missing, "run_probe", lambda *_a, **_k: result)
        config: Any = SimpleNamespace(module="fake", slot=0, pin=None)
        test = ec_missing.TestEcMissingParams()
        test.test_get_ec_params_on_curveless_private_key_does_not_crash(config, _rs(module))

    # CKR_TEMPLATE_INCONSISTENT for the good key could mean that the token has no such curve.
    refuses_all = _Module(create=CKR_ATTRIBUTE_TYPE_INVALID)
    with pytest.raises(XFAIL, match="shows nothing"):
        run(CKR_TEMPLATE_INCONSISTENT, refuses_all)
    with pytest.raises(FAIL):
        run(CKR_OK, refuses_all)
    wf.reset_well_formed_cache()
    run(CKR_TEMPLATE_INCONSISTENT, _Module())


def test_attribute_fuzz_needs_a_working_import() -> None:
    test = attribute_fuzz.TestMalformedAttributes()
    with pytest.raises(XFAIL, match="shows nothing"):
        test.test_wrong_size_aes_value(_rs(_Module(create=CKR_TEMPLATE_INCONSISTENT)))


class _NoShortKeys(_Module):
    """A module whose policy forbids an AES key of a wrong size and an RSA key of 0 bits."""

    def C_CreateObject(self, _sh: int, attributes: Any, count: int, handle: Any) -> int:  # noqa: N802
        self.calls.append("C_CreateObject")
        template = ctypes.cast(attributes, ctypes.POINTER(CK_ATTRIBUTE))
        sizes = [template[i].ulValueLen for i in range(int(count)) if template[i].type == CKA_VALUE]
        if sizes[0] not in (16, 24, 32):
            return int(CKR_OPERATION_NOT_VALIDATED)
        handle._obj.value = 5
        return int(CKR_OK)

    def C_GenerateKeyPair(self, *_args: Any) -> int:  # noqa: N802
        return int(CKR_OPERATION_NOT_VALIDATED)


@pytest.mark.parametrize(
    "name",
    ["test_empty_value_on_aes_key", "test_wrong_size_aes_value", "test_value_len_zero_on_rsa"],
)
def test_a_policy_may_refuse_a_key_of_a_wrong_size(name: str) -> None:
    rs = _rs(_NoShortKeys(), "RSA_PKCS_KEY_PAIR_GEN")
    getattr(attribute_fuzz.TestMalformedAttributes(), name)(rs)
    assert get_records() == []


def test_a_policy_may_refuse_a_short_wrapping_key() -> None:
    rs = _rs(_NoShortKeys(), "AES_KEY_WRAP")
    with pytest.raises(SKIP, match="undersized AES wrap key"):
        ckr_wrap.TestWrapKeyErrors().test_wrapping_key_size_range(rs, None, False)
    assert get_records() == []


def test_read_only_session_is_checked_without_a_generator(monkeypatch: pytest.MonkeyPatch) -> None:
    searched: list[int] = []
    monkeypatch.setattr(access, "raw_open_session", lambda *_a: 9)
    monkeypatch.setattr(access, "close_session_quietly", lambda *_a: None)
    monkeypatch.setattr(access, "find_objects", lambda _raw, sh, _t: searched.append(sh) or [])
    module = _Module(rng=CKR_RANDOM_NO_RNG, flags=0)
    access.TestSessionTypes().test_ro_session_can_read(_rs(module), SimpleNamespace(pin=None))
    assert searched == [9]
    assert "C_GenerateRandom" not in module.calls


@pytest.mark.parametrize("right_first", [False, True])
def test_the_answer_for_another_request_is_not_the_one_for_the_right_request(
    right_first: bool,
) -> None:
    """`require_mechanism` takes any request with the mechanism, `require_right_request` only one.

    Each has to ask by itself: the module may take the one and refuse the other.
    """
    asked: list[str] = []

    def ask(name: str, answer: int) -> Any:
        return lambda: asked.append(name) or int(answer)

    rs = _rs(_Module(), "AES_CBC")
    rs.has_mechanism_flag = lambda *_: True
    asks = [(wf.require_mechanism, "any"), (wf.require_right_request, "right")]
    for require, name in reversed(asks) if right_first else asks:
        require(rs, int(CKR_ARGUMENTS_BAD), "C_DeriveKey", CKM_AES_CBC, ask(name, int(CKR_OK)))
    assert sorted(asked) == ["any", "right"]
