"""The ckr tests judge the code that a module answers, not only that it answered."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterator
from functools import partial
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check import classification
from pkcs11_check.compliance import clear_notes
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKF_TOKEN_INITIALIZED,
    CKM_SHA256,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_CRYPTOKI_ALREADY_INITIALIZED,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_RANDOM_NO_RNG,
)
from pkcs11_check.testcases import test_protocol_edge_cases
from pkcs11_check.testcases._probes import (
    ckr_destructive,
    ckr_fault_inject,
    ckr_general,
    ckr_raw_args_bad,
    ckr_raw_buffer,
    ckr_raw_state,
    ckr_universal,
    protocol_edge_cases,
    session,
)
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.ckr import (
    test_ckr_codes,
    test_ckr_destructive,
    test_ckr_dual,
    test_ckr_general,
    test_ckr_null_params,
    test_ckr_raw_buffer,
    test_ckr_raw_state,
    test_ckr_universal,
    test_ckr_v30_raw,
)
from pkcs11_check.testcases.ckr._subprocess import assert_ckr_subprocess_ok

UNDEFINED = 0x1234
VENDOR = 0x80000001
CONFIG = SimpleNamespace(module="module.so", slot=0, pin=None, interface="auto")


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    clear_notes()
    yield
    classification.clear()
    clear_notes()


def _verdict(test: Callable[[], None]) -> str:
    try:
        test()
    except pytest.skip.Exception:
        return "skip"
    except pytest.xfail.Exception:
        return "xfail"
    except pytest.fail.Exception:
        return "fail"
    return "pass"


def _prints(monkeypatch: pytest.MonkeyPatch, module: Any, stdout: str) -> None:
    result = ProbeResult(0, stdout, "")
    monkeypatch.setattr(module, "run_probe", lambda *_args, **_kwargs: result)


class _Answers:
    """The functions of a module that gives these answers, one after the other."""

    def __init__(self, *answers: int) -> None:
        self.answers = list(answers)
        self.calls: list[str] = []

    def __call__(self, name: str, *_args: Any) -> int:
        self.calls.append(name)
        return self.answers.pop(0) if self.answers else int(CKR_OK)


@pytest.mark.parametrize(
    ("rv", "verdict"),
    [
        (int(CKR_CRYPTOKI_ALREADY_INITIALIZED), "pass"),
        (int(CKR_OK), "xfail"),
        (int(CKR_GENERAL_ERROR), "xfail"),
        (VENDOR, "xfail"),
        (UNDEFINED, "fail"),
    ],
)
def test_second_initialize(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], rv: int, verdict: str
) -> None:
    ckr_general._double_initialize(_Answers(0, rv))
    _prints(monkeypatch, test_ckr_general, capsys.readouterr().out)

    test = test_ckr_general.TestInitializeErrors().test_double_initialize
    assert _verdict(lambda: test(CONFIG)) == verdict


@pytest.mark.parametrize(
    ("answers", "verdict"),
    [
        ((0, int(CKR_CRYPTOKI_ALREADY_INITIALIZED)), "pass"),
        ((0, int(CKR_OK)), "xfail"),
        ((0, int(CKR_GENERAL_ERROR)), "xfail"),
        ((0, VENDOR), "xfail"),
        ((0, UNDEFINED), "fail"),
        ((int(CKR_GENERAL_ERROR),), "xfail"),
        ((UNDEFINED,), "fail"),
    ],
)
def test_second_initialize_of_the_edge_cases(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answers: tuple[int, ...],
    verdict: str,
) -> None:
    module = _Answers(*answers)
    raw = SimpleNamespace(
        C_Initialize=lambda _args: module("C_Initialize"),
        C_Finalize=lambda _reserved: module("C_Finalize"),
    )
    protocol_edge_cases._double_initialize(SimpleNamespace(raw=raw), {})  # type: ignore[arg-type]
    _prints(monkeypatch, test_protocol_edge_cases, capsys.readouterr().out)

    test = test_protocol_edge_cases.TestSpecAmbiguousCalls().test_double_initialize
    assert _verdict(lambda: test(CONFIG)) == verdict
    assert module.calls.count("C_Initialize") == len(answers)


@pytest.mark.parametrize(
    ("rv", "verdict"),
    [
        (int(CKR_CRYPTOKI_NOT_INITIALIZED), "pass"),
        (int(CKR_OK), "xfail"),
        (int(CKR_GENERAL_ERROR), "xfail"),
        (VENDOR, "xfail"),
        (UNDEFINED, "fail"),
    ],
)
def test_finalize_without_initialize(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], rv: int, verdict: str
) -> None:
    ckr_general._finalize_not_initialized(_Answers(0, 0, rv))
    _prints(monkeypatch, test_ckr_general, capsys.readouterr().out)

    test = test_ckr_general.TestInitializeErrors().test_finalize_not_initialized
    assert _verdict(lambda: test(CONFIG)) == verdict


@pytest.mark.parametrize(("rv", "verdict"), [(int(CKR_GENERAL_ERROR), "xfail"), (0x1234, "fail")])
@pytest.mark.parametrize("before", [(), (0,)])
def test_refused_preparation_is_named(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    before: tuple[int, ...],
    rv: int,
    verdict: str,
) -> None:
    """The first C_Initialize or C_Finalize was refused, so the call under test never ran."""
    module = _Answers(*before, rv)
    ckr_general._finalize_not_initialized(module)
    _prints(monkeypatch, test_ckr_general, capsys.readouterr().out)

    test = test_ckr_general.TestInitializeErrors().test_finalize_not_initialized
    assert _verdict(lambda: test(CONFIG)) == verdict
    refused = "C_Finalize" if before else "C_Initialize"
    assert classification.get_records()[-1].operation == refused


@pytest.mark.parametrize(
    ("printed", "verdict"),
    [
        (f"0x{int(CKR_OK):08x}", "pass"),
        ("NO_METHOD", "pass"),
        (f"0x{int(CKR_FUNCTION_NOT_SUPPORTED):08x}", "pass"),
        (f"0x{int(CKR_GENERAL_ERROR):08x}", "xfail"),
        (f"0x{UNDEFINED:08x}", "fail"),
    ],
)
def test_interface_list(monkeypatch: pytest.MonkeyPatch, printed: str, verdict: str) -> None:
    _prints(monkeypatch, test_ckr_general, f"CKR:{printed}\nOK\n")

    test = test_ckr_general.TestInitializeErrors().test_get_interface_list
    assert _verdict(lambda: test(CONFIG)) == verdict


NULL_TESTS = [
    test_ckr_null_params.TestNullParameters().test_get_info_null,
    test_ckr_null_params.TestNullParameters().test_get_slot_list_null_count,
    test_ckr_null_params.TestNullParameters().test_open_session_null_handle,
]


@pytest.mark.parametrize("test", NULL_TESTS)
@pytest.mark.parametrize(
    ("rv", "verdict"),
    [
        (int(CKR_ARGUMENTS_BAD), "pass"),
        (int(CKR_OK), "fail"),
        (int(CKR_GENERAL_ERROR), "xfail"),
        (VENDOR, "xfail"),
        (UNDEFINED, "fail"),
    ],
)
def test_null_argument(
    monkeypatch: pytest.MonkeyPatch,
    test: Callable[[Any], None],
    rv: int,
    verdict: str,
) -> None:
    _prints(monkeypatch, test_ckr_null_params, f"CKR:0x{rv:08x}\n")

    assert _verdict(lambda: test(CONFIG)) == verdict


@pytest.mark.parametrize(
    ("rv", "has_generator", "verdict"),
    [
        (int(CKR_RANDOM_NO_RNG), False, "skip"),
        (int(CKR_RANDOM_NO_RNG), True, "xfail"),
        (int(CKR_OK), True, "fail"),
        (UNDEFINED, False, "fail"),
    ],
)
def test_null_buffer_for_a_generator(
    monkeypatch: pytest.MonkeyPatch, rv: int, has_generator: bool, verdict: str
) -> None:
    _prints(monkeypatch, test_ckr_null_params, f"CKR:0x{rv:08x}\n")
    monkeypatch.setattr(
        "pkcs11_check.testcases._well_formed.token_has_no_generator",
        lambda _where: not has_generator,
    )

    test = test_ckr_null_params.TestNullParameters().test_generate_random_null_buffer
    assert _verdict(lambda: test(CONFIG, object())) == verdict  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("finalize", "rv", "verdict"),
    [
        (0, int(CKR_CRYPTOKI_NOT_INITIALIZED), "pass"),
        (0, int(CKR_OK), "xfail"),
        (0, int(CKR_GENERAL_ERROR), "xfail"),
        (0, UNDEFINED, "fail"),
        (UNDEFINED, int(CKR_CRYPTOKI_NOT_INITIALIZED), "fail"),
    ],
)
def test_slot_list_after_finalize(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    finalize: int,
    rv: int,
    verdict: str,
) -> None:
    raw = SimpleNamespace(C_Finalize=lambda _arg: finalize, C_GetSlotList=lambda *_args: rv)
    ckr_universal._not_initialized(SimpleNamespace(raw=raw), {})  # type: ignore[arg-type]
    _prints(monkeypatch, test_ckr_universal, capsys.readouterr().out)

    test = test_ckr_universal.TestUniversalRealTriggers()
    assert _verdict(lambda: test.test_cryptoki_not_initialized_via_subprocess(CONFIG)) == verdict


@pytest.mark.parametrize(
    ("probe", "printed", "verdict"),
    [
        ("encrypt_then_sign_init", "0x00000000", "pass"),
        ("encrypt_then_sign_init", f"0x{int(CKR_GENERAL_ERROR):08x}", "pass"),
        ("encrypt_then_sign_init", f"0x{VENDOR:08x}", "pass"),
        ("encrypt_then_sign_init", f"0x{UNDEFINED:08x}", "fail"),
        ("double_sign_init", f"0x{UNDEFINED:08x}", "fail"),
    ],
)
def test_undefined_code_of_a_start_beside_another_one(
    monkeypatch: pytest.MonkeyPatch, probe: str, printed: str, verdict: str
) -> None:
    _prints(monkeypatch, test_ckr_raw_state, f"CKR:{printed}\nOK\n")

    test = getattr(test_ckr_raw_state.TestOperationActive(), f"test_{probe}")
    assert _verdict(lambda: test(CONFIG)) == verdict


def test_refused_first_digest_is_reported_with_its_code(monkeypatch: pytest.MonkeyPatch) -> None:
    """The common rule judges this error; a bare assertion would hide the function and code."""
    monkeypatch.setattr(ckr_raw_state, "get_mechanism_list", lambda *_args: [int(CKM_SHA256)])
    raw = SimpleNamespace(C_DigestInit=lambda *_args: int(CKR_MECHANISM_INVALID))

    with pytest.raises(CkrAssertionError) as refused:
        ckr_raw_state._double_digest_init(
            SimpleNamespace(raw=raw, sh=1, slot_id=0),  # type: ignore[arg-type]
            1,
        )

    assert refused.value.rv == CKR_MECHANISM_INVALID
    assert refused.value.wanted_ok


def _one_slot(_present: int, slots: Any, count: Any) -> int:
    count._obj.value = 1
    if slots is not None:
        slots[0] = CK_ULONG(7)
    return int(CKR_OK)


@pytest.mark.parametrize("refused", ["C_GetSlotList", "C_OpenSession", "C_Login"])
@pytest.mark.parametrize(("rv", "verdict"), [(int(CKR_GENERAL_ERROR), "xfail"), (0x1234, "fail")])
def test_refused_preparation_of_a_destructive_test(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    refused: str,
    rv: int,
    verdict: str,
) -> None:
    calls: dict[str, Any] = {
        "C_GetSlotList": _one_slot,
        "C_OpenSession": lambda *_args: 0,
        "C_Login": lambda *_args: 0,
    }
    calls[refused] = lambda *_args: rv
    ckr_destructive._run(
        SimpleNamespace(raw=SimpleNamespace(**calls)),  # type: ignore[arg-type]
        {"probe": "init_pin_short_pin"},
    )
    printed = capsys.readouterr().out
    monkeypatch.setattr(
        test_ckr_destructive, "_run_destructive", lambda *_args, **_kwargs: (0, printed, "")
    )

    test = test_ckr_destructive.TestInitPINErrors().test_init_pin_short_pin
    assert _verdict(lambda: test(CONFIG)) == verdict
    assert classification.get_records()[-1].operation == refused


@pytest.mark.parametrize(
    ("initialized", "rv", "verdict"),
    [
        (True, CKR_OK, "fail"),
        (False, CKR_OK, "skip"),
        (True, CKR_PIN_INCORRECT, "pass"),
        (False, CKR_PIN_INCORRECT, "pass"),
    ],
)
def test_a_new_token_takes_any_so_pin(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    initialized: bool,
    rv: int,
    verdict: str,
) -> None:
    """v3.2, C_InitToken: without an initialization before, the SO PIN is a new one."""

    def token_info(_slot: int, info: Any) -> int:
        info._obj.flags = int(CKF_TOKEN_INITIALIZED) if initialized else 0
        return 0

    raw = SimpleNamespace(
        C_GetSlotList=_one_slot, C_GetTokenInfo=token_info, C_InitToken=lambda *_args: int(rv)
    )
    ctx: Any = SimpleNamespace(raw=raw)
    ckr_destructive._run(ctx, {"probe": "init_token_wrong_so_pin"})
    printed = capsys.readouterr().out
    monkeypatch.setattr(
        test_ckr_destructive, "_run_destructive", lambda *_args, **_kwargs: (0, printed, "")
    )
    test = test_ckr_destructive.TestInitTokenErrors().test_init_token_wrong_so_pin
    assert _verdict(lambda: test(CONFIG)) == verdict


def _start_session(monkeypatch: pytest.MonkeyPatch, refused: str, rv: int) -> None:
    """Run the start of a probe child against a module that refuses one call with ``rv``."""

    def answer(function: str) -> int:
        return rv if function == refused else int(CKR_OK)

    raw = SimpleNamespace(C_Initialize=lambda _args: answer("C_Initialize"))

    def slots(_raw: object) -> list[int]:
        expect_rv(answer("C_GetSlotList"), CKR_OK, operation="C_GetSlotList")
        return [7]

    def open_session(*_args: object) -> int:
        expect_rv(answer("C_OpenSession"), CKR_OK, operation="C_OpenSession")
        return 9

    params = SimpleNamespace(module_path="module.so", slot_id=0, extra={}, interface=None)
    monkeypatch.setattr(session.sys, "argv", ["probe", "params"])
    monkeypatch.setattr(session.ProbeParams, "load", lambda _path: params)
    monkeypatch.setattr(session.RawPKCS11, "from_lib", lambda _path, **_kwargs: raw)
    monkeypatch.setattr(session, "_ProbeTeardown", _Teardown)
    monkeypatch.setattr(session.atexit, "register", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(session, "note_own_probe_spawn", lambda: None)
    monkeypatch.setattr(session, "rv_trace_enabled", lambda: False)
    monkeypatch.setattr(session, "get_slot_ids", slots)
    monkeypatch.setattr(session, "resolve_slot_id", lambda _slots, _index: 7)
    monkeypatch.setattr(session, "open_session", open_session)
    monkeypatch.setattr(
        session,
        "login_user",
        lambda *_args: expect_rv(answer("C_Login"), CKR_OK, operation="C_Login"),
    )
    monkeypatch.setenv("_P11CHECK_PIN", "0000")
    session.probe_main(lambda _ctx, _extra: pytest.fail("the probe must not run"))


class _Teardown:
    def __init__(self, _raw: object) -> None:
        self.initialized = False
        self.sh: int | None = None

    def __call__(self) -> None:
        return None


def _raw_v30(rc: int, out: str, err: str) -> None:
    test_ckr_v30_raw._check_protocol(rc, out, err, "C_SessionCancel", ("no_operation",), (CKR_OK,))


@pytest.mark.parametrize("refused", ["C_Initialize", "C_GetSlotList", "C_OpenSession", "C_Login"])
@pytest.mark.parametrize(
    "parent",
    [
        pytest.param(partial(assert_ckr_subprocess_ok, context="probe"), id="common"),
        pytest.param(
            partial(test_ckr_raw_buffer._check_buffer_probe, context="probe"), id="buffer"
        ),
        pytest.param(_raw_v30, id="phases"),
    ],
)
def test_undefined_code_at_the_start_of_a_probe_is_a_failure(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    parent: Callable[[int, str, str], None],
    refused: str,
) -> None:
    with pytest.raises(CkrAssertionError) as error:
        _start_session(monkeypatch, refused, UNDEFINED)
    out = capsys.readouterr().out

    # Every parent, also one that knows no marker, sees a child that ended with an error.
    assert (
        _verdict(lambda: parent(1, out, f"Traceback\nCkrAssertionError: {error.value}")) == "fail"
    )
    record = classification.get_records()[-1]
    assert (record.reason, record.kind, record.operation) == (
        "self_contradiction",
        "metadata",
        refused,
    )


@pytest.mark.parametrize("refused", ["C_Initialize", "C_GetSlotList", "C_OpenSession", "C_Login"])
@pytest.mark.parametrize("rv", [int(CKR_GENERAL_ERROR), VENDOR])
def test_defined_code_at_the_start_of_a_probe_stays_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], refused: str, rv: int
) -> None:
    _start_session(monkeypatch, refused, rv)
    out = capsys.readouterr().out

    assert _verdict(lambda: assert_ckr_subprocess_ok(0, out, "", context="probe")) == "xfail"


@pytest.mark.parametrize(
    ("module", "probe", "raw"),
    [
        (ckr_raw_args_bad, "encrypt_init", {"C_GenerateKey": None}),
        (ckr_fault_inject, "inject_device_removed_on_encrypt", {"C_GenerateKey": None}),
        (ckr_fault_inject, "inject_device_error_on_sign", {"C_GenerateKeyPair": None}),
        (ckr_fault_inject, "proxy_encrypt_decrypt", {"C_GenerateKey": None}),
    ],
)
@pytest.mark.parametrize(("rv", "verdict"), [(int(CKR_GENERAL_ERROR), "xfail"), (0x1234, "fail")])
def test_refused_key_generation_in_a_probe_is_reported_with_its_code(
    capsys: pytest.CaptureFixture[str],
    module: Any,
    probe: str,
    raw: dict[str, None],
    rv: int,
    verdict: str,
) -> None:
    (function,) = raw
    ctx = SimpleNamespace(raw=SimpleNamespace(**{function: lambda *_args: rv}), sh=1, slot_id=0)
    module._run(ctx, {"probe": probe})
    out = capsys.readouterr().out

    assert _verdict(lambda: assert_ckr_subprocess_ok(0, out, "", context="probe")) == verdict
    assert classification.get_records()[-1].operation == function


def _operation_state(*_args: object) -> int:
    return int(CKR_FUNCTION_NOT_SUPPORTED)


@pytest.mark.parametrize(
    ("test", "raw"),
    [
        (
            test_ckr_raw_buffer.TestListBufferTooSmallGuards.test_get_interface_list_buffer_too_small_preserves_guard,
            {"available_function_names": lambda: frozenset()},
        ),
        (
            test_ckr_raw_buffer.TestListBufferTooSmallGuards.test_get_interface_list_buffer_too_small_preserves_guard,
            {
                "available_function_names": lambda: frozenset({"C_GetInterfaceList"}),
                "C_GetInterfaceList": _operation_state,
            },
        ),
        (
            test_ckr_raw_buffer.TestByteOutputBufferTooSmallGuards.test_get_operation_state_buffer_too_small_preserves_guard,
            {
                "C_DigestInit": lambda *_args: 0,
                "C_DigestUpdate": lambda *_args: 0,
                "C_GetOperationState": _operation_state,
            },
        ),
    ],
)
def test_absent_optional_function_is_a_skip(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    test: Callable[..., None],
    raw: dict[str, Any],
) -> None:
    def run(_config: object, probe: str) -> tuple[int, str, str]:
        ctx = SimpleNamespace(raw=SimpleNamespace(**raw), sh=1, slot_id=0)
        ckr_raw_buffer._run(ctx, {"probe": probe})  # type: ignore[arg-type]
        return 0, capsys.readouterr().out, ""

    monkeypatch.setattr(test_ckr_raw_buffer, "_run_probe", run)

    assert _verdict(lambda: test(None, CONFIG)) == "skip"


@pytest.mark.parametrize(
    "beside", ["BREAK:guard overwritten", "CKR:0x00000150", "OK", "SETUP_REFUSED:C_DigestInit:0x5"]
)
def test_absent_function_does_not_hide_another_answer(beside: str) -> None:
    out = f"SKIP:not_implemented:C_GetOperationState\n{beside}\n"

    assert (
        _verdict(lambda: test_ckr_raw_buffer._check_buffer_probe(0, out, "", context="probe"))
        != "skip"
    )


class _WrongOnce:
    """A module on the host whose one named output has a wrong bit."""

    def __init__(self, wrong: str) -> None:
        self.wrong = wrong
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.name = "AES_ECB"

    def _out(self, name: str, output: bytes) -> bytes:
        return bytes([output[0] ^ 1]) + output[1:] if name == self.wrong else output

    def encrypt(self, _rs: object, _key: int, data: bytes) -> bytes:
        cipher = Cipher(algorithms.AES(bytes(16)), modes.ECB()).encryptor()  # nosec B305
        return self._out(f"encrypt {data[0]}", cipher.update(data))

    def decrypt(self, _rs: object, _key: int, data: bytes) -> bytes:
        return Cipher(algorithms.AES(bytes(16)), modes.ECB()).decryptor().update(data)  # nosec B305

    def digest(self, _raw: object, _sh: int, _mechanism: int, data: bytes) -> bytes:
        return self._out(f"digest {data.decode()}", hashlib.sha256(data).digest())

    def sign(self, _raw: object, _sh: int, _key: int, _mechanism: int, data: bytes) -> bytes:
        return self._out("sign", self.private.sign(data, padding.PKCS1v15(), hashes.SHA256()))


@pytest.mark.parametrize(
    ("test", "wrong", "verdict"),
    [
        ("encrypt_twice_succeeds", "nothing", "pass"),
        ("encrypt_twice_succeeds", "encrypt 0", "fail"),
        ("encrypt_twice_succeeds", "encrypt 17", "fail"),
        ("digest_twice_succeeds", "nothing", "pass"),
        ("digest_twice_succeeds", "digest data1", "fail"),
        ("digest_twice_succeeds", "digest data2", "fail"),
        ("sign_then_encrypt", "nothing", "pass"),
        ("sign_then_encrypt", "sign", "fail"),
        ("sign_then_encrypt", "encrypt 0", "fail"),
    ],
)
def test_output_of_consecutive_operations(
    monkeypatch: pytest.MonkeyPatch, test: str, wrong: str, verdict: str
) -> None:
    module = _WrongOnce(wrong)
    for name, value in {
        "block_cipher_or_skip": lambda _rs: module,
        "gen_aes_key_or_xfail": lambda *_args, **_kwargs: 3,
        "gen_rsa_keypair_or_xfail": lambda *_args, **_kwargs: (4, 5),
        "destroy_quietly": lambda *_args: None,
        "digest_single": module.digest,
        "sign_single": module.sign,
    }.items():
        monkeypatch.setattr(test_ckr_dual, name, value)
    monkeypatch.setattr(
        test_ckr_dual,
        "read_rsa_public_key_or_xfail",
        lambda *_args, **_kwargs: module.private.public_key(),
        raising=False,
    )
    rs = SimpleNamespace(
        raw=None, sh=1, has_mechanism=lambda _name: True, has_mechanism_flag=lambda *_args: True
    )

    wrapper = test_ckr_dual.TestOperationStateWrapper()
    assert _verdict(lambda: getattr(wrapper, f"test_{test}")(rs)) == verdict
    if verdict == "fail":
        assert classification.get_records()[-1].reason == "wrong_result"


def test_ciphertext_of_a_mode_that_cannot_decrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    """The token does not say that the mode can decrypt, so the test does not ask it to."""
    module = _WrongOnce("nothing")
    monkeypatch.setattr(module, "decrypt", lambda *_args: pytest.fail("decrypted"))
    monkeypatch.setattr(test_ckr_dual, "block_cipher_or_skip", lambda _rs: module)
    monkeypatch.setattr(test_ckr_dual, "gen_aes_key_or_xfail", lambda *_args, **_kwargs: 3)
    monkeypatch.setattr(test_ckr_dual, "destroy_quietly", lambda *_args: None)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism_flag=lambda *_args: False)

    test_ckr_dual.TestOperationStateWrapper().test_encrypt_twice_succeeds(rs)


@pytest.mark.parametrize(
    ("rv", "length", "verdict"),
    [
        (int(CKR_ATTRIBUTE_TYPE_INVALID), 0, "pass"),
        (int(CKR_OK), CK_ULONG(CK_UNAVAILABLE_INFORMATION).value, "pass"),
        (int(CKR_OK), 0xFFFFFFFF >> 1, "error"),
        (int(CKR_OK), 0, "error"),
    ],
)
def test_length_of_an_unknown_attribute(
    monkeypatch: pytest.MonkeyPatch, rv: int, length: int, verdict: str
) -> None:
    """The length says "not available" with every bit of a CK_ULONG, however long that is."""

    def read(_session: int, _key: int, attributes: Any, _count: int) -> int:
        attributes[0].ulValueLen = length
        return rv

    monkeypatch.setattr(test_ckr_codes, "gen_aes_key_or_xfail", lambda *_args: 3)
    monkeypatch.setattr(test_ckr_codes, "destroy_quietly", lambda *_args: None)
    rs = SimpleNamespace(raw=SimpleNamespace(C_GetAttributeValue=read), sh=1)

    try:
        answer = _verdict(
            lambda: test_ckr_codes.TestCKRAttributeErrors().test_ckr_attribute_type_invalid(rs)
        )
    except AssertionError:
        answer = "error"
    assert answer == verdict
