"""The probes with a NULL pointer or a bad length: the parent judges the code, not only a crash.

Every test of the two files runs here against a stand-in for the probe process.
"""

from __future__ import annotations

import inspect
import re
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, Skipped, XFailed
from pydantic import SecretStr

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.core import changed_pins
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError, note_works
from pkcs11_check.testcases import _changed_pin, _usable_sizes, _well_formed
from pkcs11_check.testcases._probes import api_boundary as boundary_probe
from pkcs11_check.testcases._probes import ffi_null_pointer as null_probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._probes.session import ProbeContext
from pkcs11_check.testcases.security import _normal_keys as normal_keys
from pkcs11_check.testcases.security import conftest as security_conftest
from pkcs11_check.testcases.security import test_api_boundary as boundary
from pkcs11_check.testcases.security import test_ffi_null_pointer as null_pointer
from pkcs11_check.testcases.security import test_parameter_validation as parameters
from tests._skip_assert import assert_runs, assert_skips, assert_xfails
from tests.test_unnamed_refusals import outcome as outcome_of

#: Tests whose request the standard allows, so that CKR_OK is right.
VALID = {"test_null_output_final", "test_null_mechanism_init", "test_zero_length_data"}
#: NULL is the documented PIN of a token that asks for the PIN itself.
PINS = {
    "test_init_pin_null_with_length",
    "test_set_pin_null_old_pin",
    "test_set_pin_null_new_pin",
    "test_init_token_null_pin",
    "test_login_null_pin_nonzero_length",
}


def _arguments(function: Any) -> list[dict[str, Any]]:
    """The arguments of every parametrized case of a test."""
    cases: list[dict[str, Any]] = [{}]
    for mark in getattr(function, "pytestmark", ()):
        if mark.name != "parametrize":
            continue
        names = [name.strip() for name in mark.args[0].split(",")]
        rows = [getattr(row, "values", (row,)) for row in mark.args[1]]
        cases = [{**case, **dict(zip(names, row, strict=True))} for case in cases for row in rows]
    return cases


def _cases() -> Iterator[Any]:
    for module in (null_pointer, boundary):
        for cls in vars(module).values():
            if not inspect.isclass(cls) or cls.__module__ != module.__name__:
                continue
            for name, function in vars(cls).items():
                if name.startswith("test_"):
                    for number, given in enumerate(_arguments(function)):
                        yield pytest.param(module, cls, name, given, id=f"{name}-{number}")


ALL = list(_cases())
every_test = pytest.mark.parametrize(("module", "cls", "name", "given"), ALL)


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    C.clear()
    _key_sizes(monkeypatch, 0, 0)
    yield
    C.clear()


@pytest.fixture
def outcome(monkeypatch: pytest.MonkeyPatch) -> Any:
    def run(module: ModuleType, cls: Any, name: str, given: dict[str, Any], stdout: str) -> str:
        done = SimpleNamespace(returncode=0, stdout=stdout, stderr="", observation=None)
        monkeypatch.setattr(module, "run_probe", lambda *_a, **_k: done)
        monkeypatch.setattr(_changed_pin, "run_probe", lambda *_a, **_k: done)
        monkeypatch.setattr(changed_pins, "_stopped", None)
        for step in (
            "_preflight_aes_key",
            "_need_so_pin",
            "block_cipher_or_skip",
            "destroy_returned_handles",
            "require_generator",
            "require_mechanism",
            "require_aes_generation",
            "require_rsa_generation",
            "pin_from_config",
        ):
            monkeypatch.setattr(module, step, lambda *_a, **_k: None, raising=False)
        for step in (
            "gen_aes_key_or_xfail",
            "gen_rsa_keypair_or_xfail",
            "gen_nist_keypair_or_xfail",
        ):
            monkeypatch.setattr(module, step, lambda *_a, **_k: (1, 2), raising=False)
        fixtures = {
            "p11_config": SimpleNamespace(
                module="module", slot=0, interface="auto", pin=SecretStr("1234"), so_pin=None
            ),
            "p11_raw_session": SimpleNamespace(
                raw=None, slot_id=0, has_mechanism=lambda _name: True
            ),
            "request": None,
        }
        function = getattr(cls(), name)
        wanted = inspect.signature(function).parameters
        try:
            function(**{k: v for k, v in fixtures.items() if k in wanted}, **given)
        except XFailed:  # before Failed, which is its base class
            return "xfail"
        except (Failed, CkrAssertionError):
            return "fail"
        except Skipped:
            return "skip"
        return "pass"

    return run


def test_both_files_are_covered() -> None:
    assert len(ALL) > 50 and VALID | PINS <= {case.values[2] for case in ALL}


@every_test
def test_an_accepted_bad_argument_fails(
    outcome: Any, module: Any, cls: Any, name: str, given: Any
) -> None:
    assert outcome(module, cls, name, given, "rv=0\n") == ("pass" if name in VALID else "fail")


@every_test
def test_a_refused_bad_argument_passes(
    outcome: Any, module: Any, cls: Any, name: str, given: Any
) -> None:
    refused = f"rv={int(ck.CKR_ARGUMENTS_BAD)}\n"
    wanted = "xfail" if name == "test_null_output_final" else "pass"
    assert outcome(module, cls, name, given, refused) == wanted


@every_test
def test_an_undefined_code_fails(
    outcome: Any, module: Any, cls: Any, name: str, given: Any
) -> None:
    assert outcome(module, cls, name, given, "rv=4660\n") == "fail"


@every_test
def test_an_error_of_the_module_is_no_clean_refusal(
    outcome: Any, module: Any, cls: Any, name: str, given: Any
) -> None:
    for code in (ck.CKR_DEVICE_ERROR, ck.CKR_GENERAL_ERROR):
        got = outcome(module, cls, name, given, f"rv={int(code)}\n")
        assert got == ("fail" if name == "test_null_output_final" else "xfail")


@every_test
def test_a_probe_that_reports_no_code_fails(
    outcome: Any, module: Any, cls: Any, name: str, given: Any
) -> None:
    with pytest.raises(AssertionError, match="did not report rv"):
        outcome(module, cls, name, given, "")


@pytest.mark.parametrize(
    "case", [pytest.param(each, id=each.id) for each in ALL if each.values[2] in PINS]
)
@pytest.mark.parametrize(("path", "wanted"), [(1, "pass"), (0, "fail")])
def test_a_null_pin_is_right_for_a_token_that_asks_for_it(
    outcome: Any, case: Any, path: int, wanted: str
) -> None:
    module, cls, name, given = case.values
    assert outcome(module, cls, name, given, f"rv=0\nprotected_path={path}\n") == wanted


ONE_SHOT = [
    pytest.param(each, id=each.id) for each in ALL if each.values[2] == "test_null_data_oneshot"
]


@pytest.mark.parametrize("case", ONE_SHOT)
@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (ck.CKR_KEY_SIZE_RANGE, "xfail"),
        (0x80000010, "xfail"),
        (ck.CKR_FUNCTION_NOT_SUPPORTED, "skip"),
        (ck.CKR_DEVICE_ERROR, "fail"),
        (0x1234, "fail"),
    ],
)
def test_a_refused_preparation_is_not_taken_for_the_answer(
    outcome: Any, case: Any, code: int, wanted: str
) -> None:
    """The probe prints the code of the refused Init twice, as init_rv and as rv."""
    module, cls, name, given = case.values
    stdout = f"init_rv={int(code)}\nrv={int(code)}\n"
    assert outcome(module, cls, name, given, stdout) == wanted


@pytest.mark.parametrize(
    ("operation", "offered", "used"),
    [
        ("RSA_PKCS", ("RSA_PKCS", "SHA256_RSA_PKCS"), "CKM_SHA256_RSA_PKCS"),
        ("RSA_PKCS", ("RSA_PKCS",), "CKM_RSA_PKCS"),
        ("RSA_PKCS", (), None),
        ("ECDSA", ("ECDSA", "ECDSA_SHA256"), "CKM_ECDSA_SHA256"),
        ("ECDSA", ("ECDSA",), "CKM_ECDSA"),
        ("ECDSA", ("ECDSA_SHA256",), "CKM_ECDSA_SHA256"),
        ("ECDSA", (), None),
    ],
)
def test_an_empty_message_is_signed_with_what_the_token_offers(
    monkeypatch: pytest.MonkeyPatch, operation: str, offered: tuple[str, ...], used: str | None
) -> None:
    asked: list[Any] = []

    def probe(_name: str, given: dict[str, Any], **_kwargs: Any) -> Any:
        asked.append(given.get("mech_name"))
        return SimpleNamespace(returncode=0, stdout="init_rv=0\nrv=0\n", stderr="")

    monkeypatch.setattr(boundary, "run_probe", probe)
    monkeypatch.setattr(boundary, "destroy_returned_handles", lambda *_a: None)
    monkeypatch.setattr(boundary, "pin_from_config", lambda _config: None)
    for step in ("gen_rsa_keypair_or_xfail", "gen_nist_keypair_or_xfail"):
        monkeypatch.setattr(boundary, step, lambda *_a, **_k: (1, 2))
    rs = SimpleNamespace(raw=None, slot_id=0, has_mechanism=lambda name: name in offered)
    (case,) = (
        each.values for each in boundary._ZERO_LENGTH_CASES if each.id == f"sign-{operation}"
    )

    def check() -> None:
        test = boundary.TestZeroLengthData().test_zero_length_data
        test(rs, SimpleNamespace(module="module", slot=0), *case)

    if used is None:
        assert_skips(check)
    else:
        assert_runs(check)
    assert asked == ([] if used is None else [used])


@pytest.mark.parametrize("direction", ["encrypt", "decrypt"])
def test_a_message_init_gets_its_parameter(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], direction: str
) -> None:
    """v3.2, section 6.13.2: "The mechanism parameter is passed to all three of these"."""
    name = f"C_Message{direction.title()}Init"
    calls: list[str] = []

    def start(_session: int, mechanism: Any, _key: int) -> int:
        given = mechanism._obj
        assert given.pParameter and given.ulParameterLen
        calls.append(name)
        return 0

    def message(*_args: Any) -> int:
        calls.append("message")
        return int(ck.CKR_ARGUMENTS_BAD)

    raw = SimpleNamespace(
        available_function_names=lambda: {name},
        **{name: start, f"C_{direction.title()}Message": message},
        **{name.replace("Init", "Final"): lambda _session: 0},
    )
    monkeypatch.setattr(null_probe, "gen_aes_key", lambda *_a: 1)
    monkeypatch.setattr(null_probe, "destroy_quietly", lambda *_a: None)
    part = {"encrypt": "plaintext", "decrypt": "ciphertext"}[direction]
    run = getattr(null_probe, f"_run_{direction}_message_null_{part}")
    run(SimpleNamespace(raw=raw, sh=1), {})
    assert calls == [name, "message"]
    assert f"rv={int(ck.CKR_ARGUMENTS_BAD)}" in capsys.readouterr().out


@pytest.mark.parametrize("probe", ["ffi_null_pointer", "api_boundary"])
def test_the_probes_print_codes_as_numbers(probe: str) -> None:
    """A code of the module prints as its name, and the judge reads a number."""
    source = (Path(security_conftest.__file__).parents[1] / "_probes" / f"{probe}.py").read_text(
        encoding="utf-8"
    )
    printed = re.findall(r'print\(f"\w*rv=\{([^}]*)\}', source)
    assert len(printed) > 20
    assert [value for value in printed if not value.startswith("int(")] == []


def _key_sizes(monkeypatch: pytest.MonkeyPatch, low: int, high: int) -> None:
    """Let C_GetMechanismInfo give this range for every mechanism."""
    info = {"min_key_size": low, "max_key_size": high}
    monkeypatch.setattr(_usable_sizes.recipes, "get_mechanism_info", lambda *_a: info)


def _null_parameter(
    monkeypatch: pytest.MonkeyPatch, function: str, code: int, offered: set[str]
) -> dict[str, Any]:
    """Run the test of a NULL parameter with a length; return what the probe was asked."""
    asked: dict[str, Any] = {}

    def probe(_name: str, params: dict[str, Any], **_k: Any) -> Any:
        asked.update(params)
        return SimpleNamespace(returncode=0, stdout=f"rv={int(code)}\n", stderr="")

    monkeypatch.setattr(boundary, "run_probe", probe)
    monkeypatch.setattr(boundary, "pin_from_config", lambda *_a: None)
    config = SimpleNamespace(module="module", slot=0, interface="auto")
    session = SimpleNamespace(raw=object(), slot_id=0, has_mechanism=lambda name: name in offered)
    test = boundary.TestMechanismParamNullWithLength().test_mechanism_param_null_with_length
    assert_runs(test, session, config, function)
    return asked


_OFFERS_ALL = {"AES_KEY_GEN", "AES_CBC", "RSA_PKCS_KEY_PAIR_GEN", "SHA256_RSA_PKCS_PSS"}
_STARTS = [("C_EncryptInit", "aes"), ("C_DecryptInit", "aes")]
_STARTS += [("C_SignInit", "rsa"), ("C_VerifyInit", "rsa")]


@pytest.mark.parametrize(("function", "key"), _STARTS)
def test_a_null_parameter_is_sent_with_a_good_key(
    monkeypatch: pytest.MonkeyPatch, function: str, key: str
) -> None:
    """With a bad key as well, a module may find the key first and never see the parameter."""
    asked = _null_parameter(monkeypatch, function, ck.CKR_MECHANISM_PARAM_INVALID, _OFFERS_ALL)
    assert asked["key"] == key
    with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
        _null_parameter(monkeypatch, function, ck.CKR_KEY_HANDLE_INVALID, _OFFERS_ALL)


@pytest.mark.parametrize(("function", "_key"), _STARTS)
@pytest.mark.parametrize("name", ["CKR_KEY_HANDLE_INVALID", "CKR_OBJECT_HANDLE_INVALID"])
def test_the_code_for_the_bad_key_handle_is_not_judged_here(
    monkeypatch: pytest.MonkeyPatch, function: str, _key: str, name: str
) -> None:
    """Without a mechanism that takes a parameter there is no key either."""
    asked = _null_parameter(monkeypatch, function, getattr(ck, name), {"AES_KEY_GEN"})
    assert asked["key"] == "none"


@pytest.mark.parametrize(("function", "key"), _STARTS)
def test_the_probe_starts_with_its_own_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], function: str, key: str
) -> None:
    started: list[tuple[str, int, int]] = []
    destroyed: list[int] = []

    class Raw:
        def __getattr__(self, name: str) -> Any:
            def call(_sh: int, mechanism: Any, handle: int) -> int:
                sent = mechanism._obj
                assert (sent.pParameter, sent.ulParameterLen) == (None, 16)
                started.append((name, int(sent.mechanism), handle))
                return ck.CKR_MECHANISM_PARAM_INVALID

            return call

    sizes: list[int] = []
    monkeypatch.setattr(
        boundary_probe, "gen_aes_key", lambda _r, _s, bits, **_k: sizes.append(bits) or 5
    )
    monkeypatch.setattr(
        boundary_probe, "gen_rsa_keypair", lambda _r, _s, bits, **_k: sizes.append(bits) or (6, 7)
    )
    monkeypatch.setattr(boundary_probe, "destroy_quietly", lambda *a: destroyed.append(a[2]))
    context: Any = SimpleNamespace(raw=Raw(), sh=1)
    boundary_probe._run_mechanism_param_null(
        context, {"func_name": function, "key": key, "bits": 192}
    )
    mechanism = ck.CKM_AES_CBC if key == "aes" else ck.CKM_SHA256_RSA_PKCS_PSS
    handle = {"C_SignInit": 7, "C_VerifyInit": 6}.get(function, 5)
    assert started == [(function, int(mechanism), handle)]
    assert destroyed == ([5] if key == "aes" else [6, 7])
    assert sizes == [192]
    assert capsys.readouterr().out == f"rv={int(ck.CKR_MECHANISM_PARAM_INVALID)}\n"


_SIZES = [
    ("TestGenerateRsaExtremeKeySize", "test_generate_rsa_extreme_key_size", "gen_rsa_keypair"),
    ("TestGenerateRsaZeroKeySize", "test_generate_rsa_zero_key_size", "gen_rsa_keypair"),
    ("TestGenerateAesExtremeKeySize", "test_generate_aes_extreme_key_size", "gen_aes_key"),
    ("TestNullTemplateNonzeroCount", "test_null_template_nonzero_count", "gen_aes_key"),
]


@pytest.mark.parametrize(("cls", "name", "generator"), _SIZES)
@pytest.mark.parametrize(
    ("answer", "wanted"),
    [(ck.CKR_OK, "pass"), (ck.CKR_MECHANISM_INVALID, "xfail"), (ck.CKR_GENERAL_ERROR, "fail")],
)
def test_a_refused_size_counts_only_if_a_normal_size_is_taken(
    monkeypatch: pytest.MonkeyPatch, cls: str, name: str, generator: str, answer: int, wanted: str
) -> None:
    sent: list[int] = []

    def generate(_raw: Any, _sh: int, bits: int, **_k: Any) -> Any:
        sent.append(bits)
        if answer != ck.CKR_OK:
            raise CkrAssertionError("refused", int(answer), "C_GenerateKey")
        return (8, 9) if generator == "gen_rsa_keypair" else 8

    monkeypatch.setattr(_well_formed, "_answers", {})
    monkeypatch.setattr(_well_formed, "ever_accepted", set())
    monkeypatch.setattr(normal_keys, generator, generate)
    monkeypatch.setattr(normal_keys, "destroy_returned_handles", lambda *_a: None)
    monkeypatch.setattr(boundary, "pin_from_config", lambda *_a: None)
    stdout = f"rv={int(ck.CKR_MECHANISM_INVALID)}\n"
    done = SimpleNamespace(returncode=0, stdout=stdout, stderr="")
    monkeypatch.setattr(boundary, "run_probe", lambda *_a, **_k: done)
    config = SimpleNamespace(module="module", slot=0, interface="auto")
    session = SimpleNamespace(raw=object(), sh=1, slot_id=0, has_mechanism=lambda _name: True)
    test = getattr(getattr(boundary, cls)(), name)
    case = ("C_GenerateKey",) if cls == "TestNullTemplateNonzeroCount" else ()
    got = "pass"
    try:
        test(session, config, *case)
        test(session, config, *case)  # the control request is sent only once
    except XFailed:
        got = "xfail"
    except CkrAssertionError:
        got = "fail"
    assert (got, len(sent)) == (wanted, 1)


_RANGES = [
    ("rsa", 1024, 4096, 2048),
    ("rsa", 3072, 8192, 3072),
    ("rsa", 4096, 4096, 4096),
    ("rsa", 512, 1024, 1024),
    ("rsa", 384, 512, 3072),  # in bytes
    ("rsa", 0, 0, 2048),
    ("rsa", 6144, 6144, 2048),
    ("aes", 16, 32, 256),  # in bytes, as the standard says
    ("aes", 16, 16, 128),
    ("aes", 24, 24, 192),
    ("aes", 128, 256, 256),  # in bits
    ("aes", 128, 128, 128),
    ("aes", 128, 192, 128),
    ("aes", 0, 0, 256),
]


@pytest.mark.parametrize(("family", "low", "high", "wanted"), _RANGES)
def test_the_normal_size_is_one_that_the_token_offers(
    monkeypatch: pytest.MonkeyPatch, family: str, low: int, high: int, wanted: int
) -> None:
    """A token for other sizes only is right to refuse 2048 or 256 bits."""
    sent: list[int] = []
    _key_sizes(monkeypatch, low, high)
    monkeypatch.setattr(_well_formed, "_answers", {})
    monkeypatch.setattr(_well_formed, "ever_accepted", set())
    monkeypatch.setattr(normal_keys, "destroy_returned_handles", lambda *_a: None)
    monkeypatch.setattr(
        normal_keys, "gen_aes_key", lambda _r, _s, bits, **_k: sent.append(bits) or 8
    )
    monkeypatch.setattr(
        normal_keys, "gen_rsa_keypair", lambda _r, _s, bits, **_k: sent.append(bits) or (8, 9)
    )
    session = SimpleNamespace(raw=object(), sh=1, slot_id=0, has_mechanism=lambda _name: True)
    control = (
        normal_keys.require_rsa_generation
        if family == "rsa"
        else normal_keys.require_aes_generation
    )
    control(session, int(ck.CKR_ATTRIBUTE_VALUE_INVALID))
    assert sent == [wanted]

    # The key for the NULL parameter has the same size.
    function = "C_SignInit" if family == "rsa" else "C_EncryptInit"
    asked = _null_parameter(monkeypatch, function, ck.CKR_MECHANISM_PARAM_INVALID, _OFFERS_ALL)
    assert asked["bits"] == wanted


def test_an_unreadable_range_keeps_the_usual_size(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: Any) -> Any:
        raise CkrAssertionError("refused", int(ck.CKR_DEVICE_ERROR), "C_GetMechanismInfo")

    monkeypatch.setattr(_usable_sizes.recipes, "get_mechanism_info", refuse)
    asked = _null_parameter(monkeypatch, "C_SignInit", ck.CKR_MECHANISM_PARAM_INVALID, _OFFERS_ALL)
    assert asked["bits"] == 2048


@pytest.mark.parametrize(
    ("accepted", "wanted"),
    [
        (None, "skip"),
        ("C_GenerateKeyPair", "skip"),
        ("C_GenerateKey", "xfail"),
    ],
)
def test_a_function_that_worked_is_not_called_unsupported(
    accepted: str | None, wanted: str
) -> None:
    if accepted is not None:
        note_works(accepted)
    stdout = f"rv={int(ck.CKR_FUNCTION_NOT_SUPPORTED)}\n"
    check = assert_xfails if wanted == "xfail" else assert_skips
    said = check(security_conftest.judge_bad_argument, stdout, "C_GenerateKey", context="count")
    assert ("not supported by the module" in str(said)) is (wanted == "skip")


_EXPONENT = int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
_SIZE = int(ck.CKR_KEY_SIZE_RANGE)
_NO_MECHANISM = int(ck.CKR_MECHANISM_INVALID)


@pytest.mark.parametrize("exponent", [2, 3])
@pytest.mark.parametrize(
    ("offered", "refuses", "wanted", "sizes"),
    [
        ((1024, 4096), lambda bits, bad: _EXPONENT if bad else 0, "pass", [2048, 2048]),
        # 3072 bits or more only: the first refusal is about the size.
        (
            (3072, 4096),
            lambda bits, bad: _SIZE if bits < 3072 else _EXPONENT if bad else 0,
            "pass",
            [2048, 3072, 3072],
        ),
        ((3072, 4096), lambda bits, bad: _SIZE if bits < 3072 else 0, None, [2048, 3072]),
        ((1024, 4096), lambda bits, bad: _NO_MECHANISM, "xfail", None),
        ((1024, 4096), lambda bits, bad: _SIZE, "xfail", [2048, 2048]),
    ],
)
def test_a_refused_exponent_counts_only_if_a_usual_one_is_taken(
    monkeypatch: pytest.MonkeyPatch,
    exponent: int,
    offered: tuple[int, int],
    refuses: Any,
    wanted: str | None,
    sizes: list[int] | None,
) -> None:
    got, sent = _weak_exponent(monkeypatch, exponent, offered, refuses)
    # No key exists for e=2, so accepting it is wrong. e=3 is only a weak choice.
    assert got == (wanted or ("fail" if exponent == 2 else "pass"))
    assert sizes is None or sent == sizes


@pytest.mark.parametrize("exponent", [2, 3])
@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (0x1234, "fail"),
        (int(ck.CKR_SESSION_HANDLE_INVALID), None),
        (int(ck.CKR_DEVICE_ERROR), "xfail"),
        (int(ck.CKR_GENERAL_ERROR), "xfail"),
        (int(ck.CKR_FUNCTION_FAILED), None),
        (int(ck.CKR_DEVICE_MEMORY), None),
        (0x80000001, None),
    ],
)
def test_an_answer_that_is_not_about_the_size_is_not_asked_away(
    monkeypatch: pytest.MonkeyPatch, exponent: int, code: int, wanted: str | None
) -> None:
    """The token takes other sizes only, but the first answer says nothing about a size."""

    def refuses(bits: int, bad: bool) -> int:
        return code if bits < 3072 else _EXPONENT if bad else 0

    got, sent = _weak_exponent(monkeypatch, exponent, (3072, 4096), refuses)
    # The same verdict as for a token that has the first size, and no second request.
    usual, _ = _weak_exponent(
        monkeypatch, exponent, (1024, 4096), lambda _bits, bad: code if bad else 0
    )
    assert got == usual
    assert wanted is None or got == wanted
    assert not [bits for bits in sent[1:] if bits == 2048]
    assert code != 0x1234 or sent == [2048]


def test_the_first_answer_about_the_size_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    clear_notes()
    got, _ = _weak_exponent(monkeypatch, 2, (3072, 4096), lambda bits, _bad: _SIZE * (bits < 3072))
    assert got == "fail"
    label = str(C.get_records()[-1].label)
    said = "2048 bits: CKR_KEY_SIZE_RANGE"
    assert "3072 bits" in label and said in label
    assert said in get_notes()[0].description


def _weak_exponent(
    monkeypatch: pytest.MonkeyPatch, exponent: int, offered: tuple[int, int], refuses: Any
) -> tuple[str, list[int]]:
    """Return the verdict and the sizes that were sent."""
    sent: list[int] = []

    def generate(_raw: Any, _sh: int, bits: int, **given: Any) -> tuple[int, int]:
        sent.append(bits)
        bad = ck.CKA_PUBLIC_EXPONENT in given["public_attrs"]
        if rv := refuses(bits, bad):
            raise CkrAssertionError("refused", rv, "C_GenerateKeyPair")
        return 8, 9

    monkeypatch.setattr(_well_formed, "_answers", {})
    monkeypatch.setattr(_well_formed, "ever_accepted", set())
    _key_sizes(monkeypatch, *offered)
    for module in (normal_keys, parameters):
        monkeypatch.setattr(module, "gen_rsa_keypair", generate)
    monkeypatch.setattr(normal_keys, "destroy_returned_handles", lambda *_a: None)
    monkeypatch.setattr(parameters, "destroy_quietly", lambda *_a: None)
    session = SimpleNamespace(raw=object(), sh=1, slot_id=0, has_mechanism=lambda _name: True)

    got = "pass"
    try:
        parameters.TestRsaExponent().test_rsa_weak_public_exponent(session, exponent)
    except XFailed:
        got = "xfail"
    except Failed:
        got = "fail"
    return got, sent


@pytest.mark.parametrize(("session", "wanted"), [(5, "fail"), (2**64 - 1, "skip")])
def test_the_number_of_the_open_session_is_no_invalid_one(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], session: int, wanted: str
) -> None:
    raw = SimpleNamespace(C_GetSessionInfo=lambda *_a: 0)

    def run(_probe: str, extra: dict[str, Any], **_options: Any) -> ProbeResult:
        context = ProbeContext(
            raw=raw,  # type: ignore[arg-type]
            sh=session,
            slot_id=0,
            cleanup=lambda: None,
            module_path="",
        )
        boundary_probe._run_session_handle(context, extra)
        return ProbeResult(0, capsys.readouterr().out, "")

    monkeypatch.setattr(boundary, "run_probe", run)
    test = boundary.TestSessionHandleBoundary().test_session_handle_boundary
    config = SimpleNamespace(module="module", slot=0, pin=None)
    assert outcome_of(lambda: test(config, "C_GetSessionInfo", 2**64 - 1)) == wanted
