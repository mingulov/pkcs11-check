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

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _well_formed
from pkcs11_check.testcases._probes import api_boundary as boundary_probe
from pkcs11_check.testcases.security import conftest as security_conftest
from pkcs11_check.testcases.security import test_api_boundary as boundary
from pkcs11_check.testcases.security import test_ffi_null_pointer as null_pointer
from tests._skip_assert import assert_runs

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
def _clean() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


@pytest.fixture
def outcome(monkeypatch: pytest.MonkeyPatch) -> Any:
    def run(module: ModuleType, cls: Any, name: str, given: dict[str, Any], stdout: str) -> str:
        done = SimpleNamespace(returncode=0, stdout=stdout, stderr="", observation=None)
        monkeypatch.setattr(module, "run_probe", lambda *_a, **_k: done)
        for step in (
            "_preflight_aes_key",
            "_need_so_pin",
            "block_cipher_or_skip",
            "destroy_returned_handles",
            "require_generator",
            "require_mechanism",
            "pin_from_config",
        ):
            monkeypatch.setattr(module, step, lambda *_a, **_k: None, raising=False)
        for step in ("gen_aes_key_or_xfail", "gen_rsa_keypair_or_xfail", "gen_ec_keypair_or_xfail"):
            monkeypatch.setattr(module, step, lambda *_a, **_k: (1, 2), raising=False)
        fixtures = {
            "p11_config": SimpleNamespace(module="module", slot=0, interface="auto"),
            "p11_raw_session": SimpleNamespace(has_mechanism=lambda _name: True),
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


@pytest.mark.parametrize("direction", ["encrypt", "decrypt"])
def test_a_message_init_may_need_a_parameter(outcome: Any, direction: str) -> None:
    """The probe gives none, and the standard does not say that this must work."""
    other = {"encrypt": "plaintext", "decrypt": "ciphertext"}[direction]
    code = int(ck.CKR_MECHANISM_PARAM_INVALID)
    got = outcome(
        null_pointer,
        null_pointer.TestNullMessageApi,
        f"test_{direction}_message_null_{other}",
        {},
        f"init_rv={code}\nrv={code}\n",
    )
    assert got == "skip"


@pytest.mark.parametrize("probe", ["ffi_null_pointer", "api_boundary"])
def test_the_probes_print_codes_as_numbers(probe: str) -> None:
    """A code of the module prints as its name, and the judge reads a number."""
    source = (Path(security_conftest.__file__).parents[1] / "_probes" / f"{probe}.py").read_text(
        encoding="utf-8"
    )
    printed = re.findall(r'print\(f"\w*rv=\{([^}]*)\}', source)
    assert len(printed) > 20
    assert [value for value in printed if not value.startswith("int(")] == []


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
    session = SimpleNamespace(has_mechanism=lambda name: name in offered)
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

    monkeypatch.setattr(boundary_probe, "gen_aes_key", lambda *_a, **_k: 5)
    monkeypatch.setattr(boundary_probe, "gen_rsa_keypair", lambda *_a, **_k: (6, 7))
    monkeypatch.setattr(boundary_probe, "destroy_quietly", lambda *a: destroyed.append(a[2]))
    context: Any = SimpleNamespace(raw=Raw(), sh=1)
    boundary_probe._run_mechanism_param_null(context, {"func_name": function, "key": key})
    mechanism = ck.CKM_AES_CBC if key == "aes" else ck.CKM_SHA256_RSA_PKCS_PSS
    handle = {"C_SignInit": 7, "C_VerifyInit": 6}.get(function, 5)
    assert started == [(function, int(mechanism), handle)]
    assert destroyed == ([5] if key == "aes" else [6, 7])
    assert capsys.readouterr().out == f"rv={int(ck.CKR_MECHANISM_PARAM_INVALID)}\n"


_SIZES = [
    ("TestGenerateRsaExtremeKeySize", "test_generate_rsa_extreme_key_size", "gen_rsa_keypair"),
    ("TestGenerateRsaZeroKeySize", "test_generate_rsa_zero_key_size", "gen_rsa_keypair"),
    ("TestGenerateAesExtremeKeySize", "test_generate_aes_extreme_key_size", "gen_aes_key"),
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
    monkeypatch.setattr(boundary, generator, generate, raising=False)
    monkeypatch.setattr(boundary, "destroy_returned_handles", lambda *_a: None)
    monkeypatch.setattr(boundary, "pin_from_config", lambda *_a: None)
    stdout = f"rv={int(ck.CKR_MECHANISM_INVALID)}\n"
    done = SimpleNamespace(returncode=0, stdout=stdout, stderr="")
    monkeypatch.setattr(boundary, "run_probe", lambda *_a, **_k: done)
    config = SimpleNamespace(module="module", slot=0, interface="auto")
    session = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
    test = getattr(getattr(boundary, cls)(), name)
    got = "pass"
    try:
        test(session, config)
        test(session, config)  # the control request is sent only once
    except XFailed:
        got = "xfail"
    except CkrAssertionError:
        got = "fail"
    assert (got, len(sent)) == (wanted, 1)
