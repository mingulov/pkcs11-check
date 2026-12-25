"""A module that calls a genuine signature invalid gives a wrong result, whatever else it refuses.

An unsupported hash, salt length, exponent or key size has codes of its own, and those stay
expected failures. The vectors with a wrong signature are judged as before.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _eddsa_public_key as eddsa_keys
from pkcs11_check.testcases import _genuine_data as genuine
from pkcs11_check.testcases import _genuine_step as genuine_step
from pkcs11_check.testcases import test_eddsa_public_key_encoding as eddsa_encoding
from pkcs11_check.testcases._operability import Operability, OperabilityResult
from pkcs11_check.testcases.acvp import test_acvp_rsa as acvp_rsa
from pkcs11_check.testcases.wycheproof import test_wycheproof as wycheproof
from pkcs11_check.testcases.wycheproof import test_wycheproof_ed25519 as ed25519_vectors
from pkcs11_check.testcases.wycheproof import test_wycheproof_mldsa as mldsa_vectors
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa as rsa_vectors
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_pss as pss_vectors
from tests.test_genuine_data import refusal, verdict
from tests.test_vendor_code_sites import gives, refusing, replace

NO_SKIP_OR_XFAIL = True

_WRONG = ("fail", "wrong_result")
_INVALID = int(ck.CKR_SIGNATURE_INVALID)
_LENGTH = int(ck.CKR_SIGNATURE_LEN_RANGE)
#: What a correct module says of a hash, a salt, an exponent or a key that it does not take.
_LIMITS = [
    int(ck.CKR_MECHANISM_INVALID),
    int(ck.CKR_MECHANISM_PARAM_INVALID),
    int(ck.CKR_KEY_TYPE_INCONSISTENT),
]
_RS: Any = SimpleNamespace(
    raw=object(),
    sh=1,
    slot_id=0,
    has_mechanism=lambda _name: True,
    has_mechanism_flag=lambda _mechanism, _flag: True,
)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _never(*_args: Any, **_kwargs: Any) -> Any:
    raise RuntimeError("a genuine signature needs no probe")


# --- The shared rule ------------------------------------------------------------------------


def test_a_verified_signature_leaves_no_record() -> None:
    genuine.require_verified(True, mechanism=ck.CKM_ECDSA)
    assert C.get_records() == []


def test_a_refused_signature_is_a_wrong_result_with_function_and_reason() -> None:
    assert verdict(lambda: genuine.require_verified(False, mechanism=ck.CKM_ECDSA)) == _WRONG
    record = C.get_records()[-1]
    assert (record.kind, record.operation, record.mechanism) == ("crypto", "C_Verify", "CKM_ECDSA")
    assert record.actual_ckr == "CKR_SIGNATURE_INVALID or CKR_SIGNATURE_LEN_RANGE"
    assert (
        record.summary
        == "CKM_ECDSA: C_Verify called the signature from C_Sign of this module invalid"
    )


def test_the_caller_can_name_the_vector() -> None:
    assert (
        verdict(
            lambda: genuine.require_verified(
                False,
                mechanism=ck.CKM_ECDSA,
                label="tc1",
                operation="C_VerifyFinal",
                made_by="RFC 6979",
                source="file.json",
                vector_id="tc1",
            )
        )
        == _WRONG
    )
    record = C.get_records()[-1]
    assert record.summary == "tc1: C_VerifyFinal called the signature from RFC 6979 invalid"
    assert (record.source, record.vector_id) == ("file.json", "tc1")


@pytest.mark.parametrize("code", [_INVALID, _LENGTH])
@pytest.mark.parametrize(
    "function",
    ["C_VerifySignatureInit", "C_VerifySignatureUpdate", "C_VerifySignature", "C_VerifyMessage"],
)
def test_a_step_with_a_genuine_signature(function: str, code: int) -> None:
    step = lambda: genuine_step.step_accepted(  # noqa: E731
        _RS, code, function, int(ck.CKM_ECDSA), "a genuine signature"
    )
    assert verdict(step) == _WRONG
    record = C.get_records()[-1]
    assert (record.operation, record.mechanism) == (function, "CKM_ECDSA")


# --- RSA vectors ----------------------------------------------------------------------------


def _acvp(monkeypatch: pytest.MonkeyPatch, pss: bool, passes: bool, **members: Any) -> Any:
    replace(
        monkeypatch,
        acvp_rsa,
        import_rsa_public_key_negotiated=gives(7),
        destroy_quietly=gives(None),
        **members,
    )
    vector = {
        "mech_name": "SHA1_RSA_PKCS_PSS" if pss else "SHA1_RSA_PKCS",
        "mech_int": ck.CKM_SHA1_RSA_PKCS_PSS if pss else ck.CKM_SHA1_RSA_PKCS,
        "hash_mech": ck.CKM_SHA_1,
        "mgf": int(ck.CKG_MGF1_SHA1),
        "salt_len": 20,
        "expected_pass": passes,
        "n": b"\x01" * 256,
        "e": b"\x03",
        "message": b"m",
        "signature": bytes(256),
        "_source": "file.json",
        "_vector_id": "tc1",
    }
    tests = acvp_rsa.TestRsaSigVer()
    test = tests.test_rsa_pss_verify if pss else tests.test_rsa_pkcs15_verify
    return lambda: test(_RS, "tc1", vector)


@pytest.mark.parametrize("pss", [False, True])
def test_a_genuine_acvp_signature_needs_no_probe(
    monkeypatch: pytest.MonkeyPatch, pss: bool
) -> None:
    call = _acvp(
        monkeypatch,
        pss,
        True,
        verify_single=gives(False),
        pss_combo_operability=_never,
        _pkcs15_sigver_operability=_never,
    )
    assert verdict(call) == _WRONG
    record = C.get_records()[-1]
    assert (record.operation, record.source, record.vector_id) == ("C_Verify", "file.json", "tc1")


@pytest.mark.parametrize("pss", [False, True])
@pytest.mark.parametrize("code", _LIMITS)
def test_an_unsupported_acvp_signature_stays_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, pss: bool, code: int
) -> None:
    call = _acvp(monkeypatch, pss, True, verify_single=refusing(code, "C_VerifyInit"))
    assert verdict(call)[0] == "xfail"


@pytest.mark.parametrize("pss", [False, True])
@pytest.mark.parametrize(
    ("status", "wanted"),
    [(Operability.NOT_OPERATIONAL, "xfail"), (Operability.OPERATIONAL, "pass")],
)
def test_a_wrong_acvp_signature_is_judged_as_before(
    monkeypatch: pytest.MonkeyPatch, pss: bool, status: Operability, wanted: str
) -> None:
    probe = gives(OperabilityResult(status, "stub"))
    call = _acvp(
        monkeypatch,
        pss,
        False,
        verify_single=gives(False),
        pss_combo_operability=probe,
        _pkcs15_sigver_operability=probe,
    )
    assert verdict(call)[0] == wanted


def _pss_vector(monkeypatch: pytest.MonkeyPatch, raw: bool, result: str, verify: Any) -> Any:
    broken = gives(OperabilityResult(Operability.NOT_OPERATIONAL, "stub"))
    replace(
        monkeypatch,
        pss_vectors,
        import_rsa_public_key_negotiated=gives(7),
        destroy_quietly=gives(None),
        get_session_info=gives({}),
        verify_single=verify,
        pss_combo_operability=_never if result == "valid" else broken,
        pss_raw_operability=_never if result == "valid" else broken,
    )
    vector = {
        "msg": "00",
        "sig": "00" * 256,
        "result": result,
        "_sha": "SHA-1",
        "_mechanism": int(ck.CKM_SHA1_RSA_PKCS_PSS),
        "_hash_mech": int(ck.CKM_SHA_1),
        "_mgf": int(ck.CKG_MGF1_SHA1),
        "_sLen": 20,
        "_group": {"publicKey": {"modulus": "C1" * 256, "publicExponent": "010001"}},
    }
    test = pss_vectors.test_rsa_pss_raw if raw else pss_vectors.test_rsa_pss
    return lambda: test(_RS, "tc1", vector)


@pytest.mark.parametrize("raw", [False, True])
@pytest.mark.parametrize(
    ("result", "wanted"), [("valid", "fail"), ("acceptable", "pass"), ("invalid", "xfail")]
)
def test_a_refused_pss_vector(
    monkeypatch: pytest.MonkeyPatch, raw: bool, result: str, wanted: str
) -> None:
    ended, reason = verdict(_pss_vector(monkeypatch, raw, result, gives(False)))
    assert ended == wanted
    assert (reason == "wrong_result") is (wanted == "fail")


@pytest.mark.parametrize("raw", [False, True])
@pytest.mark.parametrize("code", _LIMITS[:2])
def test_an_unsupported_pss_vector(monkeypatch: pytest.MonkeyPatch, raw: bool, code: int) -> None:
    call = _pss_vector(monkeypatch, raw, "valid", refusing(code, "C_VerifyInit"))
    assert verdict(call) == ("xfail", "not_operational")


@pytest.mark.parametrize("module", [wycheproof, ed25519_vectors, mldsa_vectors, rsa_vectors])
@pytest.mark.parametrize(
    ("code", "wanted"), [(_INVALID, "fail"), (_LENGTH, "fail"), (_LIMITS[0], "xfail")]
)
def test_the_error_of_a_valid_vector(module: Any, code: int, wanted: str) -> None:
    call = lambda: module._classify_valid_verify_reject(  # noqa: E731
        refusal(code, "C_Verify"), label="tc1", summary="tc1 rejected"
    )
    ended, reason = verdict(call)
    assert ended == wanted
    assert (reason == "wrong_result") is (wanted == "fail")


# --- The forms of an EdDSA key ---------------------------------------------------------------

_REFUSED = int(ck.CKR_ATTRIBUTE_VALUE_INVALID)


def _forms(monkeypatch: pytest.MonkeyPatch, **answers: Any) -> None:
    """``answers`` has True, False or a code for the raw and for the DER form of the key."""

    def verify(*_args: Any, profile: Any, **_kwargs: Any) -> bool:
        answer = answers[profile.point_encoding]
        if isinstance(answer, bool):
            return answer
        return bool(refusing(answer, "C_CreateObject")())

    replace(monkeypatch, eddsa_keys, _try_verify_with_profile=verify, _PROFILE_CACHE={})


@pytest.mark.parametrize(
    ("raw", "der", "wanted"),
    [
        (True, _REFUSED, ("pass", None)),
        (True, False, ("pass", None)),
        (False, _REFUSED, _WRONG),
        (_REFUSED, False, _WRONG),
        (False, False, _WRONG),
        # The module reads the bare bytes as a DER value, and so another key.
        (False, True, ("xfail", "not_operational")),
        (_REFUSED, True, ("xfail", "not_operational")),
        (_REFUSED, _REFUSED, ("xfail", "not_operational")),
    ],
)
def test_the_forms_of_an_eddsa_key(
    monkeypatch: pytest.MonkeyPatch, raw: Any, der: Any, wanted: tuple[str, str | None]
) -> None:
    _forms(monkeypatch, raw=raw, der=der)
    call = lambda: eddsa_encoding.test_eddsa_public_key_encoding_support(_RS)  # noqa: E731
    assert verdict(call) == wanted


_GIVEN: dict[str, Any] = dict(ec_params=b"", public_key=b"", message=b"", signature=b"")


@pytest.mark.parametrize(
    ("raw", "der", "form"),
    [(False, _REFUSED, "raw"), (_REFUSED, False, "der"), (False, False, "raw")],
)
def test_a_refused_form_does_not_hide_the_verdict_about_another(
    monkeypatch: pytest.MonkeyPatch, raw: Any, der: Any, form: str
) -> None:
    """The vectors then go to C_Verify, and the genuine ones fail."""
    _forms(monkeypatch, raw=raw, der=der)
    assert eddsa_keys.select_eddsa_public_key_encoding(object(), 1, **_GIVEN) == form


def test_a_module_that_refuses_every_form_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    _forms(monkeypatch, raw=_REFUSED, der=_REFUSED)
    with pytest.raises(AssertionError) as refused:
        eddsa_keys.select_eddsa_public_key_encoding(object(), 1, **_GIVEN)
    assert getattr(refused.value, "rv", None) == _REFUSED


# --- No test judges a verification with a plain assert ----------------------------------------


def _asserts_on_a_verification(tree: ast.AST) -> Iterator[int]:
    """The lines of ``assert verify_...(...)`` and of an assert on a name that got its answer."""

    def verifies(node: ast.AST | None) -> bool:
        return isinstance(node, ast.Call) and "verify" in ast.unparse(node.func).lower()

    for function in ast.walk(tree):
        if not isinstance(function, ast.FunctionDef):
            continue
        assigned: list[tuple[int, str, bool]] = [
            (node.lineno, name.id, verifies(node.value))
            for node in ast.walk(function)
            if isinstance(node, ast.Assign)
            for target in node.targets
            for name in ast.walk(target)
            if isinstance(name, ast.Name)
        ]
        for node in ast.walk(function):
            if not isinstance(node, ast.Assert):
                continue
            test = node.test
            if isinstance(test, ast.Compare) and ast.unparse(test.comparators[0]) == "True":
                test = test.left
            if isinstance(test, ast.Name):
                earlier = [
                    each for each in assigned if each[0] < node.lineno and each[1] == test.id
                ]
                if earlier and max(earlier)[2]:
                    yield node.lineno
            elif verifies(test):
                yield node.lineno


def test_the_rule_about_asserts_finds_them() -> None:
    found = """
def test_a():
    assert verify_single(1)
    ok = verify_multipart(1)
    assert ok is True, "text"
    ok, data = verify_recover_single(1)
    assert ok
    ok = other(1)
    assert ok
    assert not verify_single(1)
"""
    assert sorted(_asserts_on_a_verification(ast.parse(found))) == [3, 5, 7]


#: These tests name the module's own refusal in another way until they are changed.
_LATER = frozenset({"test_eddsa.py"})


def test_no_test_judges_a_genuine_signature_with_a_plain_assert() -> None:
    """Such a failure has no reason, no function and no code: use `require_verified`."""
    folder = Path(str(genuine.__file__)).parent
    found = [
        f"{path.relative_to(folder).as_posix()}:{line}"
        for path in sorted(folder.rglob("test_*.py"))
        if path.name not in _LATER
        for line in _asserts_on_a_verification(ast.parse(path.read_text(encoding="utf-8")))
    ]
    assert found == []
