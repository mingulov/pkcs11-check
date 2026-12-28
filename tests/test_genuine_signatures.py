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
from pkcs11_check.raw.rv import DID_AS_MUCH, CkrAssertionError
from pkcs11_check.raw.rv import ckr_name as ck_name
from pkcs11_check.testcases import _eddsa_public_key as eddsa_keys
from pkcs11_check.testcases import _genuine_data as genuine
from pkcs11_check.testcases import _genuine_step as genuine_step
from pkcs11_check.testcases import _signature_policy as policy
from pkcs11_check.testcases import test_eddsa_public_key_encoding as eddsa_encoding
from pkcs11_check.testcases._operability import Operability, OperabilityResult
from pkcs11_check.testcases.acvp import test_acvp_rsa as acvp_rsa
from pkcs11_check.testcases.wycheproof import test_wycheproof as generic_vectors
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


# --- The refusal of a genuine signature -------------------------------------------------------

_DEVICE = int(ck.CKR_DEVICE_ERROR)


def _refuse(code: int, function: str = "C_Verify", *, worked: bool = False) -> Any:
    """The module refuses, maybe after it verified as much with the same mechanism.

    The call layer cannot know that a published signature is good.
    """

    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        error = refusal(code, function)
        error.may_be_wrong = True
        error.did_before = DID_AS_MUCH
        error._contradicts = worked
        raise error

    return refuse


def _judged(judge: Any, code: int, function: str = "C_Verify", **how: Any) -> Any:
    def call() -> None:
        try:
            _refuse(code, function, **how)()
        except CkrAssertionError as exc:
            judge(exc, "tc1")

    return verdict(call)


@pytest.mark.parametrize(
    ("code", "function", "worked", "wanted"),
    [
        (_INVALID, "C_Verify", False, _WRONG),
        (_LENGTH, "C_Verify", False, _WRONG),
        (_INVALID, "C_VerifyInit", False, ("fail", "self_contradiction")),
        (_LIMITS[0], "C_VerifyInit", False, ("xfail", "not_operational")),
        (_LIMITS[1], "C_VerifyInit", False, ("xfail", "not_operational")),
        (_LIMITS[0], "C_VerifyInit", True, ("fail", "self_contradiction")),
        (int(ck.CKR_OPERATION_NOT_VALIDATED), "C_Verify", False, ("xfail", "not_operational")),
        (int(ck.CKR_CURVE_NOT_SUPPORTED), "C_Verify", False, ("xfail", "not_operational")),
        (_DEVICE, "C_Verify", False, ("xfail", "not_operational")),
        (_DEVICE, "C_Verify", True, ("fail", "self_contradiction")),
        (0x80000105, "C_Verify", False, ("xfail", "not_operational")),
        (0x1234, "C_Verify", False, ("fail", "self_contradiction")),
    ],
)
def test_a_refused_genuine_signature(
    code: int, function: str, worked: bool, wanted: tuple[str, str]
) -> None:
    assert _judged(policy.judge_refused_genuine, code, function, worked=worked) == wanted


@pytest.mark.parametrize("function", ["C_VerifyInit", "C_VerifyUpdate"])
@pytest.mark.parametrize("genuine_one", [True, False])
@pytest.mark.parametrize("code", [int(ck.CKR_ARGUMENTS_BAD), int(ck.CKR_KEY_SIZE_RANGE)])
def test_a_call_that_gets_no_signature_did_not_refuse_one(
    function: str, genuine_one: bool, code: int
) -> None:
    judge = policy.judge_refused_genuine if genuine_one else policy.signature_rejected_or_xfail
    assert _judged(judge, code, function)[0] == "xfail"
    record = C.get_records()[-1]
    which = "genuine signature" if genuine_one else "signature"
    told = f"{function} refused with {ck_name(code)} before it got the {which}"
    assert told in record.summary
    assert (record.operation, record.actual_ckr) == (function, ck_name(code))


@pytest.mark.parametrize("function", ["C_Verify", "C_VerifySignatureInit"])
def test_a_call_that_gets_the_signature_refused_it(function: str) -> None:
    code = int(ck.CKR_ARGUMENTS_BAD)
    assert _judged(policy.judge_refused_genuine, code, function)[0] == "xfail"
    assert f"{function} refused a genuine signature with" in C.get_records()[-1].summary
    assert _judged(policy.signature_rejected_or_xfail, code, function)[0] == "xfail"
    assert "before it got" not in C.get_records()[-1].summary


def test_a_wrong_signature_does_not_count_against_the_module() -> None:
    assert _judged(policy.signature_rejected_or_xfail, _DEVICE, worked=True)[0] == "xfail"


@pytest.mark.parametrize("genuine_vector", [True, False])
@pytest.mark.parametrize("pss", [True, False])
def test_an_error_after_a_signature_that_worked(
    monkeypatch: pytest.MonkeyPatch, pss: bool, genuine_vector: bool
) -> None:
    call = _acvp(monkeypatch, pss, genuine_vector, verify_single=_refuse(_DEVICE, worked=True))
    assert verdict(call)[0] == ("fail" if genuine_vector else "xfail")
    result = "valid" if genuine_vector else "invalid"
    call = _pss_vector(monkeypatch, pss, result, _refuse(_DEVICE, worked=True))
    assert verdict(call)[0] == ("fail" if genuine_vector else "xfail")


@pytest.mark.parametrize(("result", "wanted"), [("valid", "fail"), ("invalid", "xfail")])
def test_an_error_after_an_hmac_that_worked(
    monkeypatch: pytest.MonkeyPatch, result: str, wanted: str
) -> None:
    replace(
        monkeypatch,
        generic_vectors,
        provision_secret_key=gives(7),
        destroy_quietly=gives(None),
        verify_single=_refuse(_DEVICE, worked=True),
    )
    tests = generic_vectors.TestHMACSHA256Wycheproof()
    vector = {"key": "00" * 32, "msg": "", "tag": "00" * 32, "result": result, "tcId": 1}
    vector["_group"] = {"tagSize": 256}
    assert verdict(lambda: tests.test_hmac_sha256(_RS, None, vector))[0] == wanted


#: Tests that only ever verify a wrong signature, or one over other data.
_ONLY_WRONG_SIGNATURES = frozenset(
    {
        "_assert_invalid_signature_rejected",
        "_dsa_invalid_verify_rejected_or_xfail",
        "_judge_changed_mac",
        "test_rsa_wrong_data_verify_fails",
        "test_tampered_data_fails",
        "test_tampered_data_fails_verify",
        # `claim_refusal_passes` judges the genuine one, see
        # `test_the_length_of_its_own_signature_is_not_wrong`.
        "test_wrong_multipart_signature_is_refused",
    }
)


def test_every_judge_of_wrong_signatures_has_one_for_genuine_ones() -> None:
    """A test with both must not judge a refused genuine signature like a wrong one."""
    folder = Path(genuine.__file__).parent
    found = []
    for path in sorted(folder.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        functions = {
            node.name: {
                call.func.id
                for call in ast.walk(node)
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
            }
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef)
        }
        judges = {name for name, calls in functions.items() if "judge_refused_genuine" in calls}
        found += [
            f"{path.name}:{name}"
            for name, calls in functions.items()
            if "signature_rejected_or_xfail" in calls
            and name not in _ONLY_WRONG_SIGNATURES
            and not calls & (judges | {"judge_refused_genuine"})
        ]
    assert found == []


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


def test_no_test_judges_a_genuine_signature_with_a_plain_assert() -> None:
    """Such a failure has no reason, no function and no code: use `require_verified`."""
    folder = Path(str(genuine.__file__)).parent
    found = [
        f"{path.relative_to(folder).as_posix()}:{line}"
        for path in sorted(folder.rglob("test_*.py"))
        for line in _asserts_on_a_verification(ast.parse(path.read_text(encoding="utf-8")))
    ]
    assert found == []
