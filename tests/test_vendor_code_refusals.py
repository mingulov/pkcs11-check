"""A vendor-defined code in answer to a request that must be refused.

It is no excuse for a wrong result and no proof of one: the module did refuse, but only the
vendor knows why. The test ends as an expected failure that names the code. A code that nobody
defined, and an error of the module, stay failures.
"""

from __future__ import annotations

import ast
import importlib
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _eddsa_public_key as eddsa
from pkcs11_check.testcases import _key_pairs as key_pairs
from pkcs11_check.testcases import _oaep, mechanism_helpers
from pkcs11_check.testcases import _signature_policy as signatures
from pkcs11_check.testcases import conftest as shared
from pkcs11_check.testcases import test_always_authenticate as always_auth
from pkcs11_check.testcases import test_dsa_complete as dsa_complete
from pkcs11_check.testcases import test_eddsa as eddsa_tests
from pkcs11_check.testcases import test_mech_message as mech_message
from pkcs11_check.testcases import test_mech_negative as mech_negative
from pkcs11_check.testcases import test_mech_probe as mech_probe
from pkcs11_check.testcases import test_mech_state as mech_state
from pkcs11_check.testcases import test_misc_kdf as misc_kdf
from pkcs11_check.testcases import test_rsa_oaep as rsa_oaep
from pkcs11_check.testcases import test_secret_key_templates as key_templates
from pkcs11_check.testcases import test_sensitivity as sensitivity
from pkcs11_check.testcases import test_session_state_machine as state_machine
from pkcs11_check.testcases._block_cipher import AES_ECB
from pkcs11_check.testcases._probes import _ffi_length_base as ffi_length
from pkcs11_check.testcases._probes import recover_length
from pkcs11_check.testcases.ckr import test_ckr_decrypt as ckr_decrypt
from pkcs11_check.testcases.ckr import test_ckr_dual as ckr_dual
from pkcs11_check.testcases.ckr import test_ckr_session as ckr_session
from pkcs11_check.testcases.ckr import test_ckr_sign as ckr_sign
from pkcs11_check.testcases.ckr import test_ckr_state as ckr_state
from pkcs11_check.testcases.ckr import test_ckr_universal as ckr_universal
from pkcs11_check.testcases.security import test_api_security as api_security
from pkcs11_check.testcases.security import test_handle_reuse as handle_reuse
from pkcs11_check.testcases.security import test_tookan as tookan
from pkcs11_check.testcases.security.conftest import child_setup_reject_known
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_pss as wycheproof_pss
from tests._vector_module import load_vector_module

NO_SKIP_OR_XFAIL = True
VENDOR = 0x80000010
TEXT = "vendor code 0x80000010, meaning unknown to this framework"
STAYS_A_FAILURE = [0x1234, int(ck.CKR_DEVICE_ERROR)]


@pytest.fixture(autouse=True)
def _fresh() -> Any:
    C.clear()
    yield
    C.clear()


def _error(rv: int, function: str) -> CkrAssertionError:
    return CkrAssertionError(f"{function} returned {rv:#x}", rv, function)


def _outcome(call: Any) -> str:
    try:
        call()
    except pytest.xfail.Exception as exc:
        assert TEXT in str(exc)
        return "xfail"
    except (pytest.fail.Exception, AssertionError):
        return "fail"
    return "pass"


def _raising(judge: Any, rv: int, function: str) -> Any:
    """Call ``judge`` as an ``except`` block does, which may re-raise with a bare ``raise``."""

    def run() -> None:
        try:
            raise _error(rv, function)
        except CkrAssertionError as exc:
            judge(exc)

    return run


def _wrong_signature(exc: CkrAssertionError) -> None:
    signatures.signature_rejected_or_xfail(exc, "a wrong signature")


def _wrong_eddsa_signature(rv: int) -> Any:
    def run() -> None:
        def refuse(*_args: Any, **_kwargs: Any) -> bool:
            raise _error(rv, "C_Verify")

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(eddsa_tests, "verify_single", refuse)
            eddsa_tests._verify_eddsa(SimpleNamespace(raw=None, sh=1), 7, b"other data", b"")

    return run


def test_a_wrong_eddsa_signature() -> None:
    assert _outcome(_wrong_eddsa_signature(VENDOR)) == "xfail"
    assert _outcome(_wrong_eddsa_signature(0x1234)) == "fail"


def _forbidden_change(exc: CkrAssertionError) -> None:
    api_security._return_if_policy_reject(
        exc,
        (ck.CKR_ATTRIBUTE_READ_ONLY,),
        function="C_SetAttributeValue",
        happened=lambda: "",
    )


@pytest.mark.parametrize(
    ("judge", "function"),
    [
        (_wrong_signature, "C_Verify"),
        (_wrong_signature, "C_VerifyInit"),
        (_forbidden_change, "C_SetAttributeValue"),
    ],
)
def test_a_refusal_that_the_shared_helpers_judge(judge: Any, function: str) -> None:
    assert _outcome(_raising(judge, VENDOR, function)) == "xfail"
    assert _outcome(_raising(judge, 0x1234, function)) == "fail"


def test_an_error_of_the_module_is_no_refusal() -> None:
    change = _raising(_forbidden_change, int(ck.CKR_DEVICE_ERROR), "C_SetAttributeValue")
    assert _outcome(change) == "fail"


def _session(rv: int) -> Any:
    calls = ("C_OpenSession", "C_GetSessionInfo", "C_GetOperationState")
    return SimpleNamespace(sh=1, raw=SimpleNamespace(**dict.fromkeys(calls, lambda *_a: rv)))


@pytest.mark.parametrize(
    "test",
    [
        lambda rs: ckr_session.TestOpenSessionErrors().test_invalid_slot_id(rs),
        lambda rs: ckr_universal.TestUniversalRealTriggers().test_session_handle_invalid(rs),
        lambda rs: ckr_state.TestGetOperationStateErrors().test_no_active_operation(rs),
        lambda rs: state_machine._judge_closed_handle(
            "C_GetSessionInfo", rs.raw.C_GetSessionInfo()
        ),
    ],
)
def test_a_state_that_must_be_refused(test: Any) -> None:
    assert _outcome(lambda: test(_session(VENDOR))) == "xfail"
    for rv in STAYS_A_FAILURE:
        assert _outcome(lambda rv=rv: test(_session(rv))) == "fail"


def test_reading_a_destroyed_object(monkeypatch: pytest.MonkeyPatch) -> None:
    def read(rv: int) -> str:
        def refuse(*_args: Any) -> None:
            raise _error(rv, "C_GetAttributeValue")

        monkeypatch.setattr(handle_reuse, "read_attributes", refuse)
        rs = SimpleNamespace(raw=SimpleNamespace(C_GetAttributeValue=lambda *_args: rv), sh=1)
        return _outcome(lambda: handle_reuse._assert_read_destroyed_handle_fails(rs, 7))

    assert read(VENDOR) == "xfail"
    assert [read(rv) for rv in STAYS_A_FAILURE] == ["fail", "fail"]


def test_a_probe_leaves_the_vendor_code_to_its_parent() -> None:
    result = SimpleNamespace(returncode=0, stdout=f"OTHER_RV:C_Encrypt:{VENDOR}\n", stderr="")
    assert (
        _outcome(lambda: ckr_dual._assert_operation_subprocess_ok(result, context="C_Encrypt"))
        == "xfail"
    )
    crash = SimpleNamespace(returncode=-11, stdout=result.stdout, stderr="")
    assert (
        _outcome(lambda: ckr_dual._assert_operation_subprocess_ok(crash, context="C_Encrypt"))
        == "fail"
    )


@pytest.mark.parametrize(
    ("answers", "wanted"),
    [([VENDOR] * 4, "xfail"), ([VENDOR, 0, 0, 0], "pass"), ([0x1234] * 4, "fail")],
)
def test_an_encoding_of_an_eddsa_key(
    monkeypatch: pytest.MonkeyPatch, answers: list[int], wanted: str
) -> None:
    left = list(answers)

    def verify(*_args: Any, **_kwargs: Any) -> bool:
        rv = left.pop(0)
        if rv:
            raise _error(rv, "C_Verify")
        return True

    monkeypatch.setattr(eddsa, "_try_verify_with_profile", verify)
    nothing: dict[str, Any] = dict(ec_params=b"", public_key=b"", message=b"", signature=b"")
    assert _outcome(lambda: eddsa.probe_eddsa_public_key_encodings(None, 1, **nothing)) == wanted


def test_a_step_before_a_probe(capsys: pytest.CaptureFixture[str]) -> None:
    known = (int(ck.CKR_MECHANISM_INVALID),)
    general = (*known, int(ck.CKR_FUNCTION_FAILED))
    refused = _error(VENDOR, "C_EncryptInit")
    assert not child_setup_reject_known(refused, known, "init rejected")
    assert capsys.readouterr().out == ""
    assert child_setup_reject_known(refused, general, "init rejected")
    assert capsys.readouterr().out == f"SETUP_XFAIL:init rejected: {TEXT}\n"
    for rv in STAYS_A_FAILURE:
        assert not child_setup_reject_known(_error(rv, "C_EncryptInit"), known, "init rejected")
    assert capsys.readouterr().out == ""


def _sign_without_login(monkeypatch: pytest.MonkeyPatch, inits: list[int], signs: list[int]) -> Any:
    """A key that asks for a login before each signature; the module answers with these codes."""
    monkeypatch.setattr(always_auth, "_pin_bytes", lambda _config: b"1234")
    monkeypatch.setattr(always_auth, "_try_gen_always_auth_keypair", lambda _rs: (1, 2))
    monkeypatch.setattr(always_auth, "_context_specific_login", lambda *_args: 0)
    monkeypatch.setattr(always_auth, "destroy_quietly", lambda *_args: None)
    left_inits, left_signs = list(inits), list(signs)
    raw = SimpleNamespace(
        C_SignInit=lambda *_args: left_inits.pop(0), C_Sign=lambda *_args: left_signs.pop(0)
    )
    return SimpleNamespace(
        raw=raw, sh=1, has_mechanism=lambda _name: True, has_mechanism_flag=lambda *_a: True
    )


@pytest.mark.parametrize(
    ("rv", "wanted"),
    [
        (VENDOR, "xfail"),
        (int(ck.CKR_USER_NOT_LOGGED_IN), "pass"),
        (int(ck.CKR_OK), "fail"),
        (int(ck.CKR_FUNCTION_FAILED), "fail"),
        (int(ck.CKR_DEVICE_ERROR), "fail"),
        (0x1234, "fail"),
    ],
)
def test_a_signature_without_the_login_that_the_key_asks_for(
    monkeypatch: pytest.MonkeyPatch, rv: int, wanted: str
) -> None:
    tests = always_auth.TestAlwaysAuthenticateEnforcement()
    first = _sign_without_login(monkeypatch, [0], [rv])
    assert (
        _outcome(lambda: tests.test_sign_without_context_specific_login_rejected(first, None))
        == wanted
    )
    second = _sign_without_login(monkeypatch, [0, 0], [0, rv])
    assert _outcome(lambda: tests.test_second_sign_requires_fresh_reauth(second, None)) == wanted


def test_the_refused_start_of_a_second_signature_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    rs = _sign_without_login(monkeypatch, [0, VENDOR], [0])
    tests = always_auth.TestAlwaysAuthenticateEnforcement()
    assert _outcome(lambda: tests.test_second_sign_requires_fresh_reauth(rs, None)) == "xfail"
    assert [record.operation for record in C.get_records()] == ["C_SignInit"]


@pytest.mark.parametrize(("rv", "wanted"), [(VENDOR, "xfail"), (0x1234, "fail")])
def test_the_start_of_an_unknown_mechanism(rv: int, wanted: str) -> None:
    entry = SimpleNamespace(
        config=None, flags=int(ck.CKF_SIGN), mech_id=0x80000001, mech_name="unknown"
    )
    rs = SimpleNamespace(sh=1, raw=SimpleNamespace(C_SignInit=lambda *_args: rv))
    test = mech_probe.TestMechProbeNoRegistry().test_init_does_not_crash
    assert _outcome(lambda: test(rs, entry)) == wanted


def _raises(rv: int, function: str) -> Any:
    def call(*_args: Any, **_kwargs: Any) -> Any:
        raise _error(rv, function)

    return call


@pytest.mark.parametrize(("rv", "wanted"), [(VENDOR, "xfail"), (0x1234, "fail")])
def test_the_decrypt_of_a_wrapped_key_that_must_not_leave(
    monkeypatch: pytest.MonkeyPatch, rv: int, wanted: str
) -> None:
    monkeypatch.setattr(tookan, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(tookan, "read_attributes", lambda *_a: {ck.CKA_EXTRACTABLE: False})
    monkeypatch.setattr(tookan, "encrypt_single", lambda *_a, **_k: b"c" * 32)
    monkeypatch.setattr(tookan, "wrap_key", lambda *_a, **_k: b"w" * 32)
    monkeypatch.setattr(tookan, "decrypt_single", _raises(rv, "C_Decrypt"))
    monkeypatch.setattr(tookan, "destroy_quietly", lambda *_a: None)
    session = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    oracle = tookan.TestWrapExtraction().test_cbc_wrap_then_decrypt_extraction_oracle

    assert _outcome(lambda: oracle(session)) == wanted


@pytest.mark.parametrize("valid", [False, True])
@pytest.mark.parametrize(("rv", "wanted"), [(VENDOR, "xfail"), (0x1234, "fail")])
def test_the_decrypt_of_a_gcm_siv_vector(
    monkeypatch: pytest.MonkeyPatch, rv: int, wanted: str, valid: bool
) -> None:
    acvp_gcm = load_vector_module("acvp.aes.test_gcm")
    monkeypatch.setattr(acvp_gcm, "_import_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(acvp_gcm, "decrypt_single", _raises(rv, "C_Decrypt"))
    monkeypatch.setattr(acvp_gcm, "destroy_quietly", lambda *_a: None)
    session = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    vec = {"key": b"k" * 16, "iv": b"n" * 12, "aad": b"", "ct": b"c" * 16, "tag": b"t" * 16}
    vec |= {"pt_expected": b"p" * 16, "test_passed": valid}  # type: ignore[dict-item]

    call = acvp_gcm.test_acvp_aes_gcm_siv_decrypt
    assert _outcome(lambda: call(session, "tc1", vec)) == wanted


@pytest.mark.parametrize(
    ("rv", "wanted"),
    [(VENDOR, "xfail"), (0x1234, "fail"), (int(ck.CKR_FUNCTION_FAILED), "fail"), (0, "pass")],
)
def test_a_call_that_must_be_refused(rv: int, wanted: str) -> None:
    def call() -> None:
        with signatures.vendor_code_xfails("a changed MAC", mechanism="CKM_AES_MAC"):
            if rv:
                raise _error(rv, "C_VerifyFinal")

    assert _outcome(call) == wanted
    if wanted == "xfail":
        [record] = C.get_records()
        assert (record.operation, record.mechanism) == ("C_VerifyFinal", "CKM_AES_MAC")


_JUDGES = {"signature_rejected_or_xfail", "reject_or_classify", "classify_rv_validity_or_none"}
#: Helpers of a test file that judge the code themselves.
_JUDGED_INSIDE = {"_verify_eddsa", "_dsa_invalid_verify_rejected_or_xfail"}


def _names(node: ast.AST) -> set[str]:
    return {_called(n) for n in ast.walk(node) if isinstance(n, ast.Call)}


def _called(call: ast.AST) -> str:
    """The name of the called function, also as a member of its module."""
    func = getattr(call, "func", None)
    return getattr(func, "id", getattr(func, "attr", ""))


def _unjudged_signature_checks(source: str) -> list[int]:
    """The lines of the verify calls behind `require_rejected` that leave a vendor code alone."""
    tree = ast.parse(source)
    parent = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}

    def judged(node: ast.AST) -> bool:
        while node in parent:
            node, inner = parent[node], node
            if isinstance(node, ast.With) and inner in node.body:
                if any("vendor_code_xfails" in _names(item) for item in node.items):
                    return True
            if isinstance(node, ast.Try) and inner in node.body:
                if any(_names(handler) & _JUDGES for handler in node.handlers):
                    return True
        return False

    found = []
    for function in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
        for check in [n for n in ast.walk(function) if isinstance(n, ast.Call)]:
            if _called(check) != "require_rejected" or not check.args:
                continue
            value: ast.AST = check.args[0]
            if isinstance(value, ast.UnaryOp):
                value = value.operand
            if _called(value) == "bool" and isinstance(value, ast.Call):
                value = value.args[0]
            if isinstance(value, ast.Name):
                before = [
                    n
                    for n in ast.walk(function)
                    if isinstance(n, ast.Assign | ast.AnnAssign | ast.NamedExpr)
                    and n.lineno < check.lineno
                    and ast.unparse(n.targets[0] if isinstance(n, ast.Assign) else n.target)
                    == ast.unparse(value)
                ]
                value = (max(before, key=lambda n: n.lineno).value if before else None) or value
            name = _called(value)
            if "verify" in name and name not in _JUDGED_INSIDE and not judged(value):
                found.append(value.lineno)  # type: ignore[attr-defined]
    return found


def test_every_check_of_a_wrong_signature_judges_a_vendor_code() -> None:
    root = Path(signatures.__file__).parent
    found = {
        str(path.relative_to(root)): lines
        for path in sorted(root.rglob("*.py"))
        if "require_rejected(" in (source := path.read_text(encoding="utf-8"))
        and (lines := _unjudged_signature_checks(source))
    }
    assert not found, "wrap the call in `with vendor_code_xfails(...)`"


def test_the_search_sees_a_check_without_a_judge() -> None:
    bare = "def test():\n    ok = verify_single(1)\n    require_rejected(ok, what='')\n"
    direct = "def test():\n    require_rejected(verify_single(1), what='')\n"
    member = "def test():\n    require_rejected(not recipes.verify_single(1), what='')\n"
    judged = (
        "def test():\n    with vendor_code_xfails(''):\n        ok = verify_single(1)\n"
        "    require_rejected(ok, what='')\n"
    )
    second = judged.replace("with ", "with open('') as f, ")
    typed = bare.replace("ok =", "ok: bool =")
    named = bare.replace("ok = verify_single(1)", "(ok := verify_single(1))")
    cast = "def test():\n    require_rejected(bool(verify_single(1)), what='')\n"
    texts = (bare, direct, member, typed, named, cast, judged, second)
    assert [_unjudged_signature_checks(text) for text in texts] == [[2]] * 6 + [[], []]


_FAILED = int(ck.CKR_FUNCTION_FAILED)


@pytest.mark.parametrize(
    ("rv", "listed", "known"),
    [
        (_FAILED, (ck.CKR_DATA_INVALID, ck.CKR_FUNCTION_FAILED), True),
        (VENDOR, (ck.CKR_DATA_INVALID, ck.CKR_FUNCTION_FAILED), True),
        (VENDOR, frozenset({_FAILED}), True),
        (VENDOR, (ck.CKR_DATA_INVALID, ck.CKR_MECHANISM_INVALID), False),
        (VENDOR, (), False),
        (0x1234, (ck.CKR_FUNCTION_FAILED,), False),
        (0, (ck.CKR_FUNCTION_FAILED,), False),
    ],
)
def test_a_vendor_code_counts_where_a_general_refusal_does(
    rv: int, listed: Any, known: bool
) -> None:
    assert shared.lists_refusal(rv, listed) is known
    exc = _error(rv, "C_Encrypt")
    assert shared.is_known_refusal(exc, listed) is known
    assert not shared.is_known_refusal(AssertionError("no code"), listed)

    def positive_operation() -> None:
        try:
            raise exc
        except CkrAssertionError as caught:
            shared.xfail_if_known_ckr(caught, listed, "encrypt is not operational")

    if rv == _FAILED:
        with pytest.raises(pytest.xfail.Exception, match="CKR_FUNCTION_FAILED"):
            positive_operation()
    else:
        assert _outcome(positive_operation) == ("xfail" if known else "fail")


@pytest.mark.parametrize(("rv", "ends"), [(_FAILED, True), (VENDOR, True), (0x1234, False)])
def test_a_refused_step_of_a_probe_program(
    capsys: pytest.CaptureFixture[str], rv: int, ends: bool
) -> None:
    exc = _error(rv, "C_GenerateKeyPair")
    with pytest.raises(ffi_length._SetupRejected if ends else CkrAssertionError):
        ffi_length._setup_reject_or_raise(exc, (ck.CKR_FUNCTION_FAILED,), "key pair")
    if ends:
        with pytest.raises(recover_length._SetupXfailError):
            recover_length._setup_xfail_if_known(rv, "key pair")
    else:
        recover_length._setup_xfail_if_known(rv, "key pair")
    lines = capsys.readouterr().out.splitlines()
    name = TEXT if rv == VENDOR else "CKR_FUNCTION_FAILED"
    assert lines == ([f"SETUP_XFAIL:key pair: {name}"] * 2 if ends else [])


def test_an_exact_list_stays_exact() -> None:
    assert not shared.is_known_error(_error(VENDOR, "C_Encrypt"), (_FAILED,))


def _checked_list(node: ast.AST) -> tuple[ast.expr, bool] | None:
    """The list and the sense of a check like `is_known_error(exc, LIST)` or `rv not in LIST`."""
    if isinstance(node, ast.Call) and _called(node) == "is_known_error":
        return [*node.args, *(word.value for word in node.keywords)][1], True
    if isinstance(node, ast.Compare) and isinstance(node.ops[0], ast.In | ast.NotIn):
        if ast.unparse(node.left).rstrip(")").endswith("rv"):
            return node.comparators[0], isinstance(node.ops[0], ast.In)
    return None


#: The reasons of an expected failure.
_EXPECTED = {"not_operational", "nonspec_reject", "honest_deviation"}


def _expects_a_failure(statements: list[ast.stmt]) -> bool:
    calls = [n for part in statements for n in ast.walk(part) if isinstance(n, ast.Call)]
    return any(
        "xfail" in _called(call)
        or any(
            isinstance(given, ast.Constant) and given.value in _EXPECTED
            for given in (*call.args, *(word.value for word in call.keywords))
        )
        or any("SETUP_XFAIL" in ast.unparse(a) for a in call.args)
        for call in calls
    )


_VENDOR_JUDGES = _JUDGES | {"classify_negative_rv", "is_vendor_defined_ckr", "_record_rv_validity"}


def _same(assignment: ast.Assign, listed: ast.expr) -> bool:
    return ast.unparse(assignment.targets[0]) == ast.unparse(listed)


def _exact_checks(source: str) -> list[tuple[int, ast.expr]]:
    """The checks whose match is an expected failure, but which leave a vendor code out."""
    tree = ast.parse(source)
    parent = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    found = []
    for node in ast.walk(tree):
        if (check := _checked_list(node)) is None:
            continue
        listed, matches = check
        inner, branch = node, parent[node]
        while isinstance(branch, ast.BoolOp | ast.UnaryOp):
            matches ^= isinstance(branch, ast.UnaryOp) and isinstance(branch.op, ast.Not)
            inner, branch = branch, parent[branch]
        if not isinstance(branch, ast.If) or inner is not branch.test:
            continue
        block = next(
            value
            for _name, value in ast.iter_fields(parent[branch])
            if isinstance(value, list) and branch in value
        )
        rest = branch.orelse + block[block.index(branch) + 1 :]
        scope: ast.AST = branch
        while not isinstance(scope, ast.ExceptHandler | ast.FunctionDef | ast.Module):
            scope = parent[scope]
        listed_way, other_way = (branch.body, rest) if matches else (rest, branch.body)
        direct = [
            each
            for each in other_way[:1]
            if isinstance(each, ast.Expr | ast.Return) and "xfail_if" not in ast.unparse(each)
        ]
        if (
            _expects_a_failure(listed_way)
            and not _expects_a_failure(direct)  # there a vendor code is named as well
            and not _names(scope) & _VENDOR_JUDGES
        ):
            while not isinstance(scope, ast.FunctionDef | ast.Module):
                scope = parent[scope]
            here = [
                n.value for n in ast.walk(scope) if isinstance(n, ast.Assign) and _same(n, listed)
            ]
            found.append((node.lineno, here[0] if here else listed))  # type: ignore[attr-defined]
    return found


def _module_of_the_suite(name: str) -> ModuleType:
    """A skip in here would end the whole search, and nobody would notice."""
    try:
        return importlib.import_module(f"pkcs11_check.testcases.{name}")
    except pytest.skip.Exception:
        return load_vector_module(name)


def test_a_vendor_code_is_expected_wherever_a_general_refusal_is() -> None:
    root = Path(signatures.__file__).parent
    found = []
    for path in sorted(root.rglob("*.py")):
        name = path.relative_to(root).with_suffix("")
        if name.parts[0] == "characterization":
            continue
        for line, listed in _exact_checks(path.read_text(encoding="utf-8")):
            module = _module_of_the_suite(".".join(name.parts))
            try:
                codes = eval(ast.unparse(listed), dict(vars(module)))  # noqa: S307 - own source
            except NameError:
                codes = None  # a parameter, or a list that is built from one
            if codes is None or _FAILED in codes:
                found.append(f"{name.as_posix()}.py:{line} {ast.unparse(listed)[:60]}")
    assert not found, "ask is_known_refusal(exc, LIST) or lists_refusal(rv, LIST) instead"


@pytest.mark.parametrize(
    ("body", "lines"),
    [
        ("if is_known_error(exc, L):\n        classify('not_operational')\n    raise", [2]),
        ("if not is_known_error(exc, L):\n        raise\n    xfail_as('x')", [2]),
        ("if ready and int(rv) in L:\n        xfail_as('x')", [2]),
        ("if is_known_error(exc, L):\n        classify('nonspec_reject')\n    raise", [2]),
        ("if is_known_error(exc, L):\n        C.record_as('honest_deviation')\n    raise", [2]),
        ("if is_known_error(exc, L):\n        classify(reason='not_operational')", [2]),
        ("if conftest.is_known_error(exc, L):\n        xfail_as('x')\n    raise", [2]),
        ("if is_known_error(exc, known_ckrs=L):\n        xfail_as('x')\n    raise", [2]),
        ("if rv in L:\n        xfail_as('x')\n    return record_as('nonspec_reject')", []),
        ("if rv in L:\n        xfail_as('x')\n    check()\n    xfail_as('y')", [2]),
        ("if rv in L:\n        xfail_as('x')\n    if rv in M:\n        xfail_as('y')", [2, 4]),
        ("if is_known_refusal(exc, L):\n        classify('not_operational')", []),
        ("if is_known_error(exc, L):\n        return\n    raise", []),
        ("classify_rv_validity_or_none(rv)\n    if rv in L:\n        xfail_as('x')", []),
    ],
)
def test_the_search_sees_an_exact_check(body: str, lines: list[int]) -> None:
    assert [line for line, _ in _exact_checks(f"def test():\n    {body}\n")] == lines


@pytest.mark.parametrize(("rv", "wanted"), [(_FAILED, "xfail"), (VENDOR, "xfail"), (0x1234, None)])
def test_a_refused_key_of_a_mechanism_test(rv: int, wanted: str | None) -> None:
    try:
        mechanism_helpers._xfail_if_keygen_runtime_reject(rv, "AES_CBC")
    except pytest.xfail.Exception as exc:
        assert wanted == "xfail"
        assert rv != VENDOR or TEXT in str(exc)
    else:
        assert wanted is None  # the caller asserts CKR_OK next


def _module(rv: int, *functions: str) -> Any:
    return SimpleNamespace(
        raw=SimpleNamespace(**{name: lambda *_a: rv for name in functions}),
        sh=1,
        has_mechanism=lambda _name: True,
        has_mechanism_flag=lambda *_a: True,
    )


@pytest.mark.parametrize(
    ("rv", "wanted"),
    [
        (int(ck.CKR_MECHANISM_INVALID), pytest.xfail.Exception),
        (VENDOR, pytest.xfail.Exception),
        (int(ck.CKR_DEVICE_ERROR), pytest.xfail.Exception),
        (0x1234, pytest.fail.Exception),
    ],
)
@pytest.mark.parametrize(
    ("test", "function"),
    [
        (mech_state.TestDigestState().test_double_digest_init, "C_DigestInit"),
        (mech_state.TestEncryptState().test_double_encrypt_init, "C_EncryptInit"),
        (
            lambda rs: ckr_decrypt.TestDecryptDataErrors().test_ecb_garbage_ciphertext(rs, False),
            "C_DecryptInit",
        ),
        (
            lambda rs: ckr_sign.TestSignDataErrors().test_rsa_pkcs_data_too_long(rs, False),
            "C_SignInit",
        ),
        (rsa_oaep.TestRSAOAEPCrossVerify().test_wrong_key_decrypt_fails, "C_DecryptInit"),
        (dsa_complete.TestDSARaw().test_raw_dsa_wrong_length_digest, "C_SignInit"),
        (dsa_complete.TestDSARaw().test_raw_dsa_wrong_length_verify_digest, "C_VerifyInit"),
    ],
)
def test_a_refused_start_is_judged(
    monkeypatch: pytest.MonkeyPatch, test: Any, function: str, rv: int, wanted: Any
) -> None:
    for module in (mech_state, ckr_decrypt, ckr_sign, rsa_oaep, dsa_complete):
        monkeypatch.setattr(module, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(_oaep, "encrypt_single", lambda *_a, **_k: bytes(256))
    monkeypatch.setattr(rsa_oaep, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(dsa_complete, "sign_single", lambda *_a, **_k: bytes(40))
    monkeypatch.setattr(dsa_complete, "_generate_dsa_keypair", lambda _rs: (1, 2, 3))
    for module in (mech_state, ckr_decrypt):
        monkeypatch.setattr(module, "gen_aes_key_or_xfail", lambda *_a, **_k: 1)
    monkeypatch.setattr(ckr_sign, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(mech_state, "block_cipher_or_skip", lambda _rs: AES_ECB)

    with pytest.raises(wanted) as judged:
        test(_module(rv, function, "C_EncryptFinal"))
    assert rv != VENDOR or TEXT in str(judged.value)


def _unjudged_skips(source: str) -> list[int]:
    """Lines of `if rv != CKR_OK: pytest.skip(...)`, where no code is looked at before."""
    return [
        node.lineno
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.ops[0], ast.NotEq)
        and ast.unparse(node.test.comparators[0]).replace("ck.", "") in {"CKR_OK", "int(CKR_OK)"}
        and isinstance(node.body[0], ast.Expr)
        and ast.unparse(node.body[0]).startswith("pytest.skip(")
    ]


def test_no_test_skips_for_a_code_that_nobody_looked_at() -> None:
    root = Path(signatures.__file__).parent
    found = [
        f"{path.relative_to(root).as_posix()}:{line}"
        for path in sorted(root.rglob("*.py"))
        for line in _unjudged_skips(path.read_text(encoding="utf-8"))
    ]
    assert not found, "use expect_rv(rv, CKR_OK, operation=...), or judge the code before the skip"


def test_the_search_sees_a_skip_for_any_code() -> None:
    skip = "pytest.skip('x')"
    assert _unjudged_skips(f"if rv != CKR_OK:\n    {skip}\n") == [1]
    assert _unjudged_skips(f"if a[b] != int(CKR_OK):\n    {skip}\n") == [1]
    assert _unjudged_skips(f"if rv != ck.CKR_OK:\n    {skip}\n") == [1]
    assert _unjudged_skips(f"if rv != int(ck.CKR_OK):\n    {skip}\n") == [1]
    assert _unjudged_skips(f"if rv != CKR_OK:\n    judge(rv)\n    {skip}\n") == []
    assert _unjudged_skips(f"if rv == CKR_FUNCTION_NOT_SUPPORTED:\n    {skip}\n") == []


def _find(rv: int) -> Any:
    return sensitivity._FindOutcome(init_rv=rv, find_rv=-1, final_rv=-1, handles=(), complete=False)


def _logout(rv: int) -> Any:
    names = ("target_logout", "target_find", "control_find", "control_use", "target_stale_use")
    return SimpleNamespace(steps=[SimpleNamespace(name=name, rv=rv) for name in names])


def _refused_templates(rv: int) -> None:
    module = _module(rv, "C_CreateObject")
    key_templates.test_create_with_the_true_value_len(module, "generic_secret")


@pytest.mark.parametrize(
    ("rv", "wanted"),
    [
        (int(ck.CKR_KEY_SIZE_RANGE), pytest.skip.Exception),
        (int(ck.CKR_FUNCTION_FAILED), pytest.xfail.Exception),
        (int(ck.CKR_DEVICE_ERROR), pytest.xfail.Exception),
        (VENDOR, "xfail"),
        (0x1234, "fail"),
    ],
)
@pytest.mark.parametrize(
    "step",
    [
        lambda rv: sensitivity._judge_find_control(outcome=_find(rv), handle=1, label="x"),
        lambda rv: sensitivity._judge_wrong_value_find(outcome=_find(rv), label="x"),
        lambda rv: sensitivity._assert_sealed_flags_or_skip(_module(rv), 1, label="x"),
        lambda rv: misc_kdf._assert_recovery_sealed_or_skip(_module(rv), 1, label="x"),
        lambda rv: misc_kdf._skip_unless_single_byte_child(
            _module(rv), 1, label="x", leg="control", shape="extract"
        ),
        lambda rv: state_machine._judge_cross_token_trace(_logout(rv)),
        _refused_templates,
    ],
)
def test_a_later_step_skips_only_for_a_refusal_of_the_request(
    monkeypatch: pytest.MonkeyPatch, step: Any, rv: int, wanted: Any
) -> None:
    """Another test judges a standard refusal of the same call; no other one names the rest."""
    for module in (sensitivity, misc_kdf):
        monkeypatch.setattr(module, "read_attributes", _raises(rv, "C_GetAttributeValue"))
    if isinstance(wanted, str):
        assert _outcome(lambda: step(rv)) == wanted
    else:
        with pytest.raises(wanted):
            step(rv)


@pytest.mark.parametrize(
    ("codes", "wanted"),
    [
        ((ck.CKR_TEMPLATE_INCONSISTENT, ck.CKR_KEY_SIZE_RANGE), "skip"),
        ((ck.CKR_TEMPLATE_INCONSISTENT, ck.CKR_FUNCTION_FAILED), "xfail"),
        ((ck.CKR_TEMPLATE_INCONSISTENT, VENDOR), "xfail"),
        ((VENDOR, 0x1234), "fail"),
    ],
)
def test_a_vendor_code_in_a_later_answer_is_no_skip(codes: tuple[int, ...], wanted: str) -> None:
    with pytest.raises(getattr(pytest, wanted).Exception):
        key_templates._skip_if_refused_anyway("a template", "refused anyway", *map(int, codes))


@pytest.mark.parametrize(
    "refusals",
    [
        mech_negative._WRONG_KEY_SETUP_REJECTS,
        mech_message._WRONG_MESSAGE_KEY_SETUP_REJECTS,
        wycheproof_pss._PSS_IMPORT_REJECTIONS,
    ],
)
def test_a_list_made_from_the_refusals_of_an_import_keeps_the_vendor_codes(refusals: Any) -> None:
    assert ck.CKR_TEMPLATE_INCONSISTENT in refusals
    assert VENDOR in refusals
    assert 0x1234 not in refusals
    assert ck.CKR_DEVICE_ERROR not in refusals


@pytest.mark.parametrize(("rv", "narrower"), [(VENDOR, True), (0x1234, False), (_FAILED, False)])
def test_a_key_pair_with_fewer_uses_is_tried_after_a_vendor_code(rv: int, narrower: bool) -> None:
    refusal = _error(rv, "C_GenerateKeyPair")
    if narrower:
        key_pairs._judge_refusal(refusal, int(ck.CKM_RSA_PKCS_KEY_PAIR_GEN))
    else:
        with pytest.raises(CkrAssertionError):
            key_pairs._judge_refusal(refusal, int(ck.CKM_RSA_PKCS_KEY_PAIR_GEN))
