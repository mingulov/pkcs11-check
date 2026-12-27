"""Answers where a code without a clear meaning was judged too mildly, or too strictly.

A client needs exactly `CKR_NO_EVENT`, `CKR_USER_ALREADY_LOGGED_IN` or `CKR_BUFFER_TOO_SMALL`
to go on, so a vendor code instead of one of them is a failure. An error without a reason is no
ground for a skip. A module that stores an equal key only once does not contradict itself.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import known_state, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import Asked, CkrAssertionError
from pkcs11_check.testcases import _login_state as login_state
from pkcs11_check.testcases import _well_formed as well_formed
from pkcs11_check.testcases import test_always_authenticate as always_authenticate
from pkcs11_check.testcases import test_attribute_defaults as attribute_defaults
from pkcs11_check.testcases import test_cctv_ed25519 as cctv_ed25519
from pkcs11_check.testcases import test_mech_message as mech_message
from pkcs11_check.testcases import test_message_crypto as message_crypto
from pkcs11_check.testcases import test_misc_kdf as misc_kdf
from pkcs11_check.testcases import test_nested_template_enforcement_extended as nested
from pkcs11_check.testcases import test_operation_state as operation_state
from pkcs11_check.testcases import test_remaining_gaps as remaining_gaps
from pkcs11_check.testcases import test_rsa_extended as rsa_extended
from pkcs11_check.testcases import test_sensitivity as sensitivity
from pkcs11_check.testcases import test_session_exhaustion as exhaustion
from pkcs11_check.testcases import test_v30_session as v30_session
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._usable_sizes import EC, sized
from pkcs11_check.testcases.security import test_dh_param_validation as dh_parameters
from pkcs11_check.testcases.security import test_ffi_length_boundary as ffi_length
from pkcs11_check.testcases.security import test_getattr_buffer_read as getattr_buffer
from pkcs11_check.testcases.security import test_parameter_validation as parameters
from pkcs11_check.testcases.security import test_recover_length_boundary as recover_length
from tests.test_unnamed_refusals import UNDEFINED, VENDOR, named, outcome
from tests.test_vendor_code_sites import gives, refusing, replace

NO_SKIP_OR_XFAIL = True
DEVICE = int(ck.CKR_DEVICE_ERROR)
FAILED = int(ck.CKR_FUNCTION_FAILED)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    def forget() -> None:
        C.clear()
        rv.ever_accepted.clear()
        known_state.forget_everything()
        rv.last_call.seen = None

    forget()
    known_state.session_opened(1, 0, True)
    known_state.logged_in(1, int(ck.CKU_USER))
    yield
    forget()


# --- An answer that a client needs exactly ---------------------------------------------------


def _no_event(_monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    rs = SimpleNamespace(raw=SimpleNamespace(C_WaitForSlotEvent=gives(code)))
    remaining_gaps.TestWaitForSlotEvent().test_wait_for_slot_event_non_blocking(rs)


def _second_login(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    monkeypatch.setattr(login_state, "require_state", gives(None))
    login_state.judge_second_login(
        SimpleNamespace(), code, int(ck.CKR_USER_ALREADY_LOGGED_IN), sh=1, label="second login"
    )


def _second_login_with_a_name(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    replace(
        monkeypatch,
        v30_session,
        _pin_bytes=gives(b"1234"),
        _raw_login=gives(int(ck.CKR_OK)),
        _raw_login_user=gives(code),
        _raw_logout=gives(int(ck.CKR_OK)),
        open_in_place=gives(2),
        close_session_quietly=gives(None),
        guard_user_lockout=gives(None),
    )
    raw = SimpleNamespace(available_function_names=lambda: frozenset({"C_LoginUser"}))
    v30_session.TestLoginLogoutCycle().test_double_login_rejected(
        SimpleNamespace(raw=raw, sh=1, slot_id=0), None
    )


def _small_attribute_buffer(_monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    rs = SimpleNamespace(raw=SimpleNamespace(C_GetAttributeValue=gives(code)), sh=1)
    getattr_buffer._probe_undersized_getattr(rs, 7, int(ck.CKA_VALUE_LEN), 1, "CKA_VALUE_LEN")


def _recover(monkeypatch: pytest.MonkeyPatch, code: int, test: str) -> None:
    monkeypatch.setattr(
        recover_length, "run_probe", gives(ProbeResult(0, f"INIT_RV:0\nCKR:{code}\n", ""))
    )
    rs = SimpleNamespace(has_mechanism=gives(True), has_mechanism_flag=gives(True))
    config = SimpleNamespace(module="module", slot=0, pin=None)
    getattr(recover_length.TestRecoverOutputLengthBoundary(), test)(rs, config)


def _verify_recover(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    _recover(monkeypatch, code, "test_verify_recover_one_byte_output_preserves_guard")


def _sign_recover(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    _recover(monkeypatch, code, "test_sign_recover_one_byte_output_preserves_guard")


def _update(_monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    ffi_length.TestUpdateOutputGuard._classify_update_guard(
        f"INIT_RV:0\nQUERY_RV:0\nFINAL_RV:{code}\n", "C_EncryptUpdate", "Encrypt"
    )


def _single_shot(_monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    ffi_length.TestSingleShotOutputGuard._classify_single_shot_guard(
        f"INIT_RV:0\nTARGET_RV:{code}\n", "C_Encrypt", "Encrypt"
    )


def _always_authenticate(_monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    always_authenticate._qc10b_bts_stage_or_judge(
        code, operation="C_Sign", mechanism="CKM_RSA_PKCS", label="tiny buffer"
    )


_EXACT = [
    _no_event,
    _second_login,
    _second_login_with_a_name,
    _small_attribute_buffer,
    _verify_recover,
    _sign_recover,
    _update,
    _single_shot,
    _always_authenticate,
]


@pytest.mark.parametrize("ask", _EXACT)
@pytest.mark.parametrize(
    ("code", "wanted"),
    [(VENDOR, "fail"), (0x180000010, "fail"), (UNDEFINED, "fail"), (DEVICE, "xfail")],
    ids=["vendor", "wide vendor", "undefined", "device error"],
)
def test_a_client_needs_exactly_this_answer(
    monkeypatch: pytest.MonkeyPatch, ask: Any, code: int, wanted: str
) -> None:
    assert outcome(lambda: ask(monkeypatch, code)) == wanted
    assert named(code) or code == UNDEFINED


# --- No skip for an error without a reason ----------------------------------------------------


def _capacity(monkeypatch: pytest.MonkeyPatch, code: int, opens: int) -> None:
    handles = iter(range(10, 10 + opens))

    def open_one(*_args: Any) -> int:
        for handle in handles:
            return handle
        raise CkrAssertionError("C_OpenSession", code, "C_OpenSession")

    policy = SimpleNamespace(ambient_total=1, max_total=None, max_rw=None)
    replace(
        monkeypatch,
        exhaustion,
        _read_policy_or_skip=gives(policy),
        raw_open_session=open_one,
        _close_owned_sessions=gives(True),
    )
    rs = SimpleNamespace(raw=object(), slot_id=0)
    exhaustion.TestAdvertisedSessionLimits().test_session_capacity_returns_after_close(rs)


def _no_session_at_all(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    _capacity(monkeypatch, code, 0)


def _an_error_after_two_sessions(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    _capacity(monkeypatch, code, 2)


def _seal_check(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    monkeypatch.setattr(sensitivity, "read_attributes", refusing(code, "C_GetAttributeValue"))
    sensitivity._skip_unless_sealed_unreadable(
        SimpleNamespace(raw=object(), sh=1), 7, int(ck.CKA_VALUE), label="find", attr_name="value"
    )


def _label_of_a_derived_key(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    monkeypatch.setattr(misc_kdf, "read_attributes", refusing(code, "C_GetAttributeValue"))
    rs = SimpleNamespace(raw=object(), sh=1)
    misc_kdf._adopt_recovery_child(rs, 7, 6, label="recovery", leg="first")


@pytest.mark.parametrize(
    "ask",
    [_no_session_at_all, _an_error_after_two_sessions, _seal_check, _label_of_a_derived_key],
)
@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        *((int(code), "xfail") for code in sorted(rv.NO_REASON_RVS)),
        (VENDOR, "xfail"),
        (UNDEFINED, "fail"),
        (int(ck.CKR_ACTION_PROHIBITED), "skip"),
    ],
)
def test_an_error_without_a_reason_is_no_skip(
    monkeypatch: pytest.MonkeyPatch, ask: Any, code: int, wanted: str
) -> None:
    assert outcome(lambda: ask(monkeypatch, code)) == wanted
    assert named(code) or wanted != "xfail"


@pytest.mark.parametrize("ask", [_no_session_at_all, _an_error_after_two_sessions])
def test_no_memory_for_a_session_is_a_limit(monkeypatch: pytest.MonkeyPatch, ask: Any) -> None:
    assert outcome(lambda: ask(monkeypatch, int(ck.CKR_DEVICE_MEMORY))) == "skip"


# --- An equal key that is still there --------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "again"), [(VENDOR, "xfail"), (FAILED, "xfail"), (DEVICE, "fail")]
)
def test_a_module_may_store_an_equal_key_only_once(
    monkeypatch: pytest.MonkeyPatch, code: int, again: str
) -> None:
    replace(monkeypatch, cctv_ed25519, _point=gives(b"point"), destroy_quietly=gives(None))
    monkeypatch.setattr(cctv_ed25519, "verify_eddsa_signature_with_supported_params", gives(True))
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=gives(True))
    vector = {"key": "00", "sig": "00", "msg": "a message", "flags": [], "number": 1}

    def test() -> str:
        return outcome(lambda: cctv_ed25519.test_ed25519_cctv(vector, rs, None))

    monkeypatch.setattr(cctv_ed25519, "provision_public_key", refusing(code, "C_CreateObject"))
    assert test() == "xfail", "the first answer"
    monkeypatch.setattr(cctv_ed25519, "provision_public_key", gives(7))
    assert test() == "pass"
    monkeypatch.setattr(cctv_ed25519, "provision_public_key", refusing(code, "C_CreateObject"))
    assert test() == again
    assert named(code)


def test_every_import_of_a_fixed_object_allows_for_an_equal_one() -> None:
    root = Path(well_formed.__file__).parent
    found, bare = 0, []
    for path in sorted(root.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if getattr(getattr(node, "func", None), "id", "") != "remembered_request":
                continue
            assert isinstance(node, ast.Call)
            if not any(getattr(arg, "value", None) == "import" for arg in node.args):
                continue
            found += 1
            told = {word.arg: ast.unparse(word.value) for word in node.keywords}
            if told.get("is_error") != "is_device_or_general_error":
                bare.append(f"{path.name}:{node.lineno}")
    assert found >= 6
    assert bare == []


# --- A refusal that is a free choice, and one that is not --------------------------------------


def _weak_prime(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    replace(monkeypatch, dh_parameters, _try_gen_dh_keypair=gives((code, 0, 0)))
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=gives(True))
    dh_parameters.TestDHDomainParameterValidation().test_dh_1024bit_prime_posture(rs)


def _low_exponent(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    replace(
        monkeypatch,
        parameters,
        gen_rsa_keypair=refusing(code, "C_GenerateKeyPair"),
        normal_size=gives(2048),
        require_rsa_generation=gives(None),
    )
    rs = SimpleNamespace(raw=object(), sh=1, slot_id=0, has_mechanism=gives(True))
    parameters.TestRsaExponent().test_rsa_weak_public_exponent(rs, 3)


@pytest.mark.parametrize("ask", [_weak_prime, _low_exponent])
@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (int(ck.CKR_ATTRIBUTE_VALUE_INVALID), "pass"),
        (int(ck.CKR_FUNCTION_FAILED), "pass"),
        (int(ck.CKR_MECHANISM_INVALID), "pass"),
        (VENDOR, "pass"),
        (DEVICE, "xfail"),
        (UNDEFINED, "fail"),
    ],
)
def test_a_weak_parameter_may_be_refused(
    monkeypatch: pytest.MonkeyPatch, ask: Any, code: int, wanted: str
) -> None:
    clear_notes()
    assert outcome(lambda: ask(monkeypatch, code)) == wanted
    told = any("0x80000010" in note.description for note in get_notes())
    assert told is (code == VENDOR)


@pytest.mark.parametrize("readable", [True, False])
@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (int(ck.CKR_WRAPPED_KEY_INVALID), "pass"),
        (VENDOR, "xfail"),
        (DEVICE, "xfail"),
        (UNDEFINED, "fail"),
    ],
)
def test_a_changed_wrap_is_refused_with_a_reason(
    monkeypatch: pytest.MonkeyPatch, readable: bool, code: int, wanted: str
) -> None:
    def unwrap(*_args: Any, purpose: str, **_more: Any) -> int:
        if "bit-flipped" in purpose:
            raise CkrAssertionError("refused", code, "C_UnwrapKey")
        return 9

    replace(
        monkeypatch,
        rsa_extended,
        _rsa_keypair=gives((1, 2)),
        _make_extractable_aes=gives(3),
        read_attributes=gives({ck.CKA_VALUE: bytes(16)} if readable else {}),
        attr_or_record=lambda attrs, name, **_more: attrs.get(name, rsa_extended.MISSING_ATTRIBUTE),
        wrap_key=gives(bytes(40)),
        unwrap_key_for_mechanism_roundtrip=unwrap,
        destroy_quietly=gives(None),
    )
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=gives(True))
    test = rsa_extended.TestRSAAESKeyWrap().test_tampered_blob_rejected
    assert outcome(lambda: test(rs, None)) == wanted


@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED), "pass"),
        (VENDOR, "xfail"),
        (DEVICE, "xfail"),
        (UNDEFINED, "fail"),
    ],
)
def test_a_key_that_may_not_derive_is_refused_with_a_reason(
    monkeypatch: pytest.MonkeyPatch, code: int, wanted: str
) -> None:
    replace(
        monkeypatch,
        attribute_defaults,
        _gen_minimal_pair=gives(sized(EC, "secp256r1", (1, 2))),
        _check_bbool=gives((False, [])),
        gen_keypair=gives((3, 4)),
        derive_key=gives(5),
        read_attributes=gives({ck.CKA_VALUE: bytes(32)}),
        find_objects_exhaustive=gives([]),
        partition_proved_new=gives(([], [])),
        destroy_quietly=gives(None),
    )
    raw = SimpleNamespace(C_DeriveKey=gives(code))
    rs = SimpleNamespace(raw=raw, sh=1, has_mechanism=gives(True))
    tests = vars(attribute_defaults).values()
    (test,) = (
        each.test_derive_false_claim_blocks_derive
        for each in tests
        if hasattr(each, "test_derive_false_claim_blocks_derive")
    )
    assert outcome(lambda: test(None, rs)) == wanted
    assert wanted != "xfail" or named(code)


# --- The message API --------------------------------------------------------------------------


def _start(judge: Any, code: int, function: str = "C_MessageDecryptInit") -> str:
    asked = Asked(function, int(ck.CKM_AES_GCM), (("AES", 256),), (), ("the key", "session"))
    rv.last_call.seen = (asked, code)
    if not code:
        rv.note_accepted(asked)
        return "pass"
    return outcome(lambda: judge(code))


@pytest.mark.parametrize(
    "judge",
    [
        lambda code: mech_message._xfail_if_message_init_rejected(code, label="the start"),
        lambda code: message_crypto._handle_message_rv(code, "C_MessageDecryptInit"),
    ],
    ids=["mech_message", "message_crypto"],
)
@pytest.mark.parametrize("code", [FAILED, DEVICE, VENDOR, int(ck.CKR_FUNCTION_NOT_SUPPORTED)])
def test_a_start_of_the_message_api_that_worked_before(judge: Any, code: int) -> None:
    assert _start(judge, code) == "xfail", "the first answer"
    _start(judge, int(ck.CKR_OK))
    assert _start(judge, code) == "fail"
    assert "accepted the same request earlier" in str(C.get_records()[-1].summary)
    assert _start(judge, code, "C_MessageEncryptInit") == "xfail", "another function"


# --- Undefined codes ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "wanted"), [(UNDEFINED, "fail"), (VENDOR, "xfail"), (DEVICE, "xfail")]
)
def test_the_state_of_an_operation(code: int, wanted: str) -> None:
    records, malformed, found = operation_state._ckr_measurements(
        f"CKR:GetState_len:{code:#x}\n", "state"
    )
    assert (malformed, found) == (False, True)
    assert [record.outcome for record in records] == [wanted]


@pytest.mark.parametrize("call", ["C_CreateObject", "C_FindObjectsInit:Init"])
@pytest.mark.parametrize(
    ("code", "wanted"),
    [(UNDEFINED, "fail"), (VENDOR, "pass"), (int(ck.CKR_TEMPLATE_INCONSISTENT), "pass")],
)
def test_an_answer_to_a_nested_template(
    monkeypatch: pytest.MonkeyPatch, call: str, code: int, wanted: str
) -> None:
    answers = {"C_FindObjectsInit:Init": 0, "C_CreateObject": 0, call: code}
    lines = [f"CALL:{name}:0x{answer:08x}\n" for name, answer in answers.items()]
    result = ProbeResult(0, "".join([*lines, "AFTER_RV:0x00000000\n"]), "")
    replace(monkeypatch, nested, run_probe=gives(result), require_import=gives(None))
    config = SimpleNamespace(module="module", slot=0, pin=None)
    test = nested.TestDeeplyNestedTemplates().test_nested_template_depth
    assert outcome(lambda: test(config, 1, None)) == wanted
