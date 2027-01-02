# ruff: noqa: N802 - the functions of a module
"""CKR_GENERAL_ERROR for a request that has to be refused, or may be, is only a poor code.

The rule "this worked before, and now the module gives an error without a reason" holds for a
request that has to work. A valid request of the same size worked before a bad one or after it,
as the order of the tests goes, and the verdict on the bad one must not depend on that. The
module here answers every bad request with CKR_GENERAL_ERROR and does everything else right.
Its faulty twin gives the same code for valid requests too, once it is ``tired``.
"""

from __future__ import annotations

import ctypes
import hashlib
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import known_state, operations, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import import_ec_public_key, sign_single, verify_single
from pkcs11_check.testcases import _eddsa_public_key as eddsa
from pkcs11_check.testcases import _signature_policy as signature_policy
from pkcs11_check.testcases import _well_formed as well_formed
from pkcs11_check.testcases import test_access_control as access_control
from pkcs11_check.testcases import test_aead as aead
from pkcs11_check.testcases import test_attribute_enforcement as enforcement
from pkcs11_check.testcases import test_attribute_fuzz as attribute_fuzz
from pkcs11_check.testcases import test_cctv_ed25519 as cctv
from pkcs11_check.testcases import test_hash_pqc_generic_contract as contract
from pkcs11_check.testcases import test_oaep_parameter_fidelity as oaep
from pkcs11_check.testcases import test_object_visibility as visibility
from pkcs11_check.testcases import test_pin as pin
from pkcs11_check.testcases import test_pss_parameter_fidelity as pss
from pkcs11_check.testcases import test_ro_session_restrictions as read_only
from pkcs11_check.testcases.ckr import test_ckr_object as ckr_object
from pkcs11_check.testcases.security import test_api_security as api_security
from tests._scripted_objects import ObjectStore, through_the_call_layer, ulong
from tests.test_unnamed_refusals import UNDEFINED, VENDOR, outcome
from tests.test_vendor_code_sites import gives, refusing, replace

NO_SKIP_OR_XFAIL = True
ERROR = int(ck.CKR_GENERAL_ERROR)

#: It looks like any other point.
LOW_ORDER = bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
POINT = hashlib.sha256(b"a good key").digest()


class Module(ObjectStore):
    """It checks the point of a public key only when a verification starts."""

    def __init__(self) -> None:
        super().__init__()
        self.tired = self.tired_of_starts = False
        #: The answer to each change of an attribute, and to a look at another object than 5.
        self.change = self.look = 0
        #: A change or copy is made, and `change` is returned all the same.
        self.done_anyway = False

    def _judge(self, good: bool) -> int:
        return 0 if good and not self.tired else ERROR

    def add(self, attributes: dict[int, bytes], out: Any, operation: str) -> int:
        value = attributes.get(int(ck.CKA_VALUE), bytes(16))
        kind = attributes.get(int(ck.CKA_CLASS))
        known = kind is not None and int.from_bytes(kind, "little") < 9
        is_key = kind is not None and int.from_bytes(kind, "little") == ck.CKO_SECRET_KEY
        code = self._judge(known and (not is_key or len(value) in (16, 24, 32)))
        return code or super().add(attributes, out, operation)

    def C_SetAttributeValue(self, *arguments: Any) -> int:
        if self.change and not self.done_anyway:
            return self.change
        return super().C_SetAttributeValue(*arguments) or self.change

    def C_CopyObject(self, *arguments: Any) -> int:
        if self.change and not self.done_anyway:
            return self.change
        return super().C_CopyObject(*arguments) or self.change

    def C_GetAttributeValue(self, session: int, handle: int, template: Any, count: int) -> int:
        look = 0 if handle == 5 else self.look
        return look or super().C_GetAttributeValue(session, handle, template, count)

    def C_VerifyInit(self, _session: int, _mechanism: Any, key: int) -> int:
        good = self.objects[key].get(int(ck.CKA_EC_POINT)) != LOW_ORDER
        return self._judge(good and not self.tired_of_starts)

    def C_Verify(self, _s: int, _data: Any, _size: int, signature: Any, length: int) -> int:
        return self._judge(ctypes.string_at(signature, length) == bytes(64))

    def C_SignInit(self, *_args: Any) -> int:
        return 0

    def C_Sign(self, _s: int, _data: Any, size: int, out: Any, length: Any) -> int:
        if code := self._judge(size == 32):
            return code
        length._obj.value = 8
        if out:
            ctypes.memset(out, 1, 8)
        return 0


@pytest.fixture(name="module", autouse=True)
def _module() -> Iterator[Module]:
    def forget() -> None:
        C.clear()
        rv.ever_accepted.clear()
        known_state.forget_everything()
        operations.forget_operations()
        well_formed.reset_well_formed_cache()
        rv.most_data.clear()
        rv.last_call.seen = rv.last_call.work = None

    forget()
    yield Module()
    forget()


def _session(module: Module) -> Any:
    raw = through_the_call_layer(module)
    return SimpleNamespace(raw=raw, sh=1, slot_id=0, has_mechanism=gives(True))


def _all_orders(good: Callable[[], str], bad: Callable[[], str]) -> None:
    """The bad request first, between two good ones, and last."""
    for order in ((bad, good, good), (good, bad, good), (good, good, bad)):
        assert [each() for each in order] == ["pass" if each is good else "xfail" for each in order]


# --- Vectors --------------------------------------------------------------------------------


@pytest.fixture(name="vector")
def _vector_of(module: Module, monkeypatch: pytest.MonkeyPatch) -> Callable[..., str]:
    rs = _session(module)
    monkeypatch.setattr(cctv, "_point", lambda _rs, key: key)
    monkeypatch.setattr(
        cctv,
        "provision_public_key",
        lambda rs, _config, *, ec_params, ec_point, key_type, attrs, label: import_ec_public_key(
            rs.raw,
            rs.sh,
            ec_params=ec_params,
            ec_point=ec_point,
            key_type=int(key_type),
            attrs=attrs,
        ),
    )

    def judge(key: bytes, signature: bytes, *flags: str) -> str:
        row = {"key": key.hex(), "sig": signature.hex(), "msg": "text", "flags": flags, "number": 1}
        return outcome(lambda: cctv.test_ed25519_cctv(row, rs, None))

    return judge


@pytest.mark.parametrize("flag", ["low_order_A", "non_canonical_A", "low_order_component_A"])
def test_a_key_that_may_be_refused(vector: Callable[..., str], flag: str) -> None:
    _all_orders(lambda: vector(POINT, bytes(64)), lambda: vector(LOW_ORDER, bytes(64), flag, "x"))


def test_a_signature_that_may_be_refused(vector: Callable[..., str]) -> None:
    _all_orders(lambda: vector(POINT, bytes(64)), lambda: vector(POINT, b"s" * 64, "low_order_R"))


def test_a_start_with_a_good_key_has_to_work(module: Module, vector: Callable[..., str]) -> None:
    """The module has not seen the signature yet, so the edge case is no excuse."""
    edge = (POINT, bytes(64), "low_order_R")
    assert vector(*edge) == "pass"
    module.tired_of_starts = True
    assert vector(*edge) == "fail"
    assert "the module accepted the same request earlier" in str(C.get_records()[-1].summary)


def test_a_valid_vector_that_stops_working(module: Module, vector: Callable[..., str]) -> None:
    assert vector(POINT, bytes(64)) == "pass"
    module.tired = True
    assert vector(POINT, bytes(64)) == "fail"


# --- Negative tests -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("size", "worked", "wanted"), [(31, False, "xfail"), (31, True, "xfail"), (32, True, "fail")]
)
def test_a_digest_of_a_wrong_length(module: Module, size: int, worked: bool, wanted: str) -> None:
    """`_record_expected_reject` judges the bad request, `_record_clean_refusal` the good one."""
    rs = _session(module)
    known_state.key_facts[5] = ("ML-DSA", 65)
    if worked:
        assert sign_single(rs.raw, 1, 5, ck.CKM_ECDSA, bytes(32))
    module.tired = True
    C.clear()
    family = contract._FAMILIES[0]
    try:
        sign_single(rs.raw, 1, 5, ck.CKM_ECDSA, bytes(size))
    except rv.CkrAssertionError as exc:
        more: dict[str, Any] = {"label": "x", "family": family, "detail": {}, "operation": "C_Sign"}
        if size == 32:
            contract._record_clean_refusal(exc, **more)
        else:
            contract._record_expected_reject(
                exc, expected=(int(ck.CKR_DATA_LEN_RANGE),), phase="C_Sign", **more
            )
    (record,) = C.get_records()
    assert record.outcome == wanted


_BAD_TEMPLATES: list[Callable[[Any], None]] = [
    attribute_fuzz.TestMalformedAttributes().test_empty_value_on_aes_key,
    attribute_fuzz.TestMalformedAttributes().test_wrong_size_aes_value,
    attribute_fuzz.TestMalformedAttributes().test_missing_class_attribute,
    attribute_fuzz.TestMalformedAttributes().test_invalid_class_value,
    ckr_object.TestCreateObjectErrors().test_missing_class,
    ckr_object.TestCreateObjectErrors().test_invalid_class_value,
]


@pytest.mark.parametrize("test", _BAD_TEMPLATES)
def test_a_bad_template(module: Module, test: Callable[[Any], None]) -> None:
    rs = _session(module)

    def good() -> str:
        return outcome(
            lambda: well_formed.require_import(
                rs, int(ck.CKR_TEMPLATE_INCONSISTENT), well_formed.AES_KEY, "AES key"
            )
        )

    _all_orders(good, lambda: outcome(lambda: test(rs)))


@pytest.mark.parametrize("test", _BAD_TEMPLATES)
@pytest.mark.parametrize(
    "code",
    [
        UNDEFINED,
        # The session or the module is gone: that is no refusal of the template.
        int(ck.CKR_SESSION_HANDLE_INVALID),
        int(ck.CKR_SESSION_CLOSED),
        int(ck.CKR_CRYPTOKI_NOT_INITIALIZED),
        int(ck.CKR_DEVICE_REMOVED),
        int(ck.CKR_TOKEN_NOT_PRESENT),
    ],
)
def test_a_bad_template_that_is_not_judged_by_the_answer(
    module: Module, test: Callable[[Any], None], code: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(module, "C_CreateObject", gives(code))
    assert outcome(lambda: test(_session(module))) == "fail"


_ESCALATION = api_security.TestAttributeEscalation()
_COPY = api_security.TestAttributeLaunderingViaCopy()
_FORBIDDEN_CHANGES: list[Callable[[Any], None]] = [
    _ESCALATION.test_extractable_cannot_be_set_true,
    _ESCALATION.test_sensitive_cannot_be_set_false,
    _COPY.test_copy_cannot_escalate_extractable,
    _COPY.test_copy_cannot_downgrade_sensitive,
    access_control.TestModifiableAttribute().test_modifiable_false_blocks_set_attribute,
]
_READ_ONLY_SESSION: list[Callable[[Any], None]] = [
    read_only.TestROTokenObjectMutation().test_set_attribute_token_object_in_ro_fails,
    read_only.TestROTokenObjectMutation().test_copy_token_object_in_ro_as_token_fails,
]
#: The module may refuse these.
_OPTIONAL_CHANGES: list[Callable[[Any], None]] = [
    enforcement.TestTokenAttributePromotion().test_setattr_token_promotion_consistency,
    lambda rs: visibility.TestCrossSessionModification().test_modify_value_cross_session(rs, None),
]


@pytest.fixture(name="with_keys")
def _with_keys(module: Module, monkeypatch: pytest.MonkeyPatch) -> Any:
    def make_key(*_args: Any, attrs: dict[Any, Any], **_options: Any) -> int:
        given = {int(kind): bytes([value]) for kind, value in attrs.items() if value in (0, 1)}
        kind = {int(ck.CKA_CLASS): ulong(int(ck.CKO_SECRET_KEY))}
        if label := attrs.get(ck.CKA_LABEL):  # the look at a copy or a new label reads it
            given[int(ck.CKA_LABEL)] = label.encode()
        module.objects[5] = {**kind, int(ck.CKA_VALUE): bytes(32), **given}
        return 5

    monkeypatch.setattr(api_security, "_gen_api_security_aes_key", make_key)
    monkeypatch.setattr(enforcement, "gen_aes_key_or_xfail", make_key)
    replace(
        monkeypatch,
        visibility,
        skip_if_token_write_protected=gives(None),
        get_pin_bytes=gives(b"1234"),
        _open_rw_session=gives(1),
        close_session_quietly=gives(None),
    )
    replace(monkeypatch, access_control, _require_aes_keygen=gives(None), gen_aes_key=make_key)
    replace(
        monkeypatch,
        read_only,
        skip_if_token_write_protected=gives(None),
        _gen_ro_setup_aes_key=make_key,
        raw_open_session=gives(1),
        close_session_quietly=gives(None),
        _find_ours=gives([5]),
    )
    return _session(module)


@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (int(ck.CKR_ATTRIBUTE_READ_ONLY), "pass"),
        (ERROR, "xfail"),
        (VENDOR, "xfail"),
        (int(ck.CKR_DEVICE_ERROR), "fail"),
        (UNDEFINED, "fail"),
    ],
)
@pytest.mark.parametrize("test", [*_FORBIDDEN_CHANGES, *_READ_ONLY_SESSION, *_OPTIONAL_CHANGES])
def test_a_change_that_is_refused(
    module: Module,
    with_keys: Any,
    test: Callable[[Any], None],
    code: int,
    wanted: str,
) -> None:
    if test in _READ_ONLY_SESSION and wanted == "pass":
        code = int(ck.CKR_SESSION_READ_ONLY)
    module.change = code
    if test is _OPTIONAL_CHANGES[1] and wanted == "pass":
        wanted = "skip"  # a module need not let the data be changed (section 4.1.2)
    assert outcome(lambda: test(with_keys)) == wanted


@pytest.mark.parametrize("test", [*_FORBIDDEN_CHANGES, *_READ_ONLY_SESSION])
def test_a_forbidden_change_that_is_made(with_keys: Any, test: Callable[[Any], None]) -> None:
    assert outcome(lambda: test(with_keys)) == "fail"


@pytest.mark.parametrize("code", [ERROR, VENDOR])
@pytest.mark.parametrize("test", [*_FORBIDDEN_CHANGES, *_READ_ONLY_SESSION, *_OPTIONAL_CHANGES])
def test_a_change_that_is_made_and_then_refused(
    module: Module, with_keys: Any, test: Callable[[Any], None], code: int
) -> None:
    module.change, module.done_anyway = code, True
    assert outcome(lambda: test(with_keys)) == "fail"
    assert "it had an effect all the same" in str(C.get_records()[-1].summary)


@pytest.mark.parametrize("test", _FORBIDDEN_CHANGES[2:4])
def test_an_error_after_a_forbidden_copy_is_no_refusal(
    module: Module, with_keys: Any, test: Callable[[Any], None]
) -> None:
    module.look = ERROR
    assert outcome(lambda: test(with_keys)) == "fail"


@pytest.mark.parametrize(
    ("convention", "code", "wanted"),
    [
        ("strict", int(ck.CKR_MECHANISM_PARAM_INVALID), "skip"),
        ("strict", ERROR, "xfail"),
        ("strict", VENDOR, "xfail"),
        ("strict", UNDEFINED, "fail"),
        ("zeroed", int(ck.CKR_MECHANISM_PARAM_INVALID), "skip"),
        # The standard knows this one: twelve bytes that are zero are an IV like any other.
        ("zeroed", ERROR, "fail"),
    ],
)
def test_a_convention_that_is_not_in_the_standard(
    monkeypatch: pytest.MonkeyPatch, convention: str, code: int, wanted: str
) -> None:
    monkeypatch.setattr(aead, "encrypt_single", refusing(code, "C_EncryptInit"))
    rs = SimpleNamespace(raw=object(), sh=1)

    def encrypt() -> None:
        aead._encrypt_gcm_generated_iv(rs, 5, None, b"text", convention=convention)

    assert outcome(encrypt) == wanted


@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (int(ck.CKR_PIN_INCORRECT), "pass"),
        (ERROR, "xfail"),
        (int(ck.CKR_DEVICE_ERROR), "fail"),
        (int(ck.CKR_SESSION_HANDLE_INVALID), "fail"),
    ],
)
@pytest.mark.parametrize("name", ["test_wrong_pin_does_not_reveal_objects", "test_very_long_pin"])
def test_a_wrong_pin(monkeypatch: pytest.MonkeyPatch, name: str, code: int, wanted: str) -> None:
    replace(
        monkeypatch,
        pin,
        _session_for_call=lambda _rs: nullcontext(1),
        logged_out=lambda *_args: nullcontext(),
        get_pin_bytes=gives(b"1234"),
        pin_from_config=gives("1234"),
        _try_login=gives(code),
        find_objects=gives([]),
        login_required=gives(True),
        _judge_locked_claim=gives(None),
    )
    rs = SimpleNamespace(raw=object(), sh=1, slot_id=0)
    (owner,) = {each for each in vars(pin).values() if hasattr(each, name)}
    assert outcome(lambda: getattr(owner(), name)(rs, None)) == wanted


def _refused(code: int) -> rv.CkrAssertionError:
    return rv.CkrAssertionError("refused", code, "C_Verify")


@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (ERROR, "xfail"),
        # Clean, but the data are good: only the signature is not.
        (int(ck.CKR_DATA_INVALID), "xfail"),
        (int(ck.CKR_DATA_LEN_RANGE), "xfail"),
        (int(ck.CKR_ARGUMENTS_BAD), "xfail"),
        (int(ck.CKR_FUNCTION_FAILED), "xfail"),
        (UNDEFINED, "fail"),
        (int(ck.CKR_DEVICE_ERROR), "fail"),
    ],
)
def test_a_signature_over_other_data(code: int, wanted: str) -> None:
    def verify() -> None:
        with signature_policy.vendor_code_xfails("a changed MAC", mechanism="CKM_AES_MAC"):
            raise _refused(code)

    assert outcome(verify) == wanted


@pytest.mark.parametrize(("tired", "wanted"), [(False, "xfail"), (True, "fail")])
def test_only_the_call_with_the_signature_is_excused(
    module: Module, tired: bool, wanted: str
) -> None:
    """The start of the verification does not know yet that the signature is wrong."""
    rs = _session(module)
    module.objects[5] = {}
    assert verify_single(rs.raw, 1, 5, ck.CKM_ECDSA, b"text", bytes(64))
    module.tired_of_starts = tired

    def verify() -> None:
        with signature_policy.vendor_code_xfails("a changed signature", mechanism="CKM_ECDSA"):
            verify_single(rs.raw, 1, 5, ck.CKM_ECDSA, b"text", b"s" * 64)

    assert outcome(verify) == wanted


@pytest.mark.parametrize(
    ("answers", "wanted"),
    [
        ({"raw": True, "der": ERROR}, {"raw": True, "der": None}),
        ({"raw": ERROR, "der": True}, {"raw": None, "der": True}),
        ({"raw": ERROR, "der": ERROR}, ERROR),
        ({"raw": True, "der": UNDEFINED}, UNDEFINED),
    ],
)
def test_the_form_of_a_public_key(
    monkeypatch: pytest.MonkeyPatch, answers: dict[str, Any], wanted: Any
) -> None:
    def verify(*_args: Any, profile: Any, **_options: Any) -> bool:
        answer = answers[profile.point_encoding]
        if answer is not True:
            raise _refused(answer)
        return True

    monkeypatch.setattr(eddsa, "_try_verify_with_profile", verify)
    asked: Any = {"ec_params": b"", "public_key": b"", "message": b"", "signature": b""}
    if isinstance(wanted, dict):
        assert eddsa.probe_eddsa_public_key_encodings(None, 1, **asked) == wanted
        return
    with pytest.raises(rv.CkrAssertionError) as caught:
        eddsa.probe_eddsa_public_key_encodings(None, 1, **asked)
    assert caught.value.rv == wanted


@pytest.mark.parametrize(
    ("code", "wanted"),
    [(ERROR, "xfail"), (int(ck.CKR_MECHANISM_PARAM_INVALID), "pass"), (UNDEFINED, "fail")],
)
def test_parameters_that_contradict_each_other(
    monkeypatch: pytest.MonkeyPatch, code: int, wanted: str
) -> None:
    def refuse(*_args: Any, **_options: Any) -> bytes:
        raise _refused(code)

    session: Any = SimpleNamespace(raw=None, sh=1, has_mechanism=gives(True))
    monkeypatch.setattr(pss, "_gen_pss_keypair", gives((1, 2)))
    monkeypatch.setattr(pss, "sign_single", refuse)
    monkeypatch.setattr(pss, "destroy_quietly", gives(None))
    assert outcome(lambda: pss.TestPssParamMismatch().test_pss_hash_mismatch(session)) == wanted
    monkeypatch.setattr(oaep, "_import_known_keypair", gives((None, 1, 2)))
    monkeypatch.setattr(oaep, "encrypt_single", refuse)
    monkeypatch.setattr(oaep, "destroy_quietly", gives(None))
    test = oaep.TestOaepParamMismatch().test_oaep_source_param_self_contradiction
    assert outcome(lambda: test(session, None)) == wanted


@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (ERROR, "xfail"),
        (int(ck.CKR_KEY_SIZE_RANGE), "pass"),
        (UNDEFINED, "fail"),
        (int(ck.CKR_SESSION_HANDLE_INVALID), "fail"),
    ],
)
def test_an_rsa_key_of_no_bits(monkeypatch: pytest.MonkeyPatch, code: int, wanted: str) -> None:
    def refuse(*_args: Any) -> None:
        raise rv.CkrAssertionError("refused", code, "C_GenerateKeyPair")

    monkeypatch.setattr(attribute_fuzz, "gen_rsa_keypair", refuse)
    monkeypatch.setattr(attribute_fuzz, "skip_if_not_offered", gives(None))
    session: Any = SimpleNamespace(raw=None, sh=1)
    test = attribute_fuzz.TestMalformedAttributes().test_value_len_zero_on_rsa
    assert outcome(lambda: test(session)) == wanted
