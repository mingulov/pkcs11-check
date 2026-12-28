"""A module that says it lacks a function which it had earlier in the run is not believed.

A function that the module never had costs only the tests about it: they are skips that name
it. The module here keeps real objects, so the answers take the way of a real run.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from contextlib import nullcontext, suppress
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check._plugin_report_attach import _name_missing_function
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.core.missing_functions import tag
from pkcs11_check.raw import api, known_state, pack, recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.testcases import (
    _eddsa_public_key,
    _generated_key,
    _provisioning,
    test_access_levels,
    test_crossverify,
    test_data_objects,
    test_multipart_streaming,
    test_object_visibility,
    test_protocol_edge_cases,
    test_resource,
)
from pkcs11_check.testcases import test_session_state_machine as state_machine
from pkcs11_check.testcases._import_negotiation import (
    create_object_negotiated,
    reset_import_negotiation_cache,
)
from pkcs11_check.testcases._unjudged_refusal import (
    MissingCall,
    missing_call,
    missing_function,
    refused_call_from,
    refused_call_line,
    skip_missing,
)
from pkcs11_check.testcases.ckr import test_ckr_verify, test_ckr_wrap
from pkcs11_check.testcases.conftest import skip_unless_create_object_supported
from pkcs11_check.testcases.security import test_curve_oid_confusion
from pkcs11_check.testcases.wycheproof import test_wycheproof, test_wycheproof_hmac
from pkcs11_check.testcases.x509 import conftest as x509_conftest
from tests._scripted_objects import (
    Attributes,
    ObjectStore,
    parse,
    session,
    through_the_call_layer,
    ulong,
)

NO = int(ck.CKR_FUNCTION_NOT_SUPPORTED)


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(rv.last_call, "seen", None)
    known_state.forget_everything()
    known_state.session_opened(1, 0, True)
    known_state.logged_in(1, int(ck.CKU_USER))
    reset_import_negotiation_cache()
    classification.clear()
    yield
    known_state.forget_everything()
    reset_import_negotiation_cache()
    classification.clear()


class _Module(ObjectStore):
    """Answers CKR_FUNCTION_NOT_SUPPORTED as soon as ``left`` calls of a function worked."""

    def __init__(self, **left: int) -> None:
        super().__init__()
        self.left = left
        self.destroyed: list[int] = []

    def _is_out(self, function: str) -> bool:
        if function not in self.left:
            return False
        self.left[function] -= 1
        return self.left[function] < 0

    def C_CreateObject(self, *args: Any) -> int:  # noqa: N802
        return NO if self._is_out("C_CreateObject") else super().C_CreateObject(*args)

    def C_GenerateKeyPair(self, *args: Any) -> int:  # noqa: N802
        _session, _mechanism, public, public_count, private, private_count, *out = args
        self.add(parse(public, public_count), out[0], "C_GenerateKeyPair")
        return self.add(parse(private, private_count), out[1], "C_GenerateKeyPair")

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        self.destroyed.append(handle)
        if self._is_out("C_DestroyObject"):
            return NO
        return super().C_DestroyObject(session, handle)

    def C_CopyObject(self, *args: Any) -> int:  # noqa: N802
        return NO if self._is_out("C_CopyObject") else super().C_CopyObject(*args)

    def C_SetAttributeValue(self, *args: Any) -> int:  # noqa: N802
        return NO if self._is_out("C_SetAttributeValue") else super().C_SetAttributeValue(*args)

    def C_FindObjectsInit(self, *args: Any) -> int:  # noqa: N802
        return NO if self._is_out("C_FindObjectsInit") else super().C_FindObjectsInit(*args)


def _data(label: str = "data") -> dict[Any, Any]:
    return {ck.CKA_CLASS: ck.CKO_DATA, ck.CKA_LABEL: label, ck.CKA_VALUE: b"v"}


def _aes(value: bytes = b"k" * 16) -> dict[Any, Any]:
    return {ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: ck.CKK_AES, ck.CKA_VALUE: value}


def _report(run: Callable[[], object]) -> Any:
    """What the plugin makes of a test that ends with a skip."""
    with pytest.raises(pytest.skip.Exception) as skipped:
        run()
    longrepr = ("test_x.py", 1, f"Skipped: {skipped.value}")
    report = SimpleNamespace(when="call", outcome="skipped", longrepr=longrepr)
    call: Any = SimpleNamespace(excinfo=skipped)
    _name_missing_function(report, call)
    return report


# --- C_CreateObject, by the class and type of the object ------------------------------


def test_another_class_that_worked_says_nothing_about_this_one() -> None:
    rs = session(_Module(C_CreateObject=1))
    recipes.create_object(rs.raw, 1, _data())
    with pytest.raises(rv.CkrAssertionError) as refused:
        recipes.create_object(rs.raw, 1, _aes())
    assert not refused.value.accepted_before
    assert refused.value.missing == recipes.import_call(1, _aes())


@pytest.mark.parametrize("second", [_aes(b"k" * 16), _aes(b"n" * 16)], ids=["same", "new-value"])
def test_a_class_that_worked_is_not_missing(second: dict[Any, Any]) -> None:
    rs = session(_Module(C_CreateObject=1))
    recipes.create_object(rs.raw, 1, _aes())
    with pytest.raises(rv.CkrAssertionError) as refused:
        create_object_negotiated(rs, second)
    assert refused.value.accepted_before


def test_the_skip_names_the_class() -> None:
    rs = session(_Module(C_CreateObject=0))
    report = _report(lambda: create_object_negotiated(rs, _aes()))
    name = "[C_CreateObject for CKO_SECRET_KEY CKK_AES: CKR_FUNCTION_NOT_SUPPORTED]"
    assert report.longrepr[2].endswith(name)
    assert not classification.get_records()


def test_another_code_is_no_missing_function() -> None:
    raw: Any = SimpleNamespace(C_CreateObject=lambda *_a: int(ck.CKR_TEMPLATE_INCONSISTENT))
    with pytest.raises(rv.CkrAssertionError) as refused:
        recipes.create_object(raw, 1, _aes())
    assert refused.value.missing is None


@pytest.mark.parametrize("worked", [False, True])
def test_a_test_that_skips_by_itself_cannot_hide_it(worked: bool) -> None:
    rs = session(_Module(C_CreateObject=int(worked)))
    if worked:
        recipes.create_object(rs.raw, 1, _data())

    def run() -> None:
        try:
            recipes.create_object(rs.raw, 1, _data("other"))
        except rv.CkrAssertionError:
            pytest.skip("no data objects here")

    _report(run)
    assert [r.outcome for r in classification.get_records()] == (["fail"] if worked else [])


# --- What makes two calls the same request ------------------------------------------------

type _Step = Callable[[Any], object]


def _import(session: int = 1, **changes: Any) -> _Step:
    attrs = {getattr(ck, name): value for name, value in changes.items()}
    return lambda raw: recipes.create_object(raw, session, _data() | attrs)


def _copy(make: dict[Any, Any], attrs: dict[Any, Any]) -> _Step:
    return lambda raw: recipes.copy_object(raw, 1, recipes.create_object(raw, 1, make), attrs)


def _plain_copy(make: dict[Any, Any]) -> _Step:
    return _copy(make, {})


def _set(make: dict[Any, Any], attr: int = ck.CKA_LABEL) -> _Step:
    return lambda raw: recipes.set_attributes(
        raw, 1, recipes.create_object(raw, 1, make), {attr: b"new"}
    )


def _destroy(make: dict[Any, Any]) -> _Step:
    return lambda raw: recipes.destroy_object(raw, 1, recipes.create_object(raw, 1, make))


def _search(session: int = 1, **wanted: Any) -> _Step:
    attrs = {getattr(ck, name): value for name, value in wanted.items()}
    return lambda raw: recipes.find_objects(raw, session, pack.template_from_dict(attrs))


def _of_a_pair(step: Callable[[dict[Any, Any]], _Step], private: bool) -> _Step:
    """``step`` with one key of a generated pair instead of an import."""

    def run(raw: Any) -> object:
        pair = recipes.gen_ec_keypair(raw, 1, b"curve")
        with pytest.MonkeyPatch.context() as patched:
            patched.setattr(recipes, "create_object", lambda *_a: pair[private])
            return step({})(raw)

    return run


def _generated(step: Callable[[dict[Any, Any]], _Step]) -> _Step:
    def run(raw: Any) -> object:
        key = recipes.gen_aes_key(raw, 1, mechanism=ck.CKM_AES_KEY_GEN)
        with pytest.MonkeyPatch.context() as patched:
            patched.setattr(recipes, "create_object", lambda *_a: key)
            return step({})(raw)

    return run


def _after_logout(step: _Step) -> _Step:
    def run(raw: Any) -> object:
        known_state.logged_in(1, None)
        return step(raw)

    return run


_TOKEN, _PRIVATE = {ck.CKA_TOKEN: True}, {ck.CKA_PRIVATE: True}
#: PKCS#11 has CK_FALSE as the default of CKA_TOKEN: to send it asks for the same.
_NO_TOKEN = {ck.CKA_TOKEN: False}
_DES3 = {ck.CKA_KEY_TYPE: ck.CKK_DES3, ck.CKA_VALUE: b"k" * 24}
_P256 = encode_named_curve_parameters("secp256r1")
_P384 = encode_named_curve_parameters("secp384r1")


def _public(params: bytes = _P256, point: bytes = b"point") -> dict[Any, Any]:
    return {
        ck.CKA_CLASS: ck.CKO_PUBLIC_KEY,
        ck.CKA_KEY_TYPE: ck.CKK_EC,
        ck.CKA_EC_PARAMS: params,
        ck.CKA_EC_POINT: point,
    }


def _ml_dsa(parameter_set: int) -> dict[Any, Any]:
    return {
        ck.CKA_CLASS: ck.CKO_PUBLIC_KEY,
        ck.CKA_KEY_TYPE: ck.CKK_ML_DSA,
        ck.CKA_PARAMETER_SET: parameter_set,
        ck.CKA_VALUE: b"v",
    }


def _new(attrs: dict[Any, Any]) -> _Step:
    return lambda raw: recipes.create_object(raw, 1, attrs)


_LISTED = {ck.CKA_ALLOWED_MECHANISMS: [ck.CKM_AES_CBC]}
_READ_ONLY = 2


@pytest.mark.parametrize(
    ("function", "first", "second", "same"),
    [
        ("C_CreateObject", _import(), _import(CKA_VALUE=b"w", CKA_LABEL="other"), True),
        ("C_CreateObject", _import(), _import(CKA_TOKEN=False), True),
        ("C_CreateObject", _import(CKA_TOKEN=False), _import(), True),
        ("C_CreateObject", _import(), _import(CKA_ID=b"1", CKA_MODIFIABLE=False), True),
        ("C_CreateObject", _import(), _import(CKA_TRUSTED=True), False),
        ("C_CreateObject", _import(CKA_TRUSTED=True), _import(), False),
        ("C_CreateObject", _import(CKA_COPYABLE=True), _import(CKA_DESTROYABLE=True), True),
        ("C_CreateObject", _import(CKA_TRUSTED=True), _import(CKA_TRUSTED=False), True),
        ("C_CreateObject", _import(), _import(CKA_TOKEN=True), False),
        ("C_CreateObject", _import(), _import(CKA_PRIVATE=True), False),
        ("C_CreateObject", _import(), _import(_READ_ONLY), False),
        ("C_CreateObject", _import(), _after_logout(_import()), False),
        (
            "C_CreateObject",
            _import(CKA_CLASS=ck.CKO_CERTIFICATE, CKA_CERTIFICATE_TYPE=ck.CKC_X_509),
            _import(CKA_CLASS=ck.CKO_CERTIFICATE, CKA_CERTIFICATE_TYPE=ck.CKC_WTLS),
            False,
        ),
        ("C_CreateObject", _new(_public()), _new(_public(point=b"other")), True),
        ("C_CreateObject", _new(_public()), _new(_public(_P384)), False),
        ("C_CreateObject", _new(_public()), _new(_public(b"malformed")), True),
        ("C_CreateObject", _new(_public(b"malformed")), _new(_public()), False),
        ("C_CreateObject", _new(_ml_dsa(1)), _new(_ml_dsa(99)), True),
        ("C_CreateObject", _new(_ml_dsa(1)), _new(_ml_dsa(1) | {ck.CKA_VALUE: b"w"}), True),
        ("C_CreateObject", _new(_ml_dsa(1)), _new(_ml_dsa(2)), False),
        ("C_CopyObject", _copy(_public(), {}), _copy(_public(), {}), True),
        ("C_CopyObject", _copy(_public(), {}), _copy(_public(_P384), {}), False),
        ("C_SetAttributeValue", _set(_public()), _set(_public(_P384)), False),
        ("C_DestroyObject", _destroy(_public()), _destroy(_public(_P384)), False),
        ("C_DestroyObject", _destroy(_ml_dsa(1)), _destroy(_ml_dsa(2)), False),
        ("C_CopyObject", _copy(_aes(), {}), _generated(_plain_copy), False),
        ("C_CopyObject", _generated(_plain_copy), _generated(_plain_copy), True),
        ("C_DestroyObject", _destroy(_aes()), _generated(_destroy), False),
        ("C_DestroyObject", _generated(_destroy), _generated(_destroy), True),
        ("C_CopyObject", _copy(_aes(), {}), _copy(_aes(b"n" * 16), {}), True),
        ("C_CopyObject", _copy(_aes(), {}), _copy(_data(), {}), False),
        ("C_CopyObject", _copy(_aes(), {}), _copy(_aes() | _TOKEN, {}), False),
        ("C_CopyObject", _copy(_aes(), {}), _copy(_aes(), _TOKEN), False),
        ("C_CopyObject", _copy(_aes(), {}), _copy(_aes() | _TOKEN, _NO_TOKEN), False),
        ("C_CopyObject", _copy(_aes(), {}), _copy(_aes(), _PRIVATE), False),
        ("C_CopyObject", _copy(_aes(), {}), _copy(_aes() | _NO_TOKEN, {}), True),
        ("C_CopyObject", _copy(_aes(), {}), _copy(_aes(), _NO_TOKEN), True),
        ("C_CopyObject", _copy(_aes() | _PRIVATE, {}), _copy(_aes() | _PRIVATE, _PRIVATE), True),
        ("C_CopyObject", _copy(_aes(), {}), _copy(_aes() | _DES3, {}), False),
        ("C_CopyObject", _copy(_aes(), {}), _copy(_aes(), _LISTED), False),
        ("C_SetAttributeValue", _set(_data()), _set(_data("other")), True),
        ("C_SetAttributeValue", _set(_data()), _set(_data() | _NO_TOKEN), True),
        ("C_SetAttributeValue", _set(_data()), _set(_aes()), False),
        ("C_SetAttributeValue", _set(_aes()), _set(_aes() | _DES3), False),
        ("C_SetAttributeValue", _set(_aes()), _generated(_set), False),
        ("C_SetAttributeValue", _generated(_set), _generated(_set), True),
        ("C_SetAttributeValue", _set(_aes()), _set(_aes(), ck.CKA_ID), False),
        ("C_SetAttributeValue", _of_a_pair(_set, True), _of_a_pair(_set, True), True),
        ("C_SetAttributeValue", _of_a_pair(_set, True), _of_a_pair(_set, False), False),
        ("C_DestroyObject", _destroy(_data()), _destroy(_data("other")), True),
        ("C_DestroyObject", _destroy(_data()), _destroy(_aes()), False),
        ("C_DestroyObject", _destroy(_aes()), _destroy(_aes() | _DES3), False),
        ("C_DestroyObject", _destroy(_data()), _destroy(_data() | _TOKEN), False),
        ("C_FindObjectsInit", _search(), _search(), True),
        ("C_FindObjectsInit", _search(), _search(_READ_ONLY), False),
        ("C_FindObjectsInit", _search(), _search(CKA_LABEL="x"), True),
        ("C_FindObjectsInit", _search(), _search(CKA_CLASS=ck.CKO_DATA), False),
        (
            "C_FindObjectsInit",
            _search(CKA_CLASS=ck.CKO_DATA),
            _search(CKA_CLASS=ck.CKO_DATA, CKA_LABEL="x"),
            True,
        ),
        (
            "C_FindObjectsInit",
            _search(CKA_CLASS=ck.CKO_DATA),
            _search(CKA_CLASS=ck.CKO_SECRET_KEY),
            False,
        ),
        ("C_FindObjectsInit", _search(), _search(CKA_TRUSTED=True), False),
        ("C_FindObjectsInit", _search(), _after_logout(_search()), False),
    ],
)
def test_only_the_same_request_contradicts(
    monkeypatch: pytest.MonkeyPatch, function: str, first: _Step, second: _Step, same: bool
) -> None:
    module = _Module()
    raw = through_the_call_layer(module)
    known_state.session_opened(_READ_ONLY, 0, False)
    notes: list[dict[str, str]] = []
    monkeypatch.setattr(rv, "_request_log", None)
    rv.share_requests(notes.append)
    first(raw)
    module.left[function] = 0
    with pytest.raises(rv.CkrAssertionError) as refused:
        second(raw)
    call = refused.value.missing
    assert call is not None and call.function == function
    # The other files of the run are told of both, so that they come to the same answer.
    told = [note[rv.ACCEPTED] for note in notes if rv.ACCEPTED in note]
    assert (rv.request_digest(call) in told) is same
    assert refused.value.accepted_before is same
    if not same:
        assert notes[-1][rv.ASSUMED_NEVER] == rv.request_digest(call)


def test_an_object_of_somebody_else_says_nothing() -> None:
    """Nobody here knows what it is, so the call of one is not compared with another."""
    module = _Module()
    raw = through_the_call_layer(module)
    module.objects |= {7: {}, 8: {}}
    recipes.destroy_object(raw, 1, 7)
    module.left["C_DestroyObject"] = 0
    with pytest.raises(rv.CkrAssertionError) as refused:
        recipes.destroy_object(raw, 1, 8)
    assert not refused.value.accepted_before and refused.value.unless_before == ()


def test_a_session_that_nobody_knows_says_nothing() -> None:
    module = _Module(C_FindObjectsInit=1, C_CreateObject=1)
    raw = through_the_call_layer(module)
    for first, second in ((_search(99), _search(99)), (_import(99), _import(99, CKA_VALUE=b"w"))):
        first(raw)
        with pytest.raises(rv.CkrAssertionError) as refused:
            second(raw)
        assert refused.value.missing is not None and refused.value.missing.session is None
        assert not refused.value.accepted_before and refused.value.unless_before == ()
        assert not missing_call(refused.value.missing).worked


def test_the_handle_of_a_destroyed_object_tells_nothing_about_the_next() -> None:
    raw = through_the_call_layer(_Module())
    handle = recipes.create_object(raw, 1, _data())
    assert known_state.object_facts[handle].object_class == ck.CKO_DATA
    recipes.destroy_object(raw, 1, handle)
    assert handle not in known_state.object_facts


def test_a_copy_is_known_like_its_source() -> None:
    raw = through_the_call_layer(_Module())
    source = recipes.create_object(raw, 1, _data() | _PRIVATE)
    copy = recipes.copy_object(raw, 1, source, _TOKEN)
    assert known_state.object_facts[copy] == (ck.CKO_DATA, None, 1, 1, None, False)


def test_only_a_known_curve_or_parameter_set_has_a_name() -> None:
    names = [
        recipes.import_call(1, attrs).parameters
        for attrs in (_public(), _ml_dsa(3), _public(b"x" * 500), _ml_dsa(99), _aes())
    ]
    assert names == ["secp256r1", "CKP_ML_DSA_87", None, None, None]


def test_the_type_of_a_generated_key_is_that_of_its_mechanism() -> None:
    made = {
        ck.CKM_AES_KEY_GEN: ck.CKK_AES,
        ck.CKM_GENERIC_SECRET_KEY_GEN: ck.CKK_GENERIC_SECRET,
        ck.CKM_SHA256_KEY_GEN: ck.CKK_SHA256_HMAC,
        ck.CKM_RSA_PKCS_KEY_PAIR_GEN: ck.CKK_RSA,
        ck.CKM_RSA_X9_31_KEY_PAIR_GEN: ck.CKK_RSA,
        ck.CKM_EC_KEY_PAIR_GEN: ck.CKK_EC,
        ck.CKM_EC_EDWARDS_KEY_PAIR_GEN: ck.CKK_EC_EDWARDS,
        ck.CKM_DH_PKCS_KEY_PAIR_GEN: ck.CKK_DH,
        ck.CKM_X9_42_DH_KEY_PAIR_GEN: ck.CKK_X9_42_DH,
        ck.CKM_ML_DSA_KEY_PAIR_GEN: ck.CKK_ML_DSA,
        ck.CKM_TLS_PRE_MASTER_KEY_GEN: None,
        None: None,
    }
    assert {each: recipes._type_made_by(each) for each in made} == made


def test_the_keys_of_a_pair_are_known_like_imported_ones() -> None:
    raw = through_the_call_layer(_Module())
    made = recipes.gen_ec_keypair(raw, 1, _P256, private_attrs=_PRIVATE | _TOKEN)
    assert [known_state.object_facts[key] for key in made] == [
        (ck.CKO_PUBLIC_KEY, ck.CKK_EC, 0, None, "secp256r1", True),
        (ck.CKO_PRIVATE_KEY, ck.CKK_EC, 1, 1, "secp256r1", True),
    ]


def test_the_generated_key_instead_of_an_import_is_known(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = through_the_call_layer(_Module())
    monkeypatch.setattr(_generated_key, "told_attribute", lambda *_a: 16)
    key = _generated_key._generate(raw, 1, int(ck.CKK_AES), 16, _aes())
    assert key is not None
    assert known_state.object_facts[key] == (ck.CKO_SECRET_KEY, ck.CKK_AES, 0, None, None, True)


def test_a_template_that_python_does_not_own_is_not_read() -> None:
    raw = through_the_call_layer(_Module())
    made = recipes.create_object(raw, 1, _data())
    label = pack.template(pack.attr_bytes(ck.CKA_LABEL, b"x"))
    pointer = ctypes.cast(label.array, ctypes.POINTER(ck.CK_ATTRIBUTE))
    its_class = (ck.CK_ATTRIBUTE * 1)(ck.CK_ATTRIBUTE(ck.CKA_CLASS, None, 8))
    calls = [
        ("C_SetAttributeValue", (1, made, pointer, 1)),
        ("C_SetAttributeValue", (1, made, label.array, 2)),
        ("C_FindObjectsInit", (1, pointer, 1)),
        ("C_FindObjectsInit", (1, None, 5)),
        ("C_FindObjectsInit", (1, its_class, 1)),
    ]
    assert [api._about(name, args) for name, args in calls] == [None] * len(calls)


# --- Numbers of objects that are used again ----------------------------------------------


def test_the_number_of_an_object_in_another_slot_tells_nothing() -> None:
    through_the_call_layer(_Module())
    known_state.session_opened(5, 9, True)
    known_state.new_handle(5, 7)
    known_state.object_facts[7] = known_state.ObjectFacts(ck.CKO_DATA, None, 1, None)
    assert api._about("C_DestroyObject", (5, 7)) is not None
    assert api._about("C_DestroyObject", (1, 7)) is None


@pytest.mark.parametrize(
    ("attrs", "stays"),
    [
        (_PRIVATE, False),
        ({}, False),  # the module may have made it private
        ({ck.CKA_PRIVATE: False}, True),
        (_PRIVATE | _TOKEN, True),
    ],
)
def test_a_logout_ends_the_private_session_objects(attrs: dict[Any, Any], stays: bool) -> None:
    raw = through_the_call_layer(_Module())
    handle = recipes.create_object(raw, 1, _data() | attrs)
    known_state.session_opened(5, 9, True)
    known_state.logged_in(5, None)  # of another slot
    assert handle in known_state.object_facts
    known_state.logged_in(1, None)
    assert (handle in known_state.object_facts) is stays


def test_an_object_that_a_search_found_is_not_the_one_made_before() -> None:
    known_state.object_facts[7] = known_state.ObjectFacts(ck.CKO_DATA, None, 0, None)
    known_state.objects_found(1, [7])
    assert not known_state.object_facts


@pytest.mark.parametrize("slot", [None, 0])
def test_nothing_is_known_after_all_sessions_are_closed(slot: int | None) -> None:
    known_state.object_facts[7] = known_state.ObjectFacts(ck.CKO_DATA, None, 0, None)
    known_state.all_sessions_closed(slot)
    assert not known_state.object_facts


# --- A call that is not known, and a refusal of something else -----------------------------


def test_an_unknown_call_equals_no_other_one() -> None:
    notes: list[dict[str, str]] = []
    rv.share_requests(notes.append)
    unknown = rv.ObjectCall("C_FindObjectsInit")
    rv.ever_accepted.add(unknown)
    assert not rv.same_was_accepted(unknown) and not notes


@pytest.mark.parametrize("worked", [True, False])
def test_a_step_that_can_be_left_out_is_compared(worked: bool) -> None:
    notes: list[dict[str, str]] = []
    call = rv.ObjectCall("C_FindObjectsInit", session=(-1, True, None))
    if worked:
        rv.note_object_call(call)
    rv.share_requests(notes.append)
    clear_notes()
    assert recipes.function_is_missing(NO, call) is not worked
    assert [rv.ASSUMED_NEVER in note for note in notes] == ([] if worked else [True])
    assert len(get_notes()) == (not worked)


def test_the_note_says_that_an_unknown_call_was_not_compared() -> None:
    clear_notes()
    assert recipes.function_is_missing(NO, rv.ObjectCall("C_DestroyObject"))
    (told,) = get_notes()
    assert "not compared with earlier calls" in told.description


def test_a_device_error_after_a_refused_import_is_no_missing_function() -> None:
    """The last error counts: the test went on after the import, and then something broke."""
    rs = session(_Module(C_CreateObject=0))

    def run() -> None:
        try:
            recipes.create_object(rs.raw, 1, _data())
        except rv.CkrAssertionError:
            rv.expect_rv(int(ck.CKR_DEVICE_ERROR), ck.CKR_OK, operation="C_SignInit")

    with pytest.raises(rv.CkrAssertionError) as broken:
        run()
    assert isinstance(broken.value.__context__, rv.CkrAssertionError)
    assert broken.value.__context__.missing is not None
    assert missing_function(broken.value) is None


def test_the_skip_names_the_call_that_worked() -> None:
    calls = [rv.ObjectCall("C_CreateObject", None, each) for each in (0, 1, 2)]
    first, *others = (MissingCall(call, call.object_class == 1) for call in calls)
    with pytest.raises(pytest.skip.Exception) as skipped:
        skip_missing("no object", first, *others)
    assert str(skipped.value) == f"no object {tag(calls[1])}"
    assert len(classification.get_records()) == 1


@pytest.mark.parametrize("known", [True, False])
def test_a_probe_tells_what_was_refused(known: bool) -> None:
    """The probe says which call it was. Without that nothing is compared."""
    raw = through_the_call_layer(_Module(C_FindObjectsInit=1))
    _search()(raw)
    with pytest.raises(rv.CkrAssertionError) as refused:
        _search(1 if known else 99)(raw)
    if not known:
        assert refused.value.missing == rv.ObjectCall("C_FindObjectsInit")
    line = refused_call_line(refused.value, None)
    rebuilt = refused_call_from(line)
    if known:  # it worked before: the parent does not excuse the end of the probe
        assert rebuilt is None
        rv.ever_accepted.clear()
        rebuilt = refused_call_from(line)
    assert rebuilt is not None and rebuilt.missing == refused.value.missing


@pytest.mark.parametrize(
    ("answers", "ends", "calls"),
    [([NO, NO], [True, True], 2), ([ck.CKR_TEMPLATE_INCOMPLETE] * 2, [False, False], 2)],
)
def test_the_trial_import_decides_while_nothing_was_accepted(
    answers: list[int], ends: list[bool], calls: int
) -> None:
    made: list[int] = []
    left = iter(answers)

    def create(*_args: Any) -> int:
        made.append(1)
        return int(next(left))

    rs: Any = SimpleNamespace(raw=SimpleNamespace(C_CreateObject=create), sh=1)
    for skips in ends:
        with pytest.raises(pytest.skip.Exception) if skips else nullcontext() as skipped:
            skip_unless_create_object_supported(rs)
        if skipped is not None:
            assert "[C_CreateObject: CKR_FUNCTION_NOT_SUPPORTED]" in str(skipped.value)
    assert len(made) == calls


def test_no_trial_import_once_the_module_took_an_object() -> None:
    module = _Module(C_CreateObject=1)
    recipes.create_object(session(module).raw, 1, _data())
    try:
        skip_unless_create_object_supported(session(module))
    except pytest.skip.Exception as skipped:
        pytest.fail(f"asked again: {skipped}")
    assert module.left["C_CreateObject"] == 0


# --- A refusal that is remembered keeps the answer of its time ---------------------------


def _by_certificate(rs: Any) -> None:
    x509_conftest.skip_unless_cert_storage(rs)


def _by_profile(rs: Any) -> None:
    _provisioning.skip_unless_can_create(rs, "data")


def _by_route(rs: Any) -> None:
    _provisioning.provision_data(rs, None, value=b"", attrs={}, label="x")


@pytest.mark.parametrize("worked", ["never", "before", "after"])
@pytest.mark.parametrize("skip", [_by_certificate, _by_profile, _by_route])
def test_a_remembered_refusal_is_judged_once(
    monkeypatch: pytest.MonkeyPatch, skip: _Step, worked: str
) -> None:
    """The refusal is judged where it came, and not again in each test that remembers it."""
    for cache in ("_CERT_STORAGE_SUPPORTED", "_CERT_STORAGE_MISSING", "_CERT_STORAGE_VENDOR_CODE"):
        monkeypatch.setattr(x509_conftest, cache, {})
    monkeypatch.setattr(_provisioning, "_PROFILE_CACHE", {})
    monkeypatch.setattr(_provisioning, "external_provision", lambda *_a, **_k: None)
    accepted: list[Any] = []
    real = recipes._set_missing

    def note(exc: rv.CkrAssertionError, call: rv.ObjectCall) -> None:
        accepted.append(call)
        if worked == "before":
            rv.note_object_call(call)
        real(exc, call)

    monkeypatch.setattr(recipes, "_set_missing", note)
    rs = session(_Module(C_CreateObject=0))
    notes: list[dict[str, str]] = []
    for turn in range(2):
        classification.clear()
        notes.clear()
        rv.share_requests(notes.append)  # as in another test
        with pytest.raises(pytest.skip.Exception) as skipped:
            skip(rs)
        assert "CKR_FUNCTION_NOT_SUPPORTED]" in str(skipped.value)
        records = [each.reason for each in classification.get_records()]
        assert records == (["self_contradiction"] if worked == "before" else [])
        # Another test may contradict the refusal where it came, and only there.
        told = any(rv.ASSUMED_NEVER in note for note in notes)
        assert told is (turn == 0 and worked != "before")
        if worked == "after" and turn == 0:
            for call in accepted:
                rv.note_object_call(call)
    assert accepted and rs.raw.left["C_CreateObject"] == -len(accepted)  # asked only once


# --- An earlier contradiction wins over a later refusal ---------------------------------


def _wrap(rs: Any) -> None:
    test_ckr_wrap.TestWrapKeyErrors().test_wrapping_key_type_inconsistent(rs, False)


def _verify(rs: Any) -> None:
    test_ckr_verify.TestVerifyErrors().test_hmac_signature_wrong_length(rs, False)


def _cross(rs: Any) -> None:
    test_crossverify.TestHMACCrossVerify().test_hmac_sha256(rs)


def _mac(rs: Any) -> None:
    (mac,) = [each for each in test_ckr_verify._MACS if each.name == "SHA256_HMAC"]
    test_ckr_verify._import_mac_key(rs, mac)


def _stream(rs: Any) -> None:
    test_multipart_streaming._import_hmac_key(rs, b"k" * 32)


def _curve(rs: Any) -> None:
    test = test_curve_oid_confusion.TestMalformedECPoint()
    test.test_malformed_ec_point_import(rs, "secp256r1", "off_curve")


_VECTOR: dict[str, Any] = {
    "tcId": 1,
    "key": "6b" * 32,
    "msg": "00",
    "tag": "00" * 32,
    "result": "valid",
    "_group": {"tagSize": 256},
    "_fallback_type": int(ck.CKK_GENERIC_SECRET),
}


def _vector(rs: Any) -> None:
    vector = _VECTOR | {"_mechanism": ck.CKM_SHA512_HMAC, "_key_type": int(ck.CKK_SHA512_HMAC)}
    test_wycheproof_hmac.test_hmac_wycheproof(rs, "1", vector)


def _vector_sha256(rs: Any) -> None:
    config: Any = SimpleNamespace(key_inject="auto")
    test_wycheproof.TestHMACSHA256Wycheproof().test_hmac_sha256(rs, config, _VECTOR)


@pytest.mark.parametrize("code", [ck.CKR_TEMPLATE_INCONSISTENT, ck.CKR_FUNCTION_NOT_SUPPORTED])
@pytest.mark.parametrize(
    "run", [_wrap, _verify, _cross, _mac, _stream, _curve, _vector, _vector_sha256]
)
def test_the_key_that_it_took_before_is_a_finding(run: Callable[[Any], None], code: int) -> None:
    """The first form of the key worked before. The refusal of the second must not hide that."""

    class Module(_Module):
        refuses = False
        taken: list[Attributes] = []

        def add(self, attributes: Attributes, out: Any, operation: str) -> int:
            if operation == "C_CreateObject" and not self.refuses:
                self.taken.append(attributes)
            elif operation == "C_GenerateKey" or self.refuses:
                return int(code)
            return super().add(attributes, out, operation)

        def __getattr__(self, name: str) -> Any:
            if not name.startswith("C_"):
                raise AttributeError(name)
            return lambda *_a: NO

    rs = session(Module())
    with suppress(BaseException):  # the module can do no more than the import
        run(rs)
    assert rs.raw.taken
    classification.clear()
    rs.raw.refuses = True
    with pytest.raises(BaseException) as refused:  # noqa: B017  # also a skip
        run(rs)
    if records := classification.get_records():  # judged already, by an import of its own
        assert [record.reason for record in records] == ["self_contradiction"]
    else:
        assert isinstance(refused.value, rv.CkrAssertionError) and refused.value.accepted_before


def test_a_generated_key_stands_in_for_a_missing_import() -> None:
    class Module(_Module):
        C_WrapKey = staticmethod(lambda *_a: int(ck.CKR_WRAPPING_KEY_TYPE_INCONSISTENT))

    rs = session(Module(C_CreateObject=0))
    _wrap(rs)
    assert not rs.raw.objects and len(rs.raw.destroyed) == 2


def test_an_edwards_key_that_it_took_before_is_a_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    refusal = rv.CkrAssertionError("refused", int(ck.CKR_TEMPLATE_INCONSISTENT), "C_CreateObject")
    assert _eddsa_public_key._is_profile_reject(refusal)
    refusal.accepted_before = True
    assert not _eddsa_public_key._is_profile_reject(refusal)
    # Another form of the key is another key for C_VerifyInit: that says nothing.
    refusal.operation = "C_VerifyInit"
    assert _eddsa_public_key._is_profile_reject(refusal)


# --- Only the handle that the test made is destroyed -------------------------------------


def _key(module: _Module, label: str) -> int:
    handle = 1000 + len(module.objects)
    module.objects[handle] = {
        int(ck.CKA_CLASS): ulong(ck.CKO_SECRET_KEY),
        int(ck.CKA_LABEL): label.encode(),
    }
    return handle


@pytest.mark.parametrize("blind", [False, True], ids=["search", "search-ignores-the-template"])
def test_the_object_of_somebody_else_stays(monkeypatch: pytest.MonkeyPatch, blind: bool) -> None:
    module = _Module()
    theirs = _key(module, "theirs")
    if blind:
        monkeypatch.setattr(module, "matches", lambda _wanted: list(module.objects))
    monkeypatch.setattr(
        test_resource,
        "_aes_resource_key",
        lambda _rs, attrs: _key(module, attrs[ck.CKA_LABEL]),
    )
    run = test_resource.TestBulkOperations().test_100_keys_coexist
    if blind:
        with pytest.raises(AssertionError):
            run(session(module))
    else:
        run(session(module))
    assert theirs in module.objects and theirs not in module.destroyed


def test_keys_that_stay_show_the_missing_destroy(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module(C_DestroyObject=0)
    monkeypatch.setattr(
        test_resource,
        "_aes_resource_key",
        lambda _rs, attrs: _key(module, attrs[ck.CKA_LABEL]),
    )
    with pytest.raises(rv.CkrAssertionError) as refused:
        test_resource.TestBulkOperations().test_100_keys_coexist(session(module))
    assert refused.value.missing == rv.ObjectCall("C_DestroyObject")


@pytest.mark.parametrize("searches", [True, False])
def test_data_is_removed_with_or_without_a_search(searches: bool) -> None:
    module = _Module(**({} if searches else {"C_FindObjectsInit": 0}))
    other = recipes.create_object(session(module).raw, 1, _data("other"))
    mine = recipes.create_object(session(module).raw, 1, _data("mine"))
    test_object_visibility._remove_data(module, 1, "mine", mine)
    assert set(module.objects) == {other}


def test_the_token_object_of_a_public_session_is_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module()
    module.C_Logout = lambda _sh: int(ck.CKR_OK)  # type: ignore[attr-defined]
    monkeypatch.setattr(test_access_levels, "open_in_place", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_access_levels, "close_session_quietly", lambda *_a: None)
    test = test_access_levels.TestPublicSessionRestrictions()
    test.test_public_can_create_non_private_data(session(module), SimpleNamespace(pin="1234"))
    assert not module.objects and len(module.destroyed) == 1


def test_destroy_object_reports_a_refusal() -> None:
    with pytest.raises(rv.CkrAssertionError):
        recipes.destroy_object(session(_Module(C_DestroyObject=0)).raw, 1, 7)


# --- Smaller things ------------------------------------------------------------------------


@pytest.mark.parametrize("private", [False, True])
def test_only_private_keys_are_a_finding_without_a_login(
    monkeypatch: pytest.MonkeyPatch, private: bool
) -> None:
    class NeedsLogin(_Module):
        def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
            info._obj.flags = int(ck.CKF_LOGIN_REQUIRED)
            return int(ck.CKR_OK)

    module = NeedsLogin()
    module.objects[5] = {
        int(ck.CKA_CLASS): ulong(ck.CKO_PRIVATE_KEY),
        int(ck.CKA_PRIVATE): bytes([private]),
    }
    monkeypatch.setattr(state_machine, "open_in_place", lambda *_a, **_k: 7)
    monkeypatch.setattr(state_machine, "log_out", lambda *_a: None)
    public = {"state": int(ck.CKS_RW_PUBLIC_SESSION)}
    monkeypatch.setattr(state_machine, "get_session_info", lambda *_a: public)
    monkeypatch.setattr(state_machine, "close_session_quietly", lambda *_a: None)
    test = state_machine.TestLoginStateTransitions().test_open_session_is_public
    if private:
        with pytest.raises(pytest.fail.Exception):
            test(session(module), None)
    else:
        test(session(module), None)


@pytest.mark.parametrize("operation", ["C_CreateObject", "C_GenerateKey"])
def test_only_a_missing_import_is_taken_out_of_a_skip(operation: str) -> None:
    refusal = rv.CkrAssertionError("refused", NO, operation)

    def import_key() -> int:
        try:
            raise refusal
        except rv.CkrAssertionError:
            pytest.skip("no key")

    is_import = operation == "C_CreateObject"
    with pytest.raises(rv.CkrAssertionError if is_import else pytest.skip.Exception):
        _generated_key._import(import_key)


class _EqualDataOnce(_Module):
    """Refuses an object while another one has the same value, whatever its label."""

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        value = attributes[int(ck.CKA_VALUE)]
        if any(each[int(ck.CKA_VALUE)] == value for each in self.objects.values()):
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        return super().add(attributes, out, operation)


def test_several_objects_have_values_of_their_own() -> None:
    """Labels of the same length count as the same request, so a refusal would be a finding."""
    rs = session(_EqualDataOnce())
    test_data_objects.TestDataObjectDestroy().test_create_destroy_multiple(rs)
    test_data_objects.TestDataObjectSearch().test_search_by_application(rs)
    assert rs.raw._next_handle == 100 + 5 + 2
    test_protocol_edge_cases.TestResourceExhaustion().test_many_data_objects(rs)
    assert rs.raw._next_handle == 100 + 5 + 2 + 100 and not rs.raw.objects
