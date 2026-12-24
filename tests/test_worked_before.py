"""A module that says it lacks a function which it had earlier in the run is not believed.

A function that the module never had costs only the tests about it: they are skips that name
it. The module here keeps real objects, so the answers take the way of a real run.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check._plugin_report_attach import _name_missing_function
from pkcs11_check.raw import recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import (
    _eddsa_public_key,
    _generated_key,
    test_access_levels,
    test_crossverify,
    test_data_objects,
    test_object_visibility,
    test_protocol_edge_cases,
    test_resource,
)
from pkcs11_check.testcases import test_session_state_machine as state_machine
from pkcs11_check.testcases._import_negotiation import (
    create_object_negotiated,
    reset_import_negotiation_cache,
)
from pkcs11_check.testcases.ckr import test_ckr_verify, test_ckr_wrap
from tests._scripted_objects import Attributes, ObjectStore, session, ulong

NO = int(ck.CKR_FUNCTION_NOT_SUPPORTED)


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(rv, "ever_accepted", set())
    monkeypatch.setattr(recipes, "ever_accepted", rv.ever_accepted)
    monkeypatch.setattr(rv.last_call, "seen", None)
    reset_import_negotiation_cache()
    classification.clear()
    yield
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

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        self.destroyed.append(handle)
        if self._is_out("C_DestroyObject"):
            return NO
        return super().C_DestroyObject(session, handle)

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
    assert refused.value.missing == rv.object_kind(int(ck.CKO_SECRET_KEY), int(ck.CKK_AES))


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


# --- An earlier contradiction wins over a later refusal ---------------------------------


def _wrap(rs: Any) -> None:
    test_ckr_wrap.TestWrapKeyErrors().test_wrapping_key_type_inconsistent(rs, False)


def _verify(rs: Any) -> None:
    test_ckr_verify.TestVerifyErrors().test_hmac_signature_wrong_length(rs, False)


def _cross(rs: Any) -> None:
    test_crossverify.TestHMACCrossVerify().test_hmac_sha256(rs)


@pytest.mark.parametrize("code", [ck.CKR_TEMPLATE_INCONSISTENT, ck.CKR_FUNCTION_NOT_SUPPORTED])
@pytest.mark.parametrize("run", [_wrap, _verify, _cross], ids=["wrap", "verify", "crossverify"])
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
    with pytest.raises(BaseException):  # noqa: B017  # the module can do no more than the import
        run(rs)
    assert rs.raw.taken
    rs.raw.refuses = True
    with pytest.raises(BaseException) as refused:  # noqa: B017  # also a skip
        run(rs)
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
    assert refused.value.missing == ("C_DestroyObject", None)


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
    module = _Module()
    module.objects[5] = {
        int(ck.CKA_CLASS): ulong(ck.CKO_PRIVATE_KEY),
        int(ck.CKA_PRIVATE): bytes([private]),
    }
    monkeypatch.setattr(state_machine, "open_in_place", lambda *_a, **_k: 7)
    monkeypatch.setattr(state_machine, "_logout_safe", lambda *_a: None)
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
