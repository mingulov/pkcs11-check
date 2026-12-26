"""A forbidden request that is refused with a code that does not fit is an expected failure."""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._probes import ckr_dual as dual_probe
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._wrong_refusal import made_with_label, refuses_the_request
from pkcs11_check.testcases.ckr import (
    test_ckr_dual,
    test_ckr_session,
    test_ckr_slot_token,
    test_ckr_state,
    test_ckr_universal,
)
from pkcs11_check.testcases.security import test_api_security, test_handle_reuse, test_tookan
from pkcs11_check.testcases.x509 import test_limbo_import
from tests._scripted_objects import ObjectStore, through_the_call_layer

_VENDOR = 0x80000001
_WRONG = [int(ck.CKR_ARGUMENTS_BAD), int(ck.CKR_FUNCTION_FAILED), int(ck.CKR_GENERAL_ERROR)]
_GONE = [
    int(ck.CKR_SESSION_HANDLE_INVALID),
    int(ck.CKR_OBJECT_HANDLE_INVALID),
    int(ck.CKR_DEVICE_ERROR),
    int(ck.CKR_HOST_MEMORY),
    int(ck.CKR_TOKEN_RESOURCE_EXCEEDED),
    int(ck.CKR_FIPS_SELF_TEST_FAILED),
    int(ck.CKR_LIBRARY_LOAD_FAILED),
    int(ck.CKR_TOKEN_NOT_RECOGNIZED),
    int(ck.CKR_TOKEN_NOT_INITIALIZED),
    int(ck.CKR_SESSION_COUNT),
    int(ck.CKR_PENDING),
    int(ck.CKR_FUNCTION_CANCELED),
]


@pytest.fixture(autouse=True)
def _no_records() -> None:
    C.clear()


def _outcome(check: Callable[[], object]) -> str:
    """The verdict, and "raised" for an error that no record explains."""
    try:
        check()
    except pytest.xfail.Exception:
        return "xfail"
    except pytest.fail.Exception:
        return "fail"
    except AssertionError:
        return "raised"
    return max((record.outcome for record in C.get_records()), default="pass")


class _Refuses(ObjectStore):
    """Refuses to read a value, to change a key or to copy it, each with ``code``."""

    def __init__(
        self,
        code: int,
        *,
        writes: bool = False,
        changes: bool = False,
        unavailable: bool = False,
    ) -> None:
        super().__init__()
        self.code, self.writes, self.changes = code, writes, changes
        self.unavailable = unavailable

    def C_GetAttributeValue(self, s: int, handle: int, template: Any, count: int) -> int:  # noqa: N802
        template = [template._obj] if hasattr(template, "_obj") else template
        if handle not in self.objects:
            return self.code
        if int(template[0].type) != int(ck.CKA_VALUE):
            return super().C_GetAttributeValue(s, handle, template, count)
        if self.writes and template[0].pValue:
            self.objects[handle].pop(int(ck.CKA_SENSITIVE), None)
            super().C_GetAttributeValue(s, handle, template, count)
        if self.unavailable:
            template[0].ulValueLen = ck.CK_UNAVAILABLE_INFORMATION
        return self.code

    def C_SetAttributeValue(self, s: int, handle: int, template: Any, count: int) -> int:  # noqa: N802
        if self.changes:
            super().C_SetAttributeValue(s, handle, template, count)
        return self.code

    def C_CopyObject(self, *_args: Any) -> int:  # noqa: N802
        return self.code


def _packed(value: bool | str) -> bytes:
    return value.encode() if isinstance(value, str) else bytes([value])


def _session(module: ObjectStore, monkeypatch: pytest.MonkeyPatch) -> Any:
    raw = through_the_call_layer(module)
    rs = SimpleNamespace(raw=raw, sh=1, slot_id=0, has_mechanism=lambda _name: True)

    def generate(_rs: Any, *_args: Any, attrs: dict[Any, Any], **_kwargs: Any) -> int:
        made = SimpleNamespace(_obj=SimpleNamespace(value=0))
        values = {int(key): _packed(value) for key, value in attrs.items()}
        module.add(values | {int(ck.CKA_VALUE): b"k" * 16}, made, "C_GenerateKey")
        return int(made._obj.value)

    rs.generate = generate
    monkeypatch.setattr(test_api_security, "_gen_api_security_aes_key", generate)
    monkeypatch.setattr(test_handle_reuse, "_aes_handle_reuse_key", generate)
    return rs


_READS = [
    test_api_security.TestSensitiveExtraction().test_sensitive_key_value_not_readable,
    test_api_security.TestKeyUsageRestrictions().test_non_extractable_enforced,
]
_CHANGES = [
    test_api_security.TestAttributeEscalation().test_extractable_cannot_be_set_true,
    test_api_security.TestAttributeEscalation().test_sensitive_cannot_be_set_false,
]
_COPIES = [
    test_api_security.TestAttributeLaunderingViaCopy().test_copy_cannot_escalate_extractable,
    test_api_security.TestAttributeLaunderingViaCopy().test_copy_cannot_downgrade_sensitive,
]
_DESTROYED = [test_handle_reuse.TestHandleReuseAfterDestroy().test_get_attribute_after_destroy]


@pytest.mark.parametrize("code", _WRONG, ids=hex)
@pytest.mark.parametrize(
    "check", [*_READS, *_CHANGES, *_COPIES, *_DESTROYED], ids=lambda check: check.__name__
)
def test_only_the_code_is_wrong(monkeypatch: pytest.MonkeyPatch, check: Any, code: int) -> None:
    if check in _DESTROYED and code == ck.CKR_FUNCTION_FAILED:
        pytest.skip("this test takes that code for a right one")
    assert _outcome(lambda: check(_session(_Refuses(code), monkeypatch))) == "xfail"
    (record,) = C.get_records()
    assert (record.reason, record.severity) == ("nonspec_reject", "LOW")
    assert record.actual_ckr == ckr_name(code)


@pytest.mark.parametrize("code", _GONE, ids=hex)
@pytest.mark.parametrize("check", [*_READS, *_CHANGES, *_COPIES], ids=lambda c: c.__name__)
def test_a_lost_session_or_key_is_no_refusal(
    monkeypatch: pytest.MonkeyPatch, check: Any, code: int
) -> None:
    assert _outcome(lambda: check(_session(_Refuses(code), monkeypatch))) == "raised"


@pytest.mark.parametrize("check", _READS, ids=lambda check: check.__name__)
def test_a_value_that_comes_with_a_wrong_code(monkeypatch: pytest.MonkeyPatch, check: Any) -> None:
    module = _Refuses(_WRONG[0], writes=True)
    assert _outcome(lambda: check(_session(module, monkeypatch))) == "fail"
    assert C.get_records()[0].reason == "self_contradiction"


@pytest.mark.parametrize("check", _CHANGES, ids=lambda check: check.__name__)
def test_a_refused_change_that_happened(monkeypatch: pytest.MonkeyPatch, check: Any) -> None:
    for code in (*_WRONG, _VENDOR):
        C.clear()
        module = _Refuses(code, changes=True)
        assert _outcome(lambda module=module: check(_session(module, monkeypatch))) == "fail"
        (record,) = C.get_records()
        assert (record.reason, record.severity) == ("self_contradiction", "CRITICAL")
        assert "it had an effect all the same" in record.summary


@pytest.mark.parametrize("check", _CHANGES, ids=lambda check: check.__name__)
def test_a_refused_change_that_cannot_be_read(monkeypatch: pytest.MonkeyPatch, check: Any) -> None:
    """The attribute is not known any more. That is no proof that it is as before."""

    class Hides(_Refuses):
        def C_GetAttributeValue(self, s: int, handle: int, template: Any, count: int) -> int:  # noqa: N802
            template[0].ulValueLen = ck.CK_UNAVAILABLE_INFORMATION
            return int(ck.CKR_ATTRIBUTE_TYPE_INVALID)

    assert _outcome(lambda: check(_session(Hides(_WRONG[2]), monkeypatch))) == "fail"
    (record,) = C.get_records()
    assert (record.reason, record.severity) == ("probe_incomplete", "HIGH")


class _Copies(_Refuses):
    """Refuses to copy, and makes the copy (``copies``), or cannot search (``blind``)."""

    copies = blind = False

    def C_CopyObject(self, *args: Any) -> int:  # noqa: N802
        if self.copies:
            ObjectStore.C_CopyObject(self, *args)
        return self.code

    def matches(self, wanted: dict[int, bytes]) -> list[int]:
        return [] if self.blind else super().matches(wanted)


@pytest.mark.parametrize("code", [*_WRONG, _VENDOR], ids=hex)
@pytest.mark.parametrize("check", _COPIES, ids=lambda check: check.__name__)
def test_a_refused_copy_that_exists(monkeypatch: pytest.MonkeyPatch, check: Any, code: int) -> None:
    for copies, blind, reason in (
        (False, False, "nonspec_reject"),
        (True, False, "self_contradiction"),
        (False, True, "probe_incomplete"),
    ):
        C.clear()
        module = _Copies(code)
        module.copies, module.blind = copies, blind
        rs = _session(module, monkeypatch)
        wanted = "xfail" if reason == "nonspec_reject" else "fail"
        assert _outcome(lambda rs=rs: check(rs)) == wanted, reason
        if not (code == _VENDOR and wanted == "xfail"):
            assert [record.reason for record in C.get_records()] == [reason]
        assert module.objects == {}, "the copy is destroyed as well"


@pytest.mark.parametrize("copies", [False, True])
@pytest.mark.parametrize("label", [b"of the user", None], ids=["other label", "no label"])
@pytest.mark.parametrize("check", _COPIES, ids=lambda check: check.__name__)
def test_a_search_that_ignores_its_template(
    monkeypatch: pytest.MonkeyPatch, check: Any, label: bytes | None, copies: bool
) -> None:
    """It gives the key of the user too, which is no copy and has to survive the test."""

    class Everything(_Copies):
        def matches(self, wanted: dict[int, bytes]) -> list[int]:
            return list(self.objects)

    module = Everything(_WRONG[2])
    module.copies = copies
    made = SimpleNamespace(_obj=SimpleNamespace(value=0))
    users = {int(ck.CKA_SENSITIVE): b"\x00"} | ({int(ck.CKA_LABEL): label} if label else {})
    module.add(users, made, "C_CreateObject")
    assert _outcome(lambda: check(_session(module, monkeypatch))) == "fail"
    assert list(module.objects) == [made._obj.value], "only the copy is destroyed"
    (record,) = C.get_records()
    assert record.reason == ("self_contradiction" if copies else "probe_incomplete")
    assert ("the object exists" in record.summary) == copies


@pytest.mark.parametrize("shows", ["padded", "nothing"])
def test_an_object_that_does_not_show_its_label_is_no_proof_of_nothing(
    monkeypatch: pytest.MonkeyPatch, shows: str
) -> None:
    """Only the request had the label, so what a search finds by it was made by the request.

    That needs a search that obeys its template. Another one finds the objects of the user too.
    """

    class Shows(ObjectStore):
        def C_GetAttributeValue(  # noqa: N802
            self, session: int, handle: int, template: Any, count: int
        ) -> int:
            told = dict(self.objects[handle])
            label = told.pop(int(ck.CKA_LABEL))
            if shows == "padded":
                told[int(ck.CKA_LABEL)] = label.ljust(32)
            real, self.objects = self.objects, {handle: told}
            try:
                return super().C_GetAttributeValue(session, handle, template, count)
            finally:
                self.objects = real

        def matches(self, wanted: dict[int, bytes]) -> list[int]:
            return super().matches(wanted if obeys else {})

    obeys = True
    store = Shows()
    label = new_label()
    rs = _session(store, monkeypatch)
    assert made_with_label(rs, label) == ""
    made = SimpleNamespace(_obj=SimpleNamespace(value=0))
    store.add({int(ck.CKA_LABEL): label}, made, "C_CreateObject")

    if shows == "nothing":
        obeys = False
        assert made_with_label(rs, label) is None
        obeys = True
    assert made_with_label(rs, label)
    left = [] if shows == "padded" else [made._obj.value]
    assert list(store.objects) == left, "only an object that shows our label is destroyed"


def test_labels_are_new_each_time(monkeypatch: pytest.MonkeyPatch) -> None:
    for check in _COPIES:
        labels = set()

        class Notes(_Copies):
            def matches(self, wanted: dict[int, bytes], seen: set[bytes] = labels) -> list[int]:
                seen.add(wanted[int(ck.CKA_LABEL)])
                return super().matches(wanted)

        for _ in range(2):
            _outcome(lambda check=check, new=Notes: check(_session(new(_WRONG[0]), monkeypatch)))
        assert len(labels) == 2


@pytest.mark.parametrize("writes", [False, True])
@pytest.mark.parametrize("code", [*_WRONG, _VENDOR, int(ck.CKR_KEY_UNEXTRACTABLE)], ids=ckr_name)
def test_a_refused_wrap(monkeypatch: pytest.MonkeyPatch, code: int, writes: bool) -> None:
    """The wrapped key in the buffer is as good as CKR_OK for the one who can decrypt it."""

    class Wraps(_Refuses):
        def C_WrapKey(self, *args: Any) -> int:  # noqa: N802
            output, length = args[4], args[5]
            length._obj.value = 16
            if output is None:
                return int(ck.CKR_OK)
            if writes:
                output[:16] = range(16)
            return code

    module = Wraps(code)
    rs = _session(module, monkeypatch)
    rs.has_mechanism_flag = lambda *_args: True
    monkeypatch.setattr(test_api_security, "require_operational_aes_keygen", lambda _rs: None)
    monkeypatch.setattr(
        test_api_security, "_raw_gen_aes_key", lambda *_args, attrs: rs.generate(rs, attrs=attrs)
    )
    check = test_api_security.TestWrapDecryptOracle().test_wrap_decrypt_combination_prevented
    right = code == ck.CKR_KEY_UNEXTRACTABLE
    assert _outcome(lambda: check(rs)) == ("fail" if writes else "pass" if right else "xfail")
    if writes:
        assert "wrote 15 bytes into the buffer" in C.get_records()[0].summary


@pytest.mark.parametrize("leaks", [False, True])
@pytest.mark.parametrize("code", [int(ck.CKR_GENERAL_ERROR), _VENDOR], ids=hex)
def test_a_destroyed_object_that_still_gives_its_label(
    monkeypatch: pytest.MonkeyPatch, code: int, leaks: bool
) -> None:
    class Remembers(_Refuses):
        def C_GetAttributeValue(self, s: int, handle: int, template: Any, count: int) -> int:  # noqa: N802
            template = [template._obj] if hasattr(template, "_obj") else template
            if leaks and template[0].pValue:
                ctypes.memmove(template[0].pValue, b"label", 5)
            return code

    rs = _session(Remembers(code), monkeypatch)
    assert _outcome(lambda: _DESTROYED[0](rs)) == ("fail" if leaks else "xfail")


@pytest.mark.parametrize(("handle", "wanted"), [(0, "xfail"), (7, "fail"), (9, "xfail")])
def test_a_refused_session_that_exists(handle: int, wanted: str) -> None:
    closed: list[int] = []

    def open_session(*args: Any) -> int:
        args[4]._obj.value = handle
        return int(ck.CKR_GENERAL_ERROR)

    raw = SimpleNamespace(
        C_OpenSession=open_session,
        C_GetSessionInfo=lambda session, _info: 0 if session == 7 else 0xB3,
        C_CloseSession=lambda session: closed.append(session) or 0,
    )
    test = test_ckr_session.TestOpenSessionErrors().test_invalid_slot_id
    assert _outcome(lambda: test(SimpleNamespace(raw=raw, sh=1, slot_id=0))) == wanted
    assert closed == [7] * (wanted == "fail")


@pytest.mark.parametrize(
    ("trusted", "found", "wanted"),
    [
        (int(ck.CKR_GENERAL_ERROR), "only the other", "xfail"),
        (int(ck.CKR_GENERAL_ERROR), "both", "fail"),
        (int(ck.CKR_GENERAL_ERROR), "none", "fail"),
        (_VENDOR, "both", "fail"),
        (int(ck.CKR_ATTRIBUTE_READ_ONLY), "not asked", "pass"),
    ],
)
def test_a_trusted_certificate(
    monkeypatch: pytest.MonkeyPatch, trusted: int, found: str, wanted: str
) -> None:
    store = ObjectStore()
    asked: list[str] = []

    def add(_rs: Any, _der: bytes, extra_attrs: dict[Any, Any]) -> int:
        made = SimpleNamespace(_obj=SimpleNamespace(value=0))
        refused = ck.CKA_TRUSTED in extra_attrs
        if not refused or found == "both":
            store.add({int(k): _packed(v) for k, v in extra_attrs.items()}, made, "C_CreateObject")
        if refused:
            raise CkrAssertionError("C_CreateObject", rv=trusted, operation="C_CreateObject")
        return int(made._obj.value)

    def matches(wanted: dict[int, bytes]) -> list[int]:
        asked.append("search")
        return [] if found == "none" else ObjectStore.matches(store, wanted)

    monkeypatch.setattr(store, "matches", matches)
    monkeypatch.setattr(test_limbo_import, "import_cert_raw", add)
    monkeypatch.setattr(test_limbo_import, "skip_unless_cert_storage", lambda _rs: None)
    monkeypatch.setattr(test_limbo_import, "pem_to_der", lambda _pem: b"der")
    rs = SimpleNamespace(raw=through_the_call_layer(store), sh=1)
    test = test_limbo_import.TestLimboCertImport().test_import_trusted_certs
    case = {"id": "case", "trusted_certs": ["pem"]}
    assert _outcome(lambda: test(case, rs, None)) == wanted
    assert bool(asked) == (found != "not asked")
    assert store.objects == {}


@pytest.mark.parametrize(
    ("function", "check", "right", "vendor"),
    [
        (
            "C_OpenSession",
            test_ckr_session.TestOpenSessionErrors().test_invalid_slot_id,
            [ck.CKR_SLOT_ID_INVALID],
            "xfail",
        ),
        (
            "C_GetOperationState",
            test_ckr_state.TestGetOperationStateErrors().test_no_active_operation,
            [ck.CKR_OK, ck.CKR_OPERATION_NOT_INITIALIZED, ck.CKR_FUNCTION_NOT_SUPPORTED],
            "xfail",
        ),
        (
            "C_WaitForSlotEvent",
            test_ckr_slot_token.TestWaitForSlotEventErrors().test_non_blocking_no_event,
            [ck.CKR_OK, ck.CKR_NO_EVENT, ck.CKR_FUNCTION_NOT_SUPPORTED],
            "fail",  # a client that polls needs CKR_NO_EVENT
        ),
        (
            "C_GetSessionInfo",
            test_ckr_universal.TestUniversalRealTriggers().test_session_handle_invalid,
            [ck.CKR_SESSION_HANDLE_INVALID, ck.CKR_ARGUMENTS_BAD],
            "xfail",
        ),
    ],
)
def test_calls_with_a_code_of_their_own(
    function: str, check: Any, right: list[int], vendor: str
) -> None:
    for code, wanted in [
        *((int(each), "pass") for each in right),
        (int(ck.CKR_GENERAL_ERROR), "xfail"),
        (int(ck.CKR_FUNCTION_FAILED), "xfail"),
        (_VENDOR, vendor),
        (0x1234, "fail"),
    ]:
        C.clear()
        raw = SimpleNamespace(**{function: lambda *_a, code=code: code})
        assert _outcome(lambda raw=raw: check(SimpleNamespace(raw=raw, sh=1, slot_id=0))) == wanted
        assert len(C.get_records()) == (wanted != "pass"), hex(code)


def test_what_refuses_a_request() -> None:
    assert all(refuses_the_request(code) for code in (*_WRONG, _VENDOR))
    assert not any(refuses_the_request(code) for code in (*_GONE, 0, 0x1234))


@pytest.mark.parametrize("check", _READS, ids=lambda check: check.__name__)
def test_no_value_and_ckr_ok(monkeypatch: pytest.MonkeyPatch, check: Any) -> None:
    """The length says "unavailable", and the code says that all is well."""

    class Silent(_Refuses):
        def C_GetAttributeValue(self, *args: Any) -> int:  # noqa: N802
            rv = super().C_GetAttributeValue(*args)
            return int(ck.CKR_OK) if rv == ck.CKR_ATTRIBUTE_SENSITIVE else rv

    right = _Refuses(int(ck.CKR_ATTRIBUTE_SENSITIVE), unavailable=True)
    assert _outcome(lambda: check(_session(right, monkeypatch))) == "pass"
    silent = Silent(int(ck.CKR_ATTRIBUTE_SENSITIVE), unavailable=True)
    assert _outcome(lambda: check(_session(silent, monkeypatch))) == "xfail"
    (record,) = C.get_records()
    assert (record.severity, record.actual_ckr) == ("LOW", "CKR_OK")
    assert "CKR_ATTRIBUTE_SENSITIVE is required" in record.summary


@pytest.mark.parametrize(
    ("probe", "function", "answers", "right", "start"),
    [
        ("_encrypt_without_init", "C_Encrypt", 0, ck.CKR_OPERATION_NOT_INITIALIZED, "encrypt"),
        ("_double_digest_init", "C_DigestInit", 1, ck.CKR_OPERATION_ACTIVE, "digest"),
    ],
)
@pytest.mark.parametrize(
    ("code", "wanted"),
    [
        (None, "pass"),
        (int(ck.CKR_ARGUMENTS_BAD), "xfail"),
        (_VENDOR, "xfail"),
        (int(ck.CKR_OK), "fail"),
        (0x1234, "fail"),
        (int(ck.CKR_DEVICE_ERROR), "raised"),
    ],
)
def test_the_answer_in_a_child_process(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    probe: str,
    function: str,
    answers: int,
    right: int,
    start: str,
    code: int | None,
    wanted: str,
) -> None:
    """The report shows what the module answered, and not that a process ended early."""
    codes = iter([0] * answers + [int(right) if code is None else code])
    raw = SimpleNamespace(**{function: lambda *_args: next(codes)})
    monkeypatch.setattr(dual_probe, "get_mechanism_list", lambda *_args: [int(ck.CKM_SHA256)])
    getattr(dual_probe, probe)(SimpleNamespace(raw=raw, sh=1, slot_id=0))
    result = ProbeResult(0, capsys.readouterr().out, "")
    monkeypatch.setattr(test_ckr_dual, "run_probe", lambda *_args, **_kwargs: result)
    tests = test_ckr_dual.TestOperationStateSubprocess()
    test = {
        "encrypt": tests.test_encrypt_without_init,
        "digest": tests.test_double_digest_init_via_subprocess,
    }[start]
    config = SimpleNamespace(module="module.so", pin=None)
    if wanted == "raised":
        with pytest.raises(AssertionError, match=f"{function} returned CKR_DEVICE_ERROR"):
            test(config)
        return
    assert _outcome(lambda: test(config)) == wanted
    if code is not None:
        assert ckr_name(code) in C.get_records()[0].summary


@pytest.mark.parametrize(
    ("check", "attribute", "asked"),
    [
        (
            test_api_security.TestKeyUsageRestrictions().test_encrypt_disabled_removes_capability,
            "CKA_ENCRYPT",
            False,
        ),
        (test_api_security.TestKeyUsageRestrictions().test_decrypt_only_key, "CKA_ENCRYPT", False),
        (test_api_security.TestKeyUsageRestrictions().test_decrypt_only_key, "CKA_DECRYPT", True),
        (
            test_tookan.TestSensitivePreservation().test_sensitive_preserved_on_copy,
            "CKA_SENSITIVE",
            True,
        ),
    ],
)
def test_a_key_that_is_not_as_asked(
    monkeypatch: pytest.MonkeyPatch, check: Any, attribute: str, asked: bool
) -> None:
    """The report names the attribute and both values, and not only "True is False"."""

    class Other(ObjectStore):
        def add(self, values: dict[int, bytes], *args: Any) -> int:
            changed = {int(getattr(ck, attribute)): bytes([not asked])} if self.lies else {}
            return super().add(values | changed, *args)

    for lies, wanted in ((False, "pass"), (True, "fail")):
        C.clear()
        module = Other()
        module.lies = lies
        rs = _session(module, monkeypatch)
        rs.has_mechanism = lambda _name: False  # no block cipher: only the attributes count
        monkeypatch.setattr(
            test_tookan,
            "gen_aes_key_or_xfail",
            lambda rs, _bits, attrs: rs.generate(rs, attrs=attrs),
        )
        assert _outcome(lambda rs=rs: check(rs)) == wanted
    (record,) = C.get_records()
    assert f"{attribute}={str(not asked).upper()}" in record.summary
    assert record.operation == "C_GenerateKey"
