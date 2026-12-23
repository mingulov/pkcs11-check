"""A module that refuses key import: judged once, by one rule, for any clean code.

Tokens may refuse every plaintext key. That is an expected failure of the tests
that need one, and a remote module must not get the same refused request for
every vector.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check._plugin_report_attach import (
    _attach_classification_to_report,
    _judge_unjudged_refusal,
)
from pkcs11_check.raw import recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError, accepted
from pkcs11_check.testcases import _import_negotiation as negotiation

CLEAN_CODES = [int(code) for code in negotiation.IMPORT_STORAGE_SHAPE_REJECTS]
FAULT_CODES = [int(ck.CKR_DEVICE_ERROR), int(ck.CKR_GENERAL_ERROR), int(ck.CKR_FUNCTION_FAILED)]

_ITEM: Any = SimpleNamespace(funcargs={})


class _Module:
    """A stand-in for C_CreateObject that counts what it is sent."""

    def __init__(self, refuse: Callable[[dict[Any, Any]], int | None]) -> None:
        self.refuse = refuse
        self.sent: list[dict[Any, Any]] = []
        self.destroyed: list[int] = []

    def create(self, _raw: Any, _sh: int, attrs: dict[Any, Any]) -> int:
        self.sent.append(dict(attrs))
        rv = self.refuse(attrs)
        if rv is not None:
            raise CkrAssertionError("refused", int(rv), "C_CreateObject")
        return 100 + len(self.sent)

    def destroy(self, _raw: Any, _sh: int, handle: int) -> int:
        self.destroyed.append(handle)
        return 0


@pytest.fixture(autouse=True)
def _fresh() -> Any:
    C.clear()
    accepted.clear()
    negotiation.reset_import_negotiation_cache()
    yield
    C.clear()
    accepted.clear()


@pytest.fixture
def module(monkeypatch: pytest.MonkeyPatch) -> Callable[[Callable[..., int | None]], _Module]:
    def build(refuse: Callable[[dict[Any, Any]], int | None]) -> _Module:
        fake = _Module(refuse)
        monkeypatch.setattr(recipes, "create_object", fake.create)
        monkeypatch.setattr(recipes, "destroy_quietly", fake.destroy)
        return fake

    return build


def _shared(refused: dict[Any, int] | None = None) -> Any:
    """The shared session as one test sees it; ``refused`` is what its holder keeps."""
    kept = {} if refused is None else refused
    return SimpleNamespace(raw=object(), sh=1, reopen=lambda: None, refused_imports=kept)


def _own() -> Any:
    return SimpleNamespace(raw=object(), sh=1, reopen=None, refused_imports={})


def _plain(rv: int) -> CkrAssertionError:
    """The error of a refused C_CreateObject outside the negotiation."""
    with pytest.raises(CkrAssertionError) as caught:
        recipes._expect_created(rv, (ck.CKO_DATA, None))
    return caught.value


def _key(value: bytes = b"k" * 16, **more: Any) -> dict[Any, Any]:
    attrs = {
        ck.CKA_CLASS: ck.CKO_SECRET_KEY,
        ck.CKA_KEY_TYPE: ck.CKK_AES,
        ck.CKA_VALUE: value,
        ck.CKA_TOKEN: False,
        ck.CKA_ENCRYPT: True,
    }
    attrs.update({getattr(ck, name): value for name, value in more.items()})
    return attrs


def _refused(rs: Any, attrs: dict[Any, Any]) -> CkrAssertionError:
    with pytest.raises(CkrAssertionError) as caught:
        negotiation.create_object_negotiated(rs, attrs, purpose="key")
    return caught.value


@pytest.mark.parametrize("code", CLEAN_CODES)
def test_a_refusal_is_remembered_and_keeps_its_code(module: Any, code: int) -> None:
    fake, rs = module(lambda _attrs: code), _shared()
    first = _refused(rs, _key(b"a" * 16))
    sent = len(fake.sent)
    later = [_refused(rs, _key(bytes([i]) * 16)) for i in range(50)]
    assert len(fake.sent) == sent <= 12
    assert not getattr(first, "remembered")
    assert all(exc.rv == code and getattr(exc, "remembered") for exc in later)
    assert all(exc.operation == "C_CreateObject" for exc in (first, *later))
    assert "not sent again" in str(later[0])


@pytest.mark.parametrize("code", FAULT_CODES)
def test_an_error_that_is_no_clean_refusal_is_never_remembered(module: Any, code: int) -> None:
    fake, rs = module(lambda _attrs: code), _shared()
    for _ in range(5):
        assert not isinstance(_refused(rs, _key()), negotiation.RefusedImportError)
    assert len(fake.sent) == 5


def test_a_module_that_refuses_only_one_value_gets_every_other_key(module: Any) -> None:
    """A weak key may be refused; that says nothing about the next vector."""
    weak = bytes(16)
    fake = module(
        lambda attrs: ck.CKR_ATTRIBUTE_VALUE_INVALID if attrs[ck.CKA_VALUE] == weak else None
    )
    rs = _shared()
    for _ in range(3):
        assert not getattr(_refused(rs, _key(weak)), "remembered")
        assert negotiation.create_object_negotiated(rs, _key(b"b" * 16)) > 0
    assert len(fake.destroyed) == 3, "the ordinary key of the check must be destroyed"


@pytest.mark.parametrize(
    "other",
    [
        _key(bytes(range(48))),
        _key(CKA_KEY_TYPE=ck.CKK_GENERIC_SECRET),
        _key(CKA_ENCRYPT=False),
        _key(CKA_SENSITIVE=True),
    ],
    ids=["size", "type", "attribute-value", "more-attributes"],
)
def test_a_different_key_is_still_sent(module: Any, other: dict[Any, Any]) -> None:
    fake, rs = module(lambda _attrs: ck.CKR_TEMPLATE_INCONSISTENT), _shared()
    _refused(rs, _key())
    sent = len(fake.sent)
    assert not getattr(_refused(rs, other), "remembered")
    assert len(fake.sent) > sent


def test_a_new_session_asks_again(module: Any) -> None:
    fake, refused = module(lambda _attrs: ck.CKR_TEMPLATE_INCONSISTENT), {}
    _refused(_shared(refused), _key())
    sent = len(fake.sent)
    _refused(_shared(refused), _key())
    assert len(fake.sent) == sent, "the next test of the same session"
    refused.clear()
    _refused(_shared(refused), _key())
    assert len(fake.sent) == 2 * sent


def test_a_test_with_its_own_session_always_asks(module: Any) -> None:
    """Such a test may log out or in, which can change the answer."""
    refusing = [True]
    fake = module(lambda _attrs: ck.CKR_TEMPLATE_INCONSISTENT if refusing[0] else None)
    rs = _own()
    _refused(rs, _key())
    refusing[0] = False
    assert negotiation.create_object_negotiated(rs, _key()) > 0
    assert fake.sent


def test_a_new_size_of_a_refused_type_costs_one_plain_request(module: Any) -> None:
    fake, rs = module(lambda _attrs: ck.CKR_TEMPLATE_INCONSISTENT), _shared()
    _refused(rs, _key(b"a" * 5))
    sent = len(fake.sent)
    for size in range(40, 60):
        for start in (1, 2, 3):
            _refused(rs, _key(bytes(range(start, start + size))))
    assert len(fake.sent) == sent + 20
    assert all(ck.CKA_LABEL not in attrs for attrs in fake.sent[sent:])


def test_a_refused_odd_value_says_nothing_about_its_size(module: Any) -> None:
    fake = module(
        lambda attrs: (
            None
            if len(attrs[ck.CKA_VALUE]) == 40 and attrs[ck.CKA_VALUE] != bytes(40)
            else ck.CKR_ATTRIBUTE_VALUE_INVALID
        )
    )
    rs = _shared()
    _refused(rs, _key(b"a" * 5))
    assert not getattr(_refused(rs, _key(bytes(40))), "remembered")
    assert negotiation.create_object_negotiated(rs, _key(bytes(range(40)))) > 0
    assert fake.sent


def test_a_module_that_takes_some_sizes_gets_all_of_them(module: Any) -> None:
    """Neither a refused short key nor a refused usual size may hide a size that works."""
    for works, first in ((32, 5), (20, 5), (64, 32)):
        fake = module(
            lambda attrs, works=works: (
                None if len(attrs[ck.CKA_VALUE]) == works else ck.CKR_ATTRIBUTE_VALUE_INVALID
            )
        )
        rs = _shared()
        for size in (first, 7, 48):
            _refused(rs, _key(b"a" * size))
        assert negotiation.create_object_negotiated(rs, _key(b"b" * works)) > 0
        assert fake.sent


def test_a_module_that_needs_a_label_is_not_given_up_after_a_short_key(module: Any) -> None:
    module(
        lambda attrs: (
            None
            if len(attrs[ck.CKA_VALUE]) >= 14 and ck.CKA_LABEL in attrs
            else ck.CKR_TEMPLATE_INCOMPLETE
        )
    )
    rs = _shared()
    _refused(rs, _key(b"a" * 5))
    assert negotiation.create_object_negotiated(rs, _key(b"b" * 20)) > 0


@pytest.mark.parametrize("cls", [ck.CKO_PRIVATE_KEY, ck.CKO_PUBLIC_KEY, ck.CKO_DATA])
def test_only_secret_keys_are_remembered(module: Any, cls: int) -> None:
    fake, rs = module(lambda _attrs: ck.CKR_TEMPLATE_INCONSISTENT), _shared()
    _refused(rs, _key(CKA_CLASS=cls))
    sent = len(fake.sent)
    _refused(rs, _key(CKA_CLASS=cls))
    assert len(fake.sent) == 2 * sent


def test_a_form_that_works_is_found_and_reused(module: Any) -> None:
    fake = module(lambda attrs: None if attrs.get(ck.CKA_TOKEN) else ck.CKR_TEMPLATE_INCONSISTENT)
    rs = _shared()
    for _ in range(10):
        assert negotiation.create_object_negotiated(rs, _key()) > 0
    assert len(fake.sent) == 3 + 9


def test_the_ordinary_key_has_odd_parity_and_is_not_weak() -> None:
    for size in (8, 16, 24, 32):
        value = negotiation._ordinary_value(size)
        assert len(value) == size and len(set(value)) > size // 2
        assert all(byte.bit_count() % 2 for byte in value)
    halves = negotiation._ordinary_value(24)
    assert len({halves[:8], halves[8:16], halves[16:]}) == 3


@pytest.mark.parametrize("recipe", ["import_secret_key", "create_object"])
def test_the_failed_call_is_named(recipe: str) -> None:
    raw = SimpleNamespace(C_CreateObject=lambda *_a: int(ck.CKR_TEMPLATE_INCONSISTENT))
    with pytest.raises(CkrAssertionError) as caught:
        if recipe == "create_object":
            recipes.create_object(raw, 1, _key())  # type: ignore[arg-type]
        else:
            recipes.import_secret_key(raw, 1, ck.CKK_AES, b"k" * 16)  # type: ignore[arg-type]
    assert caught.value.operation == "C_CreateObject"


def _report(exc: BaseException, *, when: str = "call") -> tuple[Any, Any]:
    report = SimpleNamespace(when=when, outcome="failed", longrepr="trace", user_properties=[])
    return report, SimpleNamespace(excinfo=SimpleNamespace(type=type(exc), value=exc))


@pytest.mark.parametrize("when", ["setup", "call"])
@pytest.mark.parametrize("code", CLEAN_CODES)
def test_an_unjudged_refusal_is_an_expected_failure(code: int, when: str) -> None:
    report, call = _report(_plain(code), when=when)
    _judge_unjudged_refusal(_ITEM, report, call)
    assert report.outcome == "skipped" and "import refused" in report.wasxfail
    (record,) = C.get_records()
    assert (record.outcome, record.reason) == ("xfail", "not_operational")
    assert record.operation == "C_CreateObject"


@pytest.mark.parametrize(
    "exc",
    [
        *(CkrAssertionError("fault", code, "C_CreateObject") for code in FAULT_CODES),
        CkrAssertionError("undefined code", 0x12345678, "C_CreateObject"),
        CkrAssertionError("other call", int(ck.CKR_TEMPLATE_INCONSISTENT), "C_UnwrapKey"),
        CkrAssertionError("no call named", int(ck.CKR_TEMPLATE_INCONSISTENT)),
        AssertionError("wrong ciphertext"),
    ],
    ids=["device", "general", "failed", "undefined", "unwrap", "unnamed", "wrong-result"],
)
def test_every_other_error_stays_a_failure(exc: BaseException) -> None:
    report, call = _report(exc)
    _judge_unjudged_refusal(_ITEM, report, call)
    assert report.outcome == "failed" and not hasattr(report, "wasxfail")
    assert not C.get_records()


def test_a_finding_before_the_refusal_still_fails_the_test(request: pytest.FixtureRequest) -> None:
    """The refused import must not turn an earlier wrong result into an expected failure."""
    from pkcs11_check import _plugin_report_attach as attach

    C.record_as("wrong_result", kind="crypto", label="earlier finding", summary="earlier finding")
    report, call = _report(_plain(int(ck.CKR_TEMPLATE_INCONSISTENT)))
    _judge_unjudged_refusal(_ITEM, report, call)
    item = SimpleNamespace(stash=pytest.Stash(), nodeid=request.node.nodeid, path=request.node.path)
    item.stash[attach._CLASSIFICATION_CURSOR] = 0
    _attach_classification_to_report(item, report, call=call)  # type: ignore[arg-type]
    assert report.outcome == "failed" and "earlier finding" in str(report.longrepr)


def test_every_refused_import_is_counted_and_announced(
    module: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    from pkcs11_check.core._jsonl_extract import announce_provisioning
    from pkcs11_check.testcases import _provisioning

    _provisioning.clear_provisioning_events()
    module(lambda _attrs: ck.CKR_TEMPLATE_INCONSISTENT)
    rs = _shared()
    for _ in range(3):  # sent once, remembered twice: all three tests lost their key
        exc = _refused(rs, _key())
        _judge_unjudged_refusal(_ITEM, *_report(exc))
    _judge_unjudged_refusal(_ITEM, *_report(_plain(int(ck.CKR_ARGUMENTS_BAD))))
    events = [event.method for event in _provisioning.get_provisioning_events()]
    _provisioning.clear_provisioning_events()
    assert events == ["refused_import"] * 4
    announce_provisioning({"refused_import": 4, "ran_via_external": 0})
    assert "refused 4 key or object imports" in " ".join(capsys.readouterr().err.split())
    announce_provisioning({"refused_import": 0})
    assert not capsys.readouterr().err


def test_the_real_shared_session_keeps_the_refusals(
    module: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every test gets a new session object, so only the holder can remember."""
    from pkcs11_check import fixtures

    raw = SimpleNamespace(
        call_log={}, reset_call_log=lambda: None, reset_used_mechanisms=lambda: None
    )
    monkeypatch.setattr(fixtures, "_open_or_reinit", lambda *_a, **_k: (raw, 7, 0, True))
    monkeypatch.setattr(fixtures, "_teardown_session", lambda *_a, **_k: None)
    monkeypatch.setattr(fixtures, "_apply_rv_trace", lambda *_a: None)
    holder = fixtures._ModuleSessionHolder(SimpleNamespace(raw=raw), object())  # type: ignore[arg-type]
    monkeypatch.setattr(holder, "_is_healthy", lambda: True)
    fake = module(lambda _attrs: ck.CKR_TEMPLATE_INCONSISTENT)
    fixture = inspect.unwrap(fixtures.p11_module_session)
    fixture = getattr(fixture, "_fixture_function", fixture)
    request = SimpleNamespace(node=SimpleNamespace(get_closest_marker=lambda _name: None))

    def one_test(value: bytes) -> None:
        handout = fixture(holder, object(), request)
        _refused(next(handout), _key(value))
        handout.close()

    one_test(b"a" * 16)
    sent = len(fake.sent)
    for i in range(20):
        one_test(bytes([i]) * 16)
    assert len(fake.sent) == sent
    holder._reopen()
    one_test(b"a" * 16)
    assert len(fake.sent) == 2 * sent, "a new session is asked again"


def test_an_import_refused_after_one_was_accepted_stays_a_failure() -> None:
    recipes._expect_created(ck.CKR_OK, (ck.CKO_SECRET_KEY, ck.CKK_AES))
    for kind, outcome in (((ck.CKO_SECRET_KEY, ck.CKK_AES), "failed"), ((4, 31), "failed")):
        with pytest.raises(CkrAssertionError) as caught:
            recipes._expect_created(int(ck.CKR_TEMPLATE_INCONSISTENT), kind)
        report, call = _report(caught.value)
        _judge_unjudged_refusal(_ITEM, report, call)
        assert report.outcome == outcome
    with pytest.raises(CkrAssertionError) as caught:
        recipes._expect_created(int(ck.CKR_TEMPLATE_INCONSISTENT), (ck.CKO_PRIVATE_KEY, ck.CKK_EC))
    report, call = _report(caught.value)
    _judge_unjudged_refusal(_ITEM, report, call)
    assert report.outcome == "skipped", "another kind of object was never accepted"
