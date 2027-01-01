"""A module that refuses key import: judged once, by one rule, for any clean code.

Tokens may refuse every plaintext key. That is an expected failure of the tests
that need one, and a remote module must not get the same refused request for
every vector.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check._plugin_report_attach import (
    _attach_classification_to_report,
    _judge_unjudged_refusal,
)
from pkcs11_check._plugin_state import Running
from pkcs11_check.raw import recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.shared_objects import new_value, note_given, ordinary_value
from pkcs11_check.testcases import _import_negotiation as negotiation

CLEAN_CODES = [int(code) for code in negotiation.IMPORT_STORAGE_SHAPE_REJECTS]
#: "This token does not allow it" and "not this type of key": clean, but about no form of the key.
POLICY_AND_TYPE = [int(ck.CKR_ACTION_PROHIBITED), int(ck.CKR_KEY_TYPE_INCONSISTENT)]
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
            refused = CkrAssertionError("refused", int(rv), "C_CreateObject")
            refused.wanted_ok = True
            raise refused
        return 100 + len(self.sent)

    def destroy(self, _raw: Any, _sh: int, handle: int) -> int:
        self.destroyed.append(handle)
        return 0


@pytest.fixture(autouse=True)
def _fresh() -> Any:
    C.clear()
    yield
    C.clear()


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


def _answers(*codes: int) -> Any:
    """A module whose C_CreateObject returns ``codes`` in turn."""
    left = list(codes)
    return SimpleNamespace(C_CreateObject=lambda *_a: int(left.pop(0)))


def _plain(rv: int) -> CkrAssertionError:
    """The error of a refused C_CreateObject outside the negotiation."""
    with pytest.raises(CkrAssertionError) as caught:
        recipes.create_object(_answers(rv), 1, {ck.CKA_CLASS: ck.CKO_DATA})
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
    assert sent <= 12
    # Asked again, in the plain form, with imports 2, 4, 8, 16 and 32.
    assert len(fake.sent) == sent + 5
    assert not getattr(first, "remembered")
    assert all(exc.rv == code for exc in later)
    assert [getattr(exc, "remembered") for exc in later].count(False) == 5
    later = [exc for exc in later if getattr(exc, "remembered")]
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
    # An ordinary key each time: it also shows that the module still takes keys.
    assert len(fake.destroyed) == 3, "a key made only for a check must be destroyed"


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
    for _ in range(2):
        _refused(_shared(refused), _key())
    assert len(fake.sent) == sent + 1, "the next tests of the same session"
    refused.clear()
    _refused(_shared(refused), _key())
    assert len(fake.sent) == 2 * sent + 1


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
    assert len(fake.sent) == sent + 2 * 20  # the first and the second import of each size
    assert all(ck.CKA_LABEL not in attrs for attrs in fake.sent[sent:])


@pytest.mark.parametrize("_time", [1, 2])
def test_what_one_test_gave_is_new_for_the_next(module: Any, _time: int) -> None:
    """A value that an object of this process has is asked for once more, under another name."""
    fake, rs = module(lambda _attrs: ck.CKR_TEMPLATE_INCONSISTENT), _shared()
    _refused(rs, _key(b"a" * 5))
    sent = len(fake.sent)
    value = bytes(range(1, 41))
    _refused(rs, _key(value))
    assert len(fake.sent) == sent + 1
    note_given({ck.CKA_VALUE: value})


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
        negotiation.reset_import_negotiation_cache()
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
        values = [make(size) for make in (ordinary_value, new_value, new_value)]
        for value in values:
            assert len(value) == size and len(set(value)) > size // 2
            assert all(byte.bit_count() % 2 for byte in value)
            assert len({value[i : i + 8] for i in range(0, size, 8)}) == size // 8
        assert len(set(values)) == 3
    assert [len(new_value(size)) for size in range(8)] == list(range(8))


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
@pytest.mark.parametrize("code", [*CLEAN_CODES, *POLICY_AND_TYPE])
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


@pytest.mark.parametrize("code", POLICY_AND_TYPE)
@pytest.mark.parametrize("function", ["C_DestroyObject", "C_FindObjectsInit", "C_Sign", "C_Login"])
def test_a_code_that_refuses_an_import_does_not_excuse_other_calls(
    code: int, function: str
) -> None:
    exc = CkrAssertionError("refused", code, function)
    exc.wanted_ok = True
    report, call = _report(exc)
    _judge_unjudged_refusal(_ITEM, report, call)
    assert report.outcome == "failed" and not C.get_records()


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
    announce_provisioning({"totals": {"refused_import": 4, "ran_via_external": 0}})
    assert "refused 4 key or object imports" in " ".join(capsys.readouterr().err.split())
    announce_provisioning({"totals": {"refused_import": 0}})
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
    test = SimpleNamespace(get_closest_marker=lambda _name: None)
    monkeypatch.setattr(Running, "test", test)

    def one_test(value: bytes) -> None:
        handout = fixture(holder, object())
        _refused(next(handout), _key(value))
        handout.close()

    one_test(b"a" * 16)
    sent = len(fake.sent)
    for i in range(20):
        one_test(bytes([i]) * 16)
    assert len(fake.sent) == sent + 4
    holder._reopen()
    one_test(b"a" * 16)
    assert len(fake.sent) == 2 * sent + 4, "a new session is asked again"


def _outcome(exc: BaseException) -> str:
    report, call = _report(exc)
    _judge_unjudged_refusal(_ITEM, report, call)
    return str(report.outcome)


@pytest.mark.parametrize("refusal", [int(ck.CKR_TEMPLATE_INCONSISTENT), *POLICY_AND_TYPE])
def test_the_same_import_refused_after_it_was_accepted_stays_a_failure(refusal: int) -> None:
    recipes.create_object(_answers(0), 1, _key(bytes(range(16)), CKA_LABEL=b"one"))
    for attrs, outcome in (
        (_key(bytes(range(50, 66)), CKA_LABEL=b"two"), "failed"),
        (_key(bytes(range(32)), CKA_LABEL=b"two"), "skipped"),  # another size
        (_key(bytes(16), CKA_LABEL=b"two"), "skipped"),  # a weak value
        (_key(bytes(range(16))), "skipped"),  # no label
        (_key(bytes(range(16)), CKA_LABEL=b"one", CKA_ENCRYPT=False), "skipped"),
    ):
        with pytest.raises(CkrAssertionError) as caught:
            recipes.create_object(_answers(refusal), 1, attrs)
        assert _outcome(caught.value) == outcome, attrs


@pytest.mark.parametrize("needs", [None, ck.CKA_LABEL], ids=["plain", "needs-label"])
def test_a_module_that_stops_taking_imports_fails_every_later_test(module: Any, needs: Any) -> None:
    """Leaked sessions or damaged state look like this: it worked, then it does not."""
    working = [True]
    module(
        lambda attrs: (
            None
            if working[0] and (needs is None or needs in attrs)
            else ck.CKR_TEMPLATE_INCONSISTENT
        )
    )
    refused: dict[Any, Any] = {}
    for start in range(5):  # five tests, five values and sizes
        key = _key(bytes(range(20 + start)))
        assert negotiation.create_object_negotiated(_shared(refused), key) > 0
    working[0] = False
    for start in range(5, 10):
        C.clear()
        with pytest.raises(pytest.fail.Exception, match="accepted earlier in the run"):
            negotiation.create_object_negotiated(_shared(refused), _key(bytes(range(20 + start))))
        (record,) = C.get_records()
        assert (record.outcome, record.reason, record.kind) == (
            "fail",
            "self_contradiction",
            "lifecycle",
        )


def test_a_refused_value_after_an_accepted_one_is_no_contradiction(module: Any) -> None:
    """The verdict on one value must not depend on what other tests imported before."""
    odd = bytes(range(16))
    module(lambda attrs: ck.CKR_ATTRIBUTE_VALUE_INVALID if attrs[ck.CKA_VALUE] == odd else None)
    alone = _outcome(_refused(_shared(), _key(odd)))
    negotiation.reset_import_negotiation_cache()
    rs = _shared()
    negotiation.create_object_negotiated(rs, _key(bytes(range(40, 56))))
    assert _outcome(_refused(rs, _key(odd))) == alone == "skipped"


def test_a_known_form_is_used_for_a_size_that_works(module: Any) -> None:
    """Only 16 bytes, and only with a label, whatever sizes and attributes came before."""
    module(
        lambda attrs: (
            None
            if len(attrs[ck.CKA_VALUE]) == 16 and ck.CKA_LABEL in attrs
            else ck.CKR_ARGUMENTS_BAD
        )
    )
    for sizes in ((32, 20, 5), (5, 24), ()):
        negotiation.reset_import_negotiation_cache()
        rs = _shared()
        for more in ({}, {"CKA_SENSITIVE": True}):
            for size in sizes:
                _refused(rs, _key(bytes(range(size)), **more))
            assert negotiation.create_object_negotiated(rs, _key(bytes(range(16)), **more)) > 0


def test_a_refusal_that_ends_is_noticed_and_noted(module: Any) -> None:
    from pkcs11_check.compliance import clear_notes, get_notes

    left = [40]

    def busy(_attrs: Any) -> int | None:
        left[0] -= 1
        return ck.CKR_TEMPLATE_INCONSISTENT if left[0] >= 0 else None

    module(busy)
    rs = _shared()
    clear_notes()
    results = []
    for start in range(200):
        try:
            negotiation.create_object_negotiated(
                rs, _key(bytes(range(start % 200, start % 200 + 16)))
            )
            results.append(True)
        except CkrAssertionError:
            results.append(False)
        left[0] = min(left[0], 3)
    notes = [note.description for note in get_notes()]
    clear_notes()
    first = results.index(True)
    assert first < 40 and all(results[first:])
    assert len([text for text in notes if "and then accepted it" in text]) == 1


def _strict(monkeypatch: pytest.MonkeyPatch, refuse: Callable[..., int | None]) -> Any:
    """A module that knows its live objects: ``refuse(live, attrs)`` answers an import."""
    live: dict[int, dict[Any, Any]] = {}

    def create(_raw: Any, _sh: int, attrs: dict[Any, Any]) -> int:
        code = refuse(list(live.values()), attrs)
        if code is not None:
            refused = CkrAssertionError("refused", int(code), "C_CreateObject")
            refused.wanted_ok = True
            raise refused
        handle = 1 + max(live, default=0)
        live[handle] = dict(attrs)
        return handle

    def read(_raw: Any, _sh: int, handle: int, _attrs: Any) -> dict[Any, Any]:
        if handle not in live:
            raise CkrAssertionError("gone", int(ck.CKR_OBJECT_HANDLE_INVALID))
        return {}

    monkeypatch.setattr(recipes, "create_object", create)
    monkeypatch.setattr(recipes, "destroy_quietly", lambda _r, _s, handle: live.pop(handle))
    monkeypatch.setattr(recipes, "read_attributes", read)
    return live


@pytest.mark.parametrize(
    "unique",
    [ck.CKA_ID, ck.CKA_LABEL, ck.CKA_VALUE]
    + [ck.CKR_DEVICE_MEMORY, ck.CKR_HOST_MEMORY, ck.CKR_TOKEN_RESOURCE_EXCEEDED],
)
@pytest.mark.parametrize("cls", [ck.CKO_SECRET_KEY, ck.CKO_PRIVATE_KEY])
def test_a_strict_module_is_not_blamed_for_refusing_a_duplicate(
    monkeypatch: pytest.MonkeyPatch, unique: Any, cls: int
) -> None:
    """16 bytes only, and no duplicates, or only one object (``unique`` is the code for more)."""

    def refuse(live: list[dict[Any, Any]], attrs: dict[Any, Any]) -> int | None:
        if len(attrs[ck.CKA_VALUE]) != 16:
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        if isinstance(unique, ck.CKR):
            return int(unique) if live else None
        if any(unique in attrs and other.get(unique) == attrs[unique] for other in live):
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        return None

    _strict(monkeypatch, refuse)
    names = {"CKA_CLASS": cls, "CKA_ID": b"one", "CKA_LABEL": b"one"}
    rs = _shared()
    assert negotiation.create_object_negotiated(rs, _key(bytes(range(16)), **names)) == 1
    names.update(CKA_ID=b"two", CKA_LABEL=b"two")
    assert _outcome(_refused(rs, _key(bytes(range(24)), **names))) == "skipped"


@pytest.mark.parametrize("shared", [True, False], ids=["shared-session", "own-session"])
def test_a_module_that_stops_taking_one_size_fails(
    monkeypatch: pytest.MonkeyPatch, shared: bool
) -> None:
    broken = [False]
    _strict(
        monkeypatch,
        lambda _live, attrs: (
            ck.CKR_TEMPLATE_INCONSISTENT if broken[0] and len(attrs[ck.CKA_VALUE]) >= 32 else None
        ),
    )
    rs = _shared() if shared else _own()
    for size in (32, 16):
        negotiation.create_object_negotiated(rs, _key(bytes(range(size))))
    broken[0] = True
    negotiation.create_object_negotiated(rs, _key(bytes(range(16))))
    for size in (32, 32, 40, 64):  # 40 and 64 bytes were never tried before
        with pytest.raises(pytest.fail.Exception, match="accepted earlier in the run"):
            negotiation.create_object_negotiated(rs, _key(bytes(range(50, 50 + size))))


def test_requests_are_told_apart_and_keys_are_not_kept() -> None:
    describe = recipes.describe_request
    key, certificate = _key(bytes(range(16))), {ck.CKA_CLASS: ck.CKO_CERTIFICATE}
    assert describe(key) == describe(_key(bytes(range(40, 56))))
    assert describe(key) != describe(_key(bytes(16)))
    assert repr(bytes(16)) not in repr(describe(_key(bytes(16))))
    one, two = (
        describe({**certificate, ck.CKA_VALUE: bytes(range(start, start + 40))}) for start in (0, 1)
    )
    assert one != two, "a certificate may be refused for what it says"
    labels = [describe(_key(CKA_LABEL=b"x" * size)) for size in (1, 20, 0, 21, 32, 33, 64, 65, 300)]
    assert labels[0] == labels[1] and labels[3] == labels[4]
    assert labels[5] == labels[6] and labels[7] == labels[8]
    assert len(set(labels)) == 5, "a module may refuse a name for its length"


@pytest.mark.parametrize("way", ["one process", "resumed, completed", "resumed, pending"])
def test_every_way_to_run_announces_what_the_token_refused(
    way: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Whoever writes provisioning.json also tells the reader of the run about it."""
    from pkcs11_check.cli.test_cmd import _assemble_json_artifacts_from_jsonl
    from tests import test_file_runner as runs

    refusals = {"$report_type": "ProvisioningReport", "by_class": {"secret": {"refused_import": 3}}}
    records = [*runs._resume_new_unit_records("test_a.py"), refusals]
    if way == "one process":
        raw = tmp_path / "raw.jsonl"
        raw.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        _assemble_json_artifacts_from_jsonl(raw, str(tmp_path / "results.json"), {})
    else:
        shard = runs._resume_shard_setup(tmp_path, monkeypatch, pending=way.endswith("pending"))
        runs._write_unit_report_record_cache(shard["state_file"], "test_a.py", records)
        runs._resume_run(shard, StringIO())

    written = json.loads((tmp_path / "provisioning.json").read_text(encoding="utf-8"))
    assert written["totals"]["refused_import"] == 3
    assert "The token refused 3 key or object imports" in " ".join(capsys.readouterr().err.split())


def test_a_fault_while_a_new_key_is_tried_is_not_hidden(module: Any) -> None:
    """The refused key has a label, so another one is tried, and then an accepted one again."""
    code: list[Any] = [None]
    module(lambda attrs: code[0] if attrs.get(ck.CKA_LABEL) != b"one" else code[0] and refusal)
    refusal = ck.CKR_ATTRIBUTE_VALUE_INVALID
    rs = _own()
    assert negotiation.create_object_negotiated(rs, _key(bytes(range(16)))) > 0
    code[0] = ck.CKR_DEVICE_ERROR
    exc = _refused(rs, _key(bytes(range(16)), CKA_LABEL=b"one"))
    assert exc.rv == ck.CKR_DEVICE_ERROR
