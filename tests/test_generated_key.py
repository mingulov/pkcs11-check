"""A refused import of a key that a test only needs is answered by a generated key."""

from __future__ import annotations

import ast
import ctypes
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw import recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import told_attribute
from pkcs11_check.raw.rv import CkrAssertionError, ever_accepted, expect_rv
from pkcs11_check.testcases import _generated_key as gk
from pkcs11_check.testcases._import_negotiation import (
    RefusedImportError,
    create_object_negotiated,
    reset_import_negotiation_cache,
)
from tests._scripted_objects import Attributes, ObjectStore, session, ulong


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    compliance.clear_notes()
    classification.clear()
    before = set(ever_accepted)
    monkeypatch.setattr(gk, "told_attribute", lambda *_a: {ck.CKA_VALUE_LEN: 32})
    yield
    classification.clear()
    compliance.clear_notes()
    ever_accepted.clear()
    ever_accepted.update(before)


class _Raw:
    def __init__(self, generate_rv: int = ck.CKR_OK, value: bytes | None = None) -> None:
        self.generate_rv, self.value = generate_rv, value
        self.generated: list[int] = []
        self.destroyed: list[int] = []

    def C_GenerateKey(self, _sh: int, mech: Any, _t: Any, _n: int, key: Any) -> int:  # noqa: N802
        self.generated.append(ctypes.cast(mech, ctypes.POINTER(ck.CK_MECHANISM))[0].mechanism)
        ctypes.cast(key, ctypes.POINTER(ck.CK_OBJECT_HANDLE))[0] = 77
        return int(self.generate_rv)

    def C_DestroyObject(self, _sh: int, key: int) -> int:  # noqa: N802
        self.destroyed.append(key)
        return int(ck.CKR_OK)


def _rs(raw: _Raw) -> Any:
    return SimpleNamespace(raw=raw, sh=1)


def _refusal(rv: int = ck.CKR_TEMPLATE_INCONSISTENT, **facts: Any) -> CkrAssertionError:
    exc = CkrAssertionError("refused", rv, "C_CreateObject")
    exc.wanted_ok = True
    for name, value in facts.items():
        setattr(exc, name, value)
    return exc


def _raising(exc: BaseException) -> Any:
    def import_key() -> int:
        raise exc

    return import_key


def _get(raw: _Raw, import_key: Any, key_type: int = ck.CKK_AES) -> int:
    return gk.secret_key_or_generate(_rs(raw), import_key, key_type=key_type, size=32)


def test_an_accepted_import_adds_nothing() -> None:
    raw = _Raw()
    assert _get(raw, lambda: 5) == 5
    assert raw.generated == [] and compliance.get_notes() == []


@pytest.mark.parametrize(
    ("key_type", "mechanism"),
    [
        (ck.CKK_AES, ck.CKM_AES_KEY_GEN),
        (ck.CKK_GENERIC_SECRET, ck.CKM_GENERIC_SECRET_KEY_GEN),
        (ck.CKK_SHA256_HMAC, ck.CKM_SHA256_KEY_GEN),
    ],
)
def test_a_refused_import_uses_a_generated_key_and_says_so(key_type: int, mechanism: int) -> None:
    raw = _Raw()
    assert _get(raw, _raising(_refusal()), key_type) == 77
    assert raw.generated == [mechanism]
    (only,) = compliance.get_notes()
    assert "CKR_TEMPLATE_INCONSISTENT" in only.description


def test_the_helper_of_the_negotiation_counts_as_a_refusal() -> None:
    refused = RefusedImportError(ck.CKR_TEMPLATE_INCONSISTENT, "key import")
    assert _get(_Raw(), _raising(refused)) == 77


@pytest.mark.parametrize("through_negotiation", [False, True])
def test_a_module_without_import_uses_a_generated_key(through_negotiation: bool) -> None:
    """The negotiation skips such a test, which is right only if the test needs the import."""
    raw = _Raw()
    setattr(raw, "C_CreateObject", lambda *_a: int(ck.CKR_FUNCTION_NOT_SUPPORTED))
    attrs = {ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: ck.CKK_AES, ck.CKA_VALUE: bytes(32)}
    session = SimpleNamespace(raw=raw, sh=1, reopen=None, refused_imports={})
    create: Any = create_object_negotiated if through_negotiation else recipes.create_object
    args = (session, attrs) if through_negotiation else (raw, 1, attrs)
    assert _get(raw, lambda: create(*args)) == 77
    (only,) = compliance.get_notes()
    assert "CKR_FUNCTION_NOT_SUPPORTED" in only.description


def test_another_skip_of_the_import_stays_a_skip() -> None:
    raw = _Raw()
    with pytest.raises(pytest.skip.Exception, match="no such curve"):
        _get(raw, lambda: pytest.skip("no such curve"))
    assert raw.generated == []


@pytest.mark.parametrize(
    "exc",
    [
        _refusal(ck.CKR_DEVICE_ERROR),
        _refusal(0x7FFFFFF0),
        _refusal(accepted_before=True),
    ],
    ids=["device", "undefined", "worked-before"],
)
def test_what_is_no_clean_refusal_is_not_routed_around(exc: CkrAssertionError) -> None:
    raw = _Raw()
    with pytest.raises(CkrAssertionError) as caught:
        _get(raw, _raising(exc))
    assert caught.value is exc and raw.generated == []


def test_a_refused_generation_keeps_the_verdict_of_the_import() -> None:
    exc = _refusal()
    with pytest.raises(CkrAssertionError) as caught:
        _get(_Raw(ck.CKR_MECHANISM_INVALID), _raising(exc))
    assert caught.value is exc and compliance.get_notes() == []


def test_a_broken_generation_is_not_hidden_by_the_refusal() -> None:
    with pytest.raises(CkrAssertionError) as caught:
        _get(_Raw(ck.CKR_DEVICE_ERROR), _raising(_refusal()))
    assert caught.value.rv == ck.CKR_DEVICE_ERROR


def test_a_key_type_without_generation_keeps_the_verdict() -> None:
    raw, exc = _Raw(), _refusal()
    with pytest.raises(CkrAssertionError) as caught:
        _get(raw, _raising(exc), ck.CKK_RSA)
    assert caught.value is exc and raw.generated == []


def test_the_value_is_read_back_when_a_test_compares_with_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        gk, "told_attribute", lambda *a: b"v" * 32 if a[-1] == ck.CKA_VALUE else None
    )
    given = gk.secret_key_with_known_value(
        _rs(_Raw()), lambda: 5, key_type=ck.CKK_AES, value=b"i" * 32
    )
    assert given == (5, b"i" * 32)
    got = gk.secret_key_with_known_value(
        _rs(_Raw()), _raising(_refusal()), key_type=ck.CKK_AES, value=b"i" * 32
    )
    assert got == (77, b"v" * 32)


@pytest.mark.parametrize("known_value", [True, False])
def test_a_generated_key_of_another_size_fails(
    monkeypatch: pytest.MonkeyPatch, known_value: bool
) -> None:
    made = {ck.CKA_VALUE: b"v" * 16} if known_value else {ck.CKA_VALUE_LEN: 16}
    monkeypatch.setattr(gk, "told_attribute", lambda *a: made.get(a[-1]))
    raw = _Raw()
    with pytest.raises(pytest.fail.Exception, match="a key of 16 bytes, but was asked for 32"):
        if known_value:
            gk.secret_key_with_known_value(
                _rs(raw), _raising(_refusal()), key_type=ck.CKK_AES, value=b"i" * 32
            )
        else:
            _get(raw, _raising(_refusal()))
    (record,) = classification.get_records()
    assert (record.reason, record.mechanism) == ("wrong_result", "CKM_AES_KEY_GEN")
    assert raw.destroyed == [77]


def test_a_length_that_the_module_does_not_tell_proves_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gk, "told_attribute", lambda *_a: None)
    assert _get(_Raw(), _raising(_refusal())) == 77


def test_a_broken_read_of_the_length_is_not_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: Any) -> Any:
        expect_rv(ck.CKR_DEVICE_ERROR, ck.CKR_OK, operation="C_GetAttributeValue")

    monkeypatch.setattr(gk, "told_attribute", refuse)
    raw = _Raw()
    with pytest.raises(CkrAssertionError) as caught:
        _get(raw, _raising(_refusal()))
    assert caught.value.rv == ck.CKR_DEVICE_ERROR and raw.destroyed == [77]


def test_an_unreadable_value_keeps_the_verdict_of_the_import(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gk, "told_attribute", lambda *_a: None)
    raw, exc = _Raw(), _refusal()
    with pytest.raises(CkrAssertionError) as caught:
        gk.secret_key_with_known_value(
            _rs(raw), _raising(exc), key_type=ck.CKK_AES, value=b"i" * 32
        )
    assert caught.value is exc and raw.destroyed == [77]


def test_a_probe_process_tells_its_parent(capsys: pytest.CaptureFixture[str]) -> None:
    raw: Any = _Raw()
    rv = ck.CKR_TEMPLATE_INCONSISTENT
    assert gk.probe_generated_instead(rv, raw, 1, key_type=ck.CKK_AES, size=32) == 77
    assert (
        gk.probe_generated_instead(ck.CKR_DEVICE_ERROR, raw, 1, key_type=ck.CKK_AES, size=32)
        is None
    )
    out = capsys.readouterr().out
    compliance.clear_notes()
    assert gk.take_generated_key_of_probe(f"a\n{out}b\n") == "a\nb\n"
    (only,) = compliance.get_notes()
    assert "CKR_TEMPLATE_INCONSISTENT" in only.description


@pytest.mark.parametrize("known_value", [True, False])
def test_a_probe_process_leaves_a_wrong_size_to_its_parent(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], known_value: bool
) -> None:
    made = {ck.CKA_VALUE: b"v" * 16} if known_value else {ck.CKA_VALUE_LEN: 16}
    monkeypatch.setattr(gk, "told_attribute", lambda *a: made.get(a[-1]))
    generate = gk.probe_readable_instead if known_value else gk.probe_generated_instead
    raw: Any = _Raw()
    with pytest.raises(SystemExit) as ended:
        generate(ck.CKR_TEMPLATE_INCONSISTENT, raw, 1, key_type=ck.CKK_AES, size=32)
    assert ended.value.code == 0 and classification.get_records() == []
    with pytest.raises(pytest.fail.Exception, match="a key of 16 bytes, but was asked for 32"):
        gk.take_generated_key_of_probe(capsys.readouterr().out)
    (record,) = classification.get_records()
    assert (record.operation, record.mechanism) == ("C_GenerateKey", "CKM_AES_KEY_GEN")


@pytest.mark.parametrize(
    "leg",
    [
        "test_copy_key_type_override_ignored_or_refused",
        "test_copy_class_override_ignored_or_refused",
        "test_copy_sealed_key_type_override_ignored_or_refused",
        "test_copy_sealed_class_override_ignored_or_refused",
    ],
)
def test_copy_identity_legs_never_take_a_generated_source(
    monkeypatch: pytest.MonkeyPatch, leg: str
) -> None:
    """Their baseline is checked against the known value, which a generated key lacks."""
    from pkcs11_check.testcases import test_keymgmt

    def refuse(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError(
            "refused", int(ck.CKR_TEMPLATE_INCONSISTENT), operation="C_CreateObject"
        )

    def generate(*_args: Any, **_kwargs: Any) -> int:
        pytest.fail("generated a source for a leg that compares with the value")

    monkeypatch.setattr(test_keymgmt, "block_cipher_or_skip", lambda _rs: None)
    monkeypatch.setattr(test_keymgmt, "import_secret_key", refuse)
    monkeypatch.setattr(gk, "generated_instead", generate)

    with pytest.raises(pytest.xfail.Exception, match="copy-mutability source setup"):
        getattr(test_keymgmt.TestCopyForbiddenMutation(), leg)(SimpleNamespace(raw=None, sh=1))


class _Lists(ObjectStore):
    """Refuses a list of allowed mechanisms, or a key without one, or every import."""

    refusal = ck.CKR_TEMPLATE_INCONSISTENT

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        listed = int(ck.CKA_ALLOWED_MECHANISMS) in attributes
        if operation == "C_CreateObject" and self.fault == "no-import":
            return int(self.refusal)
        if listed == (self.fault in ("no-list", "no-import")) and self.fault:
            return int(ck.CKR_ATTRIBUTE_TYPE_INVALID)
        if operation == "C_GenerateKey":
            attributes[int(ck.CKA_VALUE)] = b"g" * 32
        return super().add(attributes, out, operation)


@pytest.mark.parametrize(
    ("fault", "value", "notes", "listed"),
    [
        ("", b"i" * 32, 0, True),
        ("needs-list", b"i" * 32, 0, True),
        ("no-list", b"i" * 32, 1, False),
        ("no-import", b"g" * 32, 1, False),
    ],
)
@pytest.mark.parametrize("refusal", [ck.CKR_TEMPLATE_INCONSISTENT, ck.CKR_FUNCTION_NOT_SUPPORTED])
def test_a_module_that_refuses_the_list_of_mechanisms_gets_a_key_without_it(
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
    value: bytes,
    notes: int,
    listed: bool,
    refusal: int,
) -> None:
    monkeypatch.setattr(gk, "told_attribute", told_attribute)
    reset_import_negotiation_cache()
    module = _Lists(fault)
    module.refusal = refusal  # type: ignore[assignment]
    uses = {ck.CKA_ENCRYPT: True, ck.CKA_TOKEN: False}
    key, got = gk.secret_key_for_mechanism(
        session(module), ck.CKM_AES_ECB, ck.CKK_AES, b"i" * 32, uses
    )
    assert got == value and len(compliance.get_notes()) == notes
    made = module.objects[key].get(int(ck.CKA_ALLOWED_MECHANISMS))
    assert made == (ulong(ck.CKM_AES_ECB) if listed else None)
    reset_import_negotiation_cache()


def test_a_module_that_takes_no_key_at_all_keeps_the_verdict_of_the_import() -> None:
    reset_import_negotiation_cache()
    module = _Lists()
    module.add = lambda *_args: int(ck.CKR_TEMPLATE_INCONSISTENT)  # type: ignore[method-assign]
    with pytest.raises(RefusedImportError):
        gk.secret_key_for_mechanism(session(module), ck.CKM_AES_ECB, ck.CKK_AES, b"i" * 32, {})
    assert compliance.get_notes() == []
    reset_import_negotiation_cache()


_GATE = "skip_unless_create_object_supported"
_ROUTES = frozenset(
    {
        "secret_key_or_generate",
        "secret_key_with_known_value",
        "secret_key_for_mechanism",
        "generated_instead",
        "readable_instead",
    }
)


def _called(node: ast.AST) -> set[str]:
    names = {getattr(call, "func", None) for call in ast.walk(node) if isinstance(call, ast.Call)}
    return {name.id for name in names if isinstance(name, ast.Name)} | {
        name.attr for name in names if isinstance(name, ast.Attribute)
    }


def test_no_test_is_skipped_before_it_tries_a_generated_key() -> None:
    """The gate skips on a module without C_CreateObject, so the other route is never taken."""
    root = Path(gk.__file__).parent
    found = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        functions = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]
        routes = set(_ROUTES)
        for _ in range(2):  # helpers of the file that take the route
            routes |= {f.name for f in functions if _called(f) & routes and f.name[:5] != "test_"}
        for scope in [*functions, *(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef))]:
            gates = [
                part
                for part in (scope.body if isinstance(scope, ast.ClassDef) else [scope])
                if isinstance(part, ast.FunctionDef)
                and any(isinstance(step, ast.Expr) and _GATE in _called(step) for step in part.body)
                and (part is scope or part.decorator_list and part.name[:5] != "test_")
            ]
            if gates and _called(scope) & routes:
                found.append(f"{path.relative_to(root).as_posix()}: {scope.name}")
    assert not found, "\n".join(found)
