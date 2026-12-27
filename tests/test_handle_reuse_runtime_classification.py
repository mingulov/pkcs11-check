"""Regression tests for destroyed-handle runtime classification."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw.bootstrap import login_user, open_session
from pkcs11_check.raw.types_std import (
    CKA_LABEL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKU_USER,
)
from pkcs11_check.testcases import test_resource
from pkcs11_check.testcases.ckr import test_ckr_object
from pkcs11_check.testcases.security import test_handle_reuse
from tests._handle_module import MECHANISMS, PIN, SLOT, HandleModule
from tests._scripted_objects import ObjectStore
from tests._skip_assert import assert_skips


def _session(*mechanisms: str, raw: Any | None = None) -> SimpleNamespace:
    names = set(mechanisms)
    return SimpleNamespace(
        raw=raw if raw is not None else SimpleNamespace(C_DestroyObject=lambda *_a: CKR_OK),
        sh=1,
        has_mechanism=lambda name: name in names,
    )


def test_get_attribute_after_destroy_success_is_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        test_handle_reuse,
        "gen_aes_key_or_xfail",
        lambda *_a, **_k: 7,
        raising=False,
    )
    monkeypatch.setattr(test_handle_reuse, "gen_aes_key", lambda *_a, **_k: 7, raising=False)
    monkeypatch.setattr(test_handle_reuse, "read_attributes", lambda *_a, **_k: {})

    with pytest.raises(pytest.fail.Exception, match="succeeded"):
        test_handle_reuse.TestHandleReuseAfterDestroy().test_get_attribute_after_destroy(
            _session("AES_KEY_GEN")
        )


def test_get_attribute_after_destroy_python_bug_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _bug(*_args: Any, **_kwargs: Any) -> dict[Any, Any]:
        raise RuntimeError("readback bug")

    monkeypatch.setattr(
        test_handle_reuse,
        "gen_aes_key_or_xfail",
        lambda *_a, **_k: 7,
        raising=False,
    )
    monkeypatch.setattr(test_handle_reuse, "gen_aes_key", lambda *_a, **_k: 7, raising=False)
    monkeypatch.setattr(test_handle_reuse, "read_attributes", _bug)

    with pytest.raises(RuntimeError, match="readback bug"):
        test_handle_reuse.TestHandleReuseAfterDestroy().test_get_attribute_after_destroy(
            _session("AES_KEY_GEN")
        )


@pytest.mark.parametrize(
    "use", ["get_attribute_after_destroy", "double_destroy", "set_attribute_after_destroy"]
)
def test_a_token_without_aes_keys_destroys_a_data_object(use: str) -> None:
    test = getattr(test_handle_reuse.TestHandleReuseAfterDestroy(), f"test_{use}")
    correct = ObjectStore()
    get, change = correct.C_GetAttributeValue, correct.C_SetAttributeValue
    gone = int(CKR_OBJECT_HANDLE_INVALID)
    correct.C_GetAttributeValue = lambda sh, handle, *more: (  # type: ignore[method-assign]
        get(sh, handle, *more) if handle in correct.objects else gone
    )
    correct.C_SetAttributeValue = lambda sh, handle, *more: (  # type: ignore[method-assign]
        change(sh, handle, *more) if handle in correct.objects else gone
    )
    test(_session(raw=correct))
    assert classification.get_records() == []


def test_a_token_that_makes_neither_is_skipped() -> None:
    raw = SimpleNamespace(C_CreateObject=lambda *_a: CKR_FUNCTION_NOT_SUPPORTED)
    assert_skips(
        test_handle_reuse.TestHandleReuseAfterDestroy().test_double_destroy, _session(raw=raw)
    )


def test_encrypt_after_destroy_unexpected_ckr_xfails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Phase 3 lifecycle: a non-handle clean reject on a destroyed handle is now a
    # noted deviation (xfail), not a hard fail.
    raw = SimpleNamespace(
        C_DestroyObject=lambda *_a: CKR_OK,
        C_EncryptInit=lambda *_a: CKR_MECHANISM_INVALID,
    )
    monkeypatch.setattr(
        test_handle_reuse,
        "gen_aes_key_or_xfail",
        lambda *_a, **_k: 7,
        raising=False,
    )
    monkeypatch.setattr(test_handle_reuse, "gen_aes_key", lambda *_a, **_k: 7, raising=False)

    with pytest.raises(pytest.xfail.Exception, match="use-after-destroy"):
        test_handle_reuse.TestHandleReuseAfterDestroy().test_encrypt_after_destroy(
            _session("AES_KEY_GEN", "AES_ECB", raw=raw)
        )


def test_encrypt_after_destroy_success_is_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Phase 3 lifecycle: the op succeeding on a destroyed handle is a genuine fail.
    from _pytest.outcomes import Failed, XFailed

    raw = SimpleNamespace(
        C_DestroyObject=lambda *_a: CKR_OK,
        C_EncryptInit=lambda *_a: CKR_OK,
    )
    monkeypatch.setattr(
        test_handle_reuse,
        "gen_aes_key_or_xfail",
        lambda *_a, **_k: 7,
        raising=False,
    )
    monkeypatch.setattr(test_handle_reuse, "gen_aes_key", lambda *_a, **_k: 7, raising=False)

    with pytest.raises(Failed, match="use-after-destroy") as ei:
        test_handle_reuse.TestHandleReuseAfterDestroy().test_encrypt_after_destroy(
            _session("AES_KEY_GEN", "AES_ECB", raw=raw)
        )
    assert not isinstance(ei.value, XFailed)


def test_double_destroy_unexpected_ckr_xfails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0

    def _destroy(*_args: Any) -> int:
        nonlocal calls
        calls += 1
        return CKR_OK if calls == 1 else CKR_MECHANISM_INVALID

    raw = SimpleNamespace(
        C_DestroyObject=_destroy, C_GetAttributeValue=lambda *_a: CKR_OBJECT_HANDLE_INVALID
    )
    monkeypatch.setattr(
        test_handle_reuse,
        "gen_aes_key_or_xfail",
        lambda *_a, **_k: 7,
        raising=False,
    )
    monkeypatch.setattr(test_handle_reuse, "gen_aes_key", lambda *_a, **_k: 7, raising=False)

    with pytest.raises(pytest.xfail.Exception, match="use-after-destroy"):
        test_handle_reuse.TestHandleReuseAfterDestroy().test_double_destroy(
            _session("AES_KEY_GEN", raw=raw)
        )


class _TakenAtOnce(HandleModule):
    """Gives the number of a destroyed object to an object of somebody else at once."""

    label = b"somebody else's key"

    def C_DestroyObject(self, sh: int, handle: int) -> int:  # noqa: N802
        found = self.objects.get(handle)
        rv = super().C_DestroyObject(sh, handle)
        if rv == CKR_OK and found is not None:
            found.attributes[int(CKA_LABEL)] = self.label
            self.objects[handle] = found
        return rv


def _logged_in(module: HandleModule) -> Any:
    sh = open_session(module, SLOT, 6)
    login_user(module, sh, int(CKU_USER), PIN)
    return SimpleNamespace(
        raw=module, sh=sh, slot_id=SLOT, has_mechanism=lambda name: name in MECHANISMS
    )


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    clear_notes()
    yield
    clear_notes()
    classification.clear()


_CHANGING = {
    "destroy": lambda rs: test_handle_reuse.TestHandleReuseAfterDestroy().test_double_destroy(rs),
    "set": lambda rs: (
        test_handle_reuse.TestHandleReuseAfterDestroy().test_set_attribute_after_destroy(rs)
    ),
    "copy": lambda rs: test_handle_reuse.TestHandleReuseAfterDestroy().test_copy_after_destroy(rs),
    "resource": lambda rs: test_resource.TestUseAfterDestroy().test_double_destroy(rs),
    "ckr": lambda rs: test_ckr_object.TestCopyObjectErrors().test_copy_destroyed_handle(rs),
}


@pytest.mark.parametrize("change", _CHANGING.values(), ids=_CHANGING)
def test_an_object_that_has_the_number_now_is_not_changed(change: Any) -> None:
    module = _TakenAtOnce()
    rs = _logged_in(module)
    change(rs)
    assert [each.attributes[int(CKA_LABEL)] for each in module.objects.values()] == [module.label]
    assert len(get_notes()) == 1 and "handle number reused" in get_notes()[0].description


@pytest.mark.parametrize("change", _CHANGING.values(), ids=_CHANGING)
def test_a_destroyed_object_that_still_works_is_a_failure(change: Any) -> None:
    class Lives(HandleModule):
        def C_DestroyObject(self, *_args: Any) -> int:  # noqa: N802
            return int(CKR_OK)

    module = Lives()
    rs = _logged_in(module)
    with pytest.raises(pytest.fail.Exception):
        change(rs)
