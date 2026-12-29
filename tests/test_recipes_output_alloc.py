"""The module-reported output-size allocator turns an absurd length into a legible error.

A misbehaving module can report a garbage required-output length; the two-call output
pattern would then allocate ``CK_BYTE * that`` and raise an opaque OverflowError/MemoryError,
masking the finding behind a cryptic harness error. `_alloc_module_output` re-raises it as a
clear ValueError naming the size, and caps module-reported sizes at 1 GiB by default
(H-6; ``PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES`` overrides).
"""

from __future__ import annotations

import ctypes
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import recipes as raw_recipes
from pkcs11_check.raw.recipes import (
    ImplausibleModuleLengthError,
    _alloc_module_output,
    _two_call_output,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_BUFFER_TOO_SMALL,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_OK,
)

# N-003: resolved lazily so the red phase fails as test failures (missing
# typed observation) rather than a collection error.
OutputLengthOverrunError: Any = getattr(raw_recipes, "OutputLengthOverrunError", None)


def test_alloc_module_output_normal_size_returns_a_buffer_of_it() -> None:
    assert len(_alloc_module_output(64, what="C_Sign")) == 64


def test_alloc_module_output_implausible_size_raises_clear_value_error() -> None:
    # 2**63 overflows ctypes array creation; must become a legible ValueError, not OverflowError
    with pytest.raises(ValueError, match="implausible output length"):
        _alloc_module_output(2**63, what="C_Encrypt")


def test_alloc_module_output_implausible_size_raises_typed_subclass() -> None:
    # The dedicated subclass lets collection-time probes contain provider
    # misbehavior without catching (and masking) true harness bugs.
    with pytest.raises(ImplausibleModuleLengthError, match="C_Encrypt"):
        _alloc_module_output(2**63, what="C_Encrypt")


@pytest.mark.parametrize("size", [2**40, 2**63])
def test_the_operation_that_an_implausible_length_leaves_ends_with_its_session(size: int) -> None:
    """The call is not repeated, so the operation stays active: that is no fault of the next one."""
    raw_recipes.consume_session_reopen_request()
    _alloc_module_output(64, what="C_Digest")
    assert not raw_recipes.session_reopen_requested()
    with pytest.raises(ImplausibleModuleLengthError):
        _alloc_module_output(size, what="C_Digest")
    assert raw_recipes.consume_session_reopen_request()


def test_alloc_module_output_does_not_cap_large_but_valid_sizes() -> None:
    # a large-but-allocatable size (1 MiB, under the 1 GiB cap) must succeed
    buf = _alloc_module_output(1 << 20, what="C_WrapKey")
    assert len(buf) == 1 << 20
    assert isinstance(buf, ctypes.Array)


# ---------------------------------------------------------------------------
# H-6: 1 GiB default cap + PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES override
# ---------------------------------------------------------------------------


def test_alloc_module_output_rejects_over_1gib_without_allocating(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-6: a module-reported size over 1 GiB fails closed before allocating."""
    monkeypatch.delenv("PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES", raising=False)
    with pytest.raises(ImplausibleModuleLengthError, match="implausible output length"):
        _alloc_module_output((1 << 30) + 1, what="C_Encrypt")


def test_alloc_module_output_cap_error_names_size_and_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-6: the cap rejection names the reported size and the escape hatch."""
    monkeypatch.delenv("PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES", raising=False)
    with pytest.raises(ImplausibleModuleLengthError) as ei:
        _alloc_module_output(1 << 31, what="C_Decrypt")
    assert "C_Decrypt" in str(ei.value)
    assert str(1 << 31) in str(ei.value)
    assert "PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES" in str(ei.value)


def test_alloc_module_output_env_override_is_honored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-6: the env override replaces the default cap (lowered here; no big alloc)."""
    monkeypatch.setenv("PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES", "1024")
    buf = _alloc_module_output(1024, what="C_Sign")
    assert len(buf) == 1024
    with pytest.raises(ImplausibleModuleLengthError, match="implausible output length"):
        _alloc_module_output(1025, what="C_Sign")


def test_alloc_module_output_env_override_accepts_large_raise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-6: the override parses as plain bytes, so a raised cap is expressible."""
    monkeypatch.setenv("PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES", str(1 << 31))
    assert raw_recipes._max_module_output_bytes() == 1 << 31


def test_alloc_module_output_invalid_env_falls_back_to_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-6: garbage/empty/non-positive overrides fail closed to the 1 GiB default."""
    for bad in ("not-a-number", "", "0", "-5", "1.5"):
        monkeypatch.setenv("PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES", bad)
        assert raw_recipes._max_module_output_bytes() == 1 << 30
    monkeypatch.delenv("PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES", raising=False)
    assert raw_recipes._max_module_output_bytes() == 1 << 30


def test_alloc_module_output_garbage_env_warns_loudly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """S14: garbage/non-positive overrides warn (missing/empty stay silent)."""
    import warnings

    for bad in ("not-a-number", "0", "-5", "1.5"):
        monkeypatch.setenv("PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES", bad)
        with pytest.warns(UserWarning, match="MAX_MODULE_OUTPUT_BYTES"):
            assert raw_recipes._max_module_output_bytes() == 1 << 30
    for quiet in ("",):
        monkeypatch.setenv("PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES", quiet)
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            assert raw_recipes._max_module_output_bytes() == 1 << 30
    monkeypatch.delenv("PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES", raising=False)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert raw_recipes._max_module_output_bytes() == 1 << 30


def test_encapsulate_key_routes_size_query_through_capped_allocator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-6: C_EncapsulateKey's size-query allocation is capped, not a raw ctypes alloc."""
    from pkcs11_check.raw.recipes import encapsulate_key

    monkeypatch.delenv("PKCS11_CHECK_MAX_MODULE_OUTPUT_BYTES", raising=False)

    class _Mech:
        def byref(self):  # noqa: ANN202
            return None

    calls = {"n": 0}

    def _fake_encapsulate(*args: Any) -> int:
        # args: session, mech, pub_key, tmpl_ptr, tmpl_count, ct_buf, ct_len, key_handle
        ct_len = args[-2]
        ct_len._obj.value = (1 << 30) + 1
        calls["n"] += 1
        return int(CKR_BUFFER_TOO_SMALL)

    raw = SimpleNamespace(C_EncapsulateKey=_fake_encapsulate)
    monkeypatch.setattr(raw_recipes, "_resolve_mech", lambda mechanism, mech_param: _Mech())
    with pytest.raises(ImplausibleModuleLengthError, match="C_EncapsulateKey"):
        encapsulate_key(raw, 1, 2, 0x1055)  # type: ignore[arg-type]
    assert calls["n"] == 1


# ---------------------------------------------------------------------------
# N-003: CKR_OK claiming more bytes than capacity must surface, not slice
# ---------------------------------------------------------------------------


def _scripted_output(script: list[tuple[int, int]]) -> SimpleNamespace:
    """Fake module: each call consumes (rv, out_len) and sets the length out-param."""
    calls = list(script)

    def _fn(*args: Any) -> int:
        rv, out_len = calls.pop(0)
        args[-1]._obj.value = out_len
        return int(rv)

    return SimpleNamespace(C_Encrypt=_fn)


def test_two_call_output_overrun_raises_typed_with_lengths() -> None:
    """N-003: capacity 2 + OK + reported 99 -> typed error, not 2 sliced bytes."""
    assert OutputLengthOverrunError is not None, "N-003 typed observation missing"
    raw = _scripted_output([(int(CKR_OK), 2), (int(CKR_OK), 99)])
    with pytest.raises(OutputLengthOverrunError) as ei:
        _two_call_output(raw, "C_Encrypt", 1, b"hi", 2)
    assert ei.value.call == "C_Encrypt"
    assert ei.value.capacity == 2
    assert ei.value.reported == 99
    assert "99" in str(ei.value) and "2" in str(ei.value)


def test_two_call_output_hint_overrun_raises_typed() -> None:
    """N-003: single-call hint path over-reports -> typed error too."""
    assert OutputLengthOverrunError is not None, "N-003 typed observation missing"
    raw = _scripted_output([(int(CKR_OK), 99)])
    with pytest.raises(OutputLengthOverrunError):
        _two_call_output(raw, "C_Encrypt", 1, b"hi", 2, output_size_hint=2)


def test_overrun_error_is_implausible_subclass() -> None:
    """N-003: existing ImplausibleModuleLengthError handlers keep working."""
    assert OutputLengthOverrunError is not None, "N-003 typed observation missing"
    assert issubclass(OutputLengthOverrunError, ImplausibleModuleLengthError)
    assert issubclass(OutputLengthOverrunError, ValueError)


def test_two_call_output_shorter_output_stays_accepted() -> None:
    """N-003 regression pin: a valid shorter output is still accepted."""
    raw = _scripted_output([(int(CKR_OK), 8), (int(CKR_OK), 3)])
    assert len(_two_call_output(raw, "C_Encrypt", 1, b"hi", 2)) == 3


@pytest.mark.parametrize("hint", [0, 8])
def test_output_that_the_module_did_not_write_is_not_zero(hint: int) -> None:
    """Else a module that writes nothing gives the right answer to every vector of zeros."""
    raw = _scripted_output([(int(CKR_OK), 8)] * (1 if hint else 2))
    assert _two_call_output(raw, "C_Encrypt", 1, b"hi", 2, output_size_hint=hint) != bytes(8)


@pytest.mark.parametrize("written", [b"", b"\x01\x02"])
def test_what_a_refused_decryption_left_has_zeros_for_the_rest(written: bytes) -> None:
    def refuse(*args: Any) -> int:
        args[-2][: len(written)] = written
        return int(CKR_ENCRYPTED_DATA_INVALID)

    raw: Any = SimpleNamespace(C_Decrypt=refuse)
    with pytest.raises(CkrAssertionError) as refused:
        _two_call_output(raw, "C_Decrypt", 1, b"hi", 2, output_size_hint=8)
    assert raw_recipes.output_left_by(refused.value) == written.ljust(8, b"\0")


def test_two_call_output_buffer_too_small_retry_preserved() -> None:
    """N-003 regression pin: the documented retry still recovers and returns."""
    raw = _scripted_output([(int(CKR_OK), 2), (int(CKR_BUFFER_TOO_SMALL), 4), (int(CKR_OK), 4)])
    out = _two_call_output(raw, "C_Encrypt", 1, b"hi", 2, retry_on_buffer_too_small=True)
    assert len(out) == 4


def _fake_message_module(claimed: int) -> tuple[SimpleNamespace, list[str]]:
    """A module whose C_EncryptMessage and C_DecryptMessage claim ``claimed`` bytes."""
    called: list[str] = []

    def one_shot(name: str) -> Any:
        def call(*args: Any) -> int:
            called.append(name)
            args[-1]._obj.value = 16 if args[-2] is None else claimed
            return int(CKR_OK)

        return call

    def simple(name: str) -> Any:
        def call(*_args: Any) -> int:
            called.append(name)
            return int(CKR_OK)

        return call

    names = ("C_MessageEncryptInit", "C_MessageEncryptFinal")
    names += ("C_MessageDecryptInit", "C_MessageDecryptFinal")
    functions = {name: simple(name) for name in names}
    functions |= {name: one_shot(name) for name in ("C_EncryptMessage", "C_DecryptMessage")}
    return SimpleNamespace(**functions), called


@pytest.mark.parametrize(
    ("recipe", "function"),
    [("message_encrypt", "C_EncryptMessage"), ("message_decrypt", "C_DecryptMessage")],
)
def test_message_output_longer_than_the_buffer_is_an_error(
    monkeypatch: pytest.MonkeyPatch, recipe: str, function: str
) -> None:
    cancelled: list[int] = []
    monkeypatch.setattr(
        raw_recipes, "_cancel_operation", lambda _raw, session, _flag: cancelled.append(session)
    )
    raw, called = _fake_message_module(claimed=17)
    with pytest.raises(OutputLengthOverrunError) as ei:
        getattr(raw_recipes, recipe)(raw, 7, 2, 0x1087, b"0123456789abcdef")
    assert (ei.value.call, ei.value.capacity, ei.value.reported) == (function, 16, 17)
    assert called.count(function) == 2
    assert cancelled == [7]


@pytest.mark.parametrize("claimed", [0, 12, 16])
def test_message_output_that_fits_is_returned(claimed: int) -> None:
    raw, called = _fake_message_module(claimed=claimed)
    out = raw_recipes.message_encrypt(raw, 7, 2, 0x1087, b"0123456789abcdef")  # type: ignore[arg-type]
    assert len(out) == claimed
    assert called[-1] == "C_MessageEncryptFinal"


def _fake_kem_module(claimed: int) -> tuple[SimpleNamespace, list[int]]:
    """A module whose C_EncapsulateKey needs 32 bytes and then claims ``claimed``."""
    destroyed: list[int] = []

    def encapsulate(*args: Any) -> int:
        length, key = args[-2]._obj, args[-1]._obj
        if args[-3] is None:
            length.value = 32
            return int(CKR_BUFFER_TOO_SMALL)
        length.value = claimed
        key.value = 5
        return int(CKR_OK)

    def destroy(_session: int, handle: int) -> int:
        destroyed.append(int(handle))
        return int(CKR_OK)

    return SimpleNamespace(C_EncapsulateKey=encapsulate, C_DestroyObject=destroy), destroyed


def test_encapsulated_ciphertext_longer_than_the_buffer_is_an_error() -> None:
    """The caller never learns of the key, so it must not stay in the session."""
    raw, destroyed = _fake_kem_module(claimed=33)
    with pytest.raises(OutputLengthOverrunError) as ei:
        raw_recipes.encapsulate_key(raw, 7, 2, 0x17)  # type: ignore[arg-type]
    assert (ei.value.call, ei.value.capacity, ei.value.reported) == ("C_EncapsulateKey", 32, 33)
    assert destroyed == [5]


@pytest.mark.parametrize("claimed", [31, 32])
def test_encapsulated_ciphertext_that_fits_is_returned(claimed: int) -> None:
    raw, destroyed = _fake_kem_module(claimed=claimed)
    key, ciphertext = raw_recipes.encapsulate_key(raw, 7, 2, 0x17)  # type: ignore[arg-type]
    assert (key, len(ciphertext)) == (5, claimed)
    assert destroyed == []


@pytest.mark.parametrize("second", [int(CKR_OK), int(CKR_ENCRYPTED_DATA_INVALID)])
def test_a_key_that_the_question_for_the_length_made_does_not_stay(second: int) -> None:
    """The caller learns of one key, so the other one must not stay in the session."""
    handles, destroyed = iter((11, 12)), list[int]()

    def encapsulate(*args: Any) -> int:
        args[-2]._obj.value = 32
        if args[-3] is not None and second != CKR_OK:
            return second
        args[-1]._obj.value = next(handles)
        return int(CKR_OK)

    def destroy(_session: int, handle: int) -> int:
        destroyed.append(int(handle))
        return int(CKR_OK)

    raw: Any = SimpleNamespace(C_EncapsulateKey=encapsulate, C_DestroyObject=destroy)
    if second == CKR_OK:
        assert raw_recipes.encapsulate_key(raw, 7, 2, 0x17)[0] == 12
    else:
        with pytest.raises(CkrAssertionError):
            raw_recipes.encapsulate_key(raw, 7, 2, 0x17)
    assert destroyed == [11]
