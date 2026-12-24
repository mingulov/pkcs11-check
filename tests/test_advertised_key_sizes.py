"""Key size limits: a token may support few sizes, but its limits must make sense."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_AES_CBC,
    CKM_RSA_PKCS,
    CKR_DEVICE_ERROR,
    CKR_KEY_SIZE_RANGE,
)
from pkcs11_check.testcases import test_mechanism as mechanism
from pkcs11_check.testcases import test_surface_audit as surface

FAILS = pytest.fail.Exception
XFAILS = pytest.xfail.Exception


def _token(**more: Any) -> Any:
    return SimpleNamespace(raw=object(), sh=1, slot_id=0, has_mechanism=lambda _n: True, **more)


def _limits(monkeypatch: pytest.MonkeyPatch, module: Any, low: int, high: int) -> None:
    info = {"min_key_size": low, "max_key_size": high, "flags": 0}
    monkeypatch.setattr(module, "get_mechanism_info", lambda *_a, **_k: info)


@pytest.mark.parametrize(
    ("low", "high", "good"),
    [
        (16, 32, True),
        (16, 16, True),
        (32, 32, True),
        (1, 1024, True),
        (128, 256, False),  # bits
        (128, 128, False),
        (32, 16, False),
        (0, 0, False),
        (17, 23, False),  # no AES key has such a size
        (64, 512, False),
    ],
)
def test_aes_limits(monkeypatch: pytest.MonkeyPatch, low: int, high: int, good: bool) -> None:
    monkeypatch.setattr(mechanism, "get_mechanism_list", lambda *_a: [int(CKM_AES_CBC)])
    _limits(monkeypatch, mechanism, low, high)
    check = mechanism.TestMechanismInfo().test_aes_key_sizes
    if good:
        check(_token())
        return
    with pytest.raises(FAILS, match=f"{low}.*{high}"):
        check(_token())
    assert classification.get_records()[-1].reason == "self_contradiction"


@pytest.mark.parametrize(
    ("low", "high", "good"),
    [
        (512, 16384, True),
        (3072, 4096, True),
        (2048, 2048, True),
        (1024, 1024, True),
        (512, 1024, True),
        (0, 4096, True),
        (128, 512, False),  # bytes
        (64, 1024, False),
        (256, 256, False),
        (4096, 2048, False),
        (0, 0, False),
    ],
)
def test_rsa_limits(monkeypatch: pytest.MonkeyPatch, low: int, high: int, good: bool) -> None:
    monkeypatch.setattr(mechanism, "get_mechanism_list", lambda *_a: [int(CKM_RSA_PKCS)])
    _limits(monkeypatch, mechanism, low, high)
    check = mechanism.TestMechanismInfo().test_rsa_key_sizes
    if good:
        check(_token())
        return
    with pytest.raises(FAILS, match=f"{low}.*{high}"):
        check(_token())


@pytest.mark.parametrize("listed", [0, 1, 11])
def test_any_number_of_mechanisms_but_none_is_fine(
    monkeypatch: pytest.MonkeyPatch, listed: int
) -> None:
    monkeypatch.setattr(mechanism, "get_mechanism_list", lambda *_a: list(range(listed)))
    check = mechanism.TestMechanismCategories().test_mechanism_count_reasonable
    if listed:
        check(_token())
    else:
        with pytest.raises(AssertionError):
            check(_token())


def _generates(sizes: set[int], code: int, asked: list[int]) -> Any:
    def generate(_raw: Any, _sh: int, bits: int, *_a: Any, **_k: Any) -> Any:
        asked.append(bits)
        if bits not in sizes:
            raise CkrAssertionError("refused", code)
        return (1, 2) if bits >= 512 else 1

    return generate


_AES, _RSA = "test_generate_key_all_aes_sizes", "test_generate_rsa_various_sizes"


@pytest.mark.parametrize(
    ("test", "sizes", "limits", "code", "verdict"),
    [
        (_AES, {128}, (16, 16), CKR_KEY_SIZE_RANGE, None),
        (_AES, {128}, (128, 128), CKR_KEY_SIZE_RANGE, None),  # its unit is judged elsewhere
        (_AES, {128}, (16, 32), CKR_KEY_SIZE_RANGE, XFAILS),  # advertised, then refused
        (_AES, {128}, (16, 16), CKR_DEVICE_ERROR, XFAILS),
        (_AES, {128}, (16, 16), 0x1234, CkrAssertionError),
        (_AES, set(), (8, 8), CKR_KEY_SIZE_RANGE, pytest.skip.Exception),
        (_RSA, {3072, 4096}, (3072, 4096), CKR_KEY_SIZE_RANGE, None),
        (_RSA, {3072, 4096}, (1024, 4096), CKR_KEY_SIZE_RANGE, XFAILS),
        (_RSA, {3072, 4096}, (3072, 4096), 0x1234, CkrAssertionError),
    ],
)
def test_a_size_that_is_not_advertised_may_be_refused(
    monkeypatch: pytest.MonkeyPatch,
    test: str,
    sizes: set[int],
    limits: tuple[int, int],
    code: int,
    verdict: Any,
) -> None:
    asked: list[int] = []
    _limits(monkeypatch, surface, *limits)
    monkeypatch.setattr(surface, "gen_aes_key", _generates(sizes, int(code), asked))
    monkeypatch.setattr(surface, "gen_rsa_keypair", _generates(sizes, int(code), asked))
    monkeypatch.setattr(surface, "destroy_quietly", lambda *_a: None)
    check = getattr(surface.TestFunctionRobustness(), test)
    if verdict is None:
        check(_token())
        assert asked == ([128, 192, 256] if test == _AES else [1024, 2048, 3072, 4096])
    else:
        with pytest.raises(verdict):
            check(_token())


def test_a_working_token_is_not_asked_for_its_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(surface, "gen_aes_key", lambda *_a: 1)
    monkeypatch.setattr(surface, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(surface, "get_mechanism_info", None)
    surface.TestFunctionRobustness().test_generate_key_all_aes_sizes(_token())


@pytest.mark.parametrize(("high", "bits"), [(16, 128), (24, 192), (32, 256), (0, 256), (256, 256)])
def test_the_cipher_is_tried_with_a_size_that_it_has(
    monkeypatch: pytest.MonkeyPatch, high: int, bits: int
) -> None:
    _limits(monkeypatch, surface, 16, high)
    asked: list[int] = []
    monkeypatch.setattr(surface, "gen_aes_key_or_xfail", lambda _rs, size: asked.append(size) or 1)
    monkeypatch.setattr(surface, "encrypt_single", lambda *_a: b"x")
    monkeypatch.setattr(surface, "destroy_quietly", lambda *_a: None)
    surface.TestMechanismFlagsConsistency().test_aes_encrypt_flag_matches_capability(_token())
    assert asked == [bits]
