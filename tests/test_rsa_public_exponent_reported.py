"""The public exponent that the module reports is the one that was requested."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_object


@pytest.fixture(autouse=True)
def _clean() -> None:
    classification.clear()


def _run(monkeypatch: pytest.MonkeyPatch, reported: bytes) -> None:
    requested: list[dict[int, Any]] = []

    def generate(*_args: Any, public_attrs: dict[int, Any], **_kwargs: Any) -> tuple[int, int]:
        requested.append(public_attrs)
        return 1, 2

    monkeypatch.setattr(test_object, "gen_rsa_keypair_or_xfail", generate)
    monkeypatch.setattr(
        test_object, "read_attributes", lambda *_a: {ck.CKA_PUBLIC_EXPONENT: reported}
    )
    monkeypatch.setattr(test_object, "destroy_quietly", lambda *_a: None)
    test_object.TestKeyPairAttributes().test_rsa_public_exponent(SimpleNamespace(raw=None, sh=1))
    assert requested == [{ck.CKA_PUBLIC_EXPONENT: b"\x01\x00\x01"}]


def test_the_requested_exponent_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run(monkeypatch, b"\x01\x00\x01")
    assert not classification.get_records()


@pytest.mark.parametrize("reported", [b"\x03", b"\x11"], ids=["3", "17"])
def test_another_common_exponent_than_requested_fails(
    monkeypatch: pytest.MonkeyPatch, reported: bytes
) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(monkeypatch, reported)
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("wrong_result", "metadata")
