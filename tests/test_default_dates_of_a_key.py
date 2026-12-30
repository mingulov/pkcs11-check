"""The dates of a key that got none: empty in one of the known ways, or a finding."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import CKA_END_DATE, CKA_START_DATE
from pkcs11_check.testcases import test_attribute_enforcement as subject
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


@pytest.mark.parametrize("attribute", [CKA_START_DATE, CKA_END_DATE], ids=["start", "end"])
@pytest.mark.parametrize(
    ("value", "verdict"),
    [
        *((empty, "pass") for empty in ("", b"", "00000000", b"\0" * 8, " " * 8, None)),
        ("20260101", "xfail"),
        (b"\x07\xea\x01\x01\0\0\0\0", "fail"),
        ("2026-1-1", "fail"),
        (7, "fail"),
    ],
)
def test_the_default_is_empty(
    attribute: int, value: Any, verdict: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    read = {int(CKA_START_DATE): "", int(CKA_END_DATE): "", int(attribute): value}
    monkeypatch.setattr(subject, "gen_aes_key_or_xfail", lambda *_a, **_k: 7)
    monkeypatch.setattr(subject, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(subject, "_read_attributes_or_xfail", lambda *_a, **_k: read)
    monkeypatch.setattr(subject, "_attribute_value", lambda attrs, one, **_k: attrs[int(one)])
    session = SimpleNamespace(raw=None, sh=1)
    test = subject.TestDateAttributes().test_empty_dates_by_default
    assert outcome(lambda: test(session)) == verdict
