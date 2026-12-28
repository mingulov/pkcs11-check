"""The module cannot know what a key was before C_CreateObject or C_UnwrapKey made it."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CKA_ALWAYS_SENSITIVE,
    CKA_EXTRACTABLE,
    CKA_LOCAL,
    CKA_NEVER_EXTRACTABLE,
    CKA_SENSITIVE,
    CKR_OK,
)
from pkcs11_check.testcases import _unwrapped_key
from pkcs11_check.testcases.test_key_flags import TestHistoryOfAGivenKey as _GivenKey
from tests._scripted_objects import Attributes, ObjectStore, parse, session
from tests.test_unnamed_refusals import outcome

SENSITIVE, EXTRACTABLE = int(CKA_SENSITIVE), int(CKA_EXTRACTABLE)
ALWAYS, NEVER, LOCAL = int(CKA_ALWAYS_SENSITIVE), int(CKA_NEVER_EXTRACTABLE), int(CKA_LOCAL)


class _Module(ObjectStore):
    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        flags = {ALWAYS: b"\0", NEVER: b"\0", LOCAL: b"\0"}
        made = {SENSITIVE: b"\0", EXTRACTABLE: b"\1"} | attributes | flags
        if self.fault == "both true":
            made |= {ALWAYS: b"\1", NEVER: b"\1"}
        elif self.fault == "from the template":
            made |= {ALWAYS: made[SENSITIVE], NEVER: bytes([not made[EXTRACTABLE][0]])}
        elif self.fault == "local":
            made[LOCAL] = b"\1"
        elif self.fault == "tells nothing":
            for flag in flags:
                del made[flag]
        return super().add(made, out, operation)

    def C_WrapKey(self, _sh: int, _m: Any, _k: int, _key: int, out: Any, size: Any) -> int:  # noqa: N802
        size._obj.value = 40
        return int(CKR_OK)

    def C_UnwrapKey(  # noqa: N802
        self, _sh: int, _m: Any, _k: int, _in: Any, _n: int, template: Any, count: int, out: Any
    ) -> int:
        return self.add(parse(template, count), out, "C_UnwrapKey")


@pytest.mark.parametrize("sealed", [True, False], ids=["sealed", "open"])
@pytest.mark.parametrize("maker", ["C_CreateObject", "C_UnwrapKey"])
@pytest.mark.parametrize(
    ("fault", "wrong"),
    [
        ("", []),
        ("both true", ["CKA_ALWAYS_SENSITIVE", "CKA_NEVER_EXTRACTABLE"]),
        ("from the template", ["CKA_ALWAYS_SENSITIVE", "CKA_NEVER_EXTRACTABLE"]),
        ("local", ["CKA_LOCAL"]),
    ],
)
def test_each_false_flag_is_found(
    monkeypatch: pytest.MonkeyPatch, fault: str, wrong: list[str], maker: str, sealed: bool
) -> None:
    monkeypatch.setattr(_unwrapped_key, "require_operational_aes_keygen", lambda _rs: None)
    module = _Module(fault)
    if fault == "from the template" and not sealed:
        wrong = []  # Such a module is wrong only for a key that is sealed from the start.
    if maker == "C_CreateObject":
        # test_imported_key_is_not_local looks at this flag.
        wrong = [name for name in wrong if name != "CKA_LOCAL"]
    ends = outcome(
        lambda: _GivenKey().test_flags_do_not_claim_a_history(session(module), maker, sealed)
    )
    assert ends == ("fail" if wrong else "pass")
    records = classification.get_records()
    assert [(r.reason, r.kind, r.operation) for r in records] == [
        ("self_contradiction", "metadata", maker)
    ] * len(wrong)
    assert all(name in str(record.summary) for name, record in zip(wrong, records, strict=True))
    assert not module.objects


@pytest.mark.parametrize("maker", ["C_CreateObject", "C_UnwrapKey"])
def test_a_module_without_these_flags_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, maker: str
) -> None:
    monkeypatch.setattr(_unwrapped_key, "require_operational_aes_keygen", lambda _rs: None)
    module = _Module("tells nothing")
    outcome(lambda: _GivenKey().test_flags_do_not_claim_a_history(session(module), maker, True))
    assert {record.reason for record in classification.get_records()} == {"honest_deviation"}
