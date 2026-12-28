"""A program that ends without C_Finalize: the module must not crash in the end of the process."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.testcases.test_init import TestEndOfTheProcess as EndOfTheProcess
from tests.test_native_contract_fixture import contract_fixture_so as contract_fixture_so
from tests.test_unnamed_refusals import outcome


@pytest.mark.parametrize("session", [False, True])
@pytest.mark.parametrize(
    ("mode", "ends"),
    [
        ("random", "pass"),
        ("random-segv-exit", "fail"),
        # Nothing is closed, so a fault in these two calls is not reached.
        ("segv-close", "pass"),
        ("hang-finalize", "pass"),
    ],
)
def test_only_the_end_itself_counts(
    contract_fixture_so: Path, monkeypatch: pytest.MonkeyPatch, mode: str, ends: str, session: bool
) -> None:
    monkeypatch.setenv("PKCS11_CONTRACT_FIXTURE_MODE", mode)
    config: Any = SimpleNamespace(module=contract_fixture_so, slot=0, pin=None, interface="auto")
    test = EndOfTheProcess().test_a_program_that_ends_without_c_finalize
    assert outcome(lambda: test(config, session)) == ends
    records = classification.get_records()
    assert [(r.reason, r.kind) for r in records] == (
        [("crash", "lifecycle")] if ends == "fail" else []
    )
    if records:
        assert "ends without C_Finalize" in str(records[0].summary)
