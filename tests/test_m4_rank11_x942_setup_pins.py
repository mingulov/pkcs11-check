"""x942 setup heads characterization pins (W 28x6).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared x942 setup heads helper).
Consumer: the x942 setup heads shared helper (the mechanism gate + deterministic
party-key setup head in the six two-party derive tests in
``src/pkcs11_check/testcases/test_x942_dh.py``) and the suite.

Characterization record (frozen): occurrences at 2409, 2599, 2710, 2908, 3101, 3214;
fp ``ffc94c4045aa9a36``; all IN-PLACE. The pins share the x942 pin driver
(``tests/_m4_x942_pin_drive.py``) and pin per-occurrence gate/purpose/key
constants plus the setup-failure -> xfail routing the ``_x942_setup_or_xfail``
wrapper provides.
"""

from __future__ import annotations

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_DEVICE_ERROR
from pkcs11_check.testcases import test_x942_dh as mod
from tests._m4_x942_pin_drive import CASE_IDS, CASES, _Case, drive, expect_pass

_AGREE = b"A" * 32


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_m4_r11_setup_args(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """Each setup head gates its mechanism and imports its deterministic parties."""
    _cls, _method, gate, stem = case
    recorded = expect_pass(monkeypatch, case, alice_value=_AGREE, bob_value=_AGREE)
    assert recorded["mechanisms"] == [gate]
    assert recorded["purposes"] == [f"{stem} deterministic key import"] * 2
    assert recorded["imports"] == [
        (
            getattr(mod, "_X942_RFC5114_ALICE_PRIVATE"),
            getattr(mod, "_X942_EXTENDED_ALICE_PRIVATE_2"),
        ),
        (
            getattr(mod, "_X942_EXTENDED_BOB_PRIVATE_1"),
            getattr(mod, "_X942_EXTENDED_BOB_PRIVATE_2"),
        ),
    ]


@pytest.mark.parametrize("case", CASES, ids=CASE_IDS)
def test_m4_r11_setup_failure_xfails(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """A refused deterministic import xfails as not-operational (never fails)."""
    with pytest.raises(pytest.xfail.Exception, match="not operational"):
        drive(
            monkeypatch,
            case,
            alice_value=_AGREE,
            bob_value=_AGREE,
            import_error=CkrAssertionError("import refused", int(CKR_DEVICE_ERROR)),
        )
