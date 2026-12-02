"""QC10a unwrap-setup sequence characterization pins (W 104x2).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared QC10a unwrap-setup sequence helper).
Consumer: the QC10a unwrap-setup sequence shared helper (the KEK + target + wrap setup sequence
in the two unwrap tests in
``src/pkcs11_check/testcases/security/test_public_session_private_creation.py``)
and the suite.

Characterization record (frozen): occurrences at 2487-2590
(``TestSOPrivateCreation.test_so_cannot_unwrap_private_key``) and 2882-2985
(``TestUserPrivateCreationControls.test_user_can_unwrap_private_key``); fp
``b40db74ccf36bbd3``; both IN-PLACE. Note the span starts mid-dict (the
``kek_attempt`` head above line 2487/2882 is outside the span).

The pins drive both tests against fakes and record the full setup call
sequence (attempt dicts, inventory legs, judge args, wrap args, failure
routing): any extraction change to a label, leg, operation, phase, or
attempt attribute fails the pin.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_WRAP,
    CKM_AES_KEY_WRAP,
    CKR_DEVICE_ERROR,
    CKR_OK,
)
from pkcs11_check.testcases.security import test_public_session_private_creation as mod

_CASES: tuple[tuple[str, str, str, str, str], ...] = (
    # (class, method, label stem, kek label prefix, target label prefix)
    (
        "TestSOPrivateCreation",
        "test_so_cannot_unwrap_private_key",
        "SO C_UnwrapKey CKA_PRIVATE=True",
        "unwrap-kek",
        "unwrap-tgt",
    ),
    (
        "TestUserPrivateCreationControls",
        "test_user_can_unwrap_private_key",
        "USER C_UnwrapKey CKA_PRIVATE=True",
        "uunwrap-kek",
        "uunwrap-tgt",
    ),
)

_CASE_IDS = [case[1] for case in _CASES]


class _Pin:
    def get_secret_value(self) -> str:
        return "1234"


class _RawSession:
    def __init__(self) -> None:
        self.mechanisms: list[str] = []
        self.raw = object()
        self.sh = 7

    def has_mechanism(self, name: str) -> bool:
        self.mechanisms.append(name)
        return True


class _LoginScope:
    def __init__(self, value: object) -> None:
        self._value = value

    def __enter__(self) -> object:
        return self._value

    def __exit__(self, *args: object) -> None:
        return None


def _cfg() -> SimpleNamespace:
    return SimpleNamespace(module="/tmp/fake-pkcs11.so", slot=0, pin=_Pin())


def _drive(
    monkeypatch: pytest.MonkeyPatch,
    case: tuple[str, str, str, str, str],
    *,
    gen_key_error: BaseException | None = None,
    recorded: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cls_name, method_name, _label, _kek_prefix, _tgt_prefix = case
    if recorded is None:
        recorded = {}
    recorded.update(
        {
            "gen_keys": [],
            "setup_failed": [],
            "inventories": [],
            "after_inventories": [],
            "judge_setup": [],
            "judge_wrap": [],
            "wraps": [],
            "labels": [],
            "legs": [],
            "destroys": [],
        }
    )
    label_counter = 0
    gen_counter = 0

    def _fake_unique_label(prefix: str) -> str:
        nonlocal label_counter
        label_counter += 1
        recorded["labels"].append(prefix)
        return f"{prefix}-M4-{label_counter}"

    def _fake_gen_key(raw: Any, sh: Any, bits: int, **kwargs: Any) -> int:
        nonlocal gen_counter
        if gen_key_error is not None:
            raise gen_key_error
        gen_counter += 1
        recorded["gen_keys"].append((bits, dict(kwargs)))
        return 300 + gen_counter

    def _fake_setup_failed(exc: object, **kwargs: Any) -> Any:
        recorded["setup_failed"].append(dict(kwargs))
        raise pytest.xfail.Exception("canned setup failure")

    def _fake_inventory(*args: Any, **kwargs: Any) -> dict[str, int]:
        recorded["inventories"].append(dict(kwargs))
        return {"inv": len(recorded["inventories"])}

    def _fake_after_inventory(*args: Any, **kwargs: Any) -> dict[str, int]:
        recorded["after_inventories"].append(dict(kwargs))
        return {"after": len(recorded["after_inventories"])}

    def _fake_judge_setup(*args: Any, **kwargs: Any) -> None:
        recorded["judge_setup"].append((args, dict(kwargs)))

    def _fake_judge_wrap(*args: Any, **kwargs: Any) -> None:
        recorded["judge_wrap"].append((args, dict(kwargs)))

    def _fake_wrap(*args: Any) -> bytes:
        recorded["wraps"].append(tuple(args))
        return b"WRAPPED"

    def _fake_positive_leg(*args: Any, **kwargs: Any) -> None:
        recorded["legs"].append(("positive", dict(kwargs)))

    def _fake_negative_leg(*args: Any, **kwargs: Any) -> None:
        recorded["legs"].append(("negative", dict(kwargs)))

    def _fake_destroy(*args: Any) -> None:
        recorded["destroys"].append(args[2])

    monkeypatch.setattr(mod, "_qc10a_unique_label", _fake_unique_label)
    monkeypatch.setattr(mod, "gen_aes_key", _fake_gen_key)
    monkeypatch.setattr(mod, "_qc10a_setup_failed", _fake_setup_failed)
    monkeypatch.setattr(mod, "_qc10a_inventory_or_classify", _fake_inventory)
    monkeypatch.setattr(mod, "_qc10a_after_inventory_or_judge", _fake_after_inventory)
    monkeypatch.setattr(mod, "_qc10a_judge_setup_success", _fake_judge_setup)
    monkeypatch.setattr(mod, "_qc10a_judge_wrap_setup_success", _fake_judge_wrap)
    monkeypatch.setattr(mod, "wrap_key", _fake_wrap)
    monkeypatch.setattr(mod, "_qc10a_so_pins", lambda *a: ("U", "S", False))
    monkeypatch.setattr(mod, "_qc10a_login_user_verified", lambda *a, **k: None)
    monkeypatch.setattr(mod, "_qc10a_so_login_scope", lambda *a, **k: _LoginScope((99, "scope")))
    monkeypatch.setattr(mod, "_qc10a_prove_source_visible", lambda *a, **k: None)
    monkeypatch.setattr(mod, "_qc10a_run_positive_leg", _fake_positive_leg)
    monkeypatch.setattr(mod, "_qc10a_run_negative_leg", _fake_negative_leg)
    monkeypatch.setattr(mod, "destroy_quietly", _fake_destroy)

    rs = _RawSession()
    getattr(getattr(mod, cls_name)(), method_name)(rs, _cfg())
    recorded["mechanisms"] = rs.mechanisms
    return recorded


def _expect_pass(
    monkeypatch: pytest.MonkeyPatch, case: tuple[str, str, str, str, str]
) -> dict[str, Any]:
    try:
        return _drive(monkeypatch, case)
    except (
        pytest.fail.Exception,
        pytest.xfail.Exception,
        pytest.skip.Exception,
    ) as exc:
        pytest.fail(f"regression: {case[1]} raised {type(exc).__name__}: {exc}")


@pytest.mark.parametrize("case", _CASES, ids=_CASE_IDS)
def test_m4_r06_setup_sequence(
    monkeypatch: pytest.MonkeyPatch, case: tuple[str, str, str, str, str]
) -> None:
    """Both unwrap setups generate KEK+target, judge both, wrap, and reach the legs."""
    _cls, _method, label, kek_prefix, tgt_prefix = case
    recorded = _expect_pass(monkeypatch, case)
    assert recorded["mechanisms"] == ["AES_KEY_WRAP"]
    assert recorded["labels"][:2] == [kek_prefix, tgt_prefix]

    assert len(recorded["gen_keys"]) == 2
    (kek_bits, kek_kwargs), (tgt_bits, tgt_kwargs) = recorded["gen_keys"]
    assert kek_bits == 256
    assert tgt_bits == 128
    kek_attempt = kek_kwargs["attrs"]
    assert kek_attempt[CKA_TOKEN] is False
    assert kek_attempt[CKA_PRIVATE] is False
    assert kek_attempt[CKA_WRAP] is True
    assert kek_attempt[CKA_UNWRAP] is True
    assert kek_attempt[CKA_EXTRACTABLE] is True
    assert kek_attempt[CKA_LABEL].startswith(kek_prefix)
    tgt_attempt = tgt_kwargs["attrs"]
    assert tgt_attempt[CKA_TOKEN] is False
    assert tgt_attempt[CKA_PRIVATE] is False
    assert tgt_attempt[CKA_EXTRACTABLE] is True
    assert tgt_attempt[CKA_LABEL].startswith(tgt_prefix)

    assert [kw["phase"] for kw in recorded["inventories"]] == [
        "setup-before",
        "setup-before",
        "setup-before",
    ]
    assert [kw["label"] for kw in recorded["inventories"]] == [
        f"{label} KEK setup",
        f"{label} target setup",
        f"{label} wrap setup",
    ]
    assert len(recorded["after_inventories"]) == 3
    for kw in recorded["after_inventories"]:
        assert kw["rv"] == int(CKR_OK)
        assert kw["operation"] in ("C_GenerateKey", "C_WrapKey")
        assert kw["leg"] == "positive"

    assert len(recorded["judge_setup"]) == 2
    for (_a, kw), purpose in zip(
        recorded["judge_setup"], (f"{label} KEK setup", f"{label} target setup")
    ):
        assert kw["label"] == purpose
        assert kw["operation"] == "C_GenerateKey"
    assert len(recorded["judge_wrap"]) == 1
    assert recorded["judge_wrap"][0][1]["label"] == f"{label} wrap setup"

    assert len(recorded["wraps"]) == 1
    _raw, _sh, kek_handle, tgt_handle, mech = recorded["wraps"][0]
    assert (kek_handle, tgt_handle) == (301, 302)
    assert int(mech) == int(CKM_AES_KEY_WRAP)

    assert recorded["setup_failed"] == []
    assert recorded["legs"], "setup must reach the unwrap legs"
    assert sorted(recorded["destroys"]) == [301, 302]


@pytest.mark.parametrize("case", _CASES, ids=_CASE_IDS)
def test_m4_r06_setup_failure_routes(
    monkeypatch: pytest.MonkeyPatch, case: tuple[str, str, str, str, str]
) -> None:
    """A refused KEK gen routes to the setup-failed judge with purpose + attempt."""
    _cls, _method, label, _kek_prefix, _tgt_prefix = case
    recorded: dict[str, Any] = {}
    error = CkrAssertionError("KEK refused", int(CKR_DEVICE_ERROR))
    try:
        _drive(monkeypatch, case, gen_key_error=error, recorded=recorded)
    except pytest.xfail.Exception:
        pass
    except (
        pytest.fail.Exception,
        pytest.skip.Exception,
    ) as exc:
        pytest.fail(f"regression: {case[1]} raised {type(exc).__name__}: {exc}")
    else:
        pytest.fail("regression: refused KEK setup did not route to the setup judge")
    assert len(recorded["setup_failed"]) == 1
    kwargs = recorded["setup_failed"][0]
    assert kwargs["operation"] == "C_GenerateKey"
    assert kwargs["purpose"] == f"{label} KEK setup"
    assert kwargs["attempt"][CKA_WRAP] is True
