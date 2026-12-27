"""Parity classification: a wrong supplied value fails; unavailable readback xfails."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check.testcases._probes import runner
from pkcs11_check.testcases.x509 import test_attribute_parity as tap


class _RawSession:
    raw = object()
    sh = 1
    slot_id = 0


def _patch_common(monkeypatch: pytest.MonkeyPatch, parity: dict[Any, Any]) -> None:
    monkeypatch.setattr(tap, "pem_to_der", lambda _pem: b"der")

    def accept(*_a: Any, attempts: list[Any], **_k: Any) -> int:
        attempts.append({"rv": 0, "supplied": ["CKA_SUBJECT", "CKA_ISSUER"]})
        return 7

    monkeypatch.setattr(tap, "import_cert_object", accept)
    monkeypatch.setattr(tap, "verify_attribute_parity", lambda *_a, **_k: parity)
    monkeypatch.setattr(tap, "destroy_quietly", lambda *_a, **_k: None)


def _run(
    monkeypatch: pytest.MonkeyPatch, parity: dict[Any, Any], request: pytest.FixtureRequest
) -> None:
    _patch_common(monkeypatch, parity)
    cases = [{"id": "tc1", "peer_certificate": "pem", "expected_result": "SUCCESS"}]
    tap.test_limbo_attribute_parity(
        _RawSession(),
        True,  # cert_support
        cases,  # all_limbo_cases
        lambda c, limit=100: c,  # limbo_filter
        "v3.0",  # p11_interface_version
        request,
        SimpleNamespace(interface="auto"),
    )


def test_value_mismatch_fails(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    # matches is False -> the module returned a wrong value -> fail
    parity = {"SUBJECT": (False, b"observed", b"expected", True)}
    with pytest.raises(Failed) as ei:
        _run(monkeypatch, parity, request)
    assert not isinstance(ei.value, XFailed)


def test_missing_mandatory_xfails(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    # matches is None and required -> mandatory attr absent -> xfail
    parity = {"SUBJECT": (None, None, b"expected", True)}
    with pytest.raises(XFailed):
        _run(monkeypatch, parity, request)


def test_all_match_passes(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    parity = {"SUBJECT": (True, b"v", b"v", True)}
    _run(monkeypatch, parity, request)


def test_mismatch_dominates_missing(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    # a real mismatch alongside a missing-mandatory still fails (mismatch wins)
    parity = {
        "SUBJECT": (False, b"observed", b"expected", True),
        "ISSUER": (None, None, b"expected", True),
    }
    with pytest.raises(Failed) as ei:
        _run(monkeypatch, parity, request)
    assert not isinstance(ei.value, XFailed)


def test_ctypes_access_violation_preserves_crash_identity(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    _patch_common(monkeypatch, {})
    monkeypatch.setattr(
        tap,
        "verify_attribute_parity",
        lambda *_a, **_k: (_ for _ in ()).throw(OSError("exception: access violation reading 0x0")),
    )

    with pytest.raises(OSError, match="access violation"):
        tap.test_limbo_attribute_parity(
            _RawSession(),
            True,
            [{"id": "tc1", "peer_certificate": "pem", "expected_result": "SUCCESS"}],
            lambda cases, limit=100: cases,
            "v3.0",
            request,
            SimpleNamespace(interface="auto"),
        )


def test_a_slow_module_compares_fewer_certificates(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    """Two seconds for each certificate would run into the limit of 180 seconds."""
    now = [0.0]
    monkeypatch.setattr(runner, "_clock", lambda: now[0])
    monkeypatch.setattr(runner, "_test_started", 0.0)
    monkeypatch.setattr(runner, "_test_timeout", 180)
    compared: list[int] = []

    def compare(*_args: Any, **_kwargs: Any) -> dict[Any, Any]:
        now[0] += 2
        compared.append(1)
        return {}

    _patch_common(monkeypatch, {})
    monkeypatch.setattr(tap, "verify_attribute_parity", compare)
    case = {"peer_certificate": "pem", "expected_result": "SUCCESS"}
    tap.test_limbo_attribute_parity(
        _RawSession(),
        True,
        [{"id": f"tc{number}", **case} for number in range(100)],
        lambda cases, limit: cases,
        "3.0",
        request,
        SimpleNamespace(interface="auto"),
    )
    assert len(compared) == 46
