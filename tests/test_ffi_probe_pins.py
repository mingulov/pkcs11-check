"""FFI-length probe preamble characterization pins (W 33x10).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared FFI-length probe preamble helper).
Consumer: the FFI-length probe preamble shared helper (one helper + 10 call-site swaps in
``src/pkcs11_check/testcases/security/test_ffi_length_boundary.py``) and the
suite at large.

Characterization record (frozen): occurrences at 1263, 1740, 2838, 2875, 2956, 2997,
3038, 3079, 3187, 3224; fp ``da1802bd1af5c16b``; all IN-PLACE. The block is
the probe preamble: mechanism gate, key setup, ``run_probe("ffi_length",
...)``, ``assert_subprocess_no_crash``. Per-occurrence concrete values
(mechanism / purpose / probe / context) are pinned here because a call-site
swap could silently carry the wrong literal.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.security import test_ffi_length_boundary as mod

_Case = tuple[str, str, str, str, str, str]

_CASES: tuple[_Case, ...] = (
    # (class, method, mechanism, purpose, probe, context)
    (
        "TestMechanismNullInnerParams",
        "test_gcm_null_iv",
        "AES_GCM",
        "AES-GCM NULL-IV crash probe setup",
        "gcm_null_iv",
        "C_EncryptInit(AES_GCM, pIv=NULL, ulIvLen=12)",
    ),
    (
        "TestAesCcmNullNonce",
        "test_ccm_null_nonce",
        "AES_CCM",
        "AES-CCM NULL-nonce crash probe setup",
        "ccm_null_nonce",
        "C_EncryptInit(AES_CCM, pNonce=NULL, ulNonceLen=7)",
    ),
    (
        "TestUpdateOutputGuard",
        "test_encrypt_update_one_byte_output_preserves_guard",
        "AES_ECB",
        "C_EncryptUpdate guard probe setup",
        "encrypt_update_guard",
        "C_EncryptUpdate one-byte output buffer guard",
    ),
    (
        "TestUpdateOutputGuard",
        "test_decrypt_update_one_byte_output_preserves_guard",
        "AES_ECB",
        "C_DecryptUpdate guard probe setup",
        "decrypt_update_guard",
        "C_DecryptUpdate one-byte output buffer guard",
    ),
    (
        "TestContinueAfterNullOutputQuery",
        "test_encrypt_update_continuation_after_size_query",
        "AES_ECB",
        "C_EncryptUpdate continuation probe setup",
        "encrypt_update_continuation",
        "C_EncryptUpdate continuation after NULL-output size query",
    ),
    (
        "TestContinueAfterNullOutputQuery",
        "test_decrypt_update_continuation_after_size_query",
        "AES_ECB",
        "C_DecryptUpdate continuation probe setup",
        "decrypt_update_continuation",
        "C_DecryptUpdate continuation after NULL-output size query",
    ),
    (
        "TestContinueAfterNullOutputQuery",
        "test_encrypt_final_continuation_after_size_query",
        "AES_ECB",
        "C_EncryptFinal continuation probe setup",
        "encrypt_final_continuation",
        "C_EncryptFinal continuation after NULL-output size query",
    ),
    (
        "TestContinueAfterNullOutputQuery",
        "test_decrypt_final_continuation_after_size_query",
        "AES_ECB",
        "C_DecryptFinal continuation probe setup",
        "decrypt_final_continuation",
        "C_DecryptFinal continuation after NULL-output size query",
    ),
    (
        "TestSingleShotOutputGuard",
        "test_encrypt_one_byte_output_preserves_guard",
        "AES_ECB",
        "C_Encrypt single-shot guard probe setup",
        "encrypt_single_shot_guard",
        "C_Encrypt single-shot one-byte output buffer guard",
    ),
    (
        "TestSingleShotOutputGuard",
        "test_decrypt_one_byte_output_preserves_guard",
        "AES_ECB",
        "C_Decrypt single-shot guard probe setup",
        "decrypt_single_shot_guard",
        "C_Decrypt single-shot one-byte output buffer guard",
    ),
)

_CASE_IDS = [case[1] for case in _CASES]


class _Pin:
    def get_secret_value(self) -> str:
        return "1234"


class _RawSession:
    def __init__(self) -> None:
        self.mechanisms: list[str] = []

    def has_mechanism(self, name: str) -> bool:
        self.mechanisms.append(name)
        return True

    def has_mechanism_flag(self, _name: str, _flag: int) -> bool:
        return True


def _cfg() -> SimpleNamespace:
    return SimpleNamespace(module="/tmp/fake-pkcs11.so", slot=7, pin=_Pin())


def _drive(
    monkeypatch: pytest.MonkeyPatch,
    case: _Case,
    canned: ProbeResult,
    recorded: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one pinned test method against fakes; return recorded calls."""
    cls_name, method_name, _mechanism, _purpose, _probe, _context = case
    if recorded is None:
        recorded = {}
    real_no_crash = getattr(mod, "assert_subprocess_no_crash")

    def _fake_run_probe(*args: Any, **kwargs: Any) -> ProbeResult:
        recorded["probe_args"] = args
        recorded["probe_kwargs"] = kwargs
        return canned

    def _fake_gen_key(rs: Any, bits: int, **kwargs: Any) -> Any:
        recorded["gen_key"] = (bits, dict(kwargs))
        return object()

    def _recording_no_crash(*args: Any, **kwargs: Any) -> None:
        recorded["no_crash"] = (args, dict(kwargs))
        real_no_crash(*args, **kwargs)

    def _fake_downstream(*args: Any, **kwargs: Any) -> Any:
        recorded.setdefault("downstream", []).append((args, dict(kwargs)))
        return 0x40

    monkeypatch.setattr(mod, "run_probe", _fake_run_probe)
    monkeypatch.setattr(mod, "gen_aes_key_or_xfail", _fake_gen_key)
    monkeypatch.setattr(mod, "destroy_returned_handles", lambda *a: None)
    monkeypatch.setattr(mod, "assert_subprocess_no_crash", _recording_no_crash)
    if cls_name in ("TestMechanismNullInnerParams", "TestAesCcmNullNonce"):
        monkeypatch.setattr(mod, "_parse_prefixed_int", _fake_downstream)
        monkeypatch.setattr(mod, "classify_negative_rv", _fake_downstream)
    else:
        cls = getattr(mod, cls_name)
        downstream_name = next(
            name
            for name in (
                "_classify_update_guard",
                "_classify_continuation",
                "_classify_single_shot_guard",
            )
            if hasattr(cls, name)
        )
        monkeypatch.setattr(cls, downstream_name, staticmethod(_fake_downstream))

    rs = _RawSession()
    getattr(getattr(mod, cls_name)(), method_name)(rs, _cfg())
    recorded["mechanisms"] = rs.mechanisms
    return recorded


_CLEAN = ProbeResult(returncode=0, stdout="", stderr="")


@pytest.mark.parametrize("case", _CASES, ids=_CASE_IDS)
def test_probe_args(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """Each pinned occurrence gates the right mechanism and probes the right name."""
    _cls_name, _method, mechanism, purpose, probe, context = case
    try:
        recorded = _drive(monkeypatch, case, _CLEAN)
    except (
        pytest.fail.Exception,
        pytest.xfail.Exception,
        pytest.skip.Exception,
    ) as exc:
        pytest.fail(f"regression: {case[1]} raised {type(exc).__name__}: {exc}")
    # Any block cipher will do where AES-ECB is named, so the other one is looked up too.
    asked = ["AES_ECB", "AES_CBC"] if mechanism == "AES_ECB" else [mechanism]
    assert recorded["mechanisms"] == asked
    assert recorded["gen_key"][0] == 256
    assert recorded["gen_key"][1] == {"purpose": purpose}
    kind, payload = recorded["probe_args"]
    assert kind == "ffi_length"
    assert payload["probe"] == probe
    assert payload["module_path"] == "/tmp/fake-pkcs11.so"
    assert payload["slot_id"] == 7
    kwargs = recorded["probe_kwargs"]
    assert "timeout" not in kwargs  # the common limit of run_probe
    assert kwargs["coverage"] == "session"
    assert kwargs["interface"] == "auto"
    assert recorded["no_crash"][0] == (0, "", "")
    assert recorded["no_crash"][1] == {"context": context}
    assert recorded["downstream"], "clean probe output must reach downstream classification"


_CRASH = ProbeResult(returncode=-11, stdout="", stderr="fatal signal")


@pytest.mark.parametrize("case", _CASES, ids=_CASE_IDS)
def test_crash_raises(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """Each pinned occurrence fails (not passes) when the probe crashes."""
    _cls_name, _method, _mechanism, _purpose, _probe, context = case
    recorded: dict[str, Any] = {}
    with pytest.raises(pytest.fail.Exception):
        _drive(monkeypatch, case, _CRASH, recorded)
    assert recorded["no_crash"][0] == (-11, "", "fatal signal")
    assert recorded["no_crash"][1] == {"context": context}
    assert "downstream" not in recorded, "a crash must not reach downstream classification"
