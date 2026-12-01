"""M4 rank-12 + rank-13 characterization pins: output-length bodies (W 41x4 x2).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay after the rank-12/rank-13 extractions land).
Consumer: the M4 rank-12 (encrypt) and rank-13 (decrypt) extractions (the
oversized-length probe + oracle bodies in
``src/pkcs11_check/testcases/security/test_output_length_truncation.py``)
and the suite. One file covers both ranks because the encrypt/decrypt
bodies share one driver shape (interleaved groups, same oracle).

Frozen ledger (HOLD-1): rank 12 at 220, 335, 439, 545 (fp
``1b50590e1ace4e0f``) + rank 13 at 275, 380, 485, 590 (fp
``e318e34c3c16df52``); all IN-PLACE. Per-occurrence probe selectors,
reject-RV tables, oracle identities, and crash/underfill sensitivity are
pinned; the oracle stays REAL in the sabotage drive.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.security import test_output_length_truncation as mod

_Case = tuple[str, str, str, str, str, str, str, str, str, str, str]

CASES: tuple[_Case, ...] = (
    # (class, method, kind, gate, purpose, which, context_fmt, rvs, op, operation, mech)
    (
        "TestEncryptOutputLengthTruncation",
        "test_encrypt_oversized_length_rejects_or_honors",
        "encrypt",
        "AES_CTR",
        "C_Encrypt output-length truncation probe setup",
        "aes_ctr_encrypt",
        "C_Encrypt(AES_CTR, ulDataLen=0x%X)",
        "_OUTPUT_LENGTH_REJECT_RVS",
        "C_Encrypt",
        "C_Encrypt",
        "CKM_AES_CTR",
    ),
    (
        "TestDecryptOutputLengthTruncation",
        "test_decrypt_oversized_length_rejects_or_honors",
        "decrypt",
        "AES_CTR",
        "C_Decrypt output-length truncation probe setup",
        "aes_ctr_decrypt",
        "C_Decrypt(AES_CTR, ulEncryptedDataLen=0x%X)",
        "_DECRYPT_LENGTH_REJECT_RVS",
        "C_Decrypt",
        "C_Decrypt",
        "CKM_AES_CTR",
    ),
    (
        "TestAesOFBOutputLengthTruncation",
        "test_encrypt_oversized_length_rejects_or_honors",
        "encrypt",
        "AES_OFB",
        "C_Encrypt AES-OFB output-length truncation probe setup",
        "aes_ofb_encrypt",
        "C_Encrypt(AES_OFB, ulDataLen=0x%X)",
        "_OUTPUT_LENGTH_REJECT_RVS",
        "C_Encrypt(AES-OFB)",
        "C_Encrypt",
        "CKM_AES_OFB",
    ),
    (
        "TestAesOFBOutputLengthTruncation",
        "test_decrypt_oversized_length_rejects_or_honors",
        "decrypt",
        "AES_OFB",
        "C_Decrypt AES-OFB output-length truncation probe setup",
        "aes_ofb_decrypt",
        "C_Decrypt(AES_OFB, ulEncryptedDataLen=0x%X)",
        "_DECRYPT_LENGTH_REJECT_RVS",
        "C_Decrypt(AES-OFB)",
        "C_Decrypt",
        "CKM_AES_OFB",
    ),
    (
        "TestAesCFB128OutputLengthTruncation",
        "test_encrypt_oversized_length_rejects_or_honors",
        "encrypt",
        "AES_CFB128",
        "C_Encrypt AES-CFB128 output-length truncation probe setup",
        "aes_cfb128_encrypt",
        "C_Encrypt(AES_CFB128, ulDataLen=0x%X)",
        "_OUTPUT_LENGTH_REJECT_RVS",
        "C_Encrypt(AES-CFB128)",
        "C_Encrypt",
        "CKM_AES_CFB128",
    ),
    (
        "TestAesCFB128OutputLengthTruncation",
        "test_decrypt_oversized_length_rejects_or_honors",
        "decrypt",
        "AES_CFB128",
        "C_Decrypt AES-CFB128 output-length truncation probe setup",
        "aes_cfb128_decrypt",
        "C_Decrypt(AES_CFB128, ulEncryptedDataLen=0x%X)",
        "_DECRYPT_LENGTH_REJECT_RVS",
        "C_Decrypt(AES-CFB128)",
        "C_Decrypt",
        "CKM_AES_CFB128",
    ),
    (
        "TestAesCFB8OutputLengthTruncation",
        "test_encrypt_oversized_length_rejects_or_honors",
        "encrypt",
        "AES_CFB8",
        "C_Encrypt AES-CFB8 output-length truncation probe setup",
        "aes_cfb8_encrypt",
        "C_Encrypt(AES_CFB8, ulDataLen=0x%X)",
        "_OUTPUT_LENGTH_REJECT_RVS",
        "C_Encrypt(AES-CFB8)",
        "C_Encrypt",
        "CKM_AES_CFB8",
    ),
    (
        "TestAesCFB8OutputLengthTruncation",
        "test_decrypt_oversized_length_rejects_or_honors",
        "decrypt",
        "AES_CFB8",
        "C_Decrypt AES-CFB8 output-length truncation probe setup",
        "aes_cfb8_decrypt",
        "C_Decrypt(AES_CFB8, ulEncryptedDataLen=0x%X)",
        "_DECRYPT_LENGTH_REJECT_RVS",
        "C_Decrypt(AES-CFB8)",
        "C_Decrypt",
        "CKM_AES_CFB8",
    ),
)

IDS = [f"{c[0]}::{c[1]}" for c in CASES]


class _Pin:
    def get_secret_value(self) -> str:
        return "1234"


class _RawSession:
    def __init__(self) -> None:
        self.mechanisms: list[str] = []

    def has_mechanism(self, name: str) -> bool:
        self.mechanisms.append(name)
        return True


def _cfg() -> SimpleNamespace:
    return SimpleNamespace(module="/tmp/fake-pkcs11.so", pin=_Pin())


def _drive(
    monkeypatch: pytest.MonkeyPatch,
    case: _Case,
    canned: ProbeResult,
    *,
    mock_oracle: bool,
    recorded: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cls_name, method_name = case[0], case[1]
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

    def _fake_oracle(*args: Any, **kwargs: Any) -> None:
        recorded["oracle"] = (args, dict(kwargs))

    monkeypatch.setattr(mod, "run_probe", _fake_run_probe)
    monkeypatch.setattr(mod, "gen_aes_key_or_xfail", _fake_gen_key)
    monkeypatch.setattr(mod, "destroy_returned_handles", lambda *a: None)
    monkeypatch.setattr(mod, "assert_subprocess_no_crash", _recording_no_crash)
    if mock_oracle:
        monkeypatch.setattr(mod, "_classify_oracle", _fake_oracle)

    rs = _RawSession()
    getattr(getattr(mod, cls_name)(), method_name)(rs, _cfg())
    recorded["mechanisms"] = rs.mechanisms
    return recorded


def _expect_pass(
    monkeypatch: pytest.MonkeyPatch, case: _Case, canned: ProbeResult
) -> dict[str, Any]:
    try:
        return _drive(monkeypatch, case, canned, mock_oracle=True)
    except (
        pytest.fail.Exception,
        pytest.xfail.Exception,
        pytest.skip.Exception,
    ) as exc:
        pytest.fail(f"regression: {case[0]}::{case[1]} raised {type(exc).__name__}: {exc}")


_CLEAN = ProbeResult(returncode=0, stdout="", stderr="")
_CRASH = ProbeResult(returncode=-11, stdout="", stderr="fatal signal")
_UNDERFILL = ProbeResult(returncode=0, stdout="TARGET_RV:0\nUNDERFILL:1\nOUT_LEN:16\n", stderr="")


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_m4_r1213_probe_args(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """Each body gates its mechanism, probes its selector, and oracles its table."""
    cls_name, _method, _kind, gate, purpose, which, ctx_fmt, rvs, op, operation, mech = case
    recorded = _expect_pass(monkeypatch, case, _CLEAN)
    assert recorded["mechanisms"] == [gate]
    assert recorded["gen_key"] == (256, {"purpose": purpose})
    kind, payload = recorded["probe_args"]
    assert kind == "output_length"
    assert payload == {"module_path": "/tmp/fake-pkcs11.so", "which": which}
    kwargs = recorded["probe_kwargs"]
    assert kwargs["timeout"] == getattr(mod, "_HONORING_TIMEOUT_S")
    assert kwargs["coverage"] == "session"
    assert kwargs["interface"] == "auto"
    oversize = getattr(mod, "OVERSIZE_WRITE_LEN")
    assert recorded["no_crash"][1] == {"context": ctx_fmt % oversize}
    oracle_args, oracle_kwargs = recorded["oracle"]
    assert oracle_args == ("",)
    assert oracle_kwargs["reject_rvs"] is getattr(mod, rvs)
    assert oracle_kwargs["op_name"] == op
    assert oracle_kwargs["operation"] == operation
    assert oracle_kwargs["mechanism"] == mech
    assert oracle_kwargs["test_id"] == f"{cls_name}.{case[1]}"


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_m4_r1213_crash_raises(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """Each body fails (not passes) when the probe crashes."""
    recorded: dict[str, Any] = {}
    with pytest.raises(pytest.fail.Exception):
        _drive(monkeypatch, case, _CRASH, mock_oracle=True, recorded=recorded)
    assert recorded["no_crash"][0][0] == -11
    assert "oracle" not in recorded, "a crash must not reach the oracle"


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_m4_r1213_underfill_fails(monkeypatch: pytest.MonkeyPatch, case: _Case) -> None:
    """CKR_OK with silent underfill fails wrong_result through the real oracle."""
    with pytest.raises(pytest.fail.Exception, match="under-filled"):
        _drive(monkeypatch, case, _UNDERFILL, mock_oracle=False)
