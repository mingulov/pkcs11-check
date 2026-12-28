"""Meta-tests: AEAD KAT runners classify clean errors via the operability probe.

Replaces the narrow {MECHANISM_INVALID, MECHANISM_PARAM_INVALID} xfail
allowlists (triage H2): the canonical known-answer probe's EFFECT decides.

Provider shapes covered (all via fakes, no module needed):
- bouncyhsm:  every CCM call returns CKR_GENERAL_ERROR, canonical included
              -> whole class xfails ("advertised but not operational")
- kryoptic:   canonical CCM (13B nonce) works; a 7B-nonce vector is cleanly
              rejected -> xfail ("parameter shape"), NOT a hard fail
- healthy module failing one valid vector -> stays a finding (re-raised)
- broken import path (triage H6) -> INCONCLUSIVE -> legacy param-shape rules
"""

from __future__ import annotations

import ctypes
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import recipes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OPERATION_ACTIVE,
)
from pkcs11_check.testcases._operability import reset_operability_cache
from pkcs11_check.testcases.acvp.aes import base_runner_aead as runner


@pytest.fixture(autouse=True)
def _fresh_cache() -> None:
    reset_operability_cache()


def test_an_operation_that_stays_active_says_nothing_about_the_mechanism(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The control meets CKR_OPERATION_ACTIVE, because the first refusal left its operation."""

    def encrypt(*_args: Any, **_kwargs: Any) -> bytes:
        if recipes.session_reopen_requested():
            raise CkrAssertionError("C_EncryptInit", int(CKR_OPERATION_ACTIVE), "C_EncryptInit")
        recipes.request_session_reopen()
        raise CkrAssertionError("C_Encrypt", int(CKR_BUFFER_TOO_SMALL), "C_Encrypt")

    monkeypatch.setattr(runner, "_import_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(runner, "encrypt_single", encrypt)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *_a: None)
    vec = {"key": bytes(16), "iv": bytes(12), "pt": b"", "aad": b"", "tag_len_bits": 32}
    with pytest.raises(pytest.xfail.Exception, match="its operation stayed active"):
        runner.run_gcm_encrypt_test(_AeadSession(), "tc1", vec)
    assert classification.get_records()[-1].reason == "honest_deviation"


class _AeadSession:
    raw = object()
    sh = 1

    @staticmethod
    def has_mechanism(name: str) -> bool:
        return name in ("AES_CCM", "AES_GCM")


def _ckm_ccm_vec(nonce_len: int = 13) -> dict[str, Any]:
    return {
        "key": bytes(16),
        "nonce": bytes(nonce_len),
        "pt": bytes(8),
        "aad": b"",
        "ct_expected": bytes(24),
        "tag_len": 16,
    }


def _gcm_decrypt_vec() -> dict[str, Any]:
    return {
        "key": bytes(16),
        "iv": bytes(12),
        "ct": bytes(16),
        "tag": bytes(16),
        "aad": b"",
        "pt_expected": bytes(16),
        "test_passed": False,
        "tag_len_bits": 128,
    }


def _operational_probe(*_args: Any, **_kwargs: Any) -> runner.OperabilityResult:
    return runner.OperabilityResult(runner.Operability.OPERATIONAL, "stubbed operational probe")


def _raise_ckr(rv: int, function: str | None = None) -> Any:
    def _raise(*_args: Any, **_kwargs: Any) -> Any:
        raise CkrAssertionError(f"Unexpected CK_RV 0x{rv:08x}", rv, function)

    return _raise


def _expected_canonical_ccm_ct() -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM

    return AESCCM(runner.PROBE_KEY, tag_length=16).encrypt(
        runner.PROBE_CCM_NONCE, runner.PROBE_PT, None
    )


def test_ccm_wholly_non_operational_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """bouncyhsm shape: vector AND canonical return CKR_GENERAL_ERROR."""
    monkeypatch.setattr(runner, "import_secret_key_negotiated", lambda *a, **k: 7)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *a, **k: None)

    def _general_error(*_a: Any, **_k: Any) -> bytes:
        raise CkrAssertionError("Unexpected CK_RV CKR_GENERAL_ERROR", int(CKR_GENERAL_ERROR))

    monkeypatch.setattr(runner, "encrypt_single", _general_error)

    with pytest.raises(pytest.xfail.Exception, match="advertised but not operational"):
        runner.run_ccm_encrypt_test(_AeadSession(), "tc1", _ckm_ccm_vec())


def test_ccm_param_shape_reject_on_operational_mech_xfails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """kryoptic shape: canonical 13B-nonce CCM works; 7B-nonce vector rejected."""
    monkeypatch.setattr(runner, "import_secret_key_negotiated", lambda *a, **k: 7)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *a, **k: None)
    canonical_ct = _expected_canonical_ccm_ct()

    def _encrypt(_raw: Any, _sh: int, _key: int, _mech: Any, pt: bytes, **_k: Any) -> bytes:
        if pt == runner.PROBE_PT:
            return canonical_ct
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_MECHANISM_PARAM_INVALID", int(CKR_MECHANISM_PARAM_INVALID)
        )

    monkeypatch.setattr(runner, "encrypt_single", _encrypt)

    with pytest.raises(pytest.xfail.Exception, match="cleanly rejected"):
        runner.run_ccm_encrypt_test(_AeadSession(), "tc7b", _ckm_ccm_vec(nonce_len=7))


def test_ccm_vector_clean_error_on_operational_mech_is_recorded_deviation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Canonical works; a vector cleanly erroring with GENERAL_ERROR is an
    honest deviation (model positive-op row): xfail, with the operational
    canonical recorded in the reason. Wrong OUTPUT (asserts) still fails."""
    monkeypatch.setattr(runner, "import_secret_key_negotiated", lambda *a, **k: 7)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *a, **k: None)
    canonical_ct = _expected_canonical_ccm_ct()

    def _encrypt(_raw: Any, _sh: int, _key: int, _mech: Any, pt: bytes, **_k: Any) -> bytes:
        if pt == runner.PROBE_PT:
            return canonical_ct
        raise CkrAssertionError("Unexpected CK_RV CKR_GENERAL_ERROR", int(CKR_GENERAL_ERROR))

    monkeypatch.setattr(runner, "encrypt_single", _encrypt)

    with pytest.raises(pytest.xfail.Exception, match="mechanism operational"):
        runner.run_ccm_encrypt_test(_AeadSession(), "tc1", _ckm_ccm_vec())


def test_ccm_broken_import_path_is_inconclusive(monkeypatch: pytest.MonkeyPatch) -> None:
    """H6 shape: canonical key import fails -> no mechanism evidence -> the
    legacy param-shape rules apply (param reject xfails, generic error stays)."""

    def _no_import(*_a: Any, **_k: Any) -> int:
        raise CkrAssertionError("Unexpected CK_RV CKR_ARGUMENTS_BAD", int(CKR_ARGUMENTS_BAD))

    monkeypatch.setattr(runner, "import_secret_key_negotiated", _no_import)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *a, **k: None)

    # The vector op itself cannot run either (import fails first), so the
    # import failure surfaces as the vector error -> ARGUMENTS_BAD is in the
    # param-shape set -> xfail rather than mass hard-fail.
    with pytest.raises(pytest.xfail.Exception):
        runner.run_ccm_encrypt_test(_AeadSession(), "tc1", _ckm_ccm_vec())


def test_gcm_decrypt_valid_tag_called_invalid_with_dead_mechanism_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A module that calls every valid tag invalid is not 'not operational'. It
    answers, and the answer is wrong: an application drops good data."""
    from pkcs11_check.raw.types_std import CKR_ENCRYPTED_DATA_INVALID

    monkeypatch.setattr(runner, "import_secret_key_negotiated", lambda *a, **k: 7)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *a, **k: None)

    def _decrypt(*_a: Any, **_k: Any) -> bytes:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_ENCRYPTED_DATA_INVALID", int(CKR_ENCRYPTED_DATA_INVALID)
        )

    monkeypatch.setattr(runner, "decrypt_single", _decrypt)

    vec = {
        "key": bytes(16),
        "iv": bytes(12),
        "ct": bytes(16),
        "tag": bytes(16),
        "aad": b"",
        "pt_expected": bytes(16),
        "test_passed": True,
        "tag_len_bits": 128,
    }
    with pytest.raises(pytest.fail.Exception, match="called valid data invalid"):
        runner.run_gcm_decrypt_test(_AeadSession(), "tc-valid", vec)


def test_gcm_decrypt_invalid_tag_rejection_on_dead_mech_xfails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invalid-tag GCM rejection on a NOT_OPERATIONAL mechanism is a vacuous xfail.

    When the canonical probe also refuses (the mechanism is dead), rejecting the
    invalid-tag vector proves nothing — the module never evaluated the ciphertext.
    The runner must downgrade to xfail("vacuous reject ...") rather than pass.

    The complementary case — OPERATIONAL mechanism rejecting an invalid tag stays
    a genuine pass — is covered by
    ``tests/test_vacuous_reject_downgrade.py::test_gcm_invalid_reject_on_live_mech_passes``.
    """
    from pkcs11_check.raw.types_std import CKR_ENCRYPTED_DATA_INVALID

    monkeypatch.setattr(runner, "import_secret_key_negotiated", lambda *a, **k: 7)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *a, **k: None)

    def _decrypt(*_a: Any, **_k: Any) -> bytes:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_ENCRYPTED_DATA_INVALID", int(CKR_ENCRYPTED_DATA_INVALID)
        )

    # Both the vector decrypt and the canonical probe hit the same stub
    # -> NOT_OPERATIONAL -> vacuous reject.
    monkeypatch.setattr(runner, "decrypt_single", _decrypt)

    vec = {
        "key": bytes(16),
        "iv": bytes(12),
        "ct": bytes(16),
        "tag": bytes(16),
        "aad": b"",
        "pt_expected": bytes(16),
        "test_passed": False,
        "tag_len_bits": 128,
    }
    with pytest.raises(pytest.xfail.Exception, match="refusal shows nothing"):
        runner.run_gcm_decrypt_test(_AeadSession(), "tc-invalid", vec)


def test_gcm_decrypt_setup_data_reject_is_not_invalid_vector_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A data-result CKR from setup must not count as rejecting ciphertext."""
    refuse = _raise_ckr(int(CKR_ENCRYPTED_DATA_INVALID), "C_CreateObject")
    monkeypatch.setattr(runner, "_import_aes_key", refuse)
    monkeypatch.setattr(runner, "_aead_operability", _operational_probe)

    with pytest.raises(CkrAssertionError, match="Unexpected CK_RV"):
        runner.run_gcm_decrypt_test(_AeadSession(), "gcm-import-reject", _gcm_decrypt_vec())


def test_ccm_decrypt_setup_device_error_is_not_invalid_vector_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CCM's decrypt-only DEVICE_ERROR allowance must not cover key import."""
    monkeypatch.setattr(runner, "_import_aes_key", _raise_ckr(int(CKR_DEVICE_ERROR)))
    monkeypatch.setattr(runner, "_aead_operability", _operational_probe)

    vec = _ckm_ccm_vec()
    vec.update({"ct": bytes(24), "pt_expected": bytes(8), "test_passed": False})
    with pytest.raises(pytest.xfail.Exception, match="key import"):
        runner.run_ccm_decrypt_test(_AeadSession(), "ccm-import-device-error", vec)


@pytest.mark.parametrize(
    "run,vec",
    [
        (runner.run_gcm_decrypt_test, _gcm_decrypt_vec()),
        (
            runner.run_ccm_decrypt_test,
            {
                **_ckm_ccm_vec(),
                "ct": bytes(24),
                "pt_expected": bytes(8),
                "test_passed": False,
            },
        ),
    ],
    ids=["gcm", "ccm"],
)
@pytest.mark.parametrize("error", [OSError("exception: access violation"), AssertionError("bug")])
def test_aead_decrypt_setup_non_ckr_errors_propagate(
    monkeypatch: pytest.MonkeyPatch,
    run: Any,
    vec: dict[str, Any],
    error: Exception,
) -> None:
    def _raise(*_args: Any, **_kwargs: Any) -> Any:
        raise error

    monkeypatch.setattr(runner, "_import_aes_key", _raise)

    with pytest.raises(type(error), match=str(error)):
        run(_AeadSession(), "non-ckr-setup-error", vec)


# --- F3: out-of-range CCM nonces replay as non-strict (issue #20 agreement) ---
#
# PKCS #11 v3.2 bounds ulNonceLen to 7..13, but a testing framework must still
# exercise out-of-range corpus nonces: the provider receives the exact vector
# bytes, and a compliant CKR_MECHANISM_PARAM_INVALID rejection is a recorded
# (non-strict) deviation -- never a fail, and never filtered at load time.


def _ccm_nonce_bytes(mech_param: Any) -> bytes:
    """Read the packed nonce bytes the runner handed to the provider call."""
    params = mech_param.params
    return bytes(ctypes.string_at(params.pNonce, params.ulNonceLen))


def _ccm_decrypt_vec(nonce_len: int) -> dict[str, Any]:
    vec = _ckm_ccm_vec(nonce_len=nonce_len)
    vec["nonce"] = bytes(range(nonce_len))
    vec.update({"ct": bytes(24), "pt_expected": bytes(8), "test_passed": True})
    return vec


@pytest.mark.parametrize("nonce_len", [6, 16])
def test_ccm_out_of_range_nonce_encrypt_replays_and_xfails(
    monkeypatch: pytest.MonkeyPatch, nonce_len: int
) -> None:
    """6B/16B nonces reach the provider unchanged; compliant reject xfails."""
    monkeypatch.setattr(runner, "import_secret_key_negotiated", lambda *a, **k: 7)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *a, **k: None)
    canonical_ct = _expected_canonical_ccm_ct()
    seen: list[bytes] = []

    def _encrypt(_raw: Any, _sh: int, _key: int, _mech: Any, pt: bytes, **kwargs: Any) -> bytes:
        if pt == runner.PROBE_PT:
            return canonical_ct
        seen.append(_ccm_nonce_bytes(kwargs["mech_param"]))
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_MECHANISM_PARAM_INVALID", int(CKR_MECHANISM_PARAM_INVALID)
        )

    monkeypatch.setattr(runner, "encrypt_single", _encrypt)
    vec = _ckm_ccm_vec(nonce_len=nonce_len)
    vec["nonce"] = bytes(range(nonce_len))
    with pytest.raises(pytest.xfail.Exception, match="mechanism operational"):
        runner.run_ccm_encrypt_test(_AeadSession(), f"tc{nonce_len}b", vec)
    assert seen == [bytes(range(nonce_len))]


@pytest.mark.parametrize("nonce_len", [6, 16])
def test_ccm_out_of_range_nonce_decrypt_replays_and_xfails(
    monkeypatch: pytest.MonkeyPatch, nonce_len: int
) -> None:
    """Decrypt direction: same replay + non-strict contract (no load filter)."""
    monkeypatch.setattr(runner, "import_secret_key_negotiated", lambda *a, **k: 7)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *a, **k: None)
    canonical_ct = _expected_canonical_ccm_ct()
    seen: list[bytes] = []

    def _decrypt(_raw: Any, _sh: int, _key: int, _mech: Any, data: bytes, **kwargs: Any) -> bytes:
        if data == canonical_ct:
            return runner.PROBE_PT
        seen.append(_ccm_nonce_bytes(kwargs["mech_param"]))
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_MECHANISM_PARAM_INVALID", int(CKR_MECHANISM_PARAM_INVALID)
        )

    monkeypatch.setattr(runner, "decrypt_single", _decrypt)
    with pytest.raises(pytest.xfail.Exception, match="mechanism operational"):
        runner.run_ccm_decrypt_test(_AeadSession(), f"tc{nonce_len}b", _ccm_decrypt_vec(nonce_len))
    assert seen == [bytes(range(nonce_len))]


def test_ccm_vector_reject_with_wrong_output_canonical_stays_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Non-strict applies only with an OPERATIONAL canonical (F3 boundary).

    A canonical WRONG_OUTPUT is an independent finding: the refused vector fails
    with it, and is never masked as an xfail.
    """
    monkeypatch.setattr(runner, "import_secret_key_negotiated", lambda *a, **k: 7)
    monkeypatch.setattr(runner, "destroy_quietly", lambda *a, **k: None)

    def _encrypt(_raw: Any, _sh: int, _key: int, _mech: Any, pt: bytes, **_kwargs: Any) -> bytes:
        if pt == runner.PROBE_PT:
            return b"\x00" * (len(runner.PROBE_PT) + 16)  # wrong canonical output
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_MECHANISM_PARAM_INVALID", int(CKR_MECHANISM_PARAM_INVALID)
        )

    monkeypatch.setattr(runner, "encrypt_single", _encrypt)
    with pytest.raises(pytest.fail.Exception, match="output mismatch"):
        runner.run_ccm_encrypt_test(_AeadSession(), "tc16b", _ckm_ccm_vec(nonce_len=16))
    assert [record.reason for record in classification.get_records()] == ["wrong_result"]
