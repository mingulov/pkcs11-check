"""A refusal of changed data proves something only if the unchanged data is taken."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import (
    conftest,
    test_aead,
    test_authenticated_wrap,
    test_mech_message,
)
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._probes import error_path_kwp
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.security import test_error_path_kwp, test_parameter_validation


@pytest.fixture(autouse=True)
def _clean() -> None:
    classification.clear()


def _full_tag(monkeypatch: pytest.MonkeyPatch, answers: list[int]) -> int:
    asked: list[int] = []

    def decrypt(*_args: Any, **_kwargs: Any) -> bytes:
        rv = answers[len(asked)]
        asked.append(rv)
        if rv != ck.CKR_OK:
            raise CkrAssertionError("refused", rv, "C_Decrypt")
        return b""

    monkeypatch.setattr(test_parameter_validation, "decrypt_single", decrypt)
    monkeypatch.setattr(test_parameter_validation, "encrypt_single", lambda *_a, **_k: bytes(48))
    monkeypatch.setattr(test_parameter_validation, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_parameter_validation, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    test_parameter_validation.TestGcmFullTagEnforcedOnVerify().test_gcm_full_tag_enforced_on_verify(
        rs
    )
    return len(asked)


def test_full_tag_refusal_is_followed_by_the_unchanged_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    try:
        asked = _full_tag(monkeypatch, [ck.CKR_ENCRYPTED_DATA_INVALID, ck.CKR_OK])
    except pytest.xfail.Exception as outcome:  # would only mark this meta-test xfail
        pytest.fail(f"a correct module was not passed: {outcome}")
    assert asked == 2


def test_full_tag_module_that_refuses_everything_does_not_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    codes = [ck.CKR_ENCRYPTED_DATA_INVALID, ck.CKR_ENCRYPTED_DATA_LEN_RANGE]
    with pytest.raises(pytest.xfail.Exception):
        _full_tag(monkeypatch, codes)
    (record,) = classification.get_records()
    assert record.reason == "not_operational"


def test_full_tag_module_that_calls_every_message_invalid_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(pytest.fail.Exception, match="valid data invalid"):
        _full_tag(monkeypatch, [ck.CKR_ENCRYPTED_DATA_INVALID] * 2)
    (record,) = classification.get_records()
    assert record.reason == "wrong_result"


def test_full_tag_acceptance_still_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.fail.Exception, match="tag prefix"):
        _full_tag(monkeypatch, [ck.CKR_OK])
    (record,) = classification.get_records()
    assert (record.operation, record.mechanism) == ("C_Decrypt", "CKM_AES_GCM")


def _kwp_decrypt(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], answers: list[int]
) -> tuple[int, str]:
    """Run the decrypt probe on a module whose C_Decrypt answers so."""
    asked: list[int] = []

    def c_decrypt(*_args: Any) -> int:
        asked.append(answers[len(asked)])
        return asked[-1]

    raw = SimpleNamespace(C_DecryptInit=lambda *_a: ck.CKR_OK, C_Decrypt=c_decrypt)
    monkeypatch.setattr(error_path_kwp, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(error_path_kwp, "wrap_key_recipe", lambda *_a, **_k: bytes(24))
    monkeypatch.setattr(error_path_kwp, "destroy_quietly", lambda *_a: None)
    error_path_kwp._run_corrupted_unwrap(
        SimpleNamespace(raw=raw, sh=1),  # type: ignore[arg-type]
        {"ckm_name": "CKM_AES_KEY_WRAP_KWP", "api": "decrypt", "corruption": "aiv"},
    )
    return len(asked), capsys.readouterr().out


def test_kwp_decrypt_refusal_is_followed_by_the_unchanged_blob(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls, out = _kwp_decrypt(monkeypatch, capsys, [ck.CKR_ENCRYPTED_DATA_INVALID, ck.CKR_OK])
    assert calls == 2
    assert out.count("decrypt_rv=") == 1
    assert "CONTROL_REFUSED" not in out


def test_kwp_decrypt_module_that_refuses_everything_does_not_pass(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _calls, out = _kwp_decrypt(monkeypatch, capsys, [ck.CKR_ENCRYPTED_DATA_INVALID] * 2)
    assert "CONTROL_REFUSED:C_Decrypt refuses the unchanged wrapped key too" in out


def test_kwp_decrypt_acceptance_asks_nothing_more(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls, _out = _kwp_decrypt(monkeypatch, capsys, [ck.CKR_OK])
    assert calls == 1


def _judge_kwp(monkeypatch: pytest.MonkeyPatch, stdout: str, api: str = "decrypt") -> None:
    """Let the parent test judge what the probe process printed."""
    monkeypatch.setattr(
        test_error_path_kwp,
        "run_probe",
        lambda *_a, **_k: ProbeResult(returncode=0, stdout=stdout, stderr=""),
    )
    config = SimpleNamespace(
        module="module", slot=0, pin=SimpleNamespace(get_secret_value=lambda: "1234")
    )
    rs = SimpleNamespace(has_mechanism=lambda _name: True)
    test_error_path_kwp.TestCorruptedUnwrap().test_corrupted_unwrap(
        rs, config, "aiv", "AES_KEY_WRAP_KWP", "CKM_AES_KEY_WRAP_KWP", api
    )


def test_an_undefined_code_fails_even_if_every_decryption_gets_it(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _calls, out = _kwp_decrypt(monkeypatch, capsys, [0x1234, 0x1234])
    with pytest.raises(pytest.fail.Exception, match="undefined CK_RV"):
        _judge_kwp(monkeypatch, out)


def test_an_expected_code_with_a_refused_control_is_not_operational(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    codes = [ck.CKR_ENCRYPTED_DATA_INVALID, ck.CKR_ENCRYPTED_DATA_LEN_RANGE]
    _calls, out = _kwp_decrypt(monkeypatch, capsys, codes)
    with pytest.raises(pytest.xfail.Exception, match="unchanged wrapped key"):
        _judge_kwp(monkeypatch, out)
    assert classification.get_records()[-1].reason == "not_operational"


def test_a_control_that_is_called_invalid_is_a_wrong_result(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The unchanged data is right, so this code about its content is a wrong answer."""
    _calls, out = _kwp_decrypt(monkeypatch, capsys, [ck.CKR_ENCRYPTED_DATA_INVALID] * 2)
    with pytest.raises(pytest.fail.Exception, match="unchanged wrapped key"):
        _judge_kwp(monkeypatch, out)
    assert classification.get_records()[-1].reason == "wrong_result"


def test_an_undefined_unwrap_code_fails_whatever_the_control_says(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = "unwrap_rv=0x00001234\nCONTROL_REFUSED:C_UnwrapKey refuses the unchanged key\n"
    with pytest.raises(pytest.fail.Exception, match="undefined CK_RV"):
        _judge_kwp(monkeypatch, out, "unwrap")


def test_full_tag_undefined_code_fails_even_if_every_decryption_gets_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(pytest.fail.Exception, match="undefined CK_RV"):
        _full_tag(monkeypatch, [0x1234, 0x1234])


class _StrictBuffers:
    """A v2.40 module that wants room for the whole input, and has no C_SessionCancel.

    CKR_BUFFER_TOO_SMALL keeps the decryption active, as the standard says.
    """

    def __init__(self, unchanged: bytes) -> None:
        self.unchanged = unchanged
        self.active = False
        self.answers: list[int] = []

    def C_DecryptInit(self, *_args: Any) -> int:  # noqa: N802
        if self.active:
            return int(ck.CKR_OPERATION_ACTIVE)
        self.active = True
        return int(ck.CKR_OK)

    def C_Decrypt(self, _sh: Any, data: Any, size: int, _out: Any, out_len: Any) -> int:  # noqa: N802
        if not self.active:
            return int(ck.CKR_OPERATION_NOT_INITIALIZED)
        room = out_len._obj
        if room.value < size:
            room.value = size
            rv = ck.CKR_BUFFER_TOO_SMALL
        else:
            self.active = False
            same = bytes(data) == self.unchanged
            rv = ck.CKR_OK if same else ck.CKR_ENCRYPTED_DATA_INVALID
        self.answers.append(int(rv))
        return int(rv)


def test_kwp_control_on_a_module_with_strict_buffers(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _StrictBuffers(bytes(24))
    monkeypatch.setattr(error_path_kwp, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(error_path_kwp, "wrap_key_recipe", lambda *_a, **_k: bytes(24))
    monkeypatch.setattr(error_path_kwp, "destroy_quietly", lambda *_a: None)
    error_path_kwp._run_corrupted_unwrap(
        SimpleNamespace(raw=module, sh=1),  # type: ignore[arg-type]
        {"ckm_name": "CKM_AES_KEY_WRAP_KWP", "api": "decrypt", "corruption": "aiv"},
    )
    out = capsys.readouterr().out
    assert f"decrypt_rv={int(ck.CKR_ENCRYPTED_DATA_INVALID)}\n" in out
    assert "CONTROL_REFUSED" not in out
    assert module.answers[-1] == ck.CKR_OK
    assert not module.active


def test_full_tag_control_on_a_module_with_strict_buffers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _StrictBuffers(bytes(48))
    monkeypatch.setattr(test_parameter_validation, "encrypt_single", lambda *_a, **_k: bytes(48))
    monkeypatch.setattr(test_parameter_validation, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_parameter_validation, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(raw=module, sh=1, has_mechanism=lambda _name: True)
    probe = test_parameter_validation.TestGcmFullTagEnforcedOnVerify()
    try:
        probe.test_gcm_full_tag_enforced_on_verify(rs)
    except pytest.xfail.Exception as outcome:  # would only mark this meta-test xfail
        pytest.fail(f"a correct module was not passed: {outcome}")
    assert module.answers == [ck.CKR_ENCRYPTED_DATA_INVALID, ck.CKR_OK]
    assert not classification.get_records()


def test_kwp_control_that_cannot_start_says_so(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _StrictBuffers(bytes(24))
    monkeypatch.setattr(
        module, "C_Decrypt", lambda *_a: int(ck.CKR_ENCRYPTED_DATA_INVALID)
    )  # the refused decryption stays active for ever
    monkeypatch.setattr(error_path_kwp, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(error_path_kwp, "wrap_key_recipe", lambda *_a, **_k: bytes(24))
    monkeypatch.setattr(error_path_kwp, "destroy_quietly", lambda *_a: None)
    error_path_kwp._run_corrupted_unwrap(
        SimpleNamespace(raw=module, sh=1),  # type: ignore[arg-type]
        {"ckm_name": "CKM_AES_KEY_WRAP_KWP", "api": "decrypt", "corruption": "aiv"},
    )
    out = capsys.readouterr().out
    assert "CONTROL_REFUSED:C_DecryptInit cannot start the control" in out
    assert "refuses the unchanged" not in out


_NO_ANSWERS = [0x1234, ck.CKR_DEVICE_ERROR, ck.CKR_GENERAL_ERROR, *NO_ROOM_RVS]


def _outcome(rv: int) -> Any:
    """Undefined codes fail; an error of the module itself is a noted refusal."""
    return pytest.fail.Exception if rv == 0x1234 else pytest.xfail.Exception


@pytest.mark.parametrize("rv", _NO_ANSWERS)
@pytest.mark.parametrize("change", ["ciphertext", "tag", "aad"])
def test_a_changed_message_refused_without_a_reason(
    monkeypatch: pytest.MonkeyPatch, rv: int, change: str
) -> None:
    answers = iter([rv, ck.CKR_OK])
    for name, value in {
        "_decrypt_one_message": lambda *_a, **_k: next(answers),
        "_require_message_functions": lambda *_a: None,
        "secret_key_with_known_value": lambda *_a, **_k: (7, bytes(32)),
        "get_mechanism_info": lambda *_a: {"flags": int(ck.CKF_MESSAGE_DECRYPT)},
        "destroy_quietly": lambda *_a: None,
    }.items():
        monkeypatch.setattr(test_mech_message, name, value)
    rs = SimpleNamespace(raw=None, sh=1, slot_id=0, has_mechanism=lambda _name: True)
    test = test_mech_message.TestMessageEncrypt
    with pytest.raises(_outcome(rv)):
        test().test_message_decrypt_aes_gcm_rejects_changed_input(rs, change)


@pytest.mark.parametrize("rv", _NO_ANSWERS)
@pytest.mark.parametrize("name", ["test_gcm_tampered_tag_rejected", "test_gcm_wrong_aad_rejected"])
def test_a_changed_gcm_message_refused_without_a_reason(
    monkeypatch: pytest.MonkeyPatch, rv: int, name: str
) -> None:
    def decrypt(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError("refused", rv, "C_Decrypt")

    monkeypatch.setattr(test_aead, "decrypt_single", decrypt)
    monkeypatch.setattr(test_aead, "import_secret_key_negotiated", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_aead, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    with pytest.raises(_outcome(rv)):
        getattr(test_aead.TestAESGCMCrossVerify(), name)(rs)


@pytest.mark.parametrize("rv", _NO_ANSWERS)
def test_a_tampered_blob_refused_without_a_reason(rv: int) -> None:
    refused = CkrAssertionError("refused", rv, "C_UnwrapKey")
    operable = True
    with pytest.raises(_outcome(rv)):
        conftest.classify_discrimination(
            valid_accepted=operable, invalid_outcome=refused, label="tampered blob"
        )
    results: list[classification.Classification] = []
    test_authenticated_wrap._record_discrimination(
        valid_accepted=True,
        valid_value=b"key",
        invalid_outcome=refused,
        label="tampered blob",
        operation="C_UnwrapKeyAuthenticated",
        mechanism="CKM_AES_GCM",
        hard_results=results,
    )
    assert [record.outcome for record in results] == ["fail" if rv == 0x1234 else "xfail"]


@pytest.mark.parametrize("rv", [ck.CKR_ENCRYPTED_DATA_INVALID, ck.CKR_FUNCTION_FAILED])
def test_a_tampered_blob_refused_with_any_other_code_passes(rv: int) -> None:
    refused = CkrAssertionError("refused", rv, "C_UnwrapKey")
    operable = True
    conftest.classify_discrimination(
        valid_accepted=operable, invalid_outcome=refused, label="tampered blob"
    )
    assert not classification.get_records()
