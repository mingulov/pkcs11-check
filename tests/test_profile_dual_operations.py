"""Provider-free checks of paired operations through the disposable guard."""

import ctypes
import hashlib
import hmac
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from typer.testing import CliRunner

from pkcs11_check.cli.app import app
from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.native_profile import profile_report
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.report.profile import main as report_main
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from tests.test_characterization_native_profile import capture, phase, session

_OPERATIONS = {
    "C_DigestEncryptUpdate": ("Encrypt", "Digest", ck.CKM_SHA256),
    "C_DecryptDigestUpdate": ("Decrypt", "Digest", ck.CKM_SHA256),
    "C_SignEncryptUpdate": ("Encrypt", "Sign", ck.CKM_SHA256_HMAC),
    "C_DecryptVerifyUpdate": ("Decrypt", "Verify", ck.CKM_SHA256_HMAC),
}
_LEAF = "characterization_disposable/probe_dual_operations.py::test_dual_operation_known_answer"


class _Native:
    def __init__(self, operation: str, mode: str) -> None:
        self.operation = operation
        self.mode = mode
        self.cipher, self.auth, self.auth_mechanism = _OPERATIONS[operation]
        self.calls: list[str] = []
        self.active: set[str] = set()
        self.keys: dict[int, bytes] = {}
        self.auth_data = bytearray()
        self.tail = b""
        self.auth_key = b""
        self.iv = b""
        self.cipher_key = b""

    def available_function_names(self) -> set[str]:
        names = {
            "C_GetMechanismInfo",
            "C_CreateObject",
            "C_DestroyObject",
            "C_SessionCancel",
            f"C_{self.cipher}Init",
            f"C_{self.cipher}Final",
            f"C_{self.auth}Init",
            f"C_{self.auth}Final",
            f"C_{self.auth}Update",
            self.operation,
        }
        if self.mode == "missing":
            names.remove(self.operation)
        if self.mode == "no-cancel":
            names.remove("C_SessionCancel")
        return names

    def __getattr__(self, name: str) -> Callable[..., int]:
        def dispatch(*args: Any) -> int:
            self.calls.append(name)
            if name == "C_GetMechanismInfo":
                assert args[0] == 3
                flags = {
                    int(ck.CKM_AES_CBC): int(ck.CKF_ENCRYPT | ck.CKF_DECRYPT),
                    int(ck.CKM_SHA256): int(ck.CKF_DIGEST),
                    int(ck.CKM_SHA256_HMAC): int(ck.CKF_SIGN | ck.CKF_VERIFY),
                }
                args[2]._obj.flags = (
                    0
                    if self.mode == "no-flag" and args[1] == self.auth_mechanism
                    else flags[args[1]]
                )
                return int(ck.CKR_OK)
            assert args[0] == 7
            if name == "C_CreateObject":
                if self.mode == "second-import-refused" and self.keys:
                    return int(ck.CKR_TEMPLATE_INCONSISTENT)
                attr = next(item for item in args[1][: args[2]] if item.type == ck.CKA_VALUE)
                handle = 40 + len(self.keys)
                self.keys[handle] = ctypes.string_at(attr.pValue, attr.ulValueLen)
                args[3]._obj.value = handle
            elif name == "C_DestroyObject":
                assert not self.active
                self.keys.pop(args[1])
            elif name == f"C_{self.cipher}Init":
                mechanism = args[1]._obj
                assert mechanism.mechanism == ck.CKM_AES_CBC and mechanism.ulParameterLen == 16
                self.iv = ctypes.string_at(mechanism.pParameter, 16)
                self.cipher_key = self.keys[args[2]]
                self.active.add(self.cipher)
            elif name == f"C_{self.auth}Init":
                if self.mode == "init-refused":
                    return int(ck.CKR_OPERATION_ACTIVE)
                assert args[1]._obj.mechanism == self.auth_mechanism
                assert not args[1]._obj.ulParameterLen
                if self.auth != "Digest":
                    self.auth_key = self.keys[args[2]]
                self.active.add(self.auth)
            elif name == self.operation:
                assert self.active == {self.cipher, self.auth}
                if self.mode in ("refused", "cancel-interrupted", "cancel-refused", "no-cancel"):
                    return int(ck.CKR_FUNCTION_NOT_SUPPORTED)
                if self.mode == "no-output":
                    return int(ck.CKR_OK)
                crypto = Cipher(algorithms.AES(self.cipher_key), modes.CBC(self.iv))
                part = ctypes.string_at(args[1], args[2])
                cipher = crypto.encryptor() if self.cipher == "Encrypt" else crypto.decryptor()
                answer = cipher.update(part) + cipher.finalize()
                if self.cipher == "Decrypt":
                    output, self.tail = answer[:16], answer[16:]
                    self.auth_data.extend(output)
                else:
                    output = answer
                    self.auth_data.extend(part)
                self.write(args, bytes(len(output)) if self.mode == "wrong-cipher" else output)
            elif name == f"C_{self.cipher}Final":
                self.active.remove(self.cipher)
                if self.mode == "partial-dual":
                    assert self.tail
                    args[-1]._obj.value = len(self.tail)
                else:
                    self.write(args, self.tail)
            elif name == f"C_{self.auth}Update":
                assert self.cipher == "Decrypt" and self.active == {self.auth}
                assert ctypes.string_at(args[1], args[2]) == self.tail
                self.auth_data.extend(self.tail)
            elif name == f"C_{self.auth}Final":
                self.active.remove(self.auth)
                if self.auth == "Verify":
                    expected = hmac.digest(self.auth_key, self.auth_data, "sha256")
                    actual = ctypes.string_at(args[1], args[2])
                    accepted = actual == expected and self.mode != "verify-refused"
                    return int(ck.CKR_OK if accepted else ck.CKR_SIGNATURE_INVALID)
                answer = (
                    hashlib.sha256(self.auth_data).digest()
                    if self.auth == "Digest"
                    else hmac.digest(self.auth_key, self.auth_data, "sha256")
                )
                self.write(args, bytes(len(answer)) if self.mode == "wrong-auth" else answer)
            elif name == "C_SessionCancel":
                expected_flags = {
                    "Encrypt": ck.CKF_ENCRYPT,
                    "Decrypt": ck.CKF_DECRYPT,
                    "Digest": ck.CKF_DIGEST,
                    "Sign": ck.CKF_SIGN,
                    "Verify": ck.CKF_VERIFY,
                }
                assert args[1] == sum(expected_flags[role] for role in self.active)
                if self.mode == "cancel-interrupted":
                    raise TimeoutError("synthetic cancellation interruption")
                if self.mode == "cancel-refused":
                    return int(ck.CKR_OPERATION_CANCEL_FAILED)
                self.active.clear()
            else:
                raise AssertionError(f"Unexpected call {name}")
            return int(ck.CKR_OK)

        return dispatch

    @staticmethod
    def write(args: tuple[Any, ...], data: bytes) -> None:
        assert args[-2] is not None and args[-1]._obj.value >= len(data)
        ctypes.memmove(args[-2], data, len(data))
        args[-1]._obj.value = len(data)


def _run(tmp_path: Path, operation: str, mode: str) -> tuple[dict[str, Any], _Native, Path]:
    from pkcs11_check.testcases.characterization_disposable import probe_dual_operations

    native = _Native(operation, mode)
    guard = SessionObjectGuard(cast(RawPKCS11, native), session=7, slot=3)
    names = frozenset(("CKM_AES_CBC", str(native.auth_mechanism)))
    objects = OwnedObjects(RawSession(cast(RawPKCS11, guard), 7, 3, _mechanisms=names))
    outcome = "passed"
    facts: list[tuple[str, object]] = []
    try:
        probe_dual_operations.test_dual_operation_known_answer(
            objects, lambda name, value: facts.append((name, value)), operation
        )
    except pytest.skip.Exception:
        assert mode in ("missing", "no-flag", "second-import-refused")
        outcome = "skipped"
    except TimeoutError:
        assert mode == "cancel-interrupted"
        outcome = "failed"
    except CkrAssertionError as exc:
        assert mode == "cancel-refused" and exc.operation == "C_SessionCancel"
        assert exc.rv == ck.CKR_OPERATION_CANCEL_FAILED
        outcome = "failed"
    finally:
        objects.close()
    node = f"testcases/{_LEAF}[{operation}]"
    make_phase = cast(Callable[..., dict[str, Any]], phase)
    framed_session = cast(Callable[..., list[dict[str, Any]]], session)
    path = capture(
        tmp_path / "native.jsonl",
        framed_session(
            make_phase("setup", node=node),
            make_phase("call", outcome, node=node, user_properties=facts),
            make_phase("teardown", node=node),
        ),
    )
    (attempt,) = profile_report(path)["attempts"]
    return attempt, native, path


@pytest.mark.parametrize("operation", tuple(_OPERATIONS))
def test_dual_update_checks_both_components(tmp_path: Path, operation: str) -> None:
    attempt, native, _ = _run(tmp_path, operation, "match")
    cipher, auth = attempt["observations"]
    assert attempt["collection"] == "passed"
    assert cipher["operation"] == operation and cipher["mechanism"] == "CKM_AES_CBC"
    assert auth["operation"] == f"C_{native.auth}Final"
    assert auth["mechanism"] == str(native.auth_mechanism)
    assert auth["context"]["returned_stage"] == auth["operation"]
    assert cipher["oracle"]["comparison"] == auth["oracle"]["comparison"] == "match"
    assert native.calls[-(2 if native.auth == "Digest" else 3)] == auth["operation"]
    assert not native.keys
    if native.cipher == "Decrypt":
        assert native.calls.index(operation) < native.calls.index("C_DecryptFinal")
        assert native.calls.index("C_DecryptFinal") < native.calls.index(f"C_{native.auth}Update")


@pytest.mark.parametrize("mode", ["missing", "no-flag", "second-import-refused"])
def test_dual_update_prerequisites_stop_before_native_operation(tmp_path: Path, mode: str) -> None:
    operation = "C_SignEncryptUpdate"
    attempt, native, _ = _run(tmp_path, operation, mode)
    assert attempt["collection"] == "skipped"
    assert set(native.calls).isdisjoint({"C_EncryptInit", "C_SignInit", operation})
    assert not native.keys
    if mode == "second-import-refused":
        assert [row["operation"] for row in attempt["observations"]] == ["C_CreateObject"]
    else:
        assert attempt["observations"] == [] and "C_CreateObject" not in native.calls
        assert attempt["admission"]["prerequisite"] == (
            operation if mode == "missing" else "CKF_SIGN"
        )


@pytest.mark.parametrize(
    "mode", ["refused", "init-refused", "cancel-interrupted", "cancel-refused", "no-cancel"]
)
def test_dual_update_retains_refusal_and_cleans_up_only_active_roles(
    tmp_path: Path, mode: str
) -> None:
    operation = "C_DecryptVerifyUpdate"
    attempt, native, _ = _run(tmp_path, operation, mode)
    (row,) = attempt["observations"]
    ctx = row["context"]
    failed_cleanup = mode in ("cancel-interrupted", "cancel-refused")
    assert attempt["collection"] == ("failed" if failed_cleanup else "passed")
    assert row["oracle"]["comparison"] == "not_applicable"
    assert ctx["returned_stage"] == ("C_VerifyInit" if mode == "init-refused" else operation)
    assert row["operation"] == ctx["returned_stage"]
    assert row["ckr"] == (
        ck.CKR_OPERATION_ACTIVE if mode == "init-refused" else ck.CKR_FUNCTION_NOT_SUPPORTED
    )
    if failed_cleanup or mode == "no-cancel":
        assert ctx["cleanup_deferred_to_session_close"] is True
        assert "C_DestroyObject" not in native.calls
    else:
        assert ctx["cleanup_cancel_ckr"] == ck.CKR_OK
        assert native.calls[-3:] == ["C_SessionCancel", "C_DestroyObject", "C_DestroyObject"]
    if mode == "cancel-refused":
        assert ctx["cleanup_stage"] == "C_SessionCancel"
        assert ctx["cleanup_cancel_ckr"] == ck.CKR_OPERATION_CANCEL_FAILED
        assert native.calls[-2:] == [operation, "C_SessionCancel"]


@pytest.mark.parametrize(
    ("mode", "stage", "effect", "length"),
    [
        ("no-output", "C_DecryptDigestUpdate", "no-output", 0),
        ("partial-dual", "C_DecryptFinal", "incomplete-output", 16),
    ],
)
def test_dual_decrypt_reports_only_delivered_output(
    tmp_path: Path, mode: str, stage: str, effect: str, length: int
) -> None:
    operation = "C_DecryptDigestUpdate"
    attempt, native, _ = _run(tmp_path, operation, mode)
    assert attempt["collection"] == "passed"
    (row,) = attempt["observations"]
    assert row["operation"] == operation and row["ckr"] == ck.CKR_OK
    ctx = row["context"]
    assert ctx["returned_stage"] == stage
    assert ctx["returned_length"] == length and ctx["effect"] == effect
    assert row["oracle"]["comparison"] == "mismatch"
    assert set(native.calls).isdisjoint({"C_DigestUpdate", "C_DigestFinal"})
    assert native.calls[-2:] == ["C_SessionCancel", "C_DestroyObject"]


@pytest.mark.parametrize("mode", ["wrong-cipher", "wrong-auth"])
def test_dual_update_reports_the_wrong_component_independently(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    attempt, _, path = _run(tmp_path, "C_SignEncryptUpdate", mode)
    assert attempt["collection"] == "passed"
    cipher, auth = attempt["observations"]
    assert cipher["oracle"]["comparison"] == ("mismatch" if mode == "wrong-cipher" else "match")
    assert auth["oracle"]["comparison"] == ("mismatch" if mode == "wrong-auth" else "match")
    args = ["--report", str(path)]
    assert report_main([*args, "--json"]) == 0
    (row,) = json.loads(capsys.readouterr().out)["profiles"]["profile"]["attempts"]
    assert row["observations"] == [cipher, auth]
    assert report_main(args) == 0
    rendered = capsys.readouterr().out
    assert "C_SignEncryptUpdate" in rendered and "C_SignFinal" in rendered
    assert "mismatch" in rendered


def test_dual_decrypt_keeps_cipher_match_when_verify_rejects(tmp_path: Path) -> None:
    attempt, native, _ = _run(tmp_path, "C_DecryptVerifyUpdate", "verify-refused")
    cipher, verify = attempt["observations"]
    assert attempt["collection"] == "passed"
    assert cipher["oracle"]["comparison"] == "match"
    assert verify["operation"] == verify["context"]["returned_stage"] == "C_VerifyFinal"
    assert verify["ckr"] == ck.CKR_SIGNATURE_INVALID and verify["behavior"] == "rejected"
    assert native.calls[-3:] == ["C_VerifyFinal", "C_DestroyObject", "C_DestroyObject"]


@pytest.mark.parametrize("operation", tuple(_OPERATIONS))
def test_dual_updates_are_bound_to_the_owned_session(operation: str) -> None:
    native = _Native(operation, "match")
    guard = SessionObjectGuard(cast(RawPKCS11, native), session=7, slot=3)
    with pytest.raises(AdmissionError, match="different session"):
        getattr(guard, operation)(8, None, 0, None, None)
    assert not native.calls


def test_dual_updates_are_full_disposable_only() -> None:
    runner = CliRunner()
    full = runner.invoke(app, ["profile", "--list", "--disposable", "--full"])
    assert full.exit_code == 0
    assert sum(_LEAF in line for line in full.stdout.splitlines()) == 4
    for flags in (["--full"], ["--quick", "--disposable"]):
        result = runner.invoke(app, ["profile", "--list", *flags])
        assert result.exit_code == 0 and _LEAF not in result.stdout
