"""CVE regression probe: wrong-output roundtrips ride the provider channel.

A mismatched RSA roundtrip in the crash-safety probe must surface as a
wrong_result provider finding. A refused call reaches the parent with its function and
code, which judges it; nothing but a finished roundtrip passes.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

from pkcs11_check import classification as C
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_KEY_SIZE_RANGE,
)
from pkcs11_check.testcases._probes import cve_regression as probe_mod
from pkcs11_check.testcases._probes._emit import PROVIDER_FINDING_MARKER
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._probes.session import ProbeContext
from pkcs11_check.testcases._unjudged_refusal import is_excusable
from pkcs11_check.testcases.security import test_cve_regression
from pkcs11_check.testcases.security.conftest import assert_subprocess_no_crash
from tests._skip_assert import assert_runs


def _wrong_pt_ctx() -> ProbeContext:
    class _Raw:
        def C_CloseSession(self, *args: Any) -> int:  # noqa: N802
            # Must match the PKCS#11 entry-point name the probe calls.
            return 0

        def C_Finalize(self, *args: Any) -> int:  # noqa: N802
            # Must match the PKCS#11 entry-point name the probe calls.
            return 0

    return ProbeContext(
        raw=cast(Any, _Raw()),
        sh=1,
        slot_id=1,
        cleanup=lambda: None,
        module_path="test-module",
    )


def test_wrong_plaintext_emits_provider_finding(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(probe_mod, "gen_rsa_keypair", lambda *a, **k: (11, 12))
    monkeypatch.setattr(probe_mod, "encrypt_single", lambda *a, **k: b"ct")
    monkeypatch.setattr(probe_mod, "decrypt_single", lambda *a, **k: b"WRONG-PLAINTEXT!")
    monkeypatch.setattr(probe_mod, "destroy_quietly", lambda *a, **k: None)
    probe_mod._run_rsa_encrypt_decrypt(_wrong_pt_ctx(), {})
    out = capsys.readouterr().out
    assert "OK:" not in out
    marker = next(line for line in out.splitlines() if line.startswith(PROVIDER_FINDING_MARKER))
    payload = json.loads(marker.removeprefix(PROVIDER_FINDING_MARKER))
    assert payload["reason"] == "wrong_result"
    assert payload["kind"] == "crypto"
    assert payload["operation"] == "C_Decrypt"
    assert payload["mechanism"] == "CKM_RSA_PKCS"


def _cfg() -> Any:
    return SimpleNamespace(module="/tmp/fake-pkcs11.so", slot=0)


def test_parent_records_wrong_result_on_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    C.clear()
    stdout = (
        PROVIDER_FINDING_MARKER
        + json.dumps(
            {
                "schema": 1,
                "reason": "wrong_result",
                "kind": "crypto",
                "operation": "C_Decrypt",
                "mechanism": "CKM_RSA_PKCS",
                "detail": "decrypted plaintext does not match",
            }
        )
        + "\n"
    )

    def _capture(probe: str, params: dict[str, object], **_kw: object) -> ProbeResult:
        return ProbeResult(returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(test_cve_regression, "run_probe", _capture)
    with pytest.raises(pytest.fail.Exception):
        test_cve_regression.TestDecryptCrashRegression().test_rsa_encrypt_decrypt_no_crash(_cfg())
    rec = C.get_records()[-1]
    assert rec.reason == "wrong_result"
    assert rec.operation == "C_Decrypt"
    assert rec.mechanism == "CKM_RSA_PKCS"


def _run_probe(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], refusing: str, rv: int
) -> str:
    """The output of the probe when the call behind ``refusing`` ends with ``rv``."""
    functions = {
        "gen_rsa_keypair": ("C_GenerateKeyPair", (11, 12)),
        "encrypt_single": ("C_Encrypt", b"ct"),
        "decrypt_single": ("C_Decrypt", b"test data 722"),
    }

    def call(name: str) -> Any:
        function, result = functions[name]
        if name != refusing:
            return result
        exc = CkrAssertionError(f"{function} refused", rv, function)
        exc.called, exc.wanted_ok = function, True
        raise exc

    for name in functions:
        monkeypatch.setattr(probe_mod, name, lambda *_a, _name=name, **_k: call(_name))
    monkeypatch.setattr(probe_mod, "destroy_quietly", lambda *_a, **_k: None)
    probe_mod._run_rsa_encrypt_decrypt(_wrong_pt_ctx(), {})
    return capsys.readouterr().out


def _judge(monkeypatch: pytest.MonkeyPatch, stdout: str) -> None:
    C.clear()
    monkeypatch.setattr(
        test_cve_regression, "run_probe", lambda *_a, **_k: ProbeResult(0, stdout, "")
    )
    assert_runs(
        test_cve_regression.TestDecryptCrashRegression().test_rsa_encrypt_decrypt_no_crash, _cfg()
    )


def test_finished_roundtrip_passes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _judge(monkeypatch, _run_probe(monkeypatch, capsys, "nothing", 0))
    assert C.get_records() == []


@pytest.mark.parametrize("rv", [CKR_ENCRYPTED_DATA_INVALID, 0x1234])
@pytest.mark.parametrize(
    ("step", "function"),
    [
        ("gen_rsa_keypair", "C_GenerateKeyPair"),
        ("encrypt_single", "C_Encrypt"),
        ("decrypt_single", "C_Decrypt"),
    ],
)
def test_broken_answer_of_a_step_fails_with_its_function(
    step: str,
    function: str,
    rv: int,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    stdout = _run_probe(monkeypatch, capsys, step, int(rv))
    with pytest.raises(CkrAssertionError, match=function) as caught:
        _judge(monkeypatch, stdout)
    assert (caught.value.operation, caught.value.rv) == (function, rv)


@pytest.mark.parametrize("rv", [CKR_KEY_SIZE_RANGE, CKR_DEVICE_ERROR])
def test_refused_valid_request_goes_to_the_common_rule(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], rv: int
) -> None:
    # The probe process reports an uncaught refusal, and whether the mechanism is listed.
    with pytest.raises(CkrAssertionError) as caught:
        _run_probe(monkeypatch, capsys, "gen_rsa_keypair", int(rv))
    assert is_excusable(caught.value)
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("stdout", ["", "ERROR: CkrError: keygen refused\n"])
def test_unfinished_roundtrip_never_passes(stdout: str, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(AssertionError):
        _judge(monkeypatch, stdout)


@pytest.mark.parametrize("payload", ["", "C_Decrypt", "C_Decrypt:0x0", "C_Decrypt:text", "a:b:c"])
def test_malformed_refusal_marker_fails(payload: str) -> None:
    with pytest.raises(pytest.fail.Exception, match="malformed SETUP_REFUSED"):
        assert_runs(
            assert_subprocess_no_crash, 0, f"SETUP_REFUSED:{payload}\n", "", context="probe"
        )
