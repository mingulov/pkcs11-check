"""Recording fixtures for separately reported stateful lifecycle and RNG checks."""

from __future__ import annotations

import ctypes
import hashlib
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from xml.etree import ElementTree as ET

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_TOKEN_INFO,
    CKA_KEY_TYPE,
    CKF_RNG,
    CKK_AES,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_RANDOM_NO_RNG,
)
from pkcs11_check.testcases import _block_cipher
from pkcs11_check.testcases import test_stateful as stateful

_RNG_CASES = {
    "available": (CKR_OK, CKF_RNG, CKR_OK, None),
    "clean-absence": (CKR_RANDOM_NO_RNG, 0, CKR_OK, None),
    "unsupported": (CKR_FUNCTION_NOT_SUPPORTED, 0, CKR_OK, None),
    "advertised-refusal": (CKR_RANDOM_NO_RNG, CKF_RNG, CKR_OK, CKR_RANDOM_NO_RNG),
    "advertised-unsupported": (
        CKR_FUNCTION_NOT_SUPPORTED,
        CKF_RNG,
        CKR_OK,
        CKR_FUNCTION_NOT_SUPPORTED,
    ),
    "device-error": (CKR_DEVICE_ERROR, 0, CKR_OK, CKR_DEVICE_ERROR),
    "no-metadata": (CKR_RANDOM_NO_RNG, 0, CKR_DEVICE_ERROR, CKR_DEVICE_ERROR),
    "bad-digest": (CKR_OK, CKF_RNG, CKR_OK, None),
    "no-sha256": (CKR_OK, CKF_RNG, CKR_OK, None),
}
_ABSENT = {"clean-absence", "unsupported"}


class _Ledger:
    def __init__(self, mode: str) -> None:
        self.rv, self.flags, self.info_rv, _ = _RNG_CASES[mode]
        self.seen: list[tuple[str, int, int]] = []

    def draw(self, session: int, buffer: Any, length: int) -> int:
        self.seen.append(("draw", session, length))
        if self.rv == CKR_OK:
            for i in range(length):
                buffer[i] = i % 256
        return int(self.rv)

    def token_info(self, slot: int, out: Any) -> int:
        info = ctypes.cast(out, ctypes.POINTER(CK_TOKEN_INFO)).contents
        self.seen.append(("flags", slot, info.flags))
        if self.info_rv == CKR_OK:
            info.flags = self.flags
        return int(self.info_rv)


def _recording_session(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> tuple[SimpleNamespace, _Ledger, list[tuple[str, int]]]:
    ledger = _Ledger(mode)
    raw = SimpleNamespace(C_GenerateRandom=ledger.draw, C_GetTokenInfo=ledger.token_info)
    rs = SimpleNamespace(
        raw=raw,
        sh=29,
        slot_id=7,
        has_mechanism=lambda name: name == "AES_ECB" or (name == "SHA256" and mode != "no-sha256"),
    )
    keys = iter(range(31, 36))
    events: list[tuple[str, int]] = []
    monkeypatch.setattr(stateful, "require_operational_aes_keygen", lambda _rs: None)
    monkeypatch.setattr(stateful, "_gen_stateful_aes_key", lambda _rs, attrs: next(keys))
    monkeypatch.setattr(_block_cipher, "encrypt_single", lambda *a, **_p: a[4][::-1])
    monkeypatch.setattr(_block_cipher, "decrypt_single", lambda *a, **_p: a[4][::-1])
    monkeypatch.setattr(stateful, "read_attributes", lambda *_args: {CKA_KEY_TYPE: CKK_AES})
    monkeypatch.setattr(
        stateful, "destroy_quietly", lambda _raw, _sh, key: events.append(("destroy", key))
    )

    def digest(_raw: Any, session: int, _mechanism: int, data: bytes) -> bytes:
        assert data == b"stateful test"
        events.append(("digest", session))
        right = hashlib.sha256(data).digest()
        return right[:-1] if mode == "bad-digest" else right

    monkeypatch.setattr(stateful, "digest_single", digest)
    return rs, ledger, events


@pytest.mark.parametrize("mode", tuple(_RNG_CASES))
def test_stateful_lifecycle_and_digest_do_not_depend_on_rng(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    rs, ledger, events = _recording_session(monkeypatch, mode)
    if mode == "bad-digest":
        with pytest.raises(pytest.fail.Exception, match="CKM_SHA256"):
            stateful.test_generate_use_destroy_cycle(rs)
    else:
        stateful.test_generate_use_destroy_cycle(rs)

    assert ledger.seen == [], "the lifecycle/digest node must not call RNG or RNG metadata"
    assert [k for kind, k in events if kind == "destroy"] == list(range(31, 36))
    assert events.count(("digest", 29)) == (0 if mode == "no-sha256" else 1)


@pytest.mark.parametrize("mode", tuple(_RNG_CASES))
def test_stateful_rng_records_its_own_result(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    rs, ledger, events = _recording_session(monkeypatch, mode)
    rng = getattr(stateful, "test_stateful_session_random", None)
    assert rng is not None, "stateful RNG must have its own reportable test"
    rng_rv, _, _, expected_error = _RNG_CASES[mode]
    if mode in _ABSENT:
        with pytest.raises(pytest.skip.Exception, match="CKF_RNG clear"):
            rng(rs)
    elif expected_error is not None:
        with pytest.raises(CkrAssertionError) as err:
            rng(rs)
        assert err.value.rv == int(expected_error)
    else:
        rng(rs)
    expected_calls = [("draw", 29, 32)]
    if rng_rv in (CKR_RANDOM_NO_RNG, CKR_FUNCTION_NOT_SUPPORTED):
        expected_calls.append(("flags", 7, 0))
    if mode in _ABSENT:
        # A clear bit only confirms absence when the reply overwrites a set bit.
        expected_calls.append(("flags", 7, CKF_RNG))
    assert ledger.seen == expected_calls
    assert events == [], "the RNG node must not depend on digest or AES lifecycle"


def test_stateful_nodes_report_separate_pytest_outcomes(tmp_path: Path) -> None:
    # The two product functions are exercised as a provider-free meta-test.
    fixture = tmp_path / "test_stateful_outcomes.py"
    fixture.write_text(
        "import pytest\n"
        "from pkcs11_check.testcases.test_stateful import (\n"
        "    test_generate_use_destroy_cycle, test_stateful_session_random,\n"
        ")\n"
        "from tests.test_stateful_optional_rng_leg import _RNG_CASES, _recording_session\n"
        "@pytest.fixture(params=tuple(_RNG_CASES))\n"
        "def p11_raw_session(monkeypatch, request):\n"
        "    return _recording_session(monkeypatch, request.param)[0]\n",
        encoding="utf-8",
    )
    report = tmp_path / "outcomes.xml"
    root = Path(__file__).resolve().parents[1]
    env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "PYTEST_ADDOPTS": "",
        "PYTHONPATH": os.pathsep.join((str(root / "src"), str(root))),
    }
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-p",
            "pkcs11_check.plugin",
            "-p",
            "pytest_timeout",
            "-o",
            "addopts=",
            "--junitxml",
            str(report),
            str(fixture),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert result.returncode == 1, result.stdout + result.stderr
    rows = ET.parse(report).findall(".//testcase")
    assert len(rows) == 2 * len(_RNG_CASES)
    assert all(row.find("error") is None for row in rows)
    outcomes = {
        row.get("name"): (
            "error"
            if row.find("failure") is not None
            else "skip"
            if row.find("skipped") is not None
            else "pass"
        )
        for row in rows
    }
    assert outcomes == {
        name: outcome
        for mode, (_, _, _, rng_error) in _RNG_CASES.items()
        for name, outcome in (
            (
                f"test_generate_use_destroy_cycle[{mode}]",
                "error" if mode == "bad-digest" else "pass",
            ),
            (
                f"test_stateful_session_random[{mode}]",
                "error" if rng_error is not None else "skip" if mode in _ABSENT else "pass",
            ),
        )
    }
