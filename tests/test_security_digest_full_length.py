"""A digest of more than 4 GiB is right only if it is the digest of all the data."""

from __future__ import annotations

import hashlib
import hmac
from types import SimpleNamespace

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import CKR_DEVICE_MEMORY, CKR_HOST_MEMORY
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases.security import test_digest_length_truncation as subject
from tests._skip_assert import assert_runs

NO_SKIP_OR_XFAIL = True

_KEY = bytes(range(32))


def _run(monkeypatch: pytest.MonkeyPatch, stdout: str, name: str = "") -> list[str]:
    notes: list[str] = []
    classification.clear()
    monkeypatch.setattr(subject, "run_probe", lambda *_a, **_k: ProbeResult(0, stdout, ""))
    monkeypatch.setattr(subject, "note", lambda text, *_a, **_k: notes.append(text))
    rs = SimpleNamespace(has_mechanism=lambda _name: True)
    config = SimpleNamespace(module="module", slot=0, pin=None)
    if name:
        mechanism = next(m for m, hash_name in subject._DIGEST_MECHS if hash_name == name)
        test = subject.TestDigestInputLengthTruncation().test_digest_input_length_truncation
        assert_runs(test, rs, config, mechanism, name)
    else:
        hmac_test = subject.TestHmacInputLengthTruncation().test_hmac_sha256_input_length_truncation
        assert_runs(hmac_test, rs, config)
    return notes


def _digest_line(value: bytes) -> str:
    return f"TARGET_RV:0x00000000\nDIGEST_HEX:{value.hex()}\n"


def _hmac_line(value: bytes) -> str:
    return f"TARGET_RV:0x00000000\nHMAC_HEX:{value.hex()}\n"


_NAMES = [name for _mechanism, name in subject._DIGEST_MECHS]


@pytest.mark.parametrize("name", _NAMES)
def test_digest_of_all_data_passes(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    right = bytes.fromhex(subject._FULL_DIGEST_HEX[name])
    assert len(right) == hashlib.new(name).digest_size
    assert len(_run(monkeypatch, _digest_line(right), name)) == 1
    assert classification.get_records() == []


@pytest.mark.parametrize("name", _NAMES)
@pytest.mark.parametrize("length", [0, 1, 4096])
def test_digest_of_other_data_fails(
    name: str, length: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(pytest.fail.Exception, match="all the data"):
        _run(monkeypatch, _digest_line(hashlib.new(name, bytes(length)).digest()), name)
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("wrong_result", "crypto")


def test_truncated_length_is_still_named(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.fail.Exception, match="truncated"):
        _run(monkeypatch, _digest_line(hashlib.sha256(bytes(8)).digest()), "sha256")
    with pytest.raises(pytest.fail.Exception, match="truncated"):
        _run(monkeypatch, _hmac_line(hmac.digest(_KEY, bytes(8), "sha256")))


def test_hmac_of_all_data_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    right = bytes.fromhex(subject._FULL_HMAC_HEX)
    assert len(_run(monkeypatch, _hmac_line(right))) == 1


def test_hmac_of_other_data_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.fail.Exception, match="all the data"):
        _run(monkeypatch, _hmac_line(hmac.digest(_KEY, bytes(4096), "sha256")))


def test_generated_key_is_compared_with_the_host(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[bytes] = []

    def full_hmac(key: bytes) -> bytes:
        asked.append(key)
        return b"\x07" * 32

    monkeypatch.setattr(subject, "_full_hmac", full_hmac, raising=False)
    key = b"\x05" * 32
    assert len(_run(monkeypatch, _hmac_line(b"\x07" * 32) + f"KEY_HEX:{key.hex()}\n")) == 1
    assert asked == [key]
    with pytest.raises(pytest.fail.Exception, match="all the data"):
        _run(monkeypatch, _hmac_line(b"\x08" * 32) + f"KEY_HEX:{key.hex()}\n")


def test_host_hmac_reads_every_byte_in_small_pieces(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subject, "_OVERSIZE_LEN", (1 << 25) + 8)
    expected = hmac.digest(_KEY, bytes((1 << 25) + 8), "sha256")
    assert subject._full_hmac(_KEY) == expected


@pytest.mark.parametrize("rv", [CKR_HOST_MEMORY, CKR_DEVICE_MEMORY])
def test_no_memory_for_so_much_data_is_a_right_answer(
    rv: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The length is allowed, so no code about the length fits better."""
    _run(monkeypatch, f"TARGET_RV:0x{int(rv):08x}\n", "sha256")
    _run(monkeypatch, f"TARGET_RV:0x{int(rv):08x}\n")
    assert classification.get_records() == []
