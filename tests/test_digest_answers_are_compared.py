"""A digest of the right length and with wrong bytes fails in each test that makes one."""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import inspect
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import Classification
from pkcs11_check.raw.api import ckm_name

_NAMES = {"CKM_SHA_1": "sha1", "CKM_SHA224": "sha224", "CKM_SHA256": "sha256"} | {
    "CKM_SHA384": "sha384",
    "CKM_SHA512": "sha512",
}

TESTS = [
    ("test_buffers", "TestDigestBufferSizes", "test_empty_input"),
    ("test_buffers", "TestDigestBufferSizes", "test_single_byte"),
    ("test_buffers", "TestDigestBufferSizes", "test_exactly_block_size"),
    ("test_buffers", "TestDigestBufferSizes", "test_block_boundary_minus_one"),
    ("test_buffers", "TestDigestBufferSizes", "test_block_boundary_plus_one"),
    ("test_buffers", "TestDigestBufferSizes", "test_large_input"),
    ("test_session_state_machine", None, "test_ro_session_can_digest"),
    ("test_session_state_machine", None, "test_digest_without_login"),
    ("test_access_levels", None, "test_public_session_can_digest"),
    ("test_ro_session", None, "test_digest_in_ro_session"),
    ("test_ro_session_restrictions", None, "test_digest_in_ro_session"),
    ("test_multipart", None, "test_sha512_output_size"),
    ("test_metamorphic", None, "test_output_length_consistent"),
    ("test_digest", "TestDigestLengths", "test_digest_length"),
    ("test_blake2", "TestBlake2bDigestLength", "test_digest_length"),
]


def _right(mechanism: int, data: bytes) -> bytes:
    name = ckm_name(int(mechanism))
    if name.startswith("CKM_BLAKE2B_"):
        return hashlib.blake2b(data, digest_size=int(name.rsplit("_", 1)[1]) // 8).digest()
    return hashlib.new(_NAMES[name], data).digest()


def _run(monkeypatch: pytest.MonkeyPatch, module_name: str, owner: str | None, name: str) -> None:
    module = importlib.import_module(f"pkcs11_check.testcases.{module_name}")
    owners = [
        value
        for value in vars(module).values()
        if inspect.isclass(value) and name in vars(value) and owner in (None, value.__name__)
    ]
    (found,) = owners
    nothing = {
        "_require_sha256": lambda *_a, **_k: None,
        "skip_unless_mechanism": lambda *_a, **_k: None,
        "open_in_place": lambda *_a, **_k: 2,
        "raw_open_session": lambda *_a, **_k: 2,
        "close_session_quietly": lambda *_a, **_k: None,
        "_login_user_raw": lambda *_a, **_k: None,
        "_login_ro": lambda *_a, **_k: None,
        "login_user": lambda *_a, **_k: None,
        "get_pin_bytes": lambda *_a, **_k: b"1234",
        "used_without_login": lambda *_a, **_k: contextlib.nullcontext(),
        "large_request": lambda call, size, *_a, **_k: call(size),
    }
    for key, value in nothing.items():
        if hasattr(module, key):
            monkeypatch.setattr(module, key, value)
    rs = SimpleNamespace(raw=object(), sh=1, slot_id=0, has_mechanism=lambda *_a: True)
    test = getattr(found(), name)
    values: dict[str, Any] = {"p11_raw_session": rs, "p11_config": None}
    wanted = inspect.signature(test).parameters
    marks = [mark for mark in getattr(test, "pytestmark", []) if mark.name == "parametrize"]
    if not marks:
        test(**{key: values[key] for key in wanted})
        return
    names = marks[0].args[0].split(",")
    for row in marks[0].args[1]:
        test(**{key: values[key] for key in wanted if key in values}, **dict(zip(names, row)))


def _patch_digest(monkeypatch: pytest.MonkeyPatch, module_name: str, wrong: bool) -> list[int]:
    module = importlib.import_module(f"pkcs11_check.testcases.{module_name}")
    calls: list[int] = []

    def answer(mechanism: int, data: bytes) -> bytes:
        calls.append(len(data))
        digest = _right(mechanism, data)
        return bytes([digest[0] ^ 1]) + digest[1:] if wrong else digest

    if hasattr(module, "digest_single"):
        monkeypatch.setattr(
            module, "digest_single", lambda _raw, _sh, mechanism, data: answer(mechanism, data)
        )
    if hasattr(module, "_digest_or_xfail"):
        monkeypatch.setattr(
            module, "_digest_or_xfail", lambda _rs, mechanism, *rest: answer(mechanism, rest[-1])
        )
    return calls


@pytest.mark.parametrize(("module", "owner", "name"), TESTS, ids=lambda value: str(value))
def test_a_wrong_digest_fails(
    monkeypatch: pytest.MonkeyPatch, module: str, owner: str | None, name: str
) -> None:
    _patch_digest(monkeypatch, module, wrong=True)
    with pytest.raises(pytest.fail.Exception) as caught:
        _run(monkeypatch, module, owner, name)
    finding = getattr(caught.value, "_pkcs11_check_classification", None)
    assert isinstance(finding, Classification)
    assert (finding.reason, finding.operation) == ("wrong_result", "C_Digest")


@pytest.mark.parametrize(("module", "owner", "name"), TESTS, ids=lambda value: str(value))
def test_a_right_digest_passes(
    monkeypatch: pytest.MonkeyPatch, module: str, owner: str | None, name: str
) -> None:
    calls = _patch_digest(monkeypatch, module, wrong=False)
    _run(monkeypatch, module, owner, name)
    assert calls
