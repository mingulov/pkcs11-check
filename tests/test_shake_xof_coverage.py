"""The SHAKE rows of NIST ACVP: what the module gets, and which number the test takes for it."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from pkcs11_check import classification, fixtures
from pkcs11_check.raw import recipes
from pkcs11_check.raw.draft33 import CKM_SHAKE_128, CKM_SHAKE_256
from pkcs11_check.raw.extensions import clear_extensions, register_extension
from pkcs11_check.raw.types_std import CKM_SHAKE_128_KEY_DERIVATION
from pkcs11_check.testcases.acvp import test_acvp_hash
from tests._draft_token import DraftToken


@pytest.fixture(autouse=True)
def _clean() -> Any:
    classification.clear()
    yield
    classification.clear()
    clear_extensions("cli")


def _row(message: bytes, bits: int, digest: bytes) -> dict[str, Any]:
    data = {"tcId": 3, "msg": message.hex() or "00", "len": bits, "outLen": 8 * len(digest)}
    expected = {"tcId": 3, "md": digest.hex()}
    return {"input": data, "expected": expected, "group": {"testType": "VOT"}}


def _run(monkeypatch: pytest.MonkeyPatch, rs: Any, name: str, *row: Any) -> None:
    rows = {f"{name}-1.0": [_row(*row)]}
    monkeypatch.setattr(test_acvp_hash, "load_acvp_vectors", lambda alg: rows.get(alg, []))
    (selected,) = test_acvp_hash._load_shake_vectors()
    test_acvp_hash.test_acvp_shake(rs, *selected)


_NAMES = {"SHAKE-128": hashlib.shake_128, "SHAKE-256": hashlib.shake_256}


@pytest.mark.parametrize("name", _NAMES)
@pytest.mark.parametrize("message", (b"", b"\0", b"abc"))
def test_a_row_of_nist(monkeypatch: pytest.MonkeyPatch, name: str, message: bytes) -> None:
    right = _NAMES[name](message).digest(17)
    _run(monkeypatch, DraftToken(), name, message, 8 * len(message), right)
    assert not classification.get_records()
    with pytest.raises(pytest.fail.Exception, match="does not match known answer"):
        _run(monkeypatch, DraftToken(), name, message, 8 * len(message), bytes(17))


class _AtTheCallError(Exception):
    """The test asks the module for this mechanism."""


def _stop(mechanism: int) -> None:
    raise _AtTheCallError(int(mechanism))


@pytest.mark.parametrize(
    ("offered", "given", "wanted"),
    [
        pytest.param(int(CKM_SHAKE_128), None, int(CKM_SHAKE_128), id="of the draft"),
        pytest.param(0x80000072, 0x80000072, 0x80000072, id="of the user"),
        pytest.param(int(CKM_SHAKE_256), None, None, id="the other one"),
        pytest.param(int(CKM_SHAKE_128_KEY_DERIVATION), None, None, id="the key derivation"),
        pytest.param(0x80000072, None, None, id="a number without a name"),
        pytest.param(int(CKM_SHAKE_128), 0x80000072, None, id="not the one of the user"),
    ],
)
def test_the_number(
    monkeypatch: pytest.MonkeyPatch, offered: int, given: int | None, wanted: int | None
) -> None:
    """With the real session object: a number counts only for the mechanism that it stands for."""
    monkeypatch.setattr(fixtures, "_MECHANISM_CACHE", None)
    monkeypatch.setattr(fixtures, "_MECHANISM_ID_CACHE", None)
    monkeypatch.setattr(recipes, "get_mechanism_list", lambda _raw, _slot: [offered])
    monkeypatch.setattr("pkcs11_check.testcases._xof.mech_simple", _stop)
    if given is not None:
        register_extension(namespace="cli", mechanisms={given: "CKM_SHAKE_128"})
    rs = fixtures.RawSession(raw=DraftToken().raw, sh=1, slot_id=0)
    digest = hashlib.shake_128(b"abc").digest(16)
    if wanted is None:
        with pytest.raises(pytest.skip.Exception, match="CKM_SHAKE_128 not supported"):
            _run(monkeypatch, rs, "SHAKE-128", b"abc", 24, digest)
    else:
        with pytest.raises(_AtTheCallError) as asked:
            _run(monkeypatch, rs, "SHAKE-128", b"abc", 24, digest)
        assert asked.value.args == (wanted,)
