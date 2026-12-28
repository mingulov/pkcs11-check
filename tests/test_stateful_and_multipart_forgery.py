"""XMSS one-time keys are used once; C_VerifySignatureFinal rejects a forged signature."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_stateful_sigs as tss
from pkcs11_check.testcases import test_verify_signature as tvs


@pytest.fixture(autouse=True)
def _clean() -> None:
    classification.clear()


def _run_xmss(monkeypatch: pytest.MonkeyPatch, name: str, signatures: list[bytes]) -> None:
    made = iter(signatures)
    monkeypatch.setattr(tss, "_try_keygen", lambda *_a: (1, 2))
    monkeypatch.setattr(tss, "_try_sign", lambda *_a: next(made))
    monkeypatch.setattr(tss, "_destroy_pair", lambda *_a: None)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _n: True)
    tss.TestXMSSState().test_xmss_signatures_use_up_the_key(rs, name)


def _signature(index: int, width: int, tail: int) -> bytes:
    length = {4: 2500, 3: 4963}[width]
    return index.to_bytes(width, "big") + bytes([tail]) * (length - width)


# The index is 4 bytes for XMSS and ceil(20 / 8) = 3 bytes for this XMSS^MT set (RFC 8391).
WIDTHS = [("XMSS", 4), ("XMSS^MT", 3)]


@pytest.mark.parametrize("name,width", WIDTHS)
def test_an_advancing_index_passes(monkeypatch: pytest.MonkeyPatch, name: str, width: int) -> None:
    _run_xmss(monkeypatch, name, [_signature(0, width, 1), _signature(1, width, 2)])
    assert not classification.get_records()


@pytest.mark.parametrize("name,width", WIDTHS)
def test_a_reused_index_fails(monkeypatch: pytest.MonkeyPatch, name: str, width: int) -> None:
    with pytest.raises(pytest.fail.Exception, match="index"):
        _run_xmss(monkeypatch, name, [_signature(5, width, 1), _signature(5, width, 2)])
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("wrong_result", "crypto")


def _run_multipart(monkeypatch: pytest.MonkeyPatch, init_rv: int, final_rv: int) -> None:
    monkeypatch.setattr(tvs, "gen_rsa_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(tvs, "sign_single", lambda *_a, **_k: b"\x01" * 256)
    monkeypatch.setattr(tvs, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(tvs, "skip_unless_mechanism", lambda *_a: None)
    monkeypatch.setattr(tvs, "skip_unless_mechanism_flag", lambda *_a: None)
    monkeypatch.setattr(
        tvs.TestVerifySignatureRoundtrip, "_skip_unless_available", staticmethod(lambda *_a: None)
    )
    given: list[bytes] = []

    def init(_sh: int, _mech: Any, _key: int, signature: Any, length: int) -> int:
        given.append(bytes(signature[:length]))
        return init_rv

    raw = SimpleNamespace(
        C_VerifySignatureInit=init,
        C_VerifySignatureUpdate=lambda *_a: int(ck.CKR_OK),
        C_VerifySignatureFinal=lambda *_a: final_rv,
    )
    tvs.TestVerifySignatureRoundtrip().test_verify_signature_multipart_wrong_sig(
        SimpleNamespace(raw=raw, sh=1)
    )
    assert given == [b"\x01" * 255 + b"\x00"]  # one bit of the genuine signature changed


@pytest.mark.parametrize(
    "init_rv,final_rv",
    [(ck.CKR_OK, ck.CKR_SIGNATURE_INVALID), (ck.CKR_SIGNATURE_INVALID, ck.CKR_OK)],
    ids=["final", "init"],
)
def test_a_rejected_forgery_passes(
    monkeypatch: pytest.MonkeyPatch, init_rv: int, final_rv: int
) -> None:
    _run_multipart(monkeypatch, init_rv, final_rv)
    assert not classification.get_records()


def test_an_accepted_multipart_forgery_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run_multipart(monkeypatch, ck.CKR_OK, ck.CKR_OK)
    (record,) = classification.get_records()
    assert record.reason == "accepted_invalid"
