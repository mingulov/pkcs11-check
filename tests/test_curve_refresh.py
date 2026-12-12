"""One scope's absent curve must not decide another scope's findings."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, fixtures
from pkcs11_check.core.loader import P11Module
from pkcs11_check.raw import recipes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKM_ECDH1_DERIVE,
    CKM_ECDSA,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_FUNCTION_FAILED,
    CKR_OK,
)
from pkcs11_check.testcases.wycheproof import test_wycheproof_ecdh as dh
from pkcs11_check.testcases.wycheproof import test_wycheproof_ecdsa as sig


def _module() -> P11Module:
    return P11Module(
        Path("inert"),
        SimpleNamespace(C_Initialize=lambda _: CKR_OK, C_Finalize=lambda _: CKR_OK),
    )


def _set_up(mp: pytest.MonkeyPatch) -> None:
    for source in (dh, sig):
        mp.setattr(source, "_UNSUPPORTED_CURVES", set(), raising=False)
    mp.setattr(sig, "_CURVE_BINDING_DEFECTS", {}, raising=False)
    mp.setattr(fixtures, "_MECHANISM_CACHE", None, raising=False)
    mp.setattr(fixtures, "_MECHANISM_ID_CACHE", None, raising=False)
    mp.setattr(recipes, "get_mechanism_list", lambda *_: [CKM_ECDH1_DERIVE, CKM_ECDSA])
    # Metadata placeholders only; no key, signature or digest is used.
    mp.setattr(dh, "decode_ec_public_point", lambda *_: b"label")
    mp.setattr(dh, "decode_ec_private_scalar", lambda *_: b"label")
    mp.setattr(dh, "ec_params_for_curve", lambda *_: b"label")
    mp.setattr(dh, "ec_key_bits", lambda *_: 0)
    mp.setattr(sig, "encode_named_curve_parameters", lambda *_: b"label")
    mp.setattr(sig, "_raw_ecdsa_signature", lambda *_: b"label")
    mp.setattr(sig, "_is_pkcs11_short_signature_size_vector", lambda *_: False)


def _probe(session: fixtures.RawSession, family: str, curve: str) -> None:
    vec: dict[str, Any] = {"result": "valid", "_curve": curve}
    if family == "ecdh":
        vec.update({"public": "label", "private": "label", "shared": "", "_encoding": "label"})
        dh.test_ecdh(session, object(), "sample", vec)
    else:
        vec.update(
            {
                "msg": "",
                "_group": {"publicKey": {"uncompressed": "01"}},
                "_hash_fn": lambda _: SimpleNamespace(digest=lambda: b"label"),
            }
        )
        sig.test_ecdsa_wycheproof(session, "sample", vec)


def _classify(session: fixtures.RawSession, family: str, curve: str) -> str:
    classification.clear()
    try:
        _probe(session, family, curve)
    except pytest.skip.Exception:
        assert not classification.get_records()
        return "skip"
    except pytest.xfail.Exception:
        (record,) = classification.get_records()
        assert (record.reason, record.outcome) == ("not_operational", "xfail")
        return "xfail"
    finally:
        classification.clear()
    raise AssertionError("a synthetic observation disappeared")


@pytest.mark.parametrize("family", ["ecdh", "ecdsa"])
@pytest.mark.parametrize(
    "change", ["reinitialized", "slot", "module", "session", "curve", "reader"]
)
def test_scoped_curve_decision(monkeypatch: pytest.MonkeyPatch, family: str, change: str) -> None:
    _set_up(monkeypatch)
    calls: list[str] = []

    def admission(*_args: Any, **_kwargs: Any) -> None:
        calls.append("setup")
        rv = (
            CKR_CURVE_NOT_SUPPORTED
            if len(calls) == 1 or change == "session"
            else CKR_FUNCTION_FAILED
        )
        raise CkrAssertionError("synthetic setup status", int(rv))

    monkeypatch.setattr(dh, "provision_ec_private_key", admission)
    monkeypatch.setattr(sig, "import_ec_public_key_negotiated", admission)
    module = _module()
    curve = "secp256r1"
    before = fixtures.RawSession(module.raw, 7, 0)
    assert _classify(before, family, curve) == "skip"
    assert len(calls) == 1
    if change == "reinitialized":
        module.reinitialize()
        assert module.reinit_count == 1
    elif change == "module":
        module = _module()
    elif change == "curve":
        curve = "secp384r1"
    elif change == "reader":
        family = "ecdsa" if family == "ecdh" else "ecdh"
    after = fixtures.RawSession(module.raw, 8, int(change == "slot"))
    outcome = _classify(after, family, curve)
    if change == "session":
        assert (outcome, len(calls)) == ("skip", 1)
    else:
        assert (outcome, len(calls)) == ("xfail", 2), "old curve absence decided a new scope"
