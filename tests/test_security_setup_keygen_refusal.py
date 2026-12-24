"""A module that refuses the key for a weak-parameter test did not "lack a capability".

The mechanism is listed and the request is valid. The common rule judges such a refusal, so
the test must let it out unchanged: no skip that hides it, and no text of its own.
"""

from __future__ import annotations

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._unjudged_refusal import judge
from pkcs11_check.testcases.security import test_parameter_validation as subject

NO_SKIP_OR_XFAIL = True

_TESTS: dict[str, Callable[[Any], None]] = {
    "pss_zero_salt": lambda rs: subject.TestPssSaltLength().test_pss_zero_salt_length(rs, 0),
    "pss_excessive_salt": lambda rs: subject.TestPssSaltLength().test_pss_excessive_salt_length(rs),
    "pss_md5": lambda rs: subject.TestRsaPssMd5Hash().test_rsa_pss_md5_hash(rs),
    "oaep_sha1": lambda rs: subject.TestRsaOaepSha1Mgf().test_rsa_oaep_sha1_mgf(rs),
    "ecdh_point": lambda rs: subject.TestEcPointValidation().test_ecdh_invalid_point(
        rs, "infinity"
    ),
    "montgomery": lambda rs: subject.TestEcPointValidation().test_ecdh_montgomery_low_order_point(
        rs, "X25519", bytes(32), 32
    ),
}


def _refused(rv: int) -> CkrAssertionError:
    exc = CkrAssertionError("key pair refused", rv, "C_GenerateKeyPair")
    exc.called, exc.wanted_ok = "C_GenerateKeyPair", True
    return exc


def _run(monkeypatch: pytest.MonkeyPatch, run: Callable[[Any], None], rv: int) -> BaseException:
    refusal = _refused(rv)

    def refuse(*_a: Any, **_k: Any) -> tuple[int, int]:
        raise refusal

    for name in ("gen_rsa_keypair", "gen_ec_keypair", "gen_keypair"):
        monkeypatch.setattr(subject, name, refuse)
    monkeypatch.setattr(subject, "destroy_quietly", lambda *_a, **_k: None)
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
    try:
        run(rs)
    except (CkrAssertionError, pytest.skip.Exception, pytest.xfail.Exception) as exc:
        assert exc is refusal, f"the test judged the refusal itself: {exc!r}"
        return exc
    raise AssertionError("the refusal was lost")


@pytest.mark.parametrize(
    "rv",
    [
        CKR_ATTRIBUTE_VALUE_INVALID,
        CKR_TEMPLATE_INCONSISTENT,
        CKR_FUNCTION_NOT_SUPPORTED,
        CKR_KEY_SIZE_RANGE,
        CKR_DEVICE_ERROR,
    ],
)
@pytest.mark.parametrize("name", _TESTS)
def test_refused_key_is_an_expected_failure(
    name: str, rv: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    verdict = judge(_run(monkeypatch, _TESTS[name], int(rv)), lambda _mechanism: True)
    assert verdict is not None
    outcome, text = verdict
    # CKR_FUNCTION_NOT_SUPPORTED without a known mechanism says the function is missing.
    assert outcome == ("skip" if rv == CKR_FUNCTION_NOT_SUPPORTED else "xfail")
    assert "C_GenerateKeyPair" in text


@pytest.mark.parametrize("name", _TESTS)
def test_a_full_device_stays_a_failure(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    exc = _run(monkeypatch, _TESTS[name], int(CKR_DEVICE_MEMORY))
    assert judge(exc, lambda _mechanism: True) is None
