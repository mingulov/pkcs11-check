"""TLS classification shim characterization pins (CF 74x2).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared TLS classification shim helper).
Consumer: the TLS classification shim shared helper (the classification shim shared by
``src/pkcs11_check/testcases/test_ssl3.py`` /
``src/pkcs11_check/testcases/test_tls12.py``) and the suite.

Characterization record (frozen): ``test_ssl3.py:[122:196]`` +
``test_tls12.py:[120:195]``; both IN-PLACE; the only CF pair with
cross-file fp identity. Every pin runs against BOTH copies with identical
stimuli. The ``_record_wrong_attribute`` tail below the span diverges per
file (SSL3 mechanism-specific summary prefix); the tail pins document that
divergence as seam guards.
"""

from __future__ import annotations

from typing import Any

import pytest
from _pytest.outcomes import Failed

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKA_VALUE, CKR_DEVICE_ERROR, CKR_FUNCTION_FAILED
from pkcs11_check.testcases import test_ssl3 as ssl3
from pkcs11_check.testcases import test_tls12 as tls12

_MODULES: dict[str, Any] = {"ssl3": ssl3, "tls12": tls12}


def _missing(module: str) -> Any:
    return getattr(_MODULES[module], "MISSING_ATTRIBUTE")


@pytest.mark.parametrize("module", ["ssl3", "tls12"])
def test_priorities(module: str) -> None:
    """Both shims select identically through the canonical ordering."""
    mod = _MODULES[module]
    meta_fail = C.record_as("self_contradiction", kind="metadata", label="meta-fail")
    crypto_fail = C.record_as("wrong_result", kind="crypto", label="crypto-fail")
    with pytest.raises(mod._ClassificationFailureError) as exc_info:
        mod._raise_strongest([meta_fail, crypto_fail])
    assert getattr(exc_info.value, "_pkcs11_check_classification", None) is crypto_fail
    crypto_xfail = C.record_as("honest_deviation", kind="crypto", label="crypto-xfail")
    with pytest.raises(mod._ClassificationFailureError) as exc_info:
        mod._raise_strongest([crypto_xfail, meta_fail])
    assert getattr(exc_info.value, "_pkcs11_check_classification", None) is meta_fail


@pytest.mark.parametrize("module", ["ssl3", "tls12"])
def test_failure_error(module: str) -> None:
    """Both failure errors stay compatible with Failed and AssertionError callers."""
    error = _MODULES[module]._ClassificationFailureError("boom")
    assert isinstance(error, Failed)
    assert isinstance(error, AssertionError)
    assert str(error) == "boom"


@pytest.mark.parametrize("module", ["ssl3", "tls12"])
@pytest.mark.parametrize("case", ["present", "missing"])
def test_read_attribute(module: str, case: str) -> None:
    """Present attributes read through; missing ones record not_operational."""
    mod = _MODULES[module]
    if case == "present":
        assert (
            mod._read_attribute({int(CKA_VALUE): b"v"}, CKA_VALUE, label="lbl", mechanism="M")
            == b"v"
        )
    else:
        assert mod._read_attribute({}, CKA_VALUE, label="lbl", mechanism="M") is _missing(module)
        record = C.get_records()[-1]
        assert record.reason == "not_operational"
        assert record.kind == "metadata"
        assert record.label == "lbl (producer_mechanism=M)"


@pytest.mark.parametrize("module", ["ssl3", "tls12"])
@pytest.mark.parametrize("case", ["ok", "known", "unknown", "plain"])
def test_read_provider(module: str, case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Provider reads classify typed errors and reraise anything else."""
    mod = _MODULES[module]
    if case == "ok":
        monkeypatch.setattr(mod, "read_attributes", lambda *a: {int(CKA_VALUE): b"v"})
        assert (
            mod._read_provider_attribute(
                object(),
                0,
                0,
                CKA_VALUE,
                label="lbl",
                mechanism="M",
                error_rvs={int(CKR_DEVICE_ERROR)},
            )
            == b"v"
        )
    elif case == "known":

        def _raise_known(*args: Any) -> Any:
            raise CkrAssertionError("refused", int(CKR_DEVICE_ERROR))

        monkeypatch.setattr(mod, "read_attributes", _raise_known)
        assert mod._read_provider_attribute(
            object(),
            0,
            0,
            CKA_VALUE,
            label="lbl",
            mechanism="M",
            error_rvs={int(CKR_DEVICE_ERROR)},
        ) is _missing(module)
        record = C.get_records()[-1]
        assert record.reason == "not_operational"
        assert record.operation == "C_GetAttributeValue"
        assert record.mechanism == "M"
    elif case == "unknown":

        def _raise_unknown(*args: Any) -> Any:
            raise CkrAssertionError("other", int(CKR_FUNCTION_FAILED))

        monkeypatch.setattr(mod, "read_attributes", _raise_unknown)
        with pytest.raises(CkrAssertionError):
            mod._read_provider_attribute(
                object(),
                0,
                0,
                CKA_VALUE,
                label="lbl",
                mechanism="M",
                error_rvs={int(CKR_DEVICE_ERROR)},
            )
    else:

        def _raise_plain(*args: Any) -> Any:
            raise AssertionError("plain harness bug")

        monkeypatch.setattr(mod, "read_attributes", _raise_plain)
        with pytest.raises(AssertionError, match="plain harness bug"):
            mod._read_provider_attribute(
                object(),
                0,
                0,
                CKA_VALUE,
                label="lbl",
                mechanism="M",
                error_rvs={int(CKR_DEVICE_ERROR)},
            )


@pytest.mark.parametrize("module", ["ssl3", "tls12"])
def test_wrong_attribute_head(module: str) -> None:
    """A missing actual stays not_operational on both copies (defensive branch)."""
    mod = _MODULES[module]
    record = mod._record_wrong_attribute(
        label="lbl",
        expected=b"e",
        actual=_missing(module),
        kind="crypto",
        mechanism="M",
        operation="O",
    )
    assert record.reason == "not_operational"
    assert record.kind == "metadata"
    assert record.label == "lbl"
    assert record.operation == "C_GetAttributeValue"
    assert record.mechanism == "M"
    assert record.detail == {"attribute": {"name": "CKA_VALUE", "id": int(CKA_VALUE)}}


@pytest.mark.parametrize("module", ["ssl3", "tls12"])
@pytest.mark.parametrize(
    "expected,mechanism",
    [
        (b"e" * 4, "CKM_OTHER"),
        ("str-expected", "CKM_OTHER"),
        (b"e" * 4, "CKM_SSL3_KEY_AND_MAC_DERIVE"),
    ],
    ids=["bytes", "str", "ssl3-mech"],
)
def test_wrong_attribute_tail(module: str, expected: Any, mechanism: str) -> None:
    """SEAM GUARD (below-span tail): per-file summary prefixes documented."""
    mod = _MODULES[module]
    record = mod._record_wrong_attribute(
        label="lbl",
        expected=expected,
        actual=b"a" * 4,
        kind="crypto",
        mechanism=mechanism,
        operation="O",
    )
    assert record.reason == "wrong_result"
    assert record.kind == "crypto"
    summary = record.summary or ""
    if module == "ssl3" and mechanism == "CKM_SSL3_KEY_AND_MAC_DERIVE":
        assert summary.startswith("SSL3 key material output mismatch")
    elif isinstance(expected, bytes):
        assert summary.startswith("lbl does not match known answer")
    else:
        assert summary.startswith("lbl:")
    assert record.detail["attribute"]["expected"] == repr(expected)
