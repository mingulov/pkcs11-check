"""The successful certificate template, not the requested edition, sets origin."""

from __future__ import annotations

import base64
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_ISSUER,
    CKA_PUBLIC_KEY_INFO,
    CKA_SERIAL_NUMBER,
    CKA_SUBJECT,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
)
from pkcs11_check.testcases.x509 import conftest as certs
from pkcs11_check.testcases.x509 import test_attribute_parity as parity
from pkcs11_check.testcases.x509 import test_core_ops as core


class _Echo:
    """Store the caller's metadata, never parse the certificate."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.attempts: list[dict[int, Any]] = []
        self.refuse: set[int] = set()
        self.overrides: dict[int, bytes] = {}
        self.unavailable: set[int] = set()
        self.destroyed: list[int] = []
        self.notes: list[str] = []
        monkeypatch.setattr(certs, "create_object", self.create)
        monkeypatch.setattr(certs, "read_attributes", self.read)
        monkeypatch.setattr(parity, "destroy_quietly", lambda raw, sh, h: self.destroyed.append(h))
        monkeypatch.setattr(
            "pkcs11_check.compliance.note", lambda text, *a, **kw: self.notes.append(text)
        )

    def create(self, raw: object, sh: int, template: dict[int, Any]) -> int:
        self.attempts.append(template.copy())
        if len(self.attempts) in self.refuse:
            raise CkrAssertionError("first template refused", int(CKR_ATTRIBUTE_VALUE_INVALID))
        return len(self.attempts)

    def read(self, raw: object, sh: int, handle: int, attrs: list[int]) -> dict[int, Any]:
        (key,) = attrs
        if key in self.unavailable:
            raise CkrAssertionError("unavailable", int(CKR_ATTRIBUTE_TYPE_INVALID))
        return {key: self.overrides.get(key, self.attempts[handle - 1].get(key, b""))}


def _run(request: pytest.FixtureRequest, version: str, n: int = 1) -> None:
    pem = base64.b64encode(certs._canonical_self_signed_cert_der()).decode("ascii")
    parity.test_limbo_attribute_parity(
        SimpleNamespace(raw=object(), sh=1),
        True,
        [
            {"id": f"case-{i}", "peer_certificate": pem, "expected_result": "SUCCESS"}
            for i in range(n)
        ],
        lambda cases, limit: cases,
        version,
        request,
        SimpleNamespace(interface="auto"),
    )


def _rows(request: pytest.FixtureRequest) -> list[dict[str, Any]]:
    return [v for k, v in request.node.user_properties if k == "pkcs11_x509_parity"]


@pytest.mark.parametrize(("version", "retry"), [("2.40", False), ("3.0", False), ("3.2", True)])
def test_readback_has_no_extraction_credit(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, version: str, retry: bool
) -> None:
    echo = _Echo(monkeypatch)
    if retry:
        echo.refuse.add(1)
    _run(request, version)
    assert len(echo.attempts) == 1 + retry
    for attempt in echo.attempts:
        assert {CKA_SUBJECT, CKA_ISSUER, CKA_SERIAL_NUMBER} <= attempt.keys()
    explicit = version != "2.40" and not retry
    assert (CKA_PUBLIC_KEY_INFO in echo.attempts[-1]) is explicit
    assert echo.destroyed == [len(echo.attempts)]
    (row,) = _rows(request)
    assert row["requested_interface"] == "auto"
    assert (row["schema"], row["case"], row["negotiated_interface"], row["status"]) == (
        1,
        "case-0",
        version,
        "compared",
    )
    assert len(row["attempts"]) == len(echo.attempts)
    assert row["attempts"][-1]["rv"] == 0
    if retry:
        assert row["attempts"][0]["rv"] == int(CKR_ATTRIBUTE_VALUE_INVALID)
        assert "CKA_PUBLIC_KEY_INFO" in row["attempts"][0]["supplied"]
        assert len(echo.notes) == 1 and "CKR_ATTRIBUTE_VALUE_INVALID" in echo.notes[0]
        assert "rejects v3.0+" not in echo.notes[0]
    for field in ("CKA_SUBJECT", "CKA_ISSUER", "CKA_SERIAL_NUMBER"):
        assert field in row["attempts"][-1]["supplied"]
        assert row["attributes"][field] == {"origin": "supplied", "state": "value", "matched": True}
    assert ("CKA_PUBLIC_KEY_INFO" in row["attempts"][-1]["supplied"]) is explicit
    assert row["attributes"]["CKA_PUBLIC_KEY_INFO"] == {
        "origin": "supplied" if explicit else "omitted",
        "state": "value" if explicit else "empty",
        "matched": True if explicit else None,
    }


@pytest.mark.parametrize("available", [True, False])
def test_readback_when_omitted_is_distinct_from_unavailable(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, available: bool
) -> None:
    echo = _Echo(monkeypatch)
    if available:
        echo.overrides[CKA_PUBLIC_KEY_INFO] = certs._build_cert_template(
            certs._canonical_self_signed_cert_der(), "3.0"
        )[CKA_PUBLIC_KEY_INFO]
    else:
        echo.unavailable.add(CKA_PUBLIC_KEY_INFO)
    _run(request, "2.40")
    (row,) = _rows(request)
    assert row["attributes"]["CKA_PUBLIC_KEY_INFO"] == {
        "origin": "omitted",
        "state": "value" if available else "unavailable",
        "matched": True if available else None,
    }


@pytest.mark.parametrize(("key", "value"), [(CKA_ISSUER, b"wrong"), (CKA_PUBLIC_KEY_INFO, b"")])
def test_supplied_value_mismatch_still_fails(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, key: int, value: bytes
) -> None:
    echo = _Echo(monkeypatch)
    echo.overrides[key] = value
    with pytest.raises(pytest.fail.Exception, match="mismatch") as caught:
        _run(request, "3.2")
    assert not isinstance(caught.value, pytest.xfail.Exception)
    (row,) = _rows(request)
    field = "CKA_ISSUER" if key == CKA_ISSUER else "CKA_PUBLIC_KEY_INFO"
    assert row["attributes"][field] == {
        "origin": "supplied",
        "state": "value" if value else "empty",
        "matched": False,
    }
    assert echo.destroyed == [1]


def test_later_template_refusal_cannot_downgrade_a_mismatch(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    echo = _Echo(monkeypatch)
    echo.overrides[CKA_SUBJECT] = b"wrong"
    echo.refuse.update({2, 3})
    with pytest.raises(pytest.fail.Exception, match="mismatch") as caught:
        _run(request, "3.2", 2)
    assert not isinstance(caught.value, pytest.xfail.Exception)
    assert [r["status"] for r in _rows(request)] == ["compared", "import-refused"]
    assert echo.destroyed == [1]


@pytest.mark.parametrize("version", ["2.40", "3.2"])
@pytest.mark.parametrize(
    "name", ["PUBLIC_KEY_INFO", "HASH_OF_SUBJECT_PUBLIC_KEY", "HASH_OF_ISSUER_PUBLIC_KEY"]
)
def test_rejection_reports_what_was_attempted_not_a_version_claim(
    monkeypatch: pytest.MonkeyPatch, version: str, name: str
) -> None:
    echo = _Echo(monkeypatch)
    echo.refuse.add(1)
    monkeypatch.setattr(core, "create_object", echo.create)
    with pytest.raises(pytest.xfail.Exception) as caught:
        core.TestV30CertAttributes().test_v30_cert_attr_accepted(
            name,
            SimpleNamespace(raw=object(), sh=1),
            version,
            certs._canonical_self_signed_cert_der(),
        )
    message = str(caught.value)
    assert version in message and f"template including CKA_{name}" in message
    assert "v3.0+" not in message and "SHOULD" not in message


def test_unexpected_read_error_does_not_become_a_template_refusal(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    echo = _Echo(monkeypatch)
    error = CkrAssertionError("readback failed", int(CKR_ATTRIBUTE_VALUE_INVALID))

    def reject(*args: Any) -> None:
        raise error

    monkeypatch.setattr(certs, "read_attributes", reject)
    with pytest.raises(CkrAssertionError) as caught:
        _run(request, "3.2")
    assert caught.value is error
    (row,) = _rows(request)
    assert row["status"] == "readback-error" and row["rv"] == error.rv
    assert row["attempts"][0]["rv"] == 0
    assert echo.destroyed == [1]


def test_retry_does_not_prove_that_spki_was_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    echo = _Echo(monkeypatch)
    echo.refuse.add(1)
    der = certs._canonical_self_signed_cert_der()
    spki = certs._build_cert_template(der, "3.0")[CKA_PUBLIC_KEY_INFO]
    attempts: list[certs.CertImportAttempt] = []
    assert (
        certs.import_cert_object(
            object(), 1, der, "3.2", {CKA_PUBLIC_KEY_INFO: spki}, attempts=attempts
        )
        == 2
    )
    assert len(attempts) == 2 and attempts[0]["supplied"] == attempts[1]["supplied"]
    assert "CKA_PUBLIC_KEY_INFO" in attempts[1]["supplied"]
    assert echo.attempts[0] == echo.attempts[1]
    assert "rejected field is unknown" in echo.notes[0]


def test_legacy_refusal_records_no_successful_template(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    echo = _Echo(monkeypatch)
    echo.refuse.add(1)
    with pytest.raises(pytest.xfail.Exception, match="case-0"):
        _run(request, "2.40")
    (row,) = _rows(request)
    assert row["status"] == "import-refused" and row["attributes"] == {}
    assert [a["rv"] for a in row["attempts"]] == [int(CKR_ATTRIBUTE_VALUE_INVALID)]
    assert not echo.destroyed
