"""What ends the certificate search test before its searches (``x509/test_search``).

The verdicts of the searches themselves are in ``test_search_match``.
"""

from __future__ import annotations

import pytest

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_FUNCTION_NOT_SUPPORTED
from pkcs11_check.testcases.x509 import test_search as ts


class _RawSession:
    raw = object()
    sh = 1
    slot_id = 0


def test_search_does_not_swallow_harness_assertion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Python assertion during certificate import must remain visible."""
    monkeypatch.setattr(ts, "skip_unless_cert_storage", lambda _rs: None)
    monkeypatch.setattr(ts, "pem_to_der", lambda _pem: b"der")
    monkeypatch.setattr(
        ts,
        "import_cert_object",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("harness bug")),
    )

    with pytest.raises(AssertionError, match="harness bug"):
        ts.TestCertificateSearchExtended().test_search_by_attributes_extracted(
            {"id": "tc", "peer_certificate": "pem"},
            _RawSession(),
            object(),
            "v3.0",
        )


def test_supported_storage_then_selected_import_refusal_is_visible(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The common rule judges it: a function that worked for the storage probe exists."""
    monkeypatch.setattr(ts, "skip_unless_cert_storage", lambda _rs: None)
    monkeypatch.setattr(ts, "pem_to_der", lambda _pem: b"der")
    monkeypatch.setattr(
        ts,
        "import_cert_object",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            CkrAssertionError(
                "function unavailable", int(CKR_FUNCTION_NOT_SUPPORTED), "C_CreateObject"
            )
        ),
    )

    with pytest.raises(CkrAssertionError, match="function unavailable"):
        ts.TestCertificateSearchExtended().test_search_by_attributes_extracted(
            {"id": "tc", "peer_certificate": "pem"},
            _RawSession(),
            object(),
            "v3.0",
        )
