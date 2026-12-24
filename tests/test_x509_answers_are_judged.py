"""The x509 tests judge every import and every value that a module gives back."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw.recipes import describe_request
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CERTIFICATE_TYPE,
    CKA_LABEL,
    CKA_VALUE,
    CKC_X_509,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases.x509 import (
    test_attribute_parity,
    test_attributes,
    test_core_ops,
    test_limbo_import,
)

DER = b"certificate"
LONG_ID = "webpki::san::a-testcase-with-a-name-of-more-than-32-bytes"


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    clear_notes()
    yield
    classification.clear()
    clear_notes()


def _session() -> Any:
    return SimpleNamespace(raw=object(), sh=1, slot_id=0)


def _patch(monkeypatch: pytest.MonkeyPatch, module: Any, **functions: Any) -> None:
    monkeypatch.setattr(module, "destroy_quietly", lambda *_args: None)
    for name, function in functions.items():
        monkeypatch.setattr(module, name, function)


def _attributes(case: dict[str, Any], _request: pytest.FixtureRequest) -> None:
    test_attributes.TestCertificateAttributes().test_verify_attributes(
        case, _session(), None, "3.0"
    )


def _parity(case: dict[str, Any], request: pytest.FixtureRequest) -> None:
    test_attribute_parity.test_limbo_attribute_parity(
        _session(),
        True,
        [case],
        lambda cases, limit: cases,
        "3.0",
        request,
        SimpleNamespace(interface="auto"),  # type: ignore[arg-type]
    )


def _raw_import(case: dict[str, Any], _request: pytest.FixtureRequest) -> None:
    test_limbo_import.test_import_limbo_failure_cert_raw(case, _session(), None)


@pytest.mark.parametrize(
    ("module", "function", "test"),
    [
        (test_attributes, "import_cert_object", _attributes),
        (test_attribute_parity, "import_cert_object", _parity),
        (test_limbo_import, "import_cert_raw", _raw_import),
    ],
    ids=["attributes", "parity", "raw import"],
)
@pytest.mark.parametrize(
    ("rv", "judged"),
    [
        (int(CKR_TEMPLATE_INCONSISTENT), True),
        (int(CKR_ATTRIBUTE_VALUE_INVALID), True),
        (int(CKR_FUNCTION_FAILED), True),
        (0x80000001, True),
        (int(CKR_DEVICE_ERROR), False),
        (0x1234, False),
    ],
)
def test_refused_import_of_a_certificate_that_limbo_rejects(
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
    module: Any,
    function: str,
    test: Callable[[dict[str, Any], pytest.FixtureRequest], None],
    rv: int,
    judged: bool,
) -> None:
    def refuse(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError("refused", rv, "C_CreateObject")

    _patch(monkeypatch, module, pem_to_der=lambda _pem: DER, **{function: refuse})
    monkeypatch.setattr(
        test_limbo_import, "skip_unless_cert_storage", lambda _rs: None, raising=False
    )
    case = {"id": "bad", "peer_certificate": "pem", "expected_result": "FAILURE"}

    if judged:
        test(case, request)
        assert "bad" in get_notes()[-1].description
    else:
        with pytest.raises(CkrAssertionError):
            test(case, request)


def test_undefined_import_answer_does_not_replace_a_mismatch(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    def create(*_args: Any, attempts: list[Any], **_kwargs: Any) -> int:
        attempts.append({"supplied": []})
        if len(created) == 1:
            raise CkrAssertionError("refused", 0x1234, "C_CreateObject")
        created.append(1)
        return 7

    created: list[int] = []
    _patch(
        monkeypatch,
        test_attribute_parity,
        pem_to_der=lambda _pem: DER,
        import_cert_object=create,
        verify_attribute_parity=lambda *_a, **_k: {"SUBJECT": (False, b"a", b"b", True)},
    )
    cases = [
        {"id": name, "peer_certificate": "pem", "expected_result": result}
        for name, result in (("good", "SUCCESS"), ("bad", "FAILURE"))
    ]

    with pytest.raises(pytest.fail.Exception, match="0x1234") as failure:
        test_attribute_parity.test_limbo_attribute_parity(
            _session(),
            True,
            cases,
            lambda given, limit: given,
            "3.0",
            request,
            SimpleNamespace(interface="auto"),  # type: ignore[arg-type]
        )
    assert "SUBJECT mismatch" in str(failure.value)


def test_no_certificate_value_is_excused(monkeypatch: pytest.MonkeyPatch) -> None:
    """A fixed value that a module gives for every certificate is a wrong value."""
    values = {CKA_VALUE: b"Hello world!", CKA_CERTIFICATE_TYPE: CKC_X_509}
    for module in (test_attributes, test_core_ops):
        _patch(
            monkeypatch,
            module,
            import_cert_object=lambda *_args, **_kwargs: 7,
            read_attributes=lambda _raw, _sh, _handle, attrs: {a: values[a] for a in attrs},
        )
    monkeypatch.setattr(test_attributes, "pem_to_der", lambda _pem: DER)
    case = {"id": "good", "peer_certificate": "pem", "expected_result": "SUCCESS"}

    with pytest.raises(pytest.fail.Exception):
        test_attributes.TestCertificateAttributes().test_verify_attributes(
            case, _session(), None, "3.0"
        )
    with pytest.raises(pytest.fail.Exception):
        test_core_ops.TestCertificateExtractFields().test_read_value_matches_der(
            _session(), DER, "3.0"
        )


def test_no_certificate_label_is_excused(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(
        monkeypatch,
        test_limbo_import,
        skip_unless_cert_storage=lambda _rs: None,
        pem_to_der=lambda _pem: DER,
        import_cert_raw=lambda *_args, **_kwargs: 7,
        read_attributes=lambda *_args: {CKA_LABEL: "Pkcs11Interop"},
    )
    case = {"id": "good", "peer_certificate": "pem", "expected_result": "SUCCESS"}

    with pytest.raises(pytest.fail.Exception):
        test_limbo_import.TestLimboCertImport().test_import_peer_cert(case, _session(), None)


@pytest.mark.parametrize(
    ("module", "test"),
    [(test_attributes, _attributes), (test_attribute_parity, _parity)],
    ids=["attributes", "parity"],
)
def test_label_of_a_certificate_is_short(
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
    module: Any,
    test: Callable[[dict[str, Any], pytest.FixtureRequest], None],
) -> None:
    """The label is not the subject here, and a module may limit it."""
    labels: list[str] = []

    def refuse(*_args: Any, extra_attrs: dict[Any, Any], **_kwargs: Any) -> int:
        labels.append(extra_attrs[CKA_LABEL])
        raise CkrAssertionError("refused", int(CKR_ATTRIBUTE_VALUE_INVALID), "C_CreateObject")

    _patch(monkeypatch, module, pem_to_der=lambda _pem: DER, import_cert_object=refuse)
    test({"id": LONG_ID, "peer_certificate": "pem", "expected_result": "FAILURE"}, request)

    assert labels and all(0 < len(label.encode()) <= 32 for label in labels)


def test_labels_of_another_length_are_another_request() -> None:
    """A module may refuse a longer label than the one it accepted before."""
    ten, other_ten, longer = (
        describe_request({CKA_LABEL: label}) for label in ("a" * 10, "b" * 10, "a" * 33)
    )
    assert ten == other_ten
    assert ten != longer
