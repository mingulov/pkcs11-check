"""The x509 tests judge every import and every value that a module gives back."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw.recipes import describe_request
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CERTIFICATE_TYPE,
    CKA_LABEL,
    CKA_VALUE,
    CKC_X_509,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY,
    CKR_KEY_HANDLE_INVALID,
    CKR_OK,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import _well_formed
from pkcs11_check.testcases.x509 import (
    conftest,
    test_attribute_parity,
    test_attributes,
    test_core_ops,
    test_lifecycle,
    test_limbo_import,
    test_search,
)
from tests._skip_assert import assert_xfails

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
    monkeypatch.setattr(module, "destroy_quietly", lambda *_args: None, raising=False)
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


def _peer_import(case: dict[str, Any], _request: pytest.FixtureRequest) -> None:
    test_limbo_import.TestLimboCertImport().test_import_peer_cert(case, _session(), None)


def _trusted_import(case: dict[str, Any], _request: pytest.FixtureRequest) -> None:
    case = {**case, "trusted_certs": ["pem"]}
    test_limbo_import.TestLimboCertImport().test_import_trusted_certs(case, _session(), None)


def _search(case: dict[str, Any], _request: pytest.FixtureRequest) -> None:
    test_search.TestCertificateSearchExtended().test_search_by_attributes_extracted(
        case, _session(), None, "3.0"
    )


_IMPORT_TESTS = {
    "attributes": (test_attributes, "import_cert_object", _attributes),
    "parity": (test_attribute_parity, "import_cert_object", _parity),
    "raw import": (test_limbo_import, "import_cert_raw", _raw_import),
    "peer import": (test_limbo_import, "import_cert_raw", _peer_import),
    "trusted import": (test_limbo_import, "import_cert_raw", _trusted_import),
    "search": (test_search, "import_cert_object", _search),
}
#: Refusals of an object: of its template, its value or its size.
_REFUSED = (
    int(CKR_TEMPLATE_INCONSISTENT),
    int(CKR_ATTRIBUTE_VALUE_INVALID),
    int(CKR_FUNCTION_FAILED),
    int(CKR_DATA_LEN_RANGE),
    0x80000001,
)
#: Answers that say nothing about the certificate.
_NOT_ABOUT_IT = (
    int(CKR_DEVICE_MEMORY),
    int(CKR_HOST_MEMORY),
    int(CKR_KEY_HANDLE_INVALID),
)
#: Errors of the module or of the test, whatever the certificate is.
_ERRORS = (
    0x1234,
    int(CKR_SESSION_HANDLE_INVALID),
    int(CKR_DEVICE_ERROR),
    int(CKR_GENERAL_ERROR),
)


def _outcome(run: Callable[[], object]) -> str:
    try:
        run()
    except pytest.xfail.Exception:
        return "xfail"
    except pytest.skip.Exception:
        return "skip"
    except (pytest.fail.Exception, AssertionError):
        return "fail"
    return "pass"


def _import_outcome(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, name: str, rv: int, limbo: str
) -> str:
    module, function, test = _IMPORT_TESTS[name]

    def refuse(*_args: Any, **_kwargs: Any) -> int:
        raise CkrAssertionError("refused", rv, "C_CreateObject")

    _patch(monkeypatch, module, pem_to_der=lambda _pem: DER, **{function: refuse})
    for each in (test_limbo_import, test_search):
        monkeypatch.setattr(each, "skip_unless_cert_storage", lambda _rs: None)
    case = {"id": "case", "peer_certificate": "pem", "expected_result": limbo}
    return _outcome(lambda: test(case, request))


@pytest.mark.parametrize("name", _IMPORT_TESTS)
@pytest.mark.parametrize("rv", _REFUSED)
def test_a_refused_certificate_is_not_stored(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, name: str, rv: int
) -> None:
    """Limbo rejects some certificates; a module may store any of them or none."""
    # The search needs a stored certificate, and nobody says which trusted one is bad.
    good = {"trusted import": "pass", "raw import": "pass"}.get(name, "xfail")
    bad = "xfail" if name == "search" else "pass"
    assert _import_outcome(monkeypatch, request, name, rv, "SUCCESS") == good
    clear_notes()
    assert _import_outcome(monkeypatch, request, name, rv, "FAILURE") == bad
    if bad == "pass":
        assert "case" in get_notes()[-1].description


@pytest.mark.parametrize("name", _IMPORT_TESTS)
@pytest.mark.parametrize("limbo", ["SUCCESS", "FAILURE"])
def test_an_answer_that_is_not_about_the_certificate(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, name: str, limbo: str
) -> None:
    for rv in _NOT_ABOUT_IT:
        assert _import_outcome(monkeypatch, request, name, rv, limbo) == "xfail", hex(rv)
    for rv in _ERRORS:
        assert _import_outcome(monkeypatch, request, name, rv, limbo) == "fail", hex(rv)


@pytest.mark.parametrize("rv", [int(CKR_DEVICE_ERROR), int(CKR_FUNCTION_FAILED)])
def test_the_answer_is_named_and_not_called_a_clean_refusal(rv: int) -> None:
    said = assert_xfails(
        conftest.classify_positive_ckr,
        CkrAssertionError("answer", rv, "C_CreateObject"),
        label="certificate",
        summary="the certificate was not stored",
    )
    summary = str(classification.get_records()[-1].summary)
    assert "clean" not in f"{said} {summary}"
    assert f"{ckr_name(rv)} ({rv:#x})" in summary


@pytest.mark.parametrize(
    ("rv", "verdict"),
    [
        (int(CKR_DEVICE_ERROR), "fail"),
        (int(CKR_GENERAL_ERROR), "fail"),
        # Either can mean that the module has this certificate already, under another label.
        (int(CKR_FUNCTION_FAILED), "xfail"),
        (0x80000001, "xfail"),
    ],
)
def test_an_error_for_a_certificate_that_was_stored_before(
    monkeypatch: pytest.MonkeyPatch, rv: int, verdict: str
) -> None:
    """An expected failure the first time, but not for a certificate that the module has stored.

    Each call of the test makes a new label, so the certificate is the same whatever its label.
    """
    answers = [rv]

    def create(_sh: int, _template: Any, _count: int, handle: Any) -> int:
        handle._obj.value = 9
        return answers[-1]

    raw = SimpleNamespace(C_CreateObject=create, C_DestroyObject=lambda *_args: int(CKR_OK))
    session = SimpleNamespace(raw=raw, sh=0x7E57, slot_id=0)
    monkeypatch.setattr(_well_formed, "session_state", lambda _sh: ("only in this test",))
    _patch(monkeypatch, test_lifecycle, set_attributes=lambda *_args: None)
    monkeypatch.setattr(test_lifecycle, "read_attributes", lambda *_args: {})
    der = conftest._canonical_self_signed_cert_der()

    def run() -> str:
        test = test_lifecycle.TestCertificateLifecycle().test_cert_modifiability
        return _outcome(lambda: test(session, der, "2.40"))

    assert run() == "xfail"
    answers.append(int(CKR_OK))
    run()
    answers.append(rv)
    assert run() == verdict
    contradicts = "accepted the same request" in str(classification.get_records()[-1].summary)
    assert contradicts is (verdict == "fail")


def test_parity_goes_on_after_a_certificate_that_is_too_large(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    compared: list[str] = []

    def create(*_args: Any, extra_attrs: dict[Any, Any], attempts: list[Any], **_kw: Any) -> int:
        attempts.append({"supplied": []})
        if extra_attrs[CKA_LABEL].startswith("large"):
            raise CkrAssertionError("refused", int(CKR_DEVICE_MEMORY), "C_CreateObject")
        compared.append(extra_attrs[CKA_LABEL])
        return 7

    _patch(
        monkeypatch,
        test_attribute_parity,
        pem_to_der=lambda _pem: DER,
        import_cert_object=create,
        verify_attribute_parity=lambda *_a, **_k: {},
    )
    cases = [
        {"id": name, "peer_certificate": "pem", "expected_result": result}
        for name, result in (("large", "FAILURE"), ("large-2", "SUCCESS"), ("small", "SUCCESS"))
    ]
    assert_xfails(
        test_attribute_parity.test_limbo_attribute_parity,
        _session(),
        True,
        cases,
        lambda given, limit: given,
        "3.0",
        request,
        SimpleNamespace(interface="auto"),
        match="large",
    )
    assert compared == ["small"]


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


def test_a_refused_read_does_not_replace_a_mismatch(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    def create(*_args: Any, attempts: list[Any], **_kwargs: Any) -> int:
        attempts.append({"supplied": []})
        return 7

    def compare(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        compared.append(1)
        if len(compared) == 2:
            raise CkrAssertionError("refused 0x1234", 0x1234, "C_GetAttributeValue")
        return {"SUBJECT": (False, b"a", b"b", True)}

    compared: list[int] = []
    _patch(
        monkeypatch,
        test_attribute_parity,
        pem_to_der=lambda _pem: DER,
        import_cert_object=create,
        verify_attribute_parity=compare,
    )
    cases = [
        {"id": name, "peer_certificate": "pem", "expected_result": "SUCCESS"}
        for name in ("first", "second")
    ]
    with pytest.raises(pytest.fail.Exception, match="SUBJECT mismatch") as failure:
        test_attribute_parity.test_limbo_attribute_parity(
            _session(),
            True,
            cases,
            lambda given, limit: given,
            "3.0",
            request,
            SimpleNamespace(interface="auto"),  # type: ignore[arg-type]
        )
    assert "0x1234" in str(failure.value)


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
