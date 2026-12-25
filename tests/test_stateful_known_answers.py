"""The published stateful signatures: what a faulty module gets, and what a correct unusual one."""

from __future__ import annotations

from collections.abc import Iterator
from ctypes import string_at
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_stateful_sigs as stateful
from pkcs11_check.testcases._hss_verify import hss_signature_is_valid
from pkcs11_check.testcases._stateful_known_answer import VERIFY_FUNCTIONS, require_hss_signature
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases.acvp.acvp_loader import has_acvp_inputs, load_acvp_vectors
from tests._scripted_objects import ObjectStore, session

VALUE = int(ck.CKA_VALUE)
_OF_HSS = [vector for vector in stateful._PUBLISHED if vector["scheme"] == "HSS"]
VECTOR = _OF_HSS[0]


VENDOR = int(ck.CKR_VENDOR_DEFINED) + 5


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


class _Module(ObjectStore):
    """Verifies HSS signatures with the host. ``fault`` changes one answer."""

    key: int = 0
    given = b""
    active = False

    def available_function_names(self) -> set[str]:
        return {name for name in dir(self) if name.startswith("C_")}

    def C_CreateObject(self, session: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        if self.fault == "no import":
            return int(ck.CKR_KEY_TYPE_INCONSISTENT)
        return super().C_CreateObject(session, template, count, out)

    def _start(self, key: int) -> int:
        if self.fault == "no such set":
            return int(ck.CKR_KEY_SIZE_RANGE)
        self.key, self.active = key, True
        return int(ck.CKR_OK)

    def _verdict(self, message: bytes, signature: bytes) -> int:
        self.active = False
        right = hss_signature_is_valid(self.objects[self.key][VALUE], message, signature)
        if self.fault == "accepts all":
            right = True
        if self.fault == "refuses all":
            right = False
        refusal = VENDOR if self.fault == "vendor code" else int(ck.CKR_SIGNATURE_INVALID)
        return int(ck.CKR_OK) if right else refusal

    def C_VerifyInit(self, session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._start(key)

    def C_Verify(  # noqa: N802
        self, session: int, data: Any, size: int, signature: Any, length: int
    ) -> int:
        return self._verdict(string_at(data, size), string_at(signature, length))

    def C_VerifySignatureInit(  # noqa: N802
        self, session: int, mechanism: Any, key: int, signature: Any, length: int
    ) -> int:
        self.given = string_at(signature, length)
        return self._start(key)

    def C_VerifySignature(self, session: int, data: Any, size: int) -> int:  # noqa: N802
        return self._verdict(string_at(data, size), self.given)


def _ask(fault: str, message: str, function: str, module: _Module | None = None) -> None:
    module = module or _Module(fault)
    try:
        stateful.TestPublishedSignatures().test_published_signature(
            session(module), VECTOR, message, function
        )
    finally:
        assert not module.objects


@pytest.mark.parametrize("function", VERIFY_FUNCTIONS)
@pytest.mark.parametrize("message", ["genuine", "changed"])
def test_a_correct_module_passes(message: str, function: str) -> None:
    _ask("", message, function)
    assert not C.get_records()


@pytest.mark.parametrize("function", VERIFY_FUNCTIONS)
@pytest.mark.parametrize(
    ("fault", "message", "reason"),
    [("accepts all", "changed", "accepted_invalid"), ("refuses all", "genuine", "wrong_result")],
)
def test_a_wrong_verdict_fails(fault: str, message: str, reason: str, function: str) -> None:
    with pytest.raises(pytest.fail.Exception):
        _ask(fault, message, function)
    (record,) = C.get_records()
    assert (record.reason, record.kind, record.operation) == (reason, "crypto", function)


@pytest.mark.parametrize("function", VERIFY_FUNCTIONS)
def test_a_vendor_code_for_a_changed_message_is_an_expected_failure(function: str) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _ask("vendor code", "changed", function)


@pytest.mark.parametrize("function", VERIFY_FUNCTIONS)
@pytest.mark.parametrize("message", ["genuine", "changed"])
def test_a_module_without_the_parameter_set_is_not_blamed(message: str, function: str) -> None:
    with pytest.raises(pytest.xfail.Exception, match="CKR_KEY_SIZE_RANGE"):
        _ask("no such set", message, function)


def test_a_module_that_takes_no_hss_key_is_left_to_the_common_rule() -> None:
    with pytest.raises(CkrAssertionError) as caught:
        _ask("no import", "genuine", "C_Verify")
    assert is_clean_refusal(caught.value)


def test_the_start_may_already_refuse_the_signature() -> None:
    """C_VerifySignatureInit gets the signature, so it may refuse a wrong length at once."""

    class Early(_Module):
        def C_VerifySignatureInit(self, *_: Any) -> int:  # noqa: N802
            return int(ck.CKR_SIGNATURE_LEN_RANGE)

    _ask("", "changed", "C_VerifySignature", Early())
    assert not C.get_records()
    with pytest.raises(pytest.fail.Exception):
        _ask("", "genuine", "C_VerifySignature", Early())


@pytest.mark.parametrize("function", ["C_VerifySignatureInit", "C_VerifySignature"])
def test_a_module_without_the_function_is_skipped(function: str) -> None:
    class Old(_Module):
        def available_function_names(self) -> set[str]:
            return super().available_function_names() - {function}

    with pytest.raises(pytest.skip.Exception, match=function):
        _ask("", "genuine", "C_VerifySignature", Old())


def test_the_host_judges_what_c_sign_made() -> None:
    message, signature, key = (
        bytes.fromhex(VECTOR[f"{part}_hex"]) for part in ("message", "signature", "public_key")
    )
    module = _Module()
    module.objects = {1: {VALUE: key}, 2: {}}
    require_hss_signature(session(module), 1, message, signature)
    assert not C.get_records()
    with pytest.raises(pytest.fail.Exception, match="no signature of the message"):
        require_hss_signature(session(module), 1, message, signature[:-1] + b"\0")
    C.clear()
    # Not to give the public key is judged for itself, and says nothing about the signature.
    require_hss_signature(session(module), 2, message, b"unknown")
    assert {record.operation for record in C.get_records()} <= {"C_GetAttributeValue", None}


@pytest.mark.parametrize("vector", _OF_HSS, ids=lambda vector: str(vector["id"]))
def test_the_host_verifies_the_vectors_of_the_standard(vector: dict[str, Any]) -> None:
    message, signature, key = (
        bytes.fromhex(vector[f"{part}_hex"]) for part in ("message", "signature", "public_key")
    )
    assert hss_signature_is_valid(key, message, signature)
    for wrong_key, wrong_message, wrong_signature in (
        (key, message + b"\0", signature),
        (key, message, signature + b"\0"),
        (key, message, signature[:-1]),
        (key, message, signature[:700] + bytes([signature[700] ^ 1]) + signature[701:]),
        (key[:-1] + bytes([key[-1] ^ 1]), message, signature),
        (b"\0\0\0\1" + key[4:], message, signature),
        (key, message, b""),
    ):
        assert not hss_signature_is_valid(wrong_key, wrong_message, wrong_signature)


@pytest.mark.parametrize("algorithm", ["LMS-sigVer-1.0", "LMS-sigVer-SP800-208"])
def test_the_host_agrees_with_every_vector_of_nist(algorithm: str) -> None:
    if not has_acvp_inputs(algorithm):
        pytest.skip("ACVP vectors not cloned")
    for vector in load_acvp_vectors(algorithm):
        key = b"\0\0\0\1" + bytes.fromhex(vector["group"]["publicKey"])
        signature = bytes(4) + bytes.fromhex(vector["input"]["signature"])
        message = bytes.fromhex(vector["input"]["message"])
        genuine = hss_signature_is_valid(key, message, signature)
        assert genuine is vector["expected"]["testPassed"], vector["_vector_id"]


@pytest.mark.parametrize("scheme", ["XMSS", "XMSSMT"])
def test_the_key_of_xmss_is_imported_with_its_parameter_set(scheme: str) -> None:
    """The host cannot verify these, so the fake only tells what it was given."""
    (vector,) = (each for each in stateful._PUBLISHED if each["scheme"] == scheme)
    given: list[Any] = []

    class Telling(_Module):
        def _verdict(self, message: bytes, signature: bytes) -> int:
            given.append((self.objects[self.key], message, signature))
            return int(ck.CKR_OK if message == b"\x25" else ck.CKR_SIGNATURE_INVALID)

    module = Telling()
    for message in ("genuine", "changed"):
        stateful.TestPublishedSignatures().test_published_signature(
            session(module), vector, message, "C_Verify"
        )
    (key, _, signature), _changed = given
    assert key[int(ck.CKA_PARAMETER_SET)] == bytes(ck.CK_ULONG(1))
    assert key[int(ck.CKA_KEY_TYPE)] == bytes(ck.CK_ULONG(getattr(ck, f"CKK_{scheme}")))
    # PKCS #11 v3.2, table "XMSS Public Key Object Attributes", and RFC 8391, section 5.3.
    assert key[VALUE][:4] == b"\0\0\0\1" and len(key[VALUE]) == 4 + 2 * 32
    assert len(signature) == {"XMSS": 2500, "XMSSMT": 4963}[scheme]
