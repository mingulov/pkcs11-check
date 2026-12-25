"""A certificate made with CKA_TOKEN=True has to outlive the session that made it."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_OK,
    CKR_SESSION_COUNT,
    CKR_SESSION_HANDLE_INVALID,
)
from pkcs11_check.testcases.x509 import conftest as x509_conftest
from pkcs11_check.testcases.x509 import test_lifecycle
from tests._scripted_objects import ObjectStore, session

_DER = x509_conftest._canonical_self_signed_cert_der()
_USER_CERTIFICATE = 7


@pytest.fixture(autouse=True)
def _clean_records() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


class _Token(ObjectStore):
    """Session 1 is the one of the test. The faults: ``lost`` keeps no certificate after its
    session, ``refused`` takes no token certificate, ``relabel`` gives it another label,
    ``one_session`` allows no second session."""

    def __init__(self, fault: str = "") -> None:
        super().__init__(fault)
        self.open, self.made_in = {1}, {}
        self.objects[_USER_CERTIFICATE] = {
            int(CKA_VALUE): b"of the user",
            int(CKA_LABEL): b"of the user",
        }

    def C_OpenSession(  # noqa: N802
        self, slot: int, flags: int, app: Any, notify: Any, out: Any
    ) -> int:
        if self.fault == "one_session":
            return int(CKR_SESSION_COUNT)
        out._obj.value = new = max(self.open) + 1
        self.open.add(new)
        return int(CKR_OK)

    def C_CloseSession(self, sh: int) -> int:  # noqa: N802
        if sh not in self.open:
            return int(CKR_SESSION_HANDLE_INVALID)
        self.open.remove(sh)
        for handle in [h for h, owner in self.made_in.items() if owner == sh]:
            if self.fault == "lost" or self.objects[handle][int(CKA_TOKEN)] != b"\1":
                del self.objects[handle]
        return int(CKR_OK)

    def C_CreateObject(self, sh: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        if self.fault == "refused":
            return int(CKR_ATTRIBUTE_VALUE_INVALID)
        rv = super().C_CreateObject(sh, template, count, out)
        self.made_in[out._obj.value] = sh
        if self.fault == "relabel":
            self.objects[out._obj.value][int(CKA_LABEL)] = b"certificate 1"
        return rv


def _run(token: _Token) -> None:
    test = test_lifecycle.TestCertificateLifecycle().test_token_certificate_survives_its_session
    test(session(token), _DER, "2.40")


@pytest.mark.parametrize("fault", ["", "relabel"])
def test_a_certificate_that_stays_passes_and_is_removed(fault: str) -> None:
    token = _Token(fault)
    _run(token)
    assert not C.get_records()
    assert list(token.objects) == [_USER_CERTIFICATE]
    assert token.open == {1}


def test_a_certificate_that_dies_with_its_session_fails() -> None:
    token = _Token("lost")
    with pytest.raises(pytest.fail.Exception, match="CKA_TOKEN=True"):
        _run(token)
    (record,) = C.get_records()
    assert (record.reason, record.kind) == ("self_contradiction", "lifecycle")
    assert list(token.objects) == [_USER_CERTIFICATE]


def test_a_refused_token_certificate_is_an_expected_failure() -> None:
    token = _Token("refused")
    with pytest.raises(pytest.xfail.Exception, match="refused"):
        _run(token)
    assert token.open == {1}


@pytest.mark.parametrize("fault", ["one_session", "write_protected"])
def test_a_token_that_cannot_be_asked_is_skipped(fault: str) -> None:
    with pytest.raises(pytest.skip.Exception):
        _run(_Token(fault))
