"""An optional attribute of a certificate that was accepted is read back."""

from __future__ import annotations

import datetime
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.x509 import test_core_ops as certs
from tests._scripted_objects import Attributes, ObjectStore, session


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


class _Certificates(ObjectStore):
    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        optional = {
            int(ck.CKA_PUBLIC_KEY_INFO),
            int(ck.CKA_HASH_OF_SUBJECT_PUBLIC_KEY),
            int(ck.CKA_HASH_OF_ISSUER_PUBLIC_KEY),
        }
        given = {name: value for name, value in attributes.items() if name in optional}
        if self.fault == "refuses":
            return int(ck.CKR_ATTRIBUTE_TYPE_INVALID)
        for name, value in given.items():
            if self.fault == "forgets":
                del attributes[name]
            elif self.fault == "empties":
                attributes[name] = b""
            elif self.fault == "changes":
                attributes[name] = value[::-1]
        return super().add(attributes, out, operation)


def _certificate() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "optional")])
    return (
        x509.CertificateBuilder(name, name, key.public_key(), 1000)
        .not_valid_before(datetime.datetime(2020, 1, 1))
        .not_valid_after(datetime.datetime(2040, 1, 1))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )


@pytest.mark.parametrize(
    "name", ["PUBLIC_KEY_INFO", "HASH_OF_SUBJECT_PUBLIC_KEY", "HASH_OF_ISSUER_PUBLIC_KEY"]
)
@pytest.mark.parametrize(
    ("fault", "reason"),
    [
        ("", None),
        ("refuses", "not_operational"),
        ("forgets", "not_operational"),
        ("empties", "wrong_result"),
        ("changes", "wrong_result"),
    ],
)
def test_an_accepted_certificate_attribute_is_read_back(
    name: str, fault: str, reason: str | None
) -> None:
    module = _Certificates(fault)
    test = certs.TestV30CertAttributes().test_v30_cert_attr_accepted
    try:
        test(name, session(module), "3.2", _certificate())
    except pytest.fail.Exception as failed:  # an expected failure is one, too
        assert isinstance(failed, pytest.xfail.Exception) == (reason == "not_operational")
    assert [record.reason for record in C.get_records()] == ([reason] if reason else [])
    assert not module.objects
