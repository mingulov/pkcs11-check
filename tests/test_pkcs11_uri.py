"""Pinned synthetic URI vectors and portable boundaries; no provider imports."""

import struct
from itertools import product

import pytest

from pkcs11_check.core.pkcs11_uri import Pkcs11URI, URIError, format_pkcs11_uri, parse_pkcs11_uri

_ACCEPT = [
    ["pkcs11:token=Testing", {"token": "Testing"}],
    ["pkcs11:token=Lab%20A;serial=000731", {"serial": "000731", "token": "Lab A"}],
    ["pkcs11:serial=000731;token=Lab%20A", {"serial": "000731", "token": "Lab A"}],
    ["pkcs11:slot-id=0", {"slot_id": 0}],
    ["pkcs11:slot-id=00042", {"slot_id": 42}],
    ["pkcs11:token=QA;serial=", {"serial": "", "token": "QA"}],
    ["pkcs11:token=A%3BB%3DC%25", {"token": "A;B=C%"}],
    ["pkcs11:token=%253B", {"token": "%3B"}],
    ["pkcs11:token=A+B=C&X", {"token": "A+B=C&X"}],
    ["pkcs11:token=%20QA%2bLab%2F1%3F%23", {"token": " QA+Lab/1?#"}],
    ["pkcs11:token=K%C3%A4ytt%C3%B6", {"token": "Käyttö"}],
    [
        "pkcs11:manufacturer=Acme;model=T1;token=QA",
        {"manufacturer": "Acme", "model": "T1", "token": "QA"},
    ],
    [
        "pkcs11:slot-description=Reader%20A;slot-manufacturer=Acme",
        {"slot_description": "Reader A", "slot_manufacturer": "Acme"},
    ],
    [
        "pkcs11:token=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        {"token": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    ],
    ["pkcs11:serial=0000000000000001", {"serial": "0000000000000001"}],
]
_REJECT = [
    "",
    "pkcs11:",
    "pkcs11://reader/token=QA",
    "pkcs11:token=Lab A",
    "pkcs11:token=Lab/A",
    "pkcs11:token=QA;",
    "pkcs11:token=QA;;serial=01",
    "pkcs11:token",
    "pkcs11:token=QA;token=QA",
    "pkcs11:token=QA;TOKEN=other",
    "pkcs11:token=QA#extra",
    "pkcs11:token=QA?",
    "pkcs11:token=QA?pin-value=REDACTION_TEST_ONLY",
    "pkcs11:token=QA?pin-source=unsupported",
    "pkcs11:token=QA?module-path=unsupported",
    "pkcs11:token=QA?module-name=unsupported",
    "pkcs11:token=QA;object=key",
    "pkcs11:type=cert",
    "pkcs11:id=%01",
    "pkcs11:token=QA;custom=restricted",
    "pkcs11:token=%",
    "pkcs11:token=%0",
    "pkcs11:token=%GG",
    "pkcs11:token=%00",
    "pkcs11:token=%ff",
    "pkcs11:token=%C0%AF",
    "pkcs11:slot-id=",
    "pkcs11:slot-id=-1",
    "pkcs11:slot-id=+1",
    "pkcs11:slot-id=0x2a",
    "pkcs11:slot-id=18446744073709551616",
    "pkcs11:serial=00000000000000001",
    "pkcs11:token=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "pkcs11:token=%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4%C3%A4",
]


@pytest.mark.parametrize(("raw", "fields"), _ACCEPT)
def test_pinned_uri_vectors(raw, fields):
    uri = parse_pkcs11_uri(raw)
    for name in Pkcs11URI.__dataclass_fields__:
        assert getattr(uri, name) == fields.get(name)
    assert parse_pkcs11_uri(format_pkcs11_uri(uri)) == uri


@pytest.mark.parametrize(
    "raw",
    [
        *_REJECT,
        "pkcs11:slot-id=%30",
        "pkcs11:token=Q%0AA",
        "pkcs11:token=Q%C2%85A",
        "pkcs11:token=Käyttö",
    ],
)
def test_strict_uri_redaction(raw):
    with pytest.raises(URIError) as err:
        parse_pkcs11_uri(raw)
    assert not raw or raw not in str(err.value)
    assert "REDACTION_TEST_ONLY" not in repr(err.value)


@pytest.mark.parametrize("bits", [32, 64])
def test_slot_id_has_native_unsigned_width(bits):
    maximum = (1 << bits) - 1
    assert parse_pkcs11_uri(f"pkcs11:slot-id=000{maximum}", slot_id_bits=bits).slot_id == maximum
    with pytest.raises(URIError):
        parse_pkcs11_uri(f"pkcs11:slot-id={maximum + 1}", slot_id_bits=bits)
    with pytest.raises(URIError):
        format_pkcs11_uri(Pkcs11URI(slot_id=maximum + 1), slot_id_bits=bits)


def test_canonical_unicode_and_literal_plus_sep():
    assert (
        format_pkcs11_uri(parse_pkcs11_uri("PKCS11:SLOT-ID=000;serial=000731;TOKEN=A+B=C&X"))
        == "pkcs11:token=A%2BB%3DC%26X;serial=000731;slot-id=0"
    )
    maximum = (1 << (struct.calcsize("@L") * 8)) - 1
    assert parse_pkcs11_uri(f"pkcs11:slot-id={maximum}").slot_id == maximum
    for a, b in product(("A", " ", "ä", "é", "%", ";", "=", "+"), repeat=2):
        test = Pkcs11URI(token=a + b, serial="", slot_id=0)
        assert parse_pkcs11_uri(format_pkcs11_uri(test)) == test
    assert "private serial" not in repr(Pkcs11URI(serial="private serial"))
