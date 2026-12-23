"""Token-selection URI subset of RFC 7512: decoding, refusal and formatting (all synthetic)."""

from __future__ import annotations

from itertools import product

import pytest

from pkcs11_check.core.pkcs11_uri import (
    SLOT_ID_BITS,
    Pkcs11URI,
    URIError,
    format_pkcs11_uri,
    parse_pkcs11_uri,
)

ACCEPTED: tuple[tuple[str, dict[str, str | int]], ...] = (
    ("pkcs11:token=Testing", {"token": "Testing"}),
    ("pkcs11:token=Lab%20A;serial=000731", {"token": "Lab A", "serial": "000731"}),
    ("pkcs11:serial=000731;token=Lab%20A", {"token": "Lab A", "serial": "000731"}),
    ("pkcs11:slot-id=0", {"slot-id": 0}),
    ("pkcs11:slot-id=00042", {"slot-id": 42}),
    ("pkcs11:token=QA;serial=", {"token": "QA", "serial": ""}),
    ("pkcs11:token=A%3BB%3DC%25", {"token": "A;B=C%"}),
    ("pkcs11:token=%253B", {"token": "%3B"}),
    ("pkcs11:token=A+B=C&X", {"token": "A+B=C&X"}),
    ("pkcs11:token=%20QA%2bLab%2F1%3F%23", {"token": " QA+Lab/1?#"}),
    ("pkcs11:token=K%C3%A4ytt%C3%B6", {"token": "K\u00e4ytt\u00f6"}),
    (
        "pkcs11:manufacturer=Acme;model=T1;token=QA",
        {"manufacturer": "Acme", "model": "T1", "token": "QA"},
    ),
    (
        "pkcs11:slot-description=Reader%20A;slot-manufacturer=Acme",
        {"slot-description": "Reader A", "slot-manufacturer": "Acme"},
    ),
    ("pkcs11:token=" + "a" * 32, {"token": "a" * 32}),
    ("pkcs11:serial=0000000000000001", {"serial": "0000000000000001"}),
)

REJECTED: tuple[str, ...] = (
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
    "pkcs11:token=" + "a" * 33,
    "pkcs11:token=" + "%C3%A4" * 17,
    # Further refusals of the same rules.
    "pkcs11:slot-id=%30",
    "pkcs11:slot-id=1;slot-id=1",
    "pkcs11:token=Q%0AA",
    "pkcs11:token=Q%C2%85A",
    "pkcs11:token=K\u00e4",
    "pkcs11:token=QA\n",
    "PKCS12:token=QA",
)


@pytest.mark.parametrize(("raw", "fields"), ACCEPTED)
def test_accepted_uri_decodes_once_and_round_trips(raw: str, fields: dict[str, str | int]) -> None:
    uri = parse_pkcs11_uri(raw)
    assert uri.attributes() == fields
    assert parse_pkcs11_uri(format_pkcs11_uri(uri)) == uri


@pytest.mark.parametrize("raw", REJECTED)
def test_rejected_uri_never_echoes_the_input(raw: str) -> None:
    with pytest.raises(URIError) as err:
        parse_pkcs11_uri(raw)
    text = str(err.value) + repr(err.value)
    assert not raw or raw not in text
    assert "REDACTION_TEST_ONLY" not in text
    assert err.value.__cause__ is None
    assert err.value.__suppress_context__ or err.value.__context__ is None


@pytest.mark.parametrize("bits", [32, 64])
def test_slot_id_has_the_native_unsigned_width(bits: int) -> None:
    maximum = (1 << bits) - 1
    assert parse_pkcs11_uri(f"pkcs11:slot-id=000{maximum}", slot_id_bits=bits).slot_id == maximum
    with pytest.raises(URIError):
        parse_pkcs11_uri(f"pkcs11:slot-id={maximum + 1}", slot_id_bits=bits)
    with pytest.raises(URIError):
        format_pkcs11_uri(Pkcs11URI(slot_id=maximum + 1), slot_id_bits=bits)


def test_default_slot_id_width_is_the_local_ck_ulong() -> None:
    import ctypes

    assert SLOT_ID_BITS == ctypes.sizeof(ctypes.c_ulong) * 8


def test_canonical_form_is_ordered_lowercase_and_escaped() -> None:
    assert (
        format_pkcs11_uri(parse_pkcs11_uri("PKCS11:SLOT-ID=000;serial=000731;TOKEN=A+B=C&X"))
        == "pkcs11:token=A%2BB%3DC%26X;serial=000731;slot-id=0"
    )
    for a, b in product(("A", " ", "\u00e4", "%", ";", "=", "+"), repeat=2):
        value = Pkcs11URI(token=a + b, serial="", slot_id=0)
        assert parse_pkcs11_uri(format_pkcs11_uri(value)) == value


def test_repr_never_carries_selector_values() -> None:
    assert "private serial" not in repr(Pkcs11URI(serial="private serial"))


def test_empty_uri_value_cannot_be_formatted() -> None:
    with pytest.raises(URIError):
        format_pkcs11_uri(Pkcs11URI())
