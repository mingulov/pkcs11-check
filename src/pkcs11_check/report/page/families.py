"""The family of a mechanism."""

from __future__ import annotations

import re
from collections.abc import Iterable

from pkcs11_check.raw.draft33 import DRAFT_MECHANISMS
from pkcs11_check.report.page.facts import number_of, origin
from pkcs11_check.report.page.text import short

#: The first family that fits counts, so the special ones stand above the general ones.
_FAMILIES = (
    ("Post-quantum", r"ML_KEM|ML_DSA|SLH_DSA|^HSS|XMSS|COMP_|FRODO"),
    ("AES", r"^AES"),
    ("RSA", r"RSA"),
    ("Elliptic curves", r"ECDSA|EDDSA|ECDH|ECMQV|^EC_|XEDDSA|X3DH|X2RATCHET"),
    ("ChaCha20 and Salsa20", r"CHACHA|SALSA|POLY1305"),
    ("Camellia, ARIA and SEED", r"CAMELLIA|^ARIA|^SEED"),
    ("DES and 3DES", r"^C?DES|^CDMF|_DES\d?_"),
    ("DSA and Diffie-Hellman", r"^DSA|^DH_|X9_42|^KEA"),
    ("GOST", r"GOST|KUZNECHIK|MAGMA"),
    ("Key derivation", r"HKDF|KDF|PBK|PBE|PBA|DERIVE|CONCATENATE|EXTRACT|^XOR|TLS|SSL|WTLS|IKE"),
    ("MACs", r"HMAC|CMAC|KMAC|_MAC"),
    ("Digests", r"^SHA|^MD\d|^RIPEMD|^BLAKE|^SHAKE|^FASTHASH"),
)
_OTHERS = {"vendor": "Of the vendor", "unknown": "Unknown numbers", "standard": "Other"}
#: In these the mechanisms have only the title in common.
MIXED = frozenset({"Key derivation", *_OTHERS.values()})


def family_of(name: str) -> str:
    """The family of a mechanism. A number of the draft is in the family of its draft name."""
    number, where = number_of(name), origin(name)
    if where == "draft" and number is not None:
        name = DRAFT_MECHANISMS[number]
    elif where != "standard":
        return _OTHERS[where]
    words = short(name)
    return next((title for title, rule in _FAMILIES if re.search(rule, words)), _OTHERS["standard"])


def by_family(names: Iterable[str]) -> dict[str, list[str]]:
    order = [title for title, _ in _FAMILIES]
    order += [_OTHERS[key] for key in ("standard", "vendor", "unknown")]
    found: dict[str, list[str]] = {title: [] for title in order}
    for name in names:
        found[family_of(name)].append(name)
    return {title: ones for title, ones in found.items() if ones}
