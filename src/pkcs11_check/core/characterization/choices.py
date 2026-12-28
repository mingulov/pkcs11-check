"""Which one of several permitted behaviors a module has, read from its saved profile.

The standard leaves some things open, and modules differ there. Every such answer is in the
report already, as a fact of one observation. Here they are together, in words. None of them is
a verdict. A choice that the profile did not see is not in the result.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any

from pkcs11_check.raw.rv import ckr_name

_EFFECTS = {
    "signed-as-ed25519": "signs as plain Ed25519",
    "signed-as-ed25519ctx": "signs as Ed25519ctx",
}
_PADDINGS = {"rfc5649": "pads as RFC 5649", "pkcs7": "pads as PKCS #7"}
_POINTS = {"raw": "raw", "der": "DER"}
_SESSION_OBJECTS = "Session objects"
_NEEDS_READ_WRITE = "only in a read/write session"


def _named_curve(item: Mapping[str, Any]) -> Iterator[str]:
    operation, parameters = item["operation"], item["parameters"]
    if operation == "C_GenerateKeyPair":
        made = item["behavior"] == "returned"
        yield "generates key pairs" if made else "refuses to generate key pairs"
    elif operation == "C_CreateObject" and parameters.get("key_usage") == "verify":
        yield "refuses to import public keys"
    elif operation == "C_Verify" and parameters["key_encoding"].startswith("edwards-public-point"):
        yield "imports public keys"  # Whatever the answer about the signature is.


def _of(item: Mapping[str, Any]) -> Iterator[tuple[str, str]]:
    context, parameters = item["context"], item["parameters"]
    returned = item["behavior"] == "returned"
    if (variant := context.get("cts_variant")) is not None:
        yield "CKM_AES_CTS", variant
    if (padding := context.get("wrap_padding")) in _PADDINGS:
        yield "CKM_AES_KEY_WRAP_PAD", _PADDINGS[padding]
    if (effect := context.get("effect")) in _EFFECTS:
        yield "Ed25519 with a parameter but no context", _EFFECTS[effect]
    encoding = str(parameters.get("key_encoding", ""))
    if returned and str(parameters.get("curve", "")).startswith("Ed"):
        if (point := parameters.get("point_encoding")) in _POINTS:
            yield "Edwards public keys", _POINTS[point]
    if encoding.endswith("-curve-name"):
        yield from (("Edwards curve given by its name", text) for text in _named_curve(item))
    if encoding == "mldsa-seed":
        answer = "accepted" if returned else f"refused with {ckr_name(item['ckr'])}"
        if returned or item["operation"] == "C_CreateObject":
            yield "ML-DSA private key from its seed alone", answer
    if item["operation"] == "C_GetSessionInfo" and parameters.get("requested_rw") is False:
        if (read_write := context.get("observed_rw")) is not None:
            answer = "read/write" if read_write else "read-only"
            yield "A read-only session is reported as", answer
    elif context.get("profile") == "disposable" and returned:
        needed = context.get("observed_rw") is True
        yield _SESSION_OBJECTS, _NEEDS_READ_WRITE if needed else "also in a read-only session"


def module_choices(profile: Mapping[str, Any] | None) -> dict[str, str]:
    """The name of each choice with the answer; several answers are joined with a comma."""
    found: dict[str, set[str]] = {}
    for attempt in () if profile is None else profile["attempts"]:
        for item in attempt["observations"]:
            for name, answer in _of(item):
                found.setdefault(name, set()).add(answer)
    if _NEEDS_READ_WRITE in found.get(_SESSION_OBJECTS, ()):
        # Some cases make no object of their own, so they work in every session.
        found[_SESSION_OBJECTS] = {_NEEDS_READ_WRITE}
    for answers in found.values():
        if len(answers) > 1:  # An input of one block more fits two variants.
            answers.discard("unknown")
    return {name: ", ".join(sorted(answers, key=str.lower)) for name, answers in found.items()}
