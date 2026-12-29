"""Which one of several permitted behaviors a module has, read from its saved profile.

The standard leaves some things open, and modules differ there. Every such answer is in the
report already, as a fact of one observation. Here they are together, in words. None of them is
a verdict. A choice that the profile did not see is not in the result.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from itertools import chain
from typing import Any

from pkcs11_check.core.characterization.observation import OLDER_WRAP_STRUCTURES
from pkcs11_check.raw.rv import ckr_name

_EFFECTS = {
    "signed-as-ed25519": "signs as plain Ed25519",
    "signed-as-ed25519ctx": "signs as Ed25519ctx",
}
_PADDINGS = {
    "rfc5649": "pads as RFC 5649",
    "pkcs7": "pads as PKCS #7",
    "pkcs7-16": "pads as PKCS #7 to blocks of 16 bytes",
}
_POINTS = {"raw": "raw", "der": "DER"}
_KEY_TYPES = {"hkdf": "CKK_HKDF", "aes": "CKK_AES"}
_HASH_BITS = {"sha256": 256}
_REFUSED = "refused with "
_SESSION_OBJECTS = "Session objects"
_NEEDS_READ_WRITE = "only in a read/write session"
_UNLABELLED = "Objects without a label"
_TAKEN = "taken"
# A call that makes objects, and the codes that speak of its template.
_MAKES_OBJECTS = frozenset({"C_CreateObject", "C_GenerateKey", "C_GenerateKeyPair"})
_ABOUT_THE_TEMPLATE = frozenset(
    {
        "CKR_ARGUMENTS_BAD",
        "CKR_ATTRIBUTE_TYPE_INVALID",
        "CKR_ATTRIBUTE_VALUE_INVALID",
        "CKR_TEMPLATE_INCOMPLETE",
        "CKR_TEMPLATE_INCONSISTENT",
    }
)


def _curves_by_name(items: Iterable[Mapping[str, Any]]) -> Iterator[tuple[str, str]]:
    """Whether a module takes the name of an Edwards curve in place of its OID.

    A refusal is a choice only if the module can do the same with the same curve in another form.
    """
    seen: dict[tuple[str, str, bool], set[bool]] = {}
    for item in items:
        operation, parameters = item["operation"], item["parameters"]
        curve, form = (str(parameters.get(key, "")) for key in ("curve", "key_encoding"))
        if operation == "C_GenerateKeyPair":
            action, done = "generate key pairs", item["behavior"] == "returned"
        elif parameters.get("key_usage") != "verify":
            continue
        elif operation == "C_CreateObject":
            action, done = "import public keys", item["behavior"] == "returned"
        elif operation == "C_Verify" and (
            form.startswith("edwards-public-point")
            or (parameters.get("point_encoding") and not form.endswith("-curve-name"))
        ):
            action, done = "import public keys", True  # Whatever the answer on the signature is.
        else:
            continue
        if curve.startswith("Ed"):
            seen.setdefault((curve, action, form.endswith("-curve-name")), set()).add(done)
    for (curve, action, by_name), answers in seen.items():
        if by_name and True in answers:
            verb, _, rest = action.partition(" ")
            yield f"{curve} given by its name", f"{verb}s {rest}"
        if by_name and False in answers and True in seen.get((curve, action, False), ()):
            yield f"{curve} given by its name", f"refuses to {action}"


def _no_session_objects(items: Iterable[Mapping[str, Any]]) -> Iterator[tuple[str, str]]:
    """Calls whose template was refused each time, for a module that made no session object.

    The profile asks for session objects only. A case that has its object records what it did
    with it, and that does not say which call made it.
    """
    seen: dict[str, set[str | None]] = {}
    for item in items:
        if item["operation"] in _MAKES_OBJECTS and item["ckr"] is not None:
            seen.setdefault(item["operation"], set()).add(ckr_name(item["ckr"]))
    for operation, codes in seen.items():
        if codes <= _ABOUT_THE_TEMPLATE:
            yield from ((f"Session objects from {operation}", f"{_REFUSED}{x}") for x in codes)


def _of(item: Mapping[str, Any]) -> Iterator[tuple[str, str]]:
    context, parameters = item["context"], item["parameters"]
    returned = item["behavior"] == "returned"
    if (variant := context.get("cts_variant")) is not None:
        refused = variant == "unknown" and not returned and item["ckr"] is not None
        yield "CKM_AES_CTS", f"{_REFUSED}{ckr_name(item['ckr'])}" if refused else variant
    if (padding := context.get("wrap_padding")) in _PADDINGS:
        yield "CKM_AES_KEY_WRAP_PAD", _PADDINGS[padding]
    if returned and (structure := context.get("wrap_parameters")) is not None:
        older = " as before version 3.2" if structure in OLDER_WRAP_STRUCTURES else ""
        yield f"{item['mechanism']} parameters for wrapping", f"{structure}{older}"
    if (effect := context.get("effect")) in _EFFECTS:
        yield "Ed25519 with a parameter but no context", _EFFECTS[effect]
    encoding = str(parameters.get("key_encoding", ""))
    if returned and str(parameters.get("curve", "")).startswith("Ed"):
        if (point := parameters.get("point_encoding")) in _POINTS:
            yield "Edwards public keys", _POINTS[point]
    if encoding == "mldsa-seed":
        answer = "accepted" if returned else f"{_REFUSED}{ckr_name(item['ckr'])}"
        if returned or item["operation"] == "C_CreateObject":
            yield "ML-DSA private key from its seed alone", answer
    if item["operation"] == "C_GetSessionInfo" and parameters.get("requested_rw") is False:
        if (read_write := context.get("observed_rw")) is not None:
            answer = "read/write" if read_write else "read-only"
            yield "A read-only session is reported as", answer
    elif context.get("profile") == "disposable" and returned:
        needed = context.get("observed_rw") is True
        yield _SESSION_OBJECTS, _NEEDS_READ_WRITE if needed else "also in a read-only session"
        refused = context.get("unlabelled_ckr")
        answer = _TAKEN if refused is None else f"{_REFUSED}{ckr_name(refused)}, taken with a label"
        yield _UNLABELLED, answer


def _hkdf_base_keys(items: Iterable[Mapping[str, Any]]) -> Iterator[tuple[str, str]]:
    """Which base keys HKDF takes besides a generic secret of just the size of the hash.

    The standard has only that one, RFC 5869 takes any. A refusal says something of the key only
    if that one works and the module has got the other.
    """
    answers: dict[str, set[str]] = {}
    works = False
    for item in items:
        parameters = item["parameters"]
        if item["mechanism"] != "CKM_HKDF_DERIVE" or item["operation"] != "C_DeriveKey":
            continue
        returned, size = item["behavior"] == "returned", parameters.get("key_bits")
        hash_size = _HASH_BITS.get(parameters.get("digest_name"))
        if not returned and item["context"].get("returned_stage") != "C_DeriveKey":
            continue
        encoding = parameters.get("key_encoding")
        if encoding in _KEY_TYPES:
            name = f"of type {_KEY_TYPES[encoding]}"
        elif encoding != "generic-secret" or size is None or hash_size is None:
            continue
        elif size == hash_size:
            works = works or returned
            continue
        else:
            name = f"{'shorter' if size < hash_size else 'longer'} than the hash"
        answer = _TAKEN if returned else f"{_REFUSED}{ckr_name(item['ckr'])}"
        answers.setdefault(f"HKDF base keys {name}", set()).add(answer)
    for name, seen in answers.items():
        yield from ((name, answer) for answer in seen if works or answer == _TAKEN)


def module_choices(profile: Mapping[str, Any] | None) -> dict[str, str]:
    """The name of each choice with the answer; several answers are joined with a comma."""
    found: dict[str, set[str]] = {}
    attempts = () if profile is None else profile["attempts"]
    items = [item for attempt in attempts for item in attempt["observations"]]
    for name, answer in chain(
        chain.from_iterable(map(_of, items)), _curves_by_name(items), _hkdf_base_keys(items)
    ):
        found.setdefault(name, set()).add(answer)
    if _SESSION_OBJECTS not in found:
        for name, answer in _no_session_objects(items):
            found.setdefault(name, set()).add(answer)
    if _NEEDS_READ_WRITE in found.get(_SESSION_OBJECTS, ()):
        # Some cases make no object of their own, so they work in every session.
        found[_SESSION_OBJECTS] = {_NEEDS_READ_WRITE}
    if len(found.get(_UNLABELLED, ())) > 1:
        found[_UNLABELLED].discard(_TAKEN)  # The same holds here.
    for answers in found.values():
        if len(answers) > 1:  # An input of one block more fits two variants.
            answers.discard("unknown")
    if variants := {each for each in found.get("CKM_AES_CTS", ()) if not each.startswith(_REFUSED)}:
        found["CKM_AES_CTS"] = variants
    return {name: ", ".join(sorted(answers, key=str.lower)) for name, answers in found.items()}
