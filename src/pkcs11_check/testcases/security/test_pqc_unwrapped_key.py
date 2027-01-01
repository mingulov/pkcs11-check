"""``C_UnwrapKey`` with a broken ML-KEM or ML-DSA private key inside.

PKCS#11 v3.2, section 6.7: the private key is a PrivateKeyInfo, and "the private key can be encoded
with a seed, a value, or both. If only one of the two are supplied, unwrap may fail in some
tokens". RFC 9881 and RFC 9935 have the three forms and fix each length. Another implementation
wraps the keys, so the wrapping is right and only the key inside is broken.

* A seed or a value of a wrong length does not parse: "An error will result".
* A value with wrong content has the right form. FIPS 203, section 7.3, asks for the check of the
  hash in an ML-KEM key "before use", so its use may be refused too. FIPS 204 asks for no check.
* With a seed of another key than the value "the recipient SHOULD perform a seed consistency
  check", so a module may leave it out. But its object must not contradict itself.

`test_pqc_seed_import` and `test_pqc_value_import` do the same with C_CreateObject.
"""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.keywrap import aes_key_wrap_with_padding

from pkcs11_check.classification import classify, set_params
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.der import _der_encode_length
from pkcs11_check.raw.rv import ckr_name, refusal_name
from pkcs11_check.raw.types_std import (
    CKF_UNWRAP,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases._pqc_import_policy import (
    behaviour_of,
    control_works,
    fail_if_parts_disagree,
)
from pkcs11_check.testcases._probes.pqc_import import measure
from pkcs11_check.testcases._wrap_choice import (
    AES_CBC_PAD_WRAP,
    AES_KEY_WRAP_KWP,
    WrapMechanism,
    wrap_mechanism_or_skip,
)
from pkcs11_check.testcases.conftest import classify_negative_rv, skip_refused
from pkcs11_check.testcases.security.test_pqc_seed_import import _KEY_PAIRS

pytestmark = [pytest.mark.security, pytest.mark.pqc]

#: The last numbers of the object identifier, 2.16.840.1.101.3.4 before them.
_OIDS = {"ML-DSA-65": (3, 18), "ML-KEM-768": (4, 2)}
_DEFECTS = ("value-length", "value-content", "seed-length", "seed-of-another-key")
#: The first two are made for this. The others can be about an attribute that the key brings.
_REJECT_RVS = (
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
#: From C_SignInit or C_DecapsulateKey, for a key whose parts have the right form.
_REFUSED_USE_RVS = (CKR_KEY_SIZE_RANGE, CKR_KEY_TYPE_INCONSISTENT, CKR_ARGUMENTS_BAD)
_KEK = bytes(range(32))

_Parts = dict[str, str | None]


def _der(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    return bytes([tag]) + _der_encode_length(len(body)) + body


def private_key_info(param_set: str, seed: bytes | None, value: bytes | None) -> bytes:
    """PKCS #8 with the key as RFC 9881 and RFC 9935 have it: seed [0], value, or both."""
    oid = _der(0x06, bytes.fromhex("608648016503"), bytes([4, *_OIDS[param_set]]))
    if seed is None:
        key = _der(0x04, value or b"")
    elif value is None:
        key = _der(0x80, seed)
    else:
        key = _der(0x30, _der(0x04, seed), _der(0x04, value))
    return _der(0x30, _der(0x02, b"\0"), _der(0x30, oid), _der(0x04, key))


def _seal(way: WrapMechanism, data: bytes) -> bytes:
    if way is AES_KEY_WRAP_KWP:
        return aes_key_wrap_with_padding(_KEK, data)
    padder = padding.PKCS7(128).padder()
    cipher = Cipher(algorithms.AES(_KEK), modes.CBC(way.iv)).encryptor()
    return cipher.update(padder.update(data) + padder.finalize()) + cipher.finalize()


def _with_wrong_content(param_set: str, value: str) -> str:
    """One bit of the hash in an ML-KEM key, or coefficients of s1 that are out of range."""
    changed = bytearray.fromhex(value)
    if param_set.startswith("ML-KEM"):
        changed[-64] ^= 1
    else:
        changed[128:160] = b"\xff" * 32
    return changed.hex()


def _ways(param_set: str, defect: str) -> list[tuple[_Parts, _Parts]]:
    """A right and a broken key, first with the broken part alone and then with both parts."""
    _, a, b = _KEY_PAIRS[param_set]
    both: _Parts = {"seed": a["seed"], "value": a["value"]}
    if defect == "seed-of-another-key":
        return [(both, {**both, "seed": b["seed"]})]
    part, other = ("seed", "value") if defect == "seed-length" else ("value", "seed")
    bad = a[part][:-2]
    if defect == "value-content":
        bad = _with_wrong_content(param_set, a["value"])
    return [
        ({part: a[part], other: None}, {part: bad, other: None}),
        (both, {**both, part: bad}),
    ]


@pytest.mark.needs_function("C_UnwrapKey")
@pytest.mark.parametrize("defect", _DEFECTS)
@pytest.mark.parametrize("param_set", _OIDS)
def test_broken_private_key_in_c_unwrap_key(
    p11_raw_session: Any, param_set: str, defect: str
) -> None:
    rs, family = p11_raw_session, param_set.rsplit("-", 1)[0]
    if not rs.has_mechanism(family.replace("-", "_")):
        pytest.skip(f"CKM_{family.replace('-', '_')} not advertised")
    if param_set not in _KEY_PAIRS:
        pytest.skip("the ACVP vectors with the key pairs are not there")
    way = wrap_mechanism_or_skip(
        rs,
        (AES_KEY_WRAP_KWP, AES_CBC_PAD_WRAP),
        instead_of=AES_KEY_WRAP_KWP.name,
        flags=(int(CKF_UNWRAP),),
    )
    ckp, a, b = _KEY_PAIRS[param_set]
    set_params({"parameter_set": param_set, "probe": defect})

    def wrapped(parts: _Parts) -> _Parts:
        seed, value = (
            None if (part := parts[name]) is None else bytes.fromhex(part)
            for name in ("seed", "value")
        )
        return {**parts, "wrapped": _seal(way, private_key_info(param_set, seed, value)).hex()}

    ways = _ways(param_set, defect)
    extra = {
        "probe": "unwrap",
        "family": family,
        "parameter_set": ckp,
        "a": a,
        "b": b,
        "kek": _KEK.hex(),
        "mechanism": way.mechanism,
        "iv": way.iv.hex(),
        "ways": [(wrapped(right), wrapped(bad)) for right, bad in ways],
    }
    facts = measure(rs.raw, rs.sh, rs.slot_id, extra)
    label = f"C_UnwrapKey({param_set}, {defect})"
    _judge(facts, label, param_set, defect, ways)


def _judge(
    facts: dict[str, Any],
    label: str,
    param_set: str,
    defect: str,
    ways: list[tuple[_Parts, _Parts]],
) -> None:
    family = param_set.rsplit("-", 1)[0]
    mechanism = f"CKM_{family.replace('-', '_')}"
    where: dict[str, Any] = {"label": label, "operation": "C_UnwrapKey", "mechanism": mechanism}
    for fact, function, words in (
        ("kek_rv", "C_CreateObject", "the token takes no AES key with a known value"),
        ("control_rv", "C_UnwrapKey", f"the token unwraps no right {param_set} private key"),
    ):
        if facts.get(fact, CKR_OK) != CKR_OK:
            rv = facts[fact]
            skip_refused(
                rv, f"{words} ({ckr_name(rv)})", label=f"{label}: right key", operation=function
            )
    if not control_works(facts, family, where):
        return
    import_rv = facts.get("import_rv")
    if import_rv is None:
        classify("probe_incomplete", summary=f"{label}: no result for the broken key", **where)
        return
    if import_rv != CKR_OK:
        classify_negative_rv(import_rv, _REJECT_RVS, **where)
        return
    _judge_accepted(facts, family, defect, where, alone=None in ways[facts["way"]][1].values())


def _judge_accepted(
    facts: dict[str, Any], family: str, defect: str, where: dict[str, Any], *, alone: bool
) -> None:
    label, use, behaviour = where["label"], facts.get("use"), behaviour_of(facts)
    accepted: dict[str, Any] = {"expected": _REJECT_RVS, "actual": "CKR_OK", **where}
    if behaviour is None:
        classify("probe_incomplete", summary=f"{label}: no result of the use", **where)
        return
    part = defect.split("-")[0]
    checked = defect != "value-content" or family == "ML-KEM"
    if use is not None and alone and checked:
        classify(
            "accepted_invalid",
            kind="crypto",
            summary=f"{label}: accepted with this {part} as the only key material, and it works",
            **accepted,
        )
    if use == "neither" and defect == "seed-of-another-key":
        classify(
            "wrong_result",
            kind="crypto",
            summary=f"{label}: accepted, and the key matches neither public key",
            **where,
        )
    fail_if_parts_disagree(facts, where)
    may_be_accepted = defect == "seed-of-another-key" and use is not None
    if may_be_accepted:
        note(
            f"{label}: accepted, and the key is that of {use}: the seed and the value are not "
            "compared",
            ComplianceLevel.STANDARD,
            reference="RFC 9881 section 8.2, RFC 9935 section 8",
        )
        return
    if use is None and not defect.endswith("-length"):
        # The form was right, so the check may come before the use.
        function = facts["use_function"]
        classify_negative_rv(
            facts["use_rv"],
            _REFUSED_USE_RVS,
            label=f"{label}: accepted, and {function} refuses the key",
            operation=function,
            mechanism=where["mechanism"],
        )
        return
    classify(
        "honest_deviation",
        kind="metadata",
        summary=f"{label}: accepted a broken {part} ({refusal_name(CKR_WRAPPED_KEY_INVALID)} is "
        f"for that), behaves as {behaviour}",
        **accepted,
    )
