"""Whatever way an object was made, its owner can remove it.

``CKA_DESTROYABLE`` is true unless the client asks for something else, so an object that was
made without it can be destroyed. A module that refuses leaves an object behind with each use.
Every object here belongs to the session and has a label of its own.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pkcs11_check.classification import record_as
from pkcs11_check.compliance import ComplianceLevel, get_notes, note
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_ecdh, mech_string_data
from pkcs11_check.raw.recipes import (
    copy_object,
    create_object,
    derive_key,
    destroy_quietly,
    read_attributes,
    unwrap_key,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, is_undefined_ckr
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DERIVE,
    CKA_DESTROYABLE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKD_NULL,
    CKF_DERIVE,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_AES,
    CKM_AES_ECB_ENCRYPT_DATA,
    CKM_ECDH1_DERIVE,
    CKM_SHA256_KEY_DERIVATION,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_DEVICE_REMOVED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    require_bool_attr,
)
from pkcs11_check.testcases._ec_export import nist_curve
from pkcs11_check.testcases._key_pairs import gen_nist_keypair, gen_rsa_keypair
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases._usable_sizes import gen_aes_key
from pkcs11_check.testcases._wrap_choice import (
    AES_CBC_PAD_WRAP,
    AES_KEY_WRAP,
    AES_KEY_WRAP_KWP,
    wrap_mechanism_or_skip,
)
from pkcs11_check.testcases.mechanism_helpers import gen_generic_secret

pytestmark = pytest.mark.object


def _session_object() -> dict[Any, Any]:
    """What each request asks for. Nothing is said about ``CKA_DESTROYABLE``."""
    return {CKA_TOKEN: False, CKA_LABEL: new_label()}


def _secret_key() -> dict[Any, Any]:
    return {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: CKK_AES, **_session_object()}


@contextmanager
def _helper(rs: Any, *handles: int) -> Iterator[None]:
    """The keys that only help to make the object."""
    try:
        yield
    finally:
        for handle in handles:
            destroy_quietly(rs.raw, rs.sh, handle)


def _note(text: str) -> None:
    """Say once that the test destroyed another object than it usually does."""
    if all(each.description != text for each in get_notes()):
        note(text, ComplianceLevel.STANDARD)


#: The slots whose token refused a data object and then took a key.
_no_data_objects: set[int] = set()


def _created(rs: Any) -> list[int]:
    """A data object, or a key on a token that has no data objects."""
    refusal: CkrAssertionError | None = None
    if rs.slot_id not in _no_data_objects:
        value = {CKA_CLASS: CKO_DATA, CKA_VALUE: b"destroy me"}
        try:
            return [create_object(rs.raw, rs.sh, value | _session_object())]
        except CkrAssertionError as exc:
            if not is_clean_refusal(exc):
                raise
            refusal = exc
    try:
        key = create_object(rs.raw, rs.sh, _secret_key() | {CKA_VALUE: os.urandom(16)})
    except CkrAssertionError as exc:
        if refusal is not None and is_clean_refusal(exc):
            raise refusal from None
        raise
    _no_data_objects.add(rs.slot_id)
    _note("The token made no data object, so a secret key was used instead.")
    return [key]


def _require(rs: Any, name: str) -> None:
    if not rs.has_mechanism(name):
        pytest.skip(f"the token does not offer CKM_{name}")


def _generated(rs: Any) -> list[int]:
    _require(rs, "AES_KEY_GEN")
    return [gen_aes_key(rs.raw, rs.sh, 256, _session_object())]


def _pair(rs: Any) -> list[int]:
    public, private = _session_object(), _session_object()
    if rs.has_mechanism("EC_KEY_PAIR_GEN"):
        try:
            return list(gen_nist_keypair(rs.raw, rs.sh, public, private))
        except CkrAssertionError as exc:
            if not (rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN") and is_clean_refusal(exc)):
                raise
    _require(rs, "RSA_PKCS_KEY_PAIR_GEN")
    pair = gen_rsa_keypair(rs.raw, rs.sh, 2048, public_attrs=public, private_attrs=private)
    _note("The token made no EC key pair, so an RSA key pair was destroyed instead.")
    return list(pair)


def _derived(rs: Any) -> list[int]:
    """With the first mechanism that the token offers; its result is not the question."""

    def offers(*names: str) -> bool:
        derives = rs.has_mechanism_flag(names[0], int(CKF_DERIVE))
        return derives and all(rs.has_mechanism(name) for name in names)

    base = {CKA_DERIVE: True}
    mechanism: PackedMechanism
    if offers("AES_ECB_ENCRYPT_DATA", "AES_KEY_GEN"):
        mechanism = mech_string_data(CKM_AES_ECB_ENCRYPT_DATA, bytes(range(16)))
        keys = [gen_aes_key(rs.raw, rs.sh, 256, base | _session_object())]
    elif offers("SHA256_KEY_DERIVATION", "GENERIC_SECRET_KEY_GEN"):
        mechanism = mech_simple(CKM_SHA256_KEY_DERIVATION)
        keys = [gen_generic_secret(rs, 256, base | _session_object())]
    elif offers("ECDH1_DERIVE", "EC_KEY_PAIR_GEN"):
        keys = [*gen_nist_keypair(rs.raw, rs.sh, _session_object(), base | _session_object())]
        peer = generate_private_key(nist_curve(keys[-1]).host).public_key()
        point = peer.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        mechanism = mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=point)
    else:
        pytest.skip(
            "the token offers none of CKM_AES_ECB_ENCRYPT_DATA, CKM_SHA256_KEY_DERIVATION and "
            "CKM_ECDH1_DERIVE with a key for it"
        )
    with _helper(rs, *keys):
        attrs = {**_secret_key(), CKA_VALUE_LEN: 16}
        number = int(mechanism.ck.mechanism)
        return [derive_key(rs.raw, rs.sh, keys[-1], number, attrs, mech_param=mechanism)]


def _unwrapped(rs: Any) -> list[int]:
    _require(rs, "AES_KEY_GEN")
    way = wrap_mechanism_or_skip(
        rs,
        (AES_KEY_WRAP, AES_KEY_WRAP_KWP, AES_CBC_PAD_WRAP),
        instead_of=AES_KEY_WRAP.name,
        flags=(int(CKF_WRAP), int(CKF_UNWRAP)),
    )
    wraps = {CKA_WRAP: True, CKA_UNWRAP: True}
    key = gen_aes_key(rs.raw, rs.sh, 256, wraps | _session_object())
    with _helper(rs, key):
        source = gen_aes_key(rs.raw, rs.sh, 256, {CKA_EXTRACTABLE: True} | _session_object())
        with _helper(rs, source):
            blob = wrap_key(rs.raw, rs.sh, key, source, way.mechanism, mech_param=way.mech_param())
        return [
            unwrap_key(
                rs.raw,
                rs.sh,
                key,
                blob,
                way.mechanism,
                _secret_key(),
                mech_param=way.mech_param(),
            )
        ]


def _copied(rs: Any) -> list[int]:
    if "C_CopyObject" not in rs.raw.available_function_names():
        pytest.skip("the module has no C_CopyObject")
    (source,) = _generated(rs) if rs.has_mechanism("AES_KEY_GEN") else _created(rs)
    with _helper(rs, source):
        return [copy_object(rs.raw, rs.sh, source, _session_object())]


_ORIGINS: dict[str, Callable[[Any], list[int]]] = {
    "C_CreateObject": _created,
    "C_GenerateKey": _generated,
    "C_GenerateKeyPair": _pair,
    "C_DeriveKey": _derived,
    "C_UnwrapKey": _unwrapped,
    "C_CopyObject": _copied,
}


def _read_destroyable(rs: Any, handle: int, label: str) -> bool | None:
    """The attribute, or None if the module does not tell it, which is recorded."""
    value = attr_or_record(
        read_attributes(rs.raw, rs.sh, handle, [CKA_DESTROYABLE]),
        CKA_DESTROYABLE,
        label=label,
        inherit_mechanism=False,
    )
    if value is MISSING_ATTRIBUTE:
        return None
    return require_bool_attr(value, label)


def _judge_gone(rs: Any, handle: int, what: str) -> None:
    """After CKR_OK of C_DestroyObject the handle must not name an object any more."""
    try:
        read_attributes(rs.raw, rs.sh, handle, [CKA_CLASS])
    except CkrAssertionError:  # audit-ok: gone is right, and another code proves nothing
        return
    record_as(
        "self_contradiction",
        kind="lifecycle",
        label=f"C_DestroyObject for {what}",
        operation="C_DestroyObject",
        inherit_mechanism=False,
        summary=f"C_DestroyObject returned CKR_OK for {what}, but C_GetAttributeValue still "
        "finds the object",
    )


def _judge(destroyable: bool | None, rv: int, origin: str, what: str) -> None:
    answer = f"C_DestroyObject returned {ckr_name(rv)}"
    if destroyable is False:
        record_as(
            "honest_deviation",
            kind="metadata",
            label=f"CKA_DESTROYABLE of {what}",
            operation=origin,
            inherit_mechanism=False,
            expected="CK_TRUE",
            actual="CK_FALSE",
            summary=f"CKA_DESTROYABLE of {what} reads false although the test did not ask for "
            f"it, and the default is true; {answer}",
        )
    # No refusal, so never a right answer.
    broken = rv in (CKR_DEVICE_ERROR, CKR_DEVICE_MEMORY, CKR_DEVICE_REMOVED)
    if rv == CKR_OK or (destroyable is False and not broken and not is_undefined_ckr(rv)):
        return
    reads = "true" if destroyable else "false" if destroyable is False else "nothing"
    contradicts = destroyable and rv != CKR_FUNCTION_NOT_SUPPORTED
    record_as(
        "self_contradiction" if contradicts else "wrong_result" if broken else "not_operational",
        kind="lifecycle",
        label=f"C_DestroyObject for {what}",
        operation="C_DestroyObject",
        inherit_mechanism=False,
        expected=CKR_OK,
        actual=rv,
        summary=f"{answer} for {what}, whose CKA_DESTROYABLE reads {reads}",
    )


@pytest.mark.parametrize("origin", _ORIGINS)
def test_an_object_can_be_destroyed(p11_raw_session: Any, origin: str) -> None:
    """C_DestroyObject removes an object for which nobody asked for anything else."""
    rs = p11_raw_session
    left = _ORIGINS[origin](rs)
    names = ("the public key", "the private key") if len(left) == 2 else ("the object",)
    try:
        for name in names:
            what = f"{name} from {origin}"
            destroyable = _read_destroyable(rs, left[0], f"CKA_DESTROYABLE of {what}")
            handle = left.pop(0)
            rv = int(rs.raw.C_DestroyObject(rs.sh, handle))
            _judge(destroyable, rv, origin, what)
            if rv == CKR_OK:
                _judge_gone(rs, handle, what)
    finally:
        for handle in left:
            destroy_quietly(rs.raw, rs.sh, handle)
