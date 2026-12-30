"""Which keys a call uses and makes: where their handles are, and what its templates say of them."""

from __future__ import annotations

import ctypes
import re
import sys
from typing import Any, NamedTuple

from . import draft33, types_std
from .ec import named_curve
from .pack import describe_template
from .types_std import (
    CK_DERIVED_KEY,
    CK_OBJECT_HANDLE,
    CK_SSL3_KEY_MAT_OUT,
    CK_ULONG,
    CK_WTLS_KEY_MAT_OUT,
    CKA_CLASS,
    CKA_EC_PARAMS,
    CKA_KEY_TYPE,
    CKA_MODULUS,
    CKA_MODULUS_BITS,
    CKA_PARAMETER_SET,
    CKA_PRIME,
    CKA_PRIME_BITS,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
)

#: Where the handles of the used keys are among the arguments.
KEY_ARGS: dict[str, tuple[int, ...]] = {
    "C_CopyObject": (1,),
    "C_WrapKey": (2, 3),
    "C_WrapKeyAuthenticated": (2, 3),
    **dict.fromkeys(
        (
            "C_DecapsulateKey",
            "C_DecryptInit",
            "C_DeriveKey",
            "C_EncapsulateKey",
            "C_EncryptInit",
            "C_MessageDecryptInit",
            "C_MessageEncryptInit",
            "C_MessageSignInit",
            "C_MessageVerifyInit",
            "C_SignInit",
            "C_SignRecoverInit",
            "C_UnwrapKey",
            "C_UnwrapKeyAuthenticated",
            "C_VerifyInit",
            "C_VerifyRecoverInit",
            "C_VerifySignatureInit",
            "C_DecryptAtomic",
            "C_EncryptAtomic",
            "C_SignAtomic",
            "C_SignRecoverAtomic",
            "C_VerifyAtomic",
        ),
        (2,),
    ),
}

#: Where the calls that make an object return its handle.
NEW_HANDLE_ARGS: dict[str, tuple[int, ...]] = {
    "C_CopyObject": (4,),
    "C_CreateObject": (3,),
    "C_DecapsulateKey": (7,),
    "C_DeriveKey": (5,),
    "C_EncapsulateKey": (7,),
    "C_GenerateKey": (4,),
    "C_GenerateKeyPair": (6, 7),
    "C_UnwrapKey": (7,),
    "C_UnwrapKeyAuthenticated": (9,),
}

#: Where the templates of the new keys are, in the order of `NEW_HANDLE_ARGS`. The number of their
#: attributes comes next.
_TEMPLATES = {
    "C_CreateObject": (1,),
    "C_DecapsulateKey": (3,),
    "C_DeriveKey": (3,),
    "C_EncapsulateKey": (3,),
    "C_GenerateKey": (2,),
    "C_GenerateKeyPair": (2, 4),
    "C_UnwrapKey": (5,),
    "C_UnwrapKeyAuthenticated": (5,),
}


def handles_in_parameter(mechanism: Any) -> list[int]:
    """The keys that a derivation returned inside its mechanism parameter.

    Only memory that was packed here is read: a test may pass any other address.
    """
    owned = getattr(getattr(mechanism, "_obj", None), "_owned", ())
    made: list[int] = []
    for part in owned:
        if isinstance(part, (CK_SSL3_KEY_MAT_OUT, CK_WTLS_KEY_MAT_OUT)):
            names = [field[0] for field in part._fields_]
            made += [getattr(part, name) for name in names if name.startswith("h")]
        elif isinstance(part, ctypes.Array) and part._type_ is CK_DERIVED_KEY:
            places = {each.phKey for each in part}
            handles = [each for each in owned if isinstance(each, CK_OBJECT_HANDLE)]
            made += [each.value for each in handles if ctypes.addressof(each) in places]
    return [handle for handle in made if handle]


def _made_by_mechanism() -> dict[int, int]:
    """The type of the keys that a mechanism generates: CKM_AES_KEY_GEN makes a CKK_AES."""
    other = {"RSA_PKCS": "RSA", "RSA_X9_31": "RSA", "DH_PKCS": "DH"}
    names = {**vars(draft33), **vars(types_std)}
    mechanisms = {name: int(each) for name, each in names.items() if name.startswith("CKM_")}
    found = {}
    for name, number in mechanisms.items():
        if kind := re.fullmatch(r"CKM_(\w+?)_KEY(?:_PAIR)?_GEN(?:_W_EXTRA_BITS)?", name):
            of = other.get(kind[1], kind[1])
            key_type = names.get(f"CKK_{of}", names.get(f"CKK_{of}_HMAC"))
            if key_type is not None:
                found[number] = int(key_type)
    return found


_KEY_TYPE_OF = _made_by_mechanism()
#: They make domain parameters.
_MAKE_NO_KEY = frozenset(
    int(each)
    for name, each in vars(types_std).items()
    if re.fullmatch(r"CKM_\w+_(PARAMETER|FIPS_G)_GEN", name)
)
_CLASSES = {
    int(CKO_SECRET_KEY): "secret",
    int(CKO_PUBLIC_KEY): "public",
    int(CKO_PRIVATE_KEY): "private",
}
_ITS_CLASS = {"C_GenerateKeyPair": ("public", "private")}


class KindOfKey(NamedTuple):
    """What a call and its template say about a new key. The key itself is not asked."""

    made_by: str = ""
    mechanism: int | None = None
    key_class: str = ""
    key_type: int | None = None
    #: What ``size`` is: ``bytes``, ``bits`` or ``parameter_set``, or "" if there is none.
    unit: str = ""
    size: int = 0
    curve: str = ""


def _number(value: object) -> int | None:
    size = ctypes.sizeof(CK_ULONG)
    is_number = isinstance(value, bytes) and len(value) == size
    return int.from_bytes(value, sys.byteorder) if is_number else None  # type: ignore[arg-type]


def _size(said: dict[int, object]) -> tuple[str, int]:
    """Unit and size, from the first attribute that says it."""
    for attribute, unit in (
        (CKA_PARAMETER_SET, "parameter_set"),
        (CKA_MODULUS_BITS, "bits"),
        (CKA_PRIME_BITS, "bits"),
        (CKA_VALUE_LEN, "bytes"),
    ):
        if (number := _number(said.get(int(attribute)))) is not None:
            return unit, number
    # `describe_template` tells only the length of these.
    for attribute, unit in ((CKA_MODULUS, "bits"), (CKA_PRIME, "bits"), (CKA_VALUE, "bytes")):
        length = said.get(int(attribute))
        if isinstance(length, int):
            return unit, length * 8 if unit == "bits" else length
    return "", 0


def _described(args: tuple[Any, ...], place: int) -> list[Any]:
    return list(describe_template(*args[place : place + 2]) or ())


def new_keys(
    name: str, args: tuple[Any, ...], mechanism: int | None
) -> list[tuple[int, KindOfKey]]:
    """The keys that a call made which worked: their handles, and of which kind they are."""
    places = _TEMPLATES.get(name)
    if places is None or mechanism in _MAKE_NO_KEY:
        return []
    templates: list[dict[int, object]] = [
        {int(what): value for what, value in _described(args, at)} for at in places
    ]
    every: dict[int, object] = {}
    for template in templates:
        every |= template  # a pair has its size in one of the two
    unit, size = _size(every)
    parameters = every.get(int(CKA_EC_PARAMS))
    curve = named_curve(parameters) if isinstance(parameters, bytes) else None
    made = []
    for number, (place, template) in enumerate(zip(NEW_HANDLE_ARGS[name], templates, strict=True)):
        handle = getattr(getattr(args[place], "_obj", None), "value", None)
        key_type = _number(template.get(int(CKA_KEY_TYPE)))
        if key_type is None:
            key_type = _KEY_TYPE_OF.get(mechanism or 0)
        object_class = _number(template.get(int(CKA_CLASS)))
        said = _CLASSES.get(object_class, "") if object_class is not None else ""
        is_key = said or (
            object_class is None and (key_type is not None or name != "C_CreateObject")
        )
        if handle is None or not is_key:
            continue
        # Except for C_CreateObject and C_UnwrapKey, the function says which class it makes.
        itself = "" if "Unwrap" in name or name == "C_CreateObject" else "secret"
        key_class = said or _ITS_CLASS.get(name, (itself,) * 2)[number]
        kind = KindOfKey(name, mechanism, key_class, key_type, unit, size, curve or "")
        made.append((handle, kind))
    if name == "C_DeriveKey" and len(args) > 1:
        kind = KindOfKey(name, mechanism, "secret")
        made += [(handle, kind) for handle in handles_in_parameter(args[1])]
    return made


def used_keys(name: str, args: tuple[Any, ...]) -> list[int]:
    """The handles of the keys that a call uses."""
    found = [args[place] for place in KEY_ARGS.get(name, ()) if place < len(args)]
    numbers = [getattr(each, "value", each) for each in found]
    return [each for each in numbers if isinstance(each, int)]
