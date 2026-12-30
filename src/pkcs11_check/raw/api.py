"""Generated metadata-driven raw PKCS#11 API."""

from __future__ import annotations

import ctypes
import json
import os
import sys
from collections import Counter, defaultdict, deque
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import byref, c_void_p, cast
from pathlib import Path
from typing import Any

from pkcs11_check.core import process_log
from pkcs11_check.core._jsonl_append import JsonlAppender
from pkcs11_check.core.call_counters import current_bucket, record_call, record_return
from pkcs11_check.core.counters_schema import MAX_MECH_ID
from pkcs11_check.core.crash_codes import ctypes_access_violation_code

from . import known_state, metadata_std, operations, red_zones, types_std, without_login
from ._platform import close_library, is_library_loaded
from ._platform import windows_dll_directory as _windows_dll_directory
from .pack import has_data, may_name_an_object
from .rv import (
    ABOUT_OBJECTS,
    Asked,
    ObjectCall,
    ckr_name,
    last_call,
    note_accepted,
    note_call_of_test,
    note_worked,
    note_works,
    refused_mechanisms,
    unsupported_functions,
)
from .types_std import *  # noqa: F401,F403,F405
from .types_std import _CKStructure  # underscore name: not re-exported by ``*``

_PTR_SIZE = ctypes.sizeof(c_void_p)
_SUPPORTED_INTERFACES = ("auto", "2.40", "3.0", "3.1", "3.2")

# Reverse lookups: int -> named constant
_CKR_BY_VALUE: dict[int, CKR] = {}
_CKM_BY_VALUE: dict[int, CKM] = {}
_CK_PREFIX_LOOKUPS: dict[str, dict[int, Any]] = {}  # prefix -> {value -> constant}


def _build_constant_lookups() -> None:
    """Populate reverse lookup tables from all named constants in types_std."""
    import importlib

    mod = importlib.import_module("pkcs11_check.raw.types_std")
    for attr_name in dir(mod):
        obj = getattr(mod, attr_name)
        if not isinstance(obj, int) or not hasattr(obj, "_name"):
            continue
        val = int(obj)
        if attr_name.startswith("CKR_"):
            _CKR_BY_VALUE[val] = obj  # type: ignore[assignment]
        elif attr_name.startswith("CKM_"):
            _CKM_BY_VALUE[val] = obj  # type: ignore[assignment]
        if hasattr(obj, "_name") and obj._name:
            prefix = attr_name.split("_", 1)[0] + "_"
            lookup = _CK_PREFIX_LOOKUPS.setdefault(prefix, {})
            lookup[val] = obj


_build_constant_lookups()


def _to_ckr(rv: int) -> CKR:
    """Convert a raw return value to a named CKR constant."""
    known = _CKR_BY_VALUE.get(rv)
    if known is not None:
        return known
    return CKR(rv)


def ckm_name(mechanism_id: int) -> str:
    """Return the CKM_* name for a mechanism ID, or hex if unknown."""
    obj = _CKM_BY_VALUE.get(mechanism_id)
    if obj is not None:
        return str(obj)
    return f"0x{mechanism_id:08x}"


def constant_name(value: int, prefix: str = "") -> str:
    """Return the name of a CK_CONSTANT by value, optionally filtering by prefix.

    With a ``prefix`` only that family is consulted; an unknown value renders as
    hex - it is NOT mis-decoded as a CKM_* mechanism whose value happens to match.
    """
    if prefix:
        obj = _CK_PREFIX_LOOKUPS.get(prefix, {}).get(value)
        return str(obj) if obj is not None else f"0x{value:08x}"
    obj = _CKM_BY_VALUE.get(value)
    return str(obj) if obj is not None else f"0x{value:08x}"


#: The flags of C_GetMechanismInfo. Other CKF_* families have the same numbers.
_MECHANISM_FLAG_NAMES: dict[int, str] = {
    0x00000001: "CKF_HW",
    0x00000002: "CKF_MESSAGE_ENCRYPT",
    0x00000004: "CKF_MESSAGE_DECRYPT",
    0x00000008: "CKF_MESSAGE_SIGN",
    0x00000010: "CKF_MESSAGE_VERIFY",
    0x00000020: "CKF_MULTI_MESSAGE",
    0x00000040: "CKF_FIND_OBJECTS",
    0x00000100: "CKF_ENCRYPT",
    0x00000200: "CKF_DECRYPT",
    0x00000400: "CKF_DIGEST",
    0x00000800: "CKF_SIGN",
    0x00001000: "CKF_SIGN_RECOVER",
    0x00002000: "CKF_VERIFY",
    0x00004000: "CKF_VERIFY_RECOVER",
    0x00008000: "CKF_GENERATE",
    0x00010000: "CKF_GENERATE_KEY_PAIR",
    0x00020000: "CKF_WRAP",
    0x00040000: "CKF_UNWRAP",
    0x00080000: "CKF_DERIVE",
    0x10000000: "CKF_ENCAPSULATE",
    0x20000000: "CKF_DECAPSULATE",
    0x80000000: "CKF_EXTENSION",
}


def mechanism_flag_name(flag: int) -> str:
    """Return the CKF_* name of one flag of C_GetMechanismInfo, or hex if unknown."""
    return _MECHANISM_FLAG_NAMES.get(int(flag), f"0x{int(flag):08x}")


_SUB_PARAM_PREFIXES: dict[str, str] = {"mgf": "CKG_", "kdf": "CKD_", "kdfMechanism": "CKD_"}


# Sub-params whose value is itself a mechanism (CKM_*); everything not listed
# here and not in _SUB_PARAM_PREFIXES is an integer (length/bit-count/flag).
_SUB_PARAM_MECHANISMS: frozenset[str] = frozenset(
    {"hashAlg", "prfHashMechanism", "prfMechanism", "DigestMechanism", "aeadMechanism", "prfType"}
    | {"digest", "signing", "underlying"}
)


_PBKD2_PRF_NAMES: dict[int, str] = {
    int(number): name
    for name, number in vars(types_std).items()
    if name.startswith("CKP_PKCS5_PBKD2_")
}


def sub_param_name(param_name: str, value: int) -> str:
    """Return the display form for a sub-mechanism parameter value.

    ``mgf``/``kdf`` decode to their CKG_/CKD_ constant; ``hashAlg`` and the like are
    mechanisms (CKM_*). ``prf`` is the field of CK_PKCS5_PBKD2_PARAMS2, a CKP_PKCS5_PBKD2_*
    number: other CKP_* families have the same numbers, and so have mechanisms.
    Every other parameter is an integer (length, bit count,
    flag) shown as its decimal value - NOT looked up as a constant, which would
    mis-decode integers that collide with CK constant values (e.g. ``macLen=16``
    decoding to ``CKM_DSA_KEY_PAIR_GEN``).
    """
    if param_name == "prf":
        return _PBKD2_PRF_NAMES.get(value, f"0x{value:08x}")
    prefix = _SUB_PARAM_PREFIXES.get(param_name)
    if prefix:
        return constant_name(value, prefix)
    if param_name in _SUB_PARAM_MECHANISMS:
        return ckm_name(value)
    return str(value)


class _CK_FUNCTION_LIST_HEAD(_CKStructure):  # noqa: N801 - mirrors a PKCS#11 C type name
    """Mirror of the CK_FUNCTION_LIST header to derive the version-field footprint.

    On Linux (natural alignment) CK_VERSION's 2 bytes pad up to the pointer boundary,
    so the first function pointer sits at ``_PTR_SIZE``; under the packed Windows ABI it
    sits at ``sizeof(CK_VERSION)``. The computed offset is correct on both platforms,
    unlike the former hardcoded ``_PTR_SIZE`` (which raised an access violation on the
    packed ABI - see docs spec 2026-06-29-windows-abi-support-design).
    """

    _fields_ = [("version", CK_VERSION), ("firstFunc", c_void_p)]


_VERSION_SIZE = _CK_FUNCTION_LIST_HEAD.firstFunc.offset
_V30_START = metadata_std.FUNCTION_INDICES["C_GetInterfaceList"]
_V32_START = metadata_std.FUNCTION_INDICES["C_EncapsulateKey"]


def function_list_header_size() -> int:
    """Byte offset of the first ``C_*`` pointer in a CK_FUNCTION_LIST for the current ABI.

    Derived from the packing-aware struct offset (``sizeof(CK_VERSION)`` padded to the
    pointer boundary on natural-aligned ABIs, ``sizeof(CK_VERSION)`` under ``_pack_=1`` on
    Windows) so callers that walk the table by hand never hardcode ``sizeof(c_void_p)``.
    """
    return _VERSION_SIZE


def _resolve_ctype(name: str) -> Any:
    return globals()[name]


def _build_function_type(name: str) -> Any:
    argtypes = [_resolve_ctype(arg_name) for arg_name in metadata_std.FUNCTION_SIGNATURES[name]]
    return ctypes.CFUNCTYPE(CK_RV, *argtypes)


_FUNCTION_TYPES = {name: _build_function_type(name) for name in metadata_std.FUNCTION_SIGNATURES}
_STANDARD_FUNCTION_NAMES = tuple(
    name
    for name, index in sorted(metadata_std.FUNCTION_INDICES.items(), key=lambda item: item[1])
    if index < _V30_START
)
_V30_FUNCTION_NAMES = tuple(
    name
    for name, index in sorted(metadata_std.FUNCTION_INDICES.items(), key=lambda item: item[1])
    if _V30_START <= index < _V32_START
)
_V32_FUNCTION_NAMES = tuple(
    name
    for name, index in sorted(metadata_std.FUNCTION_INDICES.items(), key=lambda item: item[1])
    if index >= _V32_START
)
OPTIONAL_XOF_EXPORTS = (
    "C_DigestXofInit",
    "C_DigestXof",
    "C_DigestXofUpdate",
    "C_DigestXofExtract",
    "C_DigestXofFinal",
    "C_DigestXofKeyValue",
)
#: They start an operation and carry it out in one call (draft of PKCS#11 3.3).
OPTIONAL_ATOMIC_EXPORTS = (
    "C_FindObjectsAtomic",
    "C_EncryptAtomic",
    "C_DecryptAtomic",
    "C_SignAtomic",
    "C_SignRecoverAtomic",
    "C_VerifyAtomic",
    "C_DigestAtomic",
)


#: Where the handles of the used keys are among the arguments.
_KEY_ARGS: dict[str, tuple[int, ...]] = {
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


#: What a call answers that does not know one of its keys.
_UNKNOWN_HANDLE = frozenset(
    {
        int(CKR_KEY_HANDLE_INVALID),
        int(CKR_OBJECT_HANDLE_INVALID),
        int(CKR_UNWRAPPING_KEY_HANDLE_INVALID),
        int(CKR_WRAPPING_KEY_HANDLE_INVALID),
    }
)


#: Where the calls that make an object return its handle.
_NEW_HANDLE_ARGS: dict[str, tuple[int, ...]] = {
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


#: Where the calls that can be asked for a length only get their output buffer.
_OUTPUT_ARGS = {
    "C_DecryptAtomic": 7,
    "C_EncapsulateKey": 5,
    "C_EncryptAtomic": 7,
    "C_SignAtomic": 5,
    "C_SignRecoverAtomic": 5,
    "C_WrapKey": 4,
    "C_WrapKeyAuthenticated": 6,
}


def _follow(name: str, args: tuple[Any, ...]) -> None:
    """After a success: note what the call changed about keys and sessions."""
    if name in _NEW_HANDLE_ARGS:
        for i in _NEW_HANDLE_ARGS[name]:
            if i < len(args) and (made := getattr(args[i], "_obj", None)) is not None:
                known_state.new_handle(_handle(args[0]), _handle(made))
        if name == "C_DeriveKey" and len(args) > 1:
            for handle in _handles_in_parameter(args[1]):
                known_state.new_handle(_handle(args[0]), handle)
    elif name == "C_DestroyObject":
        known_state.handle_gone(_handle(args[1]))
    elif name == "C_SetAttributeValue":
        known_state.forget_key(_handle(args[1]))
    elif name == "C_CloseSession":
        known_state.session_closed(_handle(args[0]))
    elif name == "C_CloseAllSessions":
        known_state.all_sessions_closed(_handle(args[0]))
    elif name == "C_Finalize":
        known_state.all_sessions_closed(None)
    elif name == "C_OpenSession":
        made = _handle(getattr(args[4], "_obj", None))
        writable = bool(_handle(args[1]) & int(CKF_RW_SESSION))
        known_state.session_opened(made, _handle(args[0]), writable)
    elif name in ("C_Login", "C_LoginUser"):
        known_state.logged_in(_handle(args[0]), _handle(args[1]))
    elif name == "C_Logout":
        known_state.logged_in(_handle(args[0]), None)


def _handles_in_parameter(mechanism: Any) -> list[int]:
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


def _asks_for_a_length(name: str, args: tuple[Any, ...]) -> bool:
    """Whether the call only asks how long its output is: an answer proves no more."""
    place = _OUTPUT_ARGS.get(name)
    return place is not None and place < len(args) and not args[place]


def _must_have_the_keys(name: str, args: tuple[Any, ...]) -> bool:
    """Whether every key of the call was made here and has to exist still."""
    places = _KEY_ARGS.get(name, ())
    if not places or places[-1] >= len(args):
        return False
    if name in _MECHANISM_ARG_FUNCS and may_name_an_object(getattr(args[1], "_obj", None)):
        return False
    session = _handle(args[0])
    return all(known_state.must_be_there(session, _handle(args[each])) for each in places)


def _handle(value: Any) -> int:
    """The number of an object handle argument, or -1 if it is none."""
    value = getattr(value, "value", value)
    return value if isinstance(value, int) else -1


def _about(name: str, args: tuple[Any, ...]) -> ObjectCall | None:
    """What a call about an object asks for, or None if that is not known here.

    The recipes describe a new object and a copy: only they know its template by value.
    """
    session = _handle(args[0])
    state = known_state.session_state(session)
    if name == "C_FindObjectsInit":
        types = _attribute_types(args[1], args[2])
        its_class = _class_in(args[1])
        if types is None or (its_class is None and int(CKA_CLASS) in types):
            return None
        return ObjectCall(
            name,
            object_class=its_class,
            session=state,
            attributes=known_state.unusual(types),
        )
    if name not in ("C_DestroyObject", "C_SetAttributeValue"):
        return None
    facts = known_state.facts_of(session, _handle(args[1]))
    types = () if name == "C_DestroyObject" else _attribute_types(args[2], args[3])
    if facts is None or types is None:
        return None
    return ObjectCall(name, None, *facts, session=state, attributes=types)


def _attribute_types(template: Any, count: Any) -> tuple[int, ...] | None:
    """The attribute types in a template, or None if it is not an array of that length.

    Only memory that Python owns is read: a test may pass any address.
    """
    count = _handle(count)
    if template is None and count == 0:
        return ()
    if not isinstance(template, ctypes.Array) or template._type_ is not CK_ATTRIBUTE:
        return None
    return tuple(sorted(int(each.type) for each in template)) if count == len(template) else None


def _class_in(template: Any) -> int | None:
    """The CKA_CLASS in a template that `pack` made."""
    for each in getattr(template, "_parts", ()):
        if each.attribute.type == CKA_CLASS and isinstance(each.storage, CK_ULONG):
            return int(each.storage.value)
    return None


def _asked(name: str, args: tuple[Any, ...], mechanism: int | None) -> Asked:
    """What this call asks for, from arguments that are safe to read."""
    if name in ABOUT_OBJECTS and name != "C_CreateObject":
        return Asked(name, mechanism, about=_about(name, args))
    if name not in _KEY_ARGS and name not in _MECHANISM_ARG_FUNCS and name != "C_CreateObject":
        return Asked(name, mechanism)
    handles = [_handle(args[i]) if i < len(args) else -1 for i in _KEY_ARGS.get(name, ())]
    keys = tuple(known_state.key_for(name, handle, place) for place, handle in enumerate(handles))
    state = known_state.session_state(_handle(args[0])) if args else None
    whole_keys = tuple(known_state.whole_key(handle) for handle in handles)
    whole: tuple[object, ...] = (whole_keys, state)
    if state is None or None in whole_keys or _asks_for_a_length(name, args):
        whole = ()
    params: tuple[object, ...] = ()
    data = False
    if mechanism is not None and len(args) > 1:
        used = getattr(args[1], "_obj", None)
        sub = getattr(used, "_rv_trace_sub", None) or {}
        numbers = getattr(used, "_numbers", None)
        data = not hasattr(used, "_owned") or has_data(used)
        params = (getattr(used, "ulParameterLen", None), numbers, *sorted(sub.items()))
    # The list of a key is about the mechanisms it is used with, not about being wrapped.
    forbidden = known_state.forbids(handles[0], mechanism) if handles else False
    return Asked(name, mechanism, keys, params, whole, forbidden, data)


def _maker_of_the_key(name: str, args: tuple[Any, ...]) -> str | None:
    """The function that made the first key that this call uses, if that is known."""
    places = _KEY_ARGS.get(name, ())
    if not places or places[0] >= len(args):
        return None
    return known_state.made_by(_handle(args[places[0]]))


_MECHANISM_ARG_FUNCS = frozenset(
    {
        "C_EncryptInit",
        "C_DecryptInit",
        "C_DigestInit",
        "C_DigestXofInit",
        "C_SignInit",
        "C_VerifyInit",
        "C_VerifySignatureInit",
        "C_SignRecoverInit",
        "C_VerifyRecoverInit",
        "C_GenerateKey",
        "C_GenerateKeyPair",
        "C_WrapKey",
        "C_UnwrapKey",
        "C_DeriveKey",
        "C_MessageEncryptInit",
        "C_MessageDecryptInit",
        "C_MessageSignInit",
        "C_MessageVerifyInit",
        # v3.2 functions that take CK_MECHANISM_PTR
        "C_EncapsulateKey",
        "C_DecapsulateKey",
        "C_WrapKeyAuthenticated",
        "C_UnwrapKeyAuthenticated",
        # functions of the 3.3 draft
        "C_EncryptAtomic",
        "C_DecryptAtomic",
        "C_SignAtomic",
        "C_SignRecoverAtomic",
        "C_VerifyAtomic",
        "C_DigestAtomic",
    }
)

# Function -> position of its CK_ULONG_PTR output byte length. Listed by name: the same
# type also carries list counts, object sizes and identifiers, and several functions put
# a handle or flags after the length. A meta-test holds the table to the signatures.
_OUTPUT_LEN_POINTER_ARG = {
    "C_GetOperationState": 2,
    "C_Encrypt": 4,
    "C_EncryptUpdate": 4,
    "C_EncryptFinal": 2,
    "C_Decrypt": 4,
    "C_DecryptUpdate": 4,
    "C_DecryptFinal": 2,
    "C_Digest": 4,
    "C_DigestFinal": 2,
    "C_Sign": 4,
    "C_SignFinal": 2,
    "C_SignRecover": 4,
    "C_VerifyRecover": 4,
    "C_DigestEncryptUpdate": 4,
    "C_DecryptDigestUpdate": 4,
    "C_SignEncryptUpdate": 4,
    "C_DecryptVerifyUpdate": 4,
    "C_WrapKey": 5,
    "C_EncryptMessage": 8,
    "C_EncryptMessageNext": 6,
    "C_DecryptMessage": 8,
    "C_DecryptMessageNext": 6,
    "C_SignMessage": 6,
    "C_SignMessageNext": 6,
    "C_EncapsulateKey": 6,
    "C_WrapKeyAuthenticated": 7,
    "C_EncryptAtomic": 8,
    "C_DecryptAtomic": 8,
    "C_SignAtomic": 6,
    "C_SignRecoverAtomic": 6,
    "C_DigestAtomic": 5,
}
# These take the output length by value.
_OUTPUT_LEN_VALUE_ARG = {
    "C_DigestXof": 4,
    "C_DigestXofExtract": 2,
    "C_DigestXofFinal": 2,
}

# Single-shot input-data functions: the input byte-length is a by-value CK_ULONG
# at this positional index (ulDataLen).  Length only, never the bytes.
_INPUT_LEN_ARG = {
    "C_Encrypt": 2,
    "C_Decrypt": 2,
    "C_Sign": 2,
    "C_Digest": 2,
    "C_DigestXof": 2,
    "C_DigestXofUpdate": 2,
    "C_SignRecover": 2,
    "C_EncryptAtomic": 6,
    "C_DecryptAtomic": 6,
    "C_SignAtomic": 4,
    "C_SignRecoverAtomic": 4,
    "C_DigestAtomic": 3,
}

# out_len is meaningful only when the module actually set the length pointer.
_OUT_LEN_OK_RVS = (int(CKR_OK), int(CKR_BUFFER_TOO_SMALL))
# int() of the OK constant, hoisted out of the per-call path.
_CKR_OK_INT = int(CKR_OK)
_CKR_MECHANISM_INVALID_INT = int(CKR_MECHANISM_INVALID)
_CKR_FUNCTION_NOT_SUPPORTED_INT = int(CKR_FUNCTION_NOT_SUPPORTED)


def _coerce_len(value: Any) -> int | None:
    """Best-effort read of a length: a plain int, or a ctypes scalar's .value."""
    try:
        if isinstance(value, int):
            return value
        return int(value.value)
    except (AttributeError, TypeError, ValueError):
        return None


def _read_out_len(name: str, args: tuple[Any, ...], rv: int) -> int | None:
    """Read an output byte length from its documented argument position."""
    if rv not in _OUT_LEN_OK_RVS or not args:
        return None
    value_idx = _OUTPUT_LEN_VALUE_ARG.get(name)
    if value_idx is not None and value_idx < len(args):
        return _coerce_len(args[value_idx])
    pointer_idx = _OUTPUT_LEN_POINTER_ARG.get(name)
    if pointer_idx is None:
        return None
    try:
        return _coerce_len(args[pointer_idx]._obj)
    except (AttributeError, TypeError, IndexError):
        return None


def _read_offer(name: str, args: tuple[Any, ...]) -> dict[str, Any] | None:
    """What the caller offers for the output: read before the call, which changes the length.

    ``out_form`` is "query" for a NULL buffer and "buffer" for any other. ``out_cap`` is the
    size that the caller declares for a buffer, or None if the length pointer is NULL. What is
    not known is left out. The length of a query is left out too, as it has no meaning.
    """
    place = _OUTPUT_LEN_POINTER_ARG.get(name)
    if place is None or place >= len(args):
        return None
    buffer, length = args[place - 1], args[place]  # the signatures have them side by side
    is_query = red_zones.is_null(buffer)
    if is_query is None:
        return None
    offer: dict[str, Any] = {"out_form": "query" if is_query else "buffer"}
    if red_zones.is_null(length):
        offer["out_cap"] = None
    elif not is_query and (size := red_zones.ulong_at(length)) is not None:
        offer["out_cap"] = size
    return offer


def _read_in_len(name: str, args: tuple[Any, ...]) -> int | None:
    """Input byte-length from the by-value ulDataLen arg, best-effort."""
    idx = _INPUT_LEN_ARG.get(name)
    if idx is None or idx >= len(args):
        return None
    return _coerce_len(args[idx])


# Crash-survivable write-ahead journal: when PKCS11_CHECK_RV_TRACE_JOURNAL names a
# path, every C_* call writes a 'call' record *before* invoking the module and a
# 'ret' record *after*.  A process death (segfault/abort) between the two leaves
# an unmatched 'call' on disk = the exact crashing call.  Robust because it never
# tries to handle the signal (unsafe in a corrupted interpreter) — the data is
# already flushed to the kernel.  See docs/rv-trace-design.md (Phase 4).
_RV_TRACE_JOURNAL_PATH = os.environ.get("PKCS11_CHECK_RV_TRACE_JOURNAL")


def _journal_path(template: str) -> str:
    """Expand a ``{pid}`` placeholder so concurrent subprocesses don't collide."""
    return template.replace("{pid}", str(os.getpid()))


class _RvTraceJournal:
    """Append-only WAL of C_* calls (one 'call' + one 'ret' line each, flushed)."""

    def __init__(self, path: str) -> None:
        self._appender = JsonlAppender(path, binary=False, on_fork="inherit", max_attempts=1)
        self._n = 0

    def before(
        self,
        fn: str,
        mech: int | None,
        mech_params: dict[str, int] | None,
        in_len: int | None,
        offer: dict[str, Any] | None = None,
    ) -> int:
        i = self._n
        self._n += 1
        rec: dict[str, Any] = {"ev": "call", "i": i, "fn": fn, "mech": mech}
        if mech_params:
            rec["mech_params"] = mech_params
        if in_len is not None:
            rec["in_len"] = in_len
        rec.update(offer or {})
        self._write(rec)
        return i

    def after(self, i: int, rv: int, rv_name: str, out_len: int | None) -> None:
        rec: dict[str, Any] = {"ev": "ret", "i": i, "rv": rv, "rv_name": rv_name}
        if out_len is not None:
            rec["out_len"] = out_len
        self._write(rec)

    def _write(self, rec: dict[str, Any]) -> None:
        # Unbuffered kernel write per record, so a later segfault can't lose it.
        self._appender.append_line(json.dumps(rec))


def read_crash_journal(
    path: str | os.PathLike[str],
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Parse a WAL journal into (completed_calls, last_incomplete_or_None).

    The last incomplete call (a 'call' with no matching 'ret') is the call the
    process died inside — the crash forensics payload. A torn final line (the
    crash interrupted a write) is skipped, not raised on. If several processes used
    the file one after the other, this is about the last one.
    """
    completed: dict[int, dict[str, Any]] = {}
    pending: dict[int, dict[str, Any]] = {}
    order: list[int] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue  # torn final line from a crash mid-write
            i = rec.get("i")
            if not isinstance(i, int):
                continue  # malformed/corrupt record -- keep the parser total
            if rec.get("ev") == "call":
                if i == 0:  # Another process writes to the same file: only the last one counts.
                    completed, pending, order = {}, {}, []
                pending[i] = rec
                order.append(i)
            elif rec.get("ev") == "ret":
                call = pending.pop(i, {})
                completed[i] = {k: v for k, v in {**call, **rec}.items() if k != "ev"}
    done = [completed[i] for i in order if i in completed]
    last_incomplete: dict[str, Any] | None = None
    if pending:
        last_i = max(pending)
        last_incomplete = {k: v for k, v in pending[last_i].items() if k != "ev"}
    return done, last_incomplete


class InterfaceLookupError(RuntimeError):
    """A requested v3 interface could not yield a usable function table."""

    def __init__(self, requested_interface: str, *, reason: str, rv: int) -> None:
        self.requested_interface = requested_interface
        self.reason = reason
        self.rv = int(rv)
        if reason == "rv":
            detail = f"returned {ckr_name(self.rv)} (0x{self.rv:08x})"
        elif reason == "null_interface":
            detail = "returned CKR_OK with NULL interface pointer"
        elif reason == "null_function_list":
            detail = "returned CKR_OK with NULL pFunctionList"
        else:  # pragma: no cover - defensive for future reason additions
            detail = f"failed ({reason})"
        super().__init__(
            f"C_GetInterface for requested PKCS#11 interface {requested_interface} {detail}"
        )


class MissingExportError(RuntimeError):
    """The module does not export a required ``C_*`` symbol."""

    def __init__(self, symbol: str) -> None:
        super().__init__(f"{symbol} is not exported by the module")
        self.symbol = symbol


#: Every object of this process that has its library open. Python itself never closes one.
_with_a_library: list[RawPKCS11] = []


def unload_all() -> bool | None:
    """Close every library that this process opened here. Return whether all left the memory.

    None: no library was open.
    """
    paths = {raw.library_path for raw in _with_a_library if raw.library_path is not None}
    for raw in tuple(_with_a_library):
        raw.unload_library()  # one library may be open several times: it leaves with the last
    return not any(map(is_library_loaded, paths)) if paths else None


class RawPKCS11:
    """Raw ctypes access to PKCS#11 C_* functions."""

    # Class-default so partial test doubles (object.__new__) inherit None without
    # having to set it; real instances may override in __init__ when the journal
    # env var is set.
    _journal: _RvTraceJournal | None = None
    # Class-default module id for the same partial doubles: calls through a
    # handle that never bound an id count under the "" unknown module.
    _module_id: str = ""
    # Whether an answer counts as evidence about the tested token, see without_evidence().
    _is_evidence: bool = True
    # The API that produced this handle's function table: "C_GetInterface" or
    # "C_GetFunctionList" (None for handles built from a bare pointer).
    function_table_source: str | None = None

    def __init__(
        self,
        funclist_ptr: int = 0,
        lib_path: str | None = None,
        funclist3_ptr: int = 0,
        funclist32_ptr: int = 0,
        interface: str = "auto",
        module_id: str | None = None,
    ) -> None:
        if interface not in _SUPPORTED_INTERFACES:
            msg = f"Unknown interface {interface!r}; must be one of {_SUPPORTED_INTERFACES}"
            raise ValueError(msg)
        if module_id is not None and not isinstance(module_id, str):
            raise ValueError(f"invalid module_id: {module_id!r}")
        # The per-handle immutable module id, bound BEFORE any loader C call
        # below runs, so C_GetInterface/C_GetFunctionList already attribute to
        # it. Defaults to the lib path (funclist-built handles without an
        # explicit id count under "" -- never inferred).
        self._module_id = module_id if module_id is not None else (lib_path or "")
        self._funcs: dict[str, Any] = {}
        self._interface_version: str | None = None
        self._missing_function_list_names: set[str] = set()
        self._lib: ctypes.CDLL | None = None
        #: File loaded by from_lib; None for handles built from a function list.
        self.library_path: str | None = None
        # Windows DLL-search handles kept alive for the process (see _windows_dll_directory).
        self._dll_dir_handles: list[Any] = []
        self._call_log: dict[str, int] = defaultdict(int)
        # CKR_OK invocations per function: "productively succeeded", not just "called".
        # Feeds the hollow-pass coverage oracle (docs/.../hollow-pass-coverage-oracle-design.md).
        self._call_log_ok: dict[str, int] = defaultdict(int)
        self._used_mechanisms: set[int] = set()
        self._mechanism_counts: Counter[int] = Counter()
        self._mechanism_rv_counts: defaultdict[int, Counter[int]] = defaultdict(Counter)
        # Optional per-test CK_RV trace (off unless enable_rv_trace() is called).
        # When None, _call records nothing and output is byte-identical.
        self._rv_trace: deque[dict[str, Any]] | None = None
        self._rv_trace_total: int = 0
        # Crash-survivable journal (off unless PKCS11_CHECK_RV_TRACE_JOURNAL set).
        if _RV_TRACE_JOURNAL_PATH:
            self._journal = _RvTraceJournal(_journal_path(_RV_TRACE_JOURNAL_PATH))

        if funclist_ptr:
            self._load_from_ptr(funclist_ptr)
        elif lib_path:
            self._load_from_lib(lib_path, interface=interface)
        else:
            raise ValueError("Provide funclist_ptr or lib_path")

        if funclist3_ptr:
            self._load_v30_from_ptr(funclist3_ptr)
        if funclist32_ptr:
            self._load_v32_from_ptr(funclist32_ptr)

    def available_function_names(self) -> set[str]:
        return set(self._funcs)

    def selected_function_list_names(self) -> set[str]:
        """Names inspected in the selected table, including NULL slots.

        Optional exports do not add table entries. An auto fallback through
        C_GetFunctionList reads only the legacy prefix, even when the version
        label alone would suggest a larger layout.
        """
        return set(self._selected_function_list_names)

    def missing_function_list_names(self) -> set[str]:
        """Return names whose pointer was NULL in a selected function table."""
        return set(getattr(self, "_missing_function_list_names", set()))

    @property
    def interface_version(self) -> str:
        """Detect negotiated PKCS#11 interface version."""
        selected: str | None = getattr(self, "_interface_version", None)
        if selected is not None:
            return selected
        names = self.available_function_names()
        if "C_EncapsulateKey" in names:
            return "3.2"
        if "C_GetInterface" in names:
            return "3.0"  # 3.0 and 3.1 share the same function set
        return "2.40"

    def _load_functions_from_ptr(self, ptr: int, names: tuple[str, ...]) -> None:
        missing = getattr(self, "_missing_function_list_names", None)
        if missing is None:
            missing = set()
            self._missing_function_list_names = missing
        for name in names:
            offset = _VERSION_SIZE + (metadata_std.FUNCTION_INDICES[name] * _PTR_SIZE)
            addr_ptr = cast(ptr + offset, ctypes.POINTER(c_void_p))
            addr = addr_ptr.contents.value
            if addr:
                self._funcs[name] = _FUNCTION_TYPES[name](addr)
                missing.discard(name)
            else:
                self._funcs.pop(name, None)
                missing.add(name)
            self._selected_function_list_names.add(name)

    def _load_optional_exported_functions(self) -> None:
        """Load draft/extension C_* exports without changing function-list ABI."""
        if self._lib is None:
            return
        for name in OPTIONAL_XOF_EXPORTS + OPTIONAL_ATOMIC_EXPORTS:
            if name in self._funcs:
                continue
            try:
                func = getattr(self._lib, name)
            except AttributeError:
                continue
            func.restype = CK_RV
            func.argtypes = [_resolve_ctype(arg) for arg in metadata_std.FUNCTION_SIGNATURES[name]]
            self._funcs[name] = func

    def _load_from_ptr(self, ptr: int) -> None:
        # A base table starts a fresh observation. Only the extension slices
        # actually read below can enlarge it; exports and stubs cannot.
        self._selected_function_list_names: set[str] = set()
        self._missing_function_list_names = set()
        self._interface_version = self._version_string(self._function_list_version(ptr))
        self._load_functions_from_ptr(ptr, _STANDARD_FUNCTION_NAMES)

    def _load_v30_from_ptr(self, ptr: int) -> None:
        self._interface_version = self._version_string(self._function_list_version(ptr))
        self._load_functions_from_ptr(ptr, _V30_FUNCTION_NAMES)

    def _load_v32_from_ptr(self, ptr: int) -> None:
        self._interface_version = self._version_string(self._function_list_version(ptr))
        self._load_functions_from_ptr(ptr, _V32_FUNCTION_NAMES)

    def _function_list_version(self, ptr: int) -> tuple[int, int]:
        version = cast(ptr, ctypes.POINTER(CK_VERSION)).contents
        return version.major, version.minor

    @staticmethod
    def _version_string(version: tuple[int, int]) -> str:
        return f"{version[0]}.{version[1]}"

    def _load_versioned_function_list(self, ptr: int) -> None:
        self._load_from_ptr(ptr)
        major, minor = self._function_list_version(ptr)
        self._interface_version = self._version_string((major, minor))
        if (major, minor) >= (3, 0):
            self._load_v30_from_ptr(ptr)
        if (major, minor) >= (3, 2):
            self._load_v32_from_ptr(ptr)

    def _get_interface_function_list_ptr(
        self,
        get_interface: Any,
        version: tuple[int, int] | None,
        *,
        strict: bool = False,
    ) -> int | None:
        interface_ptr = CK_INTERFACE_PTR()
        version_ptr = None
        requested_version: CK_VERSION | None = None
        if version is not None:
            requested_version = CK_VERSION()
            requested_version.major = version[0]
            requested_version.minor = version[1]
            version_ptr = byref(requested_version)

        bucket = current_bucket()
        record_call("C_GetInterface", bucket=bucket, module=self._module_id)
        process_log.note_module(self._module_id)
        wanted = (None, version_ptr, byref(interface_ptr), 0)
        rv = int(process_log.call("C_GetInterface", get_interface, wanted))
        record_return("C_GetInterface", rv, bucket=bucket, module=self._module_id)
        requested_interface = self._version_string(version) if version is not None else "auto"
        if rv != _CKR_OK_INT:
            if strict:
                raise InterfaceLookupError(requested_interface, reason="rv", rv=rv)
            return None
        if not bool(interface_ptr):
            if strict:
                raise InterfaceLookupError(requested_interface, reason="null_interface", rv=rv)
            return None
        function_list_ptr = interface_ptr.contents.pFunctionList
        if not function_list_ptr:
            if strict:
                raise InterfaceLookupError(requested_interface, reason="null_function_list", rv=rv)
            return None
        self.function_table_source = "C_GetInterface"
        return int(function_list_ptr)

    def query_function_list(self) -> tuple[int, int | None]:
        """Call the module's exported ``C_GetFunctionList`` and return ``(rv, table_address)``.

        An observation helper: it does not alter the function table this handle
        already loaded, and it is recorded exactly like any other call (call log,
        RV trace, journal, central counters). ``table_address`` is ``None`` when
        the module returned a NULL table pointer.

        :raises RuntimeError: for handles built from a bare function-list pointer.
        :raises MissingExportError: when the library does not export the symbol.
        """
        if self._lib is None:
            raise RuntimeError("query_function_list requires a handle loaded from a library")
        try:
            get_function_list = self._lib.C_GetFunctionList
        except AttributeError:
            raise MissingExportError("C_GetFunctionList") from None
        get_function_list.restype = CK_RV
        get_function_list.argtypes = [CK_FUNCTION_LIST_PTR_PTR]
        table = CK_FUNCTION_LIST_PTR()
        tracing = self._rv_trace is not None or self._journal is not None
        rv = int(
            self._invoke(
                "C_GetFunctionList", get_function_list, (byref(table),), None, None, tracing
            )
        )
        address = cast(table, c_void_p).value if bool(table) else None
        return rv, address

    def unload_library(self) -> bool:
        """Close the library once, as it was opened once. Return whether it left the memory.

        It stays if something else has it open, or if it keeps itself loaded. After this only
        `load_library_again` may be called.
        """
        if self._lib is None or self.library_path is None:
            raise RuntimeError("the library is not loaded")
        _with_a_library.remove(self)
        handle, self._lib = self._lib._handle, None
        self._funcs.clear()
        close_library(handle)
        return not is_library_loaded(self.library_path)

    def load_library_again(self, interface: str = "auto") -> None:
        """Load the library after `unload_library`. The counts of the calls go on."""
        if self._lib is not None or self.library_path is None:
            raise RuntimeError("the library is loaded")
        self._load_from_lib(self.library_path, interface)

    def _load_from_lib(self, lib_path: str, interface: str = "auto") -> None:
        if interface not in _SUPPORTED_INTERFACES:
            msg = f"Unknown interface {interface!r}; must be one of {_SUPPORTED_INTERFACES}"
            raise ValueError(msg)
        # The system loader searches its own folders for a bare file name and may find
        # another module there, which would then get the PIN.
        lib_path = str(Path(lib_path).absolute())
        self.library_path = lib_path
        directory = _windows_dll_directory(lib_path)
        if directory is not None and sys.platform == "win32":
            self._dll_dir_handles.append(os.add_dll_directory(directory))
        self._lib = ctypes.CDLL(lib_path)
        _with_a_library.append(self)

        get_interface: Any | None = None
        try:
            get_interface = self._lib.C_GetInterface
            get_interface.restype = CK_RV
            get_interface.argtypes = [
                CK_UTF8CHAR_PTR,
                CK_VERSION_PTR,
                CK_INTERFACE_PTR_PTR,
                CK_FLAGS,
            ]
        except OSError as exc:
            if ctypes_access_violation_code(exc) is not None:
                raise
        except AttributeError:
            if interface != "auto" and interface != "2.40":
                raise RuntimeError(
                    f"Requested PKCS#11 interface {interface} requires C_GetInterface"
                ) from None

        if interface in ("3.0", "3.1", "3.2"):
            if get_interface is None:
                raise RuntimeError(
                    f"Requested PKCS#11 interface {interface} requires C_GetInterface"
                )
            major, minor = (int(part) for part in interface.split("."))
            requested = (major, minor)
            function_list_ptr = self._get_interface_function_list_ptr(
                get_interface, requested, strict=True
            )
            if function_list_ptr is None:
                raise RuntimeError(f"Requested PKCS#11 interface {interface} is unavailable")
            actual = self._function_list_version(function_list_ptr)
            if actual != requested:
                raise RuntimeError(
                    f"Requested PKCS#11 interface {interface}, got table "
                    f"{self._version_string(actual)}"
                )
            self._load_versioned_function_list(function_list_ptr)
            self._load_optional_exported_functions()
            return

        if interface == "auto" and get_interface is not None:
            try:
                function_list_ptr = self._get_interface_function_list_ptr(get_interface, (3, 2))
                if function_list_ptr is not None:
                    self._load_versioned_function_list(function_list_ptr)
                    self._load_optional_exported_functions()
                    return

                function_list_ptr = self._get_interface_function_list_ptr(get_interface, None)
                if function_list_ptr is not None:
                    self._load_versioned_function_list(function_list_ptr)
                    self._load_optional_exported_functions()
                    return
            except OSError as exc:
                if ctypes_access_violation_code(exc) is not None:
                    raise

        # Explicit v2.40 requests use only the legacy C_GetFunctionList path. Auto
        # retains this as its final fallback after the current v3 preference order.

        get_function_list = self._lib.C_GetFunctionList
        get_function_list.restype = CK_RV
        get_function_list.argtypes = [CK_FUNCTION_LIST_PTR_PTR]
        # The earlier `function_list_ptr` (int | None from interface lookup) is
        # rebound here to a CK_FUNCTION_LIST_PTR ctypes object — different type
        # but same logical role. Use a fresh local to keep mypy happy.
        fn_list_ptr = CK_FUNCTION_LIST_PTR()
        bucket = current_bucket()
        record_call("C_GetFunctionList", bucket=bucket, module=self._module_id)
        process_log.note_module(self._module_id)
        rv = process_log.call("C_GetFunctionList", get_function_list, (byref(fn_list_ptr),))
        record_return("C_GetFunctionList", int(rv), bucket=bucket, module=self._module_id)
        if rv != CKR_OK:
            raise RuntimeError(f"C_GetFunctionList failed: 0x{rv:08x}")
        if not bool(fn_list_ptr):
            raise RuntimeError("C_GetFunctionList returned NULL pointer")
        base_ptr = cast(fn_list_ptr, c_void_p).value
        if base_ptr is None:
            raise RuntimeError("C_GetFunctionList returned NULL pointer")
        self.function_table_source = "C_GetFunctionList"
        actual = self._function_list_version(base_ptr)
        if interface == "2.40" and actual != (2, 40):
            raise RuntimeError(
                f"Requested PKCS#11 interface 2.40, got table {self._version_string(actual)}"
            )
        self._load_from_ptr(base_ptr)
        self._load_optional_exported_functions()

    @property
    def call_log(self) -> dict[str, int]:
        return dict(self._call_log)

    @property
    def call_log_ok(self) -> dict[str, int]:
        """Per-function count of CKR_OK invocations (productive successes)."""
        return dict(self._call_log_ok)

    @property
    def call_count(self) -> int:
        return sum(self._call_log.values())

    def reset_call_log(self) -> None:
        self._call_log.clear()
        self._call_log_ok.clear()

    @property
    def used_mechanisms(self) -> set[int]:
        return set(self._used_mechanisms)

    @property
    def mechanism_counts(self) -> dict[int, int]:
        """Per-mechanism invocation counts (CKM int -> call count)."""
        return dict(self._mechanism_counts)

    def _mechanism_rv_counter(self) -> defaultdict[int, Counter[int]]:
        counts = self.__dict__.get("_mechanism_rv_counts")
        if isinstance(counts, defaultdict):
            return counts
        counts = defaultdict(Counter)
        self._mechanism_rv_counts = counts
        return counts

    @property
    def mechanism_rv_counts(self) -> dict[int, dict[int, int]]:
        """Per-mechanism CK_RV counts (CKM int -> CK_RV int -> call count)."""
        return {mid: dict(counts) for mid, counts in self._mechanism_rv_counter().items()}

    def reset_used_mechanisms(self) -> None:
        self._used_mechanisms.clear()
        self._mechanism_counts.clear()
        self._mechanism_rv_counter().clear()

    def enable_rv_trace(self, *, maxlen: int | None = None) -> None:
        """Start (or restart) per-test CK_RV tracing.

        ``maxlen=None`` keeps the full trace; an int keeps only the last N
        entries (a ring buffer) while still counting every call, so
        ``rv_trace_dropped`` reports how many leading entries were elided.
        Doubles as the per-test reset (fresh buffer, zeroed counter).
        """
        self._rv_trace = deque(maxlen=maxlen)
        self._rv_trace_total = 0

    def disable_rv_trace(self) -> None:
        """Stop tracing and forget the entries, as if it had never been enabled."""
        self._rv_trace = None
        self._rv_trace_total = 0

    def reset_rv_trace(self) -> None:
        """Clear the trace for the next test, preserving the configured maxlen.

        No-op when tracing was never enabled.
        """
        if self._rv_trace is not None:
            self._rv_trace.clear()
        self._rv_trace_total = 0

    @property
    def rv_trace_enabled(self) -> bool:
        """True after enable_rv_trace(), until disable_rv_trace() (distinguishes off vs empty)."""
        return self._rv_trace is not None

    @property
    def rv_trace(self) -> list[dict[str, Any]]:
        """A copy of the current trace entries (empty when tracing is off)."""
        if self._rv_trace is None:
            return []
        return list(self._rv_trace)

    @property
    def rv_trace_dropped(self) -> int:
        """Count of leading trace entries elided by the ring buffer (0 in full mode)."""
        if self._rv_trace is None:
            return 0
        return max(0, self._rv_trace_total - len(self._rv_trace))

    @classmethod
    def from_lib(cls, lib_path: str, interface: str = "auto") -> RawPKCS11:
        return cls(lib_path=lib_path, interface=interface)

    def _call(self, name: str, *args: Any) -> CKR:
        tracing = self._rv_trace is not None or self._journal is not None
        mech_id: int | None = None
        mech_params: dict[str, int] | None = None
        if name in _MECHANISM_ARG_FUNCS and len(args) >= 2:
            try:
                obj = args[1]._obj
                mech_id = obj.mechanism
                if tracing:
                    sub = getattr(obj, "_rv_trace_sub", None)
                    if sub:
                        mech_params = {k: int(v) for k, v in sub.items()}
            except (AttributeError, TypeError):
                pass
        func = self._funcs.get(name)
        if func is None:
            raise AttributeError(f"{name} not available in this module")
        return self._invoke(name, func, args, mech_id, mech_params, tracing)

    @contextmanager
    def without_evidence(self) -> Iterator[None]:
        """Calls here say nothing about what the tested token can do.

        What a module accepted and refused is remembered by handle and by function, for one
        token. The answers of a second one would mix with it: its handles may have the same
        numbers, and it may refuse what the tested one accepts. The calls are counted and
        traced as ever, but the caller has to judge each answer by itself.
        """
        before, self._is_evidence = self._is_evidence, False
        try:
            yield
        finally:
            self._is_evidence = before

    def _invoke(
        self,
        name: str,
        func: Any,
        args: tuple[Any, ...],
        mech_id: int | None,
        mech_params: dict[str, int] | None,
        tracing: bool,
    ) -> CKR:
        """Invoke an already-resolved callable with the full per-handle instrumentation.

        Shared by every ``C_*`` call (table functions via ``_call`` and exported
        symbols such as ``C_GetFunctionList``) so call_log, call_log_ok, the
        RV trace, the crash journal and the central counters never diverge.
        """
        # Invocation is recorded only at the entry boundary, once the
        # callback exists: a missing function is a request, never an
        # invocation, while an entered refusal still counts.
        self._call_log[name] += 1
        if mech_id is not None:
            self._used_mechanisms.add(mech_id)
            self._mechanism_counts[mech_id] += 1
        in_len = _read_in_len(name, args) if tracing else None
        offer = _read_offer(name, args) if tracing else None
        journal_i = (
            self._journal.before(name, mech_id, mech_params, in_len, offer)
            if self._journal is not None
            else None
        )
        # Entry is recorded only once the module is actually invoked: an
        # unavailable function (AttributeError above) counts nothing, while a
        # crash inside func(*args) still counts the entry with no RV. The
        # bucket is captured once so a mid-call switch cannot split the pair,
        # and the mechanism halves always match (None when unreadable or not
        # a mechanism call: unattributed, a subset of the fn totals).
        # Counter attribution needs a real CKM int; anything else (exotic
        # test doubles, above-64-bit ids) stays unattributed, never loud:
        # _call must not fail on shapes the provider would take. The
        # narrowing is counter-scoped: journal and per-mechanism RV counts
        # keep the raw value as before.
        bucket = current_bucket()
        counter_mech_id = (
            mech_id
            if isinstance(mech_id, int)
            and not isinstance(mech_id, bool)
            and 0 <= mech_id <= MAX_MECH_ID
            else None
        )
        record_call(name, bucket=bucket, module=self._module_id, mech=counter_mech_id)
        # Before the call: C_DestroyObject ends what is known about its key.
        observed = self._is_evidence
        asked = _asked(name, args, counter_mech_id) if observed else None
        made_by = _maker_of_the_key(name, args) if observed else None
        work = operations.work_of(name, args) if observed and name in operations.DOES else None
        result = red_zones.call(name, func, args, mech_id)
        record_return(name, result, bucket=bucket, module=self._module_id, mech=counter_mech_id)
        if result == _CKR_OK_INT:
            self._call_log_ok[name] += 1
        if observed:
            note_call_of_test(name, counter_mech_id, result)
        if asked is not None and result == _CKR_OK_INT:
            note_works(name)
            # Only its recipes know which object C_CreateObject made.
            if name != "C_CreateObject" and not _asks_for_a_length(name, args):
                note_accepted(asked)
            _follow(name, args)
            if work is not None:
                note_worked(work)
        elif result == _CKR_MECHANISM_INVALID_INT and counter_mech_id is not None:
            refused_mechanisms.add((name, counter_mech_id))
        elif result == _CKR_FUNCTION_NOT_SUPPORTED_INT:
            unsupported_functions.add(name)
        if asked is not None and (work is not None or name in operations.CHANGES):
            operations.follow(name, args, asked, work, result)
        if mech_id is not None:
            self._mechanism_rv_counter()[mech_id][result] += 1
        last_call.seen, last_call.work = None if asked is None else (asked, result), work
        last_call.key_made_by = made_by
        lost = result in _UNKNOWN_HANDLE and _must_have_the_keys(name, args)
        last_call.lost_a_key = last_call.seen if lost else None
        ckr = _to_ckr(result)
        out_len = _read_out_len(name, args, result) if tracing else None
        if journal_i is not None and self._journal is not None:
            self._journal.after(journal_i, result, str(ckr), out_len)
        if self._rv_trace is not None:
            entry: dict[str, Any] = {
                "i": self._rv_trace_total,
                "fn": name,
                "mech": mech_id,
                "rv": result,
                "rv_name": str(ckr),
            }
            if mech_params is not None:
                entry["mech_params"] = mech_params
            if in_len is not None:
                entry["in_len"] = in_len
            entry.update(offer or {})
            if out_len is not None:
                entry["out_len"] = out_len
            self._rv_trace.append(entry)
            self._rv_trace_total += 1
        if asked is None:
            pass
        elif without_login.is_watching():
            without_login.seen(self, name, args, result)
        elif name == "C_GenerateRandom" and result == CKR_OK:
            without_login.random_worked(args)
        return ckr

    # C_* methods (C_Initialize, C_GenerateKey, C_OpenSession, ...) are attached
    # to the class at module load via the `setattr(RawPKCS11, name, ...)` loop
    # below. Static type-checkers do not see those, so this fallback keeps
    # `obj.C_X(...)` type-checking without per-call-site `# type: ignore`.
    # Runtime is unchanged: this fires only when normal attribute lookup
    # fails, so the AttributeError for actually-missing names matches the
    # default Python behavior.
    def __getattr__(self, name: str) -> Any:
        raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")


def _make_method(name: str) -> Any:
    def method(self: RawPKCS11, *args: Any) -> CKR:
        return self._call(name, *args)

    method.__name__ = name
    method.__qualname__ = f"RawPKCS11.{name}"
    return method


for _name in metadata_std.FUNCTION_SIGNATURES:
    setattr(RawPKCS11, _name, _make_method(_name))


__all__ = ["RawPKCS11"]
