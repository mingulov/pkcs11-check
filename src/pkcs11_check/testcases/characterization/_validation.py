"""Ask for the validation indicator of a call right after the call, on the same session.

The existing recipes run unchanged on a session whose raw layer is watched. After a completed
call of a watched function the indicators are read before any other call. A refused call has no
indicator: what the module would answer then belongs to an earlier operation.
"""

from __future__ import annotations

import copy
import ctypes
from ctypes import byref, sizeof
from typing import Any, cast

from pkcs11_check.core.characterization.validation import (
    MAX_OBJECTS,
    MAX_TEXT,
    VALIDATION_PROPERTY,
)
from pkcs11_check.core.loader import P11Module
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.pack import attr_ulong, template
from pkcs11_check.raw.recipes import find_objects_exhaustive, read_attributes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_FLAGS,
    CK_VOID_PTR,
    CKA_CLASS,
    CKA_OBJECT_VALIDATION_FLAGS,
    CKA_VALIDATION_AUTHORITY_TYPE,
    CKA_VALIDATION_CERTIFICATE_IDENTIFIER,
    CKA_VALIDATION_CERTIFICATE_URI,
    CKA_VALIDATION_COUNTRY,
    CKA_VALIDATION_FLAG,
    CKA_VALIDATION_LEVEL,
    CKA_VALIDATION_MODULE_ID,
    CKA_VALIDATION_PROFILE,
    CKA_VALIDATION_TYPE,
    CKA_VALIDATION_VENDOR_URI,
    CKA_VALIDATION_VERSION,
    CKO_VALIDATION,
    CKR_OK,
    CKS_LAST_VALIDATION_OK,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._nss_fips_status import (
    OBJECT_CHECK,
    SESSION_LAST_CHECK,
    find_status_query,
)
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._attribute_observation import (
    profile_attr_is_delivered,
)

FLAGS_FUNCTION = "C_GetSessionValidationFlags"
# The position of the output pointer: a call with NULL there only asks for the size.
_OUTPUT = {"C_Digest": 3, "C_DigestFinal": 1, "C_WrapKey": 4}
_NEW_OBJECT = {"C_CreateObject": 3, "C_GenerateKey": 4, "C_DeriveKey": 5, "C_UnwrapKey": 7}
_PATTERNS = (0xA5A5A5A5, 0x5A5A5A5A)
_FIELDS = {
    "flag": CKA_VALIDATION_FLAG,
    "type": CKA_VALIDATION_TYPE,
    "authority_type": CKA_VALIDATION_AUTHORITY_TYPE,
    "level": CKA_VALIDATION_LEVEL,
    "version": CKA_VALIDATION_VERSION,
    "module_id": CKA_VALIDATION_MODULE_ID,
    "country": CKA_VALIDATION_COUNTRY,
    "certificate_identifier": CKA_VALIDATION_CERTIFICATE_IDENTIFIER,
    "certificate_uri": CKA_VALIDATION_CERTIFICATE_URI,
    "vendor_uri": CKA_VALIDATION_VENDOR_URI,
    "profile": CKA_VALIDATION_PROFILE,
}


def _pointed(argument: Any) -> Any:
    """The variable behind byref() or a pointer."""
    target = getattr(argument, "_obj", None)
    return argument.contents if target is None else target


def _read_object(raw: RawPKCS11, session: int, handle: int) -> dict[str, Any] | None:
    """Read one validation object; None for an object that says it has another class."""
    empty: dict[str, Any] = dict.fromkeys(_FIELDS)
    values = read_attributes(
        raw, session, handle, [CKA_CLASS, *_FIELDS.values()], verify_delivery=True
    )
    found: dict[int, Any] = {}
    for attribute in (CKA_CLASS, *_FIELDS.values()):
        # An attribute that is not told stays null here: this record judges nothing.
        if not profile_attr_is_delivered(values, attribute):
            continue
        value = attr_or_record(
            values, attribute, label="CKO_VALIDATION", inherit_mechanism=False, strict_delivery=True
        )
        if value is not MISSING_ATTRIBUTE:
            found[int(attribute)] = value
    if found.get(int(CKA_CLASS), CKO_VALIDATION) != CKO_VALIDATION:
        return None
    for name, attribute in _FIELDS.items():
        value = found.get(int(attribute))
        if name == "version" and isinstance(value, bytes):
            empty[name] = list(value) if len(value) == 2 else None
        elif isinstance(value, str):
            empty[name] = value[:MAX_TEXT]
        elif isinstance(value, int):
            empty[name] = value
    return empty


def read_validations(raw: RawPKCS11, session: int) -> tuple[dict[str, Any], tuple[str, int] | None]:
    """Read the validation objects that the module shows in this session.

    The second value is the first call that failed, with its return code. An object that cannot be
    read stays in the list and tells nothing.
    """
    try:
        found = find_objects_exhaustive(
            raw, session, template(attr_ulong(CKA_CLASS, CKO_VALIDATION))
        )
    except CkrAssertionError as exc:
        failure = exc.operation or "C_FindObjects", int(exc.rv)
        return {"ckr": int(exc.rv), "objects": []}, failure
    objects: list[dict[str, Any]] = []
    failed = None
    for handle in found:
        if len(objects) == MAX_OBJECTS:
            break
        item: dict[str, Any] | None
        try:
            item = _read_object(raw, session, handle)
        except CkrAssertionError as exc:
            item = dict.fromkeys(_FIELDS)
            failed = failed or ("C_GetAttributeValue", int(exc.rv))
        if item is not None:
            objects.append(item)
    return {"ckr": int(CKR_OK), "objects": objects}, failed


def _indicator(source: str, rv: int | None, value: int | None) -> dict[str, Any]:
    written = value is not None if rv == CKR_OK else None
    return {"source": source, "ckr": rv, "written": written, "value": value}


class ValidationIndicators:
    """Both ways to an indicator, for one session and one case."""

    def __init__(
        self, session: RawSession, module: P11Module, record_property: RecordProperty
    ) -> None:
        self._session = session
        # The questions go to the module itself: a disposable session lets a recipe touch its own
        # objects only. They only read, and only validation objects and the new key.
        self._raw = module.raw
        self._record = record_property
        self._status = find_status_query(module)
        self._standard = FLAGS_FUNCTION in module.raw.available_function_names()
        self._validations: dict[str, Any] | None = None
        self._steps = 0

    @property
    def offered(self) -> bool:
        return self._standard or self._status is not None

    def watched(self) -> RawSession:
        """The same session for a recipe, with the indicators read after each watched call."""
        session = copy.copy(self._session)
        session.raw = cast(RawPKCS11, _WatchedRaw(self._session.raw, self))
        return session

    def record_validations(self) -> tuple[str, int] | None:
        """Record the validation objects alone. Returns the call that failed, and its answer."""
        self._validations, failed = read_validations(self._raw, self._session.sh)
        self._emit(None, None, None, [])
        return failed

    def after(self, name: str, mechanism: int | None, rv: int, handle: int | None) -> None:
        found = [] if rv != CKR_OK else self._read(handle)
        if self._validations is None and any(
            item["written"] and item["source"].endswith("_flags") for item in found
        ):
            self._validations, _ = read_validations(self._raw, self._session.sh)
        self._emit(name, mechanism, rv, found)

    def _emit(
        self, name: str | None, mechanism: int | None, rv: int | None, found: list[dict[str, Any]]
    ) -> None:
        self._steps += 1
        self._record(
            VALIDATION_PROPERTY,
            {
                "step": self._steps,
                "operation": name,
                "mechanism_id": mechanism,
                "operation_ckr": rv,
                "indicators": found,
                "validations": self._validations,
            },
        )

    def _read(self, handle: int | None) -> list[dict[str, Any]]:
        """The indicator of the session comes first: any other call could be the last one."""
        session = self._session.sh
        found = [
            _indicator(
                "session_flags", *(self._session_flags() if self._standard else (None, None))
            )
        ]
        if self._status is not None:
            status = self._status(session, 0, SESSION_LAST_CHECK)
            found.append(_indicator("nss_session_status", *status))
        if handle is not None:
            found.append(_indicator("object_flags", *self._object_flags(handle)))
            if self._status is not None:
                status = self._status(session, handle, OBJECT_CHECK)
                found.append(_indicator("nss_object_status", *status))
        return found

    def _session_flags(self) -> tuple[int, int | None]:
        for pattern in _PATTERNS:
            flags = CK_FLAGS(pattern)
            rv = int(
                self._raw.C_GetSessionValidationFlags(
                    self._session.sh, int(CKS_LAST_VALIDATION_OK), byref(flags)
                )
            )
            if rv != CKR_OK:
                return rv, None
            if flags.value != pattern:
                return rv, int(flags.value)
        return int(CKR_OK), None

    def _object_flags(self, handle: int) -> tuple[int, int | None]:
        for pattern in _PATTERNS:
            flags = CK_FLAGS(pattern)
            row = CK_ATTRIBUTE(
                int(CKA_OBJECT_VALIDATION_FLAGS),
                ctypes.cast(ctypes.pointer(flags), CK_VOID_PTR),
                sizeof(flags),
            )
            rv = int(self._raw.C_GetAttributeValue(self._session.sh, handle, byref(row), 1))
            if rv != CKR_OK:
                return rv, None
            if flags.value != pattern:
                return rv, int(flags.value) if row.ulValueLen == sizeof(flags) else None
        return int(CKR_OK), None


class _WatchedRaw:
    """The raw layer of one case; a completed watched call is followed by its indicators."""

    def __init__(self, raw: RawPKCS11, indicators: ValidationIndicators) -> None:
        self._raw = raw
        self._indicators = indicators
        self._digest: int | None = None

    def __getattr__(self, name: str) -> Any:
        function = getattr(self._raw, name)
        if name == "C_DigestInit" or name in _OUTPUT or name in _NEW_OBJECT:
            return lambda *args: self._call(name, function, args)
        return function

    def _call(self, name: str, function: Any, args: tuple[Any, ...]) -> Any:
        rv = function(*args)
        if name == "C_DigestInit":
            self._digest = int(_pointed(args[1]).mechanism)
            return rv
        if name in _OUTPUT and args[_OUTPUT[name]] is None:
            return rv
        if name == "C_CreateObject":
            mechanism = None
        elif name in ("C_Digest", "C_DigestFinal"):
            mechanism = self._digest
        else:
            mechanism = int(_pointed(args[1]).mechanism)
        handle = None
        if name in _NEW_OBJECT and rv == CKR_OK:
            handle = int(_pointed(args[_NEW_OBJECT[name]]).value)
        self._indicators.after(name, mechanism, int(rv), handle)
        return rv
