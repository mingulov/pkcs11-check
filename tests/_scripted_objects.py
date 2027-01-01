"""A small correct module that only keeps objects, for tests that script provider behavior."""

from __future__ import annotations

from collections import Counter, defaultdict
from ctypes import POINTER, c_ulong, cast, memmove, string_at
from types import SimpleNamespace
from typing import Any

from pkcs11_check.raw import known_state
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_DERIVED_KEY,
    CK_OBJECT_HANDLE,
    CK_SP800_108_FEEDBACK_KDF_PARAMS,
    CK_SP800_108_KDF_PARAMS,
    CK_UNAVAILABLE_INFORMATION,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKF_WRITE_PROTECTED,
    CKM_SP800_108_FEEDBACK_KDF,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKU_USER,
)

type Attributes = dict[int, bytes]


def ulong(value: int) -> bytes:
    return bytes(c_ulong(value))


def parse(template: Any, count: int) -> Attributes:
    """Return the attributes of a CK_ATTRIBUTE array."""
    items = (template[i] for i in range(count))
    return {int(a.type): string_at(a.pValue, a.ulValueLen) if a.ulValueLen else b"" for a in items}


def sp800_108_parameters(mechanism: Any) -> tuple[Any, list[tuple[Attributes, Any]]]:
    """The parameters of a key derivation, and for each additional key its attributes and place."""
    feedback = mechanism.mechanism == CKM_SP800_108_FEEDBACK_KDF
    kind = CK_SP800_108_FEEDBACK_KDF_PARAMS if feedback else CK_SP800_108_KDF_PARAMS
    params = kind.from_address(mechanism.pParameter)
    keys = cast(params.pAdditionalDerivedKeys, POINTER(CK_DERIVED_KEY))
    more = []
    for each in keys[: params.ulAdditionalDerivedKeys]:
        attributes = parse(cast(each.pTemplate, POINTER(CK_ATTRIBUTE)), each.ulAttributeCount)
        place = cast(each.phKey, POINTER(CK_OBJECT_HANDLE)).contents
        more.append((attributes, SimpleNamespace(_obj=place)))
    return params, more


class ObjectStore:
    """Subclasses add operations and faults; ``fault`` names at most one of them."""

    def __init__(self, fault: str = "") -> None:
        self.fault = fault
        self.objects: dict[int, Attributes] = {}
        self._next_handle = 100
        self._found: list[int] = []

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        """Store the object that *operation* makes; subclasses refuse or change it here."""
        self._next_handle += 1
        self.objects[self._next_handle] = attributes
        out._obj.value = self._next_handle
        return int(CKR_OK)

    def C_CreateObject(self, session: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        if not count:
            return int(CKR_TEMPLATE_INCOMPLETE)
        return self.add(parse(template, count), out, "C_CreateObject")

    def C_GenerateKey(  # noqa: N802
        self, session: int, mechanism: Any, template: Any, count: int, out: Any
    ) -> int:
        return self.add(parse(template, count), out, "C_GenerateKey")

    def C_CopyObject(  # noqa: N802
        self, session: int, handle: int, template: Any, count: int, out: Any
    ) -> int:
        return self.add(self.objects[handle] | parse(template, count), out, "C_CopyObject")

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        known = self.objects.pop(handle, None) is not None
        return int(CKR_OK if known else CKR_OBJECT_HANDLE_INVALID)

    def readable(self, attributes: Attributes) -> bool:
        return attributes.get(int(CKA_SENSITIVE)) != b"\1"

    def C_GetAttributeValue(  # noqa: N802
        self, session: int, handle: int, template: Any, count: int
    ) -> int:
        result = CKR_OK
        attributes = self.objects[handle]
        for i in range(count):
            wanted = template[i]
            value = attributes.get(int(wanted.type))
            if value is None:
                result, wanted.ulValueLen = CKR_ATTRIBUTE_TYPE_INVALID, CK_UNAVAILABLE_INFORMATION
            elif wanted.type == CKA_VALUE and not self.readable(attributes):
                result, wanted.ulValueLen = CKR_ATTRIBUTE_SENSITIVE, CK_UNAVAILABLE_INFORMATION
            elif wanted.pValue and wanted.ulValueLen < len(value):
                result, wanted.ulValueLen = CKR_BUFFER_TOO_SMALL, CK_UNAVAILABLE_INFORMATION
            else:
                if wanted.pValue:
                    memmove(wanted.pValue, value, len(value))
                wanted.ulValueLen = len(value)
        return int(result)

    def C_SetAttributeValue(  # noqa: N802
        self, session: int, handle: int, template: Any, count: int
    ) -> int:
        self.objects[handle] |= parse(template, count)
        return int(CKR_OK)

    def matches(self, wanted: Attributes) -> list[int]:
        return [h for h, a in self.objects.items() if wanted.items() <= a.items()]

    def C_FindObjectsInit(self, session: int, template: Any, count: int) -> int:  # noqa: N802
        self._found = self.matches(parse(template, count))
        return int(CKR_OK)

    def C_FindObjects(self, session: int, out: Any, capacity: int, count: Any) -> int:  # noqa: N802
        page, self._found = self._found[:capacity], self._found[capacity:]
        out[: len(page)] = page
        count._obj.value = len(page)
        return int(CKR_OK)

    def C_FindObjectsFinal(self, session: int) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_GetTokenInfo(self, slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = int(CKF_WRITE_PROTECTED) if self.fault == "write_protected" else 0
        return int(CKR_OK)


class KeyMakingStore(ObjectStore):
    """It has every call that makes a key from a template. Each of them ends in `add`."""

    def _pair(self, templates: Any, outs: Any) -> int:
        """Both keys of a pair, or none."""
        for half in (0, 1):
            made = parse(*templates[2 * half : 2 * half + 2])
            rv = self.add(made, outs[half], "C_GenerateKeyPair")
            if rv != CKR_OK:
                if half:
                    del self.objects[outs[0]._obj.value]
                return rv
        return int(CKR_OK)

    def C_GenerateKeyPair(self, _session: int, _mechanism: Any, *rest: Any) -> int:  # noqa: N802
        return self._pair(rest[:4], rest[4:])

    def C_WrapKey(  # noqa: N802
        self, _session: int, _mechanism: Any, _wrapping: int, _key: int, out: Any, length: Any
    ) -> int:
        length._obj.value = 24
        return int(CKR_OK)

    def C_UnwrapKey(self, *args: Any) -> int:  # noqa: N802
        return self.add(parse(*args[5:7]), args[7], "C_UnwrapKey")

    def C_DeriveKey(self, *args: Any) -> int:  # noqa: N802
        return self.add(parse(*args[3:5]), args[5], "C_DeriveKey")

    def C_EncapsulateKey(self, *args: Any) -> int:  # noqa: N802
        args[6]._obj.value = 1088
        return self.add(parse(*args[3:5]), args[7], "C_EncapsulateKey") if args[5] else int(CKR_OK)

    def C_DecapsulateKey(self, *args: Any) -> int:  # noqa: N802
        return self.add(parse(*args[3:5]), args[7], "C_DecapsulateKey")


def through_the_call_layer(module: object, slot: int = 0) -> RawPKCS11:
    """The functions of ``module`` as the tests call them, with user session 1 open."""
    raw = object.__new__(RawPKCS11)
    raw._funcs = {name: getattr(module, name) for name in dir(module) if name.startswith("C_")}
    raw._call_log, raw._call_log_ok = defaultdict(int), defaultdict(int)
    raw._used_mechanisms, raw._mechanism_counts = set(), Counter()
    raw._mechanism_rv_counts = defaultdict(Counter)
    raw._rv_trace, raw._rv_trace_total = None, 0
    known_state.session_opened(1, slot, True)
    known_state.logged_in(1, int(CKU_USER))
    return raw


def session(module: object) -> Any:
    """Return what the session fixtures give to a test, with every mechanism advertised."""
    return SimpleNamespace(
        raw=module,
        sh=1,
        slot_id=0,
        has_mechanism=lambda *_: True,
        has_mechanism_flag=lambda *_: True,
    )
