"""A small in-memory token with real cryptography for contract tests.

It answers the raw ``C_*`` calls of the policy and output-buffer tests correctly. Each name
in ``bugs`` switches on one provider defect (or one honest refusal); no provider is loaded.
"""

from __future__ import annotations

import ctypes
import hmac
from collections.abc import Mapping
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap

from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_HKDF_PARAMS,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKA_ALLOWED_MECHANISMS,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_UNWRAP,
    CKA_UNWRAP_TEMPLATE,
    CKA_VALUE,
    CKA_VERIFY,
    CKA_WRAP,
    CKA_WRAP_TEMPLATE,
    CKF_HKDF_SALT_KEY,
    CKM_AES_CBC,
    CKM_AES_ECB,
    CKM_HKDF_DERIVE,
    CKM_SHA256_HMAC_GENERAL,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_FAILED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SESSION_COUNT,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)

Attrs = dict[Any, Any]
_TRUE, _FALSE = b"\x01", b"\x00"
_USAGE = (CKA_ENCRYPT, CKA_DECRYPT, CKA_SIGN, CKA_VERIFY, CKA_WRAP, CKA_UNWRAP, CKA_DERIVE)
_NESTED = (CKA_WRAP_TEMPLATE, CKA_UNWRAP_TEMPLATE)
_FORBIDDEN_USES = ((CKA_DECRYPT, CKM_AES_ECB), (CKA_ENCRYPT, CKM_AES_CBC))
_DEFAULTS: Attrs = {
    **{int(flag): _FALSE for flag in _USAGE},
    int(CKA_SENSITIVE): _FALSE,
    int(CKA_EXTRACTABLE): _TRUE,
}


def decode_template(tmpl: Any, count: int) -> list[tuple[int, Any]]:
    """Return the (type, value) pairs of a template in order; a nested value is such a list."""
    pairs: list[tuple[int, Any]] = []
    for i in range(count):
        kind, address, length = int(tmpl[i].type), tmpl[i].pValue, tmpl[i].ulValueLen
        if kind in _NESTED:
            inner = ctypes.cast(address, ctypes.POINTER(CK_ATTRIBUTE))
            pairs.append((kind, decode_template(inner, length // ctypes.sizeof(CK_ATTRIBUTE))))
        else:
            pairs.append((kind, ctypes.string_at(address, length)))
    return pairs


def _conflicts(pairs: list[tuple[int, Any]], fixed: Mapping[Any, Any]) -> bool:
    """Whether a template contradicts itself or the values in *fixed*."""
    return any(dict(pairs)[kind] != value for kind, value in pairs) or any(
        kind in fixed and fixed[kind] != value for kind, value in pairs
    )


def _wire(value: Any) -> bytes:
    """Encode a stored value as C_GetAttributeValue returns it."""
    if isinstance(value, bytes):
        return value
    entries = (CK_ATTRIBUTE * len(value))()
    for entry, (kind, inner) in zip(entries, value, strict=True):
        entry.type, entry.ulValueLen = kind, len(inner)
    return bytes(entries)


class FakeToken:
    """The raw module and the session wrapper (``rs``) in one object."""

    def __init__(self, *bugs: str, absent: tuple[str, ...] = ()) -> None:
        self.bugs = frozenset(bugs)
        self.absent = absent
        self.raw = self
        self.sh = 1
        self.slot_id = 0
        self.objects: dict[int, Attrs] = {}
        self._found: list[int] = []
        self._next_handle = 100
        self._operation: dict[str, Any] | None = None
        self._sessions = [self.sh]
        self._owners: dict[int, int] = {}
        self._closed: Attrs = {}
        self._macs = 0

    # -- session wrapper ---------------------------------------------------
    def has_mechanism(self, name: str) -> bool:
        return name.removeprefix("CKM_") not in self.absent

    def has_mechanism_flag(self, mechanism: str | int, _flag: int) -> bool:
        name = mechanism if isinstance(mechanism, str) else MECHANISM_NAMES[int(mechanism)]
        return self.has_mechanism(name)

    # -- objects -----------------------------------------------------------
    def _store(self, attrs: Mapping[int, Any], out: Any) -> int:
        self._next_handle += 1
        self.objects[self._next_handle] = {**_DEFAULTS, **attrs}
        out._obj.value = self._next_handle
        return int(CKR_OK)

    def _allows(self, key: int, usage: int, mechanism: int) -> int:
        if key not in self.objects:
            other_code = "close_other_code" in self.bugs
            return int(CKR_FUNCTION_FAILED if other_code else CKR_KEY_HANDLE_INVALID)
        attrs = self.objects[key]
        if attrs.get("unrestricted"):
            return int(CKR_OK)
        if "use_never_works" in self.bugs and (usage, mechanism) in _FORBIDDEN_USES:
            return int(CKR_FUNCTION_FAILED)
        allowed = attrs.get(int(CKA_ALLOWED_MECHANISMS))
        if allowed is not None and bytes(CK_ULONG(mechanism)) not in allowed:
            return int(CKR_MECHANISM_INVALID)
        if attrs[int(usage)] != _TRUE:
            other_code = "flags_other_code" in self.bugs
            return int(CKR_KEY_TYPE_INCONSISTENT if other_code else CKR_KEY_FUNCTION_NOT_PERMITTED)
        return int(CKR_OK)

    def C_OpenSession(  # noqa: N802
        self, _slot: int, _flags: int, _app: Any, _notify: Any, out: Any
    ) -> int:
        if "second_session_refused" in self.bugs:
            return int(CKR_SESSION_COUNT)
        self._sessions.append(max(self._sessions) + 1)
        out._obj.value = self._sessions[-1]
        return int(CKR_OK)

    def C_CloseSession(self, sh: int) -> int:  # noqa: N802
        if "close_refused" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        self._sessions.remove(sh)
        owned = [key for key, owner in self._owners.items() if owner == sh]
        if "close_keeps_objects" not in self.bugs:
            self._closed = {key: self.objects.pop(key) for key in owned if key in self.objects}
        return int(CKR_OK)

    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        pairs = decode_template(tmpl, count)
        attrs: Attrs = dict(pairs)
        if "create_refused" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        if int(CKA_VALUE) not in attrs:
            return int(CKR_TEMPLATE_INCOMPLETE)
        if _conflicts(pairs, {}):
            if "create_conflict_other_code" in self.bugs:
                return int(CKR_FUNCTION_FAILED)
            if "create_says_sensitive_but_leaks" in self.bugs:
                attrs |= {int(CKA_SENSITIVE): _TRUE, "leaks": True}
            elif "create_says_sensitive_and_reads_empty" in self.bugs:
                attrs |= {int(CKA_SENSITIVE): _TRUE, int(CKA_VALUE): b"", "leaks": True}
            elif "create_says_sensitive_and_reads_half" in self.bugs:
                attrs |= {int(CKA_SENSITIVE): _TRUE, int(CKA_VALUE): bytes(8), "leaks": True}
            elif "create_keeps_last_value" not in self.bugs:
                return int(CKR_TEMPLATE_INCONSISTENT)
        if "derive_flag_not_kept" in self.bugs:
            attrs[int(CKA_DERIVE)] = _TRUE
        return self._store(attrs, out)

    def C_GenerateKey(  # noqa: N802
        self, sh: int, _mech: Any, tmpl: Any, count: int, out: Any
    ) -> int:
        attrs: Attrs = dict(decode_template(tmpl, count))
        restricting = attrs.keys() & {int(CKA_ALLOWED_MECHANISMS), *map(int, _NESTED)}
        if "lists_unknown" in self.bugs and restricting:
            return int(CKR_ATTRIBUTE_TYPE_INVALID)
        ordinary = attrs.keys() & {int(CKA_SIGN), int(CKA_EXTRACTABLE)}
        if "ordinary_attribute_refused" in self.bugs and ordinary:
            return int(CKR_ATTRIBUTE_TYPE_INVALID)
        attrs[int(CKA_VALUE)] = bytes([len(self.objects) + 1]) * 16
        attrs[int(CKA_CLASS)] = bytes(CK_ULONG(CKO_SECRET_KEY))
        if "source_not_enforced" in self.bugs:
            attrs["unrestricted"] = True
        rv = self._store(attrs, out)
        self._owners[self._next_handle] = sh
        return rv

    def C_CopyObject(  # noqa: N802
        self, _sh: int, source: int, tmpl: Any, count: int, out: Any
    ) -> int:
        if "copy_refused" in self.bugs:
            return int(CKR_TEMPLATE_INCONSISTENT)
        attrs = self.objects[source] | dict(decode_template(tmpl, count))
        if "copy_resets_flags" in self.bugs:
            attrs |= {int(flag): _TRUE for flag in _USAGE}
        if "copy_loses_a_permission" in self.bugs:
            attrs |= {int(flag): _FALSE for flag in _USAGE}
        if "copy_drops_lists" in self.bugs:
            for attribute in (CKA_ALLOWED_MECHANISMS, *_NESTED):
                attrs.pop(int(attribute), None)
        if "copy_not_enforced" in self.bugs:
            attrs["unrestricted"] = True
        if "copy_inverts_template" in self.bugs:
            for attribute in map(int, attrs.keys() & {int(kind) for kind in _NESTED}):
                attrs[attribute] = [(kind, _FALSE) for kind, _value in attrs[attribute]]
        if "copy_changes_value" in self.bugs:
            attrs[int(CKA_VALUE)] = bytes(16)
        return self._store(attrs, out)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        return int(CKR_OK if self.objects.pop(handle, None) else CKR_OBJECT_HANDLE_INVALID)

    def C_FindObjectsInit(self, _sh: int, tmpl: Any, count: int) -> int:  # noqa: N802
        wanted = dict(decode_template(tmpl, count))
        self._found = [h for h, a in self.objects.items() if wanted.items() <= a.items()]
        return int(CKR_OK)

    def C_FindObjects(self, _sh: int, out: Any, capacity: int, count: Any) -> int:  # noqa: N802
        page, self._found = self._found[:capacity], self._found[capacity:]
        out[: len(page)] = page
        count._obj.value = len(page)
        return int(CKR_OK)

    def C_FindObjectsFinal(self, _sh: int) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_GetAttributeValue(  # noqa: N802
        self, _sh: int, handle: int, tmpl: Any, count: int
    ) -> int:
        attrs = self.objects.get(handle)
        if attrs is None and "close_keeps_attributes" in self.bugs:
            attrs = self._closed.get(handle)
        if attrs is None:
            other_code = "close_other_code" in self.bugs
            return int(CKR_FUNCTION_FAILED if other_code else CKR_OBJECT_HANDLE_INVALID)
        result = int(CKR_OK)
        for i in range(count):
            nested = tmpl[i].type in (CKA_WRAP_TEMPLATE, CKA_UNWRAP_TEMPLATE)
            if nested and tmpl[i].pValue and "nested_read_refused" in self.bugs:
                return int(CKR_TEMPLATE_INCONSISTENT)
            if tmpl[i].type == CKA_ALLOWED_MECHANISMS and "list_read_refused" in self.bugs:
                return int(CKR_ATTRIBUTE_TYPE_INVALID)
            value = attrs.get(int(tmpl[i].type))
            sealed = attrs[int(CKA_SENSITIVE)] == _TRUE or attrs[int(CKA_EXTRACTABLE)] == _FALSE
            if attrs.get("leaks"):
                sealed = False
            if tmpl[i].type == CKA_VALUE and sealed and "sealed_value_reads_empty" in self.bugs:
                value, sealed = b"", False
            if tmpl[i].type == CKA_VALUE and sealed and "sealed_value_reads_half" in self.bugs:
                value, sealed = value[:8], False
            if value is None or (tmpl[i].type == CKA_VALUE and sealed):
                tmpl[i].ulValueLen = CK_UNAVAILABLE_INFORMATION
                result = int(
                    CKR_ATTRIBUTE_TYPE_INVALID if value is None else CKR_ATTRIBUTE_SENSITIVE
                )
                continue
            encoded = _wire(value)
            if tmpl[i].pValue:
                ctypes.memmove(tmpl[i].pValue, encoded, len(encoded))
            tmpl[i].ulValueLen = len(encoded)
        return result

    # -- AES ---------------------------------------------------------------
    def _cipher_init(self, mech: Any, key: int, usage: int) -> int:
        mechanism = int(mech._obj.mechanism)
        if key in self._closed and "close_leaves_usable_key" in self.bugs:
            self._operation = {"cipher": Cipher(algorithms.AES(bytes(16)), modes.ECB())}  # nosec B305
            return int(CKR_OK)
        if key in self._closed and "close_refuses_late" in self.bugs:
            self._operation = {"refuse": True}
            return int(CKR_OK)
        rv = self._allows(key, usage, mechanism)
        if rv == CKR_OK:
            iv = ctypes.string_at(mech._obj.pParameter, 16) if mechanism == CKM_AES_CBC else None
            mode = modes.CBC(iv) if iv is not None else modes.ECB()  # nosec B305
            value = self.objects[key][int(CKA_VALUE)]
            self._operation = {"cipher": Cipher(algorithms.AES(value), mode)}
        return rv

    def C_EncryptInit(self, _sh: int, mech: Any, key: int) -> int:  # noqa: N802
        return self._cipher_init(mech, key, CKA_ENCRYPT)

    def C_DecryptInit(self, _sh: int, mech: Any, key: int) -> int:  # noqa: N802
        return self._cipher_init(mech, key, CKA_DECRYPT)

    def _cipher(self, direction: str, data: Any, length: int, out: Any, out_len: Any) -> int:
        assert self._operation is not None
        if "refuse" in self._operation:
            return int(CKR_KEY_HANDLE_INVALID)
        if out:
            context = getattr(self._operation["cipher"], direction)()
            ctypes.memmove(out, context.update(bytes(data)[:length]), length)
        out_len._obj.value = length
        return int(CKR_OK)

    def C_Encrypt(  # noqa: N802
        self, _sh: int, data: Any, length: int, out: Any, out_len: Any
    ) -> int:
        return self._cipher("encryptor", data, length, out, out_len)

    def C_Decrypt(  # noqa: N802
        self, _sh: int, data: Any, length: int, out: Any, out_len: Any
    ) -> int:
        return self._cipher("decryptor", data, length, out, out_len)

    def C_WrapKey(  # noqa: N802
        self, _sh: int, mech: Any, kek: int, target: int, out: Any, out_len: Any
    ) -> int:
        rv = self._allows(kek, CKA_WRAP, mech._obj.mechanism)
        if rv != CKR_OK:
            return rv
        attrs = self.objects[kek]
        required = attrs.get(int(CKA_WRAP_TEMPLATE), [])
        if not attrs.get("unrestricted") and any(
            self.objects[target].get(kind) != value for kind, value in required
        ):
            other_code = "template_other_code" in self.bugs
            return int(CKR_KEY_NOT_WRAPPABLE if other_code else CKR_KEY_HANDLE_INVALID)
        blob = aes_key_wrap(attrs[int(CKA_VALUE)], self.objects[target][int(CKA_VALUE)])
        if out:
            ctypes.memmove(out, blob, len(blob))
        out_len._obj.value = len(blob)
        return int(CKR_OK)

    def C_UnwrapKey(  # noqa: N802
        self, _sh: int, mech: Any, kek: int, blob: Any, size: int, tmpl: Any, count: int, out: Any
    ) -> int:
        rv = self._allows(kek, CKA_UNWRAP, mech._obj.mechanism)
        if rv != CKR_OK:
            return rv
        attrs = self.objects[kek]
        requested = decode_template(tmpl, count)
        ignored = attrs.get("unrestricted") or "unwrap_ignores_template" in self.bugs
        required = {} if ignored else dict(attrs.get(int(CKA_UNWRAP_TEMPLATE), []))
        checked, stored = requested, dict(requested)
        if "unwrap_checks_first_keeps_last" in self.bugs:
            checked = list(dict(reversed(requested)).items())
        if "unwrap_checks_last_keeps_first" in self.bugs:
            checked, stored = list(dict(requested).items()), dict(reversed(requested))
        if "unwrap_wants_template_repeated" in self.bugs and required.keys() - stored.keys():
            return int(CKR_TEMPLATE_INCONSISTENT)
        if _conflicts(checked, required):
            if "unwrap_conflict_other_code" in self.bugs:
                return int(CKR_FUNCTION_FAILED)
            if "unwrap_conflict_opens_extractable" in self.bugs:
                stored = required | {int(CKA_EXTRACTABLE): _TRUE}
            elif "unwrap_conflict_opens_sensitive" in self.bugs:
                stored = required | {int(CKA_SENSITIVE): _FALSE}
            elif "unwrap_template_wins_silently" in self.bugs:
                stored |= required
            else:
                return int(CKR_TEMPLATE_INCONSISTENT)
        value = aes_key_unwrap(attrs[int(CKA_VALUE)], bytes(blob)[:size])
        return self._store({**required, **stored, int(CKA_VALUE): value}, out)

    def C_DeriveKey(  # noqa: N802
        self, _sh: int, mech: Any, base: int, tmpl: Any, count: int, out: Any
    ) -> int:
        mechanism = int(mech._obj.mechanism)
        hkdf = None
        other = 0
        if mechanism == CKM_HKDF_DERIVE:
            hkdf = ctypes.cast(mech._obj.pParameter, ctypes.POINTER(CK_HKDF_PARAMS)).contents
            if hkdf.ulSaltType == CKF_HKDF_SALT_KEY:
                other = hkdf.hSaltKey
                if "salt_key_unsupported" in self.bugs:
                    return int(CKR_MECHANISM_PARAM_INVALID)
        else:
            other = ctypes.cast(mech._obj.pParameter, ctypes.POINTER(CK_ULONG)).contents.value
        if "derive_refused" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        checked = () if "derive_ignores_permission" in self.bugs else filter(None, (base, other))
        for key in checked:
            rv = self._allows(key, CKA_DERIVE, mechanism)
            if rv != CKR_OK and "derive_permission_other_code" in self.bugs:
                return int(CKR_FUNCTION_FAILED)
            if rv != CKR_OK and "derive_calls_it_a_bad_parameter" in self.bugs:
                return int(CKR_MECHANISM_PARAM_INVALID)
            if rv != CKR_OK:
                return rv
        value = self.objects[base][int(CKA_VALUE)]
        if other:
            other_value = self.objects[other][int(CKA_VALUE)]
        else:
            assert hkdf is not None
            other_value = ctypes.string_at(hkdf.pSalt, hkdf.ulSaltLen)
        if hkdf is not None:
            info = ctypes.string_at(hkdf.pInfo, hkdf.ulInfoLen)
            value = HKDF(hashes.SHA256(), 32, salt=other_value, info=info).derive(value)
        elif "derive_wrong_value" in self.bugs:
            value = other_value + value
        else:
            value += other_value
        return self._store({**dict(decode_template(tmpl, count)), int(CKA_VALUE): value}, out)

    # -- HMAC --------------------------------------------------------------
    def C_SignInit(self, _sh: int, mech: Any, key: int) -> int:  # noqa: N802
        rv = self._allows(key, CKA_SIGN, mech._obj.mechanism)
        if "hmac_refused" in self.bugs:
            rv = int(CKR_FUNCTION_FAILED)
        if rv == CKR_OK:
            size = 32
            if mech._obj.mechanism == CKM_SHA256_HMAC_GENERAL:
                size = ctypes.cast(mech._obj.pParameter, ctypes.POINTER(CK_ULONG)).contents.value
            self._operation = {"key": self.objects[key][int(CKA_VALUE)], "data": b"", "size": size}
        return rv

    def C_SignUpdate(self, _sh: int, data: Any, length: int) -> int:  # noqa: N802
        assert self._operation is not None
        self._operation["data"] += bytes(data)[:length]
        return int(CKR_OK)

    def C_Sign(self, sh: int, data: Any, length: int, out: Any, out_len: Any) -> int:  # noqa: N802
        if self._operation is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        self._operation["data"] = bytes(data)[:length]
        return self.C_SignFinal(sh, out, out_len)

    def C_SignFinal(self, _sh: int, out: Any, out_len: Any) -> int:  # noqa: N802
        operation = self._operation
        if operation is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        mac = hmac.digest(operation["key"], operation["data"], "sha256")[: operation["size"]]
        if ("wrong_control_mac" if self._macs == 0 else "wrong_retry_mac") in self.bugs:
            mac = bytes(len(mac))
        room = out_len._obj.value
        if room < len(mac):
            if "short_buffer_other_code" in self.bugs:
                return int(CKR_FUNCTION_FAILED)
            if "short_buffer_overflow" in self.bugs:
                ctypes.memmove(out, mac, len(mac))
            if "short_buffer_truncates" in self.bugs:
                ctypes.memmove(out, mac, room)
                return int(CKR_OK)
            if "short_buffer_ends_operation" in self.bugs:
                self._operation = None
            if "short_buffer_claims_full_length" in self.bugs:
                out_len._obj.value = len(mac)
                return int(CKR_OK)
            if "short_buffer_keeps_length" not in self.bugs:
                out_len._obj.value = len(mac)
            return int(CKR_BUFFER_TOO_SMALL)
        ctypes.memmove(out, mac, len(mac))
        out_len._obj.value = len(mac)
        self._operation = None
        self._macs += 1
        return int(CKR_OK)
