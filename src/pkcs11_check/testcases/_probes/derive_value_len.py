"""Probe: ``C_DeriveKey`` with a huge ``CKA_VALUE_LEN`` in the new key's template.

Each derivation can give at most a few dozen bytes, so no huge length can be honoured.
The probe derives once with a natural length (control), once with the huge length, and
once more with the natural length to see that the module still works.

Output protocol:
  SETUP_XFAIL:<reason>   -- the control could not be set up
  TARGET_RV:0x%08x       -- return value of the huge derivation
  AFTER_RV:0x%08x        -- return value of the control repeated afterwards
  AFTER_LEN:<int|None>   -- length of that key
  PROVIDER_FINDING:{...} -- a key was derived with a length other than the requested one

Required extra keys: ``which`` (mechanism name), ``value_len`` (int). An SP 800-108 derivation makes
two keys in one call, and each of them gets the length.
"""

from __future__ import annotations

import ctypes
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pkcs11_check.raw.pack import mech_simple, mech_ulong, template, template_ptr_count
from pkcs11_check.raw.pack_mechanisms import mech_ecdh, mech_hkdf, mech_string_data
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    import_secret_key,
    pack_attrs,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKD_NULL,
    CKK_GENERIC_SECRET,
    CKM_CONCATENATE_BASE_AND_DATA,
    CKM_CONCATENATE_BASE_AND_KEY,
    CKM_ECDH1_DERIVE,
    CKM_HKDF_DERIVE,
    CKM_SHA256,
    CKM_SHA256_KEY_DERIVATION,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases._ec_export import nist_curve
from pkcs11_check.testcases._generated_key import probe_secret_key_or_generate
from pkcs11_check.testcases._key_pairs import gen_nist_keypair
from pkcs11_check.testcases._probes._emit import emit_provider_finding, emit_setup_xfail
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main
from pkcs11_check.testcases._sp800_108_keys import BASE_KEY, KDFS, parameters

CONTROL_LEN = 32


def _template(value_len: int) -> dict[Any, Any]:
    return {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_GENERIC_SECRET,
        CKA_VALUE_LEN: value_len,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
    }


def _derive(raw: Any, sh: int, mech: Any, base: int, value_len: int) -> tuple[int, int]:
    tmpl = template(*pack_attrs(_template(value_len)))
    key = CK_OBJECT_HANDLE(0)
    rv = raw.C_DeriveKey(sh, mech.byref(), base, *template_ptr_count(tmpl), ctypes.byref(key))
    return int(rv), int(key.value)


def _key_length(raw: Any, sh: int, key: int) -> int | None:
    """Length of the derived key: CKA_VALUE_LEN, else the size of CKA_VALUE."""
    number = CK_ULONG(0)
    attr = CK_ATTRIBUTE(
        CKA_VALUE_LEN, ctypes.cast(ctypes.pointer(number), ctypes.c_void_p), ctypes.sizeof(number)
    )
    if raw.C_GetAttributeValue(sh, key, ctypes.byref(attr), 1) == CKR_OK:
        return int(number.value)
    query = CK_ATTRIBUTE(CKA_VALUE, None, 0)
    if raw.C_GetAttributeValue(sh, key, ctypes.byref(query), 1) == CKR_OK:
        return int(query.ulValueLen)
    return None


def _setup(ctx: ProbeContext, which: str, handles: list[int]) -> tuple[Any, int]:
    """Create the base key(s) and return the mechanism and the base key handle."""
    raw, sh = ctx.raw, ctx.sh
    assert sh is not None
    if which == "ECDH1_DERIVE":
        pub, priv = gen_nist_keypair(
            raw,
            sh,
            public_attrs={CKA_VERIFY: False, CKA_TOKEN: False},
            private_attrs={CKA_SIGN: False, CKA_DERIVE: True, CKA_TOKEN: False},
        )
        handles += [pub, priv]
        peer = ec.generate_private_key(nist_curve(priv).host).public_key()
        point = peer.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        return mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=point), priv

    def secret(value: bytes) -> int:
        attrs = {
            CKA_DERIVE: True,
            CKA_TOKEN: False,
            CKA_SENSITIVE: False,
            CKA_EXTRACTABLE: True,
        }
        handle = probe_secret_key_or_generate(
            raw,
            sh,
            lambda: import_secret_key(raw, sh, CKK_GENERIC_SECRET, value, attrs=attrs),
            key_type=CKK_GENERIC_SECRET,
            size=len(value),
            attrs=attrs,
        )
        handles.append(handle)
        return handle

    # HKDF wants a base key as long as the hash output (PKCS#11 v3.2 section 6.62.3).
    base = secret(bytes(range(32 if which == "HKDF_DERIVE" else 16)))
    if which in KDFS:
        return None, secret(BASE_KEY)  # `_main` makes one for each length
    if which == "CONCATENATE_BASE_AND_KEY":
        return mech_ulong(CKM_CONCATENATE_BASE_AND_KEY, secret(bytes(range(16, 32)))), base
    if which == "CONCATENATE_BASE_AND_DATA":
        return mech_string_data(CKM_CONCATENATE_BASE_AND_DATA, bytes(range(16, 32))), base
    if which == "SHA256_KEY_DERIVATION":
        return mech_simple(CKM_SHA256_KEY_DERIVATION), base
    if which == "HKDF_DERIVE":
        mech = mech_hkdf(
            CKM_HKDF_DERIVE, hash_mech=CKM_SHA256, extract=True, expand=True, salt=b"salt"
        )
        return mech, base
    raise ValueError(f"derive_value_len probe: unknown mechanism {which!r}")


def _finding(which: str, detail: str) -> None:
    emit_provider_finding(
        reason="wrong_result",
        kind="metadata",  # as for a key generation that ignores the length
        operation="C_DeriveKey",
        mechanism=f"CKM_{which}",
        detail=detail,
    )


def _main(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    raw, sh = ctx.raw, ctx.sh
    assert sh is not None, "probe requires a session (Level.LOGIN)"
    which, value_len = str(extra["which"]), int(extra["value_len"])
    handles: list[int] = []

    def derive(length: int) -> tuple[int, int]:
        used, more = mech, list[CK_OBJECT_HANDLE]()
        if which in KDFS:  # without the DKM length, which has a limit of its own
            used, more = parameters(which, [_template(length)], dkm_length=False)
        rv, key = _derive(raw, sh, used, base, length)
        if rv == CKR_OK:
            handles.extend([key, *(int(each.value) for each in more)])
        return rv, key

    try:
        try:
            mech, base = _setup(ctx, which, handles)
        except CkrAssertionError as exc:
            emit_setup_xfail(exc.operation or "C_CreateObject", exc.rv, f"{which} base key refused")
            return
        rv, key = derive(CONTROL_LEN)
        if rv != CKR_OK:
            emit_setup_xfail("C_DeriveKey", rv, f"{which} control derivation refused")
            return
        length = _key_length(raw, sh, key)
        if length is not None and length != CONTROL_LEN:
            _finding(which, f"asked for {CONTROL_LEN} bytes, got a key of {length}")
            return

        rv, key = derive(value_len)
        print(f"TARGET_RV:0x{rv:08x}", flush=True)
        if rv == CKR_OK:
            length = _key_length(raw, sh, key)
            got = "unreadable length" if length is None else f"length {length:#x}"
            _finding(which, f"CKR_OK for CKA_VALUE_LEN={value_len:#x}; the new key has {got}")
            return

        rv, key = derive(CONTROL_LEN)
        print(f"AFTER_RV:0x{rv:08x}")
        print(f"AFTER_LEN:{_key_length(raw, sh, key) if rv == CKR_OK else None}")
    finally:
        for handle in reversed(handles):
            destroy_quietly(raw, sh, handle)


if __name__ == "__main__":
    probe_main(_main, level=Level.LOGIN)
