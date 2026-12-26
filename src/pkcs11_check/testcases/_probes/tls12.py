"""Probe: TLS negative-attribute enforcement via a logged-in RawPKCS11 session.

Two child bodies, dispatched on ``extra["probe"]``.  Each imports a generic secret key that
lacks the attribute under test (``CKA_DERIVE=False`` / ``CKA_SIGN=False``) via
``C_CreateObject`` -- using the raw ctypes path so the python-pkcs11 wrapper cannot strip the
corresponding method -- then drives the operation the missing attribute must forbid. The same
call with a key that has the attribute is the control. The parent judges the answers.

Runs through ``probe_main`` at ``Level.LOGIN``: the infra does C_Initialize + slot discovery
+ ``C_OpenSession`` + (only when ``_P11CHECK_PIN`` is set) ``C_Login`` before handing the
probe ``ctx.raw`` / ``ctx.sh`` -- mirroring the legacy script, which opened a session and
logged in *only* when a PIN was configured.  The PIN travels ONLY via the ``_P11CHECK_PIN``
env var; it is never read, printed, or embedded here or in the probe params.  This CLOSES the
legacy leak, where the unwrapped user PIN was formatted as a literal into the generated
child-script source (Invariant I3).  Session teardown is handled by ``probe_main`` atexit,
matching the legacy template's trailing ``C_CloseSession`` / ``C_Finalize``.

Output protocol, one line each, read by ``test_tls12.py``:
  ``SKIP:create_failed:0x{rv:08x}``  -- C_CreateObject refused a key
  ``CKR:0x{rv:08x}``                 -- the answer for the key that must not be used
  ``TOLD:TRUE``                      -- the module says that this key has the attribute as true
  ``CONTROL:0x{rv:08x}``             -- the answer to the same call with a key that may be used

After ``CKR:0x00000000`` there is no control: the answer is wrong whatever the control would say.

Required ``extra`` keys:
  ``"probe"`` -- ``"derive_without_derive_attr"`` or ``"sign_without_sign_attr"``.

Launch with ``coverage="session"`` and ``pin=pin_from_config(p11_config)``.
"""

from __future__ import annotations

from collections.abc import Callable
from ctypes import byref, cast
from typing import Any

from pkcs11_check.raw.pack import attr_bool, attr_bytes, attr_ulong, template
from pkcs11_check.raw.pack_mechanisms import mech_tls12_master_key_derive, mech_tls_mac
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE_PTR,
    CK_OBJECT_HANDLE,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_GENERIC_SECRET,
    CKM_SHA256,
    CKM_TLS12_MAC,
    CKM_TLS12_MASTER_KEY_DERIVE,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases._asked_attributes import told_before_a_failure
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main


def _template_ptr(attrs: Any) -> Any:
    return cast(attrs.array, CK_ATTRIBUTE_PTR)


def _secret(ctx: ProbeContext, length: int, attribute: int, allowed: bool) -> int | None:
    """Import a generic secret; None, with a SKIP line, if the module refuses it."""
    attrs = template(
        attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
        attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        attr_bytes(CKA_VALUE, bytes(range(length))),
        attr_ulong(CKA_VALUE_LEN, length),
        attr_bool(attribute, allowed),
        attr_bool(CKA_TOKEN, False),
        attr_bool(CKA_SENSITIVE, False),
        attr_bool(CKA_EXTRACTABLE, True),
    )
    key = CK_OBJECT_HANDLE(0)
    rv = ctx.raw.C_CreateObject(ctx.sh, _template_ptr(attrs), attrs.count, byref(key))
    if rv != CKR_OK:
        print(f"SKIP:create_failed:0x{rv:08x}")
        return None
    return int(key.value)


def _with_and_without(
    ctx: ProbeContext, length: int, attribute: int, use: Callable[[int], int]
) -> None:
    """Print what ``use`` answers for a key without ``attribute``, then for one that has it."""
    key = _secret(ctx, length, attribute, False)
    if key is None:
        return
    rv = use(key)
    print(f"CKR:0x{rv:08x}", flush=True)
    accepted = rv == CKR_OK
    if accepted and told_before_a_failure(ctx, key, attribute) is True:
        print("TOLD:TRUE")
    ctx.raw.C_DestroyObject(ctx.sh, key)
    if accepted:
        return
    control = _secret(ctx, length, attribute, True)
    if control is None:
        return
    print(f"CONTROL:0x{use(control):08x}", flush=True)
    ctx.raw.C_DestroyObject(ctx.sh, control)


def _derive_without_derive_attr(ctx: ProbeContext) -> None:
    def derive(key: int) -> int:
        mech = mech_tls12_master_key_derive(
            CKM_TLS12_MASTER_KEY_DERIVE, bytes(range(32)), bytes(range(32, 64)), CKM_SHA256
        )
        master = template(
            attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            attr_ulong(CKA_VALUE_LEN, 48),
            attr_bool(CKA_TOKEN, False),
        )
        made = CK_OBJECT_HANDLE(0)
        rv = ctx.raw.C_DeriveKey(
            ctx.sh, mech.byref(), key, _template_ptr(master), master.count, byref(made)
        )
        if rv == CKR_OK:
            ctx.raw.C_DestroyObject(ctx.sh, made.value)
        return int(rv)

    _with_and_without(ctx, 48, CKA_DERIVE, derive)


def _sign_without_sign_attr(ctx: ProbeContext) -> None:
    def start(key: int) -> int:
        mech = mech_tls_mac(CKM_TLS12_MAC, CKM_SHA256, 32, 1)
        return int(ctx.raw.C_SignInit(ctx.sh, mech.byref(), key))

    _with_and_without(ctx, 32, CKA_SIGN, start)


_PROBES = {
    "derive_without_derive_attr": _derive_without_derive_attr,
    "sign_without_sign_attr": _sign_without_sign_attr,
}


def _run(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    probe = extra["probe"]
    try:
        handler = _PROBES[probe]
    except KeyError:
        raise ValueError(f"unknown probe {probe!r}") from None
    handler(ctx)


if __name__ == "__main__":
    probe_main(_run, level=Level.LOGIN, bad_arguments=False)
