"""One real key for a raw probe, so that the fault it is about is the only one in its request.

A module may look at the key first. With key handle 0 it rightly answers that the handle is
invalid, and never comes to the NULL pointer or the wrong mechanism that the test is about: a
crash behind the key lookup would stay hidden. So the probe makes a key that fits its request.

A token need not offer that key. Then the probe goes on with handle 0 and tells its parent,
which accepts the code for the handle as well and notes it.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.pack import attr_ulong
from pkcs11_check.raw.recipes import gen_keypair, gen_secret_key
from pkcs11_check.raw.rv import NO_REASON_RVS, CkrAssertionError, is_undefined_ckr, refusal_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_ENCAPSULATE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKO_SECRET_KEY,
    CKP_ML_KEM_768,
)
from pkcs11_check.testcases._probes._emit import emit_setup_refused

if TYPE_CHECKING:
    from pkcs11_check.testcases._probes.session import ProbeContext

#: A complete template for a new secret key, with which only the other arguments can be wrong.
SECRET_KEY: dict[Any, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_AES,
    CKA_VALUE_LEN: 32,
    CKA_TOKEN: False,
}
#: The length of a ciphertext for the keys of `probe_ml_kem_keys`.
ML_KEM_CIPHERTEXT_LEN = 1088
#: Printed by a probe without a key: the function that did not make it, and its code.
NO_KEY_PREFIX = "NO_KEY:"
_NO_KEY = re.compile(rf"^{NO_KEY_PREFIX}(C_\w+):(0x[0-9a-f]+)$", re.MULTILINE)


def _make[Keys: (int, tuple[int, int])](
    function: str, make: Callable[[], Keys], without: Keys
) -> Keys | None:
    """What ``make`` gives, ``without`` if the token does not offer it, or None after a fault.

    ``function`` is the call that ``make`` makes. A fault is an undefined code or an error
    without a reason: it ends the probe, and the parent judges it.
    """
    try:
        return make()
    except CkrAssertionError as exc:
        if is_undefined_ckr(exc.rv) or exc.rv in NO_REASON_RVS:
            emit_setup_refused(function, exc.rv)
            return None
        print(f"{NO_KEY_PREFIX}{function}:0x{exc.rv:08x}", flush=True)
        return without


def probe_aes_key(ctx: ProbeContext, *uses: int) -> int | None:
    """An AES session key for which the attributes ``uses`` are true, 0, or None: see `_make`."""
    assert ctx.sh is not None
    sh = ctx.sh
    attrs: dict[Any, Any] = {CKA_KEY_TYPE: CKK_AES, CKA_VALUE_LEN: 32, CKA_TOKEN: False}
    attrs |= dict.fromkeys(uses, True)
    return _make("C_GenerateKey", lambda: gen_secret_key(ctx.raw, sh, CKM_AES_KEY_GEN, attrs), 0)


def probe_ml_kem_keys(ctx: ProbeContext) -> tuple[int, int] | None:
    """The public and the private key of an ML-KEM-768 session key pair: see `_make`."""
    assert ctx.sh is not None
    sh = ctx.sh
    public = [attr_ulong(CKA_PARAMETER_SET, CKP_ML_KEM_768)]
    return _make(
        "C_GenerateKeyPair",
        lambda: gen_keypair(
            ctx.raw,
            sh,
            CKM_ML_KEM_KEY_PAIR_GEN,
            public,
            [],
            {CKA_ENCAPSULATE: True, CKA_TOKEN: False},
            {CKA_DECAPSULATE: True, CKA_TOKEN: False, CKA_EXTRACTABLE: False},
        ),
        (0, 0),
    )


def used_a_real_key(stdout: str) -> bool:
    """Whether the probe with this output had a key. If not, the report says why."""
    found = _NO_KEY.search(stdout)
    if found is None:
        return True
    function, code = found[1], int(found[2], 16)
    note(
        f"{function} made no key for this test ({refusal_name(code)}): it used key handle 0, so "
        "a module that looks at the key first was not tested any further",
        ComplianceLevel.STANDARD,
        reference=f"PKCS#11 {function}",
    )
    return False
