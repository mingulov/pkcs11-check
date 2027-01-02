"""Probe: a post-quantum key with bad key material, in C_CreateObject or C_UnwrapKey.

The child only measures. It prints one ``FACT:{json}`` line per step, so that what was
seen before a crash still reaches the parent.

``"seed_import"`` (ML-KEM and ML-DSA private key with a bad ``CKA_SEED``):

* ``control_rv`` / ``control_use``: the import of the consistent pair A, and which key the
  imported object behaves as.
* ``import_rv``: the import of the template under test.
* ``seed_bytes``: the length of the ``CKA_SEED`` read back.
* ``seed`` / ``value``: which key the read-back ``CKA_SEED`` and ``CKA_VALUE`` belong to
  (``A``, ``B``, ``other``, ``empty``, or null when it cannot be read).
* ``use`` / ``use_rv``: which key the accepted object behaves as, or the CKR that refused it,
  with ``use_function``.

``"unwrap"`` does the same with C_UnwrapKey. ``kek`` is the AES key, ``ways`` are pairs of a
right and a bad key, each with its wrapped form, and the first pair counts whose right key the
token takes: ``way``. ``kek_rv`` is the refusal of the AES key. ``value`` can be ``given``, for a
bad value that reads back as it was.

All also print ``wrong_output``: ``[function, length]`` of a signature or ciphertext whose
length is not the one of the parameter set. What the module says to it later is no answer
about the key. ``too_small`` is the function that answered CKR_BUFFER_TOO_SMALL. No buffer here is
shorter than the length that the module reported for it.

``"value_import"`` (ML-KEM, ML-DSA and SLH-DSA public or private key with a ``CKA_VALUE``
of another length than the parameter set of the template):

* ``private_rv`` / ``control_rv`` / ``control_use``: the import of the private key, of the
  right key pair, and whether it works. A private key with only its ``CKA_VALUE`` is tried
  first. If that does not work, one with its ``CKA_SEED`` too.
* ``import_rv``: the import of the template under test.
* ``value``: ``given``, ``altered`` or null; ``param``: ``CKA_PARAMETER_SET`` read back.
* ``used``: true when the accepted key performed its operation (signed, verified,
  encapsulated or decapsulated); ``use_rv``: the CKR that refused it; ``used`` false: the
  signature was rejected as invalid.
"""

from __future__ import annotations

import contextlib
import ctypes
import io
import json
from collections.abc import Callable
from typing import Any

from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.recipes import (
    create_object,
    decapsulate_key,
    destroy_quietly,
    encapsulate_key,
    import_pqc_public_key,
    sign_single,
    unwrap_key,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_ENCAPSULATE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_SEED,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKK_AES,
    CKK_ML_DSA,
    CKK_ML_KEM,
    CKK_SLH_DSA,
    CKM_ML_DSA,
    CKM_ML_KEM,
    CKM_SLH_DSA,
    CKO_PRIVATE_KEY,
    CKO_SECRET_KEY,
    CKP_ML_DSA_44,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
    CKP_ML_KEM_512,
    CKP_ML_KEM_768,
    CKP_ML_KEM_1024,
    CKP_SLH_DSA_SHA2_128F,
    CKP_SLH_DSA_SHA2_192F,
    CKP_SLH_DSA_SHAKE_256F,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
)
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

_KEY_TYPES = {
    "ML-KEM": int(CKK_ML_KEM),
    "ML-DSA": int(CKK_ML_DSA),
    "SLH-DSA": int(CKK_SLH_DSA),
}
_USAGE = {"ML-KEM": CKA_DECAPSULATE, "ML-DSA": CKA_SIGN, "SLH-DSA": CKA_SIGN}
_PUBLIC_USAGE = {"ML-KEM": CKA_ENCAPSULATE, "ML-DSA": CKA_VERIFY, "SLH-DSA": CKA_VERIFY}
_SIGNATURES = {"ML-DSA": CKM_ML_DSA, "SLH-DSA": CKM_SLH_DSA}
# The length of a signature (FIPS 204 and 205) or of a ciphertext (FIPS 203).
_OUTPUT_BYTES = {
    ("ML-KEM", int(CKP_ML_KEM_512)): 768,
    ("ML-KEM", int(CKP_ML_KEM_768)): 1088,
    ("ML-KEM", int(CKP_ML_KEM_1024)): 1568,
    ("ML-DSA", int(CKP_ML_DSA_44)): 2420,
    ("ML-DSA", int(CKP_ML_DSA_65)): 3309,
    ("ML-DSA", int(CKP_ML_DSA_87)): 4627,
    ("SLH-DSA", int(CKP_SLH_DSA_SHA2_128F)): 17088,
    ("SLH-DSA", int(CKP_SLH_DSA_SHA2_192F)): 35664,
    ("SLH-DSA", int(CKP_SLH_DSA_SHAKE_256F)): 49856,
}
_OUTPUT_FUNCTIONS = {"ML-KEM": "C_EncapsulateKey", "ML-DSA": "C_Sign", "SLH-DSA": "C_Sign"}
_MESSAGE = b"pkcs11-check seed import"
_SECRET = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_AES,
    CKA_VALUE_LEN: 32,
    CKA_SENSITIVE: False,
    CKA_EXTRACTABLE: True,
}


def _fact(**values: Any) -> None:
    print(f"FACT:{json.dumps(values)}", flush=True)


def _check_output(
    extra: dict[str, Any], output: bytes, *, parameter_set: int | None = None
) -> None:
    """Report an output of the control key that has not the length of its parameter set."""
    family = extra["family"]
    if len(output) != _OUTPUT_BYTES[family, parameter_set or extra["parameter_set"]]:
        _fact(wrong_output=[_OUTPUT_FUNCTIONS[family], len(output)])


def _refused_use(extra: dict[str, Any], exc: CkrAssertionError) -> int:
    """The code with which the use of a key was refused.

    CKR_BUFFER_TOO_SMALL is no refusal. The recipes ask for the length of an output first, so the
    module contradicts its own answer; and C_Verify and C_DecapsulateKey have no such buffer.
    """
    if exc.rv == CKR_BUFFER_TOO_SMALL:
        _fact(too_small=exc.called or exc.operation or _OUTPUT_FUNCTIONS[extra["family"]])
    return int(exc.rv)


def _read(ctx: ProbeContext, key: int, attribute: int) -> bytes | None:
    """Return a byte attribute as the module gives it, or None when it does not."""
    assert ctx.sh is not None
    query = (CK_ATTRIBUTE * 1)()
    query[0].type = attribute
    rv = ctx.raw.C_GetAttributeValue(ctx.sh, key, query, 1)
    if rv != CKR_OK or query[0].ulValueLen == CK_UNAVAILABLE_INFORMATION:
        return None
    # Room for a length far above any PQC key, not for whatever a module may claim.
    size = min(int(query[0].ulValueLen), 1 << 20)
    buffer = (ctypes.c_ubyte * max(size, 1))()
    query[0].pValue = ctypes.cast(buffer, ctypes.c_void_p)
    query[0].ulValueLen = size
    rv = ctx.raw.C_GetAttributeValue(ctx.sh, key, query, 1)
    if rv != CKR_OK or query[0].ulValueLen > size:
        return None
    return bytes(buffer[: query[0].ulValueLen])


def _shared_secret(ctx: ProbeContext, key: int) -> bytes:
    """Return the value of a derived secret and destroy it."""
    assert ctx.sh is not None
    value = _read(ctx, key, CKA_VALUE)
    destroy_quietly(ctx.raw, ctx.sh, key)
    if value is None:
        raise CkrAssertionError("the shared secret cannot be read", int(CKR_ATTRIBUTE_SENSITIVE))
    return value


def _import_private(ctx: ProbeContext, extra: dict[str, Any], parts: dict[str, Any]) -> int:
    family = extra["family"]
    template: dict[int, Any] = {
        CKA_CLASS: CKO_PRIVATE_KEY,
        CKA_KEY_TYPE: _KEY_TYPES[family],
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
        CKA_PARAMETER_SET: extra["parameter_set"],
        _USAGE[family]: True,
    }
    assert ctx.sh is not None
    if "wrapped" in parts:
        del template[CKA_PARAMETER_SET]  # The wrapped key has it.
        mechanism, iv = extra["mechanism"], bytes.fromhex(extra["iv"])
        return unwrap_key(
            ctx.raw,
            ctx.sh,
            extra["kek_handle"],
            bytes.fromhex(parts["wrapped"]),
            mechanism,
            attrs=template,
            mech_param=mech_bytes(mechanism, iv) if iv else None,
        )
    for name, attribute in (("seed", CKA_SEED), ("value", CKA_VALUE)):
        if parts.get(name) is not None:
            template[attribute] = bytes.fromhex(parts[name])
    return create_object(ctx.raw, ctx.sh, template)


def _challenges(
    ctx: ProbeContext, extra: dict[str, Any], owned: list[int]
) -> list[tuple[str, int, bytes, bytes]]:
    """Import the public key of A and B; for ML-KEM also encapsulate to each of them.

    Returns ``(name, public handle, ciphertext, shared secret)`` rows. The keys go to ``owned``.
    """
    family = extra["family"]
    rows = []
    for name in ("a", "b"):
        assert ctx.sh is not None
        public = import_pqc_public_key(
            ctx.raw,
            ctx.sh,
            key_type=_KEY_TYPES[family],
            value=bytes.fromhex(extra[name]["public"]),
            parameter_set=extra["parameter_set"],
            attrs={CKA_ENCAPSULATE if family == "ML-KEM" else CKA_VERIFY: True},
        )
        owned.append(public)
        ciphertext = secret = b""
        if family == "ML-KEM":
            key, ciphertext = encapsulate_key(ctx.raw, ctx.sh, public, CKM_ML_KEM, attrs=_SECRET)
            _check_output(extra, ciphertext)
            secret = _shared_secret(ctx, key)
        rows.append((name.upper(), public, ciphertext, secret))
    return rows


def _behaves_as(
    ctx: ProbeContext,
    extra: dict[str, Any],
    private: int,
    challenges: list[tuple[str, int, bytes, bytes]],
) -> str:
    """Return ``A``, ``B`` or ``neither``: whose public key the private key matches."""
    raw, sh = ctx.raw, ctx.sh
    assert sh is not None
    if extra["family"] == "ML-DSA":
        signature = sign_single(raw, sh, private, CKM_ML_DSA, _MESSAGE)
        _check_output(extra, signature)
        for name, public, _, _ in challenges:
            if verify_single(raw, sh, public, CKM_ML_DSA, _MESSAGE, signature):
                return name
        return "neither"
    for name, _, ciphertext, secret in challenges:
        key = decapsulate_key(raw, sh, private, CKM_ML_KEM, ciphertext, attrs=_SECRET)
        shared = _shared_secret(ctx, key)
        if shared == secret:
            return name
    return "neither"


def _whose(
    ctx: ProbeContext, extra: dict[str, Any], key: int, name: str
) -> tuple[str | None, int | None]:
    """Return which key a read-back attribute belongs to, and its length."""
    found = _read(ctx, key, CKA_SEED if name == "seed" else CKA_VALUE)
    if found is None:
        return None, None
    if not found:
        return "empty", 0
    for owner in ("a", "b"):
        if found.hex() == extra[owner][name]:
            return owner.upper(), len(found)
    given = name == "value" and found.hex() == extra["template"]["value"]
    return "given" if given else "other", len(found)


def _run_unwrap(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    template: dict[int, Any] = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_AES,
        CKA_TOKEN: False,
        CKA_VALUE: bytes.fromhex(extra["kek"]),
        CKA_UNWRAP: True,
    }
    try:
        kek = create_object(ctx.raw, ctx.sh, template)
    except CkrAssertionError as exc:
        _fact(kek_rv=int(exc.rv))
        return
    try:
        _try_ways(ctx, {**extra, "kek_handle": kek}, extra["ways"])
    finally:
        destroy_quietly(ctx.raw, ctx.sh, kek)


def _run_seed_import(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    control_parts = dict(extra["a"])
    if extra["template"].get("value") is None:
        control_parts["value"] = None
    _try_ways(ctx, extra, [(control_parts, extra["template"])])


def _try_ways(
    ctx: ProbeContext, extra: dict[str, Any], ways: list[tuple[dict[str, Any], dict[str, Any]]]
) -> None:
    """Import a right key and then the bad one, in the first way in which the right one works."""
    raw, sh = ctx.raw, ctx.sh
    assert sh is not None, "probe requires a session (Level.LOGIN)"
    owned: list[int] = []
    try:
        for number, (right, bad) in enumerate(ways):
            try:
                control = _import_private(ctx, extra, right)
            except CkrAssertionError as exc:
                _fact(control_rv=int(exc.rv))
                continue
            extra = {**extra, "template": bad}
            _fact(way=number)
            break
        else:
            return
        owned.append(control)
        _fact(control_rv=int(CKR_OK))
        try:
            challenges = _challenges(ctx, extra, owned)
            _fact(control_use=_behaves_as(ctx, extra, control, challenges))
        except CkrAssertionError as exc:
            _fact(control_use_rv=_refused_use(extra, exc), control_use_function=exc.called)
            return

        try:
            key = _import_private(ctx, extra, extra["template"])
        except CkrAssertionError as exc:
            _fact(import_rv=int(exc.rv))
            return
        owned.append(key)
        _fact(import_rv=int(CKR_OK))
        seed, seed_bytes = _whose(ctx, extra, key, "seed")
        _fact(seed=seed, seed_bytes=seed_bytes, value=_whose(ctx, extra, key, "value")[0])
        try:
            _fact(use=_behaves_as(ctx, extra, key, challenges))
        except CkrAssertionError as exc:
            _fact(use_rv=_refused_use(extra, exc), use_function=exc.called or exc.operation)
    finally:
        for handle in owned:
            destroy_quietly(raw, sh, handle)


def _import_public(ctx: ProbeContext, family: str, parameter_set: int, value: str) -> int:
    assert ctx.sh is not None
    return import_pqc_public_key(
        ctx.raw,
        ctx.sh,
        key_type=_KEY_TYPES[family],
        value=bytes.fromhex(value),
        parameter_set=parameter_set,
        attrs={_PUBLIC_USAGE[family]: True},
    )


def _ulong(ctx: ProbeContext, key: int, attribute: int) -> int | None:
    found = _read(ctx, key, attribute)
    if found is None or len(found) != ctypes.sizeof(CK_ULONG):
        return None
    return int(CK_ULONG.from_buffer_copy(found).value)


def _value_control(
    ctx: ProbeContext, extra: dict[str, Any], owned: list[int]
) -> tuple[list[bytes], bytes]:
    """Import the right key pair and use it.

    Returns the ciphertexts to try on a private key, and the signature to try on a public
    key.
    """
    raw, sh = ctx.raw, ctx.sh
    assert sh is not None
    family = extra["family"]
    pair = extra["key"]
    private = _import_private(ctx, extra, {"value": pair["value"], "seed": extra.get("seed")})
    owned.append(private)
    _fact(private_rv=int(CKR_OK))
    public = _import_public(ctx, family, extra["parameter_set"], pair["public"])
    owned.append(public)
    _fact(control_rv=int(CKR_OK))
    if family != "ML-KEM":
        signature = sign_single(raw, sh, private, _SIGNATURES[family], _MESSAGE)
        _check_output(extra, signature)
        works = verify_single(raw, sh, public, _SIGNATURES[family], _MESSAGE, signature)
        _fact(control_use=works)
        return [], signature
    key, ciphertext = encapsulate_key(raw, sh, public, CKM_ML_KEM, attrs=_SECRET)
    _check_output(extra, ciphertext)
    secret = _shared_secret(ctx, key)
    key = decapsulate_key(raw, sh, private, CKM_ML_KEM, ciphertext, attrs=_SECRET)
    _fact(control_use=_shared_secret(ctx, key) == secret)
    ciphertexts = [ciphertext]
    other = extra.get("labelled_key")
    if other is not None:
        # A ciphertext of the set the template names, in case the module follows the label.
        try:
            public = _import_public(ctx, family, extra["labelled"], other["public"])
            owned.append(public)
            key, ciphertext = encapsulate_key(raw, sh, public, CKM_ML_KEM, attrs=_SECRET)
            destroy_quietly(raw, sh, key)
            _check_output(extra, ciphertext, parameter_set=extra["labelled"])
            ciphertexts.append(ciphertext)
        except CkrAssertionError as exc:
            _refused_use(extra, exc)  # Any other code: the token may not support that set.
    return ciphertexts, b""


def _use_bad_key(
    ctx: ProbeContext,
    extra: dict[str, Any],
    key: int,
    ciphertexts: list[bytes],
    signature: bytes,
) -> None:
    """Report whether the key that should not exist performs its operation."""
    raw, sh = ctx.raw, ctx.sh
    assert sh is not None
    family = extra["family"]
    public = extra["object_class"] == "public"
    try:
        if family != "ML-KEM":
            mechanism = _SIGNATURES[family]
            if public:
                _fact(used=verify_single(raw, sh, key, mechanism, _MESSAGE, signature))
            else:
                sign_single(raw, sh, key, mechanism, _MESSAGE)
                _fact(used=True)
            return
        if public:
            secret, _ = encapsulate_key(raw, sh, key, CKM_ML_KEM, attrs=_SECRET)
            destroy_quietly(raw, sh, secret)
            _fact(used=True)
            return
        refused: CkrAssertionError | None = None
        for ciphertext in ciphertexts:
            try:
                secret = decapsulate_key(raw, sh, key, CKM_ML_KEM, ciphertext, attrs=_SECRET)
            except CkrAssertionError as exc:
                refused = exc
                continue
            destroy_quietly(raw, sh, secret)
            _fact(used=True)
            return
        assert refused is not None
        raise refused
    except CkrAssertionError as exc:
        _fact(use_rv=_refused_use(extra, exc))


def _run_value_import(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    raw, sh = ctx.raw, ctx.sh
    assert sh is not None, "probe requires a session (Level.LOGIN)"
    owned: list[int] = []
    try:
        try:
            try:
                ciphertexts, signature = _value_control(ctx, extra, owned)
            except CkrAssertionError:
                if not extra["key"].get("seed"):  # SLH-DSA has none.
                    raise
                # "Tokens may reject creation requests that only specify one of these values. For
                # highest compatibility applications should set both" (v3.2, 6.67.3 and 6.68.3).
                extra = {**extra, "seed": extra["key"]["seed"]}
                _fact(private_rv=None, control_rv=None)
                ciphertexts, signature = _value_control(ctx, extra, owned)
        except CkrAssertionError as exc:
            # Before the control_rv fact this is the import; after it, the use.
            _fact(control_failed_rv=_refused_use(extra, exc))
            return

        family = extra["family"]
        try:
            if extra["object_class"] == "public":
                key = _import_public(ctx, family, extra["labelled"], extra["bad_value"])
            else:
                key = _import_private(
                    ctx,
                    {**extra, "parameter_set": extra["labelled"]},
                    {"value": extra["bad_value"], "seed": extra.get("seed")},
                )
        except CkrAssertionError as exc:
            _fact(import_rv=int(exc.rv))
            return
        owned.append(key)
        _fact(import_rv=int(CKR_OK))
        found = _read(ctx, key, CKA_VALUE)
        value = None
        if found is not None:
            value = "given" if found.hex() == extra["bad_value"] else "altered"
        _fact(value=value, param=_ulong(ctx, key, CKA_PARAMETER_SET))
        _use_bad_key(ctx, extra, key, ciphertexts, signature)
    finally:
        for handle in owned:
            destroy_quietly(raw, sh, handle)


_DISPATCH: dict[str, Callable[[ProbeContext, dict[str, Any]], None]] = {
    "seed_import": _run_seed_import,
    "unwrap": _run_unwrap,
    "value_import": _run_value_import,
}


def measure(raw: Any, sh: int, slot_id: int, extra: dict[str, Any]) -> dict[str, Any]:
    """The same in this process, for a test without a child. All facts together."""
    ctx, out = ProbeContext(raw, sh, slot_id, lambda: None, ""), io.StringIO()
    with contextlib.redirect_stdout(out):
        _main(ctx, extra)
    return facts_in(out.getvalue())


def facts_in(stdout: str) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    for line in stdout.splitlines():
        if line.startswith("FACT:"):
            facts.update(json.loads(line.removeprefix("FACT:")))
    return facts


def _main(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    probe: str = extra["probe"]
    handler = _DISPATCH.get(probe)
    if handler is None:
        raise ValueError(f"pqc_import probe: unknown 'probe' value {probe!r}")
    handler(ctx, extra)


if __name__ == "__main__":
    probe_main(_main, level=Level.LOGIN)
