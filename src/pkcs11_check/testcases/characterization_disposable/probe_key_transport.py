"""Checked standard AES transport and the corresponding independent cipher directions."""

from ctypes import byref
from typing import Literal

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import keywrap, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes, mech_ctr, mech_simple
from pkcs11_check.raw.recipes import import_secret_key, unwrap_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization._measure import (
    PublicFields,
    RecordProperty,
    unexpected_return,
)
from pkcs11_check.testcases.characterization_disposable._cipher import cipher_once
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable._key_effect import (
    measure_produced_aes_effect,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import (
    _AES_EFFECT,
    _OWNED,
    _UNWRAP_REFUSALS,
    _WRAP_KEK,
    _WRAP_REFUSALS,
    _WRAP_TARGET,
)

type Direction = Literal["wrap", "unwrap", "encrypt", "decrypt"]

_VARIANTS = {
    "kw": (ck.CKM_AES_KEY_WRAP, "rfc3394"),
    "pad": (ck.CKM_AES_KEY_WRAP_PAD, "pkcs11-v3.0-legacy-pad"),
    "kwp": (ck.CKM_AES_KEY_WRAP_KWP, "rfc5649"),
    "pkcs7": (ck.CKM_AES_KEY_WRAP_PKCS7, "pkcs11-pkcs7-semiblock"),
}
_CALLS = {
    "wrap": ("C_WrapKey", ck.CKA_WRAP, ()),
    "unwrap": ("C_UnwrapKey", ck.CKA_UNWRAP, ()),
    "encrypt": ("C_Encrypt", ck.CKA_ENCRYPT, ("C_EncryptInit",)),
    "decrypt": ("C_Decrypt", ck.CKA_DECRYPT, ("C_DecryptInit",)),
}
_CASES = (
    *((variant, "wrap") for variant in _VARIANTS),
    *((variant, "unwrap") for variant in _VARIANTS),
    *((variant, "encrypt") for variant in _VARIANTS if variant != "pad"),
    *((variant, "decrypt") for variant in _VARIANTS if variant != "pad"),
)


def _host_wrapped(variant: str, data: bytes) -> bytes:
    if variant == "kwp":
        return keywrap.aes_key_wrap_with_padding(_WRAP_KEK, data)
    if variant in ("pad", "pkcs7"):
        # PKCS #11 v3.0 defined legacy PAD as PKCS #7 before AES-KW. Later
        # revisions deprecated PAD, and define the explicit PKCS7 ID on
        # 8-byte semiblocks. KWP is RFC 5649 and never enters this branch.
        padder = padding.PKCS7(64).padder()
        data = padder.update(data) + padder.finalize()
    return keywrap.aes_key_wrap(_WRAP_KEK, data)


def _wrap(
    objects: OwnedObjects,
    obs: CryptoObservation,
    kek: int,
    expected: bytes,
    capacity: int,
    *,
    params: PackedMechanism | None = None,
) -> None:
    session = objects.session
    raw, sh = session.raw, session.sh
    target_observation = CryptoObservation(
        obs.operation,
        obs.mechanism,
        {**obs.parameters, "key_usage": "wrap-target"},
        obs.oracle_id,
        obs.record_property,
    )
    target = target_observation.import_handle(
        objects,
        lambda: import_secret_key(
            raw, sh, ck.CKK_AES, _WRAP_TARGET, {**_OWNED, ck.CKA_EXTRACTABLE: True}
        ),
    )
    packed = params if params is not None else mech_simple(obs.mechanism)
    buf = (ck.CK_BYTE * capacity)()
    size = ck.CK_ULONG(capacity)
    rv = int(raw.C_WrapKey(sh, packed.byref(), kek, target, buf, byref(size)))
    facts: PublicFields = {"returned_length": int(size.value), "output_pointer_present": True}
    if rv != ck.CKR_OK:
        if not obs.refusal_if_measured(
            rv, "C_WrapKey", facts=facts, extra_rejections=_WRAP_REFUSALS
        ):
            raise unexpected_return("C_WrapKey", rv)
        return
    matches = size.value <= capacity and expected == bytes(buf[: size.value])
    obs.complete(comparison="match" if matches else "mismatch", facts=facts)


def _unwrap(
    objects: OwnedObjects,
    obs: CryptoObservation,
    kek: int,
    wrapped: bytes,
    *,
    params: PackedMechanism | None = None,
    supply_length: bool = False,
) -> None:
    session = objects.session
    attrs = {**_AES_EFFECT}
    if supply_length:
        attrs[ck.CKA_VALUE_LEN] = len(_WRAP_TARGET)
    try:
        key = objects.add(
            lambda: unwrap_key(
                session.raw, session.sh, kek, wrapped, obs.mechanism, attrs, mech_param=params
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(
            int(exc.rv), "C_UnwrapKey", extra_rejections=_UNWRAP_REFUSALS
        ):
            raise
        return
    measure_produced_aes_effect(objects, obs, key, _WRAP_TARGET)


@pytest.mark.parametrize(("variant", "direction"), _CASES)
def test_aes_transport_direction(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    variant: str,
    direction: Direction,
) -> None:
    session = disposable_objects.session
    mechanism, specification = _VARIANTS[variant]
    operation, usage, init = _CALLS[direction]
    if direction in ("wrap", "unwrap"):
        data = _WRAP_TARGET
    else:
        data = bytes(range(16 if variant == "kw" else 20))
    # Both sides have a bounded unambiguous single-call capacity; use one
    # pointer-backed data call, not a second result as proof of the first.
    capacity = 64
    obs = CryptoObservation(
        operation=operation,
        mechanism=mechanism,
        parameters={
            "key_bits": 128,
            "key_usage": direction,
            "key_encoding": "aes",
            "message_length": len(data),
            "mode": variant,
            "output_buffer": "single-bounded" if direction != "unwrap" else "new-session-key",
            "mechanism_parameters": "null",
        },
        oracle_id=f"host-{specification}-{direction}",
        record_property=record_property,
        call_shape="sequence" if direction == "unwrap" else "single",
    )
    if direction in ("wrap", "unwrap"):
        obs.parameters["target_key_bits"] = 128
    if direction != "unwrap":
        obs.parameters["output_capacity"] = capacity
        obs.parameters["check_method"] = "independent_implementation"
    else:
        obs.parameters["effect"] = "aes-ecb-known-answer"
    obs.no_operation_if_unadvertised(session)
    obs.require_functions(
        session,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        *init,
        operation,
        check_flag=True,
    )
    try:
        wrapped = _host_wrapped(variant, data)
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    obs.parameters["input_length"] = len(wrapped if direction in ("decrypt", "unwrap") else data)
    kek = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            session.raw, session.sh, ck.CKK_AES, _WRAP_KEK, {**_OWNED, usage: True}
        ),
    )
    if direction == "wrap":
        _wrap(disposable_objects, obs, kek, wrapped, capacity)
    elif direction == "unwrap":
        _unwrap(disposable_objects, obs, kek, wrapped)
    else:
        supplied, reference = (data, wrapped) if direction == "encrypt" else (wrapped, data)
        cipher_once(
            session,
            obs,
            kek,
            mech_simple(mechanism),
            supplied,
            capacity,
            lambda actual: actual == reference,
        )


_CLASSIC_AES = {
    "ecb": ck.CKM_AES_ECB,
    "cbc": ck.CKM_AES_CBC,
    "cbc-pad": ck.CKM_AES_CBC_PAD,
    "ctr": ck.CKM_AES_CTR,
}
_CLASSIC_IV = bytes(range(96, 112))


def _classic_cipher(
    mechanism: ck.CKM, mode: str
) -> tuple[PackedMechanism, modes.ECB | modes.CBC | modes.CTR, bytes]:
    data = _WRAP_TARGET
    if mode == "ecb":
        return mech_simple(mechanism), modes.ECB(), data
    if mode == "ctr":
        # One fixture call with a fixed-width initial counter; never used as
        # a general-purpose encryption configuration.
        return mech_ctr(mechanism, bits=128, cb=_CLASSIC_IV), modes.CTR(_CLASSIC_IV), data
    if mode == "cbc-pad":
        pad = padding.PKCS7(128).padder()
        data = pad.update(data) + pad.finalize()
    return mech_bytes(mechanism, _CLASSIC_IV), modes.CBC(_CLASSIC_IV), data


@pytest.mark.parametrize("mode", tuple(_CLASSIC_AES))
@pytest.mark.parametrize("direction", ("wrap", "unwrap"))
def test_classic_aes_transport(
    disposable_objects: OwnedObjects, record_property: RecordProperty, mode: str, direction: str
) -> None:
    """Check core AES transport directions independently of cipher-only operations."""
    s = disposable_objects.session
    mech = _CLASSIC_AES[mode]
    wrap = direction == "wrap"
    operation = "C_WrapKey" if wrap else "C_UnwrapKey"
    capacity = 32
    # The unpadded fixed 16-byte AES fixture is already block-aligned. For
    # CBC-PAD the recovered length is encoded in the PKCS padding instead.
    obs = CryptoObservation(
        operation=operation,
        mechanism=mech,
        parameters={
            "key_bits": 128,
            "key_usage": direction,
            "key_encoding": "aes",
            "target_key_bits": 8 * len(_WRAP_TARGET),
            "mode": "ctr128" if mode == "ctr" else mode,
            "iv_length": 0 if mode == "ecb" else len(_CLASSIC_IV),
            "mechanism_parameters": "null" if mode == "ecb" else "explicit",
            "output_buffer": "single-bounded" if wrap else "new-session-key",
        },
        oracle_id=f"host-aes-{mode}-fixed-secret-{direction}",
        record_property=record_property,
        call_shape="sequence" if not wrap else "single",
    )
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(
        s, "C_GetMechanismInfo", "C_CreateObject", "C_DestroyObject", operation, check_flag=True
    )
    packed, host_mode, host_data = _classic_cipher(mech, mode)
    try:
        # Fixed, case-owned public fixture only.
        enc = Cipher(algorithms.AES(_WRAP_KEK), host_mode).encryptor()  # nosec B305
        checked = enc.update(host_data) + enc.finalize()
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
        return
    obs.parameters["input_length"] = len(_WRAP_TARGET if wrap else checked)
    if wrap:
        obs.parameters.update(output_capacity=capacity, check_method="independent_implementation")
    else:
        obs.parameters["effect"] = "aes-ecb-known-answer"
    kek = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            s.raw,
            s.sh,
            ck.CKK_AES,
            _WRAP_KEK,
            {**_OWNED, (ck.CKA_WRAP if wrap else ck.CKA_UNWRAP): True},
        ),
    )
    if wrap:
        _wrap(disposable_objects, obs, kek, checked, capacity, params=packed)
    else:
        _unwrap(
            disposable_objects, obs, kek, checked, params=packed, supply_length=mode != "cbc-pad"
        )
