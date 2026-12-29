"""Checked standard AES transport and the corresponding independent cipher directions."""

from ctypes import byref
from dataclasses import replace
from typing import Literal

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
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
    refusal_kind,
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
    if variant in ("pad", "pkcs7", "pkcs7-16"):
        # PKCS #11 v3.0 defined legacy PAD as PKCS #7 before AES-KW. Later
        # revisions deprecated PAD, and define the explicit PKCS7 ID on
        # 8-byte semiblocks. KWP is RFC 5649 and never enters this branch;
        # it is also what v2.40 meant by PAD. v3.0 names no block size for
        # PAD, so a module can also fill up to the 16 bytes of an AES block.
        padder = padding.PKCS7(128 if variant == "pkcs7-16" else 64).padder()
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
    forms: dict[str, bytes] | None = None,
) -> None:
    """``forms`` names every output that the standard allows, if there are several."""
    session = objects.session
    raw, sh = session.raw, session.sh
    target_observation = CryptoObservation(
        obs.operation,
        obs.mechanism,
        {"key_bits": 8 * len(_WRAP_TARGET), "key_usage": "wrap-target"},
        obs.oracle_id,
        obs.record_property,
        import_key_encoding="aes",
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
    actual = bytes(buf[: size.value]) if size.value <= capacity else None
    form = next((name for name, value in (forms or {}).items() if value == actual), None)
    if form is not None:
        facts["wrap_padding"] = form
    matches = actual == expected or form is not None
    obs.complete(comparison="match" if matches else "mismatch", facts=facts)


def _unwrap(
    objects: OwnedObjects,
    obs: CryptoObservation,
    kek: int,
    wrapped: bytes,
    *,
    params: PackedMechanism | None = None,
    supply_length: bool = False,
    other_forms: dict[str, bytes] | None = None,
) -> None:
    """``other_forms`` are the inputs to offer, by mode, if the module refuses the first one.

    A module may cleanly refuse a form that it does not use. Any other answer goes into the
    report, also if a later form works. If none works, such an answer comes before a refusal.
    """
    session = objects.session
    attrs = {**_AES_EFFECT}
    if supply_length:
        attrs[ck.CKA_VALUE_LEN] = len(_WRAP_TARGET)

    def unwrap(data: bytes) -> int:
        return objects.add(
            lambda: unwrap_key(
                session.raw, session.sh, kek, data, obs.mechanism, attrs, mech_param=params
            )
        )

    tries = [(obs, wrapped)]
    for mode, data in (other_forms or {}).items():
        changed = {**obs.parameters, "mode": mode, "input_length": len(data)}
        tries.append((replace(obs, parameters=changed), data))
    key = None
    refused: list[tuple[CryptoObservation, CkrAssertionError]] = []
    for form, data in tries:
        try:
            key = unwrap(data)
            break
        except CkrAssertionError as exc:
            refused.append((form, exc))
    unexpected = [
        (each, answer)
        for each, answer in refused
        if refusal_kind(int(answer.rv), "C_UnwrapKey", _UNWRAP_REFUSALS) is None
    ]
    ended_by = None if key is not None else (unexpected or refused)[0]
    for each, answer in unexpected:
        if ended_by is None or answer is not ended_by[1]:
            each.keep_answer(int(answer.rv), "C_UnwrapKey")
    if key is not None:
        measure_produced_aes_effect(objects, form, key, _WRAP_TARGET)
    elif ended_by is not None:
        each, answer = ended_by
        if not each.refusal_if_measured(
            int(answer.rv), "C_UnwrapKey", extra_rejections=_UNWRAP_REFUSALS
        ):
            raise answer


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
    # PKCS #11 v2.40 calls the legacy PAD mechanism "RFC5649", v3.0 pads with PKCS #7 instead,
    # without a block size, and v3.1 only deprecates it. Each of these forms follows the standard.
    others = {}
    if variant == "pad" and direction in ("wrap", "unwrap"):
        others = {
            "rfc5649": _host_wrapped("kwp", data),
            "pkcs7-16": _host_wrapped("pkcs7-16", data),
        }
    if direction == "wrap":
        forms = {"pkcs7": wrapped, **others} if others else None
        _wrap(disposable_objects, obs, kek, wrapped, capacity, forms=forms)
    elif direction == "unwrap":
        by_mode = {f"{variant}-{form}": value for form, value in others.items()}
        _unwrap(disposable_objects, obs, kek, wrapped, other_forms=by_mode)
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
    mechanism: ck.CKM, mode: str, iv: bytes
) -> tuple[PackedMechanism, modes.ECB | modes.CBC | modes.CTR, bytes]:
    data = _WRAP_TARGET
    if mode == "ecb":
        return mech_simple(mechanism), modes.ECB(), data  # nosec B305
    if mode == "ctr":
        # One fixture call with a fixed-width initial counter; never used as
        # a general-purpose encryption configuration.
        return mech_ctr(mechanism, bits=128, cb=iv), modes.CTR(iv), data
    if mode == "cbc-pad":
        pad = padding.PKCS7(8 * len(iv)).padder()
        data = pad.update(data) + pad.finalize()
    return mech_bytes(mechanism, iv), modes.CBC(iv), data


@pytest.mark.parametrize("mode", tuple(_CLASSIC_AES))
@pytest.mark.parametrize("direction", ("wrap", "unwrap"))
def test_classic_aes_transport(
    disposable_objects: OwnedObjects, record_property: RecordProperty, mode: str, direction: str
) -> None:
    """Check core AES transport directions independently of cipher-only operations."""
    _classic_transport(
        disposable_objects,
        record_property,
        _CLASSIC_AES[mode],
        mode,
        direction,
        family="aes",
        algorithm=algorithms.AES(_WRAP_KEK),
        raw_key=_WRAP_KEK,
        key_type=ck.CKK_AES,
    )


_CLASSIC_DES = {
    "des-ecb": ck.CKM_DES_ECB,
    "des-cbc": ck.CKM_DES_CBC,
    "des-cbc-pad": ck.CKM_DES_CBC_PAD,
    "des3-cbc": ck.CKM_DES3_CBC,
    "des3-cbc-pad": ck.CKM_DES3_CBC_PAD,
}
_DES_KEYS = {
    "des": (ck.CKK_DES, bytes.fromhex("133457799bbcdff1")),
    "des3": (ck.CKK_DES3, bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123")),
}


@pytest.mark.parametrize("case", tuple(_CLASSIC_DES))
@pytest.mark.parametrize("direction", ("wrap", "unwrap"))
def test_classic_des_transport(
    disposable_objects: OwnedObjects, record_property: RecordProperty, case: str, direction: str
) -> None:
    """Fixed positive interoperability checks for documented historical mechanisms."""
    family, mode = case.split("-", 1)
    key_type, key = _DES_KEYS[family]
    oracle_key = key * 3 if family == "des" else key
    _classic_transport(
        disposable_objects,
        record_property,
        _CLASSIC_DES[case],
        mode,
        direction,
        family=family,
        algorithm=TripleDES(oracle_key),
        raw_key=key,
        key_type=key_type,
    )


def _classic_transport(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    mech: ck.CKM,
    mode: str,
    direction: str,
    *,
    family: str,
    algorithm: algorithms.AES | TripleDES,
    raw_key: bytes,
    key_type: ck.CKK,
) -> None:
    s = disposable_objects.session
    iv = _CLASSIC_IV[: algorithm.block_size // 8]
    wrap = direction == "wrap"
    operation = "C_WrapKey" if wrap else "C_UnwrapKey"
    capacity = 32
    # The unpadded fixed 16-byte AES fixture is already block-aligned. For
    # CBC-PAD the recovered length is encoded in the PKCS padding instead.
    obs = CryptoObservation(
        operation=operation,
        mechanism=mech,
        parameters={
            "key_bits": 8 * len(raw_key),
            "key_usage": direction,
            "key_encoding": family,
            "target_key_bits": 8 * len(_WRAP_TARGET),
            "mode": "ctr128" if mode == "ctr" else mode,
            "iv_length": 0 if mode == "ecb" else len(iv),
            "mechanism_parameters": "null" if mode == "ecb" else "explicit",
            "output_buffer": "single-bounded" if wrap else "new-session-key",
        },
        oracle_id=f"host-{family}-{mode}-fixed-secret-{direction}",
        record_property=record_property,
        call_shape="sequence" if not wrap else "single",
    )
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(
        s, "C_GetMechanismInfo", "C_CreateObject", "C_DestroyObject", operation, check_flag=True
    )
    packed, host_mode, host_data = _classic_cipher(mech, mode, iv)
    try:
        # Fixed, case-owned public fixture only.
        enc = Cipher(algorithm, host_mode).encryptor()  # nosec B305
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
            key_type,
            raw_key,
            {**_OWNED, (ck.CKA_WRAP if wrap else ck.CKA_UNWRAP): True},
        ),
    )
    if wrap:
        _wrap(disposable_objects, obs, kek, checked, capacity, params=packed)
    else:
        _unwrap(
            disposable_objects, obs, kek, checked, params=packed, supply_length=mode != "cbc-pad"
        )
