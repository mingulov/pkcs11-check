"""PKCS #11 3.2 positive GCM/CCM authenticated transport of an owned AES fixture."""

from ctypes import addressof, byref
from secrets import token_bytes

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_ccm_message, mech_gcm_message
from pkcs11_check.raw.recipes import import_secret_key, unwrap_key_authenticated
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization._measure import (
    PublicFields,
    RecordProperty,
    unexpected_return,
)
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
from pkcs11_check.testcases.characterization_disposable._session_guard import (
    _AUTH_IV_OCTETS,
    _AUTH_KEY_OCTETS,
    _AUTH_TAG_OCTETS,
    authenticated_transport_abi,
    authenticated_transport_selected,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import (
    _AES_EFFECT,
    _OWNED,
    _UNWRAP_REFUSALS,
    _WRAP_REFUSALS,
    _WRAP_TARGET,
)

_AAD = b"profile-aead-wrap"
_FORMS = {
    "gcm": (ck.CKM_AES_GCM, AESGCM, "CK_GCM_MESSAGE_PARAMS"),
    "ccm": (ck.CKM_AES_CCM, AESCCM, "CK_CCM_MESSAGE_PARAMS"),
}


def _message_params(mechanism: ck.CKM, nonce: bytes) -> tuple[PackedMechanism, str]:
    if mechanism == ck.CKM_AES_GCM:
        return mech_gcm_message(mechanism, nonce, iv_generator=ck.CKG_NO_GENERATE), "tag"
    return mech_ccm_message(mechanism, nonce, nonce_generator=ck.CKG_NO_GENERATE), "mac"


def _tag_points_to_original_storage(packed: PackedMechanism, name: str) -> bool:
    storage, width = packed.buffer_storage(name)
    ptr = packed.params.pTag if name == "tag" else packed.params.pMAC
    return (
        width == _AUTH_TAG_OCTETS
        and packed.ck.pParameter == addressof(packed.params)
        and ptr == addressof(storage)
    )


def _prepare_tag(packed: PackedMechanism, name: str, payload: bytes) -> None:
    if len(payload) != _AUTH_TAG_OCTETS or not _tag_points_to_original_storage(packed, name):
        raise RuntimeError("Authenticated transport lost its owned tag backing")
    storage, width = packed.buffer_storage(name)
    storage[:width] = payload


def _different(data: bytes) -> bytes:
    # Every unchanged byte in the prefilled buffer must cause a mismatch.
    return bytes(b ^ 0xFF for b in data)


def _wrap(
    objects: OwnedObjects,
    obs: CryptoObservation,
    kek: int,
    packed: PackedMechanism,
    buffer_name: str,
    expected_ct: bytes,
    expected_tag: bytes,
) -> None:
    s = objects.session
    target = CryptoObservation(
        obs.operation,
        obs.mechanism,
        {"key_type": "CKK_AES", "key_bits": 128, "key_usage": "wrap-target"},
        obs.oracle_id,
        obs.record_property,
        import_key_encoding="aes",
    ).import_handle(
        objects,
        lambda: import_secret_key(
            s.raw, s.sh, ck.CKK_AES, _WRAP_TARGET, {**_OWNED, ck.CKA_EXTRACTABLE: True}
        ),
    )
    _prepare_tag(packed, buffer_name, _different(expected_tag))
    out = (ck.CK_BYTE * _AUTH_KEY_OCTETS).from_buffer_copy(_different(expected_ct))
    count = ck.CK_ULONG(_AUTH_KEY_OCTETS)
    aad = (ck.CK_BYTE * len(_AAD)).from_buffer_copy(_AAD)
    rv = int(
        s.raw.C_WrapKeyAuthenticated(
            s.sh, packed.byref(), kek, target, aad, len(aad), out, byref(count)
        )
    )
    facts: PublicFields = {"output_pointer_present": True}
    if rv != ck.CKR_OK:
        if not obs.refusal_if_measured(
            rv, obs.operation, facts=facts, extra_rejections=_WRAP_REFUSALS
        ):
            raise unexpected_return(obs.operation, rv)
        return
    facts["returned_length"] = int(count.value)
    matches = (
        count.value == _AUTH_KEY_OCTETS
        and bytes(out) == expected_ct
        and _tag_points_to_original_storage(packed, buffer_name)
        and packed.buffer_bytes(buffer_name) == expected_tag
    )
    obs.complete(comparison="match" if matches else "mismatch", facts=facts)


def _unwrap(
    objects: OwnedObjects,
    obs: CryptoObservation,
    kek: int,
    packed: PackedMechanism,
    buffer_name: str,
    ciphertext: bytes,
    tag: bytes,
) -> None:
    s = objects.session
    _prepare_tag(packed, buffer_name, tag)
    try:
        key = objects.add(
            lambda: unwrap_key_authenticated(
                s.raw,
                s.sh,
                kek,
                ciphertext,
                obs.mechanism,
                _AES_EFFECT,
                aad=_AAD,
                mech_param=packed,
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(
            int(exc.rv),
            obs.operation,
            extra_rejections=(
                *_UNWRAP_REFUSALS,
                int(ck.CKR_TEMPLATE_INCOMPLETE),
                int(ck.CKR_TEMPLATE_INCONSISTENT),
                int(ck.CKR_ATTRIBUTE_READ_ONLY),
                int(ck.CKR_ATTRIBUTE_TYPE_INVALID),
                int(ck.CKR_ATTRIBUTE_VALUE_INVALID),
            ),
        ):
            raise
        return
    measure_produced_aes_effect(objects, obs, key, _WRAP_TARGET)


@pytest.mark.parametrize("mode", tuple(_FORMS))
@pytest.mark.parametrize("direction", ("wrap", "unwrap"))
def test_authenticated_key_transport(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    mode: str,
    direction: str,
) -> None:
    mech, host, abi = _FORMS[mode]
    s = disposable_objects.session
    wrap = direction == "wrap"
    role = ck.CKA_WRAP if wrap else ck.CKA_UNWRAP
    obs = CryptoObservation(
        "C_WrapKeyAuthenticated" if wrap else "C_UnwrapKeyAuthenticated",
        mech,
        {
            "mode": mode,
            "key_type": "CKK_AES",
            "key_bits": 128,
            "key_usage": direction,
            "target_key_bits": 128,
            "iv_length": _AUTH_IV_OCTETS,
            "tag_bits": 8 * _AUTH_TAG_OCTETS,
            "aad_length": len(_AAD),
            "tag_layout": "separate",
            "iv_form": "caller-supplied",
            "input_length": _AUTH_KEY_OCTETS,
            "mechanism_parameters": "explicit",
            **(
                {
                    "check_method": "independent_implementation",
                    "output_capacity": _AUTH_KEY_OCTETS,
                    "output_buffer": "single-known-capacity",
                }
                if wrap
                else {"effect": "aes-ecb-known-answer"}
            ),
        },
        f"host-aes128-{mode}-authenticated-{direction}",
        record_property,
        call_shape="sequence",
        import_key_encoding="aes",
    )
    obs.no_operation_if_unadvertised(s)
    if not authenticated_transport_abi(s.raw):
        obs.not_attempted("parameter_abi_unconfirmed", abi)
    if not authenticated_transport_selected(s.raw, obs.operation):
        obs.not_attempted("function_entry_point_unavailable", obs.operation)
    # CKF_WRAP / CKF_UNWRAP describe the legacy entries, not these two calls.
    obs.require_functions(s, "C_CreateObject", "C_DestroyObject")
    key, nonce = token_bytes(_AUTH_KEY_OCTETS), token_bytes(_AUTH_IV_OCTETS)
    try:
        expected = host(key).encrypt(nonce, _WRAP_TARGET, _AAD)
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
    if len(expected) != _AUTH_KEY_OCTETS + _AUTH_TAG_OCTETS:
        raise RuntimeError("Unexpected host authenticated transport width")
    packed, buffer_name = _message_params(mech, nonce)
    kek = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(s.raw, s.sh, ck.CKK_AES, key, {**_OWNED, role: True}),
    )
    compare = _wrap if wrap else _unwrap
    compare(
        disposable_objects,
        obs,
        kek,
        packed,
        buffer_name,
        expected[:_AUTH_KEY_OCTETS],
        expected[_AUTH_KEY_OCTETS:],
    )
