"""PKCS #11 3.2 ordinary GCM/CCM transport, with the tag in the one blob."""

from collections.abc import Callable
from ctypes import byref
from typing import Literal

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_ccm, mech_ccm_wrap, mech_gcm, mech_gcm_wrap
from pkcs11_check.raw.recipes import import_secret_key, unwrap_key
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
from pkcs11_check.testcases.characterization_disposable._ordinary_aead_fixture import (
    ORDINARY_AEAD_VECTORS,
    OrdinaryAeadVector,
)
from pkcs11_check.testcases.characterization_disposable._session_guard import (
    authenticated_transport_abi,
    ordinary_aead_transport_selected,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import (
    _AES_EFFECT,
    _OWNED,
    _UNWRAP_REFUSALS,
    _WRAP_REFUSALS,
)

#: The parameter of version 3.2 for wrapping and the one for encryption, each with its name.
type _Structures = tuple[tuple[str, PackedMechanism], tuple[str, PackedMechanism]]
#: With one of these a module can refuse a structure that it does not know.
_ABOUT_PARAMETERS = (int(ck.CKR_MECHANISM_PARAM_INVALID), int(ck.CKR_ARGUMENTS_BAD))


def _with_either[Made](
    structures: _Structures, call: Callable[[PackedMechanism], tuple[int, Made]]
) -> tuple[int, Made, PublicFields]:
    """The answer of ``call``, with the older structure if the module refuses the one of 3.2.

    The facts name the structure of the answer, and what the module said to the other one.
    """
    (name, packed), (older_name, older) = structures
    rv, made = call(packed)
    if rv not in _ABOUT_PARAMETERS:
        return rv, made, {"wrap_parameters": name}
    older_rv, older_made = call(older)
    if older_rv in _ABOUT_PARAMETERS:
        return rv, made, {"wrap_parameters": name, "other_parameters_ckr": older_rv}
    return older_rv, older_made, {"wrap_parameters": older_name, "other_parameters_ckr": rv}


def _wrap(
    objects: OwnedObjects,
    obs: CryptoObservation,
    kek: int,
    structures: _Structures,
    vector: OrdinaryAeadVector,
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
            s.raw, s.sh, ck.CKK_AES, vector.target, {**_OWNED, ck.CKA_EXTRACTABLE: True}
        ),
    )
    capacity = len(vector.wrapped)
    sentinel = bytes(v ^ 0xFF for v in vector.wrapped)

    def call(packed: PackedMechanism) -> tuple[int, tuple[bytes, int]]:
        out = (ck.CK_BYTE * capacity).from_buffer_copy(sentinel)
        size = ck.CK_ULONG(capacity)
        rv = int(s.raw.C_WrapKey(s.sh, packed.byref(), kek, target, out, byref(size)))
        return rv, (bytes(out), int(size.value))

    rv, (returned, count), facts = _with_either(structures, call)
    facts["output_pointer_present"] = True
    if rv != ck.CKR_OK:
        if rv == ck.CKR_BUFFER_TOO_SMALL and count > capacity:
            facts["returned_length"] = count
        if not obs.refusal_if_measured(
            rv, obs.operation, facts=facts, extra_rejections=_WRAP_REFUSALS
        ):
            raise unexpected_return(obs.operation, rv)
        return
    if count != capacity:
        facts["returned_length"] = count
        obs.complete(comparison="mismatch", facts=facts)
        return
    # A byte equal to the prefill may be untouched or a genuine collision.
    # Treat full delivery at caller capacity as unproved in either case.
    if any(value == fill for value, fill in zip(returned, sentinel, strict=True)):
        facts["effect"] = "output-delivery-unproven"
        obs.complete(comparison="not_applicable", facts=facts)
        return
    facts["returned_length"] = count
    obs.complete(comparison="match" if returned == vector.wrapped else "mismatch", facts=facts)


def _unwrap(
    objects: OwnedObjects,
    obs: CryptoObservation,
    kek: int,
    structures: _Structures,
    vector: OrdinaryAeadVector,
) -> None:
    s = objects.session

    def call(packed: PackedMechanism) -> tuple[int, int | CkrAssertionError]:
        try:
            return int(ck.CKR_OK), objects.add(
                lambda: unwrap_key(
                    s.raw, s.sh, kek, vector.wrapped, obs.mechanism, _AES_EFFECT, mech_param=packed
                )
            )
        except CkrAssertionError as exc:
            return int(exc.rv), exc

    rv, key, facts = _with_either(structures, call)
    if isinstance(key, CkrAssertionError):
        if not obs.refusal_if_measured(
            rv, obs.operation, facts=facts, extra_rejections=_UNWRAP_REFUSALS
        ):
            raise key
        return
    measure_produced_aes_effect(objects, obs, key, vector.target, facts=facts)


@pytest.mark.parametrize("mechanism", tuple(ORDINARY_AEAD_VECTORS))
@pytest.mark.parametrize("direction", ("wrap", "unwrap"))
def test_ordinary_aead_key_transport(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    mechanism: ck.CKM,
    direction: Literal["wrap", "unwrap"],
) -> None:
    """Check one fixed published AES-128 vector without any value readback."""
    s = disposable_objects.session
    vector = ORDINARY_AEAD_VECTORS[mechanism]
    wrap = direction == "wrap"
    role = ck.CKA_WRAP if wrap else ck.CKA_UNWRAP
    gcm = mechanism == ck.CKM_AES_GCM
    abi = "CK_GCM_WRAP_PARAMS" if gcm else "CK_CCM_WRAP_PARAMS"
    obs = CryptoObservation(
        "C_WrapKey" if wrap else "C_UnwrapKey",
        mechanism,
        {
            "mode": "gcm" if gcm else "ccm",
            "key_type": "CKK_AES",
            "key_bits": 128,
            "key_usage": direction,
            "target_key_bits": 128,
            "iv_length": len(vector.nonce),
            "tag_bits": 128,
            "aad_length": len(vector.aad),
            "tag_layout": "appended",
            "iv_form": "caller-supplied",
            "input_length": len(vector.target) if wrap else len(vector.wrapped),
            "mechanism_parameters": "explicit",
            **(
                {
                    "check_method": "known_answer",
                    "output_capacity": len(vector.wrapped),
                    "output_buffer": "single-known-capacity",
                }
                if wrap
                else {"effect": "aes-ecb-known-answer"}
            ),
        },
        vector.oracle,
        record_property,
        call_shape="sequence",
        import_key_encoding="aes",
    )
    obs.no_operation_if_unadvertised(s)
    if not authenticated_transport_abi(s.raw):
        obs.not_attempted("parameter_abi_unconfirmed", abi)
    if not ordinary_aead_transport_selected(s.raw, obs.operation):
        obs.not_attempted("function_entry_point_unavailable", obs.operation)
    obs.require_functions(
        s, "C_GetMechanismInfo", "C_CreateObject", "C_DestroyObject", check_flag=True
    )
    # OASIS 3.2 §§6.13.3, 6.13.5: AAD belongs to the wrap parameters.
    # CCM derives ulDataLen itself for both ordinary transport calls.
    # Before 3.2 a module took the structure for encryption, with the length of the key in CCM.
    nonce, aad = vector.nonce, vector.aad
    structures: _Structures = (
        (
            (abi, mech_gcm_wrap(mechanism, nonce, aad=aad)),
            ("CK_GCM_PARAMS", mech_gcm(mechanism, nonce, aad=aad)),
        )
        if gcm
        else (
            (abi, mech_ccm_wrap(mechanism, nonce, data_len=0, aad=aad)),
            ("CK_CCM_PARAMS", mech_ccm(mechanism, nonce, data_len=len(vector.target), aad=aad)),
        )
    )
    kek = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(s.raw, s.sh, ck.CKK_AES, vector.kek, {**_OWNED, role: True}),
    )
    run = _wrap if wrap else _unwrap
    run(disposable_objects, obs, kek, structures, vector)
