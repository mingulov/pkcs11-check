"""Standard PKCS#1 and OAEP transport of a case-owned public AES fixture."""

from ctypes import byref
from typing import NamedTuple

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_oaep, mech_simple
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
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import (
    _AES_EFFECT,
    _OWNED,
    _UNWRAP_REFUSALS,
    _WRAP_REFUSALS,
    _WRAP_TARGET,
)
from pkcs11_check.testcases.characterization_disposable.probe_rsa import import_key, new_key

_LABEL = b"pkcs11-check key transport"
_RSA_BYTES = 256  # Shared test key factory creates 2048-bit RSA keys.
_FORMS = ("pkcs", "oaep-sha1", "oaep-sha256", "oaep-sha256-label")


class _Transport(NamedTuple):
    packed: PackedMechanism
    padding: padding.AsymmetricPadding
    fields: PublicFields


def _transport(form: str, mech: ck.CKM) -> _Transport:
    if form == "pkcs":
        return _Transport(
            mech_simple(mech),
            padding.PKCS1v15(),
            {"mode": "pkcs1-v1.5", "mechanism_parameters": "null"},
        )
    name = "sha1" if form == "oaep-sha1" else "sha256"
    digest, h_mech, mgf = (
        (hashes.SHA1(), ck.CKM_SHA_1, ck.CKG_MGF1_SHA1)
        if name == "sha1"
        else (hashes.SHA256(), ck.CKM_SHA256, ck.CKG_MGF1_SHA256)
    )
    label = _LABEL if form.endswith("-label") else None
    return _Transport(
        mech_oaep(mech, hash_mech=h_mech, mgf=mgf, source_data=label),
        padding.OAEP(algorithm=digest, mgf=padding.MGF1(digest), label=label),
        {
            "mode": "oaep",
            "mechanism_parameters": "explicit",
            "digest_name": name,
            "mgf_hash": name,
            "label_length": len(label or b""),
            "label_pointer_present": label is not None,
        },
    )


def _wrap(
    objects: OwnedObjects,
    obs: CryptoObservation,
    rsa_handle: int,
    rsa_key: rsa.RSAPrivateKey,
    transport: _Transport,
) -> None:
    s = objects.session
    target_observation = CryptoObservation(
        obs.operation,
        obs.mechanism,
        {"key_type": "CKK_AES", "key_bits": 8 * len(_WRAP_TARGET), "key_usage": "wrap-target"},
        obs.oracle_id,
        obs.record_property,
        import_key_encoding="aes",
    )
    target = target_observation.import_handle(
        objects,
        lambda: import_secret_key(
            s.raw, s.sh, ck.CKK_AES, _WRAP_TARGET, {**_OWNED, ck.CKA_EXTRACTABLE: True}
        ),
    )
    out = (ck.CK_BYTE * _RSA_BYTES)()
    count = ck.CK_ULONG(_RSA_BYTES)
    rv = int(s.raw.C_WrapKey(s.sh, transport.packed.byref(), rsa_handle, target, out, byref(count)))
    facts: PublicFields = {"returned_length": int(count.value), "output_pointer_present": True}
    if rv != ck.CKR_OK:
        if not obs.refusal_if_measured(
            rv, "C_WrapKey", facts=facts, extra_rejections=_WRAP_REFUSALS
        ):
            raise unexpected_return("C_WrapKey", rv)
        return
    matches = False
    if count.value == _RSA_BYTES:
        try:
            matches = rsa_key.decrypt(bytes(out), transport.padding) == _WRAP_TARGET
        except ValueError:
            pass
    obs.complete(comparison="match" if matches else "mismatch", facts=facts)


def _unwrap(
    objects: OwnedObjects,
    obs: CryptoObservation,
    rsa_handle: int,
    blob: bytes,
    transport: _Transport,
) -> None:
    s = objects.session
    try:
        key = objects.add(
            lambda: unwrap_key(
                s.raw,
                s.sh,
                rsa_handle,
                blob,
                obs.mechanism,
                _AES_EFFECT,
                mech_param=transport.packed,
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(
            int(exc.rv), "C_UnwrapKey", extra_rejections=_UNWRAP_REFUSALS
        ):
            raise
        return
    measure_produced_aes_effect(objects, obs, key, _WRAP_TARGET)


@pytest.mark.parametrize("form", _FORMS)
@pytest.mark.parametrize("direction", ("wrap", "unwrap"))
def test_rsa_key_transport(
    disposable_objects: OwnedObjects, record_property: RecordProperty, form: str, direction: str
) -> None:
    s = disposable_objects.session
    wrap = direction == "wrap"
    mech = ck.CKM_RSA_PKCS if form == "pkcs" else ck.CKM_RSA_PKCS_OAEP
    transport = _transport(form, mech)
    obs = CryptoObservation(
        "C_WrapKey" if wrap else "C_UnwrapKey",
        mech,
        {
            **transport.fields,
            "key_bits": 8 * _RSA_BYTES,
            "key_usage": direction,
            "key_type": "CKK_RSA",
            "target_key_bits": 8 * len(_WRAP_TARGET),
            "input_length": len(_WRAP_TARGET) if wrap else _RSA_BYTES,
            **(
                {
                    "output_capacity": _RSA_BYTES,
                    "output_buffer": "single-known-capacity",
                    "check_method": "independent_implementation",
                }
                if wrap
                else {"effect": "aes-ecb-known-answer"}
            ),
        },
        f"host-rsa2048-{form}-aes128-{direction}",
        record_property,
        call_shape="sequence",
        import_key_encoding="rsa-public-integers" if wrap else "rsa-crt-integers",
    )
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(
        s,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        obs.operation,
        check_flag=True,
    )
    try:
        rsa_key = new_key()
        external = rsa_key.public_key().encrypt(_WRAP_TARGET, transport.padding)
        if rsa_key.decrypt(external, transport.padding) != _WRAP_TARGET:
            raise RuntimeError("Host RSA fixture failed its positive transport preflight")
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
        return
    handle = obs.import_handle(
        disposable_objects, lambda: import_key(s, rsa_key, ck.CKA_WRAP if wrap else ck.CKA_UNWRAP)
    )
    if wrap:
        _wrap(disposable_objects, obs, handle, rsa_key, transport)
    else:
        _unwrap(disposable_objects, obs, handle, external, transport)
