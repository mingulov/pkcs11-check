"""Standard RSA transport of a case-owned public AES fixture."""

from collections.abc import Callable
from ctypes import byref
from typing import NamedTuple

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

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
_FORMS = ("pkcs", "oaep-sha1", "oaep-sha256", "oaep-sha256-label", "x509")


class _Transport(NamedTuple):
    packed: PackedMechanism
    padding: padding.AsymmetricPadding | None
    fields: PublicFields


def _transport(form: str, mech: ck.CKM) -> _Transport:
    if form == "x509":
        return _Transport(
            mech_simple(mech),
            None,
            {"mode": "raw-zero-extended", "mechanism_parameters": "null"},
        )
    if form == "pkcs":
        return _Transport(
            mech_simple(mech),
            padding.PKCS1v15(),
            {"mode": "pkcs1-v1.5", "mechanism_parameters": "null"},
        )
    name = "sha1" if form == "oaep-sha1" else "sha256"
    digest, h_mech, mgf = (
        (hashes.SHA1(), ck.CKM_SHA_1, ck.CKG_MGF1_SHA1)  # nosec B303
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
    transport: _Transport,
    check: Callable[[bytes], bool],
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
    facts: PublicFields = {"output_pointer_present": True}
    if rv != ck.CKR_OK:
        if not obs.refusal_if_measured(
            rv, "C_WrapKey", facts=facts, extra_rejections=_WRAP_REFUSALS
        ):
            raise unexpected_return("C_WrapKey", rv)
        return
    facts["returned_length"] = int(count.value)
    matches = count.value == _RSA_BYTES and check(bytes(out))
    obs.complete(comparison="match" if matches else "mismatch", facts=facts)


def _unwrap(
    objects: OwnedObjects,
    obs: CryptoObservation,
    rsa_handle: int,
    blob: bytes,
    transport: _Transport,
) -> None:
    s = objects.session
    attrs = {**_AES_EFFECT}
    if transport.padding is None:
        # X.509 carries no wrapped key length; preserve the exact fixture width.
        attrs[ck.CKA_VALUE_LEN] = len(_WRAP_TARGET)
    try:
        key = objects.add(
            lambda: unwrap_key(
                s.raw,
                s.sh,
                rsa_handle,
                blob,
                obs.mechanism,
                attrs,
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
    mech = {"pkcs": ck.CKM_RSA_PKCS, "x509": ck.CKM_RSA_X_509}.get(form, ck.CKM_RSA_PKCS_OAEP)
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
    host_padding = transport.padding
    try:
        rsa_key = new_key()
        public = rsa_key.public_key()
        if host_padding is None:
            # PKCS #11 3.2 §6.1.12: the owned AES fixture has a fixed width
            # and is left-zero-extended for the raw public operation only.
            raw = public.public_numbers()
            block = _WRAP_TARGET.rjust(_RSA_BYTES, b"\0")
            external = pow(int.from_bytes(block, "big"), raw.e, raw.n).to_bytes(_RSA_BYTES, "big")
        else:
            external = public.encrypt(_WRAP_TARGET, host_padding)
            if rsa_key.decrypt(external, host_padding) != _WRAP_TARGET:
                raise RuntimeError("Host RSA fixture failed its positive transport preflight")
    except UnsupportedAlgorithm:
        obs.not_attempted("host_oracle_unavailable")
        return
    handle = obs.import_handle(
        disposable_objects, lambda: import_key(s, rsa_key, ck.CKA_WRAP if wrap else ck.CKA_UNWRAP)
    )
    if wrap:

        def check(actual: bytes) -> bool:
            if host_padding is None:
                return actual == external
            try:
                return rsa_key.decrypt(actual, host_padding) == _WRAP_TARGET
            except ValueError:
                return False

        _wrap(disposable_objects, obs, handle, transport, check)
    else:
        _unwrap(disposable_objects, obs, handle, external, transport)
