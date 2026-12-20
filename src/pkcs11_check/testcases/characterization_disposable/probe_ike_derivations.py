"""Standard IKEv2 derivations checked through a nonextractable session AES key."""

import hmac

import pytest

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import (
    mech_ike1_extended_derive,
    mech_ike1_prf_derive,
    mech_ike2_prf_plus_derive,
    mech_ike_prf_derive,
)
from pkcs11_check.raw.recipes import import_secret_key
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable._ike1_prf_fixture import (
    IKE1_PRF_COOKIES,
    IKE1_PRF_GXY,
    IKE1_PRF_SKEYID,
)
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from pkcs11_check.testcases.characterization_disposable.probe_derivation_workflows import (
    _derive_aes,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import _OWNED

# Fixed public controls; no SA, IKE peer, or real shared secret is involved.
_BASE = bytes(range(1, 33))
_INITIATOR_NONCE = bytes(range(0x10, 0x20))
_RESPONDER_NONCE = bytes(range(0x80, 0x90))
_NONCE_PAIR = _INITIATOR_NONCE + _RESPONDER_NONCE
_SEED = _NONCE_PAIR + bytes(range(0x40, 0x50))  # SPIi and SPIr, 8 bytes each.
_QUICK_BASE = bytes(range(0x30, 0x44))
_QUICK_DATA = b"\x03" + bytes.fromhex("a1b2c3d4") + _NONCE_PAIR  # ESP protocol and SPI.


@pytest.mark.parametrize(
    ("mechanism", "width"),
    (
        (ck.CKM_IKE_PRF_DERIVE, 32),
        (ck.CKM_IKE2_PRF_PLUS_DERIVE, 16),
        (ck.CKM_IKE2_PRF_PLUS_DERIVE, 32),
    ),
    ids=("initial-prf-aes256", "prf-plus-aes128", "prf-plus-aes256"),
)
def test_ikev2_derivation_public_effect(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    mechanism: ck.CKM,
    width: int,
) -> None:
    session = disposable_objects.session
    raw, sh = session.raw, session.sh
    initial = mechanism == ck.CKM_IKE_PRF_DERIVE
    key_type = ck.CKK_GENERIC_SECRET if initial else ck.CKK_SHA256_HMAC
    role = "ikev2-initial-skeyseed" if initial else "ikev2-prf-plus-data-only"
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=mechanism,
        parameters={
            "key_bits": 8 * len(_BASE),
            "target_key_bits": 8 * width,
            "key_usage": "derive",
            "key_encoding": str(key_type),
            "digest_name": "sha256",
            "mode": role,
            "input_length": len(_NONCE_PAIR) if initial else len(_SEED),
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id=f"rfc7296-{role}-hmac-sha256-aes-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(session)
    obs.require_functions(
        session,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        "C_DeriveKey",
        check_flag=True,
    )
    if initial:
        # PKCS #11 v3.2 §6.64.3 case 1 supplies the data as the PRF key and
        # requires the full SHA-256 PRF output length, not an AES128 truncation.
        params = mech_ike_prf_derive(
            mechanism,
            prf_mechanism=ck.CKM_SHA256_HMAC,
            initiator_nonce=_INITIATOR_NONCE,
            responder_nonce=_RESPONDER_NONCE,
            data_as_key=True,
        )
        expected = hmac.digest(_NONCE_PAIR, _BASE, "sha256")
    else:
        # RFC 7296 §2.13 and §2.14: for these widths, T1 supplies the entire
        # result. The seed contains public data only; no extra handle is passed.
        params = mech_ike2_prf_plus_derive(
            mechanism,
            prf_mechanism=ck.CKM_SHA256_HMAC,
            seed_data=_SEED,
        )
        expected = hmac.digest(_BASE, _SEED + b"\x01", "sha256")[:width]
    base = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(raw, sh, key_type, _BASE, {**_OWNED, ck.CKA_DERIVE: True}),
    )
    _derive_aes(disposable_objects, obs, base, expected, params)


def test_ikev1_quick_mode_public_effect(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
) -> None:
    """Check historical RFC 2409 §5.5 input and two-block KEYMAT framing."""
    session = disposable_objects.session
    raw, sh = session.raw, session.sh
    mechanism = ck.CKM_IKE1_EXTENDED_DERIVE
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=mechanism,
        parameters={
            "key_bits": 160,
            "target_key_bits": 256,
            "key_usage": "derive",
            "key_encoding": str(ck.CKK_SHA_1_HMAC),
            "digest_name": "sha1",
            "mode": "ikev1-quick-mode-data-only",
            "input_length": len(_QUICK_DATA),
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id="rfc2409-quick-mode-hmac-sha1-two-block-aes256-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(session)
    obs.require_functions(
        session,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        "C_DeriveKey",
        check_flag=True,
    )
    params = mech_ike1_extended_derive(
        mechanism,
        prf_mechanism=ck.CKM_SHA_1_HMAC,
        extra_data=_QUICK_DATA,
    )
    # The 32-byte result exceeds the 20-byte PRF output, so the standard's
    # short-output/no-gxy truncation path cannot stand in for the two PRF calls.
    first = hmac.digest(_QUICK_BASE, _QUICK_DATA, "sha1")
    second = hmac.digest(_QUICK_BASE, first + _QUICK_DATA, "sha1")
    base = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            raw, sh, ck.CKK_SHA_1_HMAC, _QUICK_BASE, {**_OWNED, ck.CKA_DERIVE: True}
        ),
    )
    _derive_aes(disposable_objects, obs, base, (first + second)[:32], params)


def test_ikev1_first_prf_public_effect(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
) -> None:
    """Check RFC 2409 SKEYID_d with distinct case-owned inputs and no prior key."""
    session = disposable_objects.session
    raw = session.raw
    if not isinstance(raw, SessionObjectGuard):
        raise AdmissionError("Disposable IKEv1 PRF requires the guarded fixture session.")
    mechanism = ck.CKM_IKE1_PRF_DERIVE
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=mechanism,
        parameters={
            "key_bits": 160,
            "target_key_bits": 128,
            "key_usage": "derive",
            "key_encoding": str(ck.CKK_SHA_1_HMAC),
            "digest_name": "sha1",
            "mode": "ikev1-skeyid-d-without-previous",
            "input_length": len(IKE1_PRF_GXY) + 17,
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id="rfc2409-first-ikev1-prf-hmac-sha1-aes128-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(session)
    obs.require_functions(
        session,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        "C_DeriveKey",
        check_flag=True,
    )
    base = obs.import_handle(disposable_objects, lambda: raw.import_ike1_prf_fixture("skeyid"))
    gxy = obs.import_handle(disposable_objects, lambda: raw.import_ike1_prf_fixture("gxy"))
    first_initiator, first_responder = IKE1_PRF_COOKIES
    params = mech_ike1_prf_derive(
        mechanism,
        prf_mechanism=ck.CKM_SHA_1_HMAC,
        keygxy_handle=gxy,
        initiator_cookie=first_initiator,
        responder_cookie=first_responder,
        key_number=0,
    )
    expected = hmac.digest(
        IKE1_PRF_SKEYID, IKE1_PRF_GXY + first_initiator + first_responder + b"\x00", "sha1"
    )[:16]
    _derive_aes(disposable_objects, obs, base, expected, params)
