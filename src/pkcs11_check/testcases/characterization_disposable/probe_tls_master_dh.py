"""Measure the ordinary single-output TLS 1.2 DH and extended master derivations."""

import ctypes
import hashlib
import hmac

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import (
    PackedMechanism,
    mech_tls12_extended_master_key_derive,
    mech_tls12_master_key_derive,
    mech_tls_kdf,
)
from pkcs11_check.raw.recipes import derive_key, import_secret_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization._inventory import read_metadata
from pkcs11_check.testcases.characterization._measure import (
    Comparison,
    RecordProperty,
    fail_measurement,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable.probe_derivation_workflows import (
    _TLS_CLIENT,
    _TLS_EXPORTER_LABEL,
    _TLS_SERVER,
    _derive_aes,
    _tls12_first_block,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import _OWNED

# This public input models an already produced DH pre-master value; the case
# does not perform DH itself, read an owned key, or access an actual TLS session.
_PMS = bytes(range(1, 33))
_SESSION_HASH = hashlib.sha256(b"PKCS11 Profile TLS 1.2 public handshake transcript").digest()


@pytest.mark.parametrize(
    "mechanism", (ck.CKM_TLS12_MASTER_KEY_DERIVE_DH, ck.CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH)
)
def test_tls12_dh_master_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty, mechanism: ck.CKM
) -> None:
    if mechanism == ck.CKM_TLS12_MASTER_KEY_DERIVE_DH:
        packed = mech_tls12_master_key_derive(
            mechanism, _TLS_CLIENT, _TLS_SERVER, ck.CKM_SHA256, with_version=False
        )
        seed = b"master secret" + _TLS_CLIENT + _TLS_SERVER
    else:
        packed = mech_tls12_extended_master_key_derive(
            mechanism, ck.CKM_SHA256, _SESSION_HASH, with_version=False
        )
        seed = b"extended master secret" + _SESSION_HASH
    _measure_tls_master(
        disposable_objects,
        record_property,
        mechanism,
        packed,
        pms=_PMS,
        seed=seed,
        extended=mechanism == ck.CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH,
    )


def _measure_tls_master(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    mechanism: ck.CKM,
    packed: PackedMechanism,
    *,
    pms: bytes,
    seed: bytes,
    extended: bool,
    version_output: ck.CK_VERSION | None = None,
) -> None:
    session = disposable_objects.session
    raw, sh = session.raw, session.sh
    oracle_id = (
        "tls12-dh-master-rfc5705-aes128-effect"
        if version_output is None
        else "tls12-versioned-master-rfc5705-aes128-effect"
    )
    primary = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=mechanism,
        parameters={
            "key_bits": 8 * len(pms),
            "target_key_bits": 384,
            "key_usage": "derive",
            "key_encoding": "generic-secret",
            "digest_name": "sha256",
            "input_form": "session-hash" if extended else "random-pair",
            "mechanism_parameters": "explicit",
        },
        oracle_id=oracle_id if version_output is None else "tls12-public-client-version",
        record_property=record_property,
        call_shape="sequence",
    )
    if version_output is not None:
        primary.parameters["check_method"] = "public_invariant"
    primary.no_operation_if_unadvertised(session)
    primary.require_functions(
        session,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        "C_DeriveKey",
        check_flag=True,
    )

    base = primary.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            raw, sh, ck.CKK_GENERIC_SECRET, pms, {**_OWNED, ck.CKA_DERIVE: True}
        ),
    )
    try:
        master = disposable_objects.add(
            lambda: derive_key(
                raw,
                sh,
                base,
                mechanism,
                {
                    **_OWNED,
                    ck.CKA_CLASS: ck.CKO_SECRET_KEY,
                    ck.CKA_KEY_TYPE: ck.CKK_GENERIC_SECRET,
                    ck.CKA_VALUE_LEN: 48,
                    ck.CKA_DERIVE: True,
                },
                mech_param=packed,
            )
        )
    except CkrAssertionError as exc:
        if not primary.refusal_if_measured(int(exc.rv), "C_DeriveKey"):
            raise
        return

    comparison: Comparison = "not_applicable"
    if version_output is not None:
        # Never follow a returned pointer. Only read the original caller-owned
        # CK_VERSION when the mechanism still names that exact backing object.
        comparison = (
            "match"
            if packed.params.pVersion == ctypes.addressof(version_output)
            and (version_output.major, version_output.minor) == tuple(pms[:2])
            else "mismatch"
        )

    # PKCS #11 v3.2 §§6.40.4–5: the new object's allowed mechanisms include
    # TLS_KDF. Do not circumvent that set by trying AES or reading its value.
    if not session.has_mechanism("CKM_TLS_KDF"):
        primary.complete(comparison=comparison, facts={"effect": "exporter-not-listed"})
        return
    info = read_metadata(session, ck.CKM_TLS_KDF)
    if info["ckrs"][-1] != ck.CKR_OK:
        primary.complete(comparison=comparison, facts={"effect": "exporter-flags-error"})
        fail_measurement(record_property, "C_GetMechanismInfo", info["ckrs"][-1], ck.CKM_TLS_KDF)
    if "flags" not in info or not info["flags"] & ck.CKF_DERIVE:
        reason = "exporter-flag-not-advertised" if "flags" in info else "exporter-flags-unproven"
        primary.complete(comparison=comparison, facts={"effect": reason})
        return
    primary.complete(comparison=comparison)
    exporter = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=ck.CKM_TLS_KDF,
        parameters={
            "key_bits": 384,
            "target_key_bits": 128,
            "key_usage": "derive",
            "key_encoding": "generic-secret",
            "digest_name": "sha256",
            "mode": str(mechanism),
            "label_length": len(_TLS_EXPORTER_LABEL),
            "context_length": 0,
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id=oracle_id,
        record_property=record_property,
        call_shape="sequence",
    )
    # RFC 5246 §§5/8.1 and RFC 7627 §4: take 48 bytes of SHA-256 P_hash,
    # then use the independently reconstructed fixtures in the RFC 5705 check.
    a1 = hmac.digest(pms, seed, "sha256")
    a2 = hmac.digest(pms, a1, "sha256")
    reference_master = _tls12_first_block(pms, seed) + hmac.digest(pms, a2 + seed, "sha256")[:16]
    expected = _tls12_first_block(
        reference_master, _TLS_EXPORTER_LABEL + _TLS_CLIENT + _TLS_SERVER
    )[:16]
    _derive_aes(
        disposable_objects,
        exporter,
        master,
        expected,
        mech_tls_kdf(ck.CKM_TLS_KDF, ck.CKM_SHA256, _TLS_EXPORTER_LABEL, _TLS_CLIENT, _TLS_SERVER),
    )
