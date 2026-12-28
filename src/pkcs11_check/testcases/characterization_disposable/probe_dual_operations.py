"""Fixed positive dual-operation controls using case-owned public session objects."""

import hashlib
import hmac
from ctypes import byref
from dataclasses import dataclass, field, replace
from typing import Any

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes, mech_simple
from pkcs11_check.raw.recipes import import_secret_key, to_ubyte_buf
from pkcs11_check.testcases.characterization._measure import (
    Comparison,
    PublicFields,
    RecordProperty,
    public_vector_or_skip,
    unexpected_return,
)
from pkcs11_check.testcases.characterization_disposable._cipher import defined_output_length
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)
from pkcs11_check.testcases.characterization_disposable.probe_aes import aes_vector

_ACTIONS = {
    "C_DigestEncryptUpdate": ("Encrypt", "Digest"),
    "C_DecryptDigestUpdate": ("Decrypt", "Digest"),
    "C_SignEncryptUpdate": ("Encrypt", "Sign"),
    "C_DecryptVerifyUpdate": ("Decrypt", "Verify"),
}
_HMAC_KEY = bytes(range(32))
_VECTOR = "aes_cbc_128_2blocks"
_INIT_REJECTIONS = (int(ck.CKR_OPERATION_ACTIVE),)
_VERIFY_REJECTIONS = (int(ck.CKR_SIGNATURE_INVALID), int(ck.CKR_SIGNATURE_LEN_RANGE))


@dataclass
class _Component:
    observation: CryptoObservation
    action: str
    key: int | None
    active: bool = False
    stage: str | None = None
    rv: int = 0
    comparison: Comparison = "not_applicable"
    reported: int = 0
    established: int = 0
    facts: PublicFields = field(default_factory=dict)

    @property
    def flag(self) -> int:
        return int(getattr(ck, f"CKF_{self.action.upper()}"))

    def call(self, session: RawSession, stage: str, *args: Any) -> int:
        rv = int(getattr(session.raw, stage)(session.sh, *args))
        if rv != ck.CKR_OK:
            self.stage, self.rv = stage, rv
        return rv

    def init(self, session: RawSession, mechanism: PackedMechanism) -> int:
        self.active = True  # If the call is interrupted, termination is unproved.
        args = () if self.key is None else (self.key,)
        rv = self.call(session, f"C_{self.action}Init", mechanism.byref(), *args)
        self.active = rv in (ck.CKR_OK, ck.CKR_PENDING)
        self.facts["init_ckr"] = rv
        return rv

    def output(
        self, session: RawSession, stage: str, capacity: int, expected: bytes, *args: Any
    ) -> bytes | None:
        """Establish bytes individually against the seed; never return a sparse range."""
        seed = bytes(value ^ 0xFF for value in expected).ljust(capacity, b"\xa5")
        output = (ck.CK_BYTE * capacity).from_buffer_copy(seed)
        size = ck.CK_ULONG(capacity)
        rv = self.call(session, stage, *args, output, byref(size))
        length = defined_output_length(rv, size, capacity)
        if length is not None:
            if rv == ck.CKR_OK:
                self.reported += length
                self.facts["reported_length"] = self.reported
            else:
                self.facts["dual_required_length"] = length
        if rv != ck.CKR_OK or size.value > capacity:
            return None
        result = bytes(output[: size.value])
        delivered = sum(a != b for a, b in zip(result, seed, strict=False))
        self.established += delivered
        self.facts["returned_length"] = self.established
        if delivered != len(result):
            self.facts["effect"] = "incomplete-output" if self.established else "no-output"
            return None
        return result

    def publish(self, cleanup: PublicFields) -> None:
        if self.stage is None:
            return
        facts = {**self.facts, **cleanup}
        obs = self.observation
        if self.rv == ck.CKR_OK:
            obs.complete(comparison=self.comparison, facts=facts, stage=self.stage)
            return
        if obs.operation.endswith("Final") and self.stage != obs.operation:
            # A companion prerequisite may refuse before its terminal call.
            obs = replace(obs, operation=self.stage)
        rejections: tuple[int, ...] = ()
        if self.stage.endswith("Init"):
            rejections = _INIT_REJECTIONS
        elif self.stage == "C_VerifyFinal":
            rejections = _VERIFY_REJECTIONS
        if not obs.refusal_if_measured(
            self.rv,
            self.stage,
            facts=facts,
            extra_rejections=rejections,
            error_context={"call_shape": obs.call_shape, **facts},
        ):
            raise unexpected_return(self.stage, self.rv)


def _cancel_active(
    objects: OwnedObjects, components: tuple[_Component, _Component], facts: PublicFields
) -> None:
    active = [component for component in components if component.active]
    if not active:
        return
    session = objects.session
    ended = False
    try:
        if "C_SessionCancel" in session.raw.available_function_names():
            facts["cleanup_stage"] = "C_SessionCancel"
            flags = sum(component.flag for component in active)  # Distinct operation bits.
            rv = int(session.raw.C_SessionCancel(session.sh, flags))
            facts["cleanup_cancel_ckr"] = rv
            ended = rv == ck.CKR_OK
            # Every module of version 3 has this entry; it says so if there is nothing behind it.
            if not ended and rv != ck.CKR_FUNCTION_NOT_SUPPORTED:
                raise unexpected_return("C_SessionCancel", rv)
    finally:
        if not ended:
            for component in active:
                if component.key is not None:
                    objects.defer_destroy_until_session_close(component.key)
            facts["cleanup_deferred_to_session_close"] = True


def _measure_pair(
    objects: OwnedObjects,
    cipher: _Component,
    auth: _Component,
    data: bytes,
    expected_cipher: bytes,
    expected_auth: bytes,
    iv: bytes,
) -> None:
    session = objects.session
    operation = cipher.observation.operation
    cipher_final = f"C_{cipher.action}Final"
    auth_final = auth.observation.operation
    capacity = len(expected_cipher)
    if cipher.init(session, mech_bytes(ck.CKM_AES_CBC, iv)) != ck.CKR_OK:
        return
    auth.facts["dual_peer_init_ckr"] = int(ck.CKR_OK)
    rv = auth.init(session, mech_simple(auth.observation.mechanism))
    cipher.facts["dual_peer_init_ckr"] = rv
    if rv != ck.CKR_OK:
        return

    part = cipher.output(
        session, operation, capacity, expected_cipher, to_ubyte_buf(data), len(data)
    )
    auth.facts["dual_update_ckr"] = cipher.rv
    if part is None:
        if cipher.rv == ck.CKR_OK:
            cipher.stage = operation
            if cipher.facts.get("effect") != "incomplete-output":
                cipher.comparison = "mismatch"
        return
    tail = cipher.output(session, cipher_final, capacity, expected_cipher[len(part) :])
    if cipher.rv != ck.CKR_OK:
        return
    cipher.active = False
    if tail is None:
        cipher.stage = cipher_final
        if cipher.established == len(part):
            cipher.comparison = "mismatch"
        return
    actual = part + tail
    cipher.stage = cipher_final
    cipher.comparison = "match" if actual == expected_cipher else "mismatch"
    lengths = {"dual_cipher_length": len(actual), "dual_tail_length": len(tail)}
    if cipher.action == "Decrypt" and cipher.comparison == "mismatch":
        cipher.facts.update(lengths)
        return
    auth.facts.update(lengths)

    # DecryptFinal returns any buffered plaintext to the caller. Only the
    # dual Update itself feeds plaintext directly into the companion operation.
    if cipher.action == "Decrypt" and tail:
        rv = auth.call(session, f"C_{auth.action}Update", to_ubyte_buf(tail), len(tail))
        if rv != ck.CKR_OK:
            return
    if auth.action == "Verify":
        rv = auth.call(session, auth_final, to_ubyte_buf(expected_auth), len(expected_auth))
        auth.active = rv == ck.CKR_PENDING
        if rv == ck.CKR_OK:
            auth.stage, auth.comparison = auth_final, "match"
    else:
        result = auth.output(session, auth_final, len(expected_auth), expected_auth)
        if auth.rv == ck.CKR_OK:
            auth.active = False
            auth.stage = auth_final
            if auth.facts.get("effect") != "incomplete-output":
                auth.comparison = "match" if result == expected_auth else "mismatch"


def _import_key(
    objects: OwnedObjects, obs: CryptoObservation, key_type: ck.CKK, key: bytes, usage: int
) -> int:
    session = objects.session
    return obs.import_handle(
        objects,
        lambda: import_secret_key(
            session.raw,
            session.sh,
            key_type,
            key,
            {
                ck.CKA_TOKEN: False,
                ck.CKA_PRIVATE: False,
                ck.CKA_SENSITIVE: True,
                ck.CKA_EXTRACTABLE: False,
                usage: True,
            },
        ),
    )


@pytest.mark.parametrize("operation", tuple(_ACTIONS))
def test_dual_operation_known_answer(
    disposable_objects: OwnedObjects, record_property: RecordProperty, operation: str
) -> None:
    """Feed confirmed bytes only; seed-equal positions cannot prove delivery."""
    cipher_action, auth_action = _ACTIONS[operation]
    encrypt = cipher_action == "Encrypt"
    digest = auth_action == "Digest"
    final = f"C_{auth_action}Final"
    cipher_mech = ck.CKM_AES_CBC
    auth_mech = ck.CKM_SHA256 if digest else ck.CKM_SHA256_HMAC
    vector = public_vector_or_skip(
        lambda: aes_vector("cbc", _VECTOR), record_property, operation, cipher_mech, "sequence"
    )
    key, plain, ciphertext = (
        bytes.fromhex(vector[name])
        for name in (
            "key_hex",
            "plaintext_hex",
            "ciphertext_hex",
        )
    )
    iv = bytes.fromhex(vector["params"]["iv_hex"])
    data, expected_cipher = (plain, ciphertext) if encrypt else (ciphertext, plain)
    expected_auth = (
        hashlib.sha256(plain).digest() if digest else hmac.digest(_HMAC_KEY, plain, "sha256")
    )
    common: PublicFields = {"input_form": operation, "message_length": len(plain)}
    cipher_obs = CryptoObservation(
        operation,
        cipher_mech,
        {
            **common,
            "check_method": "known_answer",
            "iv_length": len(iv),
            "key_bits": len(key) * 8,
            "key_usage": cipher_action.lower(),
            "input_length": len(data),
            "output_capacity": len(expected_cipher),
        },
        f"bundled-{_VECTOR}",
        record_property,
        call_shape="sequence",
        import_key_encoding="aes",
    )
    auth_obs = CryptoObservation(
        final,
        auth_mech,
        {
            **common,
            "check_method": "independent_implementation",
            "signature_length" if auth_action == "Verify" else "output_length": len(expected_auth),
            **(
                {} if digest else {"key_bits": len(_HMAC_KEY) * 8, "key_usage": auth_action.lower()}
            ),
        },
        f"host-{auth_mech!s}-{_VECTOR}",
        record_property,
        call_shape="sequence",
        import_key_encoding=None if digest else "generic-secret",
    )
    session = disposable_objects.session
    cipher_obs.require_functions(
        session,
        operation,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        f"C_{cipher_action}Init",
        f"C_{cipher_action}Final",
        f"C_{auth_action}Init",
        final,
        *((f"C_{auth_action}Update",) if not encrypt else ()),
    )
    cipher_obs.no_operation_if_unadvertised(session)
    cipher_obs.require_mechanism(session, auth_mech)
    # The dual call has no mechanism flag of its own. Check each component.
    replace(cipher_obs, operation=f"C_{cipher_action}").require_functions(session, check_flag=True)
    auth_obs.require_functions(session, check_flag=True)

    cipher_key = _import_key(
        disposable_objects,
        cipher_obs,
        ck.CKK_AES,
        key,
        ck.CKA_ENCRYPT if encrypt else ck.CKA_DECRYPT,
    )
    auth_key = (
        None
        if digest
        else _import_key(
            disposable_objects,
            auth_obs,
            ck.CKK_GENERIC_SECRET,
            _HMAC_KEY,
            ck.CKA_SIGN if auth_action == "Sign" else ck.CKA_VERIFY,
        )
    )
    cipher = _Component(cipher_obs, cipher_action, cipher_key)
    auth = _Component(auth_obs, auth_action, auth_key)
    cleanup: PublicFields = {}
    try:
        _measure_pair(disposable_objects, cipher, auth, data, expected_cipher, expected_auth, iv)
    finally:
        try:
            _cancel_active(disposable_objects, (cipher, auth), cleanup)
        finally:
            cipher.publish(cleanup)
            auth.publish(cleanup)
