"""Bounded classic and message signing/verification for owned Profile objects."""

from collections.abc import Callable
from ctypes import addressof, byref
from dataclasses import dataclass
from typing import Any, Literal

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.recipes import to_ubyte_buf
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.testcases.characterization._measure import Comparison, PublicFields
from pkcs11_check.testcases.characterization_disposable._cipher import defined_output_length
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)

type SignatureShape = Literal["single", "multipart", "message", "message_multipart"]
type SignatureDirection = Literal["sign", "verify"]
type _Step = tuple[str, tuple[Any, ...]]

_VERIFY_REJECTIONS = (int(ck.CKR_SIGNATURE_INVALID), int(ck.CKR_SIGNATURE_LEN_RANGE))


@dataclass(frozen=True)
class OwnedSignatureKey:
    """Acquire an already tracked key or stop after a separate prerequisite receipt."""

    acquire: Callable[[], int | None]


@dataclass(frozen=True)
class SignatureForm:
    direction: SignatureDirection
    shape: SignatureShape
    signature_at_init: bool = False

    def __post_init__(self) -> None:
        if self.signature_at_init and (
            self.direction != "verify" or self.shape not in ("single", "multipart")
        ):
            raise ValueError("Signature-first initialization requires a Verify continuation form.")

    @property
    def _action(self) -> str:
        return "VerifySignature" if self.signature_at_init else self.direction.title()

    @property
    def operation(self) -> str:
        if self.signature_at_init:
            return "C_VerifySignatureFinal" if self.shape == "multipart" else "C_VerifySignature"
        suffix = "Message" if self.shape in ("message", "message_multipart") else ""
        return f"C_{self._action}{suffix}"

    def _steps(
        self, parts: tuple[bytes | None, ...], signature_args: tuple[Any, ...]
    ) -> list[_Step]:
        action = self._action
        data = [(None, 0) if part is None else (to_ubyte_buf(part), len(part)) for part in parts]
        match self.shape:
            case "single":
                return [(self.operation, (*data[0], *signature_args))]
            case "multipart":
                return [
                    *((f"C_{action}Update", part) for part in data),
                    (f"C_{action}Final", signature_args),
                ]
            case "message":
                return [
                    (self.operation, (None, 0, *data[0], *signature_args)),
                    (f"C_Message{action}Final", ()),
                ]
            case "message_multipart":
                # PKCS #11 3.1 §§5.14, 5.16: intermediate Next has no
                # signature arguments. Only the last Next consumes or returns one.
                next_stage = f"C_{action}MessageNext"
                absent = None if self.direction == "sign" else 0
                return [
                    (f"C_{action}MessageBegin", (None, 0)),
                    *((next_stage, (None, 0, *part, None, absent)) for part in data[:-1]),
                    (next_stage, (None, 0, *data[-1], *signature_args)),
                    (f"C_Message{action}Final", ()),
                ]

    def _execute(
        self,
        objects: OwnedObjects,
        obs: CryptoObservation,
        create: Callable[[], int] | OwnedSignatureKey,
        packed: PackedMechanism,
        parts: tuple[bytes | None, ...],
        signature_args: tuple[Any, ...],
        output_length: ck.CK_ULONG | None = None,
        *,
        check_effect: Callable[[], Comparison],
        init_signature_args: tuple[Any, ...] = (),
    ) -> tuple[str, PublicFields, Comparison] | None:
        message = self.shape in ("message", "message_multipart")
        if not parts or (self.shape in ("single", "message") and len(parts) != 1):
            raise ValueError("Signature parts do not match the selected call form.")
        if None in parts and (self.direction, self.shape) != ("sign", "single"):
            raise ValueError("NULL data requires a single-part signing form.")
        if (obs.operation, obs.call_shape) != (self.operation, self.shape):
            raise ValueError("Signature observation does not match the selected call form.")
        if packed.ck.mechanism != obs.mechanism:
            raise ValueError("Signature observation does not match the supplied mechanism.")
        action = self._action
        init = f"C_Message{action}Init" if message else f"C_{action}Init"
        steps = self._steps(parts, signature_args)
        # A message process has a separate Final after the signature result.
        effect_index = len(steps) - (2 if message else 1)
        s = objects.session
        obs.no_operation_if_unadvertised(s)
        import_slot = () if isinstance(create, OwnedSignatureKey) else ("C_CreateObject",)
        obs.require_functions(
            s,
            "C_GetMechanismInfo",
            *import_slot,
            "C_DestroyObject",
            init,
            *(name for name, _ in steps),
            check_flag=True,
        )
        key = (
            create.acquire()
            if isinstance(create, OwnedSignatureKey)
            else obs.import_handle(objects, create)
        )
        if key is None:
            return None
        capacity = output_length.value if output_length is not None else 0
        facts: PublicFields = {"completed_steps": 0}
        active = False
        effect = False
        error: CkrAssertionError | None = None
        data_rejection: tuple[str, int] | None = None
        comparison: Comparison = "not_applicable"
        stage = init
        try:
            rv = int(getattr(s.raw, init)(s.sh, packed.byref(), key, *init_signature_args))
            facts["init_ckr"] = rv
            active = rv in (ck.CKR_OK, ck.CKR_PENDING)
            expect_rv(rv, ck.CKR_OK, operation=init)
            facts["completed_steps"] = 1
            for index, (stage, args) in enumerate(steps):
                effect = index == effect_index
                rv = int(getattr(s.raw, stage)(s.sh, *args))
                if not message and rv not in (ck.CKR_BUFFER_TOO_SMALL, ck.CKR_PENDING):
                    # A classic terminal data call ends the operation. Classic
                    # Update also ends it on a returned error.
                    active = not effect and rv == ck.CKR_OK
                if effect and output_length is not None:
                    length = defined_output_length(rv, output_length, capacity)
                    if length is not None:
                        facts["returned_length"] = length
                if message and index == len(steps) - 1:
                    facts.update(final_stage=stage, final_ckr=rv)
                if message and effect and self.direction == "verify" and rv in _VERIFY_REJECTIONS:
                    # The last data call rejected the signature. The message-based
                    # verification process still needs its separate Final.
                    facts.update(data_stage=stage, data_ckr=rv, data_comparison="not_applicable")
                    data_rejection = (stage, rv)
                    continue
                expect_rv(rv, ck.CKR_OK, operation=stage)
                if data_rejection is None:
                    facts["completed_steps"] = index + 2
                if effect:
                    comparison = check_effect()
                    if message:
                        facts.update(data_stage=stage, data_ckr=rv, data_comparison=comparison)
            active = False
        except CkrAssertionError as exc:
            error = exc
        finally:
            try:
                if active:
                    self._cancel(objects, key, message, facts)
            finally:
                if error is not None:
                    signature_in_scope = self.signature_at_init or (
                        effect and self.direction == "verify"
                    )
                    rejections = _VERIFY_REJECTIONS if signature_in_scope else ()
                    if not obs.refusal_if_measured(
                        error.rv,
                        error.operation or stage,
                        facts=facts,
                        extra_rejections=rejections,
                        error_context={"call_shape": self.shape, **facts},
                        first_part=self.shape == "multipart" and facts["completed_steps"] == 1,
                    ):
                        raise error
        if error is not None:
            return None
        if data_rejection is not None:
            stage, rv = data_rejection
            obs.refusal_if_measured(rv, stage, facts=facts, extra_rejections=_VERIFY_REJECTIONS)
            return None
        return stage, facts, comparison

    def _cancel(self, objects: OwnedObjects, key: int, message: bool, facts: PublicFields) -> None:
        s = objects.session
        flag = getattr(ck, f"CKF_{'MESSAGE_' if message else ''}{self.direction.upper()}")
        ended = False
        try:
            if "C_SessionCancel" not in s.raw.available_function_names():
                facts["cleanup_cancel_status"] = "unavailable"
                return
            facts.update(cleanup_stage="C_SessionCancel", cleanup_cancel_status="interrupted")
            rv = int(s.raw.C_SessionCancel(s.sh, flag))
            facts["cleanup_cancel_ckr"] = rv
            ended = rv == ck.CKR_OK
            facts["cleanup_cancel_status"] = "succeeded" if ended else "failed"
        finally:
            if not ended:
                objects.defer_destroy_until_session_close(key)
                facts["cleanup_deferred_to_session_close"] = True

    def sign_checked(
        self,
        objects: OwnedObjects,
        obs: CryptoObservation,
        create: Callable[[], int] | OwnedSignatureKey,
        packed: PackedMechanism,
        parts: tuple[bytes, ...],
        capacity: int,
        check: Callable[[bytes], bool],
    ) -> bytes | None:
        """Use a fixed capacity and return checked bytes only to the case."""
        return self.sign_checked_buffer(
            objects, obs, create, packed, parts, capacity, lambda _base, actual: check(actual)
        )

    def sign_checked_buffer(
        self,
        objects: OwnedObjects,
        obs: CryptoObservation,
        create: Callable[[], int] | OwnedSignatureKey,
        packed: PackedMechanism,
        parts: tuple[bytes | None, ...],
        capacity: int,
        check: Callable[[int, bytes], bool],
    ) -> bytes | None:
        """Supply the buffer base for validating offsets in structured signing output."""
        if self.direction != "sign" or capacity <= 0:
            raise ValueError("A signing form requires a positive output capacity.")
        output = (ck.CK_BYTE * capacity)()
        length = ck.CK_ULONG(capacity)
        actual = None

        def check_effect() -> Comparison:
            nonlocal actual
            if not 0 < length.value <= capacity:
                return "mismatch"
            actual = bytes(output[: length.value])
            if not any(actual):
                return "mismatch"  # A check of the width alone would take an unwritten buffer.
            return "match" if check(addressof(output), actual) else "mismatch"

        result = self._execute(
            objects,
            obs,
            create,
            packed,
            parts,
            (output, byref(length)),
            length,
            check_effect=check_effect,
        )
        if result is None:
            return None
        stage, facts, comparison = result
        obs.complete(comparison=comparison, stage=stage, facts=facts)
        return actual if comparison == "match" else None

    def verify_checked(
        self,
        objects: OwnedObjects,
        obs: CryptoObservation,
        create: Callable[[], int],
        packed: PackedMechanism,
        parts: tuple[bytes, ...],
        signature: bytes,
    ) -> None:
        """Submit the supplied positive control and preserve the stage evaluating it."""
        if self.direction != "verify" or not signature:
            raise ValueError("A verification form requires a nonempty signature.")
        signature_args = (to_ubyte_buf(signature), len(signature))
        result = self._execute(
            objects,
            obs,
            create,
            packed,
            parts,
            () if self.signature_at_init else signature_args,
            check_effect=lambda: "match",
            init_signature_args=signature_args if self.signature_at_init else (),
        )
        if result is not None:
            stage, facts, comparison = result
            obs.complete(comparison=comparison, stage=stage, facts=facts)
