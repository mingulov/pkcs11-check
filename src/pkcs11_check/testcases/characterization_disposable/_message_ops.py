"""Bounded classic and message signing/verification for owned Profile objects."""

from collections.abc import Callable
from ctypes import byref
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

    @property
    def operation(self) -> str:
        suffix = "Message" if self.shape in ("message", "message_multipart") else ""
        return f"C_{self.direction.title()}{suffix}"

    def _steps(self, parts: tuple[bytes, ...], signature_args: tuple[Any, ...]) -> list[_Step]:
        action = self.direction.title()
        data = [(to_ubyte_buf(part), len(part)) for part in parts]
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
        parts: tuple[bytes, ...],
        signature_args: tuple[Any, ...],
        output_length: ck.CK_ULONG | None = None,
    ) -> tuple[str, PublicFields] | None:
        message = self.shape in ("message", "message_multipart")
        if not parts or (self.shape in ("single", "message") and len(parts) != 1):
            raise ValueError("Signature parts do not match the selected call form.")
        if (obs.operation, obs.call_shape) != (self.operation, self.shape):
            raise ValueError("Signature observation does not match the selected call form.")
        if packed.ck.mechanism != obs.mechanism:
            raise ValueError("Signature observation does not match the supplied mechanism.")
        action = self.direction.title()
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
        stage = init
        try:
            rv = int(getattr(s.raw, init)(s.sh, packed.byref(), key))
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
                expect_rv(rv, ck.CKR_OK, operation=stage)
                facts["completed_steps"] = index + 2
            active = False
        except CkrAssertionError as exc:
            error = exc
        finally:
            try:
                if active:
                    self._cancel(objects, key, message, facts)
            finally:
                if error is not None:
                    rejected_tag = effect and self.direction == "verify"
                    rejections = _VERIFY_REJECTIONS if rejected_tag else ()
                    if not obs.refusal_if_measured(
                        error.rv,
                        error.operation or stage,
                        facts=facts,
                        extra_rejections=rejections,
                    ):
                        raise error
        return (stage, facts) if error is None else None

    def _cancel(self, objects: OwnedObjects, key: int, message: bool, facts: PublicFields) -> None:
        s = objects.session
        flag = getattr(ck, f"CKF_{'MESSAGE_' if message else ''}{self.direction.upper()}")
        ended = False
        try:
            if "C_SessionCancel" in s.raw.available_function_names():
                facts["cleanup_stage"] = "C_SessionCancel"
                rv = int(s.raw.C_SessionCancel(s.sh, flag))
                facts["cleanup_cancel_ckr"] = rv
                ended = rv == ck.CKR_OK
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
        if self.direction != "sign" or capacity <= 0:
            raise ValueError("A signing form requires a positive output capacity.")
        output = (ck.CK_BYTE * capacity)()
        length = ck.CK_ULONG(capacity)
        result = self._execute(objects, obs, create, packed, parts, (output, byref(length)), length)
        if result is None:
            return None
        stage, facts = result
        comparison: Comparison = "mismatch"
        actual = None
        if 0 < length.value <= capacity:
            actual = bytes(output[: length.value])
            if not any(actual):
                comparison = "not_applicable"  # An unchanged zero buffer cannot prove delivery.
            elif check(actual):
                comparison = "match"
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
        result = self._execute(
            objects, obs, create, packed, parts, (to_ubyte_buf(signature), len(signature))
        )
        if result is not None:
            stage, facts = result
            obs.complete(comparison="match", stage=stage, facts=facts)
