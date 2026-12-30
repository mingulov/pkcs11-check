"""Common observation and owned-session-object handling for disposable cases."""

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Never

import pytest

from pkcs11_check.core.characterization.admission import mechanism_prerequisite_flags
from pkcs11_check.fixtures import RawSession, _record_fixture_cleanup
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.rv import REFUSAL_RVS, CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKM,
    CKR_ACTION_PROHIBITED,
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DATA_LEN_RANGE,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_SESSION_READ_ONLY,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases.characterization._inventory import read_metadata, require_advertisement
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    Behavior,
    Comparison,
    PublicFields,
    RecordProperty,
    emit,
    fail_measurement,
    not_attempted,
    record_error,
)
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_REFUSALS = EXPLICIT_REFUSALS | {
    int(CKR_ACTION_PROHIBITED),
    int(CKR_KEY_FUNCTION_NOT_PERMITTED),
    int(CKR_SESSION_READ_ONLY),
    int(CKR_TOKEN_WRITE_PROTECTED),
    int(CKR_USER_NOT_LOGGED_IN),
}
_OP_REJECTIONS = {
    int(CKR_ARGUMENTS_BAD),
    int(CKR_BUFFER_TOO_SMALL),
    int(CKR_CURVE_NOT_SUPPORTED),
    int(CKR_DATA_LEN_RANGE),
    int(CKR_DOMAIN_PARAMS_INVALID),
    int(CKR_KEY_SIZE_RANGE),
    int(CKR_KEY_TYPE_INCONSISTENT),
    int(CKR_MECHANISM_INVALID),
    int(CKR_MECHANISM_PARAM_INVALID),
    int(CKR_PARAMETER_SET_NOT_SUPPORTED),
}
_IMPORT_REJECTIONS = _OP_REJECTIONS | REFUSAL_RVS
_TEMPLATE_STAGES = {
    "C_CreateObject",
    "C_GenerateKey",
    "C_GenerateKeyPair",
    "C_DeriveKey",
    "C_UnwrapKey",
}
_KEY_FIELDS = frozenset(
    ("key_bits", "key_usage", "key_encoding", "curve", "point_encoding", "parameter_set")
)


@dataclass
class OwnedObjects:
    """Track only newly returned handles, never existing/borrowed token objects."""

    session: RawSession
    _handles: list[int] = field(default_factory=list)

    def add(self, create: Callable[[], int]) -> int:
        handle = create()
        if handle <= 0 or handle in self._handles:
            raise RuntimeError("Module did not return a new session-object handle")
        self._handles.append(handle)
        return handle

    def add_pair(self, create: Callable[[], tuple[int, int]]) -> tuple[int, int]:
        public, private = create()
        if public == private or any(
            handle <= 0 or handle in self._handles for handle in (public, private)
        ):
            raise RuntimeError("Module did not return distinct new session-object handles")
        self._handles.extend((public, private))
        return public, private

    def defer_destroy_until_session_close(self, handle: int) -> None:
        """Leave this owned session object to the existing session teardown.

        Used when a pending native operation cannot safely release its key.
        This does not emit a destroy receipt or claim that close succeeded.
        """
        defer_owned_key_destruction(self.session, handle)

    def close(self) -> None:
        errors = []
        owned = len(self._handles)
        raw = self.session.raw
        for handle in reversed(self._handles):
            if isinstance(raw, SessionObjectGuard) and raw.is_destroy_deferred(handle):
                continue
            rv = destroy_quietly(self.session.raw, self.session.sh, handle)
            _record_fixture_cleanup("destroy_object", rv, fixture_name="disposable_objects")
            if rv != CKR_OK:
                errors.append(rv)
        self._handles.clear()
        if isinstance(raw, SessionObjectGuard) and (closed := raw.close_read_write()) != CKR_OK:
            raise RuntimeError(
                f"Cleanup could not close the read/write session: {ckr_name(closed)}"
            )
        if errors:
            raise RuntimeError(
                f"Cleanup: C_DestroyObject refused {len(errors)} of {owned} own objects: "
                + ", ".join(sorted({"no answer" if rv is None else ckr_name(rv) for rv in errors}))
            )


def defer_owned_key_destruction(session: RawSession, handle: int) -> None:
    raw = session.raw
    if not isinstance(raw, SessionObjectGuard):
        raise RuntimeError("Pending key cleanup requires the guarded disposable session.")
    raw.defer_destroy_until_session_close(handle)


def object_facts() -> PublicFields:
    """What an observation says if the module refused its objects at first.

    That is in a read-only session, or without a label.
    """
    facts: PublicFields = {"observed_rw": True} if SessionObjectGuard.in_read_write else {}
    if SessionObjectGuard.unlabelled_ckr is not None:
        facts["unlabelled_ckr"] = SessionObjectGuard.unlabelled_ckr
    return facts


@pytest.fixture
def disposable_objects(
    p11_characterization_disposable_session: RawSession,
) -> Iterator[OwnedObjects]:
    """The runner's separately validated fixture is required; no fallback is possible."""
    objects = OwnedObjects(p11_characterization_disposable_session)
    try:
        yield objects
    finally:
        objects.close()


def refusal_kind(rv: int, stage: str, extra_rejections: tuple[int, ...] = ()) -> Behavior | None:
    """What a clean refusal with ``rv`` is called; None if the answer is no such refusal."""
    rejections = _IMPORT_REJECTIONS if stage in _TEMPLATE_STAGES else _OP_REJECTIONS
    if stage == "C_Decrypt":
        rejections = rejections | {
            int(CKR_ENCRYPTED_DATA_INVALID),
            int(CKR_ENCRYPTED_DATA_LEN_RANGE),
        }
    if rv in _REFUSALS:
        return "refused"
    return "rejected" if rv in rejections or rv in extra_rejections else None


@dataclass
class CryptoObservation:
    operation: str
    mechanism: CKM
    parameters: PublicFields
    oracle_id: str
    record_property: RecordProperty
    call_shape: str = "single"
    import_key_encoding: str | None = None

    def context(self, stage: str, facts: PublicFields | None = None) -> PublicFields:
        return {
            "profile": "disposable",
            "fixture": "disposable_serial_session",
            "call_shape": self.call_shape,
            "advertised": True,
            "returned_stage": stage,
            **object_facts(),
            **(facts or {}),
        }

    def complete(
        self,
        *,
        comparison: Comparison,
        facts: PublicFields | None = None,
        stage: str | None = None,
    ) -> None:
        emit(
            self.record_property,
            operation=self.operation,
            mechanism=self.mechanism,
            parameters=self.parameters,
            context=self.context(stage or self.operation, facts),
            ckr=int(CKR_OK),
            behavior="returned",
            oracle_id=self.oracle_id,
            comparison=comparison,
        )

    def refusal_if_measured(
        self,
        rv: int,
        stage: str,
        *,
        facts: PublicFields | None = None,
        comparison: Comparison = "not_applicable",
        extra_rejections: tuple[int, ...] = (),
        error_context: PublicFields | None = None,
        first_part: bool = False,
    ) -> bool:
        """Record a clean refusal; False if the answer is an error, which is recorded too.

        ``first_part``: the module accepted the start and had no data yet. If it knows no
        operation then, it does this mechanism only in one call.
        """
        is_import = stage == "C_CreateObject"
        behavior = refusal_kind(rv, stage, extra_rejections)
        if first_part and rv == CKR_OPERATION_NOT_INITIALIZED:
            behavior = "refused"
        if behavior is None:
            record_error(
                self.record_property,
                stage if is_import else self.operation,
                stage,
                None if is_import else self.mechanism,
                rv,
                context=error_context,
            )
            return False
        # A failed prerequisite is not evidence that the planned crypto call was attempted.
        params = (
            {key: value for key, value in self.parameters.items() if key in _KEY_FIELDS}
            if is_import
            else self.parameters
        )
        context = self.context(stage, facts)
        if is_import:
            if self.import_key_encoding is not None:
                # The actual import representation can differ from crypto inputs.
                params["key_encoding"] = self.import_key_encoding
            # Advertisement was checked for the intended crypto mechanism,
            # not for object creation, which is the only observed action here.
            context.pop("advertised")
            context["call_shape"] = "single"
        emit(
            self.record_property,
            operation=stage if is_import else self.operation,
            mechanism=None if is_import else self.mechanism,
            parameters=params,
            context=context,
            ckr=rv,
            behavior=behavior,
            oracle_id=None if is_import else self.oracle_id,
            comparison=comparison,
        )
        return True

    def refusal_after_steps(
        self, rv: int, stage: str, *, facts: PublicFields, wrong_before: bool
    ) -> bool:
        """Like `refusal_if_measured`, for a later step of a sequence.

        A wrong value of an earlier step is the result then: a refusal does not take it back.
        """
        if wrong_before and refusal_kind(rv, stage) is not None:
            self.complete(comparison="mismatch", facts=facts)
            return True
        return self.refusal_if_measured(rv, stage, facts=facts)

    def keep_answer(self, rv: int, stage: str) -> None:
        """Record an answer to one of several forms of the input, whatever code it is."""
        emit(
            self.record_property,
            operation=self.operation,
            mechanism=self.mechanism,
            parameters=self.parameters,
            context=self.context(stage),
            ckr=rv,
            behavior=refusal_kind(rv, stage) or "rejected",
            oracle_id=self.oracle_id,
        )

    def effect_error(self, exc: CkrAssertionError, stage: str, completed: int) -> None:
        """Attach an effect refusal or keep the successful prefix beside an error."""
        facts: PublicFields = {"completed_steps": completed}
        if self.refusal_if_measured(int(exc.rv), stage, facts=facts):
            return
        self.complete(comparison="not_applicable", facts=facts)
        raise exc

    def import_handle(self, objects: OwnedObjects, create: Callable[[], int]) -> int:
        handle = self.import_or_refusal(objects, create)
        if handle is None:
            # The import returned a meaningful CKR. The planned crypto
            # measurement did not happen, so only the prerequisite has a receipt.
            pytest.skip("Session-object prerequisite not met; planned operation not attempted")
        return handle

    def import_or_refusal(self, objects: OwnedObjects, create: Callable[[], int]) -> int | None:
        """The new key, or None after the refusal was recorded."""
        try:
            return objects.add(create)
        except CkrAssertionError as exc:
            if not self.refusal_if_measured(int(exc.rv), "C_CreateObject"):
                raise
            return None

    def not_attempted(self, reason: str, prerequisite: str | None = None) -> Never:
        not_attempted(
            self.record_property,
            self.operation,
            self.mechanism,
            self.call_shape,
            reason,
            prerequisite,
        )

    def require_mechanism(self, session: RawSession, mechanism: CKM) -> None:
        require_advertisement(
            session,
            self.record_property,
            self.operation,
            self.mechanism,
            self.call_shape,
            mechanism,
        )

    def no_operation_if_unadvertised(self, session: RawSession) -> None:
        self.require_mechanism(session, self.mechanism)

    def require_functions(
        self, session: RawSession, *functions: str, check_flag: bool = False
    ) -> None:
        """Check the selected table and, where requested, the call form's mechanism flags."""
        available = session.raw.available_function_names()
        for name in functions:
            if name not in available:
                self.not_attempted("function_entry_point_unavailable", name)
        if not check_flag:
            return
        self.require_flags(session, *mechanism_prerequisite_flags(self.operation, self.call_shape))

    def require_flags(self, session: RawSession, *names: str) -> None:
        """Do not attempt what the module excludes itself. If it says nothing, the attempt tells."""
        info = read_metadata(session, self.mechanism)
        rv = info["ckrs"][-1]
        if rv not in (CKR_OK, ck.CKR_FUNCTION_NOT_SUPPORTED):
            fail_measurement(self.record_property, "C_GetMechanismInfo", rv, self.mechanism)
        for name in names if "flags" in info else ():
            if not info["flags"] & getattr(ck, name):
                self.not_attempted("mechanism_flag_not_advertised", name)
