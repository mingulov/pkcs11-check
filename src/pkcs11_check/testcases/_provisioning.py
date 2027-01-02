"""Key-provisioning injection: get a setup object into the token by the best available means.

create -> (opt-in) unwrap -> skip. See docs/.../key-provisioning-injection-design.md.
"""

from __future__ import annotations

import functools
import hashlib
import shlex
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, NamedTuple, NoReturn, Protocol, runtime_checkable

import pytest
from asn1crypto.core import ObjectIdentifier as _Asn1OID  # type: ignore[import-untyped]
from cryptography.exceptions import UnsupportedAlgorithm as _UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec as _crypto_ec
from cryptography.hazmat.primitives.asymmetric import ed25519 as _crypto_ed25519
from cryptography.hazmat.primitives.asymmetric import rsa as _crypto_rsa
from cryptography.hazmat.primitives.serialization import Encoding as _Encoding
from cryptography.hazmat.primitives.serialization import PublicFormat as _PublicFormat
from cryptography.x509 import ObjectIdentifier as _CryptoObjectIdentifier

from pkcs11_check.classification import classify, raise_for_record, record_as, xfail_as
from pkcs11_check.core.call_counters import counted_bucket
from pkcs11_check.core.operator_command import without_secrets
from pkcs11_check.core.provisioning_events import (  # noqa: F401 - also used through this module
    EXTERNAL_FAILED,
    ProvisioningEvent,
    clear_provisioning_events,
    get_provisioning_events,
    record_provisioning_event,
)
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw import sw_wrap
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.der import decode_ec_point
from pkcs11_check.raw.ec import named_curve
from pkcs11_check.raw.known_state import session_state
from pkcs11_check.raw.metadata_std import KEY_TYPE_NAMES
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.pack_mechanisms import mech_oaep, mech_rsa_aes_key_wrap
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    gives_no_reason,
    is_standard_ckr,
    is_vendor_defined_ckr,
    refusal_name,
    worked_in,
)
from pkcs11_check.raw.shared_objects import is_ordinary, is_unobjectionable
from pkcs11_check.raw.types_std import (
    CKA_CERTIFICATE_TYPE,
    CKA_CLASS,
    CKA_COEFFICIENT,
    CKA_DECRYPT,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_ENCRYPT,
    CKA_EXPONENT_1,
    CKA_EXPONENT_2,
    CKA_EXTRACTABLE,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PRIME_1,
    CKA_PRIME_2,
    CKA_PRIVATE_EXPONENT,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_SUBJECT,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKC_X_509,
    CKF_UNWRAP,
    CKG,
    CKG_MGF1_SHA1,
    CKG_MGF1_SHA256,
    CKK_AES,
    CKK_EC,
    CKK_EC_EDWARDS,
    CKK_GENERIC_SECRET,
    CKK_RSA,
    CKM,
    CKM_AES_KEY_GEN,
    CKM_AES_KEY_WRAP_KWP,
    CKM_RSA_AES_KEY_WRAP,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA256,
    CKM_SHA_1,
    CKO_CERTIFICATE,
    CKO_DATA,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_ACTION_PROHIBITED,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_KEY_UNEXTRACTABLE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_USER_TYPE_INVALID,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._error_tuples import lists_refusal
from pkcs11_check.testcases._genuine_data import fail_if_code_calls_invalid
from pkcs11_check.testcases._import_negotiation import (
    RefusedImportError,
    create_object_negotiated,
    refuses_import,
)
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._unjudged_refusal import (
    MissingCall,
    missing_call,
    skip_missing,
)

_ATTRIBUTE_REFUSALS = (
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
)


def _attribute_refusal(exc: CkrAssertionError, label: str, *, fresh: bool = False) -> None:
    if fresh and exc.rv == CKR_OBJECT_HANDLE_INVALID:
        classify(
            "self_contradiction",
            kind="lifecycle",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            actual=exc.rv,
            summary=f"{label}: newly acquired object handle is invalid",
        )
    if exc.rv not in _ATTRIBUTE_REFUSALS:
        raise exc
    record_as(
        "not_operational",
        kind="metadata",
        label=label,
        operation="C_GetAttributeValue",
        inherit_mechanism=False,
        actual=exc.rv,
    )


def _destroy_handles(rs: Any, handles: list[int]) -> None:
    """Attempt every cleanup, retaining cleanup faults alongside provider evidence."""
    from pkcs11_check.core.crash_codes import crash_detail_name, ctypes_access_violation_code
    from pkcs11_check.raw.recipes import destroy_quietly

    # Nested cleanup must keep an already classified crash as the terminating
    # outcome even when another handle's destruction raises an ordinary error.
    crash_record = getattr(sys.exception(), "_pkcs11_check_classification", None)
    if getattr(crash_record, "reason", None) != "crash":
        crash_record = None
    errors: list[BaseException] = []
    for handle in handles:
        try:
            destroy_quietly(rs.raw, rs.sh, handle)
        except BaseException as exc:
            windows_status = ctypes_access_violation_code(exc)
            if windows_status is not None:
                crash_record = record_as(
                    "crash",
                    kind="lifecycle",
                    label="provisioning cleanup",
                    operation="C_DestroyObject",
                    summary="Provisioning cleanup: ctypes access violation",
                    detail={
                        "windows_status": windows_status,
                        "signal": crash_detail_name(windows_status),
                    },
                )
            else:
                record_as(
                    "oracle",
                    kind="lifecycle",
                    label="provisioning cleanup",
                    operation="C_DestroyObject",
                    actual=exc.rv if isinstance(exc, CkrAssertionError) else None,
                    summary=f"Provisioning cleanup raised {type(exc).__name__}",
                )
            errors.append(exc)
    if errors:
        error = (
            errors[0]
            if len(errors) == 1
            else BaseExceptionGroup("Provisioning cleanup failures", errors)
        )
        try:
            raise error
        except BaseException:
            if crash_record is not None:
                raise_for_record(crash_record)
            raise


def _rsa_public_der(n_bytes: Any, e_bytes: Any) -> bytes | None:
    """Validate both available RSA operands before deciding whether DER is possible."""
    failures = []
    for name, value in (("CKA_MODULUS", n_bytes), ("CKA_PUBLIC_EXPONENT", e_bytes)):
        if value is MISSING_ATTRIBUTE:
            continue
        if not isinstance(value, bytes) or not value or int.from_bytes(value, "big") < 3:
            failures.append(
                record_as(
                    "wrong_result",
                    kind="metadata",
                    label=name,
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary=f"{name}: malformed RSA component",
                )
            )
        elif int.from_bytes(value, "big") % 2 == 0:
            failures.append(
                record_as(
                    "wrong_result",
                    kind="metadata",
                    label=name,
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary=f"{name}: RSA component must be odd",
                )
            )
    if failures:
        raise_for_record(failures[-1])
    if n_bytes is MISSING_ATTRIBUTE or e_bytes is MISSING_ATTRIBUTE:
        return None
    try:
        pub = _crypto_rsa.RSAPublicNumbers(
            int.from_bytes(e_bytes, "big"), int.from_bytes(n_bytes, "big")
        ).public_key()
    except ValueError:
        classify(
            "wrong_result",
            kind="metadata",
            label="RSA public components",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary="Invalid RSA modulus/exponent relationship",
        )
        raise AssertionError("classification must terminate")
    return pub.public_bytes(_Encoding.DER, _PublicFormat.SubjectPublicKeyInfo)


def _readable_kek(value: Any, *, bootstrap: bool = False) -> bytes | None:
    if value is MISSING_ATTRIBUTE:
        return None
    if not isinstance(value, bytes) or len(value) not in ((32,) if bootstrap else (16, 24, 32)):
        classify(
            "wrong_result",
            kind="metadata",
            label="CKA_VALUE wrapping key",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary="Malformed AES wrapping key value",
        )
    assert isinstance(value, bytes)
    return value


def _split_provision_cmd(cmd_str: str) -> list[str]:
    """Split an external-provision command line. POSIX shells use POSIX quoting;
    on Windows, backslash path separators must not be treated as escapes."""
    return shlex.split(cmd_str, posix=(sys.platform != "win32"))


@dataclass(frozen=True)
class WrapContext:
    rsa_pub_der: bytes | None  # bootstrap/configured RSA unwrap key public part
    rsa_unwrap_handle: int | None = None  # RSA private key handle for C_UnwrapKey
    aes_kek_handle: int | None = None  # AES KEK handle for C_UnwrapKey (AES-KWP path)
    sym_kek: bytes | None = None  # symmetric KEK value (readable AES key bytes)
    aes_bits: int = 256
    oaep_hash: str = "sha1"  # OAEP hash algorithm: "sha1" or "sha256"
    strategy_name: str | None = None  # resolved winning strategy name


@runtime_checkable
class WrapStrategy(Protocol):
    name: str
    unwrap_mech: int

    def usable(self, profile: Any) -> bool: ...

    def max_target_size(self, ctx: WrapContext) -> int | None: ...  # None = unbounded

    def wrap(self, ctx: WrapContext, target: bytes) -> bytes: ...

    def unwrap_mech_param(self, ctx: WrapContext) -> PackedMechanism | None: ...

    def unwrapping_key_handle(self, ctx: WrapContext) -> int | None: ...

    def has_material(self, ctx: WrapContext) -> bool: ...


class RsaAesKeyWrap:
    name = "rsa_aes_key_wrap"
    unwrap_mech: int = CKM_RSA_AES_KEY_WRAP

    def usable(self, profile: Any) -> bool:
        return bool(profile.supports_unwrap_mech(self.unwrap_mech))

    def max_target_size(self, ctx: WrapContext) -> int | None:
        return None  # AES-KWP layer carries any size

    def wrap(self, ctx: WrapContext, target: bytes) -> bytes:
        assert ctx.rsa_pub_der is not None
        return sw_wrap.rsa_aes_key_wrap_blob(
            ctx.rsa_pub_der, target, aes_bits=ctx.aes_bits, oaep_hash=ctx.oaep_hash
        )

    def unwrap_mech_param(self, ctx: WrapContext) -> PackedMechanism:
        return mech_rsa_aes_key_wrap(aes_bits=ctx.aes_bits, oaep_hash=ctx.oaep_hash)

    def unwrapping_key_handle(self, ctx: WrapContext) -> int | None:
        return ctx.rsa_unwrap_handle

    def has_material(self, ctx: WrapContext) -> bool:
        return ctx.rsa_pub_der is not None and ctx.rsa_unwrap_handle is not None


class RsaOaep:
    name = "rsa_oaep"
    unwrap_mech: int = CKM_RSA_PKCS_OAEP

    def usable(self, profile: Any) -> bool:
        return bool(profile.supports_unwrap_mech(self.unwrap_mech))

    def max_target_size(self, ctx: WrapContext) -> int | None:
        assert ctx.rsa_pub_der is not None
        return sw_wrap.oaep_max_payload(ctx.rsa_pub_der, oaep_hash=ctx.oaep_hash)

    def wrap(self, ctx: WrapContext, target: bytes) -> bytes:
        assert ctx.rsa_pub_der is not None
        return sw_wrap.rsa_oaep_wrap(ctx.rsa_pub_der, target, oaep_hash=ctx.oaep_hash)

    def unwrap_mech_param(self, ctx: WrapContext) -> PackedMechanism:
        if ctx.oaep_hash == "sha1":
            h_mech: CKM | int = CKM_SHA_1
            h_mgf: CKG | int = CKG_MGF1_SHA1
        else:
            h_mech = CKM_SHA256
            h_mgf = CKG_MGF1_SHA256
        return mech_oaep(CKM_RSA_PKCS_OAEP, hash_mech=h_mech, mgf=h_mgf)

    def unwrapping_key_handle(self, ctx: WrapContext) -> int | None:
        return ctx.rsa_unwrap_handle

    def has_material(self, ctx: WrapContext) -> bool:
        return ctx.rsa_pub_der is not None and ctx.rsa_unwrap_handle is not None


class AesKwp:
    name = "aes_kwp"
    unwrap_mech: int = CKM_AES_KEY_WRAP_KWP

    def usable(self, profile: Any) -> bool:
        return bool(profile.supports_unwrap_mech(self.unwrap_mech))

    def max_target_size(self, ctx: WrapContext) -> int | None:
        return None if self.has_material(ctx) else 0  # needs a symmetric KEK value

    def wrap(self, ctx: WrapContext, target: bytes) -> bytes:
        assert ctx.sym_kek is not None
        return sw_wrap.aes_kwp_wrap(ctx.sym_kek, target)

    def unwrap_mech_param(self, ctx: WrapContext) -> None:
        return None  # CKM_AES_KEY_WRAP_KWP takes no params

    def unwrapping_key_handle(self, ctx: WrapContext) -> int | None:
        return ctx.aes_kek_handle

    def has_material(self, ctx: WrapContext) -> bool:
        return ctx.sym_kek is not None and ctx.aes_kek_handle is not None


DEFAULT_STRATEGIES: tuple[WrapStrategy, ...] = (RsaAesKeyWrap(), RsaOaep(), AesKwp())

# ---------------------------------------------------------------------------
# ProvisioningProfile — which objects C_CreateObject takes
# ---------------------------------------------------------------------------

_PROFILE_CACHE: dict[int, ProvisioningProfile] = {}

#: Per-session cache of the built ``WrapContext`` (keyed by ``rs.sh``), mirroring
#: ``_PROFILE_CACHE``.  ``build_wrap_context`` bootstraps key material (RSA/AES keygen +
#: trial round-trips), so it MUST run once per session and be reused — rebuilding it on
#: every provision leaks the bootstrap objects (observed as ``CKR_HOST_MEMORY`` on
#: resource-limited modules) and runs a keygen per KAT vector.  A
#: legitimate ``None`` (no wrapping path) is cached via ``_WRAP_CONTEXT_COMPUTED`` so it
#: is not re-probed on every provision.
_WRAP_CONTEXT_CACHE: dict[int, WrapContext | None] = {}
_WRAP_CONTEXT_COMPUTED: set[int] = set()

#: Refusals that a token gives for its policy: it may allow no key to come in as plain text.
_CREATE_PROHIBITED_RVS: frozenset[int] = frozenset(
    {
        CKR_TEMPLATE_INCONSISTENT,
        CKR_KEY_FUNCTION_NOT_PERMITTED,
        CKR_KEY_UNEXTRACTABLE,
        CKR_ATTRIBUTE_VALUE_INVALID,
        CKR_ACTION_PROHIBITED,
        # The import of a private key was tried in every storage form before, also without
        # CKA_SENSITIVE and CKA_EXTRACTABLE.
        CKR_ATTRIBUTE_READ_ONLY,
        # The user who is logged in may not create objects of this class. This is no
        # rejection of the storage form and must not be added to the import negotiation.
        CKR_USER_TYPE_INVALID,
    }
)

#: Refusals that are about the curve, the size or the parameter set. The module does not have
#: it, so no other way to load the key helps, and asking again does not either.
_LIMIT_RVS: frozenset[int] = frozenset(
    {
        CKR_CURVE_NOT_SUPPORTED,
        CKR_DOMAIN_PARAMS_INVALID,
        CKR_KEY_SIZE_RANGE,
        CKR_PARAMETER_SET_NOT_SUPPORTED,
    }
)

# Probe template used by build_wrap_context for the trial round-trip unwrap.
_PROBE_ATTRS: dict[int, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_AES,
    CKA_TOKEN: False,
    CKA_SENSITIVE: False,
    CKA_EXTRACTABLE: True,
    CKA_ENCRYPT: True,
}


class KeyKind(NamedTuple):
    """The objects for which a refusal of C_CreateObject counts.

    A module without EC keys, or without one curve, says nothing about its RSA keys.
    """

    obj_class: str  # "secret" | "private" | "public" | "cert" | "data"
    key_type: int | None = None
    #: The curve (CKA_EC_PARAMS), or the size in bits.
    limit: bytes | int | None = None

    def __str__(self) -> str:
        if self.key_type is None:
            return {"cert": "certificate", "data": "data object"}[self.obj_class]
        name = KEY_TYPE_NAMES.get(self.key_type, f"type 0x{self.key_type:x}").removeprefix("CKK_")
        name = "EC" if self.key_type == CKK_EC else name  # not by its old name, ECDSA
        if isinstance(self.limit, bytes):
            limit = named_curve(self.limit) or f"curve {self.limit.hex()}"
        else:
            limit = f"{self.limit} bits"
        return f"{name} {self.obj_class} key ({limit})"


@dataclass
class Refusal:
    """How C_CreateObject refused an object."""

    kind: KeyKind
    exc: CkrAssertionError
    #: For CKR_FUNCTION_NOT_SUPPORTED: the call, which the end of the run compares with others.
    missing: MissingCall | None = None
    #: The module may dislike just this key, so it may take others of the kind.
    special: bool = False
    #: The caller tries another type of key next, and judges the last refusal.
    caller_judges: bool = False
    #: The objects like this one that a test wanted so far, and whether the last one was sent.
    wanted: int = 1
    sent: bool = True

    @property
    def rv(self) -> int:
        return int(self.exc.rv)

    @property
    def absent(self) -> bool:
        """The module says that it has no such function, which is no answer about the key."""
        return self.rv == CKR_FUNCTION_NOT_SUPPORTED

    def __str__(self) -> str:
        return f"{refusal_name(self.rv)} for {self.kind}"

    def error(self) -> CkrAssertionError:
        """The error for a test that needs the object."""
        if self.sent:
            return self.exc
        again = RefusedImportError(self.rv, f"import of {self.kind}", remembered=True)
        again.key_size = self.exc.key_size
        return again


#: Some mechanisms of each key type: a token that lists none of them has no use for such keys.
_MECHANISMS_OF: dict[int, tuple[str, ...]] = {
    CKK_AES: ("AES_KEY_GEN", "AES_CBC", "AES_ECB", "AES_CTR", "AES_GCM", "AES_CMAC"),
    CKK_EC: ("EC_KEY_PAIR_GEN", "ECDSA", "ECDSA_SHA256", "ECDH1_DERIVE"),
    CKK_EC_EDWARDS: ("EC_EDWARDS_KEY_PAIR_GEN", "EDDSA"),
    CKK_RSA: (
        *("RSA_PKCS_KEY_PAIR_GEN", "RSA_PKCS", "SHA256_RSA_PKCS", "RSA_X_509"),
        *("RSA_PKCS_OAEP", "RSA_PKCS_PSS", "SHA256_RSA_PKCS_PSS"),
    ),
}
#: The public exponent of nearly all RSA keys. A module may dislike others, such as 3.
_USUAL_EXPONENT = 65537
_P256 = bytes.fromhex("06082a8648ce3d030107")
_ED25519 = bytes.fromhex("06032b6570")
#: The private value of the usual EC and Edwards keys: small enough for the curve.
_USUAL_SCALAR = b"\x01" * 32
#: Objects that a module should know, by class.
USUAL_OBJECTS: dict[str, tuple[KeyKind, ...]] = {
    "secret": (KeyKind("secret", CKK_AES, 128), KeyKind("secret", CKK_GENERIC_SECRET, 256)),
    "cert": (KeyKind("cert"),),
    "data": (KeyKind("data"),),
    **{
        obj_class: (
            KeyKind(obj_class, CKK_EC, _P256),
            KeyKind(obj_class, CKK_RSA, 2048),
            KeyKind(obj_class, CKK_EC_EDWARDS, _ED25519),
        )
        for obj_class in ("private", "public")
    },
}


@dataclass
class ProvisioningProfile:
    """What C_CreateObject and the mechanism list of one session showed so far.

    Keyed by ``rs.sh`` (session handle) in ``_PROFILE_CACHE``.
    """

    rs: Any
    rsa_pub_der_probe: bytes | None = None
    #: Why the wrapping key of the user cannot be used.
    wrap_problem: str | None = None
    _verdicts: dict[str, str] = field(default_factory=dict)
    #: By kind and use of the key. A refusal of one certain key has its digest in the name too.
    _refusals: dict[tuple[object, ...], Refusal] = field(default_factory=dict)
    #: The kinds and uses of keys that the module took.
    _taken: set[tuple[object, ...]] = field(default_factory=set)
    #: The classes for which the usual objects were sent.
    _asked: set[str] = field(default_factory=set)
    #: The classes for which the module says that it has no C_CreateObject.
    _absent: dict[str, Refusal] = field(default_factory=dict)

    def supports_unwrap_mech(self, mech: int) -> bool:
        """True iff the RS advertises ``mech`` with the unwrap operation flag."""
        from pkcs11_check.raw.metadata_std import MECHANISM_NAMES

        name = MECHANISM_NAMES.get(int(mech))
        return bool(name) and self.rs.has_mechanism_flag(name, int(CKF_UNWRAP))

    def refusals(self, obj_class: str) -> list[Refusal]:
        """The refusals of this class, one for each key type and curve or size."""
        found = {
            each.kind: each for each in self._refusals.values() if each.kind.obj_class == obj_class
        }
        if obj_class in self._absent:
            found[self._absent[obj_class].kind] = self._absent[obj_class]
        return list(found.values())

    def create(
        self,
        kind: KeyKind,
        send: Callable[[], int],
        *,
        key: bytes = b"",
        uses: Mapping[Any, Any] | None = None,
        ordinary: Callable[[], bool] = lambda: True,
    ) -> int | Refusal:
        """Create an object with ``send`` and return its handle, or how the module refused it.

        No trial import comes first: the object of the test itself shows what the module takes.
        A refusal is remembered, because thousands of vectors may need such a key, and each
        request may be a round trip to a remote module. It counts for keys of the same class,
        type, use, and curve or size. If the module may dislike just this key, which
        ``ordinary`` tells, or took one like it, it counts for the same ``key`` only.

        An answer that is no clean refusal, such as a device error, is raised. So is one that
        contradicts an earlier answer.
        """
        if kind.obj_class in self._absent:
            return self._absent[kind.obj_class]
        used = sorted((int(k), repr(v)) for k, v in (uses or {}).items() if k not in _NO_USE)
        alike = (kind, session_state(self.rs.sh), *used)
        same = (*alike, hashlib.sha256(key).digest())
        earlier = self._refusals.get(alike) or self._refusals.get(same)
        if earlier is not None:
            earlier.wanted += 1
            earlier.sent = self._ask_again(earlier)
            if not earlier.sent:
                return earlier
        try:
            handle = send()
        except (CkrAssertionError, _Skipped) as exc:
            refusal = _refusal_in(kind, exc)
            took_others = self._verdicts.get(kind.obj_class) == "create_available"
            if refusal is None or (took_others and refusal.exc.accepted_before):
                raise
        else:
            self._accepted(alike, same)
            return handle
        if refusal.absent and "C_CreateObject" not in worked_in:
            # Nothing shows that there is such a function, so the other types need no request.
            self._absent[kind.obj_class] = refusal
            return refusal
        refusal.wanted = 1 if earlier is None else earlier.wanted
        refusal.special = alike in self._taken or not ordinary()
        self._refusals[same if refusal.special else alike] = refusal
        return refusal

    def _ask_again(self, refusal: Refusal) -> bool:
        """Whether to send a key like a refused one: the 2nd, 4th, 8th ... that a test wants.

        The refusal may have been about something that passes. That is not worth a request if
        the code is about the curve or the size, or if the module took no key of the class.
        """
        may_change = refusal.rv not in _LIMIT_RVS and not refusal.absent
        took_others = self._verdicts.get(refusal.kind.obj_class) == "create_available"
        return may_change and took_others and refusal.wanted & (refusal.wanted - 1) == 0

    def _accepted(self, alike: tuple[object, ...], same: tuple[object, ...]) -> None:
        from pkcs11_check.compliance import ComplianceLevel, note

        kind = alike[0]
        assert isinstance(kind, KeyKind)
        self._taken.add(alike)
        self._verdicts[kind.obj_class] = "create_available"
        for name in (alike, same):
            refusal = self._refusals.pop(name, None)
            if refusal is not None:
                note(
                    f"C_CreateObject answered {refusal}, and later accepted such a key",
                    ComplianceLevel.STANDARD,
                    reference="PKCS#11 C_CreateObject",
                )

    def usual_refusal(self, obj_class: str) -> Refusal | None:
        """How the module refuses the usual object of ``obj_class``, or None if it takes it."""
        kind = USUAL_OBJECTS[obj_class][0]
        if (kind, session_state(self.rs.sh)) in self._taken:
            return None
        return self._try(kind)

    def _try(self, kind: KeyKind) -> Refusal | None:
        from pkcs11_check.raw.recipes import destroy_quietly

        made = self.create_usual(kind)
        if isinstance(made, Refusal):
            return made
        destroy_quietly(self.rs.raw, self.rs.sh, made)
        return None

    def create_usual(self, kind: KeyKind) -> int | Refusal:
        """Create an object that nobody needs, in the way in which `provision_*` does it."""
        from pkcs11_check.raw.recipes import create_object, import_secret_key

        raw, sh = self.rs.raw, self.rs.sh
        attrs = _usual_attributes(kind)

        def send() -> int:
            if isinstance(kind.limit, int) and kind.obj_class == "secret":
                value = bytes(range(kind.limit // 8))
                return import_secret_key(raw, sh, kind.key_type or CKK_AES, value, attrs)
            if kind.key_type is None:
                return create_object(raw, sh, attrs)
            return create_object_negotiated(self.rs, attrs, purpose=f"import of {kind}")

        return self.create(kind, send)

    def create_verdict(self, obj_class: str, refused_type: int | None = None) -> str:
        """Return a cached verdict ∈ {create_available, create_absent, create_prohibited}.

        It is about the class as a whole: one key type that the module takes is enough for
        create_available. Whether it takes the key of a test is what `create` finds out.
        ``refused_type`` is the type of a key that it did not take.
        """
        if obj_class not in self._verdicts:
            self._verdicts[obj_class] = self._ask_for_class(obj_class, refused_type)
        return self._verdicts[obj_class]

    def forbids_all(self, refused: KeyKind) -> bool:
        """Whether the policy of the token forbids plain keys of the whole class of ``refused``.

        The usual keys are sent once. A device error for one of them fails the first test that
        asks, and no other: it is no answer about the keys of the others.
        """
        obj_class = refused.obj_class
        if obj_class in self._asked and obj_class not in self._verdicts:
            return False
        self._asked.add(obj_class)
        if self.create_verdict(obj_class, refused.key_type) != "create_prohibited":
            return False
        return all(each.rv in _CREATE_PROHIBITED_RVS for each in self.refusals(obj_class))

    def _ask_for_class(self, obj_class: str, refused_type: int | None) -> str:
        """Send at most two usual objects of the class, until one is taken.

        The type of the refused key comes first, and only types that the token has a mechanism
        for. An ordinary key that was refused before is not sent again.
        """
        usual = USUAL_OBJECTS[obj_class]
        listed = [each for each in usual if self.lists(each.key_type)] or list(usual)
        listed.sort(key=lambda each: each.key_type != refused_type)
        for kind in listed[:2]:
            refused = self.refusals(obj_class)
            about_the_user = any(each.rv == CKR_USER_TYPE_INVALID for each in refused)
            if about_the_user or obj_class in self._absent:
                break
            if any(each.kind == kind and not each.special for each in refused):
                continue
            if self._try(kind) is None:
                return "create_available"
        only_absent = all(each.absent for each in self.refusals(obj_class))
        return "create_absent" if only_absent else "create_prohibited"

    def lists(self, key_type: int | None) -> bool:
        """Whether the token lists a mechanism for keys of ``key_type``, as far as known here."""
        has_mechanism = getattr(self.rs, "has_mechanism", None)
        names = _MECHANISMS_OF.get(-1 if key_type is None else key_type)
        return names is None or has_mechanism is None or any(map(has_mechanism, names))


_Skipped = pytest.skip.Exception
#: Attributes that are no use of the key: its value, and its names.
_NO_USE = frozenset({CKA_VALUE, CKA_VALUE_LEN, CKA_LABEL, CKA_ID})


def _refusal_in(kind: KeyKind, exc: BaseException) -> Refusal | None:
    """The clean refusal of ``kind`` that ``exc`` stands for, or None if it is something else."""
    if isinstance(exc, _Skipped):  # the negotiated import: no C_CreateObject
        behind = exc.__context__
        exc = behind if behind is not None else exc
        if not isinstance(exc, CkrAssertionError) or exc.rv != CKR_FUNCTION_NOT_SUPPORTED:
            return None
    assert isinstance(exc, CkrAssertionError)
    if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
        return Refusal(kind, exc, None if exc.missing is None else missing_call(exc.missing))
    listed = _CREATE_PROHIBITED_RVS | _LIMIT_RVS | {CKR_KEY_TYPE_INCONSISTENT}
    if exc.accepted_before or not (refuses_import(exc.rv) or exc.rv in listed):
        return None
    return Refusal(kind, exc)


def _usual_attributes(kind: KeyKind) -> dict[Any, Any]:
    """The attributes of an object in `USUAL_OBJECTS`. A secret key has no CKA_VALUE here."""
    if kind.obj_class == "secret":
        attrs = {CKA_TOKEN: False, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}
        if kind.key_type == CKK_GENERIC_SECRET:
            return {**attrs, CKA_SIGN: True}
        return {**attrs, CKA_ENCRYPT: True, CKA_DECRYPT: True}
    if kind.obj_class == "cert":
        return usual_certificate()
    if kind.key_type is None:
        value = {CKA_LABEL: b"prov-probe", CKA_VALUE: b"\x00"}
        return {CKA_CLASS: CKO_DATA, CKA_TOKEN: False, **value}
    private = kind.obj_class == "private"
    if kind.key_type == CKK_RSA:
        return _usual_rsa_key(private)
    return _usual_curve_key(kind.key_type, private)


def _key_attributes(key_type: int, private: bool) -> dict[Any, Any]:
    attrs: dict[Any, Any] = {
        CKA_CLASS: CKO_PRIVATE_KEY if private else CKO_PUBLIC_KEY,
        CKA_KEY_TYPE: key_type,
        CKA_TOKEN: False,
    }
    return {**attrs, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True} if private else attrs


def _usual_curve_key(key_type: int, private: bool) -> dict[Any, Any]:
    """The attributes of a P-256 or an Ed25519 key."""
    attrs = _key_attributes(key_type, private)
    attrs[CKA_EC_PARAMS] = _P256 if key_type == CKK_EC else _ED25519
    if private:
        attrs[CKA_VALUE] = _USUAL_SCALAR
    elif key_type == CKK_EC:
        scalar = int.from_bytes(_USUAL_SCALAR, "big")
        numbers = _crypto_ec.derive_private_key(scalar, _crypto_ec.SECP256R1()).public_key()
        point = numbers.public_bytes(_Encoding.X962, _PublicFormat.UncompressedPoint)
        attrs[CKA_EC_POINT] = bytes([0x04, len(point)]) + point
    else:
        edwards = _crypto_ed25519.Ed25519PrivateKey.from_private_bytes(_USUAL_SCALAR)
        attrs[CKA_EC_POINT] = edwards.public_key().public_bytes_raw()
    return attrs


@functools.cache
def _usual_rsa_numbers() -> _crypto_rsa.RSAPrivateNumbers:
    return _crypto_rsa.generate_private_key(_USUAL_EXPONENT, 2048).private_numbers()


def _usual_rsa_key(private: bool) -> dict[Any, Any]:
    """The attributes of a 2048-bit RSA key."""
    numbers = _usual_rsa_numbers()
    values = {CKA_MODULUS: numbers.public_numbers.n, CKA_PUBLIC_EXPONENT: numbers.public_numbers.e}
    if private:
        values |= {
            CKA_PRIVATE_EXPONENT: numbers.d,
            CKA_PRIME_1: numbers.p,
            CKA_PRIME_2: numbers.q,
            CKA_EXPONENT_1: numbers.dmp1,
            CKA_EXPONENT_2: numbers.dmq1,
            CKA_COEFFICIENT: numbers.iqmp,
        }
    octets = {name: v.to_bytes((v.bit_length() + 7) // 8, "big") for name, v in values.items()}
    return {**_key_attributes(CKK_RSA, private), **octets}


def usual_certificate() -> dict[int, Any]:
    """The attributes of a minimal self-signed certificate."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    key = _crypto_ec.generate_private_key(_crypto_ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "prov-probe")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.datetime(2020, 1, 1))
        .not_valid_after(datetime.datetime(2030, 1, 1))
        .sign(key, hashes.SHA256())
    )
    return {
        CKA_CLASS: CKO_CERTIFICATE,
        CKA_CERTIFICATE_TYPE: CKC_X_509,
        CKA_VALUE: cert.public_bytes(_Encoding.DER),
        CKA_SUBJECT: name.public_bytes(),
        CKA_ID: b"\x01",
        CKA_TOKEN: False,
    }


def profile_for(rs: Any) -> ProvisioningProfile:
    """Return (cached) ``ProvisioningProfile`` for the given session handle."""
    prof = _PROFILE_CACHE.get(rs.sh)
    if prof is None:
        prof = ProvisioningProfile(rs=rs)
        _PROFILE_CACHE[rs.sh] = prof
    return prof


def wrap_context_for(rs: Any, cfg: Any) -> WrapContext | None:
    """Return the (cached) ``WrapContext`` for this session, building it at most once.

    ``build_wrap_context`` bootstraps key material and runs trial round-trips; it MUST be
    built once per session and reused.  A legitimate ``None`` result (no wrapping path) is
    cached too, so a no-path module is not re-probed on every provision.  Keyed by ``rs.sh``
    like ``profile_for`` (per-file subprocess isolation keeps the handle stable within a run).
    """
    sh = rs.sh
    if sh not in _WRAP_CONTEXT_COMPUTED:
        _WRAP_CONTEXT_CACHE[sh] = build_wrap_context(rs, cfg)
        _WRAP_CONTEXT_COMPUTED.add(sh)
    return _WRAP_CONTEXT_CACHE[sh]


def _no_wrapping_path(rs: Any) -> str:
    known = _PROFILE_CACHE.get(rs.sh)
    problem = None if known is None else known.wrap_problem
    return "no wrapping path" + (f": {problem}" if problem else "")


def _wanted_strategies(cfg: Any) -> list[WrapStrategy]:
    """The ways to wrap a key: all of them, or the one that ``wrap_mech`` names."""
    chosen = getattr(cfg, "wrap_mech", None)
    return [each for each in DEFAULT_STRATEGIES if chosen in (None, ckm_name(each.unwrap_mech))]


def skip_unless_can_create(rs: Any, obj_class: str) -> None:
    """Skip if C_CreateObject does not take the usual object of ``obj_class``.

    That is an AES-128 key for a secret, and a P-256 key for a private or public one. The
    answer is about this type only, and so is the reason of the skip.
    """
    profile = profile_for(rs)
    refusal = profile.usual_refusal(obj_class)
    if refusal is None:
        return
    if refusal.absent:
        reason = f"Module does not support C_CreateObject for {obj_class} objects (create_absent)"
    elif not profile.lists(refusal.kind.key_type):
        reason = f"The token lists no mechanism for such a key; C_CreateObject answered {refusal}"
    elif refusal.rv in _CREATE_PROHIBITED_RVS:
        reason = f"C_CreateObject answered {refusal} (create_prohibited)"
    else:
        _raise_refusal(refusal, f"{obj_class} import")
    record_provisioning_event(obj_class, "skipped_no_path")
    if refusal.missing is not None:
        skip_missing(reason, refusal.missing)
    pytest.skip(reason)


def _raise_refusal(refusal: Refusal, label: str) -> NoReturn:
    """End a test that needs the refused key: the test judges the code, or it is an xfail here."""
    if refusal.caller_judges or refuses_import(refusal.rv) or refusal.rv in _LIMIT_RVS:
        raise refusal.error()
    xfail_as(
        "not_operational",
        label="object import refused",
        operation="C_CreateObject",
        inherit_mechanism=False,
        actual=refusal.rv,
        summary=f"{label}: C_CreateObject answered {refusal}; the test could not start",
    )


def select_strategy(
    strategies: tuple[WrapStrategy, ...], profile: Any, target_len: int
) -> WrapStrategy | None:
    """First strategy that is usable AND can carry ``target_len`` bytes; else None.

    Size check uses a sentinel WrapContext with the profile's bootstrap RSA size so OAEP's
    max-payload is honoured.  The real wrap context (built by ``build_wrap_context``) carries
    the actual key material; this function is a pre-flight utility for callers (e.g. Phase 2
    private-key provisioning) that need to know which strategy will be selected before
    committing to a full bootstrap.  ``provision_secret_key`` does NOT use this function;
    it resolves strategy through ``build_wrap_context``'s trial round-trip and stores the
    result in ``WrapContext.strategy_name``.
    """
    _aes_kwp_usable = AesKwp().usable(profile)
    probe_ctx = WrapContext(
        rsa_pub_der=getattr(profile, "rsa_pub_der_probe", None),
        rsa_unwrap_handle=None,
        # Sentinel: if AES-KWP is usable, set both sym_kek and aes_kek_handle so that
        # AesKwp.has_material() returns True and max_target_size() returns None (unbounded).
        # The actual key material is supplied by build_wrap_context; these are probe-only
        # placeholders and are never used to perform a real wrap operation here.
        sym_kek=b"\x00" * 32 if _aes_kwp_usable else None,
        aes_kek_handle=0 if _aes_kwp_usable else None,
        oaep_hash="sha1",
    )
    for s in strategies:
        if not s.usable(profile):
            continue
        cap = s.max_target_size(probe_ctx)
        if cap is not None and target_len > cap:
            continue
        return s
    return None


# ---------------------------------------------------------------------------
# Bootstrap RSA unwrap key with size escalation (Task 6)
# ---------------------------------------------------------------------------

#: CKRs that trigger RSA keygen size escalation (2048 → 3072 → 4096).
#:
#: ``CKR_KEY_SIZE_RANGE`` and ``CKR_ATTRIBUTE_VALUE_INVALID`` are the canonical
#: size-refusal codes.  ``CKR_TEMPLATE_INCONSISTENT`` and ``CKR_FUNCTION_FAILED``
#: are also included because some real HSM implementations return them for
#: unsupported key sizes.
#: An unexpected keygen error not in this set is re-raised as a finding.
_RSA_SIZE_REFUSED: frozenset[int] = frozenset(
    {
        CKR_KEY_SIZE_RANGE,
        CKR_ATTRIBUTE_VALUE_INVALID,
        CKR_TEMPLATE_INCONSISTENT,
        CKR_FUNCTION_FAILED,
    }
)


#: What the bootstrap was refused: function, mechanism, code, and what it was for.
_BootstrapRefusal = tuple[str, str | None, int, str]
_RSA_BOOTSTRAP = "RSA wrapping key pair generation"


def _bootstrap_rsa_unwrap_key(
    rs: Any, start_bits: int, refusals: list[_BootstrapRefusal]
) -> tuple[int, int, int] | None:
    """Generate an RSA wrap/unwrap keypair, escalating size if the provider refuses.

    Returns ``(pub_handle, priv_handle, bits)`` on success or ``None`` if every
    candidate size is refused by the provider.  An unexpected keygen CKR (not a
    size-refusal code) is re-raised immediately so it surfaces as a finding.
    A code that gives no reason is added to ``refusals``, so it is named when no
    other way works either: another size is worth a try, but nothing says that
    the size was the reason.
    """
    from pkcs11_check.raw.recipes import gen_rsa_keypair

    sizes = [b for b in (start_bits, 3072, 4096) if b >= start_bits]
    seen: set[int] = set()
    for bits in sizes:
        if bits in seen:
            continue
        seen.add(bits)
        try:
            pub, priv = gen_rsa_keypair(
                rs.raw,
                rs.sh,
                bits=bits,
                public_attrs={CKA_TOKEN: False, CKA_WRAP: True},
                private_attrs={CKA_TOKEN: False, CKA_UNWRAP: True},
            )
            return pub, priv, bits
        except CkrAssertionError as exc:
            if lists_refusal(exc.rv, _RSA_SIZE_REFUSED):
                if gives_no_reason(exc.rv):
                    mechanism = ckm_name(CKM_RSA_PKCS_KEY_PAIR_GEN)
                    refusals.append(("C_GenerateKeyPair", mechanism, exc.rv, _RSA_BOOTSTRAP))
                continue  # try a larger size
            raise  # an unexpected keygen error is a real finding
    return None


def _trial_round_trip(
    rs: Any,
    strategy: WrapStrategy,
    ctx: WrapContext,
    refusals: list[tuple[str, int, str, int]] | None = None,
    *,
    fresh: bool = False,
) -> bool:
    """Trial round-trip: wrap a 16-byte probe, confirm C_UnwrapKey accepts it.

    The unwrapped probe handle is destroyed. Every refusal is recorded immediately;
    optional ``refusals`` also collects the bootstrap caller's terminal summary.
    """
    from pkcs11_check.raw.recipes import unwrap_key

    unwrap_handle = strategy.unwrapping_key_handle(ctx)
    if unwrap_handle is None:
        return False
    blob = strategy.wrap(ctx, b"\x00" * 16)
    try:
        handle = unwrap_key(
            rs.raw,
            rs.sh,
            unwrap_handle,
            blob,
            strategy.unwrap_mech,
            attrs=_PROBE_ATTRS,
            mech_param=strategy.unwrap_mech_param(ctx),
        )
    except CkrAssertionError as exc:
        if fresh and exc.rv in (CKR_OBJECT_HANDLE_INVALID, CKR_UNWRAPPING_KEY_HANDLE_INVALID):
            classify(
                "self_contradiction",
                kind="lifecycle",
                label="provisioning unwrap trial",
                operation="C_UnwrapKey",
                mechanism=ckm_name(int(strategy.unwrap_mech)),
                actual=exc.rv,
                summary="Newly generated unwrapping key handle is invalid",
            )
        if not (is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv)):
            raise
        record_as(
            "not_operational",
            kind="metadata",
            label="provisioning unwrap trial",
            operation="C_UnwrapKey",
            mechanism=ckm_name(int(strategy.unwrap_mech)),
            actual=exc.rv,
            detail={"strategy": strategy.name, "oaep_hash": ctx.oaep_hash},
        )
        if refusals is not None:
            refusals.append((strategy.name, int(strategy.unwrap_mech), ctx.oaep_hash, exc.rv))
        return False
    _destroy_handles(rs, [handle])
    return True


def _build_configured_wrap_context(rs: Any, cfg: Any) -> WrapContext | None:
    """Resolve an operator-configured KEK into a trial-verified WrapContext.

    Unavailable material records its evidence and returns None with a compliance
    note. Malformed evidence is hard; unexpected errors propagate. The configured
    key is never destroyed. Explicit configuration does not fall back to bootstrap.
    """
    from pkcs11_check.compliance import ComplianceLevel, note
    from pkcs11_check.raw.pack import template_from_dict
    from pkcs11_check.raw.recipes import find_objects, read_attributes

    def _fail(reason: str) -> None:
        problem = f"configured wrap key unusable: {reason}"
        note(problem, ComplianceLevel.STANDARD)
        profile_for(rs).wrap_problem = problem

    cfg_handle = getattr(cfg, "wrap_key_handle", None)
    label = getattr(cfg, "wrap_key_label", None)

    if cfg_handle is not None:
        handle = cfg_handle
    elif label is not None:
        matches = find_objects(
            rs.raw, rs.sh, template_from_dict({CKA_LABEL: label, CKA_TOKEN: True})
        )
        # The public half of a pair mostly has the same label, and it cannot unwrap.
        keys = (
            matches
            if len(matches) < 2
            else [
                handle
                for kind in (CKO_PRIVATE_KEY, CKO_SECRET_KEY)
                for handle in find_objects(
                    rs.raw,
                    rs.sh,
                    template_from_dict({CKA_LABEL: label, CKA_TOKEN: True, CKA_CLASS: kind}),
                )
            ]
        )
        if len(keys) != 1:
            hint = ""
            if not matches and getattr(cfg, "pin", None) is None:
                hint = "; session not logged in (no PIN), a private wrap key is not visible"
            _fail(f"wrap_key_label matched {len(matches)} token objects; expected exactly 1{hint}")
            return None
        handle = keys[0]
    else:
        _fail("wrap_key_source=configured but neither wrap_key_label nor wrap_key_handle given")
        return None

    observations: list[Any] = []
    failures = []
    refusal: CkrAssertionError | None = None
    for attr, name in ((CKA_CLASS, "CKA_CLASS"), (CKA_KEY_TYPE, "CKA_KEY_TYPE")):
        try:
            attributes = read_attributes(rs.raw, rs.sh, handle, (attr,))
        except CkrAssertionError as exc:
            if cfg_handle is not None and exc.rv == CKR_OBJECT_HANDLE_INVALID:
                _fail(
                    f"wrap_key_handle {cfg_handle} is no object of this process; many modules "
                    "give each process other handles, so use wrap_key_label"
                )
                return None
            _attribute_refusal(exc, f"configured wrap key {name}")
            refusal = exc
            value = MISSING_ATTRIBUTE
        else:
            value = attr_or_record(
                attributes,
                attr,
                label=f"configured wrap key {name}",
                reason="not_operational",
                inherit_mechanism=False,
            )
        if value is MISSING_ATTRIBUTE:
            observations.append(MISSING_ATTRIBUTE)
            continue
        observations.append(value)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            failures.append(
                record_as(
                    "wrong_result",
                    kind="metadata",
                    label=name,
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary=f"{name}: malformed integer attribute",
                )
            )
    if failures:
        raise_for_record(failures[-1])
    obj_class, key_type = observations
    if obj_class is MISSING_ATTRIBUTE or key_type is MISSING_ATTRIBUTE:
        _fail(
            f"wrap_key_handle not usable: {refusal}"
            if refusal is not None
            else "wrap_key_handle: CKA_CLASS unreadable"
            if obj_class is MISSING_ATTRIBUTE
            else "CKA_KEY_TYPE unreadable"
        )
        return None
    if (obj_class == CKO_SECRET_KEY and key_type in (CKK_RSA, CKK_EC)) or (
        obj_class in (CKO_PRIVATE_KEY, CKO_PUBLIC_KEY) and key_type in (CKK_AES, CKK_GENERIC_SECRET)
    ):
        classify(
            "self_contradiction",
            kind="metadata",
            label="configured wrap key class/type",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary="CKA_CLASS contradicts CKA_KEY_TYPE",
        )

    if obj_class == CKO_PRIVATE_KEY:
        if key_type != CKK_RSA:
            _fail("configured private key is not RSA")
            return None
        return _configured_rsa_material(rs, cfg, handle, label, _fail)
    if obj_class == CKO_SECRET_KEY:
        if key_type not in (CKK_AES, CKK_GENERIC_SECRET):
            _fail("configured secret key type unsupported (need AES/generic-secret)")
            return None
        return _configured_secret_material(rs, cfg, handle, _fail)
    _fail("configured object class unsupported (need private RSA or secret key)")
    return None


def _configured_rsa_pub_der(rs: Any, priv_handle: int, label: str | None) -> bytes | None:
    """Recover the configured RSA KEK's public half as SubjectPublicKeyInfo DER."""
    from pkcs11_check.raw.pack import template_from_dict
    from pkcs11_check.raw.recipes import find_objects, read_attributes

    def _pub_from(handle: int) -> bytes | None:
        try:
            attrs = read_attributes(rs.raw, rs.sh, handle, (CKA_MODULUS, CKA_PUBLIC_EXPONENT))
        except CkrAssertionError as exc:
            _attribute_refusal(exc, "configured RSA public components")
            return None
        n_bytes = attr_or_record(
            attrs,
            CKA_MODULUS,
            label="configured RSA CKA_MODULUS",
            reason="not_operational",
            inherit_mechanism=False,
            strict_delivery=True,
        )
        e_bytes = attr_or_record(
            attrs,
            CKA_PUBLIC_EXPONENT,
            label="configured RSA CKA_PUBLIC_EXPONENT",
            reason="not_operational",
            inherit_mechanism=False,
            strict_delivery=True,
        )
        return _rsa_public_der(n_bytes, e_bytes)

    # 1) CKA_ID-matched public object (spec-correct pair convention)
    try:
        id_attrs = read_attributes(rs.raw, rs.sh, priv_handle, (CKA_ID,))
        key_id = attr_or_record(
            id_attrs,
            CKA_ID,
            label="configured RSA CKA_ID",
            reason="not_operational",
            inherit_mechanism=False,
        )
    except CkrAssertionError as exc:
        _attribute_refusal(exc, "configured RSA CKA_ID")
        key_id = MISSING_ATTRIBUTE
    if key_id is not MISSING_ATTRIBUTE and not isinstance(key_id, bytes):
        classify(
            "wrong_result",
            kind="metadata",
            label="configured RSA CKA_ID",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary="Malformed CKA_ID value",
        )
    if key_id is not MISSING_ATTRIBUTE and key_id != b"":
        pubs = find_objects(
            rs.raw, rs.sh, template_from_dict({CKA_CLASS: CKO_PUBLIC_KEY, CKA_ID: key_id})
        )
        if len(pubs) == 1:
            der = _pub_from(pubs[0])
            if der is not None:
                return der
    # 2) label-matched public object
    if label is not None:
        pubs = find_objects(
            rs.raw, rs.sh, template_from_dict({CKA_CLASS: CKO_PUBLIC_KEY, CKA_LABEL: label})
        )
        if len(pubs) == 1:
            der = _pub_from(pubs[0])
            if der is not None:
                return der
    # 3) direct read off the private object (CKA_MODULUS/EXPONENT are non-sensitive per spec)
    return _pub_from(priv_handle)


def _configured_strategy_trial(
    rs: Any,
    cfg: Any,
    *,
    rsa_pub_der: bytes | None,
    rsa_unwrap_handle: int | None,
    aes_kek_handle: int | None,
    sym_kek: bytes | None,
    _fail: Any,
) -> WrapContext | None:
    oaep_hash_cfg: str = getattr(cfg, "wrap_oaep_hash", "auto")
    for strategy in _wanted_strategies(cfg):
        if not strategy.usable(profile_for(rs)):
            continue
        if strategy.name in ("rsa_aes_key_wrap", "rsa_oaep"):
            hash_candidates: tuple[str, ...] = (
                ("sha256", "sha1") if oaep_hash_cfg == "auto" else (oaep_hash_cfg,)
            )
        else:
            hash_candidates = ("sha1",)
        for cand in hash_candidates:
            trial_ctx = WrapContext(
                rsa_pub_der=rsa_pub_der,
                rsa_unwrap_handle=rsa_unwrap_handle,
                aes_kek_handle=aes_kek_handle,
                sym_kek=sym_kek,
                aes_bits=256,
                oaep_hash=cand,
                strategy_name=strategy.name,
            )
            if not strategy.has_material(trial_ctx):
                break  # missing material is hash-independent
            if _trial_round_trip(rs, strategy, trial_ctx):
                return trial_ctx
    _fail("configured KEK failed every usable strategy's trial round-trip")
    return None


def _configured_rsa_material(
    rs: Any, cfg: Any, handle: int, label: str | None, _fail: Any
) -> WrapContext | None:
    rsa_pub_der = _configured_rsa_pub_der(rs, handle, label)
    if rsa_pub_der is None:
        _fail("cannot recover the RSA public half (no unique public object; modulus unreadable)")
        return None
    profile_for(rs).rsa_pub_der_probe = rsa_pub_der
    return _configured_strategy_trial(
        rs,
        cfg,
        rsa_pub_der=rsa_pub_der,
        rsa_unwrap_handle=handle,
        aes_kek_handle=None,
        sym_kek=None,
        _fail=_fail,
    )


def _kek_bytes_or_none(value: Any) -> bytes | None:
    """Decode configured-KEK hex (SecretStr from real configs, str from doubles)."""
    if value is None:
        return None
    hexstr = value if isinstance(value, str) else value.get_secret_value()
    return bytes.fromhex(hexstr)


def _configured_secret_material(rs: Any, cfg: Any, handle: int, _fail: Any) -> WrapContext | None:
    from pkcs11_check.raw.recipes import read_attributes

    wkv = getattr(cfg, "wrap_key_value", None)
    if wkv is not None:
        sym_kek: bytes | None = _kek_bytes_or_none(wkv)  # validated at config construction
    else:
        try:
            val_attrs = read_attributes(rs.raw, rs.sh, handle, (CKA_VALUE,))
            value = attr_or_record(
                val_attrs,
                CKA_VALUE,
                label="configured wrapping key CKA_VALUE",
                reason="not_operational",
                inherit_mechanism=False,
            )
            sym_kek = _readable_kek(value)
        except CkrAssertionError as exc:
            _attribute_refusal(exc, "configured wrapping key CKA_VALUE")
            sym_kek = None
    # Non-extractable KEK without wrap_key_value: sym_kek stays None -> AesKwp
    # has_material() fails in the trial (documented limitation; software-side wrap).
    return _configured_strategy_trial(
        rs,
        cfg,
        rsa_pub_der=None,
        rsa_unwrap_handle=None,
        aes_kek_handle=handle,
        sym_kek=sym_kek,
        _fail=_fail,
    )


def build_wrap_context(rs: Any, cfg: Any) -> WrapContext | None:
    """Build a ``WrapContext`` by probing ALL usable strategies in DEFAULT_STRATEGIES order.

    For each strategy, bootstraps the required key material lazily (RSA keypair or AES KEK),
    then performs a trial round-trip (wrap + C_UnwrapKey with a 16-byte probe) to confirm
    the strategy + hash combo works end-to-end.  Returns the first winning ``WrapContext``
    (with ``strategy_name`` set), or ``None`` if every combo fails.

    RSA strategies try candidate hashes in order (sha256 preferred, sha1 fallback) when
    ``cfg.wrap_oaep_hash == "auto"``; an explicit hash is used as-is.  AES-KWP has no
    hash parameter.

    Sets ``profile_for(rs).rsa_pub_der_probe`` when RSA material is successfully
    bootstrapped so ``select_strategy`` can size-check OAEP payloads correctly.

    When ``cfg.wrap_key_source == "configured"``, resolution routes to
    ``_build_configured_wrap_context``: an operator-named KEK (by handle or label) is
    looked up, class/key-type dispatched, and its material + trial round-trip built —
    never falling back to bootstrap (explicit config is explicit intent).
    """
    wrap_key_source: str = getattr(cfg, "wrap_key_source", "bootstrap")
    if wrap_key_source == "configured":
        return _build_configured_wrap_context(rs, cfg)
    if wrap_key_source != "bootstrap":
        raise ValueError(f"unknown wrap_key_source {wrap_key_source!r}")

    owned: list[int] = []
    try:
        result = _build_bootstrap_wrap_context(rs, cfg, owned)
        if result is not None:
            for handle in (result.rsa_unwrap_handle, result.aes_kek_handle):
                if handle is not None and handle in owned:
                    owned.remove(handle)
        return result
    finally:
        _destroy_handles(rs, owned)


def _build_bootstrap_wrap_context(rs: Any, cfg: Any, owned: list[int]) -> WrapContext | None:
    """Build bootstrap material while the caller owns every unreturned handle."""
    start_bits: int = getattr(cfg, "wrap_rsa_bits", 2048)
    oaep_hash_cfg: str = getattr(cfg, "wrap_oaep_hash", "auto")

    # Material accumulated lazily across strategies
    rsa_pub_der: bytes | None = None
    rsa_unwrap_handle: int | None = None
    aes_kek_handle: int | None = None
    sym_kek: bytes | None = None

    # Track bootstrap attempts to avoid retrying a failing bootstrap
    rsa_bootstrapped = False
    aes_bootstrapped = False
    trial_refusals: list[tuple[str, int, str, int]] = []
    bootstrap_refusals: list[_BootstrapRefusal] = []

    for strategy in _wanted_strategies(cfg):
        if not strategy.usable(profile_for(rs)):
            continue

        # ------------------------------------------------------------------
        # Lazy bootstrap for this strategy's required material
        # ------------------------------------------------------------------
        if strategy.name in ("rsa_aes_key_wrap", "rsa_oaep") and not rsa_bootstrapped:
            rsa_bootstrapped = True
            result = _bootstrap_rsa_unwrap_key(rs, start_bits, bootstrap_refusals)
            if result is not None:
                from pkcs11_check.raw.recipes import read_attributes

                pub_handle, priv_handle, _bits = result
                owned.append(priv_handle)
                try:
                    try:
                        attrs = read_attributes(
                            rs.raw, rs.sh, pub_handle, (CKA_MODULUS, CKA_PUBLIC_EXPONENT)
                        )
                    except CkrAssertionError as exc:
                        _attribute_refusal(exc, "bootstrap RSA public components", fresh=True)
                        der = None
                    else:
                        n_bytes = attr_or_record(
                            attrs,
                            CKA_MODULUS,
                            label="bootstrap RSA CKA_MODULUS",
                            reason="not_operational",
                            inherit_mechanism=False,
                            strict_delivery=True,
                        )
                        e_bytes = attr_or_record(
                            attrs,
                            CKA_PUBLIC_EXPONENT,
                            label="bootstrap RSA CKA_PUBLIC_EXPONENT",
                            reason="not_operational",
                            inherit_mechanism=False,
                            strict_delivery=True,
                        )
                        der = _rsa_public_der(n_bytes, e_bytes)
                finally:
                    _destroy_handles(rs, [pub_handle])
                if der is None:
                    owned.remove(priv_handle)
                    _destroy_handles(rs, [priv_handle])
                else:
                    rsa_pub_der = der
                    rsa_unwrap_handle = priv_handle
                    profile_for(rs).rsa_pub_der_probe = der

        if strategy.name == "aes_kwp" and not aes_bootstrapped:
            aes_bootstrapped = True
            if rsa_unwrap_handle is not None:
                owned.remove(rsa_unwrap_handle)
                _destroy_handles(rs, [rsa_unwrap_handle])
                rsa_unwrap_handle = None
                rsa_pub_der = None
            try:
                from pkcs11_check.raw.recipes import gen_aes_key, read_attributes

                kek_handle = gen_aes_key(
                    rs.raw,
                    rs.sh,
                    bits=256,
                    attrs={
                        CKA_TOKEN: False,
                        CKA_SENSITIVE: False,
                        CKA_EXTRACTABLE: True,
                        CKA_WRAP: True,
                        CKA_UNWRAP: True,
                    },
                )
            except CkrAssertionError as exc:
                if exc.rv not in (
                    CKR_MECHANISM_INVALID,
                    CKR_MECHANISM_PARAM_INVALID,
                    CKR_KEY_SIZE_RANGE,
                    CKR_TEMPLATE_INCOMPLETE,
                    CKR_TEMPLATE_INCONSISTENT,
                    CKR_ATTRIBUTE_VALUE_INVALID,
                    CKR_ATTRIBUTE_READ_ONLY,
                    CKR_FUNCTION_NOT_SUPPORTED,
                    CKR_KEY_FUNCTION_NOT_PERMITTED,
                ):
                    raise
                bootstrap_refusals.append(
                    (
                        "C_GenerateKey",
                        ckm_name(CKM_AES_KEY_GEN),
                        exc.rv,
                        "AES-KWP bootstrap AES key generation",
                    )
                )
                continue
            owned.append(kek_handle)
            try:
                kek_attrs = read_attributes(rs.raw, rs.sh, kek_handle, (CKA_VALUE,))
                kek_value = attr_or_record(
                    kek_attrs,
                    CKA_VALUE,
                    label="bootstrap AES CKA_VALUE",
                    reason="not_operational",
                    inherit_mechanism=False,
                )
                kek_val = _readable_kek(kek_value, bootstrap=True)
            except CkrAssertionError as exc:
                _attribute_refusal(exc, "AES-KWP bootstrap CKA_VALUE readback", fresh=True)
                owned.remove(kek_handle)
                _destroy_handles(rs, [kek_handle])
                bootstrap_refusals.append(
                    (
                        "C_GetAttributeValue",
                        None,
                        exc.rv,
                        "AES-KWP bootstrap CKA_VALUE readback",
                    )
                )
                continue
            if kek_val is not None:
                aes_kek_handle = kek_handle
                sym_kek = kek_val
            else:
                owned.remove(kek_handle)
                _destroy_handles(rs, [kek_handle])  # readable-KEK path unavailable

        # Build a probe context with all material gathered so far
        probe_ctx = WrapContext(
            rsa_pub_der=rsa_pub_der,
            rsa_unwrap_handle=rsa_unwrap_handle,
            aes_kek_handle=aes_kek_handle,
            sym_kek=sym_kek,
            aes_bits=256,
            oaep_hash="sha1",  # placeholder; overridden per candidate below
            strategy_name=strategy.name,
        )

        if not strategy.has_material(probe_ctx):
            continue

        # ------------------------------------------------------------------
        # Determine hash candidates for this strategy
        # ------------------------------------------------------------------
        if strategy.name in ("rsa_aes_key_wrap", "rsa_oaep"):
            hash_candidates: tuple[str | None, ...] = (
                ("sha256", "sha1") if oaep_hash_cfg == "auto" else (oaep_hash_cfg,)
            )
        else:
            hash_candidates = (None,)

        # ------------------------------------------------------------------
        # Trial round-trip for each hash candidate
        # ------------------------------------------------------------------
        for cand in hash_candidates:
            trial_ctx = WrapContext(
                rsa_pub_der=rsa_pub_der,
                rsa_unwrap_handle=rsa_unwrap_handle,
                aes_kek_handle=aes_kek_handle,
                sym_kek=sym_kek,
                aes_bits=256,
                oaep_hash=cand if cand is not None else "sha1",
                strategy_name=strategy.name,
            )
            if _trial_round_trip(rs, strategy, trial_ctx, trial_refusals, fresh=True):
                return trial_ctx

    if trial_refusals or bootstrap_refusals:
        refusal_label = "provisioning unwrap trial"
        operation: str
        mechanism: str | None
        actual: int
        if trial_refusals:
            finding = trial_refusals[-1]
            operation = "C_UnwrapKey"
            mechanism = ckm_name(finding[1])
            actual = finding[3]
        else:
            operation, mechanism, actual, refusal_label = bootstrap_refusals[-1]
        attempts = ", ".join(
            f"{name}/{oaep_hash}:{ckr_name(rv)}" for name, _mech, oaep_hash, rv in trial_refusals
        )
        if bootstrap_refusals:
            bootstrap_attempts = ", ".join(
                dict.fromkeys(
                    f"{label}:{refusal_name(rv)}"
                    for _operation, _mechanism, rv, label in bootstrap_refusals
                )
            )
            attempts = (
                f"{attempts}; bootstrap: {bootstrap_attempts}" if attempts else bootstrap_attempts
            )
        which = "RSA" if refusal_label == _RSA_BOOTSTRAP else "AES-KWP"
        summary = (
            f"Every advertised provisioning unwrap trial was refused ({attempts})"
            if trial_refusals
            else f"{which} bootstrap was refused ({attempts})"
        )
        for _name, mech, _hash, rv in trial_refusals:
            # The unwrapping key is new, and the wrapped key was made for it here.
            fail_if_code_calls_invalid(
                rv,
                "C_UnwrapKey",
                label=refusal_label,
                holds_valid_key=True,
                mechanism=ckm_name(mech),
            )
        classify(
            "not_operational",
            kind="metadata",
            label=refusal_label,
            operation=operation,
            mechanism=mechanism,
            actual=actual,
            summary=summary,
            detail={
                "refusals": [
                    {
                        "strategy": name,
                        "mechanism": ckm_name(mech),
                        "oaep_hash": oaep_hash,
                        "ckr": ckr_name(rv),
                    }
                    for name, mech, oaep_hash, rv in trial_refusals
                ]
                + [
                    {
                        "strategy": (
                            "rsa_bootstrap" if label == _RSA_BOOTSTRAP else "aes_kwp_bootstrap"
                        ),
                        "operation": bootstrap_operation,
                        "mechanism": bootstrap_mechanism,
                        "ckr": ckr_name(bootstrap_rv),
                    }
                    for bootstrap_operation, bootstrap_mechanism, bootstrap_rv, label in (
                        bootstrap_refusals
                    )
                ],
            },
        )
    return None


# ---------------------------------------------------------------------------
# provision_secret_key — resolution entry point (Task 7)
# ---------------------------------------------------------------------------

#: Attribute keys that carry the secret material; must be stripped from the
#: unwrap template so the value comes from the encrypted blob, not the template.
_VALUE_BEARING: frozenset[int] = frozenset({CKA_VALUE, CKA_VALUE_LEN})


@counted_bucket("session_provisioning")
def provision_secret_key(
    rs: Any,
    cfg: Any,
    key_type: int,
    value: bytes,
    attrs: dict[Any, Any],
    *,
    label: str,
    caller_judges: bool = False,
) -> int:
    """Provision a secret key into the token by the best available means.

    Resolution order (per design §3.2):

    1. If ``cfg.key_inject != "force-unwrap"``, call ``import_secret_key`` and return the
       handle. See `ProvisioningProfile.create` for a refusal.

    2. If the module refused this type of key OR ``cfg.key_inject == "force-unwrap"``:
       - ``key_inject == "off"`` → ``pytest.skip`` (no injection path).
       - Build a ``WrapContext`` (bootstrap + multi-strategy negotiation);
         ``None`` → ``pytest.skip``.
       - Look up the resolved strategy by ``ctx.strategy_name``; not found → ``pytest.skip``.
       - Encrypt the value into a blob, call ``unwrap_key`` with the blob.
       - Value-integrity: when the key is non-sensitive, read back ``CKA_VALUE``
         and require it to equal ``value``; a readable mismatch is a provider
         ``wrong_result`` finding.
       - Return the unwrapped key handle.

    Args:
        rs:       Session record with ``.raw``, ``.sh``, and ``has_mechanism``.
        cfg:      Config carrying ``key_inject``, ``wrap_rsa_bits``, etc.
        key_type: ``CKK_*`` int (bare constant, not wrapped in ``int()``).
        value:    Raw key bytes to inject.
        attrs:    Template attributes for the resulting object.  Must not
                  include ``CKA_VALUE`` / ``CKA_VALUE_LEN`` for the unwrap
                  path (they are stripped automatically).
        label:    Human-readable label used in skip messages.
        caller_judges: Raise each clean refusal of the key as a `CkrAssertionError`, because
                  the caller tries another key type next.

    Returns:
        Object handle (int) of the provisioned key.

    Raises:
        pytest.skip.Exception: When the module has no injection path or the
            wrap-context / strategy is unavailable.
    """
    from pkcs11_check.raw.recipes import (
        import_secret_key,
        read_attributes,
        unwrap_key,
    )

    mode: str = getattr(cfg, "key_inject", "off")

    # ------------------------------------------------------------------
    # Fast path: C_CreateObject (unless caller forces the unwrap path)
    # ------------------------------------------------------------------
    refusal: Refusal | None = None
    if mode != "force-unwrap":
        secret = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: key_type, CKA_VALUE: value}
        made = profile_for(rs).create(
            KeyKind("secret", int(key_type), len(value) * 8),
            lambda: import_secret_key(rs.raw, rs.sh, key_type, value, attrs),
            key=value,
            uses=attrs,
            ordinary=lambda: is_unobjectionable(secret),
        )
        if not isinstance(made, Refusal):
            record_provisioning_event("secret", "ran_via_create")
            return made
        refusal = made
        refusal.caller_judges = caller_judges
        _raise_if_only_limited(refusal)

    # ------------------------------------------------------------------
    # Unwrap path (or forced)
    # ------------------------------------------------------------------
    if mode == "off":
        return _external_or_skip(
            rs,
            cfg,
            material=value,
            label=label,
            key_type=key_type,
            obj_class="secret",
            skip_msg=_NO_CREATE,
            refusal=refusal,
        )

    ctx = wrap_context_for(rs, cfg)
    if ctx is None:
        return _external_or_skip(
            rs,
            cfg,
            material=value,
            label=label,
            key_type=key_type,
            obj_class="secret",
            skip_msg=_no_wrapping_path(rs),
            refusal=refusal,
        )

    strategy = next((s for s in DEFAULT_STRATEGIES if s.name == ctx.strategy_name), None)
    if strategy is None:
        return _external_or_skip(
            rs,
            cfg,
            material=value,
            label=label,
            key_type=key_type,
            obj_class="secret",
            skip_msg="no wrapping path: resolved strategy not found",
            refusal=refusal,
        )

    cap = strategy.max_target_size(ctx)
    if cap is not None and len(value) > cap:
        return _external_or_skip(
            rs,
            cfg,
            material=value,
            label=label,
            key_type=key_type,
            obj_class="secret",
            skip_msg="no wrapping path: no usable wrap mechanism for this target size",
            refusal=refusal,
        )

    unwrap_handle = strategy.unwrapping_key_handle(ctx)
    if unwrap_handle is None:
        return _external_or_skip(
            rs,
            cfg,
            material=value,
            label=label,
            key_type=key_type,
            obj_class="secret",
            skip_msg="no wrapping path: resolved strategy has no unwrap handle",
            refusal=refusal,
        )
    blob = strategy.wrap(ctx, value)
    unwrap_template = {k: v for k, v in attrs.items() if k not in _VALUE_BEARING}
    # C_UnwrapKey requires the new key's class and type in the template; add them
    # if the caller didn't already supply them (setdefault is a no-op otherwise).
    unwrap_template.setdefault(CKA_CLASS, CKO_SECRET_KEY)
    unwrap_template.setdefault(CKA_KEY_TYPE, key_type)
    handle = unwrap_key(
        rs.raw,
        rs.sh,
        unwrap_handle,
        blob,
        strategy.unwrap_mech,
        attrs=unwrap_template,
        mech_param=strategy.unwrap_mech_param(ctx),
    )

    # Record the readback observation before cleanup can raise independently.
    try:
        if not attrs.get(CKA_SENSITIVE):
            try:
                read_back = read_attributes(rs.raw, rs.sh, handle, (CKA_VALUE,))
            except CkrAssertionError as exc:
                _attribute_refusal(exc, f"{label}: equality oracle unavailable", fresh=True)
                actual = MISSING_ATTRIBUTE
            else:
                # Without both attributes in the template the module may keep the value to itself.
                # The vectors of the test show then whether the key has the right one.
                asked = CKA_SENSITIVE in attrs and bool(attrs.get(CKA_EXTRACTABLE))
                actual = attr_or_record(
                    read_back,
                    CKA_VALUE,
                    label=f"{label}: equality oracle unavailable",
                    reason="not_operational",
                    inherit_mechanism=False,
                    sensitive_is_conformant=not asked,
                )
            if actual is not MISSING_ATTRIBUTE and actual != value:
                classify(
                    "wrong_result",
                    kind="crypto",
                    label=f"{label}: provisioned key value",
                    operation="C_UnwrapKey",
                    mechanism=ckm_name(int(strategy.unwrap_mech)),
                    summary=f"{label}: provisioned key value mismatch",
                )
    except BaseException:
        _destroy_handles(rs, [handle])
        raise

    record_provisioning_event("secret", "ran_via_unwrap")
    return handle


# ---------------------------------------------------------------------------
# provision_rsa_private_key — resolution entry point (Task 3)
# ---------------------------------------------------------------------------


@counted_bucket("session_provisioning")
def provision_rsa_private_key(
    rs: Any,
    cfg: Any,
    *,
    n: bytes,
    e: bytes,
    d: bytes,
    p: bytes,
    q: bytes,
    dmp1: bytes,
    dmq1: bytes,
    iqmp: bytes,
    pkcs8: bytes | None = None,
    attrs: dict[Any, Any],
    label: str,
) -> int:
    """Provision an RSA private key into the token by the best available means.

    Resolution order (per design §3.2):

    1. For ordinary two-prime keys, if ``cfg.key_inject != "force-unwrap"``, call
       ``import_rsa_private_key_negotiated`` and return the handle. See
       `ProvisioningProfile.create` for a refusal.

       A supplied ``pkcs8`` value is used only when ``n != p*q``. That is the
       multi-prime case, where the CRT arguments are incomplete and direct
       reconstruction is unsafe.

    2. If the module refused this type of key OR ``cfg.key_inject == "force-unwrap"``:
       - ``key_inject == "off"`` → ``pytest.skip`` (no injection path).
       - Build a ``WrapContext`` (bootstrap + multi-strategy negotiation);
         ``None`` → ``pytest.skip``.
       - Look up the resolved strategy by ``ctx.strategy_name``; not found → ``pytest.skip``.
       - Use exact supplied PKCS#8 for multi-prime keys, otherwise encode the CRT
         components as PKCS#8 DER; check against strategy size cap.
       - Call ``unwrap_key`` with the encrypted PKCS#8 blob.
       - Record a compliance note (no value-integrity readback — private keys are sensitive).
       - Return the unwrapped key handle.

    Args:
        rs:     Session record with ``.raw``, ``.sh``, and ``has_mechanism``.
        cfg:    Config carrying ``key_inject``, ``wrap_rsa_bits``, etc.
        n:      RSA modulus (big-endian bytes).
        e:      Public exponent (big-endian bytes).
        d:      Private exponent (big-endian bytes).
        p:      First prime factor (big-endian bytes).
        q:      Second prime factor (big-endian bytes).
        dmp1:   d mod (p-1) (big-endian bytes).
        dmq1:   d mod (q-1) (big-endian bytes).
        iqmp:   q^{-1} mod p (big-endian bytes).
        pkcs8:  Exact trusted PKCS#8 DER for a multi-prime key. Ignored for
                ordinary two-prime keys.
        attrs:  Usage-flag attributes for the resulting object (e.g.
                ``CKA_SIGN``, ``CKA_DECRYPT``, ``CKA_TOKEN``).  Must NOT
                include CRT component attributes; those come from the kwargs.
        label:  Human-readable label used in skip messages.

    Returns:
        Object handle (int) of the provisioned private key.

    Raises:
        pytest.skip.Exception: When the module has no injection path or the
            wrap-context / strategy is unavailable.
    """
    from pkcs11_check.raw.recipes import unwrap_key
    from pkcs11_check.testcases._optional_values import three_primes_may_be_refused

    mode: str = getattr(cfg, "key_inject", "off")
    multiprime_pkcs8 = pkcs8 is not None and int.from_bytes(n, "big") != (
        int.from_bytes(p, "big") * int.from_bytes(q, "big")
    )

    # ------------------------------------------------------------------
    # Fast path: C_CreateObject for ordinary two-prime keys (unless caller forces
    # the unwrap path). Multi-prime keys must retain all primes from exact PKCS#8.
    # ------------------------------------------------------------------
    refusal: Refusal | None = None
    if mode != "force-unwrap" and not multiprime_pkcs8:
        from pkcs11_check.testcases.conftest import import_rsa_private_key_negotiated

        made = profile_for(rs).create(
            KeyKind("private", CKK_RSA, int.from_bytes(n, "big").bit_length()),
            lambda: import_rsa_private_key_negotiated(
                rs, n=n, e=e, d=d, p=p, q=q, dmp1=dmp1, dmq1=dmq1, iqmp=iqmp, attrs=attrs
            ),
            key=n + d,
            uses=attrs,
            ordinary=lambda: int.from_bytes(e, "big") == _USUAL_EXPONENT,
        )
        if not isinstance(made, Refusal):
            record_provisioning_event("private", "ran_via_create")
            return made
        refusal = made
        _raise_if_only_limited(refusal)
        if mode == "off" and not _external_is_configured(cfg):
            _stop_without(rs, refusal, label, _NO_CREATE)

    # ------------------------------------------------------------------
    # Unwrap path (or forced)
    # ------------------------------------------------------------------
    # Preserve exact multi-prime corpus material. Ordinary two-prime callers keep the
    # existing local CRT encoder and its validation behavior.
    if multiprime_pkcs8:
        assert pkcs8 is not None
        pkcs8_material = pkcs8
    else:
        from pkcs11_check.raw.key_encoding import rsa_pkcs8_from_crt

        pkcs8_material = rsa_pkcs8_from_crt(
            n=n, e=e, d=d, p=p, q=q, dmp1=dmp1, dmq1=dmq1, iqmp=iqmp
        )

    if mode == "off":
        # The object has no attribute for a third prime, so create was never asked (issue #27).
        if multiprime_pkcs8:
            skip_msg = (
                "multi-prime RSA key requires PKCS#8-preserving injection "
                "(key_inject=off); C_CreateObject templates cannot express 3+ primes"
            )
        else:
            skip_msg = _NO_CREATE
        return _external_or_skip(
            rs,
            cfg,
            material=pkcs8_material,
            label=label,
            key_type=CKK_RSA,
            obj_class="private",
            skip_msg=skip_msg,
            refusal=refusal,
        )

    ctx = wrap_context_for(rs, cfg)
    if ctx is None:
        return _external_or_skip(
            rs,
            cfg,
            material=pkcs8_material,
            label=label,
            key_type=CKK_RSA,
            obj_class="private",
            skip_msg=_no_wrapping_path(rs),
            refusal=refusal,
        )

    strategy = next((s for s in DEFAULT_STRATEGIES if s.name == ctx.strategy_name), None)
    if strategy is None:
        return _external_or_skip(
            rs,
            cfg,
            material=pkcs8_material,
            label=label,
            key_type=CKK_RSA,
            obj_class="private",
            skip_msg="no wrapping path: resolved strategy not found",
            refusal=refusal,
        )

    cap = strategy.max_target_size(ctx)
    if cap is not None and len(pkcs8_material) > cap:
        return _external_or_skip(
            rs,
            cfg,
            material=pkcs8_material,
            label=label,
            key_type=CKK_RSA,
            obj_class="private",
            skip_msg="no wrapping path: no usable wrap mechanism for this target size",
            refusal=refusal,
        )

    unwrap_handle = strategy.unwrapping_key_handle(ctx)
    if unwrap_handle is None:
        return _external_or_skip(
            rs,
            cfg,
            material=pkcs8_material,
            label=label,
            key_type=CKK_RSA,
            obj_class="private",
            skip_msg="no wrapping path: resolved strategy has no unwrap handle",
            refusal=refusal,
        )

    blob = strategy.wrap(ctx, pkcs8_material)
    unwrap_template: dict[Any, Any] = {CKA_CLASS: CKO_PRIVATE_KEY, CKA_KEY_TYPE: CKK_RSA}
    unwrap_template.update(attrs)

    with three_primes_may_be_refused(multiprime_pkcs8, label):
        handle = unwrap_key(
            rs.raw,
            rs.sh,
            unwrap_handle,
            blob,
            strategy.unwrap_mech,
            attrs=unwrap_template,
            mech_param=strategy.unwrap_mech_param(ctx),
        )

    from pkcs11_check.compliance import ComplianceLevel, note

    note(
        f"{label}: private key provisioned via C_UnwrapKey ({ctx.strategy_name})",
        ComplianceLevel.STANDARD,
    )
    record_provisioning_event("private", "ran_via_unwrap")
    return handle


# ---------------------------------------------------------------------------
# provision_ec_private_key — resolution entry point (Task 4)
# ---------------------------------------------------------------------------

#: Attributes that MUST be stripped from the EC unwrap template.
#: ``CKA_EC_PARAMS`` is READ_ONLY on C_UnwrapKey (derived from the PKCS#8 payload;
#: some modules return CKR_ATTRIBUTE_READ_ONLY if supplied).
#: ``CKA_VALUE`` comes from the encrypted blob, not the template.
_EC_UNWRAP_STRIP: frozenset[int] = frozenset({CKA_EC_PARAMS, CKA_VALUE})


@counted_bucket("session_provisioning")
def provision_ec_private_key(
    rs: Any,
    cfg: Any,
    *,
    ec_params: bytes,
    value: bytes,
    key_type: int,
    attrs: dict[Any, Any],
    label: str,
) -> int:
    """Provision an EC/Edwards/Montgomery private key into the token by the best available means.

    Resolution order (per design §3.2):

    1. If ``cfg.key_inject != "force-unwrap"``, call ``import_ec_private_key_negotiated`` and
       return the handle. See `ProvisioningProfile.create` for a refusal.

    2. If the module refused this type of key OR ``cfg.key_inject == "force-unwrap"``:
       - ``key_inject == "off"`` → ``pytest.skip`` (no injection path).
       - Build a ``WrapContext`` (bootstrap + multi-strategy negotiation);
         ``None`` → ``pytest.skip``.
       - Look up the resolved strategy by ``ctx.strategy_name``; not found → ``pytest.skip``.
       - Encode the scalar as a PKCS#8 DER blob; ``ValueError`` (unsupported curve/type)
         → ``pytest.skip`` (clean; not a finding).
       - Check against strategy size cap; call ``unwrap_key`` with the encrypted blob.
       - Template: ``{CKA_CLASS: CKO_PRIVATE_KEY, CKA_KEY_TYPE: key_type}`` plus caller
         ``attrs`` with ``CKA_EC_PARAMS`` and ``CKA_VALUE`` stripped.
       - Record a compliance note (no value-integrity readback — private keys are sensitive).
       - Return the unwrapped key handle.

    Args:
        rs:        Session record with ``.raw``, ``.sh``, and ``has_mechanism``.
        cfg:       Config carrying ``key_inject``, ``wrap_rsa_bits``, etc.
        ec_params: DER-encoded curve OID (for CKK_EC) or ignored bytes (Edwards/Montgomery).
        value:     Raw private scalar bytes.
        key_type:  ``CKK_EC``, ``CKK_EC_EDWARDS``, or ``CKK_EC_MONTGOMERY`` bare constant.
        attrs:     Usage-flag attributes for the resulting object.  ``CKA_EC_PARAMS`` and
                   ``CKA_VALUE`` are stripped defensively if present.
        label:     Human-readable label used in skip messages.

    Returns:
        Object handle (int) of the provisioned private key.

    Raises:
        pytest.skip.Exception: When the module has no injection path, the wrap-context /
            strategy is unavailable, or ``ec_pkcs8_from_private`` raises ``ValueError``
            on the unwrap path.
    """
    from pkcs11_check.raw.recipes import unwrap_key

    mode: str = getattr(cfg, "key_inject", "off")

    # ------------------------------------------------------------------
    # Fast path: C_CreateObject (unless caller forces the unwrap path)
    # ------------------------------------------------------------------
    refusal: Refusal | None = None
    if mode != "force-unwrap":
        from pkcs11_check.testcases.conftest import import_ec_private_key_negotiated

        made = profile_for(rs).create(
            KeyKind("private", int(key_type), ec_params),
            lambda: import_ec_private_key_negotiated(
                rs, ec_params=ec_params, value=value, key_type=key_type, attrs=attrs
            ),
            key=value,
            uses=attrs,
            ordinary=lambda: _is_usual_scalar(value),
        )
        if not isinstance(made, Refusal):
            record_provisioning_event("private", "ran_via_create")
            return made
        refusal = made
        _raise_if_only_limited(refusal)
        if mode == "off" and not _external_is_configured(cfg):
            _stop_without(rs, refusal, label, _NO_CREATE)

    # ------------------------------------------------------------------
    # Unwrap path (or forced)
    # ------------------------------------------------------------------
    # Compute PKCS#8 DER once so it is available for all external-tier fallbacks below.
    # If encoding fails, external cannot receive material for this key type → skip early.
    try:
        from pkcs11_check.raw.key_encoding import ec_pkcs8_from_private

        pkcs8: bytes = ec_pkcs8_from_private(scalar=value, ec_params=ec_params, key_type=key_type)
    except ValueError:
        _stop_without(rs, refusal, label, "no PKCS#8 encoding for this key type")

    if mode == "off":
        return _external_or_skip(
            rs,
            cfg,
            material=pkcs8,
            label=label,
            key_type=key_type,
            obj_class="private",
            skip_msg=_NO_CREATE,
            refusal=refusal,
        )

    ctx = wrap_context_for(rs, cfg)
    if ctx is None:
        return _external_or_skip(
            rs,
            cfg,
            material=pkcs8,
            label=label,
            key_type=key_type,
            obj_class="private",
            skip_msg=_no_wrapping_path(rs),
            refusal=refusal,
        )

    strategy = next((s for s in DEFAULT_STRATEGIES if s.name == ctx.strategy_name), None)
    if strategy is None:
        return _external_or_skip(
            rs,
            cfg,
            material=pkcs8,
            label=label,
            key_type=key_type,
            obj_class="private",
            skip_msg="no wrapping path: resolved strategy not found",
            refusal=refusal,
        )

    cap = strategy.max_target_size(ctx)
    if cap is not None and len(pkcs8) > cap:
        return _external_or_skip(
            rs,
            cfg,
            material=pkcs8,
            label=label,
            key_type=key_type,
            obj_class="private",
            skip_msg="no wrapping path: no usable wrap mechanism for this target size",
            refusal=refusal,
        )

    unwrap_handle = strategy.unwrapping_key_handle(ctx)
    if unwrap_handle is None:
        return _external_or_skip(
            rs,
            cfg,
            material=pkcs8,
            label=label,
            key_type=key_type,
            obj_class="private",
            skip_msg="no wrapping path: resolved strategy has no unwrap handle",
            refusal=refusal,
        )

    blob = strategy.wrap(ctx, pkcs8)
    unwrap_template: dict[Any, Any] = {CKA_CLASS: CKO_PRIVATE_KEY, CKA_KEY_TYPE: key_type}
    unwrap_template.update({k: v for k, v in attrs.items() if k not in _EC_UNWRAP_STRIP})

    try:
        handle = unwrap_key(
            rs.raw,
            rs.sh,
            unwrap_handle,
            blob,
            strategy.unwrap_mech,
            attrs=unwrap_template,
            mech_param=strategy.unwrap_mech_param(ctx),
        )
    except CkrAssertionError as exc:
        _judge_refused_curve(exc, label, ec_params)
        raise

    from pkcs11_check.compliance import ComplianceLevel, note

    note(
        f"{label}: private key provisioned via C_UnwrapKey ({ctx.strategy_name})",
        ComplianceLevel.STANDARD,
    )
    record_provisioning_event("private", "ran_via_unwrap")
    return handle


# ---------------------------------------------------------------------------
# external_provision — operator-command provisioning tier (Task 2)
# ---------------------------------------------------------------------------

#: Maximum seconds to wait for the operator-supplied provisioning command.
_EXTERNAL_CMD_TIMEOUT: int = stretched(120)


def external_provision(
    rs: Any,
    cfg: Any,
    *,
    material: bytes,
    label: str,
    key_type: int,
    obj_class: str,
    problems: list[str] | None = None,
) -> int | None:
    """Provision an object via the operator's external command. Returns a handle, or None.

    INERT (returns None immediately) unless BOTH cfg.allow_external_provision is True
    AND cfg.external_provision_cmd is a non-empty template. Writes ``material`` to a
    0600 temp file; substitutes {keyfile}/{label}/{key_type}/{key_class} into the
    command; runs it with a timeout; resolves the loaded object by CKA_LABEL via
    C_FindObjects. On success records a provisioning event + compliance.note and
    returns the handle. Command-side failure (timeout / non-zero exit) or no matching
    object returns None and adds the reason to ``problems``; provider lookup and harness
    errors propagate.

    {label} is a new one for each load: a key that an earlier test or run left on the token
    must not be taken for this one. ``label`` only names the key in the report.
    """
    import contextlib
    import os
    import subprocess
    import tempfile

    # Gate: both flags must be set and non-empty.
    if not getattr(cfg, "allow_external_provision", False) or not getattr(
        cfg, "external_provision_cmd", None
    ):
        return None

    template: str = cfg.external_provision_cmd
    problems = [] if problems is None else problems
    new_label = new_object_label()

    # Create the temp file. If mkstemp itself fails, no file exists — nothing to clean up.
    try:
        fd, path = tempfile.mkstemp()
    except Exception as exc:  # noqa: BLE001
        problems.append(f"got no key file ({type(exc).__name__})")
        return None

    # From here the file exists on disk; the finally below ALWAYS unlinks it, so a failure
    # while writing the material (e.g. ENOSPC) cannot leave key material behind.
    try:
        try:
            if hasattr(os, "fchmod"):
                # POSIX owner-only tightening. On Windows this is NOT the protection: the
                # call is absent before Python 3.13 and, from 3.13 on, present but
                # ineffective -- it returns success while the mode stays 0o666, because
                # NTFS cannot express POSIX owner-only bits. There the key file's
                # confidentiality rests entirely on tempfile placing it in the per-user
                # %TEMP% under the profile directory, whose ACL excludes other users.
                # Either way its uselessness must not disable the tier, hence best-effort.
                os.fchmod(fd, 0o600)
            os.write(fd, material)
        except Exception as exc:  # noqa: BLE001
            problems.append(f"got no key file ({type(exc).__name__})")
            return None
        finally:
            # Close on EVERY path, including the failure one. Windows refuses to unlink a
            # file that still has an open handle (WinError 32), so leaving fd open on the
            # write-failure path made the finally-block unlink below fail silently and
            # STRANDED THE KEY MATERIAL in the per-user temp dir. POSIX unlinks an open
            # file happily, which is why this only ever showed up on Windows.
            with contextlib.suppress(OSError):
                os.close(fd)

        # Build and run the command.
        try:
            cmd_str = template.format(
                keyfile=path,
                label=new_label,
                key_type=str(key_type),
                key_class=obj_class,
            )
            args = _split_provision_cmd(cmd_str)
        except (KeyError, IndexError):
            problems.append("has a placeholder that does not exist")
            return None
        except Exception as exc:  # noqa: BLE001
            problems.append(f"is no command line ({type(exc).__name__})")
            return None

        # It has to log in. The PIN can come from another place than this variable.
        secret = getattr(cfg, "pin", None)
        pin = {} if secret is None else {"P11TEST_PIN": secret.get_secret_value()}
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                timeout=_EXTERNAL_CMD_TIMEOUT,
                env=without_secrets(os.environ) | pin,
            )
        except subprocess.TimeoutExpired:
            problems.append(f"did not end within {_EXTERNAL_CMD_TIMEOUT} s")
            return None
        except Exception as exc:  # noqa: BLE001
            problems.append(f"could not be started ({type(exc).__name__})")
            return None

        if proc.returncode != 0:
            problems.append(f"ended with exit code {proc.returncode}")
            return None

        # Resolve the loaded object by CKA_LABEL.
        from pkcs11_check.raw.pack import template_from_dict
        from pkcs11_check.raw.recipes import find_objects
        from pkcs11_check.raw.same_object import read_or_none

        lbl_bytes = new_label.encode()
        tmpl = template_from_dict({CKA_LABEL: lbl_bytes})
        # A test may destroy this object, so a search that ignores its template is not enough.
        handles = [
            found
            for found in find_objects(rs.raw, rs.sh, tmpl)
            if read_or_none(rs.raw, rs.sh, found, CKA_LABEL) == lbl_bytes
        ]

        if not handles:
            problems.append("loaded no object with the label it was given")
            return None

        handle = handles[0]
        try:
            record_provisioning_event(obj_class, "ran_via_external")
            from pkcs11_check.compliance import ComplianceLevel, note

            note(
                f"{label}: provisioned externally via operator command ({obj_class})"
                " — NOT a PKCS#11-API capability",
                ComplianceLevel.CRITICAL,
            )
        except Exception:  # noqa: BLE001
            return handle  # best-effort: event/note failure must not block provisioning
        return handle

    finally:
        # Best-effort: overwrite the file with zeros then unlink.
        try:
            with open(path, "r+b") as fh:
                fh.write(b"\x00" * len(material))
                fh.flush()
        except OSError:
            pass  # best-effort zeroing; unlink still attempted below
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass  # already gone -- the desired end state
        except OSError as exc:
            # A surviving key file is a real exposure, so it must never be silent. This is
            # how the leaked-fd bug above hid: unlink failed with WinError 32 and the
            # `except OSError: pass` swallowed it, so the run looked clean while the key
            # material stayed in the per-user temp dir.
            with contextlib.suppress(Exception):
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    f"{label}: could not remove external-provision key file {path}"
                    f" ({type(exc).__name__}: {exc}) -- key material may remain on disk",
                    ComplianceLevel.CRITICAL,
                )


# ---------------------------------------------------------------------------
# _external_or_skip — helper: try external tier, else record + skip
# ---------------------------------------------------------------------------


#: What a test says that has no other way to its key than C_CreateObject.
_NO_CREATE = "Module does not implement C_CreateObject"


def _external_is_configured(cfg: Any) -> bool:
    return bool(
        getattr(cfg, "allow_external_provision", False)
        and getattr(cfg, "external_provision_cmd", None)
    )


def _raise_if_only_limited(refusal: Refusal) -> None:
    """Raise a refusal for the curve or the size: no other way to load the key can help."""
    if refusal.rv in _LIMIT_RVS:
        raise refusal.error()


def _is_usual_scalar(value: bytes) -> bool:
    """Whether a private value is no special one, such as 1 or the order of the curve less 1.

    A leading zero is special too: some modules refuse just such a value.
    """
    return len(value) >= 16 and value[0] != 0 and is_ordinary(value)


def _external_or_skip(
    rs: Any,
    cfg: Any,
    *,
    material: bytes,
    label: str,
    key_type: int,
    obj_class: str,
    skip_msg: str,
    refusal: Refusal | None = None,
) -> int:
    """Try external provisioning; on success return the handle, else end the test.

    ``refusal`` is the answer of C_CreateObject for this object, if it was asked.
    """
    problems: list[str] = []
    handle = external_provision(
        rs,
        cfg,
        material=material,
        label=label,
        key_type=key_type,
        obj_class=obj_class,
        problems=problems,
    )
    if handle is not None:
        return handle
    for problem in problems:
        record_provisioning_event(EXTERNAL_FAILED, problem)
    # The value of the setting may hold a PIN, so only its name is told.
    more = "".join(f"; external_provision_cmd {problem}" for problem in problems)
    _stop_without(rs, refusal, label, skip_msg, obj_class=obj_class, more=more)


def _stop_without(
    rs: Any,
    refusal: Refusal | None,
    label: str,
    why: str,
    *,
    obj_class: str = "private",
    more: str = "",
) -> NoReturn:
    """End a test that has no way to its key.

    It is a skip if nobody asked C_CreateObject, if there is no such function, or if the policy
    of the token forbids plain keys of the whole class: `test_provisioning_capability` reports
    that once. A module that takes other keys of the class gets the verdict of the test for the
    refused one, and the test names the code.
    """
    if refusal is None:
        reason = why
    elif refusal.absent:
        said = why if obj_class in profile_for(rs)._absent else "no way to import this key"
        reason = f"{said} [C_CreateObject: {refusal}; create_absent]"
    else:
        profile = profile_for(rs)
        if refusal.rv not in _CREATE_PROHIBITED_RVS or not profile.forbids_all(refusal.kind):
            _raise_refusal(refusal, label)
        refused = profile.refusals(obj_class)
        answers = dict.fromkeys([str(refusal), *map(str, refused)])
        several = len({each.kind.key_type for each in refused}) > 1
        what = "Keys of several types refused by" if several else "Key refused by"
        way = "" if why == _NO_CREATE else f"{why}; "
        reason = f"{way}{what} C_CreateObject [{', '.join(answers)}; create_prohibited]"
    reason += more
    record_provisioning_event(obj_class, "skipped_no_path")
    if refusal is not None and refusal.missing is not None:
        skip_missing(f"{label}: {reason}", refusal.missing)
    pytest.skip(f"{label}: {reason}")


# ---------------------------------------------------------------------------
# provision_public_key — create → external → skip (no unwrap path)
# ---------------------------------------------------------------------------


def _judge_refused_curve(exc: CkrAssertionError, label: str, curve: Any) -> None:
    """An expected failure if C_UnwrapKey refused a key on a curve that a module may not have.

    The standard has a code for that, CKR_CURVE_NOT_SUPPORTED, which the common rule for
    refusals takes. Some modules call the data invalid instead, or give no reason.
    """
    if curve == _P256 or exc.accepted_before or not lists_refusal(exc.rv, _UNWRAPS_NO_SUCH_CURVE):
        return
    xfail_as(
        "not_operational",
        label="object import refused",
        operation="C_UnwrapKey",
        inherit_mechanism=False,
        actual=exc.rv,
        summary=f"{label}: C_UnwrapKey answered {refusal_name(exc.rv)} for the wrapped private "
        "key; the test could not start",
    )


_UNWRAPS_NO_SUCH_CURVE = frozenset(
    {CKR_FUNCTION_FAILED, CKR_WRAPPED_KEY_INVALID, CKR_WRAPPED_KEY_LEN_RANGE}
)


def _ec_public_spki_or_none(ec_params: bytes, ec_point: bytes) -> bytes | None:
    """Convert strict conventional EC parameters/point bytes to a DER SPKI.

    The external-provision command expects loadable public-key material when the
    supplied key is a conventional named-curve EC key.  PKCS#11 represents the
    curve as a DER OBJECT IDENTIFIER and the point as a DER OCTET STRING.  Both
    wrappers are required to be canonical and fully consumed here; raw
    non-conventional material is deliberately left to the exact-byte fallback at
    the caller.

    ``None`` means that local conversion could not establish a supported,
    loadable conventional key.  It is not a provider verdict and callers retain
    the original bytes for external provisioning.
    """
    try:
        oid = _Asn1OID.load(ec_params)
        oid_text = oid.native
        if not isinstance(oid_text, str) or oid.dump() != ec_params:
            return None
        # asn1crypto preserves some non-canonical base-128 encodings in ``dump``;
        # constructing the OID from its native value gives us the canonical form
        # to compare against the supplied bytes.
        if _Asn1OID(oid_text).dump() != ec_params:
            return None
        curve_oid = _CryptoObjectIdentifier(oid_text)
        curve = _crypto_ec.get_curve_for_oid(curve_oid)()
        sec1_point = decode_ec_point(ec_point)
        public_key = _crypto_ec.EllipticCurvePublicKey.from_encoded_point(curve, sec1_point)
        return public_key.public_bytes(_Encoding.DER, _PublicFormat.SubjectPublicKeyInfo)
    except (LookupError, TypeError, ValueError, _UnsupportedAlgorithm):
        return None


@counted_bucket("session_provisioning")
def provision_public_key(
    rs: Any,
    cfg: Any,
    *,
    key_type: int,
    attrs: dict[Any, Any],
    label: str,
    ec_params: bytes | None = None,
    ec_point: bytes | None = None,
    rsa_n: bytes | None = None,
    rsa_e: bytes | None = None,
) -> int:
    """Provision a public key into the token by the best available means.

    Resolution order (create → external → skip):

    1. Call the negotiated public importer and return the handle.

    2. If the module refused it:
       - Build a SPKI DER blob from the supplied key material for the external tier.
         RSA: ``rsa_n`` / ``rsa_e`` → ``RSAPublicNumbers(...).public_key()``.
         EC:  ``ec_params`` / ``ec_point`` → decoded public key via *cryptography*.
         On any encoding failure the best-effort fallback is ``ec_point or b""``.
       - Attempt ``external_provision``; if it returns a handle, record and return it.
       - No handle → ``record_provisioning_event("public", "skipped_no_path")``
         + ``pytest.skip``, or the refusal if it is about this object only.

    Public keys have NO unwrap path; ``force-unwrap`` mode does not apply.

    Args:
        rs:        Session record with ``.raw``, ``.sh``, and ``has_mechanism``.
        cfg:       Config carrying external-provision settings.
        key_type:  ``CKK_*`` bare int constant (e.g. ``CKK_RSA``, ``CKK_EC``).
        attrs:     Usage-flag attributes for the resulting object (e.g. ``CKA_VERIFY``).
        label:     Human-readable label used in skip messages.
        ec_params: DER-encoded curve OID (EC keys).
        ec_point:  DER OCTET STRING-wrapped X9.62 uncompressed point (EC keys).
        rsa_n:     RSA modulus bytes, big-endian (RSA keys).
        rsa_e:     RSA public exponent bytes, big-endian (RSA keys).

    Returns:
        Object handle (int) of the provisioned public key.

    Raises:
        pytest.skip.Exception: When the module has no create path and external
            provisioning is not configured or fails.
    """
    from pkcs11_check.testcases import conftest

    if rsa_n is not None and rsa_e is not None:
        n, e = rsa_n, rsa_e
        made = profile_for(rs).create(
            KeyKind("public", int(key_type), int.from_bytes(n, "big").bit_length()),
            lambda: conftest.import_rsa_public_key_negotiated(rs, n=n, e=e, attrs=attrs),
            key=n + e,
            uses=attrs,
            ordinary=lambda: int.from_bytes(e, "big") == _USUAL_EXPONENT,
        )
    else:
        params, point = ec_params or b"", ec_point or b""
        made = profile_for(rs).create(
            KeyKind("public", int(key_type), params),
            lambda: conftest.import_ec_public_key_negotiated(
                rs, ec_params=params, ec_point=point, key_type=key_type, attrs=attrs
            ),
            key=point,
            uses=attrs,
            # Only for a P-256 or similar key is it known here that the point is a good one.
            ordinary=lambda: _ec_public_spki_or_none(params, point) is not None,
        )
    if not isinstance(made, Refusal):
        record_provisioning_event("public", "ran_via_create")
        return made
    _raise_if_only_limited(made)

    # Build external material while preserving the supplied bytes whenever local
    # conversion cannot establish a supported key.  The conversion helpers catch
    # only expected encoding/value/backend failures; programming errors propagate.
    if rsa_n is not None and rsa_e is not None:
        try:
            material = (
                _crypto_rsa.RSAPublicNumbers(
                    int.from_bytes(rsa_e, "big"), int.from_bytes(rsa_n, "big")
                )
                .public_key()
                .public_bytes(_Encoding.DER, _PublicFormat.SubjectPublicKeyInfo)
            )
        except (TypeError, ValueError, _UnsupportedAlgorithm):
            material = ec_point if ec_point is not None else b""
    elif key_type == CKK_EC and ec_params is not None and ec_point is not None:
        material = _ec_public_spki_or_none(ec_params, ec_point) or ec_point
    else:
        # Edwards/Montgomery and other raw/unsupported public-key material must
        # reach the operator command unchanged.
        material = ec_point if ec_point is not None else b""

    return _external_or_skip(
        rs,
        cfg,
        material=material,
        label=label,
        key_type=key_type,
        obj_class="public",
        skip_msg="no provisioning path for public key (external not configured/failed)",
        refusal=made,
    )


# ---------------------------------------------------------------------------
# provision_certificate — create → external → skip (no unwrap path)
# ---------------------------------------------------------------------------


@counted_bucket("session_provisioning")
def provision_certificate(
    rs: Any,
    cfg: Any,
    *,
    value: bytes,
    attrs: dict[Any, Any],
    label: str,
) -> int:
    """Provision a certificate object into the token by the best available means.

    Resolution order (create → external → skip):

    1. Call ``create_object`` with the canonical
       ``{CKA_CLASS: CKO_CERTIFICATE, CKA_CERTIFICATE_TYPE: CKC_X_509,
       CKA_VALUE: value, CKA_TOKEN: False, **attrs}`` template and return the handle.

    2. If the module refused it:
       - Pass ``value`` (the DER-encoded certificate) to the external tier.
       - On success record and return the handle.
       - No handle → ``record_provisioning_event("cert", "skipped_no_path")``
         + ``pytest.skip``, or the refusal if it is about this object only.

    Certificate objects have NO unwrap path.

    Args:
        rs:    Session record with ``.raw``, ``.sh``, and ``has_mechanism``.
        cfg:   Config carrying external-provision settings.
        value: DER-encoded X.509 certificate bytes.
        attrs: Additional attributes for the resulting object
               (e.g. ``CKA_LABEL``, ``CKA_SUBJECT``, ``CKA_TOKEN``).
        label: Human-readable label used in skip messages.

    Returns:
        Object handle (int) of the provisioned certificate.

    Raises:
        pytest.skip.Exception: When the module has no create path and external
            provisioning is not configured or fails.
    """
    from pkcs11_check.raw.recipes import create_object

    template: dict[Any, Any] = {
        CKA_CLASS: CKO_CERTIFICATE,
        CKA_CERTIFICATE_TYPE: CKC_X_509,
        CKA_VALUE: value,
        CKA_TOKEN: False,
        **attrs,
    }
    made = profile_for(rs).create(
        KeyKind("cert"),
        lambda: create_object(rs.raw, rs.sh, template),
        key=value,
        uses=attrs,
        ordinary=lambda: False,
    )
    if not isinstance(made, Refusal):
        record_provisioning_event("cert", "ran_via_create")
        return made

    return _external_or_skip(
        rs,
        cfg,
        material=value,
        label=label,
        key_type=0,
        obj_class="cert",
        skip_msg="no provisioning path for cert (external not configured/failed)",
        refusal=made,
    )


# ---------------------------------------------------------------------------
# provision_data — create → external → skip (no unwrap path)
# ---------------------------------------------------------------------------


@counted_bucket("session_provisioning")
def provision_data(
    rs: Any,
    cfg: Any,
    *,
    value: bytes,
    attrs: dict[Any, Any],
    label: str,
) -> int:
    """Provision a CKO_DATA object into the token by the best available means.

    Resolution order (create → external → skip):

    1. Call ``create_object`` with the canonical
       ``{CKA_CLASS: CKO_DATA, CKA_VALUE: value, CKA_TOKEN: False, **attrs}``
       template and return the handle.

    2. If the module refused it:
       - Pass ``value`` to the external tier.
       - On success record and return the handle.
       - No handle → ``record_provisioning_event("data", "skipped_no_path")``
         + ``pytest.skip``, or the refusal if it is about this object only.

    Data objects have NO unwrap path.

    Args:
        rs:    Session record with ``.raw``, ``.sh``, and ``has_mechanism``.
        cfg:   Config carrying external-provision settings.
        value: Raw data bytes.
        attrs: Additional attributes for the resulting object
               (e.g. ``CKA_LABEL``, ``CKA_TOKEN``, ``CKA_PRIVATE``).
        label: Human-readable label used in skip messages.

    Returns:
        Object handle (int) of the provisioned data object.

    Raises:
        pytest.skip.Exception: When the module has no create path and external
            provisioning is not configured or fails.
    """
    from pkcs11_check.raw.recipes import create_object

    template: dict[Any, Any] = {
        CKA_CLASS: CKO_DATA,
        CKA_VALUE: value,
        CKA_TOKEN: False,
        **attrs,
    }
    made = profile_for(rs).create(
        KeyKind("data"),
        lambda: create_object(rs.raw, rs.sh, template),
        key=value,
        uses=attrs,
        ordinary=lambda: False,
    )
    if not isinstance(made, Refusal):
        record_provisioning_event("data", "ran_via_create")
        return made

    return _external_or_skip(
        rs,
        cfg,
        material=value,
        label=label,
        key_type=0,
        obj_class="data",
        skip_msg="no provisioning path for data (external not configured/failed)",
        refusal=made,
    )
