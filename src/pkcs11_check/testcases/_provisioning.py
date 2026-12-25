"""Key-provisioning injection: get a setup object into the token by the best available means.

create -> (opt-in) unwrap -> skip. See docs/.../key-provisioning-injection-design.md.
"""

from __future__ import annotations

import shlex
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

import pytest
from asn1crypto.core import ObjectIdentifier as _Asn1OID  # type: ignore[import-untyped]
from cryptography.exceptions import UnsupportedAlgorithm as _UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec as _crypto_ec
from cryptography.hazmat.primitives.asymmetric import rsa as _crypto_rsa
from cryptography.hazmat.primitives.serialization import Encoding as _Encoding
from cryptography.hazmat.primitives.serialization import PublicFormat as _PublicFormat
from cryptography.x509 import ObjectIdentifier as _CryptoObjectIdentifier
from pydantic import SecretStr

from pkcs11_check.classification import classify, raise_for_record, record_as
from pkcs11_check.core.call_counters import counted_bucket
from pkcs11_check.raw import sw_wrap
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.der import decode_ec_point
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.pack_mechanisms import mech_oaep, mech_rsa_aes_key_wrap
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    gives_no_reason,
    is_standard_ckr,
    is_vendor_defined_ckr,
    refusal_name,
)
from pkcs11_check.raw.types_std import (
    CKA_CERTIFICATE_TYPE,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_EC_PARAMS,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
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
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_UNEXTRACTABLE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_UNWRAPPING_KEY_HANDLE_INVALID,
    CKR_USER_TYPE_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._error_tuples import lists_refusal
from pkcs11_check.testcases._unjudged_refusal import MissingCall, missing_call, skip_missing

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
class ProvisioningEvent:
    obj_class: str  # "secret" | "private" | "public" | "cert" | "data"
    method: str  # "ran_via_create" | "ran_via_unwrap" | "ran_via_external" | "skipped_no_path"
    # | "refused_import"


_provisioning_events: list[ProvisioningEvent] = []


def record_provisioning_event(obj_class: str, method: str) -> None:
    """Append a ProvisioningEvent; best-effort — never raises (observability never breaks tests)."""
    try:
        _provisioning_events.append(ProvisioningEvent(obj_class, method))
    except Exception:  # noqa: BLE001
        return  # observability must never break a test; swallow silently


def get_provisioning_events() -> list[ProvisioningEvent]:
    """Return a copy of the current event list."""
    return list(_provisioning_events)


def clear_provisioning_events() -> None:
    """Clear all accumulated provisioning events."""
    _provisioning_events.clear()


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
# ProvisioningProfile — per-class create-availability probe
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

_CREATE_PROHIBITED_RVS: frozenset[int] = frozenset(
    {
        CKR_TEMPLATE_INCONSISTENT,
        CKR_KEY_FUNCTION_NOT_PERMITTED,
        CKR_KEY_UNEXTRACTABLE,
        CKR_ATTRIBUTE_VALUE_INVALID,
        # Safety net: if even the storage-shape-negotiated template (which already drops the
        # benign policy attrs CKA_SENSITIVE/CKA_EXTRACTABLE) is still rejected read-only, the
        # module prohibits this create shape — route to unwrap/external/skip rather than
        # hard-failing. Some modules instead accept the dropped variant (so they never reach
        # here); this only catches modules that forbid the minimal shape outright.
        CKR_ATTRIBUTE_READ_ONLY,
        # A representative create probe runs as an already-authenticated CKU_USER.
        # CKR_USER_TYPE_INVALID means that role cannot create this object class; it is
        # not a storage-shape rejection and must not be added to import negotiation.
        CKR_USER_TYPE_INVALID,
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


@dataclass
class ProvisioningProfile:
    """Per-session profile: caches per-class create verdicts + mechanism availability.

    Keyed by ``rs.sh`` (session handle) in ``_PROFILE_CACHE``.
    ``rsa_pub_der_probe`` is populated by Task 6; None here in Phase 1.
    """

    rs: Any
    rsa_pub_der_probe: bytes | None = None
    _verdicts: dict[str, str] = field(default_factory=dict)
    _verdict_rvs: dict[str, int] = field(default_factory=dict)
    #: The refused creations for which the module said that it has no C_CreateObject.
    missing: dict[str, MissingCall] = field(default_factory=dict)

    def create_verdict_detail(self, obj_class: str) -> tuple[str, int | None]:
        """Return the create verdict and the probe CKR, when a probe was refused."""
        verdict = self.create_verdict(obj_class)
        return verdict, self._verdict_rvs.get(obj_class)

    def _refused(self, obj_class: str, exc: CkrAssertionError) -> None:
        """Remember how the module refused the probe of ``obj_class``."""
        self._verdict_rvs[obj_class] = int(exc.rv)
        if exc.missing is not None:
            self.missing[obj_class] = missing_call(exc.missing)

    def supports_unwrap_mech(self, mech: int) -> bool:
        """True iff the RS advertises ``mech`` with the unwrap operation flag."""
        from pkcs11_check.raw.metadata_std import MECHANISM_NAMES

        name = MECHANISM_NAMES.get(int(mech))
        return bool(name) and self.rs.has_mechanism_flag(name, int(CKF_UNWRAP))

    def create_verdict(self, obj_class: str) -> str:
        """Return a cached verdict ∈ {create_available, create_absent, create_prohibited}."""
        if obj_class in self._verdicts:
            return self._verdicts[obj_class]
        if obj_class == "secret":
            v = self._probe_secret()
        elif obj_class == "private":
            v = self._probe_private(obj_class)
        elif obj_class == "public":
            v = self._probe_public()
        elif obj_class == "cert":
            v = self._probe_cert()
        elif obj_class == "data":
            v = self._probe_data()
        else:
            v = self._probe_private(obj_class)
        self._verdicts[obj_class] = v
        return v

    def _probe_secret(self) -> str:
        """Probe AES-128 import; map outcome to a create verdict."""
        from pkcs11_check.raw.recipes import destroy_quietly, import_secret_key

        try:
            h = import_secret_key(
                self.rs.raw,
                self.rs.sh,
                CKK_AES,
                b"\x00" * 16,
                attrs={
                    CKA_TOKEN: False,
                    CKA_ENCRYPT: True,
                    CKA_DECRYPT: True,
                    CKA_SENSITIVE: False,
                    CKA_EXTRACTABLE: True,
                },
            )
        except CkrAssertionError as exc:
            self._refused("secret", exc)
            if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
                return "create_absent"
            if exc.rv in _CREATE_PROHIBITED_RVS:
                return "create_prohibited"
            raise
        destroy_quietly(self.rs.raw, self.rs.sh, h)
        return "create_available"

    def _probe_private(self, obj_class: str) -> str:  # noqa: ARG002
        """Probe EC P-256 private-key import; map outcome to a create verdict.

        Attempts to import a throwaway EC P-256 private key via C_CreateObject.
        Maps the outcome:
        - success → destroy the key and return ``"create_available"``
        - ``CKR_FUNCTION_NOT_SUPPORTED`` → ``"create_absent"``
        - rv in ``_CREATE_PROHIBITED_RVS`` → ``"create_prohibited"``
        - any other CKR → re-raise (real finding)

        The ``obj_class`` parameter is unused (only ``"private"`` reaches this
        method) but kept for API symmetry with the dispatch in ``create_verdict``.

        The probe imports the throwaway key through the SAME storage-shape negotiation the
        real KAT import uses (``_storage_variants`` + ``negotiate_request``), so its verdict
        matches what ``import_ec_private_key_negotiated`` can actually achieve. A module that
        rejects the canonical policy attrs on create (e.g. returning
        CKR_ATTRIBUTE_READ_ONLY for CKA_EXTRACTABLE=true / CKA_SENSITIVE=false) but accepts
        the dropped-policy variant probes as ``create_available`` — the throwaway object's
        policy shape is irrelevant (it is destroyed immediately). The probe and the KAT EC
        key share an ``_import_shape_key``, so this also warms ``_IMPORT_SHAPE_WINNERS``.
        ``negotiate_request`` re-raises the final CKR on exhaustion (it does NOT skip), so the
        verdict classification below stays intact for no-create / prohibited modules.
        """
        from pkcs11_check.raw.recipes import create_object, destroy_quietly
        from pkcs11_check.testcases._negotiation import negotiate_request
        from pkcs11_check.testcases.conftest import (
            IMPORT_STORAGE_SHAPE_REJECTS,
            _storage_variants,
        )

        # P-256 named-curve OID DER: 1.2.840.10045.3.1.7
        ec_p256_params = bytes.fromhex("06082a8648ce3d030107")
        # A valid P-256 private scalar (32 bytes, small but in-range)
        ec_p256_scalar = b"\x01" * 32
        base: dict[int, Any] = {
            CKA_CLASS: CKO_PRIVATE_KEY,
            CKA_KEY_TYPE: int(CKK_EC),
            CKA_TOKEN: False,
            CKA_SENSITIVE: False,
            CKA_EXTRACTABLE: True,
            CKA_EC_PARAMS: ec_p256_params,
            CKA_VALUE: ec_p256_scalar,
        }

        def attempt(delta: Mapping[int, Any]) -> int:
            return create_object(self.rs.raw, self.rs.sh, dict(delta))

        try:
            h, _idx = negotiate_request(
                attempt,
                _storage_variants(base),
                label="private create probe",
                shape_rejects=IMPORT_STORAGE_SHAPE_REJECTS,
            )
        except CkrAssertionError as exc:
            self._refused(obj_class, exc)
            if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
                return "create_absent"
            if exc.rv in _CREATE_PROHIBITED_RVS:
                return "create_prohibited"
            raise
        destroy_quietly(self.rs.raw, self.rs.sh, h)
        return "create_available"

    def _probe_public(self) -> str:
        """Probe EC P-256 public-key import; map outcome to a create verdict.

        Generates a throwaway P-256 key pair in software and imports only the
        public key via ``import_ec_public_key`` (C_CreateObject).  Maps the
        outcome:
        - success → destroy the key and return ``"create_available"``
        - ``CKR_FUNCTION_NOT_SUPPORTED`` → ``"create_absent"``
        - rv in ``_CREATE_PROHIBITED_RVS`` → ``"create_prohibited"``
        - any other CKR → re-raise (real finding)
        """
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        from pkcs11_check.raw.recipes import destroy_quietly, import_ec_public_key

        pub = ec.generate_private_key(ec.SECP256R1()).public_key()
        raw_point = pub.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        # DER OCTET STRING wrapper: tag 0x04, length, value
        ec_point = bytes([0x04, len(raw_point)]) + raw_point
        ec_params = bytes.fromhex("06082a8648ce3d030107")  # P-256 named-curve OID

        try:
            h = import_ec_public_key(
                self.rs.raw,
                self.rs.sh,
                ec_params=ec_params,
                ec_point=ec_point,
            )
        except CkrAssertionError as exc:
            self._refused("public", exc)
            if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
                return "create_absent"
            if exc.rv in _CREATE_PROHIBITED_RVS:
                return "create_prohibited"
            raise
        destroy_quietly(self.rs.raw, self.rs.sh, h)
        return "create_available"

    def _probe_cert(self) -> str:
        """Probe X.509 certificate import; map outcome to a create verdict.

        Builds a minimal self-signed DER certificate in software and creates
        it as a ``CKO_CERTIFICATE`` via ``create_object`` (C_CreateObject).
        Maps the outcome:
        - success → destroy the object and return ``"create_available"``
        - ``CKR_FUNCTION_NOT_SUPPORTED`` → ``"create_absent"``
        - rv in ``_CREATE_PROHIBITED_RVS`` → ``"create_prohibited"``
        - any other CKR → re-raise (real finding)
        """
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        from pkcs11_check.raw.recipes import create_object, destroy_quietly

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "prov-probe")])
        nb = datetime.datetime(2020, 1, 1)
        na = datetime.datetime(2030, 1, 1)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(nb)
            .not_valid_after(na)
            .sign(key, hashes.SHA256())
        )
        der = cert.public_bytes(serialization.Encoding.DER)
        subject_der = name.public_bytes()

        try:
            h = create_object(
                self.rs.raw,
                self.rs.sh,
                {
                    CKA_CLASS: CKO_CERTIFICATE,
                    CKA_CERTIFICATE_TYPE: CKC_X_509,
                    CKA_VALUE: der,
                    CKA_SUBJECT: subject_der,
                    CKA_ID: b"\x01",
                    CKA_TOKEN: False,
                },
            )
        except CkrAssertionError as exc:
            self._refused("cert", exc)
            if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
                return "create_absent"
            if exc.rv in _CREATE_PROHIBITED_RVS:
                return "create_prohibited"
            raise
        destroy_quietly(self.rs.raw, self.rs.sh, h)
        return "create_available"

    def _probe_data(self) -> str:
        """Probe CKO_DATA object creation; map outcome to a create verdict.

        Creates a minimal ``CKO_DATA`` object via ``create_object``
        (C_CreateObject).  Maps the outcome:
        - success → destroy the object and return ``"create_available"``
        - ``CKR_FUNCTION_NOT_SUPPORTED`` → ``"create_absent"``
        - rv in ``_CREATE_PROHIBITED_RVS`` → ``"create_prohibited"``
        - any other CKR → re-raise (real finding)
        """
        from pkcs11_check.raw.recipes import create_object, destroy_quietly

        try:
            h = create_object(
                self.rs.raw,
                self.rs.sh,
                {
                    CKA_CLASS: CKO_DATA,
                    CKA_LABEL: b"prov-probe",
                    CKA_VALUE: b"\x00",
                    CKA_TOKEN: False,
                },
            )
        except CkrAssertionError as exc:
            self._refused("data", exc)
            if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
                return "create_absent"
            if exc.rv in _CREATE_PROHIBITED_RVS:
                return "create_prohibited"
            raise
        destroy_quietly(self.rs.raw, self.rs.sh, h)
        return "create_available"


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


def skip_unless_can_create(rs: Any, obj_class: str) -> None:
    """Skip cleanly when the module cannot create *obj_class* objects via C_CreateObject.

    Uses the valid-material per-class create probe (more robust than an empty-template
    probe).  ``create_available`` returns (the caller creates normally and any failure
    surfaces as a real finding); ``create_absent``/``create_prohibited`` skip.
    """
    profile = profile_for(rs)
    verdict = profile.create_verdict(obj_class)
    if verdict in ("create_absent", "create_prohibited"):
        record_provisioning_event(obj_class, "skipped_no_path")
        reason = f"Module does not support C_CreateObject for {obj_class} objects ({verdict})"
        if verdict == "create_absent" and obj_class in profile.missing:
            skip_missing(reason, profile.missing[obj_class])
        pytest.skip(reason)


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
        note(f"configured wrap key unusable: {reason}", ComplianceLevel.STANDARD)

    cfg_handle = getattr(cfg, "wrap_key_handle", None)
    label = getattr(cfg, "wrap_key_label", None)

    if cfg_handle is not None:
        handle = cfg_handle
    elif label is not None:
        matches = find_objects(
            rs.raw, rs.sh, template_from_dict({CKA_LABEL: label, CKA_TOKEN: True})
        )
        if len(matches) != 1:
            hint = ""
            if not matches and getattr(cfg, "pin", None) is None:
                hint = "; session not logged in (no PIN), a private wrap key is not visible"
            _fail(f"wrap_key_label matched {len(matches)} token objects; expected exactly 1{hint}")
            return None
        handle = matches[0]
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
    for strategy in DEFAULT_STRATEGIES:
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


def _kek_bytes_or_none(value: SecretStr | str | None) -> bytes | None:
    """Decode configured-KEK hex (SecretStr from real configs, str from doubles)."""
    if value is None:
        return None
    hexstr = value.get_secret_value() if isinstance(value, SecretStr) else value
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

    for strategy in DEFAULT_STRATEGIES:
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
) -> int:
    """Provision a secret key into the token by the best available means.

    Resolution order (per design §3.2):

    1. If ``cfg.key_inject != "force-unwrap"``, probe create availability.
       When the module supports C_CreateObject for secrets, call
       ``import_secret_key`` directly and return the handle.

    2. If create is unavailable/prohibited OR ``cfg.key_inject == "force-unwrap"``:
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
    # Fast path: create_available (unless caller forces the unwrap path)
    # ------------------------------------------------------------------
    if mode != "force-unwrap":
        verdict = profile_for(rs).create_verdict("secret")
        if verdict == "create_available":
            record_provisioning_event("secret", "ran_via_create")
            return import_secret_key(rs.raw, rs.sh, key_type, value, attrs)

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
            skip_msg=f"{label}: Module does not implement C_CreateObject",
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
            skip_msg=f"{label}: no wrapping path",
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
            skip_msg=f"{label}: no wrapping path: resolved strategy not found",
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
            skip_msg=f"{label}: no wrapping path: no usable wrap mechanism for this target size",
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
            skip_msg=f"{label}: no wrapping path: resolved strategy has no unwrap handle",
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
                actual = attr_or_record(
                    read_back,
                    CKA_VALUE,
                    label=f"{label}: equality oracle unavailable",
                    reason="not_operational",
                    inherit_mechanism=False,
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

    1. For ordinary two-prime keys, if ``cfg.key_inject != "force-unwrap"``, probe create
       availability.
       When the module supports C_CreateObject for private keys, call
       ``import_rsa_private_key_negotiated`` directly and return the handle.

       A supplied ``pkcs8`` value is used only when ``n != p*q``. That is the
       multi-prime case, where the CRT arguments are incomplete and direct
       reconstruction is unsafe.

    2. If create is unavailable/prohibited OR ``cfg.key_inject == "force-unwrap"``:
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

    mode: str = getattr(cfg, "key_inject", "off")
    multiprime_pkcs8 = pkcs8 is not None and int.from_bytes(n, "big") != (
        int.from_bytes(p, "big") * int.from_bytes(q, "big")
    )

    # ------------------------------------------------------------------
    # Fast path: create_available for ordinary two-prime keys (unless caller forces
    # the unwrap path). Multi-prime keys must retain all primes from exact PKCS#8.
    # ------------------------------------------------------------------
    if mode != "force-unwrap" and not multiprime_pkcs8:
        verdict = profile_for(rs).create_verdict("private")
        if verdict == "create_available":
            from pkcs11_check.testcases.conftest import import_rsa_private_key_negotiated

            record_provisioning_event("private", "ran_via_create")
            return import_rsa_private_key_negotiated(
                rs, n=n, e=e, d=d, p=p, q=q, dmp1=dmp1, dmq1=dmq1, iqmp=iqmp, attrs=attrs
            )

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
        # Multi-prime keys never probed create (the CRT template cannot express
        # 3+ primes), so the skip must name the material limit, not a missing
        # C_CreateObject (issue #27).
        if multiprime_pkcs8:
            skip_msg = (
                f"{label}: multi-prime RSA key requires PKCS#8-preserving injection "
                f"(key_inject=off); C_CreateObject templates cannot express 3+ primes"
            )
        else:
            skip_msg = f"{label}: Module does not implement C_CreateObject"
        return _external_or_skip(
            rs,
            cfg,
            material=pkcs8_material,
            label=label,
            key_type=CKK_RSA,
            obj_class="private",
            skip_msg=skip_msg,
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
            skip_msg=f"{label}: no wrapping path",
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
            skip_msg=f"{label}: no wrapping path: resolved strategy not found",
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
            skip_msg=f"{label}: no wrapping path: no usable wrap mechanism for this target size",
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
            skip_msg=f"{label}: no wrapping path: resolved strategy has no unwrap handle",
        )

    blob = strategy.wrap(ctx, pkcs8_material)
    unwrap_template: dict[Any, Any] = {CKA_CLASS: CKO_PRIVATE_KEY, CKA_KEY_TYPE: CKK_RSA}
    unwrap_template.update(attrs)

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

    1. If ``cfg.key_inject != "force-unwrap"``, probe create availability.
       When the module supports C_CreateObject for private keys, call
       ``import_ec_private_key_negotiated`` directly and return the handle.

    2. If create is unavailable/prohibited OR ``cfg.key_inject == "force-unwrap"``:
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
    # Fast path: create_available (unless caller forces the unwrap path)
    # ------------------------------------------------------------------
    if mode != "force-unwrap":
        verdict = profile_for(rs).create_verdict("private")
        if verdict == "create_available":
            from pkcs11_check.testcases.conftest import import_ec_private_key_negotiated

            record_provisioning_event("private", "ran_via_create")
            return import_ec_private_key_negotiated(
                rs, ec_params=ec_params, value=value, key_type=key_type, attrs=attrs
            )

    # ------------------------------------------------------------------
    # Unwrap path (or forced)
    # ------------------------------------------------------------------
    # Compute PKCS#8 DER once so it is available for all external-tier fallbacks below.
    # If encoding fails, external cannot receive material for this key type → skip early.
    try:
        from pkcs11_check.raw.key_encoding import ec_pkcs8_from_private

        pkcs8: bytes = ec_pkcs8_from_private(scalar=value, ec_params=ec_params, key_type=key_type)
    except ValueError:
        record_provisioning_event("private", "skipped_no_path")
        pytest.skip(f"{label}: no PKCS#8 encoding for this key type")

    if mode == "off":
        return _external_or_skip(
            rs,
            cfg,
            material=pkcs8,
            label=label,
            key_type=key_type,
            obj_class="private",
            skip_msg=f"{label}: Module does not implement C_CreateObject",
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
            skip_msg=f"{label}: no wrapping path",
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
            skip_msg=f"{label}: no wrapping path: resolved strategy not found",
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
            skip_msg=f"{label}: no wrapping path: no usable wrap mechanism for this target size",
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
            skip_msg=f"{label}: no wrapping path: resolved strategy has no unwrap handle",
        )

    blob = strategy.wrap(ctx, pkcs8)
    unwrap_template: dict[Any, Any] = {CKA_CLASS: CKO_PRIVATE_KEY, CKA_KEY_TYPE: key_type}
    unwrap_template.update({k: v for k, v in attrs.items() if k not in _EC_UNWRAP_STRIP})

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
# external_provision — operator-command provisioning tier (Task 2)
# ---------------------------------------------------------------------------

#: Maximum seconds to wait for the operator-supplied provisioning command.
_EXTERNAL_CMD_TIMEOUT: int = 120


def external_provision(
    rs: Any,
    cfg: Any,
    *,
    material: bytes,
    label: str,
    key_type: int,
    obj_class: str,
) -> int | None:
    """Provision an object via the operator's external command. Returns a handle, or None.

    INERT (returns None immediately) unless BOTH cfg.allow_external_provision is True
    AND cfg.external_provision_cmd is a non-empty template. Writes ``material`` to a
    0600 temp file; substitutes {keyfile}/{label}/{key_type}/{key_class} into the
    command; runs it with a timeout; resolves the loaded object by CKA_LABEL via
    C_FindObjects. On success records a provisioning event + compliance.note and
    returns the handle. Command-side failure (timeout / non-zero exit) or no matching
    object returns None; provider lookup and harness errors propagate.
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

    # Create the temp file. If mkstemp itself fails, no file exists — nothing to clean up.
    try:
        fd, path = tempfile.mkstemp()
    except Exception:  # noqa: BLE001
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
        except Exception:  # noqa: BLE001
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
                label=label,
                key_type=str(key_type),
                key_class=obj_class,
            )
            args = _split_provision_cmd(cmd_str)
        except Exception:  # noqa: BLE001
            return None

        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                timeout=_EXTERNAL_CMD_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            return None
        except Exception:  # noqa: BLE001
            return None

        if proc.returncode != 0:
            return None

        # Resolve the loaded object by CKA_LABEL.
        from pkcs11_check.raw.pack import template_from_dict
        from pkcs11_check.raw.recipes import find_objects
        from pkcs11_check.raw.same_object import read_or_none

        lbl_bytes: bytes = label.encode() if isinstance(label, str) else label
        tmpl = template_from_dict({CKA_LABEL: lbl_bytes})
        # A test may destroy this object, so a search that ignores its template is not enough.
        handles = [
            found
            for found in find_objects(rs.raw, rs.sh, tmpl)
            if read_or_none(rs.raw, rs.sh, found, CKA_LABEL) == lbl_bytes
        ]

        if not handles:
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


def _external_or_skip(
    rs: Any,
    cfg: Any,
    *,
    material: bytes,
    label: str,
    key_type: int,
    obj_class: str,
    skip_msg: str,
) -> int:
    """Try external provisioning; on success return the handle, else pytest.skip(skip_msg)."""
    handle = external_provision(
        rs, cfg, material=material, label=label, key_type=key_type, obj_class=obj_class
    )
    if handle is not None:
        return handle
    record_provisioning_event(obj_class, "skipped_no_path")

    # A cached create probe makes the dependent skip explainable.  Do not probe here:
    # force-unwrap intentionally bypasses create, and this helper is also used after
    # independent unwrap-path failures.  A policy refusal is not API absence, so keep
    # its CKR and create classification visible in the dependent test's skip reason.
    profile = _PROFILE_CACHE.get(rs.sh)
    if getattr(cfg, "key_inject", "off") != "force-unwrap" and profile is not None:
        if obj_class in profile._verdicts:
            verdict, rv = profile.create_verdict_detail(obj_class)
            if verdict != "create_available":
                probe_rv = ckr_name(rv) if rv is not None else "CKR_UNKNOWN"
                if verdict == "create_prohibited":
                    skip_msg = skip_msg.replace(
                        "Module does not implement C_CreateObject",
                        "Module prohibits plaintext key import via C_CreateObject",
                    ).replace("no C_CreateObject", "C_CreateObject prohibited")
                skip_msg = f"{skip_msg} [C_CreateObject: {probe_rv}; {verdict}]"
                if verdict == "create_absent" and obj_class in profile.missing:
                    skip_missing(skip_msg, profile.missing[obj_class])
    pytest.skip(skip_msg)


# ---------------------------------------------------------------------------
# provision_public_key — create → external → skip (no unwrap path)
# ---------------------------------------------------------------------------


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

    1. Probe create availability.  When the module supports C_CreateObject for public
       keys, call the negotiated public importer and return the handle.

    2. Else (create_absent / create_prohibited):
       - Build a SPKI DER blob from the supplied key material for the external tier.
         RSA: ``rsa_n`` / ``rsa_e`` → ``RSAPublicNumbers(...).public_key()``.
         EC:  ``ec_params`` / ``ec_point`` → decoded public key via *cryptography*.
         On any encoding failure the best-effort fallback is ``ec_point or b""``.
       - Attempt ``external_provision``; if it returns a handle, record and return it.
       - No handle → ``record_provisioning_event("public", "skipped_no_path")``
         + ``pytest.skip``.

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
    verdict = profile_for(rs).create_verdict("public")
    if verdict == "create_available":
        record_provisioning_event("public", "ran_via_create")
        if rsa_n is not None and rsa_e is not None:
            from pkcs11_check.testcases.conftest import import_rsa_public_key_negotiated

            return import_rsa_public_key_negotiated(rs, n=rsa_n, e=rsa_e, attrs=attrs)
        # EC (or other) path
        from pkcs11_check.testcases.conftest import import_ec_public_key_negotiated

        return import_ec_public_key_negotiated(
            rs, ec_params=ec_params or b"", ec_point=ec_point or b"", key_type=key_type, attrs=attrs
        )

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
        skip_msg=(
            f"{label}: no provisioning path for public key"
            " (no C_CreateObject; external not configured/failed)"
        ),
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

    1. Probe create availability.  When the module supports C_CreateObject for
       certificate objects, call ``create_object`` with the canonical
       ``{CKA_CLASS: CKO_CERTIFICATE, CKA_CERTIFICATE_TYPE: CKC_X_509,
       CKA_VALUE: value, CKA_TOKEN: False, **attrs}`` template and return the handle.

    2. Else (create_absent / create_prohibited):
       - Pass ``value`` (the DER-encoded certificate) to the external tier.
       - On success record and return the handle.
       - No handle → ``record_provisioning_event("cert", "skipped_no_path")``
         + ``pytest.skip``.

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

    verdict = profile_for(rs).create_verdict("cert")
    if verdict == "create_available":
        record_provisioning_event("cert", "ran_via_create")
        return create_object(
            rs.raw,
            rs.sh,
            {
                CKA_CLASS: CKO_CERTIFICATE,
                CKA_CERTIFICATE_TYPE: CKC_X_509,
                CKA_VALUE: value,
                CKA_TOKEN: False,
                **attrs,
            },
        )

    return _external_or_skip(
        rs,
        cfg,
        material=value,
        label=label,
        key_type=0,
        obj_class="cert",
        skip_msg=(
            f"{label}: no provisioning path for cert"
            " (no C_CreateObject; external not configured/failed)"
        ),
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

    1. Probe create availability.  When the module supports C_CreateObject for
       data objects, call ``create_object`` with the canonical
       ``{CKA_CLASS: CKO_DATA, CKA_VALUE: value, CKA_TOKEN: False, **attrs}``
       template and return the handle.

    2. Else (create_absent / create_prohibited):
       - Pass ``value`` to the external tier.
       - On success record and return the handle.
       - No handle → ``record_provisioning_event("data", "skipped_no_path")``
         + ``pytest.skip``.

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

    verdict = profile_for(rs).create_verdict("data")
    if verdict == "create_available":
        record_provisioning_event("data", "ran_via_create")
        return create_object(
            rs.raw,
            rs.sh,
            {
                CKA_CLASS: CKO_DATA,
                CKA_VALUE: value,
                CKA_TOKEN: False,
                **attrs,
            },
        )

    return _external_or_skip(
        rs,
        cfg,
        material=value,
        label=label,
        key_type=0,
        obj_class="data",
        skip_msg=(
            f"{label}: no provisioning path for data"
            " (no C_CreateObject; external not configured/failed)"
        ),
    )
