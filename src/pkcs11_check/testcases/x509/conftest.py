"""Shared fixtures and utilities for X.509 certificate tests."""

from __future__ import annotations

import base64
import functools
import hashlib
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, TypedDict

import pytest
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from pkcs11_check.classification import classify, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.recipes import (
    create_object,
    destroy_quietly,
    read_attributes,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ObjectCall,
    is_standard_ckr,
    is_vendor_defined_ckr,
    refusal_name,
)
from pkcs11_check.raw.types_std import (
    CKA_CERTIFICATE_CATEGORY,
    CKA_CERTIFICATE_TYPE,
    CKA_CLASS,
    CKA_END_DATE,
    CKA_ID,
    CKA_ISSUER,
    CKA_LABEL,
    CKA_PUBLIC_KEY_INFO,
    CKA_SERIAL_NUMBER,
    CKA_START_DATE,
    CKA_SUBJECT,
    CKA_TOKEN,
    CKA_TRUSTED,
    CKA_VALUE,
    CKC_X_509,
    CKO_CERTIFICATE,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_REMOVED,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_HANDLE_INVALID,
    CKR_OK,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_TOKEN_NOT_PRESENT,
    CKR_USER_TYPE_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._import_negotiation import refusal_codes
from pkcs11_check.testcases._unjudged_refusal import MissingCall, missing_call, skip_missing
from pkcs11_check.testcases.data import X509_LIMBO_DIR, load_json_cached

_LIMBO_FILE = X509_LIMBO_DIR / "limbo.json"

# Clean cert-storage refusal codes: the module is declaring it won't store this shape.
# Anything else (or a crash) is NOT a clean refusal -> propagate as a real finding.
# CKR_KEY_HANDLE_INVALID is the broadest entry: it is non-spec for a no-input-handle
# C_CreateObject, but some modules use it to mean "I don't store cert objects".
# It is still a *clean* refusal (recorded once per template as xfail by test_cert_storage,
# which flags it as non-spec); the gate skips only when EVERY template refuses, so a single
# odd code never triggers a false-skip.
_CERT_STORAGE_REFUSAL_CKRS: tuple[int, ...] = (
    int(CKR_KEY_HANDLE_INVALID),
    int(CKR_TEMPLATE_INCOMPLETE),
    int(CKR_TEMPLATE_INCONSISTENT),
    int(CKR_ATTRIBUTE_VALUE_INVALID),
    int(CKR_ATTRIBUTE_TYPE_INVALID),
    int(CKR_FUNCTION_NOT_SUPPORTED),
    int(CKR_ARGUMENTS_BAD),
    int(CKR_USER_TYPE_INVALID),
)

# Non-clean-refusal codes a KMS-style module returns when it stores no certificate
# objects at all. These are NOT added to the refusal set above (a refusal -> silent
# skip would risk hiding a real cert-storage bug); instead the gate records them as a
# not_operational xfail (a recorded deviation), so the behavior stays visible but does
# not surface as a raw failure (reserved-reason backlog).
_CERT_STORAGE_NOT_OPERATIONAL_CKRS: tuple[int, ...] = (int(CKR_GENERAL_ERROR),)

# slot_id -> can store a cert object. Process-global per slot (cert-storage capability is
# stable for a slot across a run), mirroring the _IMPORT_SHAPE_WINNERS cache convention.
_CERT_STORAGE_SUPPORTED: dict[int, bool] = {}
# slot_id -> the vendor-defined code with which the module refused every certificate.
_CERT_STORAGE_VENDOR_CODE: dict[int, int] = {}
# slot_id -> the module said for a certificate that it has no C_CreateObject.
_CERT_STORAGE_MISSING: dict[int, list[MissingCall]] = {}
# slot_id -> does the module take the subject from CKA_VALUE itself.
_PARSES_SUBJECT: dict[int, bool] = {}

# Refusals of an object that name its template, its value or its size, or give no reason.
_NOT_STORED_RVS: tuple[int, ...] = refusal_codes(
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_TEMPLATE_INCONSISTENT,
)
# These are no refusal of a certificate: the module has an error, or the session is gone.
_NO_REFUSAL_RVS: tuple[int, ...] = (
    int(CKR_CRYPTOKI_NOT_INITIALIZED),
    int(CKR_DEVICE_ERROR),
    int(CKR_DEVICE_REMOVED),
    int(CKR_GENERAL_ERROR),
    int(CKR_SESSION_CLOSED),
    int(CKR_SESSION_HANDLE_INVALID),
    int(CKR_TOKEN_NOT_PRESENT),
)

# C_GetAttributeValue may report these cleanly when a derived attribute is not
# available.  Any other CK_RV is an unexpected provider/harness failure.
_ATTRIBUTE_UNAVAILABLE_RVS: frozenset[int] = frozenset(
    {int(CKR_ATTRIBUTE_SENSITIVE), int(CKR_ATTRIBUTE_TYPE_INVALID)}
)


def classify_positive_ckr(exc: CkrAssertionError, *, label: str, summary: str) -> None:
    """Expose a positive-operation refusal without trusting undefined CK_RVs."""
    if not (is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv)):
        classify(
            "self_contradiction",
            kind="metadata",
            label=label,
            actual=exc.rv,
            summary=f"{summary}: undefined CK_RV {exc.rv:#x}",
        )
    code = f" ({exc.rv:#x})" if is_standard_ckr(exc.rv) else ""  # a vendor code is named by it
    xfail_as(
        "not_operational",
        kind="metadata",
        label=label,
        actual=exc.rv,
        summary=f"{summary}: the answer was {refusal_name(exc.rv)}{code}",
    )


@functools.cache
def _canonical_self_signed_cert_der() -> bytes:
    """A minimal self-signed RSA certificate, generated once, for capability probing
    (mirrors the ca_cert_der fixture pattern in test_core_ops.py)."""
    import datetime as _dt

    from cryptography import x509 as cx509
    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives import serialization as _ser
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
    from cryptography.x509.oid import NameOID as _NameOID

    key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = cx509.Name([cx509.NameAttribute(_NameOID.COMMON_NAME, "p11chk-cert-probe")])
    cert = (
        cx509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(cx509.random_serial_number())
        .not_valid_before(_dt.datetime(2020, 1, 1))
        .not_valid_after(_dt.datetime(2040, 1, 1))
        .sign(key, _hashes.SHA256())
    )
    return cert.public_bytes(_ser.Encoding.DER)


@functools.cache
def _san_only_cert_der() -> bytes:
    """A subject-less X.509 cert (RFC 5280 4.1.2.6): EMPTY subject DN, NON-empty issuer,
    and a critical subjectAltName. Only the subject is empty -- the non-empty issuer
    isolates the subject-less variable. Signed by its own key (not a valid PKI chain;
    irrelevant to a storage test)."""
    import datetime as _dt

    from cryptography import x509 as cx509
    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives import serialization as _ser
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
    from cryptography.x509.oid import NameOID as _NameOID

    key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = cx509.Name([cx509.NameAttribute(_NameOID.COMMON_NAME, "p11chk-test-issuer")])
    cert = (
        cx509.CertificateBuilder()
        .subject_name(cx509.Name([]))  # empty subject DN; identity is in the SAN
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(cx509.random_serial_number())
        .not_valid_before(_dt.datetime(2020, 1, 1))
        .not_valid_after(_dt.datetime(2040, 1, 1))
        .add_extension(
            cx509.SubjectAlternativeName([cx509.RFC822Name("p11chk@example.com")]),
            critical=True,
        )
        .sign(key, _hashes.SHA256())
    )
    return cert.public_bytes(_ser.Encoding.DER)


def _minimal_cert_template(der: bytes) -> dict[int, Any]:
    """A spec-INCOMPLETE cert template that OMITS the mandatory CKA_SUBJECT (CKA_VALUE only).
    Per the OASIS PKCS#11 certificate-objects spec, CKA_SUBJECT footnote ^1^ MUST be
    specified at creation, so a conformant module rejects this with
    CKR_TEMPLATE_INCOMPLETE. Used by the negative conformance test and as the probe's
    last-resort fallback."""
    return {CKA_CLASS: CKO_CERTIFICATE, CKA_CERTIFICATE_TYPE: CKC_X_509, CKA_VALUE: der}


def cert_storage_templates(der: bytes) -> list[tuple[str, dict[int, Any]]]:
    """The spec-complete (CKA_SUBJECT present) cert templates -- single source of truth
    shared by the capability probe and the characterization suite. The spec-incomplete
    omit-CKA_SUBJECT template is NOT here; it is a negative case (_minimal_cert_template)."""
    full = _build_cert_template(der)  # adds SUBJECT/ISSUER/SERIAL (+ v3.0 PUBLIC_KEY_INFO)
    san_only = _build_cert_template(_san_only_cert_der())  # CKA_SUBJECT present = empty Name
    return [
        ("full", full),
        ("full+label", {**full, CKA_LABEL: b"p11chk-cert"}),
        ("full+id", {**full, CKA_ID: b"\x01\x02\x03\x04"}),
        ("full+session", {**full, CKA_TOKEN: False}),
        ("full+token", {**full, CKA_TOKEN: True}),
        ("full+trusted_false", {**full, CKA_TRUSTED: False}),
        ("full+category", {**full, CKA_CERTIFICATE_CATEGORY: 0}),
        ("san_only_empty_subject", san_only),
    ]


def attempt_store_cert(
    rs: Any, template: dict[int, Any], missing: list[ObjectCall] | None = None
) -> tuple[int | None, int | None]:
    """Try to store one cert object. Returns ``(handle, None)`` on success (caller
    destroys), or ``(None, rv)`` on a CLEAN cert-storage refusal. A non-refusal CKR or
    a crash propagates (real finding, never swallowed). Shared by probe and suite.
    ``missing`` gets the call if the module says that it has no function for it."""
    from pkcs11_check.raw.recipes import create_object as _create_object
    from pkcs11_check.raw.rv import CkrAssertionError as _CkrAssertionError

    try:
        return _create_object(rs.raw, rs.sh, template), None
    except _CkrAssertionError as exc:
        # A vendor-defined code is a refusal too: nothing says it means a fault.
        if exc.rv not in _CERT_STORAGE_REFUSAL_CKRS and not is_vendor_defined_ckr(exc.rv):
            raise
        if missing is not None and exc.missing is not None:
            missing.append(exc.missing)
        return None, exc.rv


def cert_storage_supported(rs: Any) -> bool:
    """Cached behavioral probe: can the module store ANY certificate object? Tries every
    cert_storage_templates() shape, then the spec-incomplete omit-CKA_SUBJECT minimal
    template as a last-resort fallback (a module that only accepts the minimal template
    is still detected as supported). True on first
    success, False ONLY if all are cleanly refused (exhaustive). Non-refusal CKR propagates.
    A vendor-defined code among the refusals is kept for the gate: nobody can say what it
    means, so it must not turn into a silent skip."""
    cached = _CERT_STORAGE_SUPPORTED.get(rs.slot_id)
    if cached is not None:
        return cached

    from pkcs11_check.raw.recipes import destroy_quietly as _destroy_quietly

    der = _canonical_self_signed_cert_der()
    candidates = [tmpl for _n, tmpl in cert_storage_templates(der)]
    candidates.append(_minimal_cert_template(der))  # last-resort fallback
    supported = False
    _CERT_STORAGE_VENDOR_CODE.pop(rs.slot_id, None)
    missing: list[ObjectCall] = []
    for tmpl in candidates:
        handle, rv = attempt_store_cert(rs, tmpl, missing)
        if handle is not None:
            _destroy_quietly(rs.raw, rs.sh, handle)
            supported = True
            break
        if rv is not None and is_vendor_defined_ckr(rv):
            _CERT_STORAGE_VENDOR_CODE[rs.slot_id] = rv
    _CERT_STORAGE_SUPPORTED[rs.slot_id] = supported
    _CERT_STORAGE_MISSING[rs.slot_id] = [
        missing_call(each) for each in dict.fromkeys(missing if not supported else [])
    ]
    return supported


def skip_unless_cert_storage(rs: Any) -> None:
    """Skip when the module cannot store certificate objects at all (probe-established).

    If the probe fails with a non-clean-refusal CKR (a KMS that returns the generic
    CKR_GENERAL_ERROR for every cert object), record a not_operational xfail rather than
    raising raw at the gate: the module presents as a token but cert-object storage is
    not operational. A non-CKR error still propagates (real / harness bug).
    """
    import pytest as _pytest

    from pkcs11_check.raw.rv import CkrAssertionError as _CkrAssertionError
    from pkcs11_check.testcases.conftest import xfail_if_known_ckr as _xfail_if_known_ckr

    try:
        supported = cert_storage_supported(rs)
    except _CkrAssertionError as exc:
        _xfail_if_known_ckr(
            exc,
            _CERT_STORAGE_NOT_OPERATIONAL_CKRS,
            "cert-object storage not operational (probe)",
        )
        raise
    vendor_code = _CERT_STORAGE_VENDOR_CODE.get(rs.slot_id)
    if not supported and vendor_code is not None:
        xfail_as(
            "not_operational",
            kind="metadata",
            label="cert-object storage (probe)",
            operation="C_CreateObject",
            inherit_mechanism=False,
            actual=vendor_code,
            summary=f"the module refuses every certificate object, with {vendor_code:#x}",
        )
    if not supported:
        reason = "module cannot store CKO_CERTIFICATE objects (cert-storage probe)"
        if missing := _CERT_STORAGE_MISSING.get(rs.slot_id):
            skip_missing(reason, *missing)
        _pytest.skip(reason)


def pem_to_der(pem: str | dict[str, Any] | None) -> bytes | None:
    """Convert PEM string (or Limbo cert/key dict) to DER bytes."""
    if pem is None:
        return None
    if isinstance(pem, dict):
        # Limbo certificates have 'cert' key, keys have 'key' key
        pem = pem.get("cert") or pem.get("key") or ""

    if not isinstance(pem, str) or not pem:
        return None

    try:
        lines = pem.strip().split("\n")
        # Handle cases where PEM is already just base64 or has headers
        b64 = "".join(line for line in lines if not line.startswith("-----"))
        return base64.b64decode(b64)
    except Exception:
        return None


def verify_attribute_parity(
    raw: Any,
    sh: int,
    handle: int,
    der_data: bytes,
    interface_version: str = "2.40",
) -> dict[str, Any]:
    """Compare PKCS#11 attributes against ground truth from cryptography.

    Returns a dict of {attribute_name: (matches, p11_val, expected_val, required)}.
    'required' is a readback check for the three supplied identity fields,
    not an obligation to derive them from a certificate. The caller knows
    whether the accepted template also supplied the optional SPKI.
    """
    cert = x509.load_der_x509_certificate(der_data)
    results: dict[str, Any] = {}

    def _to_hex(val: Any) -> str:
        if isinstance(val, (bytes, bytearray)):
            return val.hex()
        return str(val)

    # CKA_SUBJECT (creation input)
    try:
        attrs = read_attributes(raw, sh, handle, [CKA_SUBJECT])
        p11_subject = attr_or_record(
            attrs,
            CKA_SUBJECT,
            label="X509:attribute-parity CKA_SUBJECT readback",
            reason="not_operational",
            kind="metadata",
            inherit_mechanism=False,
        )
        expected_subject = cert.subject.public_bytes(serialization.Encoding.DER)
        if p11_subject is MISSING_ATTRIBUTE:
            results["SUBJECT"] = (None, None, _to_hex(expected_subject), True)
        else:
            results["SUBJECT"] = (
                p11_subject == expected_subject,
                _to_hex(p11_subject),
                _to_hex(expected_subject),
                True,
            )
    except CkrAssertionError as exc:
        if exc.rv not in _ATTRIBUTE_UNAVAILABLE_RVS:
            raise
        results["SUBJECT"] = (
            None,
            None,
            _to_hex(cert.subject.public_bytes(serialization.Encoding.DER)),
            True,
        )

    # CKA_ISSUER (supplied here; default empty)
    try:
        attrs = read_attributes(raw, sh, handle, [CKA_ISSUER])
        p11_issuer = attr_or_record(
            attrs,
            CKA_ISSUER,
            label="X509:attribute-parity CKA_ISSUER readback",
            reason="not_operational",
            kind="metadata",
            inherit_mechanism=False,
        )
        expected_issuer = cert.issuer.public_bytes(serialization.Encoding.DER)
        if p11_issuer is MISSING_ATTRIBUTE:
            results["ISSUER"] = (None, None, _to_hex(expected_issuer), True)
        else:
            results["ISSUER"] = (
                p11_issuer == expected_issuer,
                _to_hex(p11_issuer),
                _to_hex(expected_issuer),
                True,
            )
    except CkrAssertionError as exc:
        if exc.rv not in _ATTRIBUTE_UNAVAILABLE_RVS:
            raise
        results["ISSUER"] = (
            None,
            None,
            _to_hex(cert.issuer.public_bytes(serialization.Encoding.DER)),
            True,
        )

    # CKA_SERIAL_NUMBER (supplied here; default empty)
    try:
        attrs = read_attributes(raw, sh, handle, [CKA_SERIAL_NUMBER])
        p11_serial = attr_or_record(
            attrs,
            CKA_SERIAL_NUMBER,
            label="X509:attribute-parity CKA_SERIAL_NUMBER readback",
            reason="not_operational",
            kind="metadata",
            inherit_mechanism=False,
        )

        def to_der_int(n: int) -> bytes:
            if n == 0:
                return b"\x02\x01\x00"
            b = n.to_bytes((n.bit_length() + 8) // 8, "big", signed=True)
            return b"\x02" + bytes([len(b)]) + b

        if p11_serial is MISSING_ATTRIBUTE:
            results["SERIAL_NUMBER"] = (None, None, None, True)
        else:
            expected_serial_der = to_der_int(cert.serial_number)
            results["SERIAL_NUMBER"] = (
                p11_serial == expected_serial_der,
                _to_hex(p11_serial),
                _to_hex(expected_serial_der),
                True,
            )
    except CkrAssertionError as exc:
        if exc.rv not in _ATTRIBUTE_UNAVAILABLE_RVS:
            raise
        results["SERIAL_NUMBER"] = (None, None, None, True)

    # CKA_START_DATE (Optional)
    try:
        attrs = read_attributes(raw, sh, handle, [CKA_START_DATE])
        p11_start = attr_or_record(
            attrs,
            CKA_START_DATE,
            label="X509:attribute-parity CKA_START_DATE readback",
            reason="honest_deviation",
            kind="metadata",
            inherit_mechanism=False,
        )
        expected_start = cert.not_valid_before_utc.date()
        if p11_start is MISSING_ATTRIBUTE:
            results["START_DATE"] = (None, None, None, False)
        elif not p11_start:
            results["START_DATE"] = (None, "empty", str(expected_start), False)
        else:
            results["START_DATE"] = (
                str(p11_start) == expected_start.strftime("%Y%m%d"),
                str(p11_start),
                str(expected_start),
                False,
            )
    except CkrAssertionError as exc:
        if exc.rv not in _ATTRIBUTE_UNAVAILABLE_RVS:
            raise
        results["START_DATE"] = (None, None, None, False)

    # CKA_END_DATE (Optional)
    try:
        attrs = read_attributes(raw, sh, handle, [CKA_END_DATE])
        p11_end = attr_or_record(
            attrs,
            CKA_END_DATE,
            label="X509:attribute-parity CKA_END_DATE readback",
            reason="honest_deviation",
            kind="metadata",
            inherit_mechanism=False,
        )
        expected_end = cert.not_valid_after_utc.date()
        if p11_end is MISSING_ATTRIBUTE:
            results["END_DATE"] = (None, None, None, False)
        elif not p11_end:
            results["END_DATE"] = (None, "empty", str(expected_end), False)
        else:
            results["END_DATE"] = (
                str(p11_end) == expected_end.strftime("%Y%m%d"),
                str(p11_end),
                str(expected_end),
                False,
            )
    except CkrAssertionError as exc:
        if exc.rv not in _ATTRIBUTE_UNAVAILABLE_RVS:
            raise
        results["END_DATE"] = (None, None, None, False)

    # CKA_PUBLIC_KEY_INFO (defined in 2.40; default empty)
    try:
        attrs = read_attributes(raw, sh, handle, [CKA_PUBLIC_KEY_INFO])
        p11_pk_info = attr_or_record(
            attrs,
            CKA_PUBLIC_KEY_INFO,
            label="X509:attribute-parity CKA_PUBLIC_KEY_INFO readback",
            reason="honest_deviation",
            kind="metadata",
            inherit_mechanism=False,
        )
        if p11_pk_info is MISSING_ATTRIBUTE:
            results["PUBLIC_KEY_INFO"] = (None, None, None, False)
        else:
            expected_pk_info = cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            results["PUBLIC_KEY_INFO"] = (
                p11_pk_info == expected_pk_info if p11_pk_info else None,
                _to_hex(p11_pk_info),
                _to_hex(expected_pk_info),
                False,
            )
    except CkrAssertionError as exc:
        if exc.rv not in _ATTRIBUTE_UNAVAILABLE_RVS:
            raise
        results["PUBLIC_KEY_INFO"] = (None, None, None, False)

    return results


def _build_cert_template(
    der_data: bytes,
    interface_version: str = "2.40",
    extra_attrs: dict[int, Any] | None = None,
) -> dict[int, Any]:
    """Build a CKO_CERTIFICATE template from DER data."""
    cert = x509.load_der_x509_certificate(der_data)

    tmpl: dict[int, Any] = {
        CKA_CLASS: CKO_CERTIFICATE,
        CKA_CERTIFICATE_TYPE: CKC_X_509,
        CKA_VALUE: der_data,
        CKA_SUBJECT: cert.subject.public_bytes(serialization.Encoding.DER),
        CKA_ISSUER: cert.issuer.public_bytes(serialization.Encoding.DER),
    }

    # Serial as DER INTEGER
    sn = cert.serial_number
    if sn == 0:
        tmpl[CKA_SERIAL_NUMBER] = b"\x02\x01\x00"
    else:
        b = sn.to_bytes((sn.bit_length() + 8) // 8, "big", signed=True)
        tmpl[CKA_SERIAL_NUMBER] = b"\x02" + bytes([len(b)]) + b

    # Compatibility policy, not the edition that defined this field.
    if interface_version >= "3.0":
        try:
            tmpl[CKA_PUBLIC_KEY_INFO] = cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        except (TypeError, ValueError, UnsupportedAlgorithm):
            pass

    if extra_attrs:
        tmpl.update(extra_attrs)

    return tmpl


def portable_label(raw_label: str) -> str:
    """CKA_LABEL within the 32-byte floor common to embedded object stores.

    Some modules cap labels at 32 bytes and reject longer ones with
    CKR_DATA_LEN_RANGE before looking at the certificate at all (observed:
    493 limbo vectors hard-failed on the label, not the DER). The label
    is the harness's own bookkeeping, so send a deterministic short form for
    long testcase ids; modules with roomier stores see identical behavior for
    ids that already fit.
    """
    if len(raw_label.encode()) <= 32:
        return raw_label
    return "limbo-" + hashlib.sha256(raw_label.encode()).hexdigest()[:16]


def is_not_stored(rv: int) -> bool:
    """Whether ``rv`` refuses an object for its template, its value or its size."""
    return rv in _NOT_STORED_RVS


def judge_refused_certificate(
    exc: AssertionError, case_id: str, *, valid: bool, needed: bool = False
) -> None:
    """Judge the refusal ``exc`` of a certificate that is ``valid`` for Limbo or not.

    A module may store any certificate or only some, and it need not say whether the content or
    the size was the reason. So only a refusal of a bad one is as good as storing it: that gets
    a note. An answer that says nothing about the certificate, such as a lack of memory, is the
    same expected failure for both. A code that is undefined, that says that the session is
    gone, or that reports an error of the device or a general one, is a failure for both.

    With ``needed`` the test cannot go on without the certificate, so there is never a pass.
    """
    if not isinstance(exc, CkrAssertionError) or exc.rv in _NO_REFUSAL_RVS:
        raise exc
    if exc.rv == CKR_FUNCTION_NOT_SUPPORTED:  # the common rule knows whether it worked before
        raise exc
    if is_not_stored(exc.rv) and not valid and not needed:
        text = f"The module did not store {case_id} ({refusal_name(exc.rv)}), which is no fault"
        note(f"[FAILURE cert] {text}", ComplianceLevel.VENDOR)
        return
    what = "a certificate that Limbo considers valid" if valid else "a certificate"
    classify_positive_ckr(
        exc,
        label=f"X509:import Limbo certificate {case_id}",
        summary=f"the module did not store {what}: {case_id}",
    )


@contextmanager
def _remembered_certificate(sh: int, template: dict[int, Any]) -> Iterator[None]:
    """`remembered_request` for a certificate, whatever its label or ID.

    A device or general error is not about those. Any other answer may be: a module may store
    an equal certificate only once, and say so with a vendor code or CKR_FUNCTION_FAILED.
    """
    from pkcs11_check.testcases._well_formed import remembered_request

    content = hashlib.sha256(template.get(CKA_VALUE, b"")).hexdigest()
    rest = {attr: value for attr, value in template.items() if attr not in (CKA_LABEL, CKA_ID)}
    errors = (int(CKR_DEVICE_ERROR), int(CKR_GENERAL_ERROR))
    with remembered_request(
        sh, "import", content, templates=(rest,), is_error=lambda rv: rv in errors
    ):
        yield


class CertImportAttempt(TypedDict):
    """Only attribute names and the observed create result, never their values."""

    supplied: list[str]
    rv: int


def _create_cert(
    raw: Any, sh: int, template: dict[int, Any], attempts: list[CertImportAttempt] | None
) -> int:
    supplied = sorted(ATTR_NAMES.get(int(key), f"{key:#x}") for key in template)
    try:
        with _remembered_certificate(sh, template):
            handle = create_object(raw, sh, template)
    except CkrAssertionError as exc:
        if attempts is not None:
            attempts.append({"supplied": supplied, "rv": exc.rv})
        raise
    if attempts is not None:
        attempts.append({"supplied": supplied, "rv": int(CKR_OK)})
    return handle


def import_cert_object(
    raw: Any,
    sh: int,
    der_data: bytes,
    interface_version: str = "2.40",
    extra_attrs: dict[int, Any] | None = None,
    *,
    attempts: list[CertImportAttempt] | None = None,
) -> int:
    """Import a DER certificate, optionally recording the actual templates.

    For a newer interface, retry CKR_ATTRIBUTE_VALUE_INVALID with the
    legacy template policy. Neither the edition nor a retry proves which
    attribute was rejected, supplied, or populated by the module.
    """
    from pkcs11_check.compliance import ComplianceLevel, note

    tmpl = _build_cert_template(der_data, interface_version, extra_attrs)

    try:
        return _create_cert(raw, sh, tmpl, attempts)
    except CkrAssertionError as e:
        if e.rv != int(CKR_ATTRIBUTE_VALUE_INVALID):
            raise
        if interface_version < "3.0":
            raise
        tmpl_v240 = _build_cert_template(der_data, "2.40", extra_attrs)
        h = _create_cert(raw, sh, tmpl_v240, attempts)
        note(
            "C_CreateObject returned CKR_ATTRIBUTE_VALUE_INVALID on the initial certificate "
            "template. The compatibility retry succeeded; the rejected field is unknown.",
            ComplianceLevel.VENDOR,
        )
        return h


def _parses_subject(rs: Any) -> bool:
    """Whether the module takes a plain certificate without CKA_SUBJECT (asked once)."""
    known = _PARSES_SUBJECT.get(rs.slot_id)
    if known is None:
        plain = _minimal_cert_template(_canonical_self_signed_cert_der())
        try:
            destroy_quietly(rs.raw, rs.sh, create_object(rs.raw, rs.sh, plain))
            known = True
        except CkrAssertionError:  # test_cert_storage_requires_subject judges the code
            known = False
        _PARSES_SUBJECT[rs.slot_id] = known
    return known


def import_cert_raw(rs: Any, der_data: bytes, extra_attrs: dict[int, Any] | None = None) -> int:
    """Import a DER certificate as it is.

    CKA_SUBJECT must be given at creation, so the names and the serial number are cut out
    of the certificate. The parser copies the bytes: an odd encoding stays as it was. A
    module that needs no subject parses the certificate itself; it gets only CKA_VALUE, so
    that its own parser meets the odd ones.
    """
    from asn1crypto.x509 import Certificate as Asn1Cert  # type: ignore[import-untyped]

    template = {**_minimal_cert_template(der_data), **(extra_attrs or {})}
    if _parses_subject(rs):
        try:
            return create_object(rs.raw, rs.sh, template)
        except CkrAssertionError as exc:
            if exc.rv != CKR_TEMPLATE_INCOMPLETE:
                raise
    parsed = Asn1Cert.load(der_data)
    template[CKA_SUBJECT] = parsed.subject.dump()
    template[CKA_ISSUER] = parsed.issuer.dump()
    template[CKA_SERIAL_NUMBER] = parsed["tbs_certificate"]["serial_number"].dump()
    return create_object(rs.raw, rs.sh, template)


def load_limbo_testcases() -> list[dict[str, Any]]:
    """Load all testcases from limbo.json."""
    if not _LIMBO_FILE.exists():
        return []

    data = load_json_cached(_LIMBO_FILE)

    cases: list[dict[str, Any]] = data.get("testcases", [])
    for tc in cases:
        tc["_source"] = "x509:limbo.json"
        tc["_vector_id"] = f"id={tc.get('id')}"
    return cases


def get_unique_limbo_certs(
    cases: list[dict[str, Any]],
) -> list[tuple[str, bytes]]:
    """Extract every unique DER certificate from limbo.json."""
    certs: list[tuple[str, bytes]] = []
    seen: set[bytes] = set()

    for tc in cases:
        chain = tc.get("peer_certificate_chain", []) or []
        peer = tc.get("peer_certificate")
        all_pems = [peer] + list(chain)

        all_pems += list(tc.get("trusted_certs", []) or [])
        all_pems += list(tc.get("untrusted_intermediates", []) or [])

        for pem in all_pems:
            if not pem:
                continue
            der = pem_to_der(pem)
            if der and der not in seen:
                seen.add(der)
                certs.append((tc["id"], der))
    return certs


def get_unique_limbo_crls(
    cases: list[dict[str, Any]],
) -> list[tuple[str, bytes]]:
    """Extract every unique DER CRL from limbo.json."""
    crls: list[tuple[str, bytes]] = []
    seen: set[bytes] = set()

    for tc in cases:
        for pem in tc.get("crls", []) or []:
            if not pem:
                continue
            der = pem_to_der(pem)
            if der and der not in seen:
                seen.add(der)
                crls.append((tc["id"], der))
    return crls


@pytest.fixture(scope="session")
def limbo_available() -> None:
    if not _LIMBO_FILE.exists():
        pytest.skip("x509-limbo data not found. Run: pkcs11-check fetch-data x509-limbo")


@pytest.fixture
def cert_support(p11_raw_session: Any) -> bool:
    """Require the shared exhaustive CKO_CERTIFICATE storage probe."""
    skip_unless_cert_storage(p11_raw_session)
    return True


@pytest.fixture(scope="session")
def all_limbo_cases(limbo_available: Any) -> list[dict[str, Any]]:
    return load_limbo_testcases()


@pytest.fixture
def limbo_filter() -> Any:
    """Returns a function to filter limbo testcases."""

    def _filter(
        cases: list[dict[str, Any]],
        features: list[str] | None = None,
        importance: list[str] | None = None,
        expected_result: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        result = cases
        if features:
            result = [tc for tc in result if any(f in tc.get("features", []) for f in features)]
        if importance:
            result = [tc for tc in result if tc.get("importance") in importance]
        if expected_result:
            result = [tc for tc in result if tc.get("expected_result") == expected_result]

        if limit:
            result = result[:limit]
        return result

    return _filter
