"""Security posture probes -- weak algorithms and deprecated mechanisms.

These are NOT pass/fail tests. They report findings via compliance.note().
Supporting DES or 1024-bit RSA is a security observation, not a module bug.

Covers:
- Weak RSA key size acceptance (512, 768, 1024-bit)
- Small-RSA public key import (512-bit, C_CreateObject path)
- Deprecated mechanism availability (DES, RC4, MD2/MD5, SSL3)
- Deprecated mechanism operation (actual sign with weak algorithms)
- RSA PKCS v1.5 encryption availability
- Weak symmetric key size acceptance
- PIN timing side-channel analysis
- PBKDF2 low iteration count acceptance (NIST SP 800-132)
"""

from __future__ import annotations

import time
from ctypes import byref
from statistics import median
from typing import Any

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes

from pkcs11_check import classification
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.pack import template
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    gen_aes_key,
    gen_rsa_keypair,
    gen_secret_key,
    get_mechanism_info,
    import_rsa_public_key,
    sign_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKF_ENCRYPT,
    CKK_GENERIC_SECRET,
    CKM_DES3_KEY_GEN,
    CKM_DES_KEY_GEN,
    CKM_MD5_RSA_PKCS,
    CKM_PKCS5_PBKD2,
    CKM_RSA_PKCS,
    CKM_SHA1_RSA_PKCS,
    CKM_SSL3_MD5_MAC,
    CKM_SSL3_SHA1_MAC,
    CKO_SECRET_KEY,
    CKP_PKCS5_PBKD2_HMAC_SHA256,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_PUBLIC_KEY_INVALID,
    CKR_USER_ALREADY_LOGGED_IN,
    CKU_USER,
)
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._local_verify import rsa_pkcs15_local
from pkcs11_check.testcases._rsa_export import read_rsa_public_key_or_xfail
from pkcs11_check.testcases._so_login import guard_user_lockout
from pkcs11_check.testcases._subprocess_preamble import wrong_pin_like
from pkcs11_check.testcases._wrong_refusal import refuses_the_request
from pkcs11_check.testcases.conftest import (
    AES_KEYGEN_RUNTIME_REJECT_RVS,
    CIPHER_OP_RUNTIME_REJECT_RVS,
    KEYPAIR_RUNTIME_REJECT_RVS,
    classify_refusal,
    gen_rsa_keypair_or_xfail,
    is_known_refusal,
)

pytestmark = pytest.mark.security

# ---------------------------------------------------------------------------
# Parametrization data
# ---------------------------------------------------------------------------

_WEAK_RSA_SIZES = [
    pytest.param(512, "CRITICAL", id="512-bit"),
    pytest.param(768, "CRITICAL", id="768-bit"),
    pytest.param(1024, "HIGH", id="1024-bit"),
]

_DEPRECATED_MECHANISMS: list[Any] = [
    pytest.param("DES_ECB", "HIGH", "56-bit key, brute-forceable", id="DES_ECB"),
    pytest.param("DES_CBC", "HIGH", "56-bit key, brute-forceable", id="DES_CBC"),
    pytest.param("DES3_ECB", "MEDIUM", "Sweet32 birthday attack (CVE-2016-2183)", id="DES3_ECB"),
    pytest.param("DES3_CBC", "MEDIUM", "Sweet32 birthday attack (CVE-2016-2183)", id="DES3_CBC"),
    pytest.param("RC4", "CRITICAL", "stream cipher broken per RFC 7465", id="RC4"),
    pytest.param("MD2", "HIGH", "obsolete hash, collision-broken", id="MD2"),
    pytest.param("MD5", "MEDIUM", "collision attacks practical since 2004", id="MD5"),
    pytest.param(
        "MD5_RSA_PKCS",
        "HIGH",
        "RSA signature with MD5, practical collision attacks",
        id="MD5_RSA_PKCS",
    ),
    pytest.param(
        "SHA1_RSA_PKCS",
        "MEDIUM",
        "RSA signature with SHA-1, SHAttered collision (2017)",
        id="SHA1_RSA_PKCS",
    ),
    pytest.param(
        "SSL3_MD5_MAC",
        "CRITICAL",
        "SSL 3.0 MAC, POODLE attack (CVE-2014-3566)",
        id="SSL3_MD5_MAC",
    ),
    pytest.param(
        "SSL3_SHA1_MAC",
        "CRITICAL",
        "SSL 3.0 MAC, POODLE attack (CVE-2014-3566)",
        id="SSL3_SHA1_MAC",
    ),
    pytest.param(
        "SSL3_PRE_MASTER_KEY_GEN",
        "CRITICAL",
        "SSL 3.0 key exchange, POODLE attack (CVE-2014-3566)",
        id="SSL3_PRE_MASTER_KEY_GEN",
    ),
]

_DEPRECATED_SIGN_MECHS: list[Any] = [
    pytest.param(
        "MD5_RSA_PKCS",
        CKM_MD5_RSA_PKCS,
        "RSA",
        id="MD5_RSA_PKCS",
    ),
    pytest.param(
        "SHA1_RSA_PKCS",
        CKM_SHA1_RSA_PKCS,
        "RSA",
        id="SHA1_RSA_PKCS",
    ),
    pytest.param(
        "SSL3_MD5_MAC",
        CKM_SSL3_MD5_MAC,
        "SSL3",
        id="SSL3_MD5_MAC",
    ),
    pytest.param(
        "SSL3_SHA1_MAC",
        CKM_SSL3_SHA1_MAC,
        "SSL3",
        id="SSL3_SHA1_MAC",
    ),
]

# Symmetric posture probes.  AES intentionally asks for a non-standard size;
# DES and DES3 key-generation mechanisms always produce fixed-size values.
_WEAK_SYMMETRIC_SIZES: list[Any] = [
    pytest.param("AES_ECB", "AES_KEY_GEN", 64, "AES with 64-bit key", id="AES-64"),
    pytest.param(
        "DES_ECB",
        "DES_KEY_GEN",
        56,
        "DES fixed 8-byte key (56 effective key bits, inherent to DES)",
        id="DES-56",
    ),
    pytest.param(
        "DES3_ECB",
        "DES3_KEY_GEN",
        168,
        "3DES fixed 24-byte key (168 keying bits; approximately 112-bit effective strength)",
        id="3DES-168",
    ),
]

# ---------------------------------------------------------------------------
# PIN timing constants
# ---------------------------------------------------------------------------

_PIN_TIMING_ITERATIONS = 50
_PIN_TIMING_THRESHOLD_PCT = 20  # report if timing difference exceeds 20%


def _generate_fixed_des_key(raw: Any, sh: int, mechanism: int) -> int:
    """Generate a fixed-size DES or DES3 key without an AES value-length hint.

    ``CKM_DES_KEY_GEN`` and ``CKM_DES3_KEY_GEN`` have no parameters.  The
    mechanisms contribute the fixed-size ``CKA_VALUE`` (8 and 24 bytes,
    respectively), so passing ``CKA_VALUE_LEN`` is not part of their keygen
    template.  In particular, this must not reuse ``gen_aes_key``: its
    ``bits`` argument deliberately packs an AES-style value length.
    """
    attrs = {
        CKA_ENCRYPT: True,
        CKA_DECRYPT: True,
        CKA_TOKEN: False,
    }
    return gen_secret_key(raw, sh, mechanism, attrs)


class TestWeakRsaKeySize:
    """Probe whether the module accepts generation of weak RSA key sizes."""

    @pytest.mark.parametrize("bits,severity", _WEAK_RSA_SIZES)
    def test_weak_rsa_key_generation(self, p11_raw_session: Any, bits: int, severity: str) -> None:
        """Attempt to generate an RSA keypair with a weak modulus size."""
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA keygen not supported")
        try:
            pub, priv = gen_rsa_keypair(rs.raw, rs.sh, bits)
        except CkrAssertionError as exc:
            if not is_known_refusal(exc, KEYPAIR_RUNTIME_REJECT_RVS):
                raise
            return  # audit-ok: hardening probe; rejecting the weak key size is correct
        try:
            note(
                f"Module accepts {bits}-bit RSA key generation",
                ComplianceLevel.VENDOR,
                reference=f"NIST SP 800-57: {bits}-bit RSA is {severity} risk",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestDeprecatedMechanism:
    """Check whether deprecated/weak mechanisms are advertised."""

    @pytest.mark.parametrize("mech_name,severity,reason", _DEPRECATED_MECHANISMS)
    def test_deprecated_mechanism_available(
        self,
        p11_raw_session: Any,
        mech_name: str,
        severity: str,
        reason: str,
    ) -> None:
        """Report if a deprecated mechanism is listed in C_GetMechanismList."""
        rs = p11_raw_session
        if not rs.has_mechanism(mech_name):
            return  # Not available -- no finding
        note(
            f"Module supports deprecated {mech_name}: {reason}",
            ComplianceLevel.VENDOR,
            reference=f"Severity: {severity}",
        )


def _check_weak_signature(rs: Any, pub: int, name: str, data: bytes, signature: bytes) -> None:
    """A weak signature must still be the right one; only the host can tell."""
    digest = hashes.MD5() if name == "MD5_RSA_PKCS" else hashes.SHA1()  # nosec B303
    host_key = read_rsa_public_key_or_xfail(rs, pub)
    try:
        valid = rsa_pkcs15_local(host_key, data, signature, digest)
    except UnsupportedAlgorithm:
        note(f"{name}: the host cannot verify the signature", ComplianceLevel.STANDARD)
        return
    if not valid:
        classification.fail_as(
            "wrong_result",
            kind="crypto",
            label=f"CKM_{name}:cross-verify",
            operation="C_Sign",
            mechanism=f"CKM_{name}",
            summary=f"the host does not accept the signature that CKM_{name} made",
        )


class TestDeprecatedMechanismOperation:
    """Attempt actual operations with deprecated signing mechanisms."""

    @pytest.mark.parametrize("mech_name,mech_id,key_type", _DEPRECATED_SIGN_MECHS)
    def test_deprecated_sign_operation(
        self,
        p11_raw_session: Any,
        mech_name: str,
        mech_id: Any,
        key_type: str,
    ) -> None:
        """Attempt a sign operation with a deprecated mechanism."""
        rs = p11_raw_session
        if not rs.has_mechanism(mech_name):
            pytest.skip(f"CKM_{mech_name} not supported")

        if key_type == "RSA":
            if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
                pytest.skip("RSA keygen not supported")
            pub, priv = gen_rsa_keypair_or_xfail(
                rs,
                2048,
                KeyUse.SIGN,
                private_attrs={CKA_SIGN: True, CKA_TOKEN: False},
                public_attrs={CKA_VERIFY: True, CKA_TOKEN: False},
            )
            try:
                data = b"deprecated mechanism sign test"
                try:
                    sig = sign_single(rs.raw, rs.sh, priv, mech_id, data)
                    note(
                        f"Module performs sign with deprecated {mech_name} "
                        f"(produced {len(sig)}-byte signature)",
                        ComplianceLevel.VENDOR,
                        reference=f"CKM_{mech_name} uses a weak hash algorithm",
                    )
                    _check_weak_signature(rs, pub, mech_name, data, sig)
                except CkrAssertionError as exc:
                    if not is_known_refusal(exc, CIPHER_OP_RUNTIME_REJECT_RVS):
                        raise
                    pass  # audit-ok: hardening probe; rejecting the deprecated mechanism is correct
            finally:
                destroy_quietly(rs.raw, rs.sh, pub)
                destroy_quietly(rs.raw, rs.sh, priv)
        else:
            # SSL3 MAC mechanisms need a generic secret key; these typically
            # require SSL-specific parameters. Just note the availability.
            note(
                f"Module advertises deprecated {mech_name} and may accept sign operations",
                ComplianceLevel.VENDOR,
                reference=f"CKM_{mech_name} is part of deprecated SSL 3.0",
            )


class TestRsaPkcsV15Encrypt:
    """Check if RSA PKCS v1.5 encryption is available (Bleichenbacher risk)."""

    def test_rsa_pkcs_v15_encrypt_available(self, p11_raw_session: Any) -> None:
        """CKM_RSA_PKCS with CKF_ENCRYPT indicates PKCS v1.5 encryption support.

        PKCS v1.5 encryption is vulnerable to Bleichenbacher's adaptive
        chosen-ciphertext attack (1998). Modern usage should prefer OAEP.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS"):
            return  # Not available
        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_RSA_PKCS)
        if info["flags"] & int(CKF_ENCRYPT):
            note(
                "Module supports CKM_RSA_PKCS encryption (PKCS v1.5 padding)",
                ComplianceLevel.VENDOR,
                reference="Bleichenbacher 1998: PKCS v1.5 encryption is vulnerable "
                "to adaptive chosen-ciphertext attacks; prefer CKM_RSA_PKCS_OAEP",
            )


class TestWeakKeySizeAcceptance:
    """Probe whether symmetric mechanisms accept unusually small key sizes."""

    @pytest.mark.parametrize("mech_name,keygen_name,bits,description", _WEAK_SYMMETRIC_SIZES)
    def test_weak_key_size_acceptance(
        self,
        p11_raw_session: Any,
        mech_name: str,
        keygen_name: str,
        bits: int,
        description: str,
    ) -> None:
        """Probe weak AES size acceptance and fixed DES/3DES key operation."""
        from pkcs11_check.raw.types_std import (
            CKM_AES_KEY_GEN,
        )

        rs = p11_raw_session
        # The AES cases only generate a key: no cipher mode has to be offered for that.
        if keygen_name != "AES_KEY_GEN" and not rs.has_mechanism(mech_name):
            pytest.skip(f"CKM_{mech_name} not supported")
        if not rs.has_mechanism(keygen_name):
            pytest.skip(f"CKM_{keygen_name} not supported")

        keygen_map: dict[str, int] = {
            "AES_KEY_GEN": int(CKM_AES_KEY_GEN),
            "DES_KEY_GEN": int(CKM_DES_KEY_GEN),
            "DES3_KEY_GEN": int(CKM_DES3_KEY_GEN),
        }
        mechanism = keygen_map.get(keygen_name)
        if mechanism is None:
            pytest.skip(f"Unknown keygen mechanism {keygen_name}")

        try:
            if keygen_name == "AES_KEY_GEN":
                key_h = gen_aes_key(rs.raw, rs.sh, bits, mechanism=mechanism)
            else:
                key_h = _generate_fixed_des_key(rs.raw, rs.sh, mechanism)
        except CkrAssertionError as exc:
            if keygen_name == "AES_KEY_GEN":
                if not is_known_refusal(exc, AES_KEYGEN_RUNTIME_REJECT_RVS):
                    raise
                classify_refusal(
                    exc.rv,
                    label=f"generation of {description}",
                    operation="C_GenerateKey",
                    any_reason=True,
                )
                return  # audit-ok: AES-64 rejection is a conformant invalid-size response
            if is_known_refusal(exc, AES_KEYGEN_RUNTIME_REJECT_RVS):
                label = f"{keygen_name} advertised but fixed-size key generation is not operational"
                classification.xfail_as(
                    "not_operational",
                    label=label,
                    operation="C_GenerateKey",
                    mechanism=ckm_name(mechanism),
                    expected=CKR_OK,
                    actual=exc.rv,
                    summary=f"{label}: provider returned a clean refusal",
                )
            raise
        if key_h == 0:
            classification.fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"{keygen_name} returned CKR_OK with a zero key handle",
                operation="C_GenerateKey",
                mechanism=ckm_name(mechanism),
                expected=CKR_OK,
                actual=CKR_OK,
                summary=f"{keygen_name} returned CKR_OK but produced no key object",
                detail={"key_handle": 0},
            )
        try:
            note(
                f"Module accepts {description}",
                ComplianceLevel.VENDOR,
                reference=(
                    f"CKA_VALUE_LEN={bits // 8} is below recommended AES key sizes"
                    if keygen_name == "AES_KEY_GEN"
                    else (
                        "PKCS #11 defines DES keys as fixed 8-byte values with 56 effective "
                        "key bits inherent to DES"
                        if keygen_name == "DES_KEY_GEN"
                        else "PKCS #11 defines DES3 keys as fixed 24-byte values with 168 "
                        "keying bits excluding parity and approximately 112-bit effective "
                        "security strength; its 64-bit block size remains a separate limitation"
                    )
                ),
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)


def _raise_unless_refused(rv: int) -> None:
    """A login that broke is an error of the token, and not only the end of the measurement."""
    if not refuses_the_request(rv):
        expect_rv(rv, CKR_OK, operation="C_Login")


@pytest.mark.destructive
class TestPinTimingSideChannel:
    """Analyse whether PIN validation timing leaks information."""

    def test_pin_timing_side_channel(self, p11_raw_session: Any, p11_config: Any) -> None:
        """Time correct vs wrong PIN logins to detect timing side channels.

        Measures login latency for correct and incorrect PINs, then compares
        the median times, which one pause of the machine does not move. A large
        difference suggests the module short-circuits on PIN mismatch, leaking
        whether the PIN length or prefix is correct. The right PIN follows each
        wrong one, so that the token does not lock.
        """
        from pkcs11_check.raw.bootstrap import logout_quietly
        from pkcs11_check.raw.types_std import CK_UTF8CHAR
        from pkcs11_check.testcases._login_state import logged_out, skip_at_pin_reader

        rs = p11_raw_session
        if p11_config.pin is None:
            pytest.skip("No PIN configured (--p11-pin)")

        pin_bytes = p11_config.pin.get_secret_value().encode("utf-8")
        wrong_pin = wrong_pin_like(pin_bytes)
        skip_at_pin_reader(rs)
        guard_user_lockout(rs, p11_config)

        correct_times: list[int] = []
        wrong_times: list[int] = []

        # The loop ends on a wrong PIN; a good login follows it, also after a failure.
        with logged_out(rs, pin_bytes):
            for _ in range(_PIN_TIMING_ITERATIONS):
                # Time correct PIN login
                pin_buf = (CK_UTF8CHAR * len(pin_bytes))(*pin_bytes)
                t0 = time.perf_counter_ns()
                rv_ok = rs.raw.C_Login(rs.sh, int(CKU_USER), pin_buf, len(pin_bytes))
                t1 = time.perf_counter_ns()
                if rv_ok != CKR_OK:
                    # Cannot measure, and without a good login a wrong PIN counts for the lock
                    _raise_unless_refused(rv_ok)
                    return
                correct_times.append(t1 - t0)
                logout_quietly(rs.raw, rs.sh)

                # Time wrong PIN login
                wrong_buf = (CK_UTF8CHAR * len(wrong_pin))(*wrong_pin)
                t0 = time.perf_counter_ns()
                rv_bad = rs.raw.C_Login(rs.sh, int(CKU_USER), wrong_buf, len(wrong_pin))
                t1 = time.perf_counter_ns()
                if rv_bad == CKR_USER_ALREADY_LOGGED_IN:
                    return  # Cannot measure
                if rv_bad != CKR_PIN_INCORRECT:
                    # Unexpected error -- abort measurement
                    _raise_unless_refused(rv_bad)
                    return
                wrong_times.append(t1 - t0)

        if not correct_times or not wrong_times:
            return  # Not enough data

        usual_correct = median(correct_times)
        usual_wrong = median(wrong_times)

        # Avoid division by zero
        if usual_correct == 0 and usual_wrong == 0:
            return

        baseline = max(usual_correct, usual_wrong)
        diff_pct = abs(usual_correct - usual_wrong) / baseline * 100

        if diff_pct > _PIN_TIMING_THRESHOLD_PCT:
            note(
                f"PIN timing variance detected: correct login median "
                f"{usual_correct / 1e6:.2f}ms vs wrong PIN median "
                f"{usual_wrong / 1e6:.2f}ms ({diff_pct:.1f}% difference)",
                ComplianceLevel.VENDOR,
                reference="Timing side channels can reveal PIN validity; "
                "constant-time comparison recommended",
            )

        # Re-login so the session fixture teardown finds a logged-in state
        pin_buf = (CK_UTF8CHAR * len(pin_bytes))(*pin_bytes)
        rv_final = rs.raw.C_Login(rs.sh, int(CKU_USER), pin_buf, len(pin_bytes))
        # Ignore CKR_USER_ALREADY_LOGGED_IN here
        if rv_final not in (0, CKR_USER_ALREADY_LOGGED_IN):
            pass  # Best-effort re-login


class TestLowPbkdf2IterationAcceptance:
    """Probe whether the module accepts PBKDF2 with a very low iteration count.

    NIST SP 800-132 §5.2 requires a minimum iteration count that raises the
    cost of brute-force attacks to an acceptable level; OWASP and current
    NIST guidance set the floor in the hundreds of thousands for HMAC-SHA-256.
    Accepting a count of 1 or 1 000 is spec-permitted but strongly discouraged.
    This probe records the posture as NOT_RECOMMENDED; it never fails the test.
    """

    # A valid 8-byte salt and test password -- content is irrelevant for a
    # posture probe; we only check whether the derive is accepted or rejected.
    _SALT: bytes = b"\xde\xad\xbe\xef\xca\xfe\xba\xbe"
    _PASSWORD: bytes = b"posture-probe-password"

    # Iteration counts to probe: 1 (absolute minimum) and 1 000 (far below
    # the NIST SP 800-132 recommendation for HMAC-SHA-256 key derivation).
    _LOW_ITER_COUNTS = [
        pytest.param(1, id="iter-1"),
        pytest.param(1000, id="iter-1000"),
    ]

    @pytest.mark.parametrize("iters", _LOW_ITER_COUNTS)
    def test_pbkdf2_low_iteration_count(self, p11_raw_session: Any, iters: int) -> None:
        """Attempt PBKDF2 key derivation with a very low iteration count.

        Records a NOT_RECOMMENDED posture note when the module accepts the
        derivation.  If the module rejects the low count, records that the
        module declined (also fine -- no finding either way).  Either outcome
        is note-only: low iteration counts are spec-permitted, not forbidden.
        """
        from pkcs11_check.raw.pack import attr_bool, attr_ulong, mech_pbkdf2
        from pkcs11_check.raw.types_std import (
            CKA_CLASS,
            CKA_EXTRACTABLE,
            CKA_KEY_TYPE,
            CKA_SENSITIVE,
            CKA_VALUE_LEN,
        )

        rs = p11_raw_session
        if not rs.has_mechanism("PKCS5_PBKD2"):
            pytest.skip("CKM_PKCS5_PBKD2 not supported")

        # Build a minimal template for a 256-bit generic-secret key.
        tmpl = template(
            attr_ulong(CKA_CLASS, CKO_SECRET_KEY),
            attr_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            attr_ulong(CKA_VALUE_LEN, 32),
            attr_bool(CKA_TOKEN, False),
            attr_bool(CKA_SENSITIVE, False),
            attr_bool(CKA_EXTRACTABLE, True),
        )

        mp = mech_pbkdf2(
            CKM_PKCS5_PBKD2,
            salt=self._SALT,
            iterations=iters,
            prf=int(CKP_PKCS5_PBKD2_HMAC_SHA256),
            password=self._PASSWORD,
        )

        key_h = CK_OBJECT_HANDLE(0)
        rv = rs.raw.C_GenerateKey(rs.sh, mp.byref(), tmpl.ptr, tmpl.count, byref(key_h))

        if rv == CKR_OK:
            destroy_quietly(rs.raw, rs.sh, key_h.value)
            note(
                f"Module accepted PBKDF2 (CKM_PKCS5_PBKD2) with iteration count {iters}; "
                "NIST SP 800-132 §5.2 recommends a far higher iteration count to resist "
                "brute-force attacks on derived keys",
                ComplianceLevel.NOT_RECOMMENDED,
                reference="NIST SP 800-132 §5.2; OWASP Password Storage Cheat Sheet",
                test_id=(
                    "TestLowPbkdf2IterationAcceptance."
                    f"test_pbkdf2_low_iteration_count[iter-{iters}]"
                ),
            )
        else:
            # Module rejected the low iteration count -- this is the preferred
            # posture. Record it as an informational note only.
            note(
                f"Module rejected PBKDF2 with iteration count {iters} "
                f"(CK_RV 0x{int(rv):08x}); preferred hardening posture",
                ComplianceLevel.NOT_RECOMMENDED,
                reference="NIST SP 800-132 §5.2",
                test_id=(
                    "TestLowPbkdf2IterationAcceptance."
                    f"test_pbkdf2_low_iteration_count[iter-{iters}]"
                ),
            )


class TestSmallRsaPublicKeyImport:
    """Probe whether the module accepts import of a small RSA public key.

    This is distinct from TestWeakRsaKeySize which probes C_GenerateKey: here
    we test C_CreateObject with a pre-existing 512-bit RSA modulus.  Some
    modules enforce size limits on key generation but not on key import; the
    import path is worth probing separately.

    Acceptance is spec-permitted -- PKCS#11 imposes no minimum RSA modulus
    size.  NIST SP 800-131A Rev. 2 (Table 2) disallows 512-bit RSA for any
    use after 2013.  This probe records the posture as NOT_RECOMMENDED; it
    never fails the test.
    """

    # A pre-computed 512-bit RSA public key (n, e=65537).
    # n is a valid 512-bit RSA modulus generated offline; it is only used
    # to test the import path -- no private operations are performed.
    _RSA512_N: bytes = bytes.fromhex(
        "00"
        "d4631e7d1b2c2a7e7a451523f1c8b34a"
        "ad5dcf3f9c0b3a0fe1e7bf91c0c1cfe3"
        "c4db21c73c9a1f2b4f8e3c7a5d6b2a1e"
        "8f3c5d7b9a2e4f6c8d1b3e5a7c9f0b2d"
    )
    _RSA512_E: bytes = bytes.fromhex("010001")  # 65537

    def test_small_rsa_public_key_import(self, p11_raw_session: Any) -> None:
        """Attempt to import a 512-bit RSA public key via C_CreateObject.

        Records a NOT_RECOMMENDED posture note if the module accepts it.
        If the module rejects the import, no finding is raised.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN") and not rs.has_mechanism("RSA_PKCS"):
            pytest.skip("No RSA mechanism available")

        try:
            key_h = import_rsa_public_key(rs.raw, rs.sh, n=self._RSA512_N, e=self._RSA512_E)
        except CkrAssertionError as exc:
            if not is_known_refusal(exc, (*KEYPAIR_RUNTIME_REJECT_RVS, CKR_PUBLIC_KEY_INVALID)):
                raise
            return  # audit-ok: hardening probe; rejecting the small key is correct

        try:
            note(
                "Module accepted import of a 512-bit RSA public key via C_CreateObject; "
                "NIST SP 800-131A Rev. 2 (Table 2) disallows RSA with moduli below 2048 bits",
                ComplianceLevel.NOT_RECOMMENDED,
                reference="NIST SP 800-131A Rev. 2 Table 2",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_h)
