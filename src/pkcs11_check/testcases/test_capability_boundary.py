"""Over-delivery probe (@security): does the module perform operations OUTSIDE
its advertised boundaries?

Provider-general; no provider identity. For an advertised mechanism this
deliberately attempts work outside its CK_MECHANISM_INFO box and asserts a
refusal. Performing a below-min/weak op is a security downgrade (fail); performing
a stronger-than-advertised op is benign over-advertisement (xfail). A clean refusal
is the conformant pass; a crash is the finding.

Runs under the framework's per-file subprocess isolation, so a crash on an
out-of-range input is captured as the finding, not a run-killer.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    gen_aes_key,
    gen_ec_keypair,
    gen_rsa_keypair,
    gen_secret_key,
    get_mechanism_info,
    told_attribute,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_MODULUS_BITS,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_DES3,
    CKM_AES_KEY_GEN,
    CKM_DES3_KEY_GEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)

pytestmark = pytest.mark.security

# RSA moduli are multiples of 8 bits; 512 is the smallest gen_rsa_keypair can
# meaningfully attempt. Returns a size STRICTLY below the module's advertised
# minimum (and >= 512), or None when no valid smaller size exists (so the probe
# is inconclusive and must skip -- never a false pass or false fail).
_RSA_HARD_FLOOR = 512

# RSA hard ceiling: largest modulus we will attempt (avoids excessive keygen time).
_RSA_HARD_CEIL = 16384


def rsa_probe_size_below_min(advertised_min: int) -> int | None:
    """A valid RSA modulus size strictly below ``advertised_min``, or None."""
    if advertised_min == 0 or advertised_min <= _RSA_HARD_FLOOR:
        return None
    candidate = advertised_min - 8  # one RSA step (8 bits) below the floor
    if candidate < _RSA_HARD_FLOOR:
        candidate = _RSA_HARD_FLOOR
    return candidate


def rsa_probe_size_above_max(advertised_max: int) -> int | None:
    """A valid RSA modulus size strictly above ``advertised_max``, or None.

    Steps one RSA granularity unit (8 bits) above the advertised maximum.  Returns
    None when no such size exists within our probe ceiling (to avoid runaway keygen).
    """
    if advertised_max == 0:
        return None
    candidate = advertised_max + 8
    if candidate > _RSA_HARD_CEIL:
        return None
    return candidate


# EC curve field sizes (bits) sorted ascending, with their canonical names.
# Each entry is (field_bits, curve_name) where curve_name is accepted by
# encode_named_curve_parameters.  Field bits == PKCS#11 key-size unit for EC.
_EC_CURVE_SIZES: list[tuple[int, str]] = [
    (160, "secp160r1"),
    (192, "secp192r1"),
    (224, "secp224r1"),
    (256, "secp256r1"),
    (384, "secp384r1"),
    (521, "secp521r1"),
]


def ec_probe_curve_below_min(advertised_min: int) -> tuple[int, str] | None:
    """Return (field_bits, curve_name) strictly below ``advertised_min``, or None.

    Picks the largest known curve whose field size is still strictly below the
    advertised minimum, giving the most plausible probe (closest to the boundary).
    """
    candidates = [(bits, name) for bits, name in _EC_CURVE_SIZES if bits < advertised_min]
    return candidates[-1] if candidates else None


def ec_probe_curve_above_max(advertised_max: int) -> tuple[int, str] | None:
    """Return (field_bits, curve_name) strictly above ``advertised_max``, or None.

    Picks the smallest known curve whose field size is still strictly above the
    advertised maximum, giving the most plausible probe (closest to the boundary).
    """
    candidates = [(bits, name) for bits, name in _EC_CURVE_SIZES if bits > advertised_max]
    return candidates[0] if candidates else None


# AES key sizes (bits) we use for boundary probing.  AES spec defines 128/192/256;
# we probe below the floor with a sub-AES size and above the ceiling with a value
# beyond the AES-256 maximum.
_AES_SIZES_BELOW: list[int] = [64, 96]  # not valid AES sizes; used for below-min probe
_AES_SIZE_ABOVE: int = 512  # above any valid AES key; used for above-max probe


def aes_probe_size_below_min(advertised_min: int) -> int | None:
    """Return an AES key size (bits) strictly below ``advertised_min``, or None."""
    candidates = [s for s in _AES_SIZES_BELOW if s < advertised_min]
    return candidates[-1] if candidates else None


def aes_probe_size_above_max(advertised_max: int) -> int | None:
    """Return an AES key size (bits) strictly above ``advertised_max``, or None."""
    if _AES_SIZE_ABOVE > advertised_max:
        return _AES_SIZE_ABOVE
    return None


# Refusal codes that count as the module ENFORCING its advertised boundary.
_ENFORCED_REFUSAL_RVS: frozenset[int] = frozenset(
    {
        CKR_FUNCTION_NOT_SUPPORTED,
        CKR_KEY_SIZE_RANGE,
        CKR_MECHANISM_INVALID,
        CKR_KEY_FUNCTION_NOT_PERMITTED,
        CKR_ATTRIBUTE_VALUE_INVALID,
        CKR_TEMPLATE_INCONSISTENT,
    }
)

_EC_ENFORCED_REFUSAL_RVS = _ENFORCED_REFUSAL_RVS | frozenset({CKR_CURVE_NOT_SUPPORTED})

# The type of a DES3 key fixes its length, so CKA_VALUE_LEN is not one of its attributes.
_DES3_ENFORCED_REFUSAL_RVS = _ENFORCED_REFUSAL_RVS | frozenset({CKR_ATTRIBUTE_TYPE_INVALID})

_DES3_KEY_BYTES = 24


class BoundaryCase(Enum):
    BELOW_MIN = "below_min"
    ABOVE_MAX = "above_max"
    FLAG_UNSET = "flag_unset"
    UNADVERTISED_MECH = "unadvertised_mech"


def classify_boundary_outcome(
    case: BoundaryCase,
    *,
    performed: bool,
    refusal: CkrAssertionError | None,
    weak: bool,
    expected_refusal_rvs: frozenset[int] = _ENFORCED_REFUSAL_RVS,
    operation: str | None = None,
    mechanism: str | None = None,
    ignored: str | None = None,
) -> None:
    """Decide the verdict of one out-of-range attempt.

    ``performed`` True means the module carried out the out-of-range operation.
    ``refusal`` is the CkrAssertionError raised when it refused (else None).
    ``weak`` marks the security-relevant direction (below-min, or a known-weak
    unadvertised mechanism). Returns None (= pass) on an enforced refusal;
    otherwise raises the pytest verdict.

    ``performed`` and ``refusal`` are mutually exclusive: a real caller either
    got handles back (performed) or caught a CkrAssertionError (refusal).

    ``ignored`` says what the module made instead of the size asked for, if it made a key of
    another size: then it did not work outside its range, it did not read the request.
    """
    if not performed:
        rv = getattr(refusal, "rv", None)
        if rv is not None and rv in expected_refusal_rvs:
            return None  # enforced its boundary -> conformant pass
        # Refused, but with a non-canonical clean code: recorded deviation.
        xfail_as(
            "nonspec_reject",
            label=f"capability_boundary:{case.value}",
            operation=operation,
            mechanism=mechanism,
            expected=tuple(sorted(expected_refusal_rvs)),
            actual=rv if rv is not None else "unknown",
            summary=f"boundary {case.value}: refused with non-canonical code "
            f"({ckr_name(rv) if rv is not None else 'unknown'})",
        )
    if ignored is not None:
        fail_as(
            "wrong_result",
            kind="metadata",
            label=f"capability_boundary:{case.value}",
            operation=operation,
            mechanism=mechanism,
            expected="a refusal",
            actual=CKR_OK,
            summary=f"boundary {case.value}: CKR_OK, but the size asked for was ignored: {ignored}",
        )
    # The module PERFORMED an out-of-range operation.
    if weak:
        fail_as(
            "self_contradiction",
            kind="policy",
            label=f"capability_boundary:{case.value}",
            operation=operation,
            mechanism=mechanism,
            summary=f"boundary {case.value}: performed a weaker-than-advertised "
            "operation it claims to reject (security downgrade)",
        )
    xfail_as(
        "undeclared_capability",
        kind="metadata",
        label=f"capability_boundary:{case.value}",
        operation=operation,
        mechanism=mechanism,
        summary=f"boundary {case.value}: performed an operation beyond its "
        "advertised boundary (benign over-advertisement)",
    )


def _another_size(rs: Any, handle: int, attribute: int, asked: int, *, low: int) -> str | None:
    """What was made, if the key says another size than asked for and none below ``low``."""
    told = told_attribute(rs.raw, rs.sh, handle, attribute)
    if not isinstance(told, int) or told == asked or told < low:
        return None
    unit = "bits" if attribute == CKA_MODULUS_BITS else "bytes"
    return f"asked for {asked} {unit}, the key has {told}"


def _des3_made_instead(rs: Any, handle: int, attrs: dict[Any, Any], asked: int) -> str | None:
    """What was made instead of a DES3 key of ``asked`` bytes; None if it is a weaker key.

    A module that hides the value gets the request again for a key that it may show.
    """
    value = told_attribute(rs.raw, rs.sh, handle, CKA_VALUE)
    if not value:
        again = CK_OBJECT_HANDLE(0)
        try:
            shown = {**attrs, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}
            gen_secret_key(rs.raw, rs.sh, CKM_DES3_KEY_GEN, shown, handle=again)
            value = told_attribute(rs.raw, rs.sh, again.value, CKA_VALUE)
        except CkrAssertionError as exc:
            # The token may forbid a key that can be read; an undefined code is a fault.
            if not (is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv)):
                raise
        finally:
            destroy_quietly(rs.raw, rs.sh, again.value)
    if not value:
        return f"asked for {asked} bytes, a DES3 key has {_DES3_KEY_BYTES} (it cannot be read)"
    key = bytes(octet & 0xFE for octet in value)  # without the parity bits
    if len(key) != _DES3_KEY_BYTES or len({key[:8], key[8:16], key[16:]}) != 3:
        return None
    return f"asked for {asked} bytes, the key has {_DES3_KEY_BYTES} with three different parts"


class TestRSAKeySizeBoundary:
    """RSA: attempt key sizes outside the advertised [min,max] (bits)."""

    def test_rsa_below_min_is_refused(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not advertised")
        info = get_mechanism_info(
            rs.raw, rs.slot_id, CKM_RSA_PKCS_KEY_PAIR_GEN, require_written=True
        )
        probe_size = rsa_probe_size_below_min(int(info["min_key_size"]))
        if probe_size is None:
            pytest.skip(
                f"advertised RSA min={info['min_key_size']}: no valid size strictly below it"
            )
        # probe_size is genuinely below the module's OWN advertised minimum -> weak.
        performed = False
        refusal: CkrAssertionError | None = None
        ignored: str | None = None
        pub = priv = 0
        try:
            pub, priv = gen_rsa_keypair(rs.raw, rs.sh, probe_size)
            performed = True
            ignored = _another_size(
                rs, pub, CKA_MODULUS_BITS, probe_size, low=int(info["min_key_size"])
            )
        except CkrAssertionError as exc:
            refusal = exc
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
        classify_boundary_outcome(
            BoundaryCase.BELOW_MIN,
            performed=performed,
            refusal=refusal,
            weak=True,
            operation="C_GenerateKeyPair",
            mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
            ignored=ignored,
        )

    def test_rsa_above_max_is_refused(self, p11_raw_session: Any) -> None:
        """Keygen at one step above the advertised RSA maximum must be refused.

        Success (over-delivery) is benign over-advertisement — xfail, not fail.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("CKM_RSA_PKCS_KEY_PAIR_GEN not advertised")
        info = get_mechanism_info(
            rs.raw, rs.slot_id, CKM_RSA_PKCS_KEY_PAIR_GEN, require_written=True
        )
        probe_size = rsa_probe_size_above_max(int(info["max_key_size"]))
        if probe_size is None:
            pytest.skip(
                f"advertised RSA max={info['max_key_size']}: no valid probe size above it"
                f" within ceiling {_RSA_HARD_CEIL}"
            )
        performed = False
        refusal: CkrAssertionError | None = None
        ignored: str | None = None
        pub = priv = 0
        try:
            pub, priv = gen_rsa_keypair(rs.raw, rs.sh, probe_size)
            performed = True
            ignored = _another_size(rs, pub, CKA_MODULUS_BITS, probe_size, low=0)
        except CkrAssertionError as exc:
            refusal = exc
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
        classify_boundary_outcome(
            BoundaryCase.ABOVE_MAX,
            performed=performed,
            refusal=refusal,
            weak=False,  # above-max over-delivery is benign, not a security downgrade
            operation="C_GenerateKeyPair",
            mechanism="CKM_RSA_PKCS_KEY_PAIR_GEN",
            ignored=ignored,
        )


class TestECKeySizeBoundary:
    """EC: attempt key pairs with curves outside the advertised field-bit range."""

    def _run_ec_probe(
        self,
        p11_raw_session: Any,
        case: BoundaryCase,
        _field_bits: int,
        curve_name: str,
    ) -> None:
        """Attempt EC keygen with ``curve_name`` and classify the outcome."""
        rs = p11_raw_session
        curve_oid = encode_named_curve_parameters(curve_name)
        performed = False
        refusal: CkrAssertionError | None = None
        pub = priv = 0
        try:
            pub, priv = gen_ec_keypair(rs.raw, rs.sh, curve_oid)
            performed = True
        except CkrAssertionError as exc:
            refusal = exc
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
        classify_boundary_outcome(
            case,
            performed=performed,
            refusal=refusal,
            weak=(case is BoundaryCase.BELOW_MIN),
            expected_refusal_rvs=_EC_ENFORCED_REFUSAL_RVS,
            operation="C_GenerateKeyPair",
            mechanism="CKM_EC_KEY_PAIR_GEN",
        )

    def test_ec_below_min_is_refused(self, p11_raw_session: Any) -> None:
        """EC keygen with a curve whose field size is below the advertised minimum."""
        rs = p11_raw_session
        if not rs.has_mechanism("EC_KEY_PAIR_GEN"):
            pytest.skip("CKM_EC_KEY_PAIR_GEN not advertised")
        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_EC_KEY_PAIR_GEN, require_written=True)
        probe = ec_probe_curve_below_min(int(info["min_key_size"]))
        if probe is None:
            pytest.skip(
                f"advertised EC min={info['min_key_size']} bits: "
                "no known curve with field size strictly below it"
            )
        field_bits, curve_name = probe
        self._run_ec_probe(p11_raw_session, BoundaryCase.BELOW_MIN, field_bits, curve_name)

    def test_ec_above_max_is_refused(self, p11_raw_session: Any) -> None:
        """EC keygen with a curve whose field size is above the advertised maximum."""
        rs = p11_raw_session
        if not rs.has_mechanism("EC_KEY_PAIR_GEN"):
            pytest.skip("CKM_EC_KEY_PAIR_GEN not advertised")
        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_EC_KEY_PAIR_GEN, require_written=True)
        probe = ec_probe_curve_above_max(int(info["max_key_size"]))
        if probe is None:
            pytest.skip(
                f"advertised EC max={info['max_key_size']} bits: "
                "no known curve with field size strictly above it"
            )
        field_bits, curve_name = probe
        self._run_ec_probe(p11_raw_session, BoundaryCase.ABOVE_MAX, field_bits, curve_name)


class TestAESKeySizeBoundary:
    """AES: attempt key sizes outside the advertised [min,max] (bits)."""

    def test_aes_below_min_is_refused(self, p11_raw_session: Any) -> None:
        """AES keygen at a size below the advertised minimum must be refused."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not advertised")
        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_AES_KEY_GEN, require_written=True)
        # CK_MECHANISM_INFO sizes for AES_KEY_GEN are in bytes in some modules; normalise
        # to bits.  Heuristic: if max_key_size <= 32, assume bytes (32 bytes = 256 bits).
        raw_min = int(info["min_key_size"])
        raw_max = int(info["max_key_size"])
        if raw_max <= 32:  # sizes reported in bytes
            advertised_min_bits = raw_min * 8
        else:
            advertised_min_bits = raw_min
        probe_bits = aes_probe_size_below_min(advertised_min_bits)
        if probe_bits is None:
            pytest.skip(
                f"advertised AES min={advertised_min_bits} bits: "
                "no probe size strictly below it in our candidate list"
            )
        performed = False
        refusal: CkrAssertionError | None = None
        ignored: str | None = None
        key = 0
        try:
            key = gen_aes_key(rs.raw, rs.sh, probe_bits)
            performed = True
            ignored = _another_size(
                rs, key, CKA_VALUE_LEN, probe_bits // 8, low=advertised_min_bits // 8
            )
        except CkrAssertionError as exc:
            refusal = exc
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        classify_boundary_outcome(
            BoundaryCase.BELOW_MIN,
            performed=performed,
            refusal=refusal,
            weak=True,
            operation="C_GenerateKey",
            mechanism="CKM_AES_KEY_GEN",
            ignored=ignored,
        )

    def test_aes_above_max_is_refused(self, p11_raw_session: Any) -> None:
        """AES keygen at a size above the advertised maximum must be refused."""
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_GEN"):
            pytest.skip("CKM_AES_KEY_GEN not advertised")
        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_AES_KEY_GEN, require_written=True)
        raw_max = int(info["max_key_size"])
        if raw_max <= 32:
            advertised_max_bits = raw_max * 8
        else:
            advertised_max_bits = raw_max
        probe_bits = aes_probe_size_above_max(advertised_max_bits)
        if probe_bits is None:
            pytest.skip(
                f"advertised AES max={advertised_max_bits} bits: no probe size strictly above it"
            )
        performed = False
        refusal: CkrAssertionError | None = None
        ignored: str | None = None
        key = 0
        try:
            key = gen_aes_key(rs.raw, rs.sh, probe_bits)
            performed = True
            ignored = _another_size(rs, key, CKA_VALUE_LEN, probe_bits // 8, low=0)
        except CkrAssertionError as exc:
            refusal = exc
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
        classify_boundary_outcome(
            BoundaryCase.ABOVE_MAX,
            performed=performed,
            refusal=refusal,
            weak=False,  # above-max over-delivery is benign, not a security downgrade
            operation="C_GenerateKey",
            mechanism="CKM_AES_KEY_GEN",
            ignored=ignored,
        )


class TestDES3KeySizeBoundary:
    """DES3: attempt key sizes outside the advertised [min,max] (bits).

    DES3 key size is fixed (112 or 168 effective bits; modules typically report
    min==max).  When the range has no gap below or above, the probe skips.  When
    a genuine gap exists, a refusal is the conformant result.
    """

    def _run_des3_probe(
        self,
        p11_raw_session: Any,
        case: BoundaryCase,
        probe_bits: int,
    ) -> None:
        """Attempt DES3 keygen with ``probe_bits`` and classify the outcome."""
        rs = p11_raw_session
        attrs = {CKA_VALUE_LEN: probe_bits // 8, CKA_ENCRYPT: True, CKA_KEY_TYPE: CKK_DES3}
        key = CK_OBJECT_HANDLE(0)
        performed = False
        refusal: CkrAssertionError | None = None
        ignored: str | None = None
        try:
            gen_secret_key(rs.raw, rs.sh, CKM_DES3_KEY_GEN, attrs, handle=key)
            performed = True
            ignored = _des3_made_instead(rs, key.value, attrs, probe_bits // 8)
        except CkrAssertionError as exc:
            refusal = exc
        finally:
            destroy_quietly(rs.raw, rs.sh, key.value)
        classify_boundary_outcome(
            case,
            performed=performed,
            refusal=refusal,
            weak=(case is BoundaryCase.BELOW_MIN),
            expected_refusal_rvs=_DES3_ENFORCED_REFUSAL_RVS,
            operation="C_GenerateKey",
            mechanism="CKM_DES3_KEY_GEN",
            ignored=ignored,
        )

    def test_des3_below_min_is_refused(self, p11_raw_session: Any) -> None:
        """DES3 keygen at a key size below the advertised minimum must be refused."""
        rs = p11_raw_session
        if not rs.has_mechanism("DES3_KEY_GEN"):
            pytest.skip("CKM_DES3_KEY_GEN not advertised")
        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_DES3_KEY_GEN, require_written=True)
        advertised_min = int(info["min_key_size"])
        # DES3 sizes are reported in bytes by most modules (8=64 bits, 24=192 bits).
        if advertised_min <= 32:
            advertised_min_bits = advertised_min * 8
        else:
            advertised_min_bits = advertised_min
        if advertised_min_bits <= 8:
            pytest.skip(f"advertised DES3 min={advertised_min_bits} bits: no probe below it")
        probe_bits = advertised_min_bits - 8
        if probe_bits <= 0 or probe_bits % 8 != 0:
            pytest.skip(f"advertised DES3 min={advertised_min_bits} bits: no valid probe below it")
        self._run_des3_probe(p11_raw_session, BoundaryCase.BELOW_MIN, probe_bits)

    def test_des3_above_max_is_refused(self, p11_raw_session: Any) -> None:
        """DES3 keygen at a key size above the advertised maximum must be refused."""
        rs = p11_raw_session
        if not rs.has_mechanism("DES3_KEY_GEN"):
            pytest.skip("CKM_DES3_KEY_GEN not advertised")
        info = get_mechanism_info(rs.raw, rs.slot_id, CKM_DES3_KEY_GEN, require_written=True)
        advertised_max = int(info["max_key_size"])
        if advertised_max <= 32:
            advertised_max_bits = advertised_max * 8
        else:
            advertised_max_bits = advertised_max
        probe_bits = advertised_max_bits + 8
        self._run_des3_probe(p11_raw_session, BoundaryCase.ABOVE_MAX, probe_bits)
