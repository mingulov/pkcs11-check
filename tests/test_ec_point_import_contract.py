"""Verdict contracts of the malformed ``CKA_EC_POINT`` import test.

The production test runs against a scripted EC token with real ECDSA verification: a token
that rejects a broken point must pass, one that accepts it must never pass silently, and one
that verifies a signature with it or swaps in another key must fail.
"""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DEVICE_ERROR,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_KEY_HANDLE_INVALID,
    CKR_OK,
    CKR_PUBLIC_KEY_INVALID,
    CKR_SIGNATURE_INVALID,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases.security import test_curve_oid_confusion as subject
from tests._skip_assert import assert_skips

_OTHER = ec.generate_private_key(ec.SECP256R1()).public_key()
_OTHER_POINT = _OTHER.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def _strip_der(value: bytes) -> bytes | None:
    for head in (2, 3):
        if value[:1] == b"\x04" and value == subject._der_octets(value[head:]):
            return value[head:]
    return None


class _Token:
    """The raw module and the session wrapper (``rs``) in one object."""

    def __init__(
        self,
        *bugs: str,
        refusal: int = CKR_ATTRIBUTE_VALUE_INVALID,
        absent: str = "",
    ) -> None:
        self.bugs, self.refusal, self.absent = set(bugs), int(refusal), absent
        self.raw, self.sh, self.slot_id = self, 1, 0
        self.objects: dict[int, dict[str, Any]] = {}
        self.next_handle = 10
        self.verify_key = 0

    def has_mechanism(self, name: str) -> bool:
        return name != self.absent

    def _point(self, curve: ec.EllipticCurve, value: bytes) -> bytes | None:
        """The SEC1 point the token keeps for an imported *value*, if it is valid."""
        point = value if "raw_points" in self.bugs else _strip_der(value)
        if point is None:
            return None
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(curve, point)
        except ValueError:
            return None
        return point

    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        if not count:
            return int(CKR_TEMPLATE_INCOMPLETE)
        attrs = {
            int(tmpl[i].type): ctypes.string_at(tmpl[i].pValue, tmpl[i].ulValueLen)
            for i in range(count)
        }
        if "curve_unsupported" in self.bugs:
            return int(CKR_CURVE_NOT_SUPPORTED)
        if "import_broken" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        params = attrs[int(CKA_EC_PARAMS)]
        curve = next(
            curve
            for name, (curve, _order) in subject._POINT_CURVES.items()
            if encode_named_curve_parameters(name) == params
        )
        value = attrs[int(CKA_EC_POINT)]
        point = self._point(curve, value)
        entry = {"curve": curve, "point": point, "stored": value}
        if point is None:
            if "repairs_the_point" in self.bugs:
                good = self.last_point
                entry = {"curve": curve, "point": good, "stored": subject._der_octets(good)}
            elif "stores_another_key" in self.bugs:
                stored = _OTHER_POINT
                if "raw_readback" not in self.bugs:
                    stored = subject._der_octets(stored)
                entry = {"curve": curve, "point": None, "stored": stored}
            elif not self.bugs & {"lazy", "accepts", "late_other_code"}:
                return self.refusal
        else:
            self.last_point = point
        self.next_handle += 1
        self.objects[self.next_handle] = entry
        out._obj.value = self.next_handle
        return int(CKR_OK)

    def C_VerifyInit(self, _sh: int, _mech: Any, key: int) -> int:  # noqa: N802
        if "forgets_the_key" in self.bugs:
            return int(CKR_KEY_HANDLE_INVALID)
        if self.objects[key]["point"] is None and "lazy" in self.bugs:
            return int(CKR_PUBLIC_KEY_INVALID)
        if self.objects[key]["point"] is None and "late_other_code" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        self.verify_key = key
        return int(CKR_OK)

    def C_Verify(  # noqa: N802
        self, _sh: int, data: Any, length: int, sig: Any, sig_len: int
    ) -> int:
        entry = self.objects[self.verify_key]
        if "verify_never_works" in self.bugs:
            return int(CKR_DEVICE_ERROR)
        if "verify_accepts_all" in self.bugs:
            return int(CKR_OK)
        signature, digest = bytes(sig)[:sig_len], bytes(data)[:length]
        half = sig_len // 2
        r = int.from_bytes(signature[:half], "big")
        s = int.from_bytes(signature[half:], "big")
        if entry["point"] is None:
            infinity = _strip_der(entry["stored"]) == b"\x00"
            if infinity and "infinity_arithmetic" in self.bugs:
                order = next(
                    order
                    for curve, order in subject._POINT_CURVES.values()
                    if curve.name == entry["curve"].name
                )
                # u2 * infinity vanishes, so the result is (e / s) G.
                k = int.from_bytes(digest, "big") * pow(s, -1, order) % order
                point = ec.derive_private_key(k, entry["curve"]).public_key()
                if point.public_numbers().x % order == r:
                    return int(CKR_OK)
            return int(CKR_SIGNATURE_INVALID)
        key = ec.EllipticCurvePublicKey.from_encoded_point(entry["curve"], entry["point"])
        try:
            key.verify(encode_dss_signature(r, s), digest, ec.ECDSA(Prehashed(hashes.SHA256())))
        except InvalidSignature:
            return int(CKR_SIGNATURE_INVALID)
        return int(CKR_OK)

    def C_GetAttributeValue(  # noqa: N802
        self, _sh: int, key: int, tmpl: Any, count: int
    ) -> int:
        value = self.objects[key]["stored"]
        if "unreadable" in self.bugs:
            return int(CKR_DEVICE_ERROR)
        for i in range(count):
            assert tmpl[i].type == CKA_EC_POINT
            if tmpl[i].pValue:
                ctypes.memmove(tmpl[i].pValue, value, len(value))
            tmpl[i].ulValueLen = CK_ULONG(len(value)).value
        return int(CKR_OK)

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        del self.objects[handle]
        return int(CKR_OK)


@pytest.fixture(autouse=True)
def _clean_records() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _run(token: _Token, curve: str, kind: str) -> str:
    C.clear()
    try:
        subject.TestMalformedECPoint().test_malformed_ec_point_import(token, curve, kind)
    except pytest.skip.Exception:
        return "skip"
    except pytest.fail.Exception as exc:
        assert not token.objects
        return "xfail" if isinstance(exc, pytest.xfail.Exception) else "fail"
    assert not token.objects
    return "pass"


_ALL = [(curve, kind) for curve in subject._POINT_CURVES for kind in subject._BAD_POINTS]


@pytest.mark.parametrize(("curve", "kind"), _ALL)
@pytest.mark.parametrize(
    ("refusal", "expected"),
    [
        (CKR_ATTRIBUTE_VALUE_INVALID, "pass"),
        (CKR_PUBLIC_KEY_INVALID, "pass"),
        (CKR_TEMPLATE_INCONSISTENT, "xfail"),
        (CKR_DEVICE_ERROR, "xfail"),
        (CKR_DOMAIN_PARAMS_INVALID, "xfail"),
    ],
    ids=str,
)
def test_rejections(curve: str, kind: str, refusal: int, expected: str) -> None:
    assert _run(_Token(refusal=refusal), curve, kind) == expected


@pytest.mark.parametrize(("curve", "kind"), _ALL)
def test_raw_point_token_passes(curve: str, kind: str) -> None:
    expected = "skip" if kind == "bad_der_length" else "pass"
    assert _run(_Token("raw_points"), curve, kind) == expected


@pytest.mark.parametrize("curve", list(subject._POINT_CURVES))
@pytest.mark.parametrize(
    ("bugs", "kind", "expected"),
    [
        (("lazy",), "off_curve", "pass"),
        (("lazy",), "infinity", "pass"),
        (("lazy",), "truncated", "pass"),
        (("lazy",), "bad_der_length", "xfail"),
        (("late_other_code",), "off_curve", "xfail"),
        (("accepts",), "off_curve", "xfail"),
        (("accepts",), "truncated", "xfail"),
        (("accepts",), "infinity", "xfail"),
        (("accepts", "unreadable"), "off_curve", "xfail"),
        (("accepts", "infinity_arithmetic"), "infinity", "fail"),
        (("accepts", "infinity_arithmetic"), "off_curve", "xfail"),
        (("accepts", "verify_accepts_all"), "off_curve", "fail"),
        (("repairs_the_point",), "off_curve", "fail"),
        (("repairs_the_point",), "truncated", "fail"),
        # Only the outer DER length is wrong: the right key is kept and verifies.
        (("repairs_the_point",), "bad_der_length", "xfail"),
        (("repairs_the_point", "unreadable"), "bad_der_length", "xfail"),
        (("repairs_the_point", "unreadable"), "off_curve", "fail"),
        (("import_broken",), "off_curve", "xfail"),
        (("verify_never_works",), "off_curve", "xfail"),
        (("forgets_the_key",), "off_curve", "fail"),
        (("curve_unsupported",), "off_curve", "skip"),
    ],
)
def test_accepting_tokens(curve: str, bugs: tuple[str, ...], kind: str, expected: str) -> None:
    assert _run(_Token(*bugs), curve, kind) == expected


@pytest.mark.parametrize("bugs", [("stores_another_key",), ("stores_another_key", "raw_readback")])
@pytest.mark.parametrize("kind", ["off_curve", "truncated", "bad_der_length"])
def test_a_swapped_key_fails_on_readback(bugs: tuple[str, ...], kind: str) -> None:
    # The stored key is another one, so no signature verifies: only the readback shows it.
    assert _run(_Token(*bugs), "secp256r1", kind) == "fail"
    assert C.get_records()[-1].reason == "wrong_result"


@pytest.mark.parametrize(("curve_name", "size"), [("secp256r1", 65), ("secp521r1", 133)])
def test_broken_points_differ_in_the_intended_way_only(curve_name: str, size: int) -> None:
    curve = subject._POINT_CURVES[curve_name][0]
    public = ec.generate_private_key(curve).public_key()
    point = public.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    head = subject._der_octets(point)[:-size]

    off_curve = subject._malformed_point("off_curve", point, True)
    assert off_curve[: len(head)] == head
    assert len(off_curve) == len(head) + size
    assert subject._point_of(curve, off_curve) is None
    assert subject._malformed_point("truncated", point, True)[-(size - 1) :] == point[:-1]
    assert subject._malformed_point("bad_der_length", point, True)[len(head) :] == point
    assert subject._malformed_point("infinity", point, True) == b"\x04\x01\x00"
    assert subject._point_of(curve, point) == point
    assert subject._point_of(curve, subject._der_octets(point)) == point


def test_skips_without_ecdsa() -> None:
    assert_skips(
        subject.TestMalformedECPoint().test_malformed_ec_point_import,
        _Token(absent="ECDSA"),
        "secp256r1",
        "off_curve",
        match="CKM_ECDSA not supported",
    )
