"""Production-method contracts for QC7a/QC7b/QC7d (#59.1/.2/.3/.5).

Scope split (Task 18 brief ruling 6): this file covers QC7a attribute
value encodings, QC7b modulus bits, and QC7d omitted-flag defaults.
QC7c unique-id contracts live in ``test_object_identity_contract.py``.

Every production leg is driven through its real testcase method against
a scriptable fake token at the raw ``C_*`` layer (pattern b): the real
``read_attributes`` two-call protocol and the QC7d raw CK_BBOOL reader
run against the fake, so recipe-layer masking (a ``0x02`` bool byte, a
refusal CKR with leaked bytes) is observable. Fakes only; no provider.
"""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any, NoReturn

import pytest
from _pytest.outcomes import Failed, XFailed
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CK_MECHANISM_INFO,
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_MODULUS_BITS,
    CKA_PUBLIC_EXPONENT,
    CKA_SIGN,
    CKA_SIGN_RECOVER,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VERIFY_RECOVER,
    CKK_EC,
    CKK_EC_EDWARDS,
    CKK_EC_MONTGOMERY,
    CKK_ML_DSA,
    CKO_PRIVATE_KEY,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import test_attribute_defaults as defaults_case
from pkcs11_check.testcases import test_keypair_consistency as pair_case
from pkcs11_check.testcases import test_object as object_case
from tests._skip_assert import assert_skips, assert_xfails

_OK = int(CKR_OK)
_TYPE_INVALID = int(CKR_ATTRIBUTE_TYPE_INVALID)
_SENSITIVE = int(CKR_ATTRIBUTE_SENSITIVE)
_READ_ONLY = int(CKR_ATTRIBUTE_READ_ONLY)
_GENERAL = int(CKR_GENERAL_ERROR)
_NOT_PERMITTED = int(CKR_KEY_FUNCTION_NOT_PERMITTED)
_UNAVAILABLE = int(CK_UNAVAILABLE_INFORMATION)
_VALUE = int(CKA_VALUE)
_DERIVE = int(CKA_DERIVE)
_EC_POINT = int(CKA_EC_POINT)
_MODULUS = int(CKA_MODULUS)
_MODULUS_BITS = int(CKA_MODULUS_BITS)


def _ulong_blob(value: int) -> bytes:
    return int(value).to_bytes(ctypes.sizeof(CK_ULONG), sys.byteorder)


def _decode_template(tmpl: Any, count: int) -> dict[int, bytes]:
    if tmpl is None:
        assert count == 0
        return {}
    decoded: dict[int, bytes] = {}
    for i in range(count):
        attr = tmpl[i]
        alen = int(attr.ulValueLen)
        addr = attr.pValue
        decoded[int(attr.type)] = ctypes.string_at(addr, alen) if addr and alen > 0 else b""
    return decoded


def _write_handle(ptr: Any, handle: int) -> None:
    ctypes.cast(ptr, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value = handle


class _EncodingRaw:
    """Scriptable fake token for the QC7a/QC7b/QC7d production methods."""

    def __init__(self) -> None:
        self.objects: dict[int, dict[int, bytes]] = {}
        self.roles: dict[int, str] = {}
        self.destroyed: list[int] = []
        self.staged: list[int] = []
        self.create_calls: list[dict[int, bytes]] = []
        self.attr_reads: list[int] = []
        self.genpair_calls: list[dict[str, Any]] = []
        self.derive_calls: list[int] = []
        self._next_handle = 100
        self._search: list[int] = []
        # Knobs seeded by individual contracts.
        self.attr_rv_by_role: dict[tuple[str, int], int] = {}
        self.attr_leak_by_role: set[tuple[str, int]] = set()
        self.attr_sentinel_ok_by_role: set[tuple[str, int]] = set()
        self.genpair_queue: list[tuple[dict[int, bytes], dict[int, bytes]]] = []
        self.genpair_bbools: dict[tuple[str, int], bytes] = {}
        self.genpair_pub_value_len: int | None = None
        self.create_overrides: dict[int, bytes] = {}
        self.create_transform: Callable[[dict[int, bytes]], dict[int, bytes]] | None = None
        self.modulus_bits_mode = "derive"  # derive | missing | eight_len | wrong
        self.forbidden_create_mode = "read_only"  # read_only | general | inconsistent | accept
        # O1/O2 knobs for the forbidden-MODULUS_BITS create leg: value
        # written into the output handle on refusal, an object leaked
        # before returning the refusal, and CKR_OK without any object.
        self.forbidden_handle_write: int | None = None
        self.forbidden_leak = "none"  # none | labeled | unlabeled
        self.forbidden_ok_without_object = False
        # R2 knob: on the accepting forbidden create, return CKR_OK with
        # this pre-existing handle and allocate nothing.
        self.forbidden_ok_existing_handle: int | None = None
        # R1 knob: plant an unrelated token object during the refused leg.
        self.forbidden_foreign_delta = False
        self.foreign_delta_handle: int | None = None
        self.refuse_padded_modulus_rv: int | None = None
        self.derive_on_false_claim = "refuse"  # refuse | succeed
        # R3 knobs for the false-claim refusal: mutate the output to the
        # base/foreign handle, or allocate a derived object anyway.
        self.derive_refusal_write = "none"  # none | base | foreign | new | new-silent
        self.derive_refusal_foreign_handle: int | None = None
        self.derive_refusal_new_handle: int | None = None

    def _alloc(self, attrs: dict[int, bytes], role: str) -> int:
        self._next_handle += 1
        handle = self._next_handle
        self.objects[handle] = dict(attrs)
        self.roles[handle] = role
        self.staged.append(handle)
        return handle

    # -- attribute reads -------------------------------------------------
    def C_GetAttributeValue(self, _sh: int, handle: int, tmpl: Any, count: int) -> int:  # noqa: N802
        self.attr_reads.append(int(handle))
        stored = self.objects.get(int(handle))
        assert stored is not None, f"read from unknown handle {handle}"
        role = self.roles.get(int(handle), "")
        row_rvs: list[int] = []
        for i in range(count):
            attr = int(tmpl[i].type)
            cap = int(tmpl[i].ulValueLen)
            addr = tmpl[i].pValue
            blob = stored.get(attr)
            key = (role, attr)
            if key in self.attr_leak_by_role and blob is not None:
                if addr:
                    ctypes.memmove(addr, blob, min(len(blob), cap))
                tmpl[i].ulValueLen = len(blob)
                row_rvs.append(_TYPE_INVALID)
                continue
            if key in self.attr_sentinel_ok_by_role:
                tmpl[i].ulValueLen = _UNAVAILABLE
                row_rvs.append(_OK)
                continue
            scripted = self.attr_rv_by_role.get(key)
            if scripted is not None:
                tmpl[i].ulValueLen = _UNAVAILABLE
                row_rvs.append(scripted)
                continue
            if blob is None:
                tmpl[i].ulValueLen = _UNAVAILABLE
                row_rvs.append(_TYPE_INVALID)
                continue
            if addr:
                ctypes.memmove(addr, blob, min(len(blob), cap))
            tmpl[i].ulValueLen = len(blob)
            row_rvs.append(_OK)
        if _SENSITIVE in row_rvs:
            return _SENSITIVE
        if _TYPE_INVALID in row_rvs:
            return _TYPE_INVALID
        return _OK

    # -- creation ---------------------------------------------------------
    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, handle_ptr: Any) -> int:  # noqa: N802
        if count == 0:
            return int(CKR_TEMPLATE_INCOMPLETE)
        attrs = _decode_template(tmpl, int(count))
        self.create_calls.append(attrs)
        if _MODULUS_BITS in attrs:
            refusal = {
                "read_only": _READ_ONLY,
                "general": _GENERAL,
                "inconsistent": int(CKR_TEMPLATE_INCONSISTENT),
            }.get(self.forbidden_create_mode)
            if refusal is not None:
                if self.forbidden_leak != "none":
                    leak_attrs = dict(attrs)
                    if self.forbidden_leak == "unlabeled":
                        leak_attrs.pop(int(CKA_LABEL), None)
                    self._alloc(leak_attrs, "create")
                if self.forbidden_foreign_delta:
                    foreign_attrs = {
                        int(CKA_LABEL): b"foreign-delta",
                        int(CKA_TOKEN): b"\x01",
                        int(CKA_CLASS): _ulong_blob(int(CKO_PRIVATE_KEY)),
                    }
                    self.foreign_delta_handle = self._alloc(foreign_attrs, "create")
                if self.forbidden_handle_write is not None:
                    _write_handle(handle_ptr, self.forbidden_handle_write)
                return refusal
            if self.forbidden_ok_existing_handle is not None:
                _write_handle(handle_ptr, self.forbidden_ok_existing_handle)
                return _OK  # CKR_OK naming a pre-existing object; nothing created.
            if self.forbidden_ok_without_object:
                return _OK  # CKR_OK, sentinel untouched, nothing created.
            # accept: fall through and create (the seeded defect).
        modulus = attrs.get(_MODULUS)
        if (
            self.refuse_padded_modulus_rv is not None
            and modulus is not None
            and modulus.startswith(b"\x00")
        ):
            return self.refuse_padded_modulus_rv
        stored = dict(attrs)
        if modulus is not None and _MODULUS_BITS not in stored:
            if self.modulus_bits_mode == "derive":
                stored[_MODULUS_BITS] = _ulong_blob(int.from_bytes(modulus, "big").bit_length())
            elif self.modulus_bits_mode == "eight_len":
                stored[_MODULUS_BITS] = _ulong_blob(8 * len(modulus))
            elif self.modulus_bits_mode == "wrong":
                stored[_MODULUS_BITS] = _ulong_blob(1024)
        stored.update(self.create_overrides)
        if self.create_transform is not None:
            stored = self.create_transform(stored)
        handle = self._alloc(stored, "create")
        _write_handle(handle_ptr, handle)
        return _OK

    def C_GenerateKeyPair(  # noqa: N802
        self,
        _sh: int,
        mech: Any,
        pub_tmpl: Any,
        pub_count: int,
        priv_tmpl: Any,
        priv_count: int,
        pub_ptr: Any,
        priv_ptr: Any,
    ) -> int:
        pub_attrs = _decode_template(pub_tmpl, int(pub_count))
        priv_attrs = _decode_template(priv_tmpl, int(priv_count))
        self.genpair_calls.append(
            {"mechanism": int(mech._obj.mechanism), "pub": pub_attrs, "priv": priv_attrs}
        )
        pub_stored = dict(pub_attrs)
        priv_stored = dict(priv_attrs)
        # CKA_MODULUS_BITS in a generation template is an input, not a
        # readback: the provider-derived readback exists only when seeded.
        pub_stored.pop(_MODULUS_BITS, None)
        if self.genpair_queue:
            pub_extra, priv_extra = self.genpair_queue.pop(0)
            pub_stored.update(pub_extra)
            priv_stored.update(priv_extra)
        for (role, attr), blob in self.genpair_bbools.items():
            # Omitted-flag readbacks only: an explicitly templated value wins.
            if role == "pub":
                pub_stored.setdefault(attr, blob)
            elif role == "priv":
                priv_stored.setdefault(attr, blob)
        if self.genpair_pub_value_len is not None:
            pub_stored[_VALUE] = b"\x11" * self.genpair_pub_value_len
        pub = self._alloc(pub_stored, "genpair_pub")
        priv = self._alloc(priv_stored, "genpair_priv")
        _write_handle(pub_ptr, pub)
        _write_handle(priv_ptr, priv)
        return _OK

    def C_GenerateKey(  # noqa: N802
        self, _sh: int, _mech: Any, tmpl: Any, count: int, handle_ptr: Any
    ) -> int:
        handle = self._alloc(_decode_template(tmpl, int(count)), "genkey")
        _write_handle(handle_ptr, handle)
        return _OK

    def C_DestroyObject(self, _sh: int, handle: int) -> int:  # noqa: N802
        self.destroyed.append(int(handle))
        self.objects.pop(int(handle), None)
        return _OK

    def C_GetMechanismInfo(self, _slot: int, _mech: int, info_ptr: Any) -> int:  # noqa: N802
        info = ctypes.cast(info_ptr, ctypes.POINTER(CK_MECHANISM_INFO)).contents
        info.ulMinKeySize = 1024
        info.ulMaxKeySize = 4096
        info.flags = 0
        return _OK

    # -- search (label inventory) -----------------------------------------
    def C_FindObjectsInit(self, _sh: int, tmpl: Any, count: int) -> int:  # noqa: N802
        wanted = _decode_template(tmpl, int(count))
        label = wanted.get(int(CKA_LABEL))
        self._search = [
            handle
            for handle, attrs in self.objects.items()
            if label is None or attrs.get(int(CKA_LABEL)) == label
        ]
        return _OK

    def C_FindObjects(self, _sh: int, handles: Any, max_count: int, found_ptr: Any) -> int:  # noqa: N802
        take = self._search[: int(max_count)]
        for i, handle in enumerate(take):
            handles[i] = handle
        ctypes.cast(found_ptr, ctypes.POINTER(CK_ULONG)).contents.value = len(take)
        self._search = self._search[len(take) :]
        return _OK

    def C_FindObjectsFinal(self, _sh: int) -> int:  # noqa: N802
        return _OK

    # -- derive -------------------------------------------------------------
    def C_DeriveKey(  # noqa: N802
        self, _sh: int, _mech: Any, base: int, tmpl: Any, count: int, handle_ptr: Any
    ) -> int:
        self.derive_calls.append(int(base))
        attrs = _decode_template(tmpl, int(count))
        stored = self.objects.get(int(base), {})
        if stored.get(_DERIVE) == b"\x01":
            derived = self._alloc({**attrs, _VALUE: b"\x22" * 32}, "derived")
            _write_handle(handle_ptr, derived)
            return _OK
        if self.derive_on_false_claim == "succeed":
            derived = self._alloc({**attrs, _VALUE: b"\x22" * 32}, "derived")
            _write_handle(handle_ptr, derived)
            return _OK
        if self.derive_refusal_write == "base":
            _write_handle(handle_ptr, int(base))
        elif (
            self.derive_refusal_write == "foreign"
            and self.derive_refusal_foreign_handle is not None
        ):
            _write_handle(handle_ptr, self.derive_refusal_foreign_handle)
        elif self.derive_refusal_write in ("new", "new-silent"):
            new_handle = self._alloc({**attrs, _VALUE: b"\x22" * 32}, "derived")
            self.derive_refusal_new_handle = new_handle
            if self.derive_refusal_write == "new":
                _write_handle(handle_ptr, new_handle)
        return _NOT_PERMITTED


@pytest.fixture(autouse=True)
def _clear_classifications() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _rs(fake: _EncodingRaw) -> SimpleNamespace:
    return SimpleNamespace(
        raw=fake,
        sh=7,
        slot_id=0,
        has_mechanism=lambda *_a: True,
        has_mechanism_flag=lambda *_a: True,
    )


def _assert_cleanup(fake: _EncodingRaw) -> None:
    assert sorted(fake.destroyed) == sorted(fake.staged), (fake.destroyed, fake.staged)


def _records() -> list[Any]:
    return C.get_records()


# --- QC7a: absent CKA_VALUE inverse oracle (#1-#3) ------------------------


@pytest.mark.parametrize("family", ["rsa", "ec", "edwards", "montgomery"])
def test_public_value_type_invalid_passes(family: str) -> None:
    fake = _EncodingRaw()
    object_case.TestAttributeValueEncodings().test_public_value_absent(_rs(fake), family)
    assert _records() == []
    _assert_cleanup(fake)


def _generated(family: str) -> tuple[Any, dict[int, bytes]]:
    """A key pair of our own, and what its public key object holds."""
    if family == "rsa":
        key: Any = rsa.generate_private_key(65537, 2048)
        n = key.public_key().public_numbers().n
        return key, {_MODULUS: n.to_bytes(256, "big"), int(CKA_PUBLIC_EXPONENT): b"\x01\x00\x01"}
    if family == "ec":
        key = ec.generate_private_key(ec.SECP256R1())
        point = key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return key, {_EC_POINT: b"\x04\x41" + point}
    made = {
        "edwards": ed25519.Ed25519PrivateKey,
        "ed448": ed448.Ed448PrivateKey,
        "montgomery": x25519.X25519PrivateKey,
        "x448": x448.X448PrivateKey,
    }
    key = made[family].generate()
    return key, {_EC_POINT: key.public_key().public_bytes_raw()}


def _spki(key: Any) -> bytes:
    blob: bytes = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return blob


def _pkcs8(key: Any) -> bytes:
    blob: bytes = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return blob


def _raw_private(key: Any) -> bytes:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.private_numbers().private_value.to_bytes(32, "big")
    if isinstance(key, rsa.RSAPrivateKey):
        return key.private_numbers().d.to_bytes(256, "big")
    raw: bytes = key.private_bytes_raw()
    return raw


def _show(family: str, public: dict[int, bytes], value: bytes) -> NoReturn:
    """Judge a public key that shows ``value``; its records never hold the value."""
    fake = _EncodingRaw()
    fake.genpair_queue = [({**public, _VALUE: value}, {})]
    family = {"ed448": "edwards", "x448": "montgomery"}.get(family, family)
    try:
        object_case.TestAttributeValueEncodings().test_public_value_absent(_rs(fake), family)
    finally:
        _assert_cleanup(fake)
        assert value == b"" or not any(
            text in repr(record) for record in _records() for text in (repr(value), value.hex())
        )
    raise AssertionError("a shown CKA_VALUE is never a pass")


_FAMILIES = ["rsa", "ec", "edwards", "ed448", "montgomery", "x448"]


@pytest.mark.parametrize("family", _FAMILIES)
def test_public_data_in_the_value_of_a_public_key_is_a_deviation(family: str) -> None:
    key, public = _generated(family)
    shown = [_spki(key)]
    if family == "rsa":
        shown += [public[_MODULUS], b"\x00" + public[_MODULUS]]
        shown += [
            key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.PKCS1
            )
        ]
    elif family == "ec":
        point = public[_EC_POINT][2:]
        compressed = key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
        )
        shown += [point, public[_EC_POINT], point[1:], compressed]
    else:
        point = public[_EC_POINT]
        shown += [point, bytes([4, len(point)]) + point, bytes([3, len(point) + 1, 0]) + point]
    for value in shown:
        with pytest.raises(XFailed, match="public data of this key"):
            _show(family, public, value)
        assert _records()[-1].reason == "honest_deviation"


@pytest.mark.parametrize("family", _FAMILIES)
def test_private_data_in_the_value_of_a_public_key_fails(family: str) -> None:
    key, public = _generated(family)
    raw = _raw_private(key)
    shown = [raw, _pkcs8(key)]
    if family == "rsa":
        prime = key.private_numbers().p.to_bytes(128, "big")
        shown += [prime, b"header" + prime + b"trailer"]
    else:
        shown += [b"\x04" + bytes([len(raw)]) + raw, public[_EC_POINT] + raw]
    for value in shown:
        with pytest.raises(Failed, match="data of a private key"):
            _show(family, public, value)
        assert (_records()[-1].reason, _records()[-1].kind) == ("self_contradiction", "policy")


@pytest.mark.parametrize("family", _FAMILIES)
def test_another_public_key_in_the_value_of_a_public_key_fails(family: str) -> None:
    _key, public = _generated(family)
    other, _public = _generated(family)
    with pytest.raises(Failed, match="another public key"):
        _show(family, public, _spki(other))
    assert _records()[-1].reason == "wrong_result"


@pytest.mark.parametrize("family", _FAMILIES)
@pytest.mark.parametrize("known", [True, False], ids=["known-key", "unreadable-key"])
def test_a_value_that_cannot_be_decided_says_so(family: str, known: bool) -> None:
    key, public = _generated(family)
    value = b"some text of 32 bytes, no key at" if known else _spki(key)
    with pytest.raises(XFailed, match="could not be decided"):
        _show(family, public if known else {}, value)


@pytest.mark.parametrize("family", _FAMILIES)
def test_a_private_key_is_found_without_the_public_attributes(family: str) -> None:
    key, _public = _generated(family)
    with pytest.raises(Failed, match="data of a private key"):
        _show(family, {}, _pkcs8(key))


def test_ec_public_value_type_invalid_passes() -> None:
    test_public_value_type_invalid_passes("ec")


def test_public_value_type_invalid_with_leaked_bytes_fails() -> None:
    fake = _EncodingRaw()
    fake.genpair_queue = [({_VALUE: b"\x30\x59leaked-spki-bytes"}, {})]
    fake.attr_leak_by_role = {("genpair_pub", _VALUE)}
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_public_value_absent(_rs(fake), "rsa")
    assert any(rec.reason == "self_contradiction" for rec in _records())
    _assert_cleanup(fake)


def test_public_value_sentinel_without_ckr_passes() -> None:
    fake = _EncodingRaw()
    fake.attr_sentinel_ok_by_role = {("genpair_pub", _VALUE)}
    object_case.TestAttributeValueEncodings().test_public_value_absent(_rs(fake), "ec")
    _assert_cleanup(fake)


def test_public_value_retry_refusal_after_partial_stays_visible() -> None:
    """R14-1: a marked retry refusal gets no absence credit (no silent pass)."""

    class _FlakyRaw(_EncodingRaw):
        def __init__(self) -> None:
            super().__init__()
            self.value_reads = 0

        def C_GetAttributeValue(  # noqa: N802
            self, _sh: int, handle: int, tmpl: Any, count: int
        ) -> int:
            if int(count) == 1 and int(tmpl[0].type) == _VALUE:
                self.value_reads += 1
                if self.value_reads <= 2:
                    tmpl[0].ulValueLen = 3
                    if tmpl[0].pValue:
                        ctypes.memset(tmpl[0].pValue, 0x66, 1)
                    return _OK
                tmpl[0].ulValueLen = _UNAVAILABLE
                return _TYPE_INVALID
            return super().C_GetAttributeValue(_sh, handle, tmpl, count)

    fake = _FlakyRaw()
    assert_xfails(
        object_case.TestAttributeValueEncodings().test_public_value_absent,
        _rs(fake),
        "rsa",
    )
    assert any(
        rec.detail is not None and rec.detail.get("unproved_delivery") is True for rec in _records()
    )
    assert any(rec.actual_ckr == "CKR_ATTRIBUTE_TYPE_INVALID" for rec in _records())
    _assert_cleanup(fake)


# --- QC7a: DSA / DH raw Y (#4) ---------------------------------------------


def _dsa_spki_transform(stored: dict[int, bytes]) -> dict[int, bytes]:
    from pkcs11_check.raw.types_std import CKA_BASE, CKA_CLASS, CKA_PRIME, CKA_SUBPRIME

    out = dict(stored)
    if out.get(int(CKA_CLASS)) == _ulong_blob(2):  # CKO_PUBLIC_KEY
        numbers = dsa.DSAPublicNumbers(
            y=int.from_bytes(out[_VALUE], "big"),
            parameter_numbers=dsa.DSAParameterNumbers(
                p=int.from_bytes(out[int(CKA_PRIME)], "big"),
                q=int.from_bytes(out[int(CKA_SUBPRIME)], "big"),
                g=int.from_bytes(out[int(CKA_BASE)], "big"),
            ),
        )
        out[_VALUE] = numbers.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    return out


def test_dsa_public_value_raw_y_passes() -> None:
    fake = _EncodingRaw()
    object_case.TestAttributeValueEncodings().test_dsa_public_value_is_raw_y(_rs(fake))
    _assert_cleanup(fake)


def test_dsa_public_value_der_wrapped_is_not_raw() -> None:
    fake = _EncodingRaw()
    fake.create_transform = _dsa_spki_transform
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_dsa_public_value_is_raw_y(_rs(fake))
    assert any(rec.reason == "wrong_result" for rec in _records())
    _assert_cleanup(fake)


def test_dh_public_value_raw_y_passes() -> None:
    fake = _EncodingRaw()
    object_case.TestAttributeValueEncodings().test_dh_public_value_is_raw_y(_rs(fake))
    _assert_cleanup(fake)


def test_dh_public_value_leading_zero_padding_passes() -> None:
    fake = _EncodingRaw()

    def _pad(stored: dict[int, bytes]) -> dict[int, bytes]:
        from pkcs11_check.raw.types_std import CKA_CLASS

        out = dict(stored)
        if out.get(int(CKA_CLASS)) == _ulong_blob(2) and _VALUE in out:
            out[_VALUE] = b"\x00" + out[_VALUE]
        return out

    fake.create_transform = _pad
    object_case.TestAttributeValueEncodings().test_dh_public_value_is_raw_y(_rs(fake))
    _assert_cleanup(fake)


# --- QC7a: PQC public lengths ----------------------------------------------


@pytest.mark.parametrize(
    ("family", "expected_len"),
    [("ml_dsa_44", 1312), ("ml_kem_512", 800), ("slh_dsa_sha2_128s", 32)],
)
def test_pqc_public_value_length_passes(family: str, expected_len: int) -> None:
    fake = _EncodingRaw()
    fake.genpair_pub_value_len = expected_len
    object_case.TestAttributeValueEncodings().test_pqc_public_value_raw_lengths(_rs(fake), family)
    _assert_cleanup(fake)


@pytest.mark.parametrize(
    ("family", "expected_len"),
    [("ml_dsa_44", 1312), ("ml_kem_512", 800), ("slh_dsa_sha2_128s", 32)],
)
def test_pqc_public_value_der_length_fails(family: str, expected_len: int) -> None:
    fake = _EncodingRaw()
    fake.genpair_pub_value_len = expected_len + 24  # SPKI-wrapped length shape
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_pqc_public_value_raw_lengths(
            _rs(fake), family
        )
    _assert_cleanup(fake)


def test_pqc_public_value_missing_is_recorded() -> None:
    fake = _EncodingRaw()
    assert_xfails(
        object_case.TestAttributeValueEncodings().test_pqc_public_value_raw_lengths,
        _rs(fake),
        "ml_dsa_44",
    )
    assert any(rec.reason == "honest_deviation" for rec in _records())
    _assert_cleanup(fake)


# --- QC7a: private raw known material (#5, #6) ------------------------------


@pytest.mark.parametrize("family", ["ec", "edwards", "montgomery", "ml_dsa_44"])
def test_private_value_raw_known_material_passes(family: str) -> None:
    fake = _EncodingRaw()
    object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material(
        _rs(fake), family
    )
    _assert_cleanup(fake)


def _ec_pkcs8_transform(stored: dict[int, bytes]) -> dict[int, bytes]:
    out = dict(stored)
    scalar = out.get(_VALUE, b"")
    if len(scalar) == 32:
        key = ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP256R1())
        out[_VALUE] = key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    return out


def test_ec_private_value_pkcs8_fails_when_unsealed() -> None:
    fake = _EncodingRaw()
    fake.create_transform = _ec_pkcs8_transform
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material(
            _rs(fake), "ec"
        )
    assert any(rec.reason == "wrong_result" for rec in _records())
    _assert_cleanup(fake)


def test_ec_private_value_sensitive_refusal_after_unsealed_claim_fails() -> None:
    fake = _EncodingRaw()
    fake.attr_rv_by_role = {("create", _VALUE): _SENSITIVE}
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material(
            _rs(fake), "ec"
        )
    _assert_cleanup(fake)


def _minimal_scalar_transform(stored: dict[int, bytes]) -> dict[int, bytes]:
    """Model a minimal-encoding provider: strip leading zeros on store."""
    out = dict(stored)
    scalar = out.get(_VALUE)
    if scalar is not None:
        out[_VALUE] = scalar.lstrip(b"\x00") or b"\x00"
    return out


def test_ec_private_value_minimal_encoding_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    """A minimal-encoded P-256 scalar reads back by integer value (fw#95)."""
    small = int.from_bytes(b"\x00" + bytes(range(1, 32)), "big")
    key = ec.derive_private_key(small, ec.SECP256R1())
    monkeypatch.setattr(ec, "generate_private_key", lambda curve: key)
    fake = _EncodingRaw()
    fake.create_transform = _minimal_scalar_transform
    object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material(
        _rs(fake), "ec"
    )
    _assert_cleanup(fake)


def test_edwards_private_value_minimal_encoding_still_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Minimal-encoding is EC-only: stripped Edwards seeds still fail (fw#95)."""
    from cryptography.hazmat.primitives.asymmetric import ed25519

    seed = b"\x00" + bytes(range(1, 32))
    key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    monkeypatch.setattr(ed25519.Ed25519PrivateKey, "generate", staticmethod(lambda: key))
    fake = _EncodingRaw()
    fake.create_transform = _minimal_scalar_transform
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material(
            _rs(fake), "edwards"
        )
    _assert_cleanup(fake)


def test_private_value_claim_overridden_is_not_judged() -> None:
    from pkcs11_check.raw.types_std import CKA_SENSITIVE

    fake = _EncodingRaw()
    fake.create_overrides = {int(CKA_SENSITIVE): b"\x01"}
    fake.attr_rv_by_role = {("create", _VALUE): _SENSITIVE}
    assert_xfails(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        _rs(fake),
        "ec",
    )
    assert any(rec.reason == "honest_deviation" for rec in _records())
    _assert_cleanup(fake)


class _CurveRefusalRaw(_EncodingRaw):
    """Refuse creates for one key type with a scripted RV (fw#93)."""

    def __init__(
        self,
        key_type: int,
        rv: int,
        *,
        only_if: Any = None,
        alt_only_if: Any = None,
        alt_rv: int | None = None,
        refuse_genpair: bool = True,
        genpair_rv: int | None = None,
        genpair_rv_for: Any = None,
    ) -> None:
        super().__init__()
        self._refuse_key_type = key_type
        self._refuse_rv = rv
        self._only_if = only_if
        self._alt_only_if = alt_only_if
        self._alt_rv = alt_rv
        self._refuse_genpair = refuse_genpair
        self._genpair_rv = genpair_rv
        self._genpair_rv_for = genpair_rv_for
        # Every C_GenerateKeyPair entry, refused or served (genpair_calls
        # only records served allocations in the base class).
        self.genpair_attempts = 0

    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, handle_ptr: Any) -> int:  # noqa: N802
        if int(count) > 0:
            attrs = _decode_template(tmpl, int(count))
            if attrs.get(int(CKA_KEY_TYPE)) == _ulong_blob(self._refuse_key_type):
                if self._only_if is None or self._only_if(attrs):
                    self.create_calls.append(attrs)
                    return self._refuse_rv
                if (
                    self._alt_only_if is not None
                    and self._alt_rv is not None
                    and self._alt_only_if(attrs)
                ):
                    self.create_calls.append(attrs)
                    return self._alt_rv
        return super().C_CreateObject(_sh, tmpl, count, handle_ptr)

    def C_GenerateKeyPair(  # noqa: N802
        self,
        _sh: int,
        _mech: Any,
        pub_tmpl: Any,
        pub_count: int,
        priv_tmpl: Any,
        priv_count: int,
        pub_ptr: Any,
        priv_ptr: Any,
    ) -> int:
        # The R2-6 baseline consults generation on the same curve: a fake
        # modeling a genuinely unsupported curve refuses both legs.
        self.genpair_attempts += 1
        if self._genpair_rv_for is not None:
            pub_attrs = _decode_template(pub_tmpl, int(pub_count))
            scripted = self._genpair_rv_for(pub_attrs)
            if scripted is not None:
                return int(scripted)
        elif self._refuse_genpair:
            return self._genpair_rv if self._genpair_rv is not None else self._refuse_rv
        return super().C_GenerateKeyPair(
            _sh, _mech, pub_tmpl, pub_count, priv_tmpl, priv_count, pub_ptr, priv_ptr
        )


def test_montgomery_import_curve_refusal_skips() -> None:
    """Curve refusal on Montgomery import+baseline skips: unsupported (fw#93, R2-6)."""
    fake = _CurveRefusalRaw(int(CKK_EC_MONTGOMERY), int(CKR_CURVE_NOT_SUPPORTED))
    assert_skips(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        _rs(fake),
        "montgomery",
    )
    _assert_cleanup(fake)


def test_ec_import_curve_refusal_skips() -> None:
    """Curve refusal on EC import+baseline skips as well (fw#93, R2-6)."""
    fake = _CurveRefusalRaw(int(CKK_EC), int(CKR_CURVE_NOT_SUPPORTED))
    assert_skips(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        _rs(fake),
        "ec",
    )
    _assert_cleanup(fake)


def test_montgomery_import_general_error_xfails_not_skips() -> None:
    """General failures stay loud: KEYPAIR-set RVs xfail, never skip (fw#93)."""
    fake = _CurveRefusalRaw(int(CKK_EC_MONTGOMERY), int(CKR_GENERAL_ERROR))
    assert_xfails(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        _rs(fake),
        "montgomery",
    )
    _assert_cleanup(fake)


def test_montgomery_import_function_failed_xfails_not_skips() -> None:
    """Function failure on Montgomery import xfails, never skips (fw#93)."""
    fake = _CurveRefusalRaw(int(CKK_EC_MONTGOMERY), int(CKR_FUNCTION_FAILED))
    assert_xfails(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        _rs(fake),
        "montgomery",
    )
    _assert_cleanup(fake)


def test_mldsa44_import_attribute_type_invalid_skips() -> None:
    """ML-DSA-44 import refused as unknown attributes skips (fw#93)."""
    fake = _CurveRefusalRaw(int(CKK_ML_DSA), int(CKR_ATTRIBUTE_TYPE_INVALID))
    assert_skips(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        _rs(fake),
        "ml_dsa_44",
    )
    _assert_cleanup(fake)


def test_montgomery_import_without_mechanism_skips() -> None:
    """No advertised family mechanism skips before attempting the import (fw#93)."""
    fake = _EncodingRaw()
    rs = SimpleNamespace(
        raw=fake,
        sh=7,
        slot_id=0,
        has_mechanism=lambda *_a: False,
        has_mechanism_flag=lambda *_a: False,
    )
    assert_skips(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        rs,
        "montgomery",
    )
    _assert_cleanup(fake)


@pytest.mark.parametrize(
    "family,key_type",
    [
        ("ec", int(CKK_EC)),
        ("edwards", int(CKK_EC_EDWARDS)),
        ("montgomery", int(CKK_EC_MONTGOMERY)),
    ],
)
def test_import_curve_refusal_with_working_baseline_reraises(family: str, key_type: int) -> None:
    """R2-6: import refusal with a working gen baseline stays loud."""
    from pkcs11_check.raw.rv import CkrAssertionError

    fake = _CurveRefusalRaw(key_type, int(CKR_CURVE_NOT_SUPPORTED), refuse_genpair=False)
    with pytest.raises(CkrAssertionError, match="baseline"):
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material(
            _rs(fake), family
        )
    assert len(fake.genpair_calls) == 1
    _assert_cleanup(fake)


@pytest.mark.parametrize(
    "family,key_type",
    [
        ("ec", int(CKK_EC)),
        ("edwards", int(CKK_EC_EDWARDS)),
        ("montgomery", int(CKK_EC_MONTGOMERY)),
    ],
)
def test_import_curve_refusal_with_refused_baseline_skips(family: str, key_type: int) -> None:
    """R2-6: baseline refusal confirms absence (skip names the baseline)."""
    fake = _CurveRefusalRaw(key_type, int(CKR_CURVE_NOT_SUPPORTED))
    assert_skips(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        _rs(fake),
        family,
        match="baseline",
    )
    # R4-6: the baseline is one raw same-curve attempt (no wrapper retries).
    assert fake.genpair_attempts == 1
    _assert_cleanup(fake)


@pytest.mark.parametrize(
    "family,key_type",
    [
        ("ec", int(CKK_EC)),
        ("edwards", int(CKK_EC_EDWARDS)),
        ("montgomery", int(CKK_EC_MONTGOMERY)),
    ],
)
def test_import_curve_refusal_with_undefined_baseline_rv_reraises(
    family: str, key_type: int
) -> None:
    """R4-5: an undefined baseline RV never confirms absence (loud, exact RV)."""
    from pkcs11_check.raw.rv import CkrAssertionError

    fake = _CurveRefusalRaw(key_type, int(CKR_CURVE_NOT_SUPPORTED), genpair_rv=0x00FFFFFF)
    with pytest.raises(CkrAssertionError, match="0x00ffffff"):
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material(
            _rs(fake), family
        )
    _assert_cleanup(fake)


@pytest.mark.parametrize(
    "family,key_type",
    [
        ("ec", int(CKK_EC)),
        ("edwards", int(CKK_EC_EDWARDS)),
        ("montgomery", int(CKK_EC_MONTGOMERY)),
    ],
)
def test_import_undefined_rv_never_consults_baseline(family: str, key_type: int) -> None:
    """R4-5: a non-explicit primary refusal stays loud without a baseline call."""
    from pkcs11_check.raw.rv import CkrAssertionError

    fake = _CurveRefusalRaw(key_type, 0x00FFFFFF)
    with pytest.raises(CkrAssertionError, match="0x00ffffff"):
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material(
            _rs(fake), family
        )
    assert fake.genpair_attempts == 0
    _assert_cleanup(fake)


@pytest.mark.parametrize(
    "family,key_type,gen_mechs",
    [
        ("ec", int(CKK_EC), ("EC_KEY_PAIR_GEN", "ECDSA_KEY_PAIR_GEN")),
        ("edwards", int(CKK_EC_EDWARDS), ("EC_EDWARDS_KEY_PAIR_GEN",)),
        ("montgomery", int(CKK_EC_MONTGOMERY), ("EC_MONTGOMERY_KEY_PAIR_GEN",)),
    ],
)
def test_import_curve_refusal_without_gen_mechanism_xfails_inconclusive(
    family: str, key_type: int, gen_mechs: tuple[str, ...]
) -> None:
    """R5-3: unadvertised generation makes the import refusal inconclusive."""
    from types import SimpleNamespace

    fake = _CurveRefusalRaw(
        key_type, int(CKR_CURVE_NOT_SUPPORTED), genpair_rv=int(CKR_MECHANISM_INVALID)
    )
    rs = SimpleNamespace(
        raw=fake,
        sh=7,
        slot_id=0,
        has_mechanism=lambda name: name not in gen_mechs,
        has_mechanism_flag=lambda *_a: True,
    )
    assert_xfails(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        rs,
        family,
        match="inconclusive",
    )
    assert fake.genpair_attempts == 0
    inconclusive = [rec for rec in _records() if "inconclusive" in (rec.summary or "")]
    assert len(inconclusive) == 1
    # R6-4: the RV belongs to the import that returned it, not the baseline.
    assert inconclusive[0].operation == "C_CreateObject"
    assert inconclusive[0].actual_ckr == "CKR_CURVE_NOT_SUPPORTED"
    _assert_cleanup(fake)


def test_montgomery_baseline_ignores_other_curve() -> None:
    """R4-6: an X448 success never credits an X25519 import baseline (skip)."""
    from pkcs11_check.raw.ec import encode_named_curve_parameters

    x25519_params = encode_named_curve_parameters("x25519")

    def _refuse_x25519_only(pub_attrs: dict[int, bytes]) -> int | None:
        if pub_attrs.get(int(CKA_EC_PARAMS)) == x25519_params:
            return int(CKR_CURVE_NOT_SUPPORTED)
        return None

    fake = _CurveRefusalRaw(
        int(CKK_EC_MONTGOMERY),
        int(CKR_CURVE_NOT_SUPPORTED),
        genpair_rv_for=_refuse_x25519_only,
    )
    assert_skips(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        _rs(fake),
        "montgomery",
        match="baseline",
    )
    # Only X25519 is attempted; X448 is never touched.
    assert fake.genpair_attempts == 1
    _assert_cleanup(fake)


def test_mldsa44_import_minimal_baseline_works_reraises() -> None:
    """R2-6: ML-DSA refusal with a working minimal template stays loud."""
    from pkcs11_check.raw.rv import CkrAssertionError

    fake = _CurveRefusalRaw(
        int(CKK_ML_DSA),
        int(CKR_ATTRIBUTE_TYPE_INVALID),
        only_if=lambda attrs: int(CKA_SIGN) in attrs,
    )
    with pytest.raises(CkrAssertionError, match="baseline"):
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material(
            _rs(fake), "ml_dsa_44"
        )
    _assert_cleanup(fake)


def test_mldsa44_import_minimal_baseline_refused_skips() -> None:
    """R2-6: minimal-template refusal confirms absence (skip names the baseline)."""
    fake = _CurveRefusalRaw(int(CKK_ML_DSA), int(CKR_ATTRIBUTE_TYPE_INVALID))
    assert_skips(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        _rs(fake),
        "ml_dsa_44",
        match="baseline",
    )
    _assert_cleanup(fake)


def test_mldsa44_import_unexpected_baseline_rv_reraises() -> None:
    """R4-5: a non-explicit minimal-template RV never confirms absence (loud)."""
    from pkcs11_check.raw.rv import CkrAssertionError

    fake = _CurveRefusalRaw(
        int(CKK_ML_DSA),
        int(CKR_ATTRIBUTE_TYPE_INVALID),
        only_if=lambda attrs: int(CKA_SIGN) in attrs,
        alt_only_if=lambda attrs: int(CKA_SIGN) not in attrs,
        alt_rv=0x00FFFFFF,
    )
    with pytest.raises(CkrAssertionError, match="0x00ffffff"):
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material(
            _rs(fake), "ml_dsa_44"
        )
    _assert_cleanup(fake)


def test_mldsa44_import_undefined_rv_never_consults_baseline() -> None:
    """R4-5: a non-explicit primary refusal stays loud without a baseline call."""
    from pkcs11_check.raw.rv import CkrAssertionError

    fake = _CurveRefusalRaw(int(CKK_ML_DSA), 0x00FFFFFF)
    with pytest.raises(CkrAssertionError, match="0x00ffffff"):
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material(
            _rs(fake), "ml_dsa_44"
        )
    # Exactly one create: the primary. A non-shape RV propagates at once.
    assert len(fake.create_calls) == 1
    _assert_cleanup(fake)


def test_mldsa44_import_unavailable_baseline_xfails_inconclusive() -> None:
    """R4-5: a baseline that cannot run is inconclusive, never absence."""
    fake = _CurveRefusalRaw(
        int(CKK_ML_DSA),
        int(CKR_ATTRIBUTE_TYPE_INVALID),
        only_if=lambda attrs: int(CKA_SIGN) in attrs,
        alt_only_if=lambda attrs: int(CKA_SIGN) not in attrs,
        alt_rv=int(CKR_FUNCTION_NOT_SUPPORTED),
    )
    assert_xfails(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        _rs(fake),
        "ml_dsa_44",
        match="inconclusive",
    )
    _assert_cleanup(fake)


# --- QC7a: generated/imported equivalence (#7) -------------------------------


def test_generated_imported_private_value_equivalent_passes() -> None:
    fake = _EncodingRaw()
    scalar = b"\x01" + b"\x07" * 31
    fake.genpair_queue = [({_EC_POINT: _p256_point_for(scalar)}, {_VALUE: scalar})]
    object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent(
        _rs(fake)
    )
    _assert_cleanup(fake)


def test_generated_imported_private_value_mismatch_fails() -> None:
    fake = _EncodingRaw()
    scalar = b"\x01" + b"\x07" * 31
    sec1 = ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP256R1()).private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    fake.genpair_queue = [({}, {_VALUE: sec1})]
    fake.create_transform = _ec_pkcs8_transform
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent(
            _rs(fake)
        )
    _assert_cleanup(fake)


def test_generated_scalar_minimal_length_passes() -> None:
    """A 31-byte generated P-256 scalar passes the generated leg (fw#95)."""
    fake = _EncodingRaw()
    scalar = bytes(range(1, 32))
    fake.genpair_queue = [({_EC_POINT: _p256_point_for(scalar)}, {_VALUE: scalar})]
    object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent(
        _rs(fake)
    )
    _assert_cleanup(fake)


def test_generated_scalar_overlong_still_fails() -> None:
    """A 33-byte generated value still fails (fw#95)."""
    fake = _EncodingRaw()
    fake.genpair_queue = [({}, {_VALUE: bytes(range(1, 34))})]
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent(
            _rs(fake)
        )
    _assert_cleanup(fake)


def test_generated_scalar_at_or_above_curve_order_fails() -> None:
    """A generated scalar >= P-256 order fails: range is part of validity (fw#95)."""
    fake = _EncodingRaw()
    fake.genpair_queue = [({}, {_VALUE: b"\xff" * 32})]
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent(
            _rs(fake)
        )
    _assert_cleanup(fake)


def test_generated_zero_scalar_fails() -> None:
    """A zero generated scalar fails (fw#95)."""
    fake = _EncodingRaw()
    fake.genpair_queue = [({}, {_VALUE: b"\x00" * 32})]
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent(
            _rs(fake)
        )
    _assert_cleanup(fake)


def _p256_point_for(scalar: bytes) -> bytes:
    """DER-OCTET P-256 public point derived from a scalar (test helper)."""
    nums = (
        ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP256R1())
        .public_key()
        .public_numbers()
    )
    raw_point = b"\x04" + nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")
    return b"\x04\x41" + raw_point


def test_generated_scalar_matching_public_point_passes() -> None:
    """F8: scalar deriving the generated point passes the binding check."""
    scalar = b"\x01" + b"\x07" * 31
    fake = _EncodingRaw()
    fake.genpair_queue = [({_EC_POINT: _p256_point_for(scalar)}, {_VALUE: scalar})]
    object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent(
        _rs(fake)
    )
    _assert_cleanup(fake)


def test_generated_scalar_public_mismatch_fails() -> None:
    """F8: scalar not deriving the generated point fails (key confusion caught)."""
    scalar_a = b"\x01" + b"\x07" * 31
    scalar_b = b"\x02" + b"\x07" * 31
    fake = _EncodingRaw()
    fake.genpair_queue = [({_EC_POINT: _p256_point_for(scalar_a)}, {_VALUE: scalar_b})]
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent(
            _rs(fake)
        )
    _assert_cleanup(fake)


def test_generated_scalar_undecodable_point_fails() -> None:
    """F8: undecodable points fail (garbage is assessed broken, per precedent)."""
    scalar = b"\x01" + b"\x07" * 31
    fake = _EncodingRaw()
    fake.genpair_queue = [({_EC_POINT: b"garbage"}, {_VALUE: scalar})]
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent(
            _rs(fake)
        )
    _assert_cleanup(fake)


def test_generated_scalar_compressed_mismatch_fails() -> None:
    """F8: binding sees compressed encodings too (no silent pass)."""
    scalar_a = b"\x01" + b"\x07" * 31
    scalar_b = b"\x02" + b"\x07" * 31
    nums_a = (
        ec.derive_private_key(int.from_bytes(scalar_a, "big"), ec.SECP256R1())
        .public_key()
        .public_numbers()
    )
    compressed_a = (b"\x02" if nums_a.y % 2 == 0 else b"\x03") + nums_a.x.to_bytes(32, "big")
    fake = _EncodingRaw()
    fake.genpair_queue = [({_EC_POINT: b"\x04\x21" + compressed_a}, {_VALUE: scalar_b})]
    with pytest.raises(Failed):
        object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent(
            _rs(fake)
        )
    _assert_cleanup(fake)


def test_generated_scalar_compressed_match_passes() -> None:
    """F8 control: matching compressed points pass the binding check."""
    scalar = b"\x01" + b"\x07" * 31
    nums = (
        ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP256R1())
        .public_key()
        .public_numbers()
    )
    compressed = (b"\x02" if nums.y % 2 == 0 else b"\x03") + nums.x.to_bytes(32, "big")
    fake = _EncodingRaw()
    fake.genpair_queue = [({_EC_POINT: b"\x04\x21" + compressed}, {_VALUE: scalar})]
    object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent(
        _rs(fake)
    )
    _assert_cleanup(fake)


def test_generated_scalar_absent_point_records_deviation() -> None:
    """R4-8: an omitted generated point deviates, never silently passes binding."""
    scalar = b"\x01" + b"\x07" * 31
    fake = _EncodingRaw()
    fake.genpair_queue = [({}, {_VALUE: scalar})]
    fake.attr_rv_by_role = {("genpair_pub", _EC_POINT): _TYPE_INVALID}
    assert_xfails(
        object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent,
        _rs(fake),
        match="unavailable",
    )
    assert any(
        rec.reason == "honest_deviation"
        and rec.detail is not None
        and rec.detail.get("attribute", {}).get("id") == _EC_POINT
        for rec in _records()
    )
    _assert_cleanup(fake)


def test_generated_scalar_sentinel_point_reuses_single_deviation() -> None:
    """R5-4: sentinel-shaped absence reuses its record; no invented CKR."""
    scalar = b"\x01" + b"\x07" * 31
    fake = _EncodingRaw()
    fake.genpair_queue = [({}, {_VALUE: scalar})]
    fake.attr_sentinel_ok_by_role = {("genpair_pub", _EC_POINT)}
    assert_xfails(
        object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent,
        _rs(fake),
        match="unavailable",
    )
    point_deviations = [
        rec
        for rec in _records()
        if rec.detail is not None and rec.detail.get("attribute", {}).get("id") == _EC_POINT
    ]
    assert len(point_deviations) == 1
    assert point_deviations[0].actual_ckr != "CKR_ATTRIBUTE_TYPE_INVALID"
    assert point_deviations[0].detail.get("producer_operation") == "C_GenerateKeyPair"
    _assert_cleanup(fake)


def _value_deviations() -> list[Any]:
    return [
        rec
        for rec in _records()
        if rec.detail is not None and rec.detail.get("attribute", {}).get("id") == _VALUE
    ]


def test_known_material_value_sentinel_reuses_single_deviation() -> None:
    """R6-2: sentinel VALUE on known-material import judges once, no invented CKR."""
    fake = _EncodingRaw()
    fake.attr_sentinel_ok_by_role = {("create", _VALUE)}
    assert_xfails(
        object_case.TestAttributeValueEncodings().test_private_ec_family_value_raw_known_material,
        _rs(fake),
        "ec",
        match="unavailable",
    )
    deviations = _value_deviations()
    assert len(deviations) == 1
    assert deviations[0].actual_ckr != "CKR_ATTRIBUTE_TYPE_INVALID"
    assert deviations[0].detail.get("producer_operation") == "C_CreateObject"
    _assert_cleanup(fake)


def test_generated_value_sentinel_reuses_single_deviation() -> None:
    """R6-2: sentinel VALUE on the generated leg judges once, no invented CKR."""
    scalar = b"\x01" + b"\x07" * 31
    fake = _EncodingRaw()
    fake.genpair_queue = [({_EC_POINT: _p256_point_for(scalar)}, {_VALUE: scalar})]
    fake.attr_sentinel_ok_by_role = {("genpair_priv", _VALUE)}
    assert_xfails(
        object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent,
        _rs(fake),
        match="unavailable",
    )
    deviations = _value_deviations()
    assert len(deviations) == 1
    assert deviations[0].actual_ckr != "CKR_ATTRIBUTE_TYPE_INVALID"
    assert deviations[0].detail.get("producer_operation") == "C_GenerateKeyPair"
    _assert_cleanup(fake)


def test_reimported_value_sentinel_reuses_single_deviation() -> None:
    """R6-2: sentinel VALUE on the re-import leg judges once, no invented CKR."""
    scalar = b"\x01" + b"\x07" * 31
    fake = _EncodingRaw()
    fake.genpair_queue = [({_EC_POINT: _p256_point_for(scalar)}, {_VALUE: scalar})]
    fake.attr_sentinel_ok_by_role = {("create", _VALUE)}
    assert_xfails(
        object_case.TestAttributeValueEncodings().test_private_value_generated_imported_equivalent,
        _rs(fake),
        match="unavailable",
    )
    deviations = _value_deviations()
    assert len(deviations) == 1
    assert deviations[0].actual_ckr != "CKR_ATTRIBUTE_TYPE_INVALID"
    assert deviations[0].detail.get("producer_operation") == "C_CreateObject"
    _assert_cleanup(fake)


# --- QC7b: modulus bits (#8-#12) ----------------------------------------------


def _modulus_blob(bits: int) -> bytes:
    return b"\x80" + b"\x11" * (bits // 8 - 1)


@pytest.mark.parametrize("bits", [2048, 3072])
def test_generated_modulus_bits_pass(bits: int) -> None:
    fake = _EncodingRaw()
    fake.genpair_queue = [({_MODULUS: _modulus_blob(bits), _MODULUS_BITS: _ulong_blob(bits)}, {})]
    pair_case.TestRSAModulusBits().test_generated_modulus_bits_match(_rs(fake), bits)
    _assert_cleanup(fake)


def test_modulus_bits_missing_is_recorded_not_silent() -> None:
    fake = _EncodingRaw()
    fake.genpair_queue = [({_MODULUS: _modulus_blob(2048)}, {})]
    assert_xfails(pair_case.TestRSAModulusBits().test_generated_modulus_bits_match, _rs(fake), 2048)
    assert _records() != []
    _assert_cleanup(fake)


def test_modulus_bits_eight_times_length_bug_caught() -> None:
    fake = _EncodingRaw()
    padded = b"\x00" + _modulus_blob(2048)  # 257 bytes, bit length 2048
    fake.genpair_queue = [({_MODULUS: padded, _MODULUS_BITS: _ulong_blob(8 * len(padded))}, {})]
    with pytest.raises(Failed):
        pair_case.TestRSAModulusBits().test_generated_modulus_bits_match(_rs(fake), 2048)
    _assert_cleanup(fake)


def test_modulus_bits_padded_modulus_correct_bits_pass() -> None:
    fake = _EncodingRaw()
    padded = b"\x00" + _modulus_blob(2048)
    fake.genpair_queue = [({_MODULUS: padded, _MODULUS_BITS: _ulong_blob(2048)}, {})]
    pair_case.TestRSAModulusBits().test_generated_modulus_bits_match(_rs(fake), 2048)
    _assert_cleanup(fake)


def test_modulus_bits_malformed_bool_fails() -> None:
    fake = _EncodingRaw()
    fake.genpair_queue = [({_MODULUS: _modulus_blob(2048), _MODULUS_BITS: b"\x01"}, {})]
    with pytest.raises(Failed):
        pair_case.TestRSAModulusBits().test_generated_modulus_bits_match(_rs(fake), 2048)
    _assert_cleanup(fake)


def test_imported_known_modulus_bits_pass() -> None:
    fake = _EncodingRaw()
    pair_case.TestRSAModulusBits().test_imported_known_modulus_bits(_rs(fake))
    assert all(_MODULUS_BITS not in call for call in fake.create_calls)
    _assert_cleanup(fake)


def test_imported_modulus_bits_wrong_fails() -> None:
    fake = _EncodingRaw()
    fake.modulus_bits_mode = "wrong"
    with pytest.raises(Failed):
        pair_case.TestRSAModulusBits().test_imported_known_modulus_bits(_rs(fake))
    _assert_cleanup(fake)


def test_imported_leading_zero_modulus_bits_pass() -> None:
    fake = _EncodingRaw()
    pair_case.TestRSAModulusBits().test_imported_leading_zero_modulus_bits(_rs(fake))
    _assert_cleanup(fake)


def test_imported_leading_zero_refusal_xfails() -> None:
    fake = _EncodingRaw()
    fake.refuse_padded_modulus_rv = _GENERAL
    assert_xfails(pair_case.TestRSAModulusBits().test_imported_leading_zero_modulus_bits, _rs(fake))
    assert any(rec.actual_ckr == "CKR_GENERAL_ERROR" for rec in _records())
    _assert_cleanup(fake)


@pytest.mark.parametrize("supplied", ["correct", "wrong"])
def test_create_with_modulus_bits_read_only_passes(supplied: str) -> None:
    fake = _EncodingRaw()
    pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected(_rs(fake), supplied)
    assert fake.staged == []
    assert any(_MODULUS_BITS in call for call in fake.create_calls)


def _forbidden_record(reason: str) -> Any:
    matches = [
        rec
        for rec in _records()
        if rec.reason == reason and "forbidden CKA_MODULUS_BITS" in rec.label
    ]
    assert len(matches) == 1, [(rec.reason, rec.label) for rec in _records()]
    return matches[0]


# O2 (Task 18 Docker adjudication): acceptance judges stored bits against
# the true modulus bit length, not against the supplied value. Storing the
# true value (or dropping the attribute) is an honest deviation; storing a
# false value FAILs. The stored-equals-supplied note stays provenance-honest.
def test_create_with_correct_modulus_bits_accepted_stored_true_xfails_and_cleans_up() -> None:
    fake = _EncodingRaw()
    fake.forbidden_create_mode = "accept"
    assert_xfails(
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected,
        _rs(fake),
        "correct",
    )
    detail = _forbidden_record("honest_deviation").detail
    assert detail["supplied_bits"] == detail["true_bits"]
    assert detail["stored_bits"] == detail["true_bits"]
    assert detail["stored"] == "stored-equals-supplied"
    assert detail["handle_class"] == "new-live"
    assert detail["found_by_label"] == fake.staged
    assert detail["new_handles"] == fake.staged
    _assert_cleanup(fake)


def test_create_with_wrong_modulus_bits_accepted_stored_wrong_fails_and_cleans_up() -> None:
    fake = _EncodingRaw()
    fake.forbidden_create_mode = "accept"
    with pytest.raises(Failed):
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected(_rs(fake), "wrong")
    detail = _forbidden_record("accepted_invalid").detail
    assert detail["supplied_bits"] == 1024
    assert detail["stored_bits"] == 1024
    assert detail["true_bits"] != 1024
    assert detail["stored"] == "stored-equals-supplied"
    _assert_cleanup(fake)


def test_create_with_modulus_bits_accepted_stored_overwritten_to_true_xfails() -> None:
    fake = _EncodingRaw()
    fake.forbidden_create_mode = "accept"

    def _true_bits(stored: dict[int, bytes]) -> dict[int, bytes]:
        out = dict(stored)
        modulus = out.get(_MODULUS)
        if modulus is not None and _MODULUS_BITS in out:
            out[_MODULUS_BITS] = _ulong_blob(int.from_bytes(modulus, "big").bit_length())
        return out

    fake.create_transform = _true_bits
    assert_xfails(
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected,
        _rs(fake),
        "wrong",
    )
    detail = _forbidden_record("honest_deviation").detail
    assert detail["supplied_bits"] == 1024
    assert detail["stored_bits"] == detail["true_bits"]
    assert detail["stored"] == "caller-value-overwritten"
    _assert_cleanup(fake)


def test_create_with_modulus_bits_accepted_stored_dropped_xfails_and_cleans_up() -> None:
    fake = _EncodingRaw()
    fake.forbidden_create_mode = "accept"

    def _drop_bits(stored: dict[int, bytes]) -> dict[int, bytes]:
        out = dict(stored)
        out.pop(_MODULUS_BITS, None)
        return out

    fake.create_transform = _drop_bits
    assert_xfails(
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected,
        _rs(fake),
        "correct",
    )
    detail = _forbidden_record("honest_deviation").detail
    assert detail["supplied_bits"] == detail["true_bits"]
    assert detail["stored_bits"] is None
    _assert_cleanup(fake)


def test_create_with_modulus_bits_ok_without_object_fails() -> None:
    fake = _EncodingRaw()
    fake.forbidden_create_mode = "accept"
    fake.forbidden_ok_without_object = True
    with pytest.raises(Failed):
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected(_rs(fake), "correct")
    detail = _forbidden_record("self_contradiction").detail
    assert detail["handle_class"] == "sentinel"
    assert detail["found_by_label"] == []
    assert detail["new_handles"] == []
    assert detail["stored_bits"] is None
    assert fake.staged == []


def test_create_with_modulus_bits_ok_preexisting_handle_fails_without_touching_it_r2() -> None:
    """R2: CKR_OK naming a pre-existing object proves no creation."""
    fake = _EncodingRaw()
    planted = fake._alloc(
        {int(CKA_LABEL): b"foreign-pre-existing", _MODULUS_BITS: _ulong_blob(2048)},
        "create",
    )
    fake.forbidden_create_mode = "accept"
    fake.forbidden_ok_existing_handle = planted
    with pytest.raises(Failed):
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected(_rs(fake), "correct")
    detail = _forbidden_record("self_contradiction").detail
    assert detail["handle_after"] == planted
    assert detail["handle_class"] == "pre-existing"
    assert detail["found_by_label"] == []
    assert detail["new_handles"] == []
    assert detail["stored_bits"] is None
    assert planted in fake.objects
    assert fake.destroyed == []
    assert planted not in fake.attr_reads


def test_create_with_modulus_bits_refusal_foreign_delta_xfails_unproved_alive_r1() -> None:
    """R1: an uncorrelated delta object is never judged or destroyed."""
    fake = _EncodingRaw()
    fake.forbidden_foreign_delta = True
    assert_xfails(
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected,
        _rs(fake),
        "correct",
    )
    foreign = fake.foreign_delta_handle
    assert foreign is not None
    records = [record for record in C.get_records() if record.outcome == "xfail"]
    assert len(records) == 1
    assert records[0].reason == "honest_deviation"
    detail = records[0].detail or {}
    assert detail["proved_new_handles"] == []
    assert detail["unproved_new_handles"] == [foreign]
    assert foreign in fake.objects
    assert fake.destroyed == []


def test_create_with_modulus_bits_refusal_unlabeled_leak_beyond_first_page_r4() -> None:
    """R4: exhaustive inventory catches a proved leak past handle 256."""
    fake = _EncodingRaw()
    fake.forbidden_leak = "unlabeled"
    litter = [fake._alloc({int(CKA_LABEL): f"litter-{i}".encode()}, "create") for i in range(300)]
    with pytest.raises(Failed):
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected(_rs(fake), "correct")
    detail = _forbidden_record("self_contradiction").detail
    proved = detail["proved_new_handles"]
    assert len(proved) == 1, detail
    assert fake.destroyed == proved
    assert all(handle in fake.objects for handle in litter)
    assert not any(handle in fake.destroyed for handle in litter)


def test_create_with_wrong_modulus_bits_other_clean_refusal_xfails() -> None:
    fake = _EncodingRaw()
    fake.forbidden_create_mode = "general"
    assert_xfails(
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected,
        _rs(fake),
        "wrong",
    )
    assert any(rec.actual_ckr == "CKR_GENERAL_ERROR" for rec in _records())
    assert fake.staged == []


# O1 rows for the modulus refusal branch: judge objects, not handle writes.
@pytest.mark.parametrize("mode", ["read_only", "inconsistent"])
def test_create_with_modulus_bits_zero_write_canonical_passes(mode: str) -> None:
    fake = _EncodingRaw()
    fake.forbidden_create_mode = mode
    fake.forbidden_handle_write = 0
    pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected(_rs(fake), "correct")
    assert fake.staged == []
    assert fake.destroyed == []


def test_create_with_modulus_bits_zero_write_general_xfails_nonspec() -> None:
    fake = _EncodingRaw()
    fake.forbidden_create_mode = "general"
    fake.forbidden_handle_write = 0
    assert_xfails(
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected,
        _rs(fake),
        "wrong",
    )
    detail = _forbidden_record("nonspec_reject").detail
    assert detail["handle_after"] == 0
    assert detail["handle_class"] == "zero"
    assert detail["found_by_label"] == []
    assert detail["new_handles"] == []
    assert fake.staged == []
    assert fake.destroyed == []


def test_create_with_modulus_bits_dead_nonzero_xfails_honest_deviation() -> None:
    fake = _EncodingRaw()
    fake.forbidden_handle_write = 987_654
    assert_xfails(
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected,
        _rs(fake),
        "correct",
    )
    detail = _forbidden_record("honest_deviation").detail
    assert detail["handle_after"] == 987_654
    assert detail["handle_class"] == "dead-nonzero"
    assert detail["found_by_label"] == []
    assert detail["new_handles"] == []
    assert fake.staged == []
    assert 987_654 not in fake.destroyed


def test_create_with_modulus_bits_refusal_labeled_leak_fails_and_cleans_up() -> None:
    fake = _EncodingRaw()
    fake.forbidden_create_mode = "general"
    fake.forbidden_leak = "labeled"
    with pytest.raises(Failed):
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected(_rs(fake), "correct")
    detail = _forbidden_record("self_contradiction").detail
    assert detail["handle_class"] == "sentinel"
    assert detail["found_by_label"] == fake.staged
    assert detail["new_handles"] == fake.staged
    _assert_cleanup(fake)


def test_create_with_modulus_bits_refusal_unlabeled_new_object_fails_and_cleans_up() -> None:
    fake = _EncodingRaw()
    fake.forbidden_create_mode = "general"
    fake.forbidden_leak = "unlabeled"
    with pytest.raises(Failed):
        pair_case.TestRSAModulusBits().test_create_with_modulus_bits_rejected(_rs(fake), "correct")
    detail = _forbidden_record("self_contradiction").detail
    assert detail["handle_class"] == "sentinel"
    assert detail["found_by_label"] == []
    assert detail["new_handles"] == fake.staged
    _assert_cleanup(fake)


# --- QC7d: strict CK_BBOOL + minimal pairs (#13-#17) --------------------------


def _seed_bbools(
    fake: _EncodingRaw,
    *,
    derive_pub: bytes = b"\x00",
    derive_priv: bytes = b"\x00",
    verify_recover: bytes = b"\x01",
    sign_recover: bytes = b"\x00",
) -> None:
    fake.genpair_bbools = {
        ("pub", _DERIVE): derive_pub,
        ("priv", _DERIVE): derive_priv,
        ("pub", int(CKA_VERIFY_RECOVER)): verify_recover,
        ("priv", int(CKA_SIGN_RECOVER)): sign_recover,
    }


@pytest.mark.parametrize(
    "method_name",
    [
        "test_rsa_minimal_pair_derive_defaults_false",
        "test_ec_minimal_pair_derive_defaults_false",
        "test_rsa_minimal_pair_recover_defaults_are_booleans",
        "test_ec_minimal_pair_recover_defaults_are_booleans",
    ],
)
def test_minimal_pair_defaults_pass(method_name: str) -> None:
    fake = _EncodingRaw()
    _seed_bbools(fake)
    getattr(defaults_case.TestOmittedUsageFlagDefaults(), method_name)(_rs(fake))
    _assert_cleanup(fake)


def test_minimal_templates_really_omit_usage_flags() -> None:
    fake = _EncodingRaw()
    _seed_bbools(fake)
    defaults_case.TestOmittedUsageFlagDefaults().test_rsa_minimal_pair_derive_defaults_false(
        _rs(fake)
    )
    assert len(fake.genpair_calls) == 1
    call = fake.genpair_calls[0]
    for tmpl in (call["pub"], call["priv"]):
        assert _DERIVE not in tmpl
        assert int(CKA_VERIFY_RECOVER) not in tmpl
        assert int(CKA_SIGN_RECOVER) not in tmpl
    _assert_cleanup(fake)


def test_bbool_byte_0x02_is_true() -> None:
    """v3.2, CK_BBOOL: "a nonzero value means true". So this is another default, no other type."""
    fake = _EncodingRaw()
    _seed_bbools(fake, derive_pub=b"\x02")
    assert_xfails(
        defaults_case.TestOmittedUsageFlagDefaults().test_rsa_minimal_pair_derive_defaults_false,
        _rs(fake),
    )
    assert [rec.reason for rec in _records()] == ["honest_deviation"]
    _assert_cleanup(fake)


@pytest.mark.parametrize("blob", [b"\x01\x00", b""])
def test_bbool_wrong_length_is_malformed(blob: bytes) -> None:
    fake = _EncodingRaw()
    _seed_bbools(fake, sign_recover=blob)
    with pytest.raises(Failed):
        defaults_case.TestOmittedUsageFlagDefaults().test_ec_minimal_pair_recover_defaults_are_booleans(
            _rs(fake)
        )
    _assert_cleanup(fake)


def test_derive_default_true_is_visible() -> None:
    fake = _EncodingRaw()
    _seed_bbools(fake, derive_priv=b"\x01")
    assert_xfails(
        defaults_case.TestOmittedUsageFlagDefaults().test_ec_minimal_pair_derive_defaults_false,
        _rs(fake),
    )
    assert any(rec.reason == "honest_deviation" for rec in _records())
    _assert_cleanup(fake)


def test_recover_missing_both_halves_recorded() -> None:
    fake = _EncodingRaw()
    _seed_bbools(fake)
    fake.attr_rv_by_role = {
        ("genpair_pub", int(CKA_VERIFY_RECOVER)): _TYPE_INVALID,
        ("genpair_priv", int(CKA_SIGN_RECOVER)): _TYPE_INVALID,
    }
    assert_xfails(
        defaults_case.TestOmittedUsageFlagDefaults().test_rsa_minimal_pair_recover_defaults_are_booleans,
        _rs(fake),
    )
    recorded_attrs = {
        rec.detail["attribute"]["id"]
        for rec in _records()
        if rec.detail and "attribute" in rec.detail
    }
    assert recorded_attrs == {int(CKA_VERIFY_RECOVER), int(CKA_SIGN_RECOVER)}
    _assert_cleanup(fake)


def test_derive_claim_false_blocks_derive_passes() -> None:
    fake = _EncodingRaw()
    _seed_bbools(fake)
    defaults_case.TestOmittedUsageFlagDefaults().test_derive_false_claim_blocks_derive(_rs(fake))
    assert len(fake.derive_calls) == 2  # positive control + judged leg
    _assert_cleanup(fake)


def test_derive_claim_false_but_derive_succeeds_fails() -> None:
    fake = _EncodingRaw()
    _seed_bbools(fake)
    fake.derive_on_false_claim = "succeed"
    with pytest.raises(Failed):
        defaults_case.TestOmittedUsageFlagDefaults().test_derive_false_claim_blocks_derive(
            _rs(fake)
        )
    assert any(rec.reason == "wrong_result" for rec in _records())
    _assert_cleanup(fake)


def test_derive_refusal_writing_base_handle_passes_without_double_destroy_r3() -> None:
    """R3: a refusal output naming the staged base key is detail only."""
    fake = _EncodingRaw()
    _seed_bbools(fake)
    fake.derive_refusal_write = "base"
    defaults_case.TestOmittedUsageFlagDefaults().test_derive_false_claim_blocks_derive(_rs(fake))
    assert not any(rec.outcome == "fail" for rec in _records())
    _assert_cleanup(fake)


def test_derive_refusal_writing_foreign_handle_passes_foreign_alive_r3() -> None:
    """R3: a refusal output naming a foreign object never destroys it."""
    fake = _EncodingRaw()
    _seed_bbools(fake)
    foreign = fake._alloc({int(CKA_LABEL): b"foreign"}, "create")
    fake.derive_refusal_write = "foreign"
    fake.derive_refusal_foreign_handle = foreign
    defaults_case.TestOmittedUsageFlagDefaults().test_derive_false_claim_blocks_derive(_rs(fake))
    assert not any(rec.outcome == "fail" for rec in _records())
    assert foreign in fake.objects
    assert foreign not in fake.destroyed
    assert sorted(set(fake.staged) - {foreign}) == sorted(fake.destroyed)
    assert len(fake.destroyed) == len(set(fake.destroyed))


def test_derive_refusal_silent_new_object_fails_and_cleans_up_r3() -> None:
    """R3: a refusal that silently creates a proved-new object fails."""
    fake = _EncodingRaw()
    _seed_bbools(fake)
    fake.derive_refusal_write = "new-silent"
    with pytest.raises(Failed):
        defaults_case.TestOmittedUsageFlagDefaults().test_derive_false_claim_blocks_derive(
            _rs(fake)
        )
    assert any(rec.reason == "self_contradiction" for rec in _records())
    new_handle = fake.derive_refusal_new_handle
    assert new_handle is not None
    assert fake.destroyed.count(new_handle) == 1
    _assert_cleanup(fake)


def test_derive_refusal_written_new_object_fails_and_cleans_up_r3() -> None:
    """R3 guard: a refusal writing its proved-new object fails, destroyed once."""
    fake = _EncodingRaw()
    _seed_bbools(fake)
    fake.derive_refusal_write = "new"
    with pytest.raises(Failed):
        defaults_case.TestOmittedUsageFlagDefaults().test_derive_false_claim_blocks_derive(
            _rs(fake)
        )
    assert any(rec.reason == "self_contradiction" for rec in _records())
    new_handle = fake.derive_refusal_new_handle
    assert new_handle is not None
    assert fake.destroyed.count(new_handle) == 1
    _assert_cleanup(fake)
