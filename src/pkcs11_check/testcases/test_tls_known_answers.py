"""Keys and MACs of TLS and SSL 3.0 against published values.

The keys come from vectors of NIST ACVP, for each hash of the TLS 1.2 function. The MACs of
the "finished" messages and of SSL 3.0 are computed here as their RFC says.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable
from typing import Any

import pytest

from pkcs11_check.raw.pack import (
    PackedMechanism,
    mech_ulong,
    template,
    template_ptr_count,
)
from pkcs11_check.raw.pack_mechanisms import (
    mech_ssl3_key_mat,
    mech_ssl3_master_key_derive,
    mech_tls12_extended_master_key_derive,
    mech_tls12_key_mat,
    mech_tls12_master_key_derive,
    mech_tls_mac,
)
from pkcs11_check.raw.recipes import derive_key, destroy_quietly, pack_attrs, sign_single
from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.raw.types_std import (
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SSL3_MD5_MAC,
    CKM_SSL3_SHA1_MAC,
    CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE,
    CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH,
    CKM_TLS12_KEY_AND_MAC_DERIVE,
    CKM_TLS12_KEY_SAFE_DERIVE,
    CKM_TLS12_MAC,
    CKM_TLS12_MASTER_KEY_DERIVE,
    CKM_TLS12_MASTER_KEY_DERIVE_DH,
    CKM_TLS_KEY_AND_MAC_DERIVE,
    CKM_TLS_MAC,
    CKM_TLS_MASTER_KEY_DERIVE,
    CKM_TLS_MASTER_KEY_DERIVE_DH,
    CKM_TLS_PRF,
    CKR_OK,
)
from pkcs11_check.testcases._known_answers import (
    acvp_selection,
    check_derivation,
    check_key_value,
    derived_key_attrs,
    import_base_key,
    value_of,
    without_an_answer,
)
from pkcs11_check.testcases.conftest import (
    assert_correct,
    destroy_returned_handles,
    skip_unless_mechanism,
)

pytestmark = pytest.mark.keymgmt

_HASH = {"SHA2-256": CKM_SHA256, "SHA2-384": CKM_SHA384, "SHA2-512": CKM_SHA512}
_ROWS = acvp_selection("tls_kdf")
_SOURCE = "ACVP TLS key derivation"

#: The sizes in bytes that split the 128 bytes of a key block: MAC key, key, IV; for each side.
_TLS12_SIZES = (32, 16, 16)
_TLS10_SIZES = (20, 16, 16)


def split_key_block(block: bytes, sizes: tuple[int, int, int]) -> dict[str, bytes]:
    """The parts of a key block in the order of RFC 5246, section 6.3."""
    names = ("MAC key", "key", "IV")
    parts, start = {}, 0
    for name, size in zip(names, sizes, strict=True):
        for side in ("client", "server"):
            parts[f"{side} {name}"] = block[start : start + size]
            start += size
    return parts


def _rows(*, version: str = "v1.2", extended: bool | None = None) -> pytest.MarkDecorator:
    rows = [
        row
        for row in _ROWS
        if row["version"] == version and (extended is None or row["extended"] == extended)
    ]
    return pytest.mark.parametrize("row", rows, ids=[f"{r['hash']}-{r['id']}" for r in rows])


def _check_master_secret(
    rs: Any, name: str, parameter: PackedMechanism, row: dict[str, Any]
) -> None:
    base = import_base_key(rs, value_of(row, "preMasterSecret"))
    try:
        check_derivation(
            rs,
            lambda: derive_key(
                rs.raw,
                rs.sh,
                base,
                parameter.ck.mechanism,
                attrs=derived_key_attrs(48),
                mech_param=parameter,
            ),
            value_of(row, "masterSecret"),
            mechanism=f"CKM_{name}",
            source=_SOURCE,
            vector_id=row["id"],
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, base)


@pytest.mark.parametrize("dh", [False, True], ids=["rsa", "dh"])
@_rows(extended=False)
def test_tls12_master_secret(p11_module_session: Any, row: dict[str, Any], dh: bool) -> None:
    rs = p11_module_session
    name = "TLS12_MASTER_KEY_DERIVE_DH" if dh else "TLS12_MASTER_KEY_DERIVE"
    skip_unless_mechanism(rs, name)
    parameter = mech_tls12_master_key_derive(
        CKM_TLS12_MASTER_KEY_DERIVE_DH if dh else CKM_TLS12_MASTER_KEY_DERIVE,
        value_of(row, "clientHelloRandom"),
        value_of(row, "serverHelloRandom"),
        _HASH[row["hash"]],
        with_version=not dh,
    )
    _check_master_secret(rs, name, parameter, row)


@pytest.mark.parametrize("dh", [False, True], ids=["rsa", "dh"])
@_rows(extended=True)
def test_tls12_extended_master_secret(
    p11_module_session: Any, row: dict[str, Any], dh: bool
) -> None:
    rs = p11_module_session
    name = "TLS12_EXTENDED_MASTER_KEY_DERIVE" + ("_DH" if dh else "")
    skip_unless_mechanism(rs, name)
    parameter = mech_tls12_extended_master_key_derive(
        CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH if dh else CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE,
        _HASH[row["hash"]],
        value_of(row, "sessionHash"),
        with_version=not dh,
    )
    _check_master_secret(rs, name, parameter, row)


@pytest.mark.parametrize("dh", [False, True], ids=["rsa", "dh"])
@_rows(version="v1.0/1.1")
def test_tls10_master_secret(p11_module_session: Any, row: dict[str, Any], dh: bool) -> None:
    rs = p11_module_session
    name = "TLS_MASTER_KEY_DERIVE_DH" if dh else "TLS_MASTER_KEY_DERIVE"
    skip_unless_mechanism(rs, name)
    parameter = mech_ssl3_master_key_derive(
        CKM_TLS_MASTER_KEY_DERIVE_DH if dh else CKM_TLS_MASTER_KEY_DERIVE,
        value_of(row, "clientHelloRandom"),
        value_of(row, "serverHelloRandom"),
        with_version=not dh,
    )
    _check_master_secret(rs, name, parameter, row)


def _check_key_block(
    rs: Any, name: str, parameter: Any, row: dict[str, Any], expected: dict[str, bytes]
) -> None:
    """Derive the keys of both sides at once and compare each with its part of the key block."""
    mechanism = f"CKM_{name}"
    base = import_base_key(rs, value_of(row, "masterSecret"))
    out = parameter.key_mat_out
    try:
        attributes = template(*pack_attrs(derived_key_attrs(None)))
        rv = rs.raw.C_DeriveKey(
            rs.sh, parameter.byref(), base, *template_ptr_count(attributes), None
        )
        expect_rv(rv, CKR_OK, context="C_DeriveKey")
        for part, key in (
            ("client MAC key", out.hClientMacSecret),
            ("server MAC key", out.hServerMacSecret),
            ("client key", out.hClientKey),
            ("server key", out.hServerKey),
        ):
            check_key_value(
                rs,
                int(key),
                expected[part],
                mechanism=mechanism,
                part=part,
                source=_SOURCE,
                vector_id=row["id"],
            )
        for side in ("client", "server"):
            if f"{side} IV" in expected:
                assert_correct(
                    actual=parameter.buffer_bytes(f"iv_{side}"),
                    expected=expected[f"{side} IV"],
                    label=f"{mechanism}: {side} IV",
                    operation="C_DeriveKey",
                    mechanism=mechanism,
                    source=_SOURCE,
                    vector_id=row["id"],
                )
    finally:
        destroy_returned_handles(
            rs, out.hClientMacSecret, out.hServerMacSecret, out.hClientKey, out.hServerKey, base
        )


@_rows()
def test_tls12_key_block(p11_module_session: Any, row: dict[str, Any]) -> None:
    rs = p11_module_session
    skip_unless_mechanism(rs, "TLS12_KEY_AND_MAC_DERIVE")
    mac, key, iv = (8 * size for size in _TLS12_SIZES)
    parameter = mech_tls12_key_mat(
        CKM_TLS12_KEY_AND_MAC_DERIVE,
        value_of(row, "clientRandom"),
        value_of(row, "serverRandom"),
        _HASH[row["hash"]],
        mac_size_bits=mac,
        key_size_bits=key,
        iv_size_bits=iv,
    )
    expected = split_key_block(value_of(row, "keyBlock"), _TLS12_SIZES)
    _check_key_block(rs, "TLS12_KEY_AND_MAC_DERIVE", parameter, row, expected)


@_rows(extended=False)
def test_tls12_key_block_without_iv(p11_module_session: Any, row: dict[str, Any]) -> None:
    """CKM_TLS12_KEY_SAFE_DERIVE gives the same keys, and no IV."""
    rs = p11_module_session
    skip_unless_mechanism(rs, "TLS12_KEY_SAFE_DERIVE")
    mac, key, _ = (8 * size for size in _TLS12_SIZES)
    parameter = mech_tls12_key_mat(
        CKM_TLS12_KEY_SAFE_DERIVE,
        value_of(row, "clientRandom"),
        value_of(row, "serverRandom"),
        _HASH[row["hash"]],
        mac_size_bits=mac,
        key_size_bits=key,
        iv_size_bits=0,
    )
    parts = split_key_block(value_of(row, "keyBlock"), _TLS12_SIZES)
    expected = {name: value for name, value in parts.items() if not name.endswith("IV")}
    _check_key_block(rs, "TLS12_KEY_SAFE_DERIVE", parameter, row, expected)


@_rows(version="v1.0/1.1")
def test_tls10_key_block(p11_module_session: Any, row: dict[str, Any]) -> None:
    rs = p11_module_session
    skip_unless_mechanism(rs, "TLS_KEY_AND_MAC_DERIVE")
    mac, key, iv = (8 * size for size in _TLS10_SIZES)
    parameter = mech_ssl3_key_mat(
        CKM_TLS_KEY_AND_MAC_DERIVE,
        value_of(row, "clientRandom"),
        value_of(row, "serverRandom"),
        mac_size_bits=mac,
        key_size_bits=key,
        iv_size_bits=iv,
    )
    expected = split_key_block(value_of(row, "keyBlock"), _TLS10_SIZES)
    _check_key_block(rs, "TLS_KEY_AND_MAC_DERIVE", parameter, row, expected)


def p_hash(digest: str, secret: bytes, seed: bytes, size: int) -> bytes:
    """P_hash of RFC 5246, section 5: with a hash of TLS 1.2 it is the whole function."""
    result, state = b"", seed
    while len(result) < size:
        state = hmac.digest(secret, state, digest)
        result += hmac.digest(secret, state + seed, digest)
    return result[:size]


def tls10_prf(secret: bytes, seed: bytes, size: int) -> bytes:
    """The function of TLS 1.0 and 1.1 (RFC 2246, section 5)."""
    half = (len(secret) + 1) // 2
    md5 = p_hash("md5", secret[:half], seed, size)
    sha1 = p_hash("sha1", secret[-half:], seed, size)
    return bytes(a ^ b for a, b in zip(md5, sha1, strict=True))


_Function = Callable[[bytes, bytes, int], bytes]
_FINISHED: dict[str, tuple[int, int, _Function]] = {
    # The hash of the handshake has the size of the hash; MD5 and SHA-1 together have 36 bytes.
    "SHA-256": (CKM_SHA256, 32, lambda *args: p_hash("sha256", *args)),
    "SHA-384": (CKM_SHA384, 48, lambda *args: p_hash("sha384", *args)),
    "TLS-1.0": (CKM_TLS_PRF, 36, tls10_prf),
}


@pytest.mark.parametrize("side", [1, 2], ids=["server", "client"])
@pytest.mark.parametrize(
    ("name", "function"),
    [("TLS_MAC", function) for function in _FINISHED]
    + [("TLS12_MAC", "SHA-256"), ("TLS12_MAC", "SHA-384")],
)
def test_finished_mac(p11_module_session: Any, name: str, function: str, side: int) -> None:
    """The 12 bytes of a "finished" message (RFC 5246, section 7.4.9)."""
    rs = p11_module_session
    skip_unless_mechanism(rs, name)
    mechanism = CKM_TLS_MAC if name == "TLS_MAC" else CKM_TLS12_MAC
    prf, size, reference = _FINISHED[function]
    secret, handshake = bytes(range(48)), bytes(range(100, 100 + size))
    label = b"server finished" if side == 1 else b"client finished"
    key = import_base_key(rs, secret, signs=True)
    try:
        request = f"CKM_{name} with the function of {function}"
        with without_an_answer(request, choice=None if function == "SHA-256" else request):
            mac = sign_single(
                rs.raw,
                rs.sh,
                key,
                mechanism,
                handshake,
                mech_param=mech_tls_mac(mechanism, prf, 12, side),
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    assert_correct(
        actual=mac,
        expected=reference(secret, label + handshake, 12),
        label=f"CKM_{name}: MAC of the finished message",
        operation="C_Sign",
        mechanism=f"CKM_{name}",
        source="RFC 5246 and RFC 2246, computed on the host",
    )


def ssl3_mac(digest: str, secret: bytes, data: bytes) -> bytes:
    """The MAC of SSL 3.0 (RFC 6101, section 5.2.3.1), over data with its header."""
    pad = 48 if digest == "md5" else 40
    inner = hashlib.new(digest, secret + b"\x36" * pad + data, usedforsecurity=False).digest()
    return hashlib.new(digest, secret + b"\x5c" * pad + inner, usedforsecurity=False).digest()


@pytest.mark.parametrize("name", ["SSL3_MD5_MAC", "SSL3_SHA1_MAC"])
def test_ssl3_mac(p11_module_session: Any, name: str) -> None:
    """The first eight bytes: PKCS#11 allows four to eight."""
    rs = p11_module_session
    skip_unless_mechanism(rs, name)
    mechanism, digest, size = (
        (CKM_SSL3_MD5_MAC, "md5", 16) if name == "SSL3_MD5_MAC" else (CKM_SSL3_SHA1_MAC, "sha1", 20)
    )
    secret, data = bytes(range(size)), b"sequence, type, length and content"
    key = import_base_key(rs, secret, signs=True)
    try:
        mac = sign_single(rs.raw, rs.sh, key, mechanism, data, mech_param=mech_ulong(mechanism, 8))
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    assert_correct(
        actual=mac,
        expected=ssl3_mac(digest, secret, data)[:8],
        label=f"CKM_{name}: MAC",
        operation="C_Sign",
        mechanism=f"CKM_{name}",
        source="RFC 6101, computed on the host",
    )
