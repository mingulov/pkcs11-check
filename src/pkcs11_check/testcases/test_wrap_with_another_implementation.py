"""C_WrapKey and C_UnwrapKey against another implementation.

A module that only opens what it wrapped itself proves little: it may leave out the IV, or use
another hash than the caller asked for, in both directions. Nobody else could open such a key. So
the host opens what the module wrapped, and the module has to open what the host wrapped.

AES key wrap has vectors of its own and is not in this file.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable
from dataclasses import dataclass
from functools import cache
from typing import Any, NamedTuple, Protocol

import pytest
from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap_with_padding,
    aes_key_wrap_with_padding,
)

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes, mech_simple
from pkcs11_check.raw.pack_mechanisms import (
    mech_ccm,
    mech_ccm_wrap,
    mech_ctr,
    mech_gcm,
    mech_gcm_wrap,
    mech_rsa_aes_key_wrap,
)
from pkcs11_check.raw.recipes import destroy_quietly, unwrap_key, wrap_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKF_UNWRAP,
    CKF_WRAP,
    CKK_AES,
    CKK_RSA,
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_CCM,
    CKM_AES_CTR,
    CKM_AES_CTS,
    CKM_AES_ECB,
    CKM_AES_GCM,
    CKM_RSA_AES_KEY_WRAP,
    CKM_RSA_PKCS,
    CKM_RSA_PKCS_OAEP,
    CKM_RSA_X_509,
    CKM_SHA256,
    CKO_PRIVATE_KEY,
    CKO_SECRET_KEY,
    CKR_ARGUMENTS_BAD,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._negotiation import negotiate_request
from pkcs11_check.testcases._oaep import oaep_with, with_usable_oaep
from pkcs11_check.testcases._rsa_export import read_rsa_public_key_or_xfail
from pkcs11_check.testcases._usable_sizes import AES, RSA, with_usable_size
from pkcs11_check.testcases._wrap_keys import (
    HOST_KEY,
    KeyStore,
    check_rsa_private_key,
    pkcs8,
    skip_if_only_for_private_keys,
    value_or_cipher,
)
from pkcs11_check.testcases._wrap_structures import record_older_structure
from pkcs11_check.testcases._wrong_refusal import refuses_the_request
from pkcs11_check.testcases.conftest import (
    gen_rsa_keypair_or_xfail,
    import_rsa_public_key_negotiated,
    skip_unless_mechanism_flag,
)

pytestmark = [
    pytest.mark.keymgmt,
    pytest.mark.wrap,
    pytest.mark.crossverify,
    pytest.mark.key_is_a_means,
]

_BLOCK = 16
_TAG = 16
#: Bytes of the AES key that CKM_RSA_AES_KEY_WRAP makes for each wrapped key.
_TEMPORARY_KEY = 32
_AES_KEY: dict[int, Any] = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: CKK_AES, CKA_TOKEN: False}
_PRIVATE_KEY: dict[int, Any] = {
    CKA_CLASS: CKO_PRIVATE_KEY,
    CKA_KEY_TYPE: CKK_RSA,
    CKA_TOKEN: False,
    CKA_SIGN: True,
}
_READABLE: dict[int, Any] = {CKA_ENCRYPT: True, CKA_EXTRACTABLE: True, CKA_SENSITIVE: False}

_iv_numbers = itertools.count(1)


@pytest.fixture(scope="module")
def wrap_keys(_p11_module_session_holder: Any) -> KeyStore:
    return KeyStore(_p11_module_session_holder)


class _Host(Protocol):
    """The other implementation, with its key."""

    def seal(self, value: bytes) -> bytes: ...

    def open(self, blob: bytes) -> bytes:
        """The key in ``blob``. ValueError or InvalidTag if there is none."""


# --- AES: the host has the same wrapping key ---


@dataclass(frozen=True)
class _Mode:
    """A mode without a tag. ``fill`` says what makes the value a multiple of a block."""

    key: bytes
    mode: Any
    fill: str = "zeros"

    def seal(self, value: bytes) -> bytes:
        missing = -len(value) % _BLOCK
        if self.fill == "PKCS #7":
            missing = missing or _BLOCK
            value += bytes([missing]) * missing
        elif self.fill == "zeros":
            value += bytes(missing)
        cipher = Cipher(algorithms.AES(self.key), self.mode).encryptor()
        return cipher.update(value) + cipher.finalize()

    def open(self, blob: bytes) -> bytes:
        cipher = Cipher(algorithms.AES(self.key), self.mode).decryptor()
        value = cipher.update(blob) + cipher.finalize()
        if self.fill == "PKCS #7":
            size = value[-1] if value else 0
            if not 0 < size <= _BLOCK or value[-size:] != bytes([size]) * size:
                raise ValueError("no PKCS #7 padding")
            return value[:-size]
        return value


@dataclass(frozen=True)
class _Aead:
    cipher: AESGCM | AESCCM
    iv: bytes

    def seal(self, value: bytes) -> bytes:
        return self.cipher.encrypt(self.iv, value, None)

    def open(self, blob: bytes) -> bytes:
        return self.cipher.decrypt(self.iv, blob, None)


class _AesCase(NamedTuple):
    name: str
    mechanism: int
    iv_size: int
    #: The parameter for an IV and the length of the key to wrap.
    packed: Callable[[bytes, int], PackedMechanism]
    host: Callable[[bytes, bytes], _Host]
    #: The parameter of older versions of the standard, if it was another structure.
    older: Callable[[bytes, int], PackedMechanism] | None = None


_AES_CASES = [
    _AesCase(
        "AES_ECB",
        CKM_AES_ECB,
        0,
        lambda _iv, _size: mech_simple(CKM_AES_ECB),
        lambda key, _iv: _Mode(key, modes.ECB()),  # nosec B305
    ),
    _AesCase(
        "AES_CBC",
        CKM_AES_CBC,
        _BLOCK,
        lambda iv, _size: mech_bytes(CKM_AES_CBC, iv),
        lambda key, iv: _Mode(key, modes.CBC(iv)),
    ),
    _AesCase(
        "AES_CBC_PAD",
        CKM_AES_CBC_PAD,
        _BLOCK,
        lambda iv, _size: mech_bytes(CKM_AES_CBC_PAD, iv),
        lambda key, iv: _Mode(key, modes.CBC(iv), "PKCS #7"),
    ),
    _AesCase(
        "AES_CTR",
        CKM_AES_CTR,
        _BLOCK,
        lambda iv, _size: mech_ctr(CKM_AES_CTR, cb=iv),
        lambda key, iv: _Mode(key, modes.CTR(iv), "nothing"),
    ),
    # One block is the same as with CBC in every variant of ciphertext stealing.
    _AesCase(
        "AES_CTS",
        CKM_AES_CTS,
        _BLOCK,
        lambda iv, _size: mech_bytes(CKM_AES_CTS, iv),
        lambda key, iv: _Mode(key, modes.CBC(iv)),
    ),
    _AesCase(
        "AES_GCM",
        CKM_AES_GCM,
        12,
        lambda iv, _size: mech_gcm_wrap(CKM_AES_GCM, iv, tag_bits=_TAG * 8),
        lambda key, iv: _Aead(AESGCM(key), iv),
        lambda iv, _size: mech_gcm(CKM_AES_GCM, iv, tag_bits=_TAG * 8),
    ),
    _AesCase(
        "AES_CCM",
        CKM_AES_CCM,
        12,
        lambda iv, size: mech_ccm_wrap(CKM_AES_CCM, iv, data_len=size, mac_len=_TAG),
        lambda key, iv: _Aead(AESCCM(key, tag_length=_TAG), iv),
        lambda iv, size: mech_ccm(CKM_AES_CCM, iv, data_len=size, mac_len=_TAG),
    ),
]


def _new_iv(size: int) -> bytes:
    """Never twice, because the wrapping key can be the same one."""
    return next(_iv_numbers).to_bytes(4, "big") + bytes(range(size - 4)) if size else b""


def _with_aes[Made](
    rs: Any,
    case: _AesCase,
    iv: bytes,
    size: int,
    function: str,
    use: Callable[[PackedMechanism], Made],
) -> Made:
    """``use`` with the parameter of ``case``, or with an older one after a refusal of that."""
    tries: list[tuple[str, PackedMechanism, bool]] = [("", case.packed(iv, size), False)]
    if case.mechanism == CKM_AES_CCM and function == "C_UnwrapKey":
        # "Set the message/data length ulDataLen to Zero" (v3.2, section 6.13.5). Without the
        # length, an older module may find no key at all in the data.
        text = "refuses the length 0 and takes the length of the key"
        tries = [("", case.packed(iv, 0), True), (text, case.packed(iv, size), False)]
    if case.older is not None:
        text = "refuses the parameter structure for wrapping and takes the one for encryption"
        tries.append((text, case.older(iv, size), False))
    first: CkrAssertionError | None = None
    for text, packed, any_refusal in tries:
        try:
            made = use(packed)
        except CkrAssertionError as exc:
            if not refuses_the_request(exc.rv):
                raise  # the token is broken, whatever it said before
            first = first or exc
            if any_refusal or exc.rv in (CKR_ARGUMENTS_BAD, CKR_MECHANISM_PARAM_INVALID):
                continue
            break
        if text:
            assert first is not None
            record_older_structure(rs, first, function, f"CKM_{case.name}", text)
        return made
    assert first is not None
    raise first from None


def _known_wrapping_value(value: bytes | None) -> bytes:
    if value is None:
        pytest.skip(
            "not compared with another implementation: "
            "the module makes no wrapping key whose value is known"
        )
    return value


def _skip_if_more_than_a_block(case: _AesCase, size: int) -> None:
    if case.mechanism == CKM_AES_CTS and size != _BLOCK:
        pytest.skip(f"AES_CTS has several variants for a key of {size} bytes")


@pytest.mark.parametrize("case", _AES_CASES, ids=lambda case: case.name)
class TestAes:
    @pytest.mark.needs_function("C_WrapKey")
    def test_host_opens_the_wrapped_key(
        self, p11_module_session: Any, wrap_keys: KeyStore, case: _AesCase
    ) -> None:
        rs = p11_module_session
        skip_unless_mechanism_flag(rs, case.mechanism, CKF_WRAP)
        keys = wrap_keys.keys(rs)
        size, iv = len(keys.host_key), _new_iv(case.iv_size)
        _skip_if_more_than_a_block(case, size)
        host = case.host(_known_wrapping_value(keys.wrapping_value), iv)
        try:
            blob = _with_aes(
                rs,
                case,
                iv,
                size,
                "C_WrapKey",
                lambda packed: wrap_key(
                    rs.raw,
                    rs.sh,
                    keys.wrapping,
                    keys.ordinary,
                    case.mechanism,
                    mech_param=packed,
                    output_size_hint=size + 2 * _BLOCK,
                ),
            )
        except CkrAssertionError as exc:
            if claim_refusal_passes(exc, rs, probe_key=f"{case.name}:wrap"):
                return
        _check_wrapped(rs, case.name, host, blob, keys.ordinary, size)

    @pytest.mark.needs_function("C_UnwrapKey")
    def test_module_opens_a_key_wrapped_by_the_host(
        self, p11_module_session: Any, wrap_keys: KeyStore, case: _AesCase
    ) -> None:
        rs = p11_module_session
        skip_unless_mechanism_flag(rs, case.mechanism, CKF_UNWRAP)
        keys = wrap_keys.keys(rs)
        value, iv = keys.host_key, _new_iv(case.iv_size)
        _skip_if_more_than_a_block(case, len(value))
        host = case.host(_known_wrapping_value(keys.wrapping_value), iv)
        blob = host.seal(value)
        # Zeros make 24 bytes to 32, and those are an AES key too. Else the length is clear.
        length = len(value) if _zeros_behind(host, len(value)) else None
        try:
            key = _with_aes(
                rs,
                case,
                iv,
                len(value),
                "C_UnwrapKey",
                lambda packed: _unwrap(
                    rs, case.name, case.mechanism, keys.wrapping, blob, packed, length
                ),
            )
        except CkrAssertionError as exc:
            if claim_refusal_passes(exc, rs, probe_key=f"{case.name}:unwrap"):
                return
        _check_unwrapped(rs, case.name, key, value)


# --- RSA: the host has the private key, or the public key of the module ---


@dataclass(frozen=True)
class _RsaPadding:
    """RSA with a padding. The host has one half of the key."""

    key: rsa.RSAPrivateKey | rsa.RSAPublicKey
    padding: padding.AsymmetricPadding

    def seal(self, value: bytes) -> bytes:
        assert isinstance(self.key, rsa.RSAPublicKey)
        return self.key.encrypt(value, self.padding)

    def open(self, blob: bytes) -> bytes:
        assert isinstance(self.key, rsa.RSAPrivateKey)
        return self.key.decrypt(blob, self.padding)


@dataclass(frozen=True)
class _RsaRaw:
    """RSA without a padding: zeros in front of the value (PKCS#11 v3.2, section 6.1.12)."""

    key: rsa.RSAPrivateKey | rsa.RSAPublicKey

    def seal(self, value: bytes) -> bytes:
        assert isinstance(self.key, rsa.RSAPublicKey)
        numbers = self.key.public_numbers()
        block = pow(int.from_bytes(value, "big"), numbers.e, numbers.n)
        return block.to_bytes(self.key.key_size // 8, "big")

    def open(self, blob: bytes) -> bytes:
        assert isinstance(self.key, rsa.RSAPrivateKey)
        if len(blob) != self.key.key_size // 8:
            raise ValueError(f"{len(blob)} bytes and a modulus of {self.key.key_size // 8}")
        numbers = self.key.private_numbers()
        block = pow(int.from_bytes(blob, "big"), numbers.d, numbers.public_numbers.n)
        return block.to_bytes(self.key.key_size // 8, "big")


@dataclass(frozen=True)
class _RsaAes:
    """An AES key with OAEP, and then the value with that key and AES key wrap with padding."""

    oaep: _RsaPadding

    def seal(self, value: bytes) -> bytes:
        middle = bytes(range(0x80, 0x80 + _TEMPORARY_KEY))
        return self.oaep.seal(middle) + aes_key_wrap_with_padding(middle, value)

    def open(self, blob: bytes) -> bytes:
        size = self.oaep.key.key_size // 8
        middle = self.oaep.open(blob[:size])
        if len(middle) != _TEMPORARY_KEY:
            raise ValueError(f"a temporary key of {len(middle)} bytes, not {_TEMPORARY_KEY}")
        try:
            return aes_key_unwrap_with_padding(middle, blob[size:])
        except InvalidUnwrap as exc:
            raise ValueError("the second part is no AES key wrap") from exc


type _RsaKey = rsa.RSAPrivateKey | rsa.RSAPublicKey
#: What to do with a parameter and the host that belongs to it.
type _Use[Made] = Callable[[PackedMechanism, _Host], Made]


class _RsaCase(NamedTuple):
    name: str
    mechanism: int


_RSA_CASES = [
    _RsaCase("RSA_PKCS", CKM_RSA_PKCS),
    _RsaCase("RSA_X_509", CKM_RSA_X_509),
    _RsaCase("RSA_PKCS_OAEP", CKM_RSA_PKCS_OAEP),
    _RsaCase("RSA_PKCS_OAEP with SHA-256", CKM_RSA_PKCS_OAEP),
    _RsaCase("RSA_AES_KEY_WRAP", CKM_RSA_AES_KEY_WRAP),
]


def _with_rsa[Made](case: _RsaCase, key: _RsaKey, asked: str, use: _Use[Made]) -> Made:
    """``use`` with the parameters of ``case``. OAEP begins with the hash that is usual."""
    if case.mechanism == CKM_RSA_PKCS:
        return use(mech_simple(case.mechanism), _RsaPadding(key, padding.PKCS1v15()))
    if case.mechanism == CKM_RSA_X_509:
        return use(mech_simple(case.mechanism), _RsaRaw(key))
    sha256 = oaep_with(CKM_SHA256)
    if case.mechanism == CKM_RSA_AES_KEY_WRAP:
        host = _RsaAes(_RsaPadding(key, sha256.padding))
        return use(mech_rsa_aes_key_wrap(8 * _TEMPORARY_KEY, "sha256"), host)
    if case.name != "RSA_PKCS_OAEP":
        return use(sha256.packed, _RsaPadding(key, sha256.padding))
    return with_usable_oaep(
        lambda each: use(each.packed, _RsaPadding(key, each.padding)),
        asked=(asked, "another implementation"),
    )[1]


@cache
def _host_rsa_key(bits: int) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, bits)


def _public_half(rs: Any) -> tuple[rsa.RSAPrivateKey, int]:
    """An RSA key of the host, and its public half in the module."""

    def give(bits: int) -> int:
        numbers = _host_rsa_key(bits).public_key().public_numbers()
        return import_rsa_public_key_negotiated(
            rs,
            n=numbers.n.to_bytes(bits // 8, "big"),
            e=numbers.e.to_bytes(3, "big"),
            attrs={CKA_WRAP: True},
            purpose="public key of another implementation",
        )

    bits, handle = with_usable_size(RSA, 2048, give, asked="public key to wrap with")
    return _host_rsa_key(bits), handle


@pytest.mark.parametrize("case", _RSA_CASES, ids=lambda case: case.name.replace(" ", "-"))
class TestRsa:
    @pytest.mark.needs_function("C_WrapKey")
    def test_host_opens_the_wrapped_key(
        self, p11_module_session: Any, wrap_keys: KeyStore, case: _RsaCase
    ) -> None:
        rs = p11_module_session
        skip_unless_mechanism_flag(rs, case.mechanism, CKF_WRAP)
        keys = wrap_keys.keys(rs)
        private, public = _public_half(rs)

        def wrap(packed: PackedMechanism, host: _Host) -> tuple[bytes, _Host]:
            blob = wrap_key(
                rs.raw,
                rs.sh,
                public,
                keys.ordinary,
                case.mechanism,
                mech_param=packed,
                output_size_hint=private.key_size // 8 + 64,
            )
            return blob, host

        try:
            blob, host = _with_rsa(case, private, "wrap", wrap)
        except CkrAssertionError as exc:
            skip_if_only_for_private_keys(case.mechanism, exc)
            if claim_refusal_passes(exc, rs, probe_key=f"{case.name}:wrap"):
                return
        finally:
            destroy_quietly(rs.raw, rs.sh, public)
        _check_wrapped(rs, case.name, host, blob, keys.ordinary, len(keys.host_key))

    @pytest.mark.needs_function("C_UnwrapKey")
    def test_module_opens_a_key_wrapped_by_the_host(
        self, p11_module_session: Any, case: _RsaCase
    ) -> None:
        rs = p11_module_session
        skip_unless_mechanism_flag(rs, case.mechanism, CKF_UNWRAP)
        public, private = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.WRAP,
            public_attrs={CKA_WRAP: True, CKA_TOKEN: False},
            private_attrs={CKA_UNWRAP: True, CKA_TOKEN: False},
        )
        try:
            host_key = read_rsa_public_key_or_xfail(rs, public, label="RSA key to wrap with")

            def unwrap(packed: PackedMechanism, host: _Host) -> tuple[int, int]:
                def open_key(bits: int) -> int:
                    value = HOST_KEY[: bits // 8]
                    # Raw RSA does not say how long the key is, so the template has to.
                    raw = case.mechanism == CKM_RSA_X_509
                    blob, length = host.seal(value), len(value) if raw else None
                    return _unwrap(rs, case.name, case.mechanism, private, blob, packed, length)

                asked = "key wrapped by another implementation", case.name
                return with_usable_size(AES, 128, open_key, asked=asked)

            try:
                bits, key = _with_rsa(case, host_key, "unwrap", unwrap)
            except CkrAssertionError as exc:
                skip_if_only_for_private_keys(case.mechanism, exc)
                if claim_refusal_passes(exc, rs, probe_key=f"{case.name}:unwrap"):
                    return
            _check_unwrapped(rs, case.name, key, HOST_KEY[: bits // 8])
        finally:
            destroy_quietly(rs.raw, rs.sh, public)
            destroy_quietly(rs.raw, rs.sh, private)


class TestPrivateKey:
    """CKM_RSA_AES_KEY_WRAP with the target of the standard, an asymmetric key.

    It is wrapped as PKCS #8 (PKCS#11 v3.2, sections 6.1.19 and 6.7).
    """

    CASE = _RsaCase("RSA_AES_KEY_WRAP", CKM_RSA_AES_KEY_WRAP)

    @pytest.mark.needs_function("C_WrapKey")
    def test_host_opens_the_wrapped_key(self, p11_module_session: Any) -> None:
        rs = p11_module_session
        skip_unless_mechanism_flag(rs, self.CASE.mechanism, CKF_WRAP)
        label = f"{self.CASE.name}: another implementation opens the wrapped private key"
        host_half, wrapping = _public_half(rs)
        handles = [wrapping]
        try:
            pair = gen_rsa_keypair_or_xfail(
                rs,
                2048,
                KeyUse.SIGN,
                public_attrs={CKA_TOKEN: False},
                private_attrs={CKA_TOKEN: False, CKA_EXTRACTABLE: True},
            )
            handles.extend(pair)
            public = read_rsa_public_key_or_xfail(rs, pair[0], label="RSA key to wrap")

            def wrap(packed: PackedMechanism, host: _Host) -> tuple[bytes, _Host]:
                mechanism = self.CASE.mechanism
                blob = wrap_key(rs.raw, rs.sh, wrapping, pair[1], mechanism, mech_param=packed)
                return blob, host

            try:
                blob, host = _with_rsa(self.CASE, host_half, "wrap", wrap)
            except CkrAssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{self.CASE.name}:wrap private key"):
                    return
            try:
                opened: Any = serialization.load_der_private_key(host.open(blob), password=None)
                found = opened.public_key().public_numbers()
                wrong = "" if found == public.public_numbers() else "it gets another key"
            except (UnsupportedAlgorithm, ValueError) as exc:
                wrong = f"it opens no private key ({str(exc) or type(exc).__name__})"
            if wrong:
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label=label,
                    operation="C_WrapKey",
                    mechanism=f"CKM_{self.CASE.name}",
                    expected="the private key as PKCS #8",
                    actual=wrong,
                    summary=f"another implementation cannot use the private key that C_WrapKey "
                    f"wrapped with {self.CASE.name}: {wrong}",
                )
        finally:
            for handle in handles:
                destroy_quietly(rs.raw, rs.sh, handle)

    @pytest.mark.needs_function("C_UnwrapKey")
    def test_module_opens_a_key_wrapped_by_the_host(self, p11_module_session: Any) -> None:
        rs = p11_module_session
        mechanism = self.CASE.mechanism
        skip_unless_mechanism_flag(rs, mechanism, CKF_UNWRAP)
        label = f"{self.CASE.name}: private key wrapped by another implementation"
        handles = list(
            gen_rsa_keypair_or_xfail(
                rs,
                2048,
                KeyUse.WRAP,
                public_attrs={CKA_WRAP: True, CKA_TOKEN: False},
                private_attrs={CKA_UNWRAP: True, CKA_TOKEN: False},
            )
        )
        try:
            host_half = read_rsa_public_key_or_xfail(rs, handles[0], label="RSA key to wrap with")

            def unwrap(packed: PackedMechanism, host: _Host) -> tuple[int, int]:
                def open_key(bits: int) -> int:
                    blob = host.seal(pkcs8(_host_rsa_key(bits)))
                    attrs = _PRIVATE_KEY
                    return unwrap_key(
                        rs.raw, rs.sh, handles[1], blob, mechanism, attrs=attrs, mech_param=packed
                    )

                return with_usable_size(RSA, 2048, open_key, asked=(label,))

            try:
                bits, key = _with_rsa(self.CASE, host_half, "unwrap", unwrap)
            except CkrAssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key=f"{self.CASE.name}:unwrap private key"):
                    return
            handles.append(key)
            try:
                check_rsa_private_key(
                    rs, key, _host_rsa_key(bits), label=label, mechanism=f"CKM_{self.CASE.name}"
                )
            except CkrAssertionError as exc:
                if claim_refusal_passes(exc, rs, probe_key="SHA256_RSA_PKCS:unwrapped key"):
                    return
        finally:
            for handle in handles:
                destroy_quietly(rs.raw, rs.sh, handle)


# --- both ---


def _unwrap(
    rs: Any,
    name: str,
    mechanism: int,
    unwrapping: int,
    blob: bytes,
    packed: PackedMechanism,
    length: int | None = None,
) -> int:
    """The key in ``blob``, readable if the module allows that."""
    key_attrs = _AES_KEY if length is None else {**_AES_KEY, CKA_VALUE_LEN: length}
    key: int = negotiate_request(
        lambda attrs: unwrap_key(
            rs.raw,
            rs.sh,
            unwrapping,
            blob,
            mechanism,
            attrs={**key_attrs, **attrs},
            mech_param=packed,
        ),
        [_READABLE, {CKA_ENCRYPT: True}],
        label=f"{name} unwrap",
    )[0]
    return key


def _zeros_behind(host: _Host, size: int) -> int:
    """How many zeros the mode puts behind a key of ``size`` bytes."""
    return -size % _BLOCK if isinstance(host, _Mode) and host.fill == "zeros" else 0


def _not_compared(function: str) -> None:
    note(
        f"{function} was not compared with another implementation: the module gives neither the "
        "value of the key nor a block encrypted with it",
        ComplianceLevel.STANDARD,
    )


def _check_wrapped(rs: Any, name: str, host: _Host, blob: bytes, ordinary: int, size: int) -> None:
    """The host gets the value of ``ordinary``, a key of ``size`` bytes, out of ``blob``."""
    wrong = ""
    try:
        opened = host.open(blob)
    except (InvalidTag, ValueError) as exc:
        wrong = f"it opens nothing ({str(exc) or type(exc).__name__})"
    else:
        in_front = isinstance(host, _RsaRaw)
        value = opened[-size:] if in_front else opened[:size]
        rest = opened[:-size] if in_front else opened[size:]
        zeros = _zeros_behind(host, size)
        if len(value) != size or any(rest) or (len(rest) != zeros and not in_front):
            wrong = f"it gets {len(opened)} bytes that are not the key of {size} bytes"
        elif (compared := value_or_cipher(rs, ordinary, value)) is None:
            _not_compared("C_WrapKey")
        elif compared[0] != compared[1]:
            wrong = "it gets another key"
    if wrong:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{name}: another implementation opens the wrapped key",
            operation="C_WrapKey",
            mechanism=f"CKM_{name.partition(' ')[0]}",
            expected="the value of the key",
            actual=wrong,
            summary=f"another implementation cannot use the key that C_WrapKey wrapped with "
            f"{name}: {wrong}",
        )


def _check_unwrapped(rs: Any, name: str, key: int, value: bytes) -> None:
    try:
        compared = value_or_cipher(rs, key, value)
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    if compared is None:
        _not_compared("C_UnwrapKey")
    elif compared[0] != compared[1]:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{name}: key wrapped by another implementation",
            operation="C_UnwrapKey",
            mechanism=f"CKM_{name.partition(' ')[0]}",
            expected=compared[1],
            actual=compared[0],
            summary=f"C_UnwrapKey with {name} made another key than the one that another "
            "implementation wrapped",
        )
