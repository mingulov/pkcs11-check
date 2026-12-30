"""Composite ML-KEM and composite ML-DSA in software, for tests.

The rules are those of the two IETF drafts that the draft of PKCS #11 3.3 names:
draft-ietf-lamps-pq-composite-kem-12 and draft-ietf-lamps-pq-composite-sigs-14. Every part comes
from the cryptography package; here is only what puts the parts together.
`tests/test_composite_software.py` compares it with the examples of the two drafts.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed448,
    ed25519,
    mldsa,
    mlkem,
    padding,
    rsa,
    x448,
    x25519,
)

from pkcs11_check.raw.ec import encode_named_curve_parameters

_DER = serialization.Encoding.DER


# How each draft writes the keys of the classical part ----------------------------------------


@dataclass(frozen=True)
class _RsaKeys:
    bits: int

    #: The exponent may "vary in size", and so does the DER structure of a public key.
    public_size = None

    @property
    def ciphertext_size(self) -> int:
        return self.bits // 8

    def generate(self) -> rsa.RSAPrivateKey:
        return rsa.generate_private_key(public_exponent=65537, key_size=self.bits)

    def private_bytes(self, key: rsa.RSAPrivateKey) -> bytes:
        return key.private_bytes(
            _DER,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )

    def public_bytes(self, key: rsa.RSAPublicKey) -> bytes:
        return key.public_bytes(_DER, serialization.PublicFormat.PKCS1)

    def private_key(self, data: bytes) -> rsa.RSAPrivateKey:
        key = serialization.load_der_private_key(data, None)
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != self.bits:
            raise ValueError(f"the second part is no RSA key with {self.bits} bits")
        return key

    def public_key(self, data: bytes) -> rsa.RSAPublicKey:
        key = serialization.load_der_public_key(data)
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size != self.bits:
            raise ValueError(f"the second part is no RSA key with {self.bits} bits")
        return key


@dataclass(frozen=True)
class _EcKeys:
    curve: ec.EllipticCurve

    @property
    def _size(self) -> int:
        return (self.curve.key_size + 7) // 8

    @property
    def public_size(self) -> int:
        return 1 + 2 * self._size

    ciphertext_size = public_size

    def generate(self) -> ec.EllipticCurvePrivateKey:
        return ec.generate_private_key(self.curve)

    def private_bytes(self, key: ec.EllipticCurvePrivateKey) -> bytes:
        """An ECPrivateKey with the name of the curve and without the public key."""
        number: bytes = key.private_numbers().private_value.to_bytes(self._size, "big")
        curve = encode_named_curve_parameters(self.curve.name)
        body = b"\x02\x01\x01\x04" + bytes([len(number)]) + number
        body += b"\xa0" + bytes([len(curve)]) + curve
        return b"\x30" + bytes([len(body)]) + body

    def public_bytes(self, key: ec.EllipticCurvePublicKey) -> bytes:
        return key.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )

    def private_key(self, data: bytes) -> ec.EllipticCurvePrivateKey:
        key = serialization.load_der_private_key(data, None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != self.curve.name:
            raise ValueError(f"the second part is no private key on {self.curve.name}")
        return key

    def public_key(self, data: bytes) -> ec.EllipticCurvePublicKey:
        if len(data) != self.public_size:
            raise ValueError(f"the second part is no uncompressed point on {self.curve.name}")
        return ec.EllipticCurvePublicKey.from_encoded_point(self.curve, data)


@dataclass(frozen=True)
class _RawKeys:
    """Curve25519 and Curve448: a key is only its bytes."""

    private: Any
    public: Any
    public_size: int

    @property
    def ciphertext_size(self) -> int:
        return self.public_size

    def generate(self) -> Any:
        return self.private.generate()

    def private_bytes(self, key: Any) -> bytes:
        return bytes(key.private_bytes_raw())

    def public_bytes(self, key: Any) -> bytes:
        return bytes(key.public_bytes_raw())

    def private_key(self, data: bytes) -> Any:
        return self.private.from_private_bytes(data)

    def public_key(self, data: bytes) -> Any:
        return self.public.from_public_bytes(data)


_Keys = _RsaKeys | _EcKeys | _RawKeys


# Composite ML-KEM ----------------------------------------------------------------------------

_OAEP = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
#: The size of the first part: public key and ciphertext. The private part is a seed.
_ML_KEM_SIZES = {768: (1184, 1088), 1024: (1568, 1568)}
_ML_KEM_SEED = 64


@dataclass(frozen=True)
class CompositeKem:
    """One set of the draft: ML-KEM together with RSA or a curve."""

    level: int
    keys: Any
    label: bytes

    secret_size = 32

    @property
    def public_size(self) -> int | None:
        """The size of each public key, or None if it is not always the same."""
        second = self.keys.public_size
        return None if second is None else _ML_KEM_SIZES[self.level][0] + int(second)

    def check_public(self, public: bytes) -> None:
        """ValueError if ``public`` is not a public key of this set."""
        size = _ML_KEM_SIZES[self.level][0]
        self._first_public.from_public_bytes(public[:size])
        self.keys.public_key(public[size:])

    @property
    def ciphertext_size(self) -> int:
        return _ML_KEM_SIZES[self.level][1] + int(self.keys.ciphertext_size)

    @property
    def _first(self) -> Any:
        return {768: mlkem.MLKEM768PrivateKey, 1024: mlkem.MLKEM1024PrivateKey}[self.level]

    @property
    def _first_public(self) -> Any:
        return {768: mlkem.MLKEM768PublicKey, 1024: mlkem.MLKEM1024PublicKey}[self.level]

    def key_pair(self) -> tuple[bytes, bytes]:
        """A new public and private key."""
        seed, partner = secrets.token_bytes(_ML_KEM_SEED), self.keys.generate()
        private = seed + self.keys.private_bytes(partner)
        return self.public_of(private), private

    def public_of(self, private: bytes) -> bytes:
        first = self._first.from_seed_bytes(private[:_ML_KEM_SEED]).public_key()
        partner = self.keys.private_key(private[_ML_KEM_SEED:])
        second: bytes = self.keys.public_bytes(partner.public_key())
        return bytes(first.public_bytes_raw()) + second

    def _combined(self, first: bytes, second: bytes, ciphertext: bytes, public: bytes) -> bytes:
        return hashlib.sha3_256(first + second + ciphertext + public + self.label).digest()

    def encapsulate(self, public: bytes) -> tuple[bytes, bytes]:
        """The ciphertext and the secret."""
        size = _ML_KEM_SIZES[self.level][0]
        partner = self.keys.public_key(public[size:])
        first_secret, first = self._first_public.from_public_bytes(public[:size]).encapsulate()
        if isinstance(self.keys, _RsaKeys):
            second_secret = secrets.token_bytes(32)
            second = partner.encrypt(second_secret, _OAEP)
        else:
            own = self.keys.generate()
            second = self.keys.public_bytes(own.public_key())
            second_secret = _agreed(own, partner)
        secret = self._combined(first_secret, second_secret, second, public[size:])
        return first + second, secret

    def decapsulate(self, private: bytes, ciphertext: bytes) -> bytes:
        size = _ML_KEM_SIZES[self.level][1]
        first, second = ciphertext[:size], ciphertext[size:]
        partner = self.keys.private_key(private[_ML_KEM_SEED:])
        first_secret = self._first.from_seed_bytes(private[:_ML_KEM_SEED]).decapsulate(first)
        if isinstance(self.keys, _RsaKeys):
            second_secret = partner.decrypt(second, _OAEP)
        else:
            second_secret = _agreed(partner, self.keys.public_key(second))
        public = self.keys.public_bytes(partner.public_key())
        return self._combined(first_secret, second_secret, second, public)


def _agreed(private: Any, public: Any) -> bytes:
    if isinstance(private, ec.EllipticCurvePrivateKey):
        return private.exchange(ec.ECDH(), public)
    return bytes(private.exchange(public))


_X25519 = _RawKeys(x25519.X25519PrivateKey, x25519.X25519PublicKey, 32)
_X448 = _RawKeys(x448.X448PrivateKey, x448.X448PublicKey, 56)

#: By the number of the parameter set in the draft of PKCS #11 3.3 (CKP_COMP_KEM_...).
COMPOSITE_KEMS: dict[int, tuple[str, CompositeKem]] = {
    1: ("MLKEM768_RSA2048", CompositeKem(768, _RsaKeys(2048), b"MLKEM768-RSAOAEP2048")),
    2: ("MLKEM768_RSA3072", CompositeKem(768, _RsaKeys(3072), b"MLKEM768-RSAOAEP3072")),
    3: ("MLKEM768_RSA4096", CompositeKem(768, _RsaKeys(4096), b"MLKEM768-RSAOAEP4096")),
    4: ("MLKEM768_X25519", CompositeKem(768, _X25519, bytes.fromhex("5c2e2f2f5e5c"))),
    5: ("MLKEM768_ECDH_P256", CompositeKem(768, _EcKeys(ec.SECP256R1()), b"MLKEM768-P256")),
    6: ("MLKEM768_ECDH_P384", CompositeKem(768, _EcKeys(ec.SECP384R1()), b"MLKEM768-P384")),
    7: (
        "MLKEM768_ECDH_BRAINPOOLP256R1",
        CompositeKem(768, _EcKeys(ec.BrainpoolP256R1()), b"MLKEM768-BP256"),
    ),
    8: ("MLKEM1024_RSA3072", CompositeKem(1024, _RsaKeys(3072), b"MLKEM1024-RSAOAEP3072")),
    9: ("MLKEM1024_ECDH_P384", CompositeKem(1024, _EcKeys(ec.SECP384R1()), b"MLKEM1024-P384")),
    10: (
        "MLKEM1024_ECDH_BRAINPOOLP384R1",
        CompositeKem(1024, _EcKeys(ec.BrainpoolP384R1()), b"MLKEM1024-BP384"),
    ),
    11: ("MLKEM1024_X448", CompositeKem(1024, _X448, b"MLKEM1024-X448")),
    12: ("MLKEM1024_ECDH_P521", CompositeKem(1024, _EcKeys(ec.SECP521R1()), b"MLKEM1024-P521")),
}


# Composite ML-DSA ----------------------------------------------------------------------------

_PREFIX = b"CompositeAlgorithmSignatures2025"
#: The size of the first part: public key and signature. The private part is a seed.
_ML_DSA_SIZES = {44: (1312, 2420), 65: (1952, 3309), 87: (2592, 4627)}
_ML_DSA_SEED = 32

#: The hash of the message. SHAKE256 gives 64 bytes.
_MESSAGE_HASHES: dict[str, Callable[[bytes], bytes]] = {
    "SHA256": lambda data: hashlib.sha256(data).digest(),
    "SHA512": lambda data: hashlib.sha512(data).digest(),
    "SHAKE256": lambda data: hashlib.shake_256(data).digest(64),
}


def _pss(algorithm: hashes.HashAlgorithm) -> tuple[Any, ...]:
    return padding.PSS(padding.MGF1(algorithm), algorithm.digest_size), algorithm


def _pkcs1(algorithm: hashes.HashAlgorithm) -> tuple[Any, ...]:
    return padding.PKCS1v15(), algorithm


def _ecdsa(algorithm: hashes.HashAlgorithm) -> tuple[Any, ...]:
    return (ec.ECDSA(algorithm),)


@dataclass(frozen=True)
class CompositeSignature:
    """One set of the draft: ML-DSA together with RSA or a curve."""

    level: int
    keys: Any
    name: str
    hash_name: str
    #: What the classical signature needs beside the data: padding and hash.
    scheme: tuple[Any, ...] = ()

    @property
    def public_size(self) -> int | None:
        """The size of each public key, or None if it is not always the same."""
        second = self.keys.public_size
        return None if second is None else _ML_DSA_SIZES[self.level][0] + int(second)

    def check_public(self, public: bytes) -> None:
        """ValueError if ``public`` is not a public key of this set."""
        size = _ML_DSA_SIZES[self.level][0]
        self._first_public.from_public_bytes(public[:size])
        self.keys.public_key(public[size:])

    @property
    def first_signature_size(self) -> int:
        """Where the classical part of a signature begins."""
        return _ML_DSA_SIZES[self.level][1]

    @property
    def label(self) -> bytes:
        return f"COMPSIG-MLDSA{self.level}-{self.name}-{self.hash_name}".encode()

    @property
    def _first(self) -> Any:
        return {
            44: mldsa.MLDSA44PrivateKey,
            65: mldsa.MLDSA65PrivateKey,
            87: mldsa.MLDSA87PrivateKey,
        }[self.level]

    @property
    def _first_public(self) -> Any:
        return {
            44: mldsa.MLDSA44PublicKey,
            65: mldsa.MLDSA65PublicKey,
            87: mldsa.MLDSA87PublicKey,
        }[self.level]

    def key_pair(self) -> tuple[bytes, bytes]:
        """A new public and private key."""
        seed, partner = secrets.token_bytes(_ML_DSA_SEED), self.keys.generate()
        private = seed + self.keys.private_bytes(partner)
        return self.public_of(private), private

    def public_of(self, private: bytes) -> bytes:
        first = self._first.from_seed_bytes(private[:_ML_DSA_SEED]).public_key()
        partner = self.keys.private_key(private[_ML_DSA_SEED:])
        second: bytes = self.keys.public_bytes(partner.public_key())
        return bytes(first.public_bytes_raw()) + second

    def hash_of(self, message: bytes) -> bytes:
        """What `CKM_COMP_SIG_EXTERNAL_HASH` takes in place of the message."""
        return _MESSAGE_HASHES[self.hash_name](message)

    def _representative(self, digest: bytes, context: bytes) -> bytes:
        return _PREFIX + self.label + bytes([len(context)]) + context + digest

    def sign(self, private: bytes, digest: bytes, context: bytes = b"") -> bytes:
        """The signature of a message with this hash."""
        data = self._representative(digest, context)
        partner = self.keys.private_key(private[_ML_DSA_SEED:])
        first = self._first.from_seed_bytes(private[:_ML_DSA_SEED]).sign(data, self.label)
        return bytes(first) + bytes(partner.sign(data, *self.scheme))

    def verify(self, public: bytes, digest: bytes, signature: bytes, context: bytes = b"") -> bool:
        """Whether both signatures are right."""
        data = self._representative(digest, context)
        key_size, signature_size = _ML_DSA_SIZES[self.level]
        partner = self.keys.public_key(public[key_size:])
        first = self._first_public.from_public_bytes(public[:key_size])
        try:
            first.verify(signature[:signature_size], data, self.label)
            # An RSA key takes the scheme behind the data, and so does every other key.
            partner.verify(signature[signature_size:], data, *self.scheme)
        except InvalidSignature:
            return False
        return True


_ED25519 = _RawKeys(ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey, 32)
_ED448 = _RawKeys(ed448.Ed448PrivateKey, ed448.Ed448PublicKey, 57)


def _rsa(level: int, bits: int, form: str, hash_name: str) -> CompositeSignature:
    algorithm: hashes.HashAlgorithm = hashes.SHA384() if bits == 4096 else hashes.SHA256()
    scheme = _pss(algorithm) if form == "PSS" else _pkcs1(algorithm)
    return CompositeSignature(level, _RsaKeys(bits), f"RSA{bits}-{form}", hash_name, scheme)


def _curve(
    level: int, curve: ec.EllipticCurve, name: str, algorithm: hashes.HashAlgorithm, hash_name: str
) -> CompositeSignature:
    return CompositeSignature(level, _EcKeys(curve), f"ECDSA-{name}", hash_name, _ecdsa(algorithm))


#: By the number of the parameter set in the draft of PKCS #11 3.3 (CKP_COMP_SIG_...).
COMPOSITE_SIGNATURES: dict[int, tuple[str, CompositeSignature]] = {
    1: ("MLDSA44_RSA2048_PSS_SHA256", _rsa(44, 2048, "PSS", "SHA256")),
    2: ("MLDSA44_RSA2048_PKCS15_SHA256", _rsa(44, 2048, "PKCS15", "SHA256")),
    3: ("MLDSA44_ED25519_SHA512", CompositeSignature(44, _ED25519, "Ed25519", "SHA512")),
    4: (
        "MLDSA44_ECDSA_P256_SHA256",
        _curve(44, ec.SECP256R1(), "P256", hashes.SHA256(), "SHA256"),
    ),
    5: ("MLDSA65_RSA3072_PSS_SHA512", _rsa(65, 3072, "PSS", "SHA512")),
    6: ("MLDSA65_RSA3072_PKCS15_SHA512", _rsa(65, 3072, "PKCS15", "SHA512")),
    7: ("MLDSA65_RSA4096_PSS_SHA512", _rsa(65, 4096, "PSS", "SHA512")),
    8: ("MLDSA65_RSA4096_PKCS15_SHA512", _rsa(65, 4096, "PKCS15", "SHA512")),
    9: (
        "MLDSA65_ECDSA_P256_SHA512",
        _curve(65, ec.SECP256R1(), "P256", hashes.SHA256(), "SHA512"),
    ),
    10: (
        "MLDSA65_ECDSA_P384_SHA512",
        _curve(65, ec.SECP384R1(), "P384", hashes.SHA384(), "SHA512"),
    ),
    11: (
        "MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512",
        _curve(65, ec.BrainpoolP256R1(), "BP256", hashes.SHA256(), "SHA512"),
    ),
    12: ("MLDSA65_ED25519_SHA512", CompositeSignature(65, _ED25519, "Ed25519", "SHA512")),
    13: (
        "MLDSA87_ECDSA_P384_SHA512",
        _curve(87, ec.SECP384R1(), "P384", hashes.SHA384(), "SHA512"),
    ),
    14: (
        "MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512",
        _curve(87, ec.BrainpoolP384R1(), "BP384", hashes.SHA384(), "SHA512"),
    ),
    15: ("MLDSA87_ED448_SHAKE256", CompositeSignature(87, _ED448, "Ed448", "SHAKE256")),
    16: ("MLDSA87_RSA3072_PSS_SHA512", _rsa(87, 3072, "PSS", "SHA512")),
    17: ("MLDSA87_RSA4096_PSS_SHA512", _rsa(87, 4096, "PSS", "SHA512")),
    18: (
        "MLDSA87_ECDSA_P521_SHA512",
        _curve(87, ec.SECP521R1(), "P521", hashes.SHA512(), "SHA512"),
    ),
}
