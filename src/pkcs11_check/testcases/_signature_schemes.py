"""Signature mechanisms by family, with a key, genuine signatures and a check by this host.

C_MessageSignInit, C_MessageVerifyInit and C_VerifySignatureInit take the mechanisms of
C_SignInit and C_VerifyInit. A module may have a fault there for one kind of key only, and may
offer these functions for some mechanisms only. So each family names several mechanisms, the
usual ones first, and a test takes the first that works.

A test file makes each key once, and asks C_Sign once for each message.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
from collections.abc import Callable
from typing import Any, NamedTuple

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.der import decode_ec_point
from pkcs11_check.raw.ec import (
    encode_edwards_curve_name_parameters,
    encode_named_curve_parameters,
)
from pkcs11_check.raw.pack import PackedMechanism, attr_ulong, mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_pss
from pkcs11_check.raw.recipes import (
    RSAUsage,
    destroy_quietly,
    gen_keypair,
    pack_attrs,
    sign_single,
    told_attribute,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, is_refusal
from pkcs11_check.raw.types_std import (
    CKA,
    CKA_BASE,
    CKA_DERIVE,
    CKA_EC_POINT,
    CKA_MODULUS,
    CKA_PARAMETER_SET,
    CKA_PRIME,
    CKA_PUBLIC_EXPONENT,
    CKA_SIGN,
    CKA_SUBPRIME,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VERIFY,
    CKF_VERIFY,
    CKG_MGF1_SHA256,
    CKG_MGF1_SHA512,
    CKK_DSA,
    CKK_GENERIC_SECRET,
    CKM_DSA,
    CKM_DSA_KEY_PAIR_GEN,
    CKM_DSA_SHA1,
    CKM_DSA_SHA256,
    CKM_ECDSA,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_ECDSA_SHA512,
    CKM_EDDSA,
    CKM_ML_DSA,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_RSA_PKCS,
    CKM_RSA_PKCS_PSS,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA512,
    CKM_SHA512_HMAC,
    CKM_SHA512_RSA_PKCS,
    CKM_SHA512_RSA_PKCS_PSS,
    CKM_SLH_DSA,
    CKM_SLH_DSA_KEY_PAIR_GEN,
    CKP_ML_DSA_44,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
    CKP_SLH_DSA_SHA2_128F,
    CKP_SLH_DSA_SHA2_128S,
    CKP_SLH_DSA_SHAKE_128F,
)
from pkcs11_check.testcases._capability import cached_info
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._ec_export import NistCurve, judge_wrong_width, nist_curve
from pkcs11_check.testcases._generated_key import generated_instead, secret_key_for_mechanism
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._known_domains import known_domain
from pkcs11_check.testcases._local_verify import (
    MalformedSignature,
    dsa_local,
    ecdsa_local,
    ecdsa_local_prehashed,
    ml_dsa_local,
    rsa_pkcs15_local,
    rsa_pss_local_recover_mgf,
)
from pkcs11_check.testcases._param_fidelity import judge_pss_signature
from pkcs11_check.testcases._usable_sizes import (
    ML_DSA,
    SIZES,
    SLH_DSA,
    rsa_len,
    with_usable_size,
)
from pkcs11_check.testcases._well_formed import remembered_request
from pkcs11_check.testcases.conftest import (
    gen_edwards_keypair_or_xfail,
    gen_nist_keypair_or_xfail,
    gen_rsa_keypair_or_xfail,
)

#: Three different messages. The mechanisms without a hash take a digest, so all have its size.
MESSAGES = tuple(hashlib.sha256(f"message {number}".encode()).digest() for number in range(3))
#: Where a message is cut for the functions that take it in parts.
CUT = 16


class Scheme(NamedTuple):
    """A mechanism that signs, and what the standard lets it do with a message in parts."""

    mechanism: int
    sign_parts: bool = True
    verify_parts: bool = True

    @property
    def name(self) -> str:
        return ckm_name(self.mechanism)

    def packed(self) -> PackedMechanism:
        if self.mechanism not in _PSS:
            return mech_simple(self.mechanism)
        hash_mechanism, mgf, size = _PSS[self.mechanism]
        return mech_pss(self.mechanism, hash_mech=hash_mechanism, mgf=mgf, salt_len=size)


_PSS = {
    int(CKM_SHA256_RSA_PKCS_PSS): (CKM_SHA256, CKG_MGF1_SHA256, 32),
    int(CKM_SHA512_RSA_PKCS_PSS): (CKM_SHA512, CKG_MGF1_SHA512, 64),
    int(CKM_RSA_PKCS_PSS): (CKM_SHA256, CKG_MGF1_SHA256, 32),
}

FAMILIES: dict[str, tuple[Scheme, ...]] = {
    "RSA_PKCS": (
        Scheme(int(CKM_SHA256_RSA_PKCS)),
        Scheme(int(CKM_SHA512_RSA_PKCS)),
        Scheme(int(CKM_RSA_PKCS), sign_parts=False, verify_parts=False),
    ),
    "RSA_PSS": (
        Scheme(int(CKM_SHA256_RSA_PKCS_PSS)),
        Scheme(int(CKM_SHA512_RSA_PKCS_PSS)),
        Scheme(int(CKM_RSA_PKCS_PSS), sign_parts=False, verify_parts=False),
    ),
    "ECDSA": (
        Scheme(int(CKM_ECDSA_SHA256)),
        Scheme(int(CKM_ECDSA_SHA384)),
        Scheme(int(CKM_ECDSA_SHA512)),
        Scheme(int(CKM_ECDSA), sign_parts=False, verify_parts=False),
    ),
    "EDDSA": (Scheme(int(CKM_EDDSA)),),
    "ML_DSA": (Scheme(int(CKM_ML_DSA)),),
    # PKCS#11 v3.2, table SLH-DSA Mechanisms vs. Functions, note 1: a verification in parts
    # needs the signature first, which only C_VerifySignatureInit gives.
    "SLH_DSA": (Scheme(int(CKM_SLH_DSA), verify_parts=False),),
    "HMAC": (Scheme(int(CKM_SHA256_HMAC)), Scheme(int(CKM_SHA512_HMAC))),
    "DSA": (
        Scheme(int(CKM_DSA_SHA256)),
        Scheme(int(CKM_DSA_SHA1)),
        Scheme(int(CKM_DSA), sign_parts=False, verify_parts=False),
    ),
}
#: The same, for a test that needs any one mechanism: short keys and signatures first.
ANY_FAMILY = ("HMAC", "ECDSA", "EDDSA", "RSA_PKCS", "RSA_PSS", "ML_DSA", "SLH_DSA", "DSA")

#: Whether this host accepts the signature of a message, or None if it cannot tell.
type HostCheck = Callable[[Scheme, bytes, bytes], bool | None]


class SigningKey(NamedTuple):
    sign: int
    verify: int
    #: Size of a signature in bytes.
    size: int
    check: HostCheck
    #: The public key, if it is one of RSA and the module told it.
    rsa_public: rsa.RSAPublicKey | None = None


def _host_cannot_tell(_scheme: Scheme, _data: bytes, _signature: bytes) -> None:
    return None


def _told(rs: Any, handle: int, *attributes: int) -> list[bytes] | None:
    """The values of a public key, or None if the module does not tell all of them.

    Other tests judge that. Here C_Verify takes the place of the host then.
    """
    try:
        values = [told_attribute(rs.raw, rs.sh, handle, attribute) for attribute in attributes]
    except CkrAssertionError as exc:
        if not is_refusal(exc.rv):
            raise
        return None
    found = [value for value in values if isinstance(value, bytes) and value]
    return found if len(found) == len(attributes) else None


def rsa_public_key(rs: Any, handle: int) -> rsa.RSAPublicKey | None:
    """The public key ``handle`` for this host, or None if the module does not tell it."""
    told = _told(rs, handle, CKA_MODULUS, CKA_PUBLIC_EXPONENT)
    if told is None:
        return None
    modulus, exponent = (int.from_bytes(value, "big") for value in told)
    try:
        return rsa.RSAPublicNumbers(exponent, modulus).public_key()
    except ValueError:
        return None


def _rsa_digest(scheme: Scheme) -> hashes.HashAlgorithm:
    sha512 = scheme.mechanism in (CKM_SHA512_RSA_PKCS, CKM_SHA512_RSA_PKCS_PSS)
    return hashes.SHA512() if sha512 else hashes.SHA256()


def _rsa_check(public: rsa.RSAPublicKey | None) -> HostCheck:
    if public is None:
        return _host_cannot_tell

    def check(scheme: Scheme, data: bytes, signature: bytes) -> bool | None:
        if scheme.mechanism == CKM_RSA_PKCS:
            try:
                return (
                    public.recover_data_from_signature(signature, padding.PKCS1v15(), None) == data
                )
            except (InvalidSignature, ValueError):
                return False
        digest = _rsa_digest(scheme)
        if scheme.mechanism in _PSS:
            # `Signer.judge_parameters` looks at the salt and at the hash of MGF1.
            hashed = utils.Prehashed(digest) if scheme.mechanism == CKM_RSA_PKCS_PSS else digest
            return rsa_pss_local_recover_mgf(public, data, signature, hashed) is not None
        return rsa_pkcs15_local(public, data, signature, digest)

    return check


def _point(rs: Any, handle: int, *sizes: int) -> bytes | None:
    """CKA_EC_POINT with or without its DER wrapping, if it has one of these ``sizes``."""
    told = _told(rs, handle, CKA_EC_POINT)
    if told is None:
        return None
    if len(told[0]) in sizes:
        return told[0]
    try:
        point = decode_ec_point(told[0])
    except ValueError:
        return None
    return point if len(point) in sizes else None


def _ecdsa_check(rs: Any, handle: int, curve: NistCurve) -> HostCheck:
    point = _point(rs, handle, 2 * curve.size + 1, curve.size + 1)  # or a compressed one
    if point is None:
        return _host_cannot_tell
    try:
        public = ec.EllipticCurvePublicKey.from_encoded_point(curve.host, point)
    except ValueError:
        return _host_cannot_tell

    def check(scheme: Scheme, data: bytes, signature: bytes) -> bool | None:
        if scheme.mechanism == CKM_ECDSA:
            return ecdsa_local_prehashed(public, data, signature, hashes.SHA256(), curve.size)
        digest: hashes.HashAlgorithm = {
            int(CKM_ECDSA_SHA384): hashes.SHA384,
            int(CKM_ECDSA_SHA512): hashes.SHA512,
        }.get(scheme.mechanism, hashes.SHA256)()
        return ecdsa_local(public, data, signature, digest, curve.size)

    return check


def _eddsa_check(rs: Any, handle: int) -> HostCheck:
    point = _point(rs, handle, 32)
    if point is None:
        return _host_cannot_tell
    public = ed25519.Ed25519PublicKey.from_public_bytes(point)

    def check(_scheme: Scheme, data: bytes, signature: bytes) -> bool | None:
        try:
            public.verify(signature, data)
        except InvalidSignature:
            return False
        return True

    return check


def _dsa_check(rs: Any, handle: int, domain: dict[CKA, bytes]) -> HostCheck:
    told = _told(rs, handle, CKA_VALUE)
    if told is None:
        return _host_cannot_tell
    numbers = (domain[CKA_PRIME], domain[CKA_SUBPRIME], domain[CKA_BASE], told[0])

    def check(scheme: Scheme, data: bytes, signature: bytes) -> bool | None:
        if scheme.mechanism != CKM_DSA:
            data = hashlib.new(
                "sha1" if scheme.mechanism == CKM_DSA_SHA1 else "sha256", data
            ).digest()
        return dsa_local(numbers, data, signature)

    return check


def _ml_dsa_check(rs: Any, handle: int, parameter_set: int) -> HostCheck:
    told = _told(rs, handle, CKA_VALUE)
    if told is None:
        return _host_cannot_tell

    def check(_scheme: Scheme, data: bytes, signature: bytes) -> bool | None:
        try:
            return ml_dsa_local(parameter_set, told[0], data, signature)
        except ValueError:  # that is no public key of this parameter set
            return None

    return check


def _hmac_check(value: bytes) -> HostCheck:
    def check(scheme: Scheme, data: bytes, signature: bytes) -> bool | None:
        digest = "sha512" if scheme.mechanism == CKM_SHA512_HMAC else "sha256"
        return hmac.compare_digest(hmac.digest(value, data, digest), signature)

    return check


#: EdDSA with a key of RFC 8032. Only such a key takes a CK_EDDSA_PARAMS. For a curve of RFC 8410,
#: which has an object identifier, "the mechanism is implicitly given by the curve, which is EdDSA
#: in pure mode" (PKCS#11 v3.2, 6.3.14).
WITH_CURVE_NAME = "EDDSA with the curve name edwards25519"

_FOR_VERIFYING = {CKA_VERIFY: True, CKA_TOKEN: False}
_FOR_SIGNING = {CKA_SIGN: True, CKA_TOKEN: False}

#: Signature sizes of FIPS 204, table 2, and FIPS 205, table 2.
_ML_DSA_SETS = {int(CKP_ML_DSA_65): 3309, int(CKP_ML_DSA_44): 2420, int(CKP_ML_DSA_87): 4627}
_SLH_DSA_SETS = {
    int(CKP_SLH_DSA_SHA2_128F): 17088,
    int(CKP_SLH_DSA_SHAKE_128F): 17088,
    int(CKP_SLH_DSA_SHA2_128S): 7856,
}


def _pair_of_a_set(rs: Any, generator: int, kind: str) -> tuple[int, int, int]:
    """A key pair of the first parameter set that the module takes: the set and both keys."""
    name = ckm_name(generator)
    if not rs.has_mechanism(name.removeprefix("CKM_")):
        pytest.skip(f"no key for this test: {name} not supported by module")

    def generate(parameter_set: int) -> tuple[int, int]:
        with remembered_request(
            rs.sh, generator, parameter_set, templates=(_FOR_VERIFYING, _FOR_SIGNING)
        ):
            return gen_keypair(
                rs.raw,
                rs.sh,
                generator,
                pub_base=[attr_ulong(CKA_PARAMETER_SET, parameter_set)],
                priv_base=[],
                public_attrs=_FOR_VERIFYING,
                private_attrs=_FOR_SIGNING,
            )

    def discard(pair: tuple[int, int]) -> None:
        for key in pair:
            destroy_quietly(rs.raw, rs.sh, key)

    parameter_set, pair = with_usable_size(
        kind, SIZES[kind][0], generate, asked="signing", discard=discard
    )
    return int(parameter_set), *pair


def _dsa_key(rs: Any) -> SigningKey:
    generator = int(CKM_DSA_KEY_PAIR_GEN)
    if not rs.has_mechanism("DSA_KEY_PAIR_GEN"):
        pytest.skip("no key for this test: DSA_KEY_PAIR_GEN not supported by module")
    domain = known_domain(CKK_DSA, cached_info(rs, generator)["max_key_size"])
    with remembered_request(rs.sh, generator, templates=(_FOR_VERIFYING, _FOR_SIGNING)):
        public, private = gen_keypair(
            rs.raw,
            rs.sh,
            generator,
            pub_base=pack_attrs(domain),
            priv_base=[],
            public_attrs=_FOR_VERIFYING,
            private_attrs=_FOR_SIGNING,
        )
    check = _dsa_check(rs, public, domain)
    return SigningKey(private, public, 2 * len(domain[CKA_SUBPRIME]), check)


def _hmac_key(rs: Any, scheme: Scheme) -> SigningKey:
    size = 64 if scheme.mechanism == CKM_SHA512_HMAC else 32
    uses = {CKA_SIGN: True, CKA_VERIFY: True, CKA_TOKEN: False}
    key_type = int(CKK_GENERIC_SECRET)
    try:
        key, value = secret_key_for_mechanism(
            rs, scheme.mechanism, key_type, bytes(range(1, size + 1)), uses
        )
    except CkrAssertionError as exc:
        made = generated_instead(rs, exc, key_type=key_type, size=size, attrs=uses)
        if made is None:
            raise
        return SigningKey(made, made, size, _host_cannot_tell)
    return SigningKey(key, key, size, _hmac_check(value))


def _make_key(rs: Any, family: str, scheme: Scheme) -> SigningKey:
    if family == "HMAC":
        return _hmac_key(rs, scheme)
    if family == "DSA":
        return _dsa_key(rs)
    if family in ("RSA_PKCS", "RSA_PSS"):
        public, private = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN, usage=RSAUsage.SIGN)
        told = rsa_public_key(rs, public)
        return SigningKey(private, public, rsa_len(public), _rsa_check(told), told)
    if family == "ECDSA":
        public, private = gen_nist_keypair_or_xfail(rs, _FOR_VERIFYING, _FOR_SIGNING)
        curve = nist_curve(public)
        return SigningKey(private, public, 2 * curve.size, _ecdsa_check(rs, public, curve))
    if family in ("EDDSA", WITH_CURVE_NAME):
        curve_parameters = (
            encode_named_curve_parameters("ed25519")
            if family == "EDDSA"
            else encode_edwards_curve_name_parameters("edwards25519")
        )
        public, private = gen_edwards_keypair_or_xfail(
            rs, curve_parameters, _FOR_VERIFYING, _FOR_SIGNING
        )
        return SigningKey(private, public, 64, _eddsa_check(rs, public))
    if family == "ML_DSA":
        used, public, private = _pair_of_a_set(rs, int(CKM_ML_DSA_KEY_PAIR_GEN), ML_DSA)
        check = _ml_dsa_check(rs, public, used)
        return SigningKey(private, public, _ML_DSA_SETS[used], check)
    used, public, private = _pair_of_a_set(rs, int(CKM_SLH_DSA_KEY_PAIR_GEN), SLH_DSA)
    return SigningKey(private, public, _SLH_DSA_SETS[used], _host_cannot_tell)


def _pair_that_must_not_sign(rs: Any, family: str) -> SigningKey:
    """A key pair without CKA_SIGN and CKA_VERIFY, made for another use."""
    if family == "ECDSA":
        public, private = gen_nist_keypair_or_xfail(
            rs,
            {CKA_VERIFY: False, CKA_TOKEN: False},
            {CKA_SIGN: False, CKA_DERIVE: True, CKA_TOKEN: False},
        )
        size = 2 * nist_curve(public).size
    else:
        public, private = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            usage=RSAUsage.DECRYPT,
            public_attrs={CKA_VERIFY: False},
            private_attrs={CKA_SIGN: False},
        )
        size = rsa_len(public)
    return SigningKey(private, public, size, _host_cannot_tell)


_FAMILY_OF = {scheme.mechanism: name for name, schemes in FAMILIES.items() for scheme in schemes}


class Signer:
    """The keys and signatures of a test file, made when a test needs them and then kept.

    ``session`` tells which session holds them: a new one has lost them all.
    """

    def __init__(self) -> None:
        self.rs: Any = None
        #: Functions that answered CKR_FUNCTION_NOT_SUPPORTED to a valid start.
        self.unsupported: set[str] = set()
        self._session: Callable[[], object] = lambda: None
        self._kept_for: object = None
        self._made: dict[object, Any] = {}
        self._signatures: dict[tuple[int, bytes], bytes] = {}

    def use(self, rs: Any, session: Callable[[], object]) -> Signer:
        self.rs, self._session = rs, session
        return self

    def listed(self, family: str, *flags: int) -> list[Scheme]:
        """The mechanisms of a family that the token lists with all these flags.

        On another curve than P-256 the one with a hash of its strength comes first.
        """
        found = [
            scheme
            for scheme in FAMILIES[family]
            if all(self.rs.has_mechanism_flag(scheme.mechanism, int(flag)) for flag in flags)
        ]
        if family == "ECDSA":
            made = self._made.get(family)
            fits = nist_curve(made.verify if made else "secp256r1").fits
            found.sort(key=lambda scheme: scheme.mechanism != fits)
        return found

    def _once(self, kind: object, make: Callable[[], Any]) -> Any:
        """What ``make`` gives, asked for once in a session, also if the module refuses."""
        if self._session() != self._kept_for:
            self._made.clear()
            self._signatures.clear()
            self._kept_for = self._session()
        if kind not in self._made:
            self._made[kind] = None  # stays if the module refuses, which ends this test
            self._made[kind] = make()
        if self._made[kind] is None:
            pytest.skip(f"no key for {kind}: an earlier test of this file did not get one")
        return self._made[kind]

    def key(self, scheme: Scheme) -> SigningKey:
        family = _FAMILY_OF[scheme.mechanism]
        kind = {"HMAC": scheme.name, "RSA_PSS": "RSA", "RSA_PKCS": "RSA"}.get(family, family)
        key: SigningKey = self._once(kind, lambda: _make_key(self.rs, family, scheme))
        return key

    def key_with_curve_name(self, scheme: Scheme) -> SigningKey:
        """A key for EdDSA with a context, which that of `key` does not take."""
        make = functools.partial(_make_key, self.rs, WITH_CURVE_NAME, scheme)
        key: SigningKey = self._once(WITH_CURVE_NAME, make)
        return key

    def own_key(self, scheme: Scheme) -> SigningKey:
        """A new key like that of `key`, for a test that destroys it."""
        return _make_key(self.rs, _FAMILY_OF[scheme.mechanism], scheme)

    def pair_that_must_not_sign(self, family: str) -> SigningKey:
        """A key pair of ``family`` without CKA_SIGN and CKA_VERIFY."""
        kind = f"{family} without CKA_SIGN and CKA_VERIFY"
        pair: SigningKey = self._once(kind, lambda: _pair_that_must_not_sign(self.rs, family))
        return pair

    def signature(self, scheme: Scheme, data: bytes) -> bytes:
        """What C_Sign makes of ``data``, for the functions that verify."""
        key = self.key(scheme)
        kept = self._signatures.get((scheme.mechanism, data))
        if kept is not None:
            return kept
        made = sign_single(
            self.rs.raw,
            self.rs.sh,
            key.sign,
            scheme.mechanism,
            data,
            mech_param=scheme.packed(),
            output_size_hint=key.size,
        )
        if self._host_accepts(scheme, data, made, "C_Sign", "a signature") is False:
            self._wrong(scheme, made, "C_Sign", "a signature", "this host")
        self._signatures[scheme.mechanism, data] = made
        return made

    def require_genuine(
        self, scheme: Scheme, data: bytes, signature: bytes, operation: str, what: str
    ) -> None:
        """Fail unless ``signature``, which ``operation`` made, is one of ``data``."""
        genuine, judge = self._host_accepts(scheme, data, signature, operation, what), "this host"
        if genuine is None:
            judge = "C_Verify"
            if not self.rs.has_mechanism_flag(scheme.mechanism, int(CKF_VERIFY)):
                pytest.skip(
                    f"nobody can check the signature of {operation} with {scheme.name}: this host "
                    "does not have the public key or the algorithm, and the token does not verify"
                )
            try:
                genuine = verify_single(
                    self.rs.raw,
                    self.rs.sh,
                    self.key(scheme).verify,
                    scheme.mechanism,
                    data,
                    signature,
                    mech_param=scheme.packed(),
                )
            except CkrAssertionError as exc:
                if exc.operation != "C_Verify":
                    raise
                claim_refusal_passes(exc, self.rs, probe_key=f"{scheme.name}: {what}")
                return
        if not genuine:
            self._wrong(scheme, signature, operation, what, judge)

    def judge_parameters(
        self, scheme: Scheme, data: bytes, signature: bytes, operation: str, what: str
    ) -> None:
        """Judge the salt and the MGF1 of a genuine signature of RSA-PSS.

        Another one than the asked one ends the test as an expected failure, so call this when
        everything else of the test is judged.
        """
        public = self.key(scheme).rsa_public
        if scheme.mechanism in _PSS and public is not None:
            judge_pss_signature(
                public,
                data,
                signature,
                _rsa_digest(scheme),
                label=f"{scheme.name}: {what}",
                operation=operation,
                mechanism=scheme.name,
                prehashed=scheme.mechanism == CKM_RSA_PKCS_PSS,
            )

    def _host_accepts(
        self, scheme: Scheme, data: bytes, signature: bytes, operation: str, what: str
    ) -> bool | None:
        try:
            return self.key(scheme).check(scheme, data, signature)
        except MalformedSignature as exc:
            judge_wrong_width(
                exc,
                signature,
                label=f"{scheme.name}: {what}",
                operation=operation,
                mechanism=scheme.name,
            )

    def _wrong(
        self, scheme: Scheme, signature: bytes, operation: str, what: str, judge: str
    ) -> None:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=f"{scheme.name}: {what}",
            operation=operation,
            mechanism=scheme.name,
            expected="a signature of the message",
            actual=f"{len(signature)} bytes",
            summary=f"{scheme.name}: {operation} answered CKR_OK, but {what} is wrong: {judge} "
            "does not accept it for this message",
        )
