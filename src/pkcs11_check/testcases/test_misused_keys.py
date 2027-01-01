"""Keys in operations that they are not for: another family, or the other half of the pair.

A module that looks at the permission of a key, and not at its type, takes the bytes of one kind
of key for another. The registry tests send one wrong secret key to each mechanism of a secret
key (``test_mech_negative``). Here is a table of the usual operations and the keys that do not
belong there, with the permission that the operation asks for, where the module lets a key have it.

The operation goes to its end, because a module may look at the key only there. The right key
goes first: a module that refuses that one too shows nothing.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterator
from typing import Any, NamedTuple

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes
from pkcs11_check.raw.pack_mechanisms import mech_ecdh, mech_oaep
from pkcs11_check.raw.recipes import (
    RSAUsage,
    decapsulate_key,
    decrypt_single,
    derive_key,
    destroy_quietly,
    encapsulate_key,
    encrypt_single,
    sign_single,
    unwrap_key,
    verify_single,
    wrap_key,
)
from pkcs11_check.raw.rv import NO_REASON_RVS, CkrAssertionError, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_ENCAPSULATE,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKA_WRAP,
    CKD_NULL,
    CKF_DECAPSULATE,
    CKF_DECRYPT,
    CKF_DERIVE,
    CKF_ENCAPSULATE,
    CKF_ENCRYPT,
    CKF_SIGN,
    CKF_UNWRAP,
    CKF_VERIFY,
    CKF_WRAP,
    CKG_MGF1_SHA256,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM_AES_CBC,
    CKM_AES_CCM,
    CKM_AES_ECB,
    CKM_AES_GCM,
    CKM_AES_KEY_WRAP,
    CKM_AES_KEY_WRAP_KWP,
    CKM_ECDH1_DERIVE,
    CKM_ML_KEM,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_RSA_PKCS,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA256,
    CKO_SECRET_KEY,
    CKP_ML_KEM_768,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_NOT_WRAPPABLE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)
from pkcs11_check.testcases import _authenticated_wrap as authenticated
from pkcs11_check.testcases import _verify_signature_operation as verify_signature
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._ec_export import nist_curve
from pkcs11_check.testcases._error_tuples import not_permitted_rvs
from pkcs11_check.testcases._generated_iv import CCM, GCM
from pkcs11_check.testcases._kept_keys import KeptKeys
from pkcs11_check.testcases._key_pairs import (
    KeyUse,
    gen_nist_keypair,
    gen_pqc_keypair,
    gen_rsa_keypair,
)
from pkcs11_check.testcases._signature_schemes import FAMILIES, MESSAGES, Scheme, SigningKey
from pkcs11_check.testcases._usable_sizes import rsa_len
from pkcs11_check.testcases.conftest import (
    classify_refusal,
    gen_aes_key_or_xfail,
    gen_nist_keypair_or_xfail,
    gen_rsa_keypair_or_xfail,
    has_function,
    skip_unless_mechanism_flag,
    skip_without_function,
)

pytestmark = [pytest.mark.full]

_FITTING_RVS = {
    "C_WrapKey": (CKR_WRAPPING_KEY_TYPE_INCONSISTENT, CKR_KEY_FUNCTION_NOT_PERMITTED),
    "C_UnwrapKey": (CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT, CKR_KEY_FUNCTION_NOT_PERMITTED),
    authenticated.WRAP: (CKR_WRAPPING_KEY_TYPE_INCONSISTENT, CKR_KEY_FUNCTION_NOT_PERMITTED),
    authenticated.UNWRAP: (CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT, CKR_KEY_FUNCTION_NOT_PERMITTED),
}
_USUAL_RVS = (CKR_KEY_TYPE_INCONSISTENT, CKR_KEY_FUNCTION_NOT_PERMITTED)
#: The functions of v3.2, which a module may not have. Other tests tell it if it has to.
_NEWER = {
    "C_VerifySignature": verify_signature.START,
    authenticated.WRAP: authenticated.WRAP,
    authenticated.UNWRAP: authenticated.UNWRAP,
}
_AEAD = {int(case.mechanism): case for case in (GCM, CCM)}
_WORDS = {
    "aes": "an AES key",
    "rsa": "an RSA pair",
    "ec": "an EC pair",
    "ed25519": "an Ed25519 pair",
    "ml-dsa": "an ML-DSA pair",
    "slh-dsa": "an SLH-DSA pair",
    "dsa": "a DSA pair",
    "ml-kem": "an ML-KEM pair",
}
#: The kind of key of each family of signatures.
_SIGNS_WITH = {
    "RSA_PKCS": "rsa",
    "RSA_PSS": "rsa",
    "ECDSA": "ec",
    "EDDSA": "ed25519",
    "ML_DSA": "ml-dsa",
    "SLH_DSA": "slh-dsa",
    "DSA": "dsa",
}
_FAMILY_OF_PAIR = {"ed25519": "EDDSA", "ml-dsa": "ML_DSA", "slh-dsa": "SLH_DSA", "dsa": "DSA"}
_SECRET = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: CKK_AES, CKA_TOKEN: False}


def _family(kind: str) -> str:
    return kind.removesuffix("-public").removesuffix("-private")


def _in_words(kind: str) -> str:
    half = kind.removeprefix(_family(kind)).lstrip("-")
    return f"the {half} key of {_WORDS[_family(kind)]}" if half else _WORDS[kind]


class Use(NamedTuple):
    """An operation, and the kind of key that it is for."""

    function: str
    right: str
    #: The first one that the token offers is used.
    mechanisms: tuple[int, ...]
    flag: int
    #: What the right key is made for, if the token lets a key have one use only.
    need: KeyUse = KeyUse.SIGN

    @property
    def name(self) -> str:
        return f"{self.function} {ckm_name(self.mechanisms[0])}"


def _ints(*mechanisms: int) -> tuple[int, ...]:
    return tuple(int(each) for each in mechanisms)


def _table() -> Iterator[tuple[Use, tuple[str, ...]]]:
    others = ("rsa", "ec", "ed25519", "ml-dsa")
    for family, schemes in FAMILIES.items():
        listed = tuple(each.mechanism for each in schemes)
        own = _SIGNS_WITH.get(family)
        for function, flag, half, other_half in (
            ("C_Sign", CKF_SIGN, "private", "public"),
            ("C_Verify", CKF_VERIFY, "public", "private"),
            ("C_VerifySignature", CKF_VERIFY, "public", "private"),
        ):
            wrong = tuple(f"{each}-{half}" for each in others if each != own)
            if own is None:  # an AES key for an HMAC is a case of the registry
                yield Use(function, "secret", listed, int(flag)), wrong
            else:
                wrong = (f"{own}-{other_half}", *wrong, "aes")
                yield Use(function, f"{own}-{half}", listed, int(flag)), wrong
    rsa, aes = _ints(CKM_RSA_PKCS, CKM_RSA_PKCS_OAEP), _ints(CKM_AES_CBC, CKM_AES_ECB)
    wraps = _ints(CKM_AES_KEY_WRAP, CKM_AES_KEY_WRAP_KWP)
    for function, flag, need, right, wrong in (
        ("C_Encrypt", CKF_ENCRYPT, KeyUse.DECRYPT, "rsa-public", ("rsa-private", "ec-public")),
        ("C_Decrypt", CKF_DECRYPT, KeyUse.DECRYPT, "rsa-private", ("rsa-public", "ec-private")),
        ("C_WrapKey", CKF_WRAP, KeyUse.WRAP, "rsa-public", ("rsa-private", "ec-public")),
        ("C_UnwrapKey", CKF_UNWRAP, KeyUse.WRAP, "rsa-private", ("rsa-public", "ec-private")),
    ):
        yield Use(function, right, rsa, int(flag), need), (*wrong, "aes")
        own_mechanisms = wraps if need is KeyUse.WRAP else aes
        pairs = ("rsa-public", "rsa-private", "ec-public", "ec-private")
        yield Use(function, "aes", own_mechanisms, int(flag), need), pairs
    for function, flag in authenticated.FLAGS.items():
        yield Use(function, "aes", _ints(CKM_AES_GCM, CKM_AES_CCM), int(flag), KeyUse.WRAP), pairs
    ecdh, kem = _ints(CKM_ECDH1_DERIVE), _ints(CKM_ML_KEM)
    derives = Use("C_DeriveKey", "ec-private", ecdh, int(CKF_DERIVE), KeyUse.DERIVE)
    yield derives, ("ec-public", "rsa-private", "aes")
    for function, flag, half, other_half in (
        ("C_EncapsulateKey", CKF_ENCAPSULATE, "public", "private"),
        ("C_DecapsulateKey", CKF_DECAPSULATE, "private", "public"),
    ):
        wrong = (f"ml-kem-{other_half}", f"ec-{half}", f"ml-dsa-{half}", "aes")
        yield Use(function, f"ml-kem-{half}", kem, int(flag)), wrong


CASES = {f"{use.name}: {each}": (use, each) for use, wrong in _table() for each in wrong}


def _other_half(kind: str) -> str:
    """The key that makes what this one opens or checks."""
    if kind.endswith("-private"):
        return f"{_family(kind)}-public"
    return f"{_family(kind)}-private" if kind.endswith("-public") else kind


def _packed(mechanism: int) -> PackedMechanism:
    if mechanism == CKM_AES_CBC:
        return mech_bytes(CKM_AES_CBC, bytes(16))
    if mechanism == CKM_RSA_PKCS_OAEP:
        return mech_oaep(mechanism, hash_mech=CKM_SHA256, mgf=CKG_MGF1_SHA256)
    return Scheme(mechanism).packed()


def mechanism_of(rs: Any, use: Use) -> int:
    """The mechanism to use, or a skip that names all that would do."""
    for mechanism in use.mechanisms:
        if rs.has_mechanism_flag(mechanism, use.flag):
            return mechanism
    if use.function in authenticated.FLAGS and rs.has_mechanism("AES_GCM"):
        return int(CKM_AES_GCM)  # some tokens wrap with it and do not set the flag
    names = ", ".join(ckm_name(each) for each in use.mechanisms)
    pytest.skip(f"the token lists none of these mechanisms for {use.function}: {names}")


class Keys(KeptKeys):
    """The keys of this file, made when a test needs them and then kept."""

    #: The wrong key after which the token refused the right one too.
    stopped_by: str | None = None

    def handle(self, kind: str, use: Use) -> int:
        family = _family(kind)
        if kind == "secret":
            return self.key(Scheme(mechanism_of(self.rs, use))).sign
        if family == "aes":
            allowed = dict.fromkeys(use.need.attributes, True)
            secret: tuple[int] = self._once(
                f"AES key to {use.need.name.lower()}",
                lambda: (gen_aes_key_or_xfail(self.rs, 256, {CKA_TOKEN: False, **allowed}),),
            )
            return secret[0]
        public, private = self._pair(family, use.need)
        return public if kind.endswith("-public") else private

    def _pair(self, family: str, need: KeyUse) -> tuple[int, int]:
        if family in _FAMILY_OF_PAIR:
            key: SigningKey = self.key(FAMILIES[_FAMILY_OF_PAIR[family]][0])
            return key.verify, key.sign
        if family == "ec" and need is not KeyUse.DERIVE:
            need = KeyUse.SIGN
        elif family == "rsa" and need is KeyUse.DERIVE:
            need = KeyUse.DECRYPT
        make = {"rsa": self._rsa, "ec": self._ec, "ml-kem": self._ml_kem}[family]
        what = f"{_WORDS[family]} to {need.name.lower()}"
        pair: tuple[int, int] = self._once(what, lambda: make(need))
        return pair

    def _rsa(self, need: KeyUse) -> tuple[int, int]:
        """With each permission, or else with those that the right key needs."""
        public = {CKA_TOKEN: False, CKA_WRAP: True}
        private = {CKA_TOKEN: False, CKA_UNWRAP: True}
        if self.rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            with contextlib.suppress(CkrAssertionError):
                return gen_rsa_keypair(
                    self.rs.raw, self.rs.sh, 2048, public_attrs=public, private_attrs=private
                )
        if need is KeyUse.WRAP:
            return gen_rsa_keypair_or_xfail(
                self.rs, 2048, need, public_attrs=public, private_attrs=private
            )
        usage = RSAUsage.DECRYPT if need is KeyUse.DECRYPT else RSAUsage.SIGN
        return gen_rsa_keypair_or_xfail(self.rs, 2048, need, usage=usage)

    def _ec(self, need: KeyUse) -> tuple[int, int]:
        """With each permission, if the module lets an EC key have them: some look no further."""
        public = dict.fromkeys((CKA_VERIFY, CKA_ENCRYPT, CKA_WRAP), True)
        private = dict.fromkeys((CKA_SIGN, CKA_DERIVE, CKA_DECRYPT, CKA_UNWRAP), True)
        session = {CKA_TOKEN: False}
        if self.rs.has_mechanism("EC_KEY_PAIR_GEN"):
            with contextlib.suppress(CkrAssertionError):
                return gen_nist_keypair(
                    self.rs.raw, self.rs.sh, {**session, **public}, {**session, **private}
                )
        allowed = CKA_DERIVE if need is KeyUse.DERIVE else CKA_SIGN
        return gen_nist_keypair_or_xfail(self.rs, session, {**session, allowed: True}, needs=need)

    def _ml_kem(self, _need: KeyUse) -> tuple[int, int]:
        if not self.rs.has_mechanism("ML_KEM_KEY_PAIR_GEN"):
            pytest.skip("ML_KEM_KEY_PAIR_GEN not supported by module")
        return gen_pqc_keypair(
            self.rs.raw,
            self.rs.sh,
            CKM_ML_KEM_KEY_PAIR_GEN,
            CKP_ML_KEM_768,
            {CKA_TOKEN: False, CKA_ENCAPSULATE: True},
            {CKA_TOKEN: False, CKA_DECAPSULATE: True},
        )

    def signature_size(self, use: Use, mechanism: int) -> int:
        """The bytes of a signature with the right key. Some modules want just that room."""
        family = _family(use.right)
        if family == "rsa":
            return rsa_len(self.handle("rsa-public", use))
        if family == "ec":
            return 2 * nist_curve(self.handle("ec-public", use)).size
        return self.key(Scheme(mechanism)).size

    def target(self) -> int:
        """A key that may be wrapped."""
        attrs = {CKA_TOKEN: False, CKA_EXTRACTABLE: True}
        made: tuple[int] = self._once(
            "AES key to be wrapped", lambda: (gen_aes_key_or_xfail(self.rs, 256, attrs),)
        )
        return made[0]

    def made_by_the_right_key(self, use: Use, mechanism: int) -> bytes:
        """The signature, ciphertext or wrapped key that ``use`` opens or checks."""
        raw, sh, packed = self.rs.raw, self.rs.sh, _packed(mechanism)
        maker = self.handle(_other_half(use.right), use)

        def make() -> tuple[bytes]:
            if use.function in ("C_Verify", "C_VerifySignature"):
                size = self.signature_size(use, mechanism)
                return (
                    sign_single(
                        raw,
                        sh,
                        maker,
                        mechanism,
                        MESSAGES[0],
                        mech_param=packed,
                        output_size_hint=size,
                    ),
                )
            if use.function == "C_Decrypt":
                return (encrypt_single(raw, sh, maker, mechanism, bytes(16), mech_param=packed),)
            if use.function == "C_UnwrapKey":
                return (wrap_key(raw, sh, maker, self.target(), mechanism, mech_param=packed),)
            shared, ciphertext = encapsulate_key(
                raw, sh, maker, mechanism, {**_SECRET, CKA_VALUE_LEN: 32}, mech_param=packed
            )
            destroy_quietly(raw, sh, shared)
            return (ciphertext,)

        made: tuple[bytes] = self._once(f"what {use.name} needs", make)
        return made[0]

    def sealed(self, use: Use, mechanism: int) -> authenticated.Sealed:
        """What C_WrapKeyAuthenticated makes with the right key, for the function that opens it."""
        key, target = self.handle(use.right, use), self.target()
        made: tuple[authenticated.Sealed] = self._once(
            f"what {use.name} needs with {mechanism:#x}",
            lambda: (authenticated.wrap_with_any_iv(self.rs, _AEAD[mechanism], key, target),),
        )
        return made[0]

    def mechanism_for(self, use: Use) -> int:
        """The mechanism to use, if the operation works with its own kind of key."""
        if self.stopped_by is not None:
            pytest.skip(f"the token does not work any more since {self.stopped_by}")
        mechanism = mechanism_of(self.rs, use)
        key = self.handle(use.right, use)

        def works() -> tuple[str]:
            try:
                send(self, use, mechanism, key)
            except CkrAssertionError as exc:
                if use.function in _NEWER and exc.rv == CKR_FUNCTION_NOT_SUPPORTED:
                    pytest.skip(f"{exc.operation} is not supported by this module")
                if use.function in authenticated.FLAGS and exc.rv == CKR_MECHANISM_INVALID:
                    skip_unless_mechanism_flag(self.rs, mechanism, use.flag)
                if exc.rv == CKR_OPERATION_NOT_INITIALIZED or exc.operation != use.function:
                    raise  # it contradicts the start, or was not started
                asked = f"{use.function} {ckm_name(mechanism)}"
                claim_refusal_passes(exc, self.rs, probe_key=asked)
                pytest.skip(f"the token does not allow {asked} with a key of this test")
            return ("works",)  # no number: what is kept as one is a handle to destroy

        self._once(f"{use.name}, which has to work first", works)
        return mechanism

    def has_to_work_still(self, use: Use, mechanism: int, words: str) -> None:
        """Fail if a wrong key stopped the token: some devices then refuse all until a reset."""
        try:
            send(self, use, mechanism, self.handle(use.right, use))
        except CkrAssertionError as exc:
            self.stopped_by = words
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=words,
                operation=use.function,
                mechanism=ckm_name(mechanism),
                expected=CKR_OK,
                actual=exc.rv,
                summary=f"after {words} the token refuses the right key too, which worked before",
            )


def send(keys: Keys, use: Use, mechanism: int, key: int) -> None:
    """The whole operation with ``key``. The first code that is not CKR_OK is raised."""
    raw, sh, packed = keys.rs.raw, keys.rs.sh, _packed(mechanism)
    made = 0
    if use.function in _NEWER and not has_function(keys.rs, _NEWER[use.function]):
        skip_without_function(keys.rs, _NEWER[use.function])
    if use.function == "C_Sign":
        size = keys.signature_size(use, mechanism)
        sign_single(raw, sh, key, mechanism, MESSAGES[0], mech_param=packed, output_size_hint=size)
    elif use.function == "C_Encrypt":
        encrypt_single(raw, sh, key, mechanism, bytes(16), mech_param=packed)
    elif use.function == "C_WrapKey":
        wrap_key(raw, sh, key, keys.target(), mechanism, mech_param=packed)
    elif use.function == authenticated.WRAP:
        authenticated.wrap_with_any_iv(keys.rs, _AEAD[mechanism], key, keys.target())
    elif use.function == authenticated.UNWRAP:
        made = authenticated.unwrap(
            keys.rs, _AEAD[mechanism], key, keys.sealed(use, mechanism), b"", {}
        )
    elif use.function == "C_DeriveKey":
        curve = nist_curve(keys.handle(use.right, use)).host
        point = ec.generate_private_key(curve).public_key()
        encoded = point.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        agreement = mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=encoded)
        attrs = {**_SECRET, CKA_KEY_TYPE: CKK_GENERIC_SECRET, CKA_VALUE_LEN: 32}
        made = derive_key(raw, sh, key, mechanism, attrs, mech_param=agreement)
    elif use.function == "C_EncapsulateKey":
        attrs = {**_SECRET, CKA_VALUE_LEN: 32}
        made, _ = encapsulate_key(raw, sh, key, mechanism, attrs, mech_param=packed)
    else:
        given = keys.made_by_the_right_key(use, mechanism)
        if use.function == "C_Verify":
            if not verify_single(raw, sh, key, mechanism, MESSAGES[0], given, mech_param=packed):
                raise CkrAssertionError("C_Verify", int(CKR_SIGNATURE_INVALID), "C_Verify")
        elif use.function == "C_VerifySignature":
            rv = verify_signature.start(raw, sh, packed, key, given)
            expect_rv(rv, CKR_OK, operation=verify_signature.START)
            rv = verify_signature.verify(raw, sh, MESSAGES[0])
            expect_rv(rv, CKR_OK, operation="C_VerifySignature")
        elif use.function == "C_Decrypt":
            decrypt_single(raw, sh, key, mechanism, given, mech_param=packed)
        elif use.function == "C_UnwrapKey":
            made = unwrap_key(raw, sh, key, given, mechanism, _SECRET, mech_param=packed)
        else:
            attrs = {**_SECRET, CKA_VALUE_LEN: 32}
            made = decapsulate_key(raw, sh, key, mechanism, given, attrs, mech_param=packed)
    if made:
        destroy_quietly(raw, sh, made)


@pytest.fixture(scope="module")
def _kept_keys() -> Keys:
    return Keys()


@pytest.fixture
def keys(p11_module_session: Any, _p11_module_session_holder: Any, _kept_keys: Keys) -> Keys:
    """The keys of this file, for the session of this test."""
    rs = p11_module_session
    _kept_keys.use(rs, lambda: (rs.sh, _p11_module_session_holder.reopen_count))
    return _kept_keys


@pytest.mark.parametrize("name", CASES)
def test_misused_key(keys: Keys, name: str) -> None:
    use, wrong = CASES[name]
    mechanism = keys.mechanism_for(use)
    key = keys.handle(wrong, use)
    rv, function = int(CKR_OK), use.function
    try:
        send(keys, use, mechanism, key)
    except CkrAssertionError as exc:
        if exc.rv == CKR_OPERATION_NOT_INITIALIZED:
            raise  # the start said CKR_OK
        exc.had_wrong_data()
        rv, function = int(exc.rv), exc.operation or function
    label = f"{ckm_name(mechanism)}: {use.function} with {_in_words(wrong)}"
    if rv in NO_REASON_RVS:
        keys.has_to_work_still(use, mechanism, label)
    other_half = _family(wrong) == _family(use.right)
    # The other half of a pair has the right type, and not the permission.
    fitting = not_permitted_rvs(use.function) if other_half else ()
    classify_refusal(
        rv,
        (*_FITTING_RVS.get(use.function, _USUAL_RVS), *fitting),
        label=label,
        kind="policy" if other_half else "crypto",
        operation=function,
        mechanism=ckm_name(mechanism),
    )


@pytest.mark.parametrize("kind", ["rsa-public", "ec-public"])
def test_public_key_is_not_wrapped(keys: Keys, kind: str) -> None:
    """Section 5.18.3 names secret and private keys only, so nobody can tell what is in the blob."""
    use, _ = CASES["C_WrapKey CKM_AES_KEY_WRAP: rsa-public"]
    mechanism = keys.mechanism_for(use)
    label = f"C_WrapKey of {_in_words(kind)}"
    wrapping, key = keys.handle("aes", use), keys.handle(kind, use)
    try:
        wrap_key(keys.rs.raw, keys.rs.sh, wrapping, key, mechanism, mech_param=_packed(mechanism))
    except CkrAssertionError as exc:
        exc.had_wrong_data()
        classify_refusal(
            exc.rv,
            (CKR_KEY_NOT_WRAPPABLE,),
            label=label,
            operation="C_WrapKey",
            mechanism=ckm_name(mechanism),
        )
        return
    xfail_as(
        "honest_deviation",
        label=label,
        operation="C_WrapKey",
        mechanism=ckm_name(mechanism),
        expected=CKR_KEY_NOT_WRAPPABLE,
        actual=CKR_OK,
        summary=f"{label} returned CKR_OK, but the function is for secret and private keys",
    )
