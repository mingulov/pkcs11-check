"""A key of another type, and a key without the permission, for the mechanisms of a key pair.

The registry tests for a wrong key type and for a missing permission make a secret key. Here is
the same for RSA, EC, DSA, DH and the post-quantum mechanisms, for every function that takes one
half of a pair.

The operation goes to its end, because a module may look at the key only there. What counts is
the effect: a signature with the wrong key is a failure, and a late refusal is an expected one.
A refusal shows something only if the module takes the right key, which is asked once for each
function and mechanism.
"""

from __future__ import annotations

import contextlib
import functools
import inspect
from collections.abc import Callable, Mapping
from ctypes import byref, c_ubyte
from typing import Any, NamedTuple

import pytest

from pkcs11_check.classification import raise_for_record, xfail_as
from pkcs11_check.raw import key_login
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.nonce_units import start_cipher
from pkcs11_check.raw.pack import (
    PackedMechanism,
    _mech_struct,
    _pack_bytes,
    attr_bytes,
    mech_bytes,
    mech_simple,
)
from pkcs11_check.raw.pack_mechanisms import mech_ecdh, mech_ecdh_aes_kw, mech_rsa_aes_key_wrap
from pkcs11_check.raw.recipes import (
    derive_key,
    destroy_quietly,
    output_of,
    read_attributes,
    told_attribute,
    unwrap_key,
    wrap_key,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    expect_rv,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CK_X9_42_DH1_DERIVE_PARAMS,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKD_NULL,
    CKD_SHA256_KDF,
    CKK_AES,
    CKK_EC,
    CKK_GENERIC_SECRET,
    CKM_DH_PKCS_DERIVE,
    CKM_EC_EDWARDS_KEY_PAIR_GEN,
    CKM_ECDH_AES_KEY_WRAP,
    CKM_ECDH_COF_AES_KEY_WRAP,
    CKM_ECDH_X_AES_KEY_WRAP,
    CKM_PUB_KEY_FROM_PRIV_KEY,
    CKM_RSA_AES_KEY_WRAP,
    CKM_RSA_X_509,
    CKM_X9_42_DH_DERIVE,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)
from pkcs11_check.testcases import _verify_signature_operation as verify_signature
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._dh_fixture import GROUP14_BOB_PUBLIC
from pkcs11_check.testcases._error_tuples import not_permitted_rvs
from pkcs11_check.testcases._key_forms import gen_keypair
from pkcs11_check.testcases._key_pairs import KeyUse, gen_nist_keypair
from pkcs11_check.testcases._mechanism_requirements import FLAG_OF_FUNCTION
from pkcs11_check.testcases._message_operation import end_message, start_message
from pkcs11_check.testcases._well_formed import (
    EC_PUBLIC_KEY,
    judge_valid_start,
    require_mechanism,
    skip_if_valid_is_refused,
)
from pkcs11_check.testcases._wrap_call import wrap_key_rv
from pkcs11_check.testcases._x931 import data_to_sign
from pkcs11_check.testcases._x942_positive_fixture import X942_APPENDIX_A3_BOB
from pkcs11_check.testcases.conftest import (
    classify_policy_enforcement,
    gen_aes_key_or_xfail,
    has_function,
    negative_rv_record,
    skip_without_function,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    gen_keypair_for_mech,
    generate_key_from_recipe,
    make_mech_param_or_skip,
)


class _Use(NamedTuple):
    """The pair that a function needs, and which half of it: 0 is the public key."""

    needs: KeyUse
    half: int
    wrong_type: int = int(CKR_KEY_TYPE_INCONSISTENT)
    #: The function that does the work after this one, and the one that ends a message operation.
    then: str = ""
    final: str = ""

    @property
    def permission(self) -> int:
        return int(self.needs.value[self.half][0])


_USES = {
    "C_SignInit": _Use(KeyUse.SIGN, 1, then="C_Sign"),
    "C_VerifyInit": _Use(KeyUse.SIGN, 0, then="C_Verify"),
    verify_signature.START: _Use(KeyUse.SIGN, 0, then="C_VerifySignature"),
    "C_SignRecoverInit": _Use(KeyUse.RECOVER, 1, then="C_SignRecover"),
    "C_VerifyRecoverInit": _Use(KeyUse.RECOVER, 0, then="C_VerifyRecover"),
    "C_EncryptInit": _Use(KeyUse.DECRYPT, 0, then="C_Encrypt"),
    "C_DecryptInit": _Use(KeyUse.DECRYPT, 1, then="C_Decrypt"),
    "C_MessageSignInit": _Use(KeyUse.SIGN, 1, then="C_SignMessage", final="C_MessageSignFinal"),
    "C_MessageVerifyInit": _Use(
        KeyUse.SIGN, 0, then="C_VerifyMessage", final="C_MessageVerifyFinal"
    ),
    "C_MessageEncryptInit": _Use(
        KeyUse.DECRYPT, 0, then="C_EncryptMessage", final="C_MessageEncryptFinal"
    ),
    "C_MessageDecryptInit": _Use(
        KeyUse.DECRYPT, 1, then="C_DecryptMessage", final="C_MessageDecryptFinal"
    ),
    "C_WrapKey": _Use(KeyUse.WRAP, 0, int(CKR_WRAPPING_KEY_TYPE_INCONSISTENT)),
    "C_UnwrapKey": _Use(KeyUse.WRAP, 1, int(CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT)),
    "C_DeriveKey": _Use(KeyUse.DERIVE, 1),
}
#: What makes the input of these functions, with the other half of the pair.
_MADE_BY = {
    "C_VerifyInit": "C_SignInit",
    verify_signature.START: "C_SignInit",
    "C_MessageVerifyInit": "C_SignInit",
    "C_VerifyRecoverInit": "C_SignRecoverInit",
    "C_DecryptInit": "C_EncryptInit",
    "C_MessageDecryptInit": "C_EncryptInit",
}

_SECRET_STYLES = frozenset({"symmetric", "fixed_length", "generic"})
#: Enough for every signature: one of SLH-DSA has up to 49856 bytes.
_ROOM = 50_000
_WRAPPED_KEY = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: CKK_AES, CKA_TOKEN: False}

DERIVED_SECRET: dict[int, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_GENERIC_SECRET,
    CKA_VALUE_LEN: 16,
    CKA_DERIVE: True,
    CKA_TOKEN: False,
    CKA_EXTRACTABLE: True,
    CKA_SENSITIVE: False,
}
_DERIVED_PUBLIC = {CKA_CLASS: CKO_PUBLIC_KEY, CKA_KEY_TYPE: CKK_EC, CKA_TOKEN: False}


def claim_false_or_xfail(rs: Any, key: int, flag: int, label: str) -> None:
    """Go on if the module says that the permission is false, or does not tell it."""
    value = attr_or_record(
        read_attributes(rs.raw, rs.sh, key, [flag]),
        flag,
        inherit_mechanism=False,
        label=label,
        reason="honest_deviation",
        kind="metadata",
    )
    if value is not MISSING_ATTRIBUTE and value is not False:
        classify_policy_enforcement(claimed=False, violated=False, label=label)


def _mechanism(entry: MechEntry) -> PackedMechanism:
    """The mechanism with a parameter that is right, or a skip if nobody here can make one."""
    mechanism, style = int(entry.mech_id), entry.config and entry.config.param_recipe.style
    if style == "ecdh":
        return mech_ecdh(mechanism, kdf=CKD_NULL, public_data=EC_PUBLIC_KEY[CKA_EC_POINT][2:])
    if mechanism in (CKM_ECDH_AES_KEY_WRAP, CKM_ECDH_COF_AES_KEY_WRAP, CKM_ECDH_X_AES_KEY_WRAP):
        return mech_ecdh_aes_kw(mechanism, aes_key_bits=256, kdf=CKD_SHA256_KDF)
    if mechanism == CKM_RSA_AES_KEY_WRAP:
        return mech_rsa_aes_key_wrap()
    if mechanism == CKM_DH_PKCS_DERIVE:
        return mech_bytes(mechanism, GROUP14_BOB_PUBLIC)
    if mechanism == CKM_X9_42_DH_DERIVE:
        keep: list[Any] = []
        params = CK_X9_42_DH1_DERIVE_PARAMS()
        params.kdf = CKD_NULL
        params.pPublicData, params.ulPublicDataLen = _pack_bytes(X942_APPENDIX_A3_BOB, keep)
        return _mech_struct(mechanism, params, "x942_dh1_derive", keep)
    packed: PackedMechanism | None = make_mech_param_or_skip(entry)
    return mech_simple(mechanism) if packed is None else packed


class Case:
    """One function with one mechanism, and the keys of the test."""

    #: The module that does not have C_VerifySignatureInit, which `TestVerifySignature` tells.
    _without: object = None

    def __init__(self, rs: Any, entry: MechEntry, function: str) -> None:
        self.rs, self.entry, self.function = rs, entry, function
        self.use, self.name = _USES[function], f"CKM_{entry.mech_name}"
        self.handles: list[int] = []
        self.wrapped = b""
        #: What C_VerifySignatureInit takes with the key. The others get it after the start.
        self.signature = bytes(256)
        self.key = 0

    def __enter__(self) -> Case:
        for name in (self.function, self.use.then, self.use.final):
            if name and not has_function(self.rs, name):
                flag = FLAG_OF_FUNCTION[self.function]
                skip_without_function(self.rs, name, self.entry.mech_id, flag)
        if self.function == verify_signature.START and Case._without is self.rs.raw:
            pytest.skip(f"{self.function} is not supported by this module")
        self.mechanism = _mechanism(self.entry)
        return self

    def __exit__(self, *_exc: object) -> None:
        for handle in self.handles:
            destroy_quietly(self.rs.raw, self.rs.sh, handle)

    def pair(self, *, permitted: bool = True) -> tuple[int, int]:
        """A pair for the mechanism. Only the half that the function takes may be forbidden.

        Both halves are the same secret key if the mechanism has one.
        """
        config = self.entry.config
        assert config is not None
        uses = [dict.fromkeys(half, True) for half in self.use.needs.value]
        if config.keygen_recipe.style in _SECRET_STYLES:
            attrs = {**uses[0], **uses[1], self.use.permission: permitted, CKA_TOKEN: False}
            key, _ = generate_key_from_recipe(self.rs, self.entry, config, extra_attrs=attrs)
            self.handles.append(key)
            return key, key

        def make() -> tuple[int, int]:
            return gen_keypair_for_mech(
                self.rs, self.entry, config, needs=self.use.needs, uses=(uses[0], uses[1])
            )

        if permitted:
            pair = make()
        else:
            uses[self.use.half][self.use.permission] = False
            try:
                pair = make()
            except CkrAssertionError:
                # A module may try each new pair, and then it needs both halves or none. It may
                # refuse templates that it "cannot support", C_GenerateKeyPair in section 5.18.
                uses[1 - self.use.half] = dict.fromkeys(uses[1 - self.use.half], False)
                pair = make()
        self.handles.extend(pair)
        return pair

    def key_of_another_type(self) -> int:
        """A key that could have the permission: a pair if the mechanism signs, or an AES key."""
        config = self.entry.config
        assert config is not None
        public, private = (dict.fromkeys(half, True) for half in self.use.needs.value)
        if self.use.needs in (KeyUse.SIGN, KeyUse.RECOVER):
            uses = [(public, private)]
            if self.use.needs is KeyUse.RECOVER:  # some modules give it to RSA keys only
                uses.append(({CKA_VERIFY: True}, {CKA_SIGN: True}))
            for each in uses:
                with contextlib.suppress(CkrAssertionError):
                    pair = self._other_pair(*each, edwards=config.key_type == CKK_EC)
                    self.handles.extend(pair)
                    if pair:
                        return pair[self.use.half]
        key = gen_aes_key_or_xfail(
            self.rs, 256, {**public, **private, CKA_TOKEN: False}, purpose="key of another type"
        )
        self.handles.append(key)
        return key

    def _other_pair(
        self, public: Mapping[Any, Any], private: Mapping[Any, Any], *, edwards: bool
    ) -> tuple[int, ...]:
        rs, place = self.rs, {CKA_TOKEN: False}
        generator = "EC_EDWARDS_KEY_PAIR_GEN" if edwards else "EC_KEY_PAIR_GEN"
        if not rs.has_mechanism(generator):
            return ()
        if not edwards:
            return gen_nist_keypair(rs.raw, rs.sh, {**place, **public}, {**place, **private})
        return gen_keypair(
            rs.raw,
            rs.sh,
            int(CKM_EC_EDWARDS_KEY_PAIR_GEN),
            [attr_bytes(CKA_EC_PARAMS, encode_named_curve_parameters("ed25519"))],
            [],
            {**place, **public},
            {**place, **private},
        )

    # -- the calls

    def start(self, key: int) -> int:
        """The answer of the function to ``key``."""
        rs = self.rs
        if self.use.final:
            self.key = key
            return start_message(rs.raw, rs.sh, self.function, self.mechanism, key)
        if self.use.then:
            self.key = key
            if self.function == verify_signature.START:
                rv = verify_signature.start(rs.raw, rs.sh, self.mechanism, key, self.signature)
                if rv == CKR_FUNCTION_NOT_SUPPORTED:
                    Case._without = rs.raw
                    pytest.skip(f"{self.function} is not supported by this module")
                return rv
            if self.function in ("C_EncryptInit", "C_DecryptInit"):
                return start_cipher(rs.raw, self.function, rs.sh, self.mechanism, key)
            return int(getattr(rs.raw, self.function)(rs.sh, self.mechanism.byref(), key))
        if self.function == "C_WrapKey":
            return wrap_key_rv(rs.raw, rs.sh, self.mechanism, key, self._target())
        try:
            if self.function == "C_UnwrapKey":
                # Raw RSA does not tell the length of the key.
                length = {CKA_VALUE_LEN: 16} if self.entry.mech_id == CKM_RSA_X_509 else {}
                made = unwrap_key(
                    rs.raw,
                    rs.sh,
                    key,
                    self.wrapped,
                    self.entry.mech_id,
                    attrs={**_WRAPPED_KEY, **length},
                    mech_param=self.mechanism,
                )
            else:
                public = self.entry.mech_id == CKM_PUB_KEY_FROM_PRIV_KEY
                made = derive_key(
                    rs.raw,
                    rs.sh,
                    key,
                    self.entry.mech_id,
                    attrs=_DERIVED_PUBLIC if public else DERIVED_SECRET,
                    mech_param=self.mechanism,
                )
        except CkrAssertionError as exc:
            return exc.rv
        self.handles.append(made)
        return int(CKR_OK)

    def work(self, given: bytes) -> int:
        """The answer of the function that does the work. ``given`` is what it opens or checks."""
        text, size = self._text(), CK_ULONG(_ROOM)
        out, data = (c_ubyte * _ROOM)(), (c_ubyte * len(text)).from_buffer_copy(text)
        signed = (c_ubyte * len(given)).from_buffer_copy(given)
        name = self.use.then
        arguments: list[Any] = [data, len(text), out, byref(size)]
        if name == "C_VerifySignature":
            arguments = [data, len(text)]
        elif "Verify" in name and "Recover" not in name:
            arguments = [data, len(text), signed, len(given)]
        elif given:
            arguments = [signed, len(given), out, byref(size)]
        if self.use.final:  # no parameter, and no associated data
            arguments = [None, 0, *([None, 0] if "crypt" in name else []), *arguments]
        if self.use.half:
            key_login.log_in(self.rs.raw, self.rs.sh, self.key)
        rv = int(getattr(self.rs.raw, name)(self.rs.sh, *arguments))
        if rv == CKR_OPERATION_NOT_INITIALIZED:
            expect_rv(rv, CKR_OK, operation=name)  # the start said that it is
        self.made = output_of(name, rv, out, size.value)
        return rv

    def end(self) -> None:
        if self.use.final:
            end_message(self.rs.raw, self.rs.sh, self.use.final)

    def _text(self) -> bytes:
        config = self.entry.config
        assert config is not None
        return data_to_sign(config, b"a message of 32 bytes to sign it")

    def _target(self) -> int:
        target = gen_aes_key_or_xfail(
            self.rs,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False, CKA_TOKEN: False},
            purpose="key to wrap",
        )
        self.handles.append(target)
        return target

    def wrap(self, public: int) -> None:
        """Make the input of C_UnwrapKey."""
        self.wrapped = wrap_key(
            self.rs.raw,
            self.rs.sh,
            public,
            self._target(),
            self.entry.mech_id,
            mech_param=self.mechanism,
            output_size_hint=1024,
        )

    def wrap_with(self, public: int) -> None:
        """The same, and a verdict if the module does not wrap."""
        try:
            self.wrap(public)
        except CkrAssertionError as exc:
            judge_valid_start(self.rs, exc.rv, "C_WrapKey", int(self.entry.mech_id))
            raise

    def made_by(self, partner: int) -> bytes:
        """A genuine input for ``work``, made with the other half of the pair."""
        other = Case(self.rs, self.entry, _MADE_BY[self.function])
        other.mechanism = self.mechanism
        if other.start(partner) != CKR_OK or other.work(b"") != CKR_OK:
            return b""
        return other.made

    def sign_with(self, private: int) -> None:
        """Make the signature that C_VerifySignatureInit takes, if the module makes one."""
        if self.function == verify_signature.START:
            self.signature = self.made_by(private) or self.signature

    # -- the judgement

    def judge(
        self, rv: int, late: int | None, expected: tuple[int, ...], label: str, **more: Any
    ) -> None:
        """``rv``: the answer of the function. ``late``: of the one that did the work after it.

        After a late refusal the fault is in the start, which took the key: the codes for the key
        belong there. An undefined code is a fault of the function that gave it.
        """
        details = {"label": label, "mechanism": self.name, **more}
        if late is not None and late != CKR_OK:
            summary = (
                f"{label}: {self.function} answered CKR_OK, and only {self.use.then} "
                f"refused, with {ckr_name(late)}"
            )
            if is_standard_ckr(late) or is_vendor_defined_ckr(late):
                xfail_as(
                    "nonspec_reject",
                    operation=self.function,
                    expected=expected,
                    actual=rv,
                    summary=summary,
                    **details,
                )
            record = negative_rv_record(
                late, (), operation=self.use.then, summary=summary, **details
            )
        else:
            require_mechanism(
                self.rs, rv, self.function, int(self.entry.mech_id), self._ask_the_right_key
            )
            record = negative_rv_record(rv, expected, operation=self.function, **details)
        if record is not None:
            raise_for_record(record)

    def _ask_the_right_key(self) -> int:
        pair = self.pair()
        if self.function == "C_UnwrapKey":
            self.wrap_with(pair[0])
        self.sign_with(pair[1])
        rv = self.start(pair[self.use.half])
        judge_valid_start(self.rs, rv, self.function, int(self.entry.mech_id))
        self.end()
        return rv


def refuses_another_type(rs: Any, entry: MechEntry, function: str) -> None:
    """The function must not take a key of another type than the one of the mechanism.

    PKCS#11 v3.2, 5.1.6: CKR_KEY_TYPE_INCONSISTENT goes before CKR_KEY_FUNCTION_NOT_PERMITTED. The
    second one is right too for a key that did not get the permission.
    """
    with Case(rs, entry, function) as case:
        if function == "C_UnwrapKey":
            case.wrap_with(case.pair()[0])
        key = case.key_of_another_type()
        expected: tuple[int, ...] = (case.use.wrong_type,)
        if told_attribute(rs.raw, rs.sh, key, case.use.permission) is not True:
            expected = (*expected, *not_permitted_rvs(function))
        rv = case.start(key)
        if rv in (CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE):
            case.sign_with(case.pair()[1])  # nothing but the key may be wrong
            rv = case.start(key)
        late = None
        if rv == CKR_OK and case.use.then:
            late = case.work(bytes(256) if function in _MADE_BY else b"")
            case.end()
        label = f"{entry.mech_name} {function} with a key of another type"
        case.judge(rv, late, expected, label, kind="crypto")


def refuses_without_permission(rs: Any, entry: MechEntry, function: str) -> None:
    """The function must not use a key whose permission for it is false."""
    if entry.mech_id == CKM_PUB_KEY_FROM_PRIV_KEY:
        # CKA_DERIVE false says that no key can be derived, section 4.8. But the new public key
        # gets CKA_DERIVE "of the private key" as its default, section 6.43.8, so it may be false.
        pytest.skip(f"{entry.mech_name}: the standard does not say that it needs CKA_DERIVE")
    with Case(rs, entry, function) as case:
        pair = case.pair(permitted=False)
        key, partner = pair[case.use.half], pair[1 - case.use.half]
        label = f"{entry.mech_name} {function} with {ATTR_NAMES[case.use.permission]}=False"
        claim_false_or_xfail(rs, key, case.use.permission, label)
        if function == "C_UnwrapKey":
            case.wrap_with(partner)
        case.sign_with(partner)
        rv, late = case.start(key), None
        if rv == CKR_OK and case.use.then:
            late = case.work(bytes(256) if function in _MADE_BY else b"")
            case.end()
            # A genuine input shows whether the module really does the work.
            if function == verify_signature.START:
                pass  # it had the genuine signature already
            elif function in _MADE_BY and late != CKR_OK and (given := case.made_by(partner)):
                if case.start(key) == CKR_OK:
                    late = case.work(given)
                    case.end()
        if CKR_OK == rv and not late:
            classify_policy_enforcement(claimed=True, violated=True, label=label)
        case.judge(rv, late, not_permitted_rvs(function), label)


def refuses_wrapped_data(
    cut: Callable[[bytes], bytes], what: str, expected: tuple[int, ...]
) -> Callable[[Any, MechEntry, str], None]:
    """A judge for C_UnwrapKey with genuine data that went through ``cut``.

    RSA takes exactly as many bytes as its modulus has, tables 39, 42 and 45 of PKCS#11 v3.2. The
    other data is one such block or a public point, and then the key under AES key wrap.
    """

    def judge(rs: Any, entry: MechEntry, function: str) -> None:
        with Case(rs, entry, function) as case:
            public, private = case.pair()
            try:
                case.wrap(public)
            except CkrAssertionError as exc:
                pytest.skip(f"{entry.mech_name}: no wrapped key, {ckr_name(exc.rv)}")
            genuine, case.wrapped = case.wrapped, cut(case.wrapped)
            rv = case.start(private)
            case.wrapped = genuine
            skip_if_valid_is_refused(
                rv,
                (function, "genuine data", entry.mech_id),
                lambda: case.start(private),
                f"{function}({case.name}) with genuine data",
            )
            label = f"{entry.mech_name} {function} with {what} wrapped blob"
            record = negative_rv_record(
                rv, expected, label=label, operation=function, mechanism=case.name
            )
            if record is not None:
                raise_for_record(record)

    return judge


def skip_if_own_key_is_refused(
    rs: Any, entry: MechEntry, function: str, rv: int, mechanism: PackedMechanism | None = None
) -> None:
    """After a secret key of another type was refused with ``rv``: the right one must work."""

    def send() -> int:
        with Case(rs, entry, function) as case:
            case.mechanism = mechanism or case.mechanism
            answer = case.start(case.pair()[case.use.half])
            if answer == CKR_OK:
                case.end()
            return answer

    key = (function, "own key", entry.mech_id)
    what = f"{function}(CKM_{entry.mech_name}) with a key of its own type"
    skip_if_valid_is_refused(rv, key, send, what)


def also_with_key_pairs[**P](
    judge: Callable[[Any, MechEntry, str], None], function: str
) -> Callable[[Callable[P, None]], Callable[P, None]]:
    """For a registry test that makes a secret key: a mechanism of a key pair gets ``judge``."""

    def decorate(test: Callable[P, None]) -> Callable[P, None]:
        parameters = inspect.signature(test)

        @functools.wraps(test)
        def run(*args: P.args, **kwargs: P.kwargs) -> None:
            _self, rs, entry = parameters.bind(*args, **kwargs).arguments.values()
            if entry.config is None:
                pytest.skip(f"{entry.mech_name}: no registry config")
            if entry.config.keygen_recipe.style in _SECRET_STYLES:
                test(*args, **kwargs)
            else:
                judge(rs, entry, function)

        return run

    return decorate
