"""Derivations that C_DeriveKey must refuse, for every mechanism that derives from a secret key.

Four rules: a base key of a type that the mechanism does not take, a base key whose CKA_DERIVE is
false, no parameter, and a malformed one. `DERIVATIONS` has for each mechanism the request that
the standard calls right, and each rule changes one thing in it. Sections are those of PKCS#11
v3.2.

A refusal shows something only if the module takes the right request. That is asked once for each
mechanism, and the test is skipped if it does not. The tests of the mechanism itself judge that.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, NamedTuple

import pytest

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes, mech_simple, mech_ulong
from pkcs11_check.raw.pack_mechanisms import (
    mech_hkdf,
    mech_ike1_extended_derive,
    mech_ike1_prf_derive,
    mech_ike2_prf_plus_derive,
    mech_ike_prf_derive,
    mech_ssl3_key_mat,
    mech_ssl3_master_key_derive,
    mech_string_data,
    mech_tls12_extended_master_key_derive,
    mech_tls12_key_mat,
    mech_tls12_master_key_derive,
    mech_tls_kdf,
    mech_tls_prf,
    mech_wtls_key_mat,
    mech_wtls_master_key_derive,
    mech_wtls_prf,
)
from pkcs11_check.raw.recipes import derive_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_AES_CBC_ENCRYPT_DATA_PARAMS,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKK,
    CKK_AES,
    CKK_DES,
    CKK_DES3,
    CKK_EC,
    CKK_GENERIC_SECRET,
    CKK_SEED,
    CKK_SHA256_HMAC,
    CKM_AES_CBC_ENCRYPT_DATA,
    CKM_AES_ECB_ENCRYPT_DATA,
    CKM_CONCATENATE_BASE_AND_DATA,
    CKM_CONCATENATE_BASE_AND_KEY,
    CKM_CONCATENATE_DATA_AND_BASE,
    CKM_DES3_ECB_ENCRYPT_DATA,
    CKM_DES_ECB_ENCRYPT_DATA,
    CKM_EXTRACT_KEY_FROM_KEY,
    CKM_HKDF_DATA,
    CKM_HKDF_DERIVE,
    CKM_IKE1_EXTENDED_DERIVE,
    CKM_IKE1_PRF_DERIVE,
    CKM_IKE2_PRF_PLUS_DERIVE,
    CKM_IKE_PRF_DERIVE,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SHA512_T_KEY_DERIVATION,
    CKM_SP800_108_COUNTER_KDF,
    CKM_SP800_108_DOUBLE_PIPELINE_KDF,
    CKM_SP800_108_FEEDBACK_KDF,
    CKM_SSL3_KEY_AND_MAC_DERIVE,
    CKM_SSL3_MASTER_KEY_DERIVE,
    CKM_SSL3_MASTER_KEY_DERIVE_DH,
    CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE,
    CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH,
    CKM_TLS12_KDF,
    CKM_TLS12_KEY_AND_MAC_DERIVE,
    CKM_TLS12_KEY_SAFE_DERIVE,
    CKM_TLS12_MASTER_KEY_DERIVE,
    CKM_TLS12_MASTER_KEY_DERIVE_DH,
    CKM_TLS_KDF,
    CKM_TLS_KEY_AND_MAC_DERIVE,
    CKM_TLS_MASTER_KEY_DERIVE,
    CKM_TLS_MASTER_KEY_DERIVE_DH,
    CKM_TLS_PRF,
    CKM_WTLS_CLIENT_KEY_AND_MAC_DERIVE,
    CKM_WTLS_MASTER_KEY_DERIVE,
    CKM_WTLS_MASTER_KEY_DERIVE_DH_ECC,
    CKM_WTLS_PRF,
    CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE,
    CKM_XOR_BASE_AND_DATA,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_OK,
)
from pkcs11_check.testcases._derive_requests import (
    CIPHER_ENCRYPT_DATA_DERIVE_CASES,
    derive_key_material_to_params,
    mech_block_cbc_encrypt_data,
)
from pkcs11_check.testcases._error_tuples import (
    MALFORMED_PARAMETER_RVS,
    MISSING_PARAMETER_RVS,
    not_permitted_rvs,
)
from pkcs11_check.testcases._generated_key import secret_key_or_generate
from pkcs11_check.testcases._import_negotiation import refusal_codes
from pkcs11_check.testcases._key_pair_refusals import DERIVED_SECRET, claim_false_or_xfail
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._key_type_contracts import DERIVES_FROM_ANY_SECRET_KEY
from pkcs11_check.testcases._left_keys import handle_fields
from pkcs11_check.testcases._sp800_108_keys import COUNTER, FEEDBACK, PIPELINE
from pkcs11_check.testcases._sp800_108_keys import parameters as sp800_108
from pkcs11_check.testcases._usable_sizes import AES, normal_size
from pkcs11_check.testcases._well_formed import skip_if_valid_is_refused
from pkcs11_check.testcases.conftest import (
    IMPORT_STORAGE_SHAPE_REJECTS,
    classify_negative_rv,
    classify_policy_enforcement,
    destroy_returned_handles,
    gen_nist_keypair_or_xfail,
    import_secret_key_negotiated,
    is_known_error,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import gen_symmetric_key, pick_key_size

_KEY_REFUSED_RVS = refusal_codes(
    *IMPORT_STORAGE_SHAPE_REJECTS, CKR_KEY_SIZE_RANGE, CKR_KEY_TYPE_INCONSISTENT
)

_BLOCK = b"derive__test__01"  # one block of 16 bytes, and two of 8
_CLIENT, _SERVER = bytes(range(32)), bytes(range(32, 64))
#: What the mechanisms for key material give to their keys. They take the rest from the base key.
_KEY_MATERIAL: dict[Any, Any] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_GENERIC_SECRET,
    CKA_SENSITIVE: False,
    CKA_EXTRACTABLE: True,
    CKA_DERIVE: True,
    CKA_TOKEN: False,
}
#: A derived key may not be open if its base key is not, section 6.43.4 for example.
_BASE_KEY: dict[int, Any] = {CKA_TOKEN: False, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}
#: The largest AES key. No AES key has the 48 bytes of a secret of SSL and TLS.
_AES_BYTES = 32
#: The ciphers with one size of key, and that size in bytes.
_ONE_SIZE = {int(CKK_DES): 8, int(CKK_DES3): 24, int(CKK_SEED): 16}


def _secret(length: int) -> dict[Any, Any]:
    return {**DERIVED_SECRET, CKA_VALUE_LEN: length}


#: The wrong key of this type is the private half of a pair.
_PRIVATE = CKK_EC


class Derivation(NamedTuple):
    """The right request with one mechanism."""

    #: Makes the parameter. The attempt makes the other keys that it names.
    parameter: Callable[[int, _Attempt], PackedMechanism | None]
    #: The type and the size of the base key. None for a cipher: the registry makes its key.
    base: tuple[int, int] | None = (CKK_GENERIC_SECRET, 32)
    #: The types of key that the standard does not let it take. `_PRIVATE` is a private key, the
    #: only one that is wrong if the standard names no type of secret key.
    wrong: tuple[CKK, ...] = (_PRIVATE,)
    template: Mapping[Any, Any] = DERIVED_SECRET
    #: Whether phKey receives the handle. The others write what they make to their parameter.
    handle: bool = True
    #: Whether what comes out are keys. CKA_DERIVE is about "other keys", section 4.8.
    keys: bool = True
    #: Whether the standard names the size of the base key. A wrong key may have another one then.
    sized: bool = False


class _Attempt:
    """The requests of one test, and what they make."""

    def __init__(self, rs: Any, entry: MechEntry) -> None:
        self.rs, self.entry = rs, entry
        self.mechanism, self.name = int(entry.mech_id), f"CKM_{entry.mech_name}"
        self.case = _case(entry)
        self.handles: list[int] = []

    def __enter__(self) -> _Attempt:
        return self

    def __exit__(self, *_exc: object) -> None:
        destroy_returned_handles(self.rs, *self.handles)

    def secret_key(self, key_type: int, size: int, *, derive: bool = True) -> int:
        """An imported secret key, or a generated one if the module imports none.

        A module may refuse both, for example because it has no open keys. Then nothing of the
        mechanism can be seen here. The tests of C_CreateObject judge that.
        """
        attrs = {**_BASE_KEY, CKA_DERIVE: derive}
        what = f"{self.entry.mech_name}: a secret key for C_DeriveKey"
        value = b"\3\3" + bytes(range(2, size))  # a pre-master secret begins with its version
        try:
            key = secret_key_or_generate(
                self.rs,
                lambda: import_secret_key_negotiated(
                    self.rs, key_type, value, attrs=attrs, purpose=what
                ),
                key_type=key_type,
                size=size,
                attrs=attrs,
            )
        except AssertionError as exc:
            if is_known_error(exc, _KEY_REFUSED_RVS):
                pytest.skip(f"{what} was refused: {exc}")
            xfail_if_known_ckr(exc, _KEY_REFUSED_RVS, f"{what} was refused")  # a vendor code
            raise
        self.handles.append(key)
        return key

    def right_key(self, *, derive: bool = True) -> int:
        """A base key that the mechanism takes, apart from CKA_DERIVE."""
        if self.case.base is not None:
            return self.secret_key(*self.case.base, derive=derive)
        config = self.entry.config
        assert config is not None
        attrs = {**_BASE_KEY, CKA_DERIVE: derive}
        key = gen_symmetric_key(self.rs, self.entry, config, extra_attrs=attrs)
        self.handles.append(key)
        return key

    def wrong_key(self, key_type: int) -> int:
        """A base key that has only the wrong type, and the right size if the type has it."""
        if key_type == _PRIVATE:
            pair = gen_nist_keypair_or_xfail(
                self.rs, private_attrs={CKA_DERIVE: True}, needs=KeyUse.DERIVE
            )
            self.handles.extend(pair)
            return pair[1]
        size = self.case.base[1] if self.case.base else self._cipher_bytes()
        return self.secret_key(key_type, min(size, _AES_BYTES))

    def _cipher_bytes(self) -> int:
        """The size of `right_key` for a cipher."""
        config = self.entry.config
        assert config is not None and config.key_type is not None
        if (size := _ONE_SIZE.get(int(config.key_type))) is not None:
            return size
        bits = pick_key_size(self.entry, config) or 8 * _AES_BYTES
        return int(normal_size(self.rs, AES, bits) if config.key_type == CKK_AES else bits) // 8

    def parameter(self) -> PackedMechanism:
        return self.case.parameter(self.mechanism, self) or mech_simple(self.mechanism)

    def send(self, key: int, mechanism: PackedMechanism) -> int:
        """The answer of C_DeriveKey. What it makes goes away at the end of the test."""
        rs, template = self.rs, self.case.template
        try:
            if not self.case.handle:
                derive_key_material_to_params(rs, key, template, mechanism)
            else:
                self.handles.append(
                    derive_key(
                        rs.raw, rs.sh, key, self.mechanism, attrs=template, mech_param=mechanism
                    )
                )
        except CkrAssertionError as exc:
            return int(exc.rv)
        finally:
            if (made := getattr(mechanism, "key_mat_out", None)) is not None:
                self.handles.extend(handle_fields(made).values())
        return int(CKR_OK)

    def judge(self, rv: int, expected: tuple[int, ...], label: str, **more: Any) -> None:
        """The verdict on a request that has one fault, which was answered with ``rv``."""
        skip_if_valid_is_refused(
            rv,
            ("C_DeriveKey", "the right request", self.mechanism),
            lambda: self.send(self.right_key(), self.parameter()),
            f"C_DeriveKey({self.name}) with a right key and a right parameter",
        )
        classify_negative_rv(
            rv, expected, label=label, operation="C_DeriveKey", mechanism=self.name, **more
        )


def _plain(_mechanism: int, _attempt: _Attempt) -> None:
    return None


def _data(mechanism: int, _attempt: _Attempt) -> PackedMechanism:
    return mech_string_data(mechanism, _BLOCK)


def _cbc(params: type[Any]) -> Callable[[int, _Attempt], PackedMechanism]:
    iv = bytes(range(len(params().iv)))
    return lambda mechanism, _: mech_block_cbc_encrypt_data(mechanism, params, iv=iv, data=_BLOCK)


def _hkdf(mechanism: int, _attempt: _Attempt) -> PackedMechanism:
    return mech_hkdf(mechanism, hash_mech=CKM_SHA256, salt=b"salt", info=b"info")


def _ssl3_master(mechanism: int, _attempt: _Attempt) -> PackedMechanism:
    diffie_hellman = mechanism in (CKM_SSL3_MASTER_KEY_DERIVE_DH, CKM_TLS_MASTER_KEY_DERIVE_DH)
    return mech_ssl3_master_key_derive(mechanism, _CLIENT, _SERVER, with_version=not diffie_hellman)


def _tls12_master(mechanism: int, _attempt: _Attempt) -> PackedMechanism:
    version = mechanism != CKM_TLS12_MASTER_KEY_DERIVE_DH
    return mech_tls12_master_key_derive(
        mechanism, _CLIENT, _SERVER, CKM_SHA256, with_version=version
    )


def _tls12_extended(mechanism: int, _attempt: _Attempt) -> PackedMechanism:
    version = mechanism != CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH
    return mech_tls12_extended_master_key_derive(
        mechanism, CKM_SHA256, bytes(range(32)), with_version=version
    )


def _tls_kdf(mechanism: int, _attempt: _Attempt) -> PackedMechanism:
    return mech_tls_kdf(mechanism, CKM_SHA256, b"EXPORTER-pkcs11-check", _CLIENT, _SERVER)


def _ike_prf(mechanism: int, _attempt: _Attempt) -> PackedMechanism:
    return mech_ike_prf_derive(
        mechanism,
        prf_mechanism=CKM_SHA256_HMAC,
        initiator_nonce=_CLIENT,
        responder_nonce=_SERVER,
        data_as_key=True,
    )


def _ike1_prf(mechanism: int, attempt: _Attempt) -> PackedMechanism:
    return mech_ike1_prf_derive(
        mechanism,
        prf_mechanism=CKM_SHA256_HMAC,
        keygxy_handle=attempt.secret_key(CKK_GENERIC_SECRET, 32),
        initiator_cookie=_CLIENT[:8],
        responder_cookie=_SERVER[:8],
        key_number=0,
    )


_TLS_BASE = (CKK_GENERIC_SECRET, 48)
_PRF_BASE = (CKK_SHA256_HMAC, 32)
_WTLS_BASE = (CKK_GENERIC_SECRET, 20)


def _master(
    parameter: Callable[[int, _Attempt], PackedMechanism], *, sized: bool = False
) -> Derivation:
    return Derivation(parameter, _TLS_BASE, (CKK_AES,), _secret(48), sized=sized)


def _ssl3_material(mechanism: int, _attempt: _Attempt) -> PackedMechanism:
    return mech_ssl3_key_mat(mechanism, _CLIENT, _SERVER)


def _tls12_material(mechanism: int, _attempt: _Attempt) -> PackedMechanism:
    return mech_tls12_key_mat(mechanism, _CLIENT, _SERVER, CKM_SHA256)


def _counted(name: str) -> Callable[[int, _Attempt], PackedMechanism]:
    return lambda _mechanism, _attempt: sp800_108(name, (), dkm_length=True)[0]


def _wtls_material(mechanism: int, _attempt: _Attempt) -> PackedMechanism:
    return mech_wtls_key_mat(mechanism, CKM_SHA256, _CLIENT[:16], _SERVER[:16])


def _wtls_master(mechanism: int, _attempt: _Attempt) -> PackedMechanism:
    version = mechanism == CKM_WTLS_MASTER_KEY_DERIVE
    return mech_wtls_master_key_derive(
        mechanism, CKM_SHA256, _CLIENT[:16], _SERVER[:16], with_version=version
    )


def _by_encryption() -> dict[int, Derivation]:
    """Section 6.17, and the same for the other ciphers: the base key encrypts the data."""
    rows = {
        int(mechanism): Derivation(_data, None, (CKK_GENERIC_SECRET,))
        for mechanism in (
            CKM_AES_ECB_ENCRYPT_DATA,
            CKM_DES_ECB_ENCRYPT_DATA,
            CKM_DES3_ECB_ENCRYPT_DATA,
        )
    }
    structures = {
        number: case.cbc_params_cls for number, case in CIPHER_ENCRYPT_DATA_DERIVE_CASES.items()
    }
    structures[int(CKM_AES_CBC_ENCRYPT_DATA)] = CK_AES_CBC_ENCRYPT_DATA_PARAMS
    for mechanism, structure in structures.items():
        make = _data if structure is None else _cbc(structure)
        rows[mechanism] = Derivation(make, None, (CKK_GENERIC_SECRET,))
    return rows


DERIVATIONS: dict[int, Derivation] = {
    **_by_encryption(),
    # Sections 6.20.5 and following, and 6.43: the value of "another secret key".
    **{int(mechanism): Derivation(_plain) for mechanism in DERIVES_FROM_ANY_SECRET_KEY},
    CKM_SHA512_T_KEY_DERIVATION: Derivation(lambda number, _: mech_ulong(number, 256)),
    CKM_CONCATENATE_BASE_AND_DATA: Derivation(_data),
    CKM_CONCATENATE_DATA_AND_BASE: Derivation(_data),
    CKM_XOR_BASE_AND_DATA: Derivation(_data),
    CKM_EXTRACT_KEY_FROM_KEY: Derivation(lambda number, _: mech_ulong(number, 0)),
    CKM_CONCATENATE_BASE_AND_KEY: Derivation(
        lambda number, attempt: mech_ulong(number, attempt.right_key())
    ),
    # Section 6.62.3: "must be of type CKK_HKDF or CKK_GENERIC_SECRET", of the size of the hash.
    CKM_HKDF_DERIVE: Derivation(_hkdf, wrong=(CKK_AES, _PRIVATE)),
    # 6.62.4: the same, but it makes a data object.
    CKM_HKDF_DATA: Derivation(
        _hkdf,
        wrong=(CKK_AES, _PRIVATE),
        template={CKA_CLASS: CKO_DATA, CKA_VALUE_LEN: 32, CKA_TOKEN: False},
        keys=False,
    ),
    # Section 6.42: "a symmetric base key". Which types fit to an HMAC is not said there.
    **{
        int(mechanism): Derivation(_counted(name))
        for mechanism, name in (
            (CKM_SP800_108_COUNTER_KDF, COUNTER),
            (CKM_SP800_108_FEEDBACK_KDF, FEEDBACK),
            (CKM_SP800_108_DOUBLE_PIPELINE_KDF, PIPELINE),
        )
    },
    # Section 6.64.3: with bDataAsKey the base key "must be of type CKK_GENERIC_SECRET", and the
    # output has the length of the PRF. 6.64.4 to 6.64.6: "must be the key type of the prf".
    CKM_IKE_PRF_DERIVE: Derivation(_ike_prf, wrong=(CKK_AES,), template=_secret(32)),
    CKM_IKE1_PRF_DERIVE: Derivation(_ike1_prf, _PRF_BASE, (CKK_AES,), _secret(32)),
    CKM_IKE2_PRF_PLUS_DERIVE: Derivation(
        lambda number, _: mech_ike2_prf_plus_derive(
            number, prf_mechanism=CKM_SHA256_HMAC, seed_data=_CLIENT + _SERVER
        ),
        _PRF_BASE,
        (CKK_AES,),
        _secret(48),
    ),
    CKM_IKE1_EXTENDED_DERIVE: Derivation(
        lambda number, _: mech_ike1_extended_derive(
            number, prf_mechanism=CKM_SHA256_HMAC, extra_data=_CLIENT
        ),
        _PRF_BASE,
        (CKK_AES,),
        _secret(48),
    ),
    # Sections 6.39.4 and 6.40.4: from a "48-byte generic secret key".
    CKM_SSL3_MASTER_KEY_DERIVE: _master(_ssl3_master, sized=True),
    CKM_TLS_MASTER_KEY_DERIVE: _master(_ssl3_master, sized=True),
    CKM_TLS12_MASTER_KEY_DERIVE: _master(_tls12_master, sized=True),
    CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE: _master(_tls12_extended, sized=True),
    # 6.39.5 and 6.40.5: from an "arbitrary length generic secret key".
    CKM_SSL3_MASTER_KEY_DERIVE_DH: _master(_ssl3_master),
    CKM_TLS_MASTER_KEY_DERIVE_DH: _master(_ssl3_master),
    CKM_TLS12_MASTER_KEY_DERIVE_DH: _master(_tls12_master),
    CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH: _master(_tls12_extended),
    # 6.39.6, 6.40.6 and 6.40.7: from "the master_secret key". No type is named.
    **{
        int(mechanism): Derivation(make, _TLS_BASE, template=_KEY_MATERIAL, handle=False)
        for mechanism, make in (
            (CKM_SSL3_KEY_AND_MAC_DERIVE, _ssl3_material),
            (CKM_TLS_KEY_AND_MAC_DERIVE, _ssl3_material),
            (CKM_TLS12_KEY_AND_MAC_DERIVE, _tls12_material),
            (CKM_TLS12_KEY_SAFE_DERIVE, _tls12_material),
        )
    },
    # Section 6.40.8 names no key type. CKM_TLS_PRF is deprecated there, and it only gives bytes.
    CKM_TLS_KDF: Derivation(_tls_kdf, _TLS_BASE),
    CKM_TLS12_KDF: Derivation(_tls_kdf, _TLS_BASE),
    CKM_TLS_PRF: Derivation(
        lambda number, _: mech_tls_prf(number, _CLIENT + _SERVER, b"master secret", 48),
        _TLS_BASE,
        template=_secret(48),
        keys=False,
    ),
    # Sections 6.41.4 and 6.41.5 only say "variable length secret key", and the others no more.
    **{
        int(mechanism): Derivation(_wtls_master, _WTLS_BASE, template=_secret(20))
        for mechanism in (CKM_WTLS_MASTER_KEY_DERIVE, CKM_WTLS_MASTER_KEY_DERIVE_DH_ECC)
    },
    **{
        int(mechanism): Derivation(_wtls_material, _WTLS_BASE, template=_KEY_MATERIAL, handle=False)
        for mechanism in (CKM_WTLS_CLIENT_KEY_AND_MAC_DERIVE, CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE)
    },
    CKM_WTLS_PRF: Derivation(
        lambda number, _: mech_wtls_prf(number, CKM_SHA256, _CLIENT, b"key expansion", 16),
        _WTLS_BASE,
        template={},
        handle=False,
        keys=False,
    ),
}


def _case(entry: MechEntry) -> Derivation:
    """The right request, or a skip for a mechanism for which this suite has none."""
    case = DERIVATIONS.get(int(entry.mech_id))
    if case is None:
        pytest.skip(f"{entry.mech_name}: no request here that the standard calls right")
    return case


def refuses_another_type(rs: Any, entry: MechEntry) -> None:
    """C_DeriveKey must not take a base key of a type that the mechanism does not take."""
    with _Attempt(rs, entry) as attempt:
        expected: tuple[int, ...] = (CKR_KEY_TYPE_INCONSISTENT,)
        if attempt.case.sized:
            expected = (*expected, CKR_KEY_SIZE_RANGE)  # an AES key has the wrong size too
        answers, no_key = [], None
        for key_type in attempt.case.wrong:
            try:
                mechanism, key = attempt.parameter(), attempt.wrong_key(key_type)
            except pytest.skip.Exception as exc:
                no_key = exc  # the token may have the other type
                continue
            answers.append((attempt.send(key, mechanism), key_type))
        if no_key is not None:
            if not answers:
                raise no_key
            tried = ", ".join(str(key_type) for _, key_type in answers)
            text = f"{entry.mech_name}: of the wrong keys only {tried} was tried. {no_key}"
            note(text, ComplianceLevel.STANDARD, reference="PKCS#11 C_DeriveKey")
        # A key that was taken counts more than a poor code for another one.
        for rv, key_type in sorted(answers, key=lambda each: each[0] != CKR_OK):
            label = f"{entry.mech_name} derive with wrong key type {key_type!s}"
            attempt.judge(rv, expected, label, kind="policy")


def refuses_without_permission(rs: Any, entry: MechEntry) -> None:
    """C_DeriveKey must not use a base key whose CKA_DERIVE is false."""
    with _Attempt(rs, entry) as attempt:
        if not attempt.case.keys:
            pytest.skip(f"{entry.mech_name}: it makes no key, and CKA_DERIVE is about other keys")
        label = f"{entry.mech_name} C_DeriveKey with CKA_DERIVE=False"
        mechanism, key = attempt.parameter(), attempt.right_key(derive=False)
        claim_false_or_xfail(rs, key, CKA_DERIVE, label)
        rv = attempt.send(key, mechanism)
        if rv == CKR_OK:
            classify_policy_enforcement(claimed=True, violated=True, label=label)
        attempt.judge(rv, not_permitted_rvs("C_DeriveKey"), label)


def refuses_a_bad_parameter(rs: Any, entry: MechEntry, *, malformed: bool) -> None:
    """C_DeriveKey must not work without the parameter of the mechanism, or with one byte of it."""
    with _Attempt(rs, entry) as attempt:
        key = attempt.right_key()
        bad = mech_bytes(entry.mech_id, b"\x00") if malformed else mech_simple(entry.mech_id)
        what = "malformed non-NULL params" if malformed else "missing required params"
        attempt.judge(
            attempt.send(key, bad),
            MALFORMED_PARAMETER_RVS if malformed else MISSING_PARAMETER_RVS,
            f"{entry.mech_name} C_DeriveKey with {what}",
        )
