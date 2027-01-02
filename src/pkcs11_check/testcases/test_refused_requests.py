"""A refused request leaves nothing behind.

PKCS#11 v3.2, sections 5.7.1, 5.7.2, 5.18.1, 5.18.2, 5.18.4, 5.18.5, 5.18.8 and 5.18.9 say the same
of each function that makes an object: if the call cannot support the precise template, "it will
fail and return without creating any" object. A pair of keys is never made by half. With a class
or type that does not fit the mechanism, a generation "fails and returns" an error (5.18.1, 5.18.2),
and no AES key has 17 bytes or none.

The object that a wrong module leaves is hard to see for a client: it got an error and no handle. So
each request has a label that nothing else has, and a search looks for it afterwards. The same
request without the defect follows, because a module that refuses every one shows nothing.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from functools import partial
from typing import Any, NamedTuple

import pytest
from asn1crypto.core import OctetString  # type: ignore[import-untyped]
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pkcs11_check.classification import classify
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import attr_bytes
from pkcs11_check.raw.recipes import (
    RSAUsage,
    copy_object,
    create_object,
    decapsulate_key,
    destroy_quietly,
    encapsulate_key,
    gen_ec_keypair,
    gen_keypair,
    gen_rsa_keypair,
    gen_secret_key,
    unwrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_MODULUS,
    CKA_PRIVATE_EXPONENT,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKK_RSA,
    CKM_AES_KEY_GEN,
    CKM_AES_KEY_WRAP,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDH1_DERIVE,
    CKM_ML_KEM,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_OK,
)
from pkcs11_check.testcases._attempts import Attempts
from pkcs11_check.testcases._ec_export import nist_curve
from pkcs11_check.testcases._given_key_material import judge_given_material
from pkcs11_check.testcases._new_object_calls import (
    NEW_AES,
    derive_aes,
    ecdh_base,
    kem_pair,
    wrapped_key,
)
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._side_question import read_or_none
from pkcs11_check.testcases._usable_sizes import rsa_len
from pkcs11_check.testcases._well_formed import (
    judge_valid_request,
    judge_valid_start,
    require_import,
)
from pkcs11_check.testcases._wrap_keys import is_this_key
from pkcs11_check.testcases._wrong_refusal import fail_if_it_happened, made_with_label
from pkcs11_check.testcases.conftest import (
    classify_refusal,
    gen_aes_key_or_xfail,
    gen_nist_keypair_or_xfail,
    gen_rsa_keypair_or_xfail,
    skip_unless_create_object_supported,
    skip_unless_mechanism,
)

pytestmark = pytest.mark.keymgmt

#: Asks for an object with this label, or for a pair of keys with these two.
type _Request = Callable[..., int | tuple[int, ...]]

#: No AES key has this length.
_NO_AES_LENGTH = 17
#: A module may ignore the first one, and other tests judge what an accepted other one does.
_ONLY_NOTED = {
    "a value for the new key",
    "CKA_EXTRACTABLE from FALSE to TRUE",
    "another CKA_CLASS",
    "changed blob",
    "class of the new key",
    "public point cut short",
    "ciphertext cut short",
}


def _handles(made: int | tuple[int, ...]) -> tuple[int, ...]:
    return made if isinstance(made, tuple) else (made,)


def _send(rs: Any, make: Callable[[], int | tuple[int, ...]]) -> int:
    """The code of a request. What it made is destroyed."""
    try:
        made = make()
    except CkrAssertionError as exc:
        return int(exc.rv)
    for handle in _handles(made):
        destroy_quietly(rs.raw, rs.sh, handle)
    return int(CKR_OK)


def _must_leave_nothing(
    rs: Any,
    function: str,
    requests: Mapping[str, _Request],
    *,
    objects: int = 1,
) -> int:
    """Send ``requests``, judge each one, and look for what a refused one left.

    Each has a defect of its own, named by its key, and gets new labels for its ``objects``.
    One that is accepted is a failure, unless it is in `_ONLY_NOTED`. Returns the code of the
    last request.
    """
    rv = int(CKR_OK)
    searched = True
    with Attempts() as attempts:
        for what, request in requests.items():
            labels = [new_label() for _ in range(objects)]
            label = f"{function}: {what}"
            with attempts.one():
                rv = _send(rs, partial(request, *labels))
                if rv == CKR_OK:
                    classify(
                        "honest_deviation" if what in _ONLY_NOTED else "accepted_invalid",
                        kind="metadata",
                        label=label,
                        operation=function,
                        inherit_mechanism=False,
                        actual=rv,
                        summary=f"{function} accepted a bad request: {what}",
                    )
                found = [made_with_label(rs, each) for each in labels]
                left = next((each for each in found if each), "")
                if left:
                    fail_if_it_happened(
                        rv,
                        function=function,
                        label=label,
                        happened=partial(str, left),
                        kind="lifecycle",
                    )
                searched = searched and None not in found
                classify_refusal(rv, label=label, operation=function)
        if not searched:
            pytest.skip("the module has no search that shows whether an object was left")
    return rv


def test_create_object(p11_raw_session: Any) -> None:
    """An AES key with a value of 17 bytes, or with none."""
    rs = p11_raw_session
    skip_unless_create_object_supported(rs)

    def create(attrs: Mapping[int, Any], label: bytes) -> int:
        return create_object(rs.raw, rs.sh, {**NEW_AES, CKA_LABEL: label, **attrs})

    rv = _must_leave_nothing(
        rs,
        "C_CreateObject",
        {
            "AES key of 17 bytes": partial(create, {CKA_VALUE: bytes(_NO_AES_LENGTH)}),
            "AES key without CKA_VALUE": partial(create, {}),
        },
    )
    good = {**NEW_AES, CKA_VALUE: bytes(range(16))}
    require_import(rs, rv, good, "AES key", negotiated=True)


def test_copy_object(p11_raw_session: Any) -> None:
    """A copy that asks for a key that can be taken out, of one that cannot."""
    rs = p11_raw_session
    source = gen_aes_key_or_xfail(
        rs, attrs={CKA_TOKEN: False, CKA_EXTRACTABLE: False}, purpose="copy"
    )

    def copy(attrs: Mapping[int, Any], label: bytes) -> int:
        return copy_object(rs.raw, rs.sh, source, {CKA_LABEL: label, **attrs})

    try:
        _must_leave_nothing(
            rs,
            "C_CopyObject",
            {
                "CKA_EXTRACTABLE from FALSE to TRUE": partial(copy, {CKA_EXTRACTABLE: True}),
                "another CKA_CLASS": partial(copy, {CKA_CLASS: CKO_DATA}),
            },
        )
        control = _send(rs, partial(copy, {}, new_label()))
        judge_valid_request(control, "a copy with a new label", "C_CopyObject")
    finally:
        destroy_quietly(rs.raw, rs.sh, source)


def test_generate_key(p11_raw_session: Any) -> None:
    """An AES key of 17 bytes, or one that shall be a data object or a key of another type."""
    rs = p11_raw_session
    skip_unless_mechanism(rs, "AES_KEY_GEN")

    def generate(attrs: Mapping[int, Any], label: bytes) -> int:
        wanted = {CKA_TOKEN: False, CKA_LABEL: label, CKA_VALUE_LEN: 16, **attrs}
        return gen_secret_key(rs.raw, rs.sh, CKM_AES_KEY_GEN, wanted)

    other_type = partial(generate, {CKA_KEY_TYPE: CKK_GENERIC_SECRET})
    _must_leave_nothing(
        rs,
        "C_GenerateKey",
        {**_bad_keys(generate), "CKK_GENERIC_SECRET as the type of the new key": other_type},
    )
    destroy_quietly(rs.raw, rs.sh, gen_aes_key_or_xfail(rs, attrs={CKA_TOKEN: False}))


def _bad_keys(make: Callable[[Mapping[int, Any], bytes], int]) -> dict[str, _Request]:
    """Requests for a new key that no module can support."""
    return {
        "AES key of 17 bytes": partial(make, {CKA_VALUE_LEN: _NO_AES_LENGTH}),
        "CKO_DATA as the class of the new key": partial(make, {CKA_CLASS: CKO_DATA}),
        "a value for the new key": partial(make, {CKA_VALUE: bytes(16)}),
    }


#: The bytes of a modulus or an exponent, and a private EC key, that the module did not make.
_NOT_GENERATED = 0xC1


class _Material(NamedTuple):
    """Key material for a new pair, as attribute and value, and how to ask for such a pair."""

    public: tuple[int, bytes]
    private: tuple[int, bytes]
    generate: Callable[..., tuple[int, int]]


def _rsa_material(rs: Any) -> _Material:
    """For a pair of a size that the module has just generated."""
    only = {CKA_TOKEN: False}
    pair = gen_rsa_keypair_or_xfail(rs, usage=RSAUsage.SIGN, public_attrs=only, private_attrs=only)
    size = rsa_len(pair[0])
    for handle in pair:
        destroy_quietly(rs.raw, rs.sh, handle)
    number = bytes([_NOT_GENERATED]) * size
    return _Material(
        (CKA_MODULUS, number),
        (CKA_PRIVATE_EXPONENT, number),
        partial(gen_rsa_keypair, rs.raw, rs.sh, size * 8, usage=RSAUsage.SIGN),
    )


def _ec_material(rs: Any) -> _Material:
    """For a pair on a curve on which the module has just generated one."""
    only = {CKA_TOKEN: False}
    pair = gen_nist_keypair_or_xfail(rs, only, only)
    curve = nist_curve(pair[0]).host
    for handle in pair:
        destroy_quietly(rs.raw, rs.sh, handle)
    point = ec.derive_private_key(_NOT_GENERATED, curve).public_key()
    encoded = point.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return _Material(
        (CKA_EC_POINT, OctetString(encoded).dump()),
        (CKA_VALUE, _NOT_GENERATED.to_bytes((curve.key_size + 7) // 8, "big")),
        partial(gen_ec_keypair, rs.raw, rs.sh, encode_named_curve_parameters(curve.name)),
    )


@pytest.mark.parametrize("half", ["public", "private"])
@pytest.mark.parametrize("kind", ["RSA", "EC"])
def test_key_material_for_a_new_pair(p11_raw_session: Any, kind: str, half: str) -> None:
    """A modulus, an EC point or a private value in the template of a pair: see the helper."""
    rs = p11_raw_session
    material = (_rsa_material if kind == "RSA" else _ec_material)(rs)
    attribute, value = material.public if half == "public" else material.private

    def generate(public: bytes, private: bytes) -> tuple[int, int]:
        templates: dict[str, dict[int, Any]] = {
            "public": {CKA_TOKEN: False, CKA_LABEL: public},
            "private": {CKA_TOKEN: False, CKA_LABEL: private},
        }
        templates[half][attribute] = value
        return material.generate(
            public_attrs=templates["public"], private_attrs=templates["private"]
        )

    def has_it(key: int) -> bool | None:
        shown = read_or_none(rs.raw, rs.sh, key, attribute)
        return None if shown is None else shown == value

    judge_given_material(
        rs,
        "C_GenerateKeyPair",
        attribute,
        generate,
        has_it,
        objects=2,
        which=("public", "private").index(half),
    )


@pytest.mark.parametrize("bad_half", ["public", "private"])
def test_generate_key_pair(p11_raw_session: Any, bad_half: str) -> None:
    """One template is good, and the other one is for a key of another kind.

    Section 5.18.2: "a call to C_GenerateKeyPair will never create just one key and return".
    """
    rs = p11_raw_session
    pair = gen_nist_keypair_or_xfail(rs, {CKA_TOKEN: False}, {CKA_TOKEN: False})
    curve = encode_named_curve_parameters(nist_curve(pair[0]).host.name)
    for handle in pair:
        destroy_quietly(rs.raw, rs.sh, handle)

    def generate(attrs: Mapping[int, Any], public: bytes, private: bytes) -> tuple[int, int]:
        templates: dict[str, dict[int, Any]] = {
            "public": {CKA_TOKEN: False, CKA_LABEL: public},
            "private": {CKA_TOKEN: False, CKA_LABEL: private},
        }
        templates[bad_half].update(attrs)
        return gen_keypair(
            rs.raw,
            rs.sh,
            CKM_EC_KEY_PAIR_GEN,
            [attr_bytes(CKA_EC_PARAMS, curve)],
            [],
            templates["public"],
            templates["private"],
        )

    _must_leave_nothing(
        rs,
        "C_GenerateKeyPair",
        {
            f"CKO_SECRET_KEY as the class of the {bad_half} key": partial(
                generate, {CKA_CLASS: CKO_SECRET_KEY}
            ),
            f"CKK_AES as the type of the {bad_half} key": partial(
                generate, {CKA_KEY_TYPE: CKK_AES}
            ),
            f"CKK_RSA as the type of the {bad_half} key": partial(
                generate, {CKA_KEY_TYPE: CKK_RSA}
            ),
        },
        objects=2,
    )


@pytest.mark.parametrize("defect", ["changed blob", "class of the new key"])
def test_unwrap_key(p11_raw_session: Any, defect: str) -> None:
    rs = p11_raw_session
    wrapping, blob = wrapped_key(rs)

    def unwrap(data: bytes, attrs: Mapping[int, Any], label: bytes) -> int:
        asked = {**NEW_AES, CKA_LABEL: label, **attrs}
        return unwrap_key(rs.raw, rs.sh, wrapping, data, CKM_AES_KEY_WRAP, asked)

    request = partial(unwrap, blob, {CKA_CLASS: CKO_DATA})
    if defect == "changed blob":
        request = partial(unwrap, blob[:-1] + bytes([blob[-1] ^ 1]), {})
    try:
        _must_leave_nothing(rs, "C_UnwrapKey", {defect: request})
        control = _send(rs, partial(unwrap, blob, {}, new_label()))
        judge_valid_start(rs, control, "C_UnwrapKey", CKM_AES_KEY_WRAP)
    finally:
        destroy_quietly(rs.raw, rs.sh, wrapping)


def test_unwrap_key_with_a_value(p11_raw_session: Any) -> None:
    """Another value than the wrapped one in the template of the new key: see the helper."""
    rs = p11_raw_session
    wrapping, blob = wrapped_key(rs)
    other = bytes(range(0x50, 0x60))

    def unwrap(attrs: Mapping[int, Any], label: bytes) -> tuple[int]:
        asked = {**NEW_AES, CKA_ENCRYPT: True, CKA_LABEL: label, **attrs}
        return (unwrap_key(rs.raw, rs.sh, wrapping, blob, CKM_AES_KEY_WRAP, asked),)

    try:
        control = _send(rs, partial(unwrap, {}, new_label()))
        judge_valid_start(rs, control, "C_UnwrapKey", CKM_AES_KEY_WRAP)
        judge_given_material(
            rs,
            "C_UnwrapKey",
            CKA_VALUE,
            partial(unwrap, {CKA_VALUE: other}),
            lambda key: is_this_key(rs, key, other),
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, wrapping)


@pytest.mark.parametrize("defect", ["public point cut short", "AES key of 17 bytes"])
def test_derive_key(p11_raw_session: Any, defect: str) -> None:
    rs = p11_raw_session
    pair, point = ecdh_base(rs)

    def derive(public: bytes, length: int, label: bytes) -> int:
        return derive_aes(rs, pair[1], public, {CKA_VALUE_LEN: length, CKA_LABEL: label})

    request = partial(derive, point, _NO_AES_LENGTH)
    if defect == "public point cut short":
        request = partial(derive, point[:-1], 16)
    try:
        _must_leave_nothing(rs, "C_DeriveKey", {defect: request})
        control = _send(rs, partial(derive, point, 16, new_label()))
        judge_valid_start(rs, control, "C_DeriveKey", CKM_ECDH1_DERIVE)
    finally:
        for handle in pair:
            destroy_quietly(rs.raw, rs.sh, handle)


@pytest.mark.v32
@pytest.mark.needs_function("C_EncapsulateKey")
def test_encapsulate_key(p11_raw_session: Any) -> None:
    """The new key shall be an AES key of 17 bytes, or a data object."""
    rs = p11_raw_session
    pair = kem_pair(rs)

    def encapsulate(attrs: Mapping[int, Any], label: bytes) -> int:
        wanted = {**NEW_AES, CKA_VALUE_LEN: 32, CKA_LABEL: label, **attrs}
        return encapsulate_key(rs.raw, rs.sh, pair[0], CKM_ML_KEM, wanted)[0]

    try:
        _must_leave_nothing(rs, "C_EncapsulateKey", _bad_keys(encapsulate))
        control = _send(rs, partial(encapsulate, {}, new_label()))
        judge_valid_start(rs, control, "C_EncapsulateKey", CKM_ML_KEM)
    finally:
        for handle in pair:
            destroy_quietly(rs.raw, rs.sh, handle)


@pytest.mark.v32
@pytest.mark.needs_function("C_DecapsulateKey")
@pytest.mark.parametrize("defect", ["ciphertext cut short", "kind of the new key"])
def test_decapsulate_key(p11_raw_session: Any, defect: str) -> None:
    rs = p11_raw_session
    pair = kem_pair(rs)

    def decapsulate(data: bytes, attrs: Mapping[int, Any], label: bytes) -> int:
        wanted = {**NEW_AES, CKA_VALUE_LEN: 32, CKA_LABEL: label, **attrs}
        return decapsulate_key(rs.raw, rs.sh, pair[1], CKM_ML_KEM, data, wanted)

    made = 0
    try:
        try:
            made, sent = encapsulate_key(
                rs.raw, rs.sh, pair[0], CKM_ML_KEM, {**NEW_AES, CKA_VALUE_LEN: 32}
            )
        except CkrAssertionError as exc:
            judge_valid_start(rs, exc.rv, "C_EncapsulateKey", CKM_ML_KEM)
            raise
        requests = _bad_keys(partial(decapsulate, sent))
        if defect == "ciphertext cut short":
            requests = {defect: partial(decapsulate, sent[:-1], {})}
        _must_leave_nothing(rs, "C_DecapsulateKey", requests)
        control = _send(rs, partial(decapsulate, sent, {}, new_label()))
        judge_valid_start(rs, control, "C_DecapsulateKey", CKM_ML_KEM)
    finally:
        for handle in (*pair, made):
            if handle:
                destroy_quietly(rs.raw, rs.sh, handle)
