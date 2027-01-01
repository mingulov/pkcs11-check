"""Two derivations of IKEv2 from the draft of PKCS #11 3.3.

* CKM_IKE2_PRF_MULTI_KEY_DERIVE mixes the shared secrets of several key exchanges, for example
  of ECDH and ML-KEM (RFC 9370).
* CKM_IKE2_PRF_RESUME_DERIVE gives the first key of a resumed session (RFC 5723, 5.1).

The first answer for one key is of NIST ACVP. All others are made here with HMAC.
"""

from __future__ import annotations

import hmac
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from typing import Any

import pytest

from pkcs11_check.raw.draft33 import (
    CKM_IKE2_PRF_MULTI_KEY_DERIVE,
    CKM_IKE2_PRF_RESUME_DERIVE,
)
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.pack_mechanisms import (
    mech_ike2_prf_multi_key_derive,
    mech_ike2_prf_resume_derive,
)
from pkcs11_check.raw.recipes import derive_key, destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKK_GENERIC_SECRET,
    CKM,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._draft import draft_mechanism_or_skip, require_ok, require_refused
from pkcs11_check.testcases._known_answers import (
    HMAC_OF,
    acvp_selection,
    check_key_value,
    derived_key_attrs,
    hash_choice,
    import_base_key,
    value_of,
)
from pkcs11_check.testcases._optional_values import optional_choice
from pkcs11_check.testcases.conftest import classify_negative_rv

pytestmark = pytest.mark.keymgmt

NONCE_I, NONCE_R = bytes(range(0x40, 0x58)), bytes(range(0x80, 0xA0))
#: The shared secrets of the key exchanges, each with its own length.
SECRETS = tuple(bytes([0x31 + number]) * size for number, size in enumerate((32, 66, 24)))
HASHES = {"SHA2-256": "sha256", "SHA2-384": "sha384", "SHA2-512": "sha512"}
_BLOCK = 32
#: Not the handle of any object.
NO_KEY = 0x7FFFFFF1


def base_secret(name: str) -> bytes:
    """SK_d has the length of the hash."""
    return bytes(range(hmac.new(b"", b"", name).digest_size))


def prf(name: str, key: bytes, data: bytes) -> bytes:
    return hmac.digest(key, data, name)


def prf_plus(name: str, key: bytes, data: bytes, length: int) -> bytes:
    """RFC 7296, section 2.13."""
    output = block = b""
    number = 1
    while len(output) < length:
        block = prf(name, key, block + data + bytes([number]))
        output += block
        number += 1
    return output[:length]


def seed_of(secrets: Sequence[bytes]) -> bytes:
    """SK(0) | Ni | Nr | SK(1) | ... SK(n) (RFC 9370, section 2.2.4)."""
    return secrets[0] + NONCE_I + NONCE_R + b"".join(secrets[1:])


@contextmanager
def _keys(rs: Any, base: tuple[bytes, int], secrets: Sequence[bytes]) -> Iterator[list[int]]:
    keys: list[int] = []
    try:
        keys.append(import_base_key(rs, *base))
        for secret in secrets:
            keys.append(import_base_key(rs, secret, CKK_GENERIC_SECRET))
        yield keys
    finally:
        for key in keys:
            destroy_quietly(rs.raw, rs.sh, key)


def _ask(
    rs: Any,
    base: int,
    parameter: PackedMechanism,
    length: int | None,
    *,
    choice: str | None = None,
) -> tuple[int, int]:
    """The answer of C_DeriveKey and the new key, or 0. ``choice`` as in `optional_choice`."""
    try:
        with optional_choice(choice):
            key = derive_key(
                rs.raw,
                rs.sh,
                base,
                parameter.ck.mechanism,
                attrs=derived_key_attrs(length),
                mech_param=parameter,
            )
    except CkrAssertionError as exc:
        return exc.rv, 0
    return int(CKR_OK), key


def _check(
    rs: Any,
    base: int,
    parameter: PackedMechanism,
    length: int | None,
    expected: bytes,
    *,
    mechanism: CKM,
    hash_name: str = "SHA2-256",
    source: str,
    vector_id: str,
) -> None:
    rv, key = _ask(rs, base, parameter, length, choice=hash_choice(hash_name, mechanism))
    require_ok(rv, f"derivation, {vector_id}", operation="C_DeriveKey", mechanism=mechanism)
    try:
        check_key_value(
            rs, key, expected, mechanism=str(mechanism), source=source, vector_id=vector_id
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _refused(
    rs: Any,
    base: int,
    parameter: PackedMechanism,
    length: int | None,
    judge: Callable[[int], None],
) -> None:
    rv, key = _ask(rs, base, parameter, length)
    if key:
        destroy_quietly(rs.raw, rs.sh, key)
    judge(rv)


def _several(
    mechanism: CKM, name: str, keys: Sequence[int], *, prf_plus: bool = False
) -> PackedMechanism:
    return mech_ike2_prf_multi_key_derive(
        mechanism,
        prf_mechanism=HMAC_OF[name][0],
        initiator_nonce=NONCE_I,
        responder_nonce=NONCE_R,
        keys=keys,
        prf_plus=prf_plus,
    )


def _resumed(mechanism: CKM, name: str) -> PackedMechanism:
    return mech_ike2_prf_resume_derive(
        mechanism,
        prf_mechanism=HMAC_OF[name][0],
        initiator_nonce=NONCE_I,
        responder_nonce=NONCE_R,
    )


class TestSeveralKeys:
    """CKM_IKE2_PRF_MULTI_KEY_DERIVE."""

    @pytest.mark.parametrize(
        "row",
        [row for row in acvp_selection("ike") if row["kind"] == "v2"],
        ids=lambda row: f"{row['hash']}-{row['id']}",
    )
    def test_one_key(self, p11_module_session: Any, row: dict[str, Any]) -> None:
        """With one key it is the new SKEYSEED of RFC 7296, section 2.18."""
        rs = p11_module_session
        mechanism = draft_mechanism_or_skip(rs, CKM_IKE2_PRF_MULTI_KEY_DERIVE)
        prf_mechanism, key_type = HMAC_OF[row["hash"]]
        expected = value_of(row, "sKeySeedReKey")
        sk_d = value_of(row, "derivedKeyingMaterial")[: len(expected)]
        with _keys(rs, (sk_d, key_type), [value_of(row, "girNew")]) as keys:
            parameter = mech_ike2_prf_multi_key_derive(
                mechanism,
                prf_mechanism=prf_mechanism,
                initiator_nonce=value_of(row, "nInit"),
                responder_nonce=value_of(row, "nResp"),
                keys=keys[1:],
            )
            source = "ACVP kdf-components, IKE"
            _check(
                *(rs, keys[0], parameter, None, expected),
                mechanism=mechanism,
                hash_name=row["hash"],
                source=source,
                vector_id=row["id"],
            )

    @pytest.mark.parametrize("name", HASHES)
    @pytest.mark.parametrize("count", (1, 2, 3))
    @pytest.mark.parametrize("length", (None, 16), ids=("whole", "shorter"))
    def test_first_key(
        self, p11_module_session: Any, count: int, name: str, length: int | None
    ) -> None:
        """prf(SK_d, SK(0) | Ni | Nr | SK(1) ...), whole or its first bytes."""
        rs = p11_module_session
        mechanism = draft_mechanism_or_skip(rs, CKM_IKE2_PRF_MULTI_KEY_DERIVE)
        secrets, base = SECRETS[:count], base_secret(HASHES[name])
        expected = prf(HASHES[name], base, seed_of(secrets))[:length]
        with _keys(rs, (base, HMAC_OF[name][1]), secrets) as keys:
            _check(
                *(rs, keys[0], _several(mechanism, name, keys[1:]), length, expected),
                mechanism=mechanism,
                hash_name=name,
                source="HMAC in software, RFC 9370",
                vector_id=f"{name}, {count} keys, {length or 'all'} bytes",
            )

    @pytest.mark.parametrize("length", (16, _BLOCK, _BLOCK + 1, 200, 255 * _BLOCK))
    @pytest.mark.parametrize("count", (1, 3))
    def test_many_bytes(self, p11_module_session: Any, count: int, length: int) -> None:
        """prf+(SK_d, SK(0) | Ni | Nr | SK(1) ...), up to 255 blocks."""
        rs = p11_module_session
        mechanism = draft_mechanism_or_skip(rs, CKM_IKE2_PRF_MULTI_KEY_DERIVE)
        secrets, base = SECRETS[:count], base_secret("sha256")
        expected = prf_plus("sha256", base, seed_of(secrets), length)
        with _keys(rs, (base, HMAC_OF["SHA2-256"][1]), secrets) as keys:
            parameter = _several(mechanism, "SHA2-256", keys[1:], prf_plus=True)
            _check(
                *(rs, keys[0], parameter, length, expected),
                mechanism=mechanism,
                source="HMAC in software, RFC 9370",
                vector_id=f"prf+, {count} keys, {length} bytes",
            )

    @pytest.mark.parametrize(
        ("length", "more"), [(_BLOCK + 1, False), (255 * _BLOCK + 1, True)], ids=("prf", "prf+")
    )
    def test_too_many_bytes(self, p11_module_session: Any, length: int, more: bool) -> None:
        """More than the function can give is CKR_KEY_SIZE_RANGE."""
        rs = p11_module_session
        mechanism = draft_mechanism_or_skip(rs, CKM_IKE2_PRF_MULTI_KEY_DERIVE)
        base = base_secret("sha256"), HMAC_OF["SHA2-256"][1]
        with _keys(rs, base, SECRETS[:1]) as keys:
            _refused(
                rs,
                keys[0],
                _several(mechanism, "SHA2-256", keys[1:], prf_plus=more),
                length,
                lambda rv: require_refused(
                    rv,
                    (CKR_KEY_SIZE_RANGE,),
                    f"{length} bytes",
                    operation="C_DeriveKey",
                    mechanism=mechanism,
                ),
            )

    @pytest.mark.parametrize("case", ("no-key", "no-length"))
    def test_missing_part(self, p11_module_session: Any, case: str) -> None:
        """There must be a key, and prf+ must know how many bytes. The draft names no code."""
        rs = p11_module_session
        mechanism = draft_mechanism_or_skip(rs, CKM_IKE2_PRF_MULTI_KEY_DERIVE)
        base = base_secret("sha256"), HMAC_OF["SHA2-256"][1]
        no_key = case == "no-key"
        with _keys(rs, base, SECRETS[:1]) as keys:
            parameter = _several(
                mechanism, "SHA2-256", [] if no_key else keys[1:], prf_plus=not no_key
            )
            what = "a request without any shared key" if no_key else "prf+ without CKA_VALUE_LEN"
            _refused(
                rs,
                keys[0],
                parameter,
                _BLOCK if no_key else None,
                lambda rv: require_refused(
                    rv, (), what, operation="C_DeriveKey", mechanism=mechanism
                ),
            )

    def test_one_of_the_keys_does_not_exist(self, p11_module_session: Any) -> None:
        """A key derived without one of the secrets would be weaker than both sides believe."""
        rs = p11_module_session
        mechanism = draft_mechanism_or_skip(rs, CKM_IKE2_PRF_MULTI_KEY_DERIVE)
        base = base_secret("sha256"), HMAC_OF["SHA2-256"][1]
        wanted = CKR_KEY_HANDLE_INVALID, CKR_OBJECT_HANDLE_INVALID, CKR_MECHANISM_PARAM_INVALID
        with _keys(rs, base, SECRETS[:1]) as keys:
            _refused(
                rs,
                keys[0],
                _several(mechanism, "SHA2-256", [keys[1], NO_KEY]),
                None,
                lambda rv: classify_negative_rv(
                    rv,
                    wanted,
                    label=f"{mechanism}: one of the shared keys does not exist",
                    kind="crypto",
                    operation="C_DeriveKey",
                    mechanism=str(mechanism),
                ),
            )


class TestResumedSession:
    """CKM_IKE2_PRF_RESUME_DERIVE."""

    @pytest.mark.parametrize("name", HASHES)
    def test_first_key(self, p11_module_session: Any, name: str) -> None:
        """prf(SK_d_old, "Resumption" | Ni | Nr), always as long as the hash."""
        rs = p11_module_session
        mechanism = draft_mechanism_or_skip(rs, CKM_IKE2_PRF_RESUME_DERIVE)
        base = base_secret(HASHES[name])
        expected = prf(HASHES[name], base, b"Resumption" + NONCE_I + NONCE_R)
        with _keys(rs, (base, HMAC_OF[name][1]), ()) as keys:
            _check(
                *(rs, keys[0], _resumed(mechanism, name), None, expected),
                mechanism=mechanism,
                hash_name=name,
                source="HMAC in software, RFC 5723",
                vector_id=name,
            )

    def test_a_length_is_not_allowed(self, p11_module_session: Any) -> None:
        """CKA_VALUE_LEN must not be in the template. The draft names no code."""
        rs = p11_module_session
        mechanism = draft_mechanism_or_skip(rs, CKM_IKE2_PRF_RESUME_DERIVE)
        with _keys(rs, (base_secret("sha256"), HMAC_OF["SHA2-256"][1]), ()) as keys:
            _refused(
                rs,
                keys[0],
                _resumed(mechanism, "SHA2-256"),
                _BLOCK,
                lambda rv: require_refused(
                    rv,
                    (),
                    "a template with CKA_VALUE_LEN",
                    operation="C_DeriveKey",
                    mechanism=mechanism,
                ),
            )
