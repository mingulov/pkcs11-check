"""The key sizes of C_GetMechanismInfo against real use, for signatures, MACs and ciphers.

PKCS#11 v3.2 calls ulMinKeySize and ulMaxKeySize "the supported range" of key sizes: RSA in bits,
AES and HMAC in bytes. So a key at each limit and one between them must work. A key outside the
range is for the start of the operation to refuse, with CKR_KEY_SIZE_RANGE. CKR_OK there and an
error from the next call is a deviation too: the client learns too late that the key does not fit.

Both are expected failures, and so is a key below the smallest size that works. A longer key than
announced may work: the standard does not forbid it. A key of a length that the algorithm does not
have, and that works, is a failure.

Not tried: RSA keys above 4096 bits, which take too long to make; RSA mechanisms with a parameter
below 2048 bits, because the hash and the salt decide there; DSA and the post-quantum mechanisms,
whose keys have domain parameters or a parameter set: `test_signature_key_sizes` signs with them.
`test_capability_boundary` has the generation of keys.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, NamedTuple

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.recipes import RSAUsage, destroy_quietly, gen_ec_keypair, gen_rsa_keypair
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    expect_rv,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CKA_ENCRYPT,
    CKA_SIGN,
    CKA_TOKEN,
    CKK_BLOWFISH,
    CKK_CAST,
    CKK_CAST3,
    CKK_CAST5,
    CKK_EC,
    CKK_GENERIC_SECRET,
    CKK_RC2,
    CKK_RC4,
    CKK_RC5,
    CKK_RSA,
    CKR_KEY_SIZE_RANGE,
    CKR_OK,
)
from pkcs11_check.testcases._attempts import Attempts
from pkcs11_check.testcases._key_pair_refusals import Case
from pkcs11_check.testcases._key_size_limits import uses_key_sizes
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases.conftest import (
    import_rsa_private_key_negotiated,
    import_rsa_public_key_negotiated,
    import_secret_key_negotiated,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import get_config

_CURVES = {256: "secp256r1", 384: "secp384r1", 521: "secp521r1"}
_RSA_SIZES = (512, 1024, 2048, 3072, 4096)
#: The algorithm takes each length up to a largest one.
_ANY_LENGTH = frozenset(
    int(each) for each in (CKK_RC2, CKK_RC4, CKK_RC5, CKK_BLOWFISH, CKK_CAST, CKK_CAST3, CKK_CAST5)
)
_LONGEST_SECRET = 4096 * 8
#: The primes of a throwaway RSA key of 512 bits. Many tokens import one but generate none.
_P = 0xE581C95FADB6422EA90EF328F3BD64DE9E92B56FFF2BF4CAD2E520BB3FA66275
_Q = 0xC31EA78E8A65BDD0E6C2C4EC100BC74A71F48103989F1030095DBBD148E3BD47


def _import_small_rsa(rs: RawSession, private: bool) -> tuple[int, int]:
    """One half of the RSA key of 512 bits, in the place that it has in a pair."""

    def octets(value: int) -> bytes:
        return value.to_bytes((value.bit_length() + 7) // 8, "big")

    exponent, place = 65537, {CKA_TOKEN: False}
    d = pow(exponent, -1, (_P - 1) * (_Q - 1))
    n, e = octets(_P * _Q), octets(exponent)
    if not private:
        attrs = {**place, CKA_ENCRYPT: True}
        return import_rsa_public_key_negotiated(rs, n=n, e=e, attrs=attrs), 0
    return 0, import_rsa_private_key_negotiated(
        rs,
        n=n,
        e=e,
        d=octets(d),
        p=octets(_P),
        q=octets(_Q),
        dmp1=octets(d % (_P - 1)),
        dmq1=octets(d % (_Q - 1)),
        iqmp=octets(pow(_Q, -1, _P)),
        attrs={**place, CKA_SIGN: True},
    )


class _Sizes(NamedTuple):
    """Sizes in bits."""

    usual: int
    offered: tuple[int, ...]
    outside: tuple[int, ...]
    #: Sizes that no key of the type has.
    impossible: tuple[int, ...] = ()


class _Keys:
    """Makes the keys. A pair is expensive, so every test of the file uses the same one."""

    def __init__(self) -> None:
        self.pairs: dict[tuple[Any, ...], tuple[int, int] | CkrAssertionError] = {}
        self.sessions: dict[int, Any] = {}

    def of(self, case: Case, bits: int) -> int:
        """A key of ``bits`` bits for the function of ``case``; raises what the module says."""
        rs, config = case.rs, case.entry.config
        assert config is not None and config.key_type is not None
        signs = case.function == "C_SignInit"
        if config.key_type not in (CKK_RSA, CKK_EC):
            use = {CKA_SIGN if signs else CKA_ENCRYPT: True, CKA_TOKEN: False}
            key_type = CKK_GENERIC_SECRET if _takes_any_secret(case.entry) else config.key_type
            value = bytes(range(1, 256)) * (bits // 2040 + 1)
            key = import_secret_key_negotiated(rs, key_type, value[: bits // 8], attrs=use)
            case.handles.append(key)
            return key
        name = (rs.sh, int(config.key_type), bits, signs)
        if name not in self.pairs:
            self.sessions[rs.sh] = rs
            try:
                if config.key_type == CKK_RSA:
                    self.pairs[name] = self._rsa_pair(rs, bits, signs)
                else:
                    oid = encode_named_curve_parameters(_CURVES[bits])
                    self.pairs[name] = gen_ec_keypair(rs.raw, rs.sh, oid)
            except CkrAssertionError as exc:
                self.pairs[name] = exc
        made = self.pairs[name]
        if isinstance(made, CkrAssertionError):
            raise made.with_traceback(None)
        return made[1 if signs else 0]

    @staticmethod
    def _rsa_pair(rs: RawSession, bits: int, signs: bool) -> tuple[int, int]:
        usage = RSAUsage.SIGN if signs else RSAUsage.DECRYPT
        try:
            return gen_rsa_keypair(rs.raw, rs.sh, bits, usage=usage)
        except CkrAssertionError:
            if bits != 512:
                raise
            return _import_small_rsa(rs, signs)


@pytest.fixture(scope="module")
def keys() -> Iterator[_Keys]:
    made = _Keys()
    yield made
    for name, pair in made.pairs.items():
        for handle in pair if isinstance(pair, tuple) else ():
            destroy_quietly(made.sessions[name[0]].raw, name[0], handle)


def _takes_any_secret(entry: MechEntry) -> bool:
    """Whether it is an HMAC or the like: a generic secret of any length is its key."""
    config = entry.config
    return config is not None and not config.key_sizes and config.keygen_recipe.style == "symmetric"


def _sizes(entry: MechEntry) -> _Sizes:
    """The sizes to try, or a skip if the range or the type of key says nothing."""
    config, low, high = entry.config, entry.min_key_size or 0, entry.max_key_size or 0
    if config is None or config.key_type is None:
        pytest.skip(f"{entry.mech_name}: no registry config")
    meant = 0 < high >= low and uses_key_sizes(int(entry.mech_id), high)
    if config.key_type in (CKK_RSA, CKK_EC):
        if not meant:
            pytest.skip(f"{entry.mech_name}: the token tells no range of key sizes")
        known = _RSA_SIZES if config.key_type == CKK_RSA else tuple(_CURVES)
        if config.key_type == CKK_RSA and low % 8 == 0 and high % 8 == 0:
            known = tuple(sorted({*known, *(each for each in (low, high) if 512 <= each <= 4096)}))
        if config.key_type == CKK_RSA and config.param_required:
            known = tuple(each for each in known if each >= 2048)
        inside = tuple(each for each in known if low <= each <= high)
        if not inside:
            pytest.skip(f"{entry.mech_name}: no key of {low} to {high} bits is known here")
        usual = 2048 if 2048 in inside else inside[-1]
        below = [each for each in known if each < low][-1:]
        chosen = (inside[0], usual, inside[-1])
        return _Sizes(usual, tuple(dict.fromkeys(chosen)), tuple(below))
    if config.keygen_recipe.style not in ("symmetric", "fixed_length"):
        pytest.skip(
            f"{entry.mech_name}: a parameter set or domain parameters give the size of its keys"
        )
    if _takes_any_secret(entry) or config.key_type in _ANY_LENGTH:
        return _sizes_in_bytes(entry, low, high, meant)
    made = get_config(int(config.keygen_mech or 0))
    of_the_type = sorted((made or config).key_sizes)
    short = (of_the_type[0] - 8,)
    usual = config.key_sizes[0] if config.keygen_recipe.style == "symmetric" else of_the_type[-1]
    if not meant or config.keygen_recipe.style == "fixed_length":
        return _Sizes(usual, (), short, short)
    unit = 1 if high >= of_the_type[0] else 8  # some modules count in bits
    offered = tuple(each for each in of_the_type if low * unit <= each <= high * unit)
    others = tuple(each for each in of_the_type if each not in offered)
    return _Sizes(
        usual if usual in offered else (offered or (usual,))[0], offered, (*others, *short), short
    )


def _sizes_in_bytes(entry: MechEntry, low: int, high: int, meant: bool) -> _Sizes:
    """For a key of any length. A size is only outside if it is so in bytes and in bits."""
    if not meant:
        pytest.skip(f"{entry.mech_name}: the token tells no range of key sizes")
    low_bits, high_bits = max(low, 1) * 8, high * 8
    usual = min(max(256, low_bits), high_bits)
    offered = {low_bits, usual, high_bits}
    below = ((low - 1) // 8 * 8,) if low > 8 else ()
    return _Sizes(
        usual,
        tuple(sorted(each for each in offered if each <= _LONGEST_SECRET)),
        tuple(each for each in (*below, high_bits + 8) if 8 <= each <= _LONGEST_SECRET),
    )


def _try(case: Case, key: int) -> tuple[str, int]:
    """Do the operation with ``key``: the last function, and its answer."""
    rv, last = case.start(key), case.function
    if rv == CKR_OK:
        rv, last = case.work(b""), case.use.then
    if rv != CKR_OK and not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv)):
        expect_rv(rv, CKR_OK, operation=last)
    return last, rv


def _words(case: Case, bits: int) -> str:
    config = case.entry.config
    pair = config is not None and config.key_type in (CKK_RSA, CKK_EC)
    return f"{bits} bits" if pair else f"{bits // 8} bytes"


def _usual_key_works(case: Case, keys: _Keys, bits: int) -> None:
    """The positive control. A mechanism that refuses this key too does not work at all."""
    last, rv = _try(case, keys.of(case, bits))
    if last == case.function:
        judge_valid_start(case.rs, rv, last, int(case.entry.mech_id))
    elif rv != CKR_OK:
        text = f"{last}({case.name}) refused valid data and the usual key with {ckr_name(rv)}"
        xfail_as(
            "not_operational",
            label=f"{case.entry.mech_name}: usual key",
            operation=last,
            mechanism=case.name,
            expected=CKR_OK,
            actual=rv,
            summary=f"{text}, so the other sizes were not tried",
        )


def _offered_sizes_work(rs: RawSession, entry: MechEntry, keys: _Keys, function: str) -> None:
    sizes = _sizes(entry)
    if len(sizes.offered) < 2:
        pytest.skip(f"{entry.mech_name}: the token offers one size of key only, or tells no range")
    bad: list[tuple[str, int]] = []
    made = 0
    with Case(rs, entry, function) as case, Attempts() as tries:
        _usual_key_works(case, keys, sizes.usual)
        for bits in sizes.offered:
            if bits == sizes.usual:
                continue
            with tries.one():
                try:
                    key = keys.of(case, bits)
                except CkrAssertionError:  # audit-ok: no such key; C_GenerateKey has its own test
                    continue
                made += 1
                last, rv = _try(case, key)
                if rv != CKR_OK:
                    bad.append((f"{last} refused {_words(case, bits)} with {ckr_name(rv)}", rv))
        if bad:
            xfail_as(
                "not_operational",
                kind="metadata",
                label=f"{entry.mech_name}: key size in the range of C_GetMechanismInfo",
                operation=function,
                mechanism=case.name,
                expected=CKR_OK,
                actual=bad[0][1],
                summary=f"C_GetMechanismInfo says {entry.min_key_size} to {entry.max_key_size} for "
                f"{case.name}, but {'; '.join(text for text, _rv in bad)}",
            )
    if not made:
        pytest.skip(f"{entry.mech_name}: the token makes only the usual size of key")


def _other_sizes_are_refused(rs: RawSession, entry: MechEntry, keys: _Keys, function: str) -> None:
    sizes, made = _sizes(entry), 0
    if not sizes.outside:
        pytest.skip(f"{entry.mech_name}: no size outside the range of the token is known here")
    late: list[tuple[str, int]] = []
    works: list[str] = []
    with Case(rs, entry, function) as case, Attempts() as tries:
        for bits in sizes.outside:
            key = None
            with tries.one():
                try:
                    key = keys.of(case, bits)
                except CkrAssertionError:  # audit-ok: refused before it can be used, which is right
                    pass
            if key is None:
                continue
            if not made:
                _usual_key_works(case, keys, sizes.usual)  # if not, no size is tried
            made += 1
            with tries.one():
                last, rv = _try(case, key)
                words = f"a key of {_words(case, bits)}"
                if rv == CKR_OK and bits in sizes.impossible:
                    fail_as(
                        "accepted_invalid",
                        kind="crypto",
                        label=f"{entry.mech_name} with a key length that the algorithm "
                        "does not have",
                        operation=last,
                        mechanism=case.name,
                        expected=CKR_KEY_SIZE_RANGE,
                        actual=rv,
                        summary=f"{case.name} worked with {words}, a length that does not exist",
                    )
                elif rv == CKR_OK:
                    # A longer key than announced does no harm. A shorter one is weaker than that.
                    if sizes.offered and bits < sizes.offered[0]:
                        works.append(words)
                elif last != function:
                    text = (
                        f"{function} took {words}, and only {last} refused it with {ckr_name(rv)}"
                    )
                    late.append((text, rv))
                elif rv != CKR_KEY_SIZE_RANGE:
                    late.append((f"{function} refused {words} with {ckr_name(rv)}", rv))
        if late:
            xfail_as(
                "nonspec_reject",
                kind="metadata",
                label=f"{entry.mech_name}: key of a wrong size",
                operation=function,
                mechanism=case.name,
                expected=CKR_KEY_SIZE_RANGE,
                actual=late[0][1],
                summary=f"{'; '.join(text for text, _rv in late)}; expected CKR_KEY_SIZE_RANGE "
                f"from {function}",
            )
        if works:
            xfail_as(
                "undeclared_capability",
                kind="metadata",
                label=f"{entry.mech_name}: key size outside the range of C_GetMechanismInfo",
                operation=function,
                mechanism=case.name,
                actual=CKR_OK,
                summary=f"C_GetMechanismInfo says {entry.min_key_size} to {entry.max_key_size} for "
                f"{case.name}, but it works with {' and '.join(works)}",
            )
    if not made:
        pytest.skip(f"{entry.mech_name}: the token makes no key of another size")


class TestKeySizes:
    def test_sign_with_the_offered_key_sizes(
        self, p11_module_session: RawSession, mech_sign_entry: MechEntry, keys: _Keys
    ) -> None:
        _offered_sizes_work(p11_module_session, mech_sign_entry, keys, "C_SignInit")

    def test_encrypt_with_the_offered_key_sizes(
        self, p11_module_session: RawSession, mech_encrypt_entry: MechEntry, keys: _Keys
    ) -> None:
        _offered_sizes_work(p11_module_session, mech_encrypt_entry, keys, "C_EncryptInit")

    def test_sign_refuses_other_key_sizes(
        self, p11_module_session: RawSession, mech_sign_entry: MechEntry, keys: _Keys
    ) -> None:
        _other_sizes_are_refused(p11_module_session, mech_sign_entry, keys, "C_SignInit")

    def test_encrypt_refuses_other_key_sizes(
        self, p11_module_session: RawSession, mech_encrypt_entry: MechEntry, keys: _Keys
    ) -> None:
        _other_sizes_are_refused(p11_module_session, mech_encrypt_entry, keys, "C_EncryptInit")
