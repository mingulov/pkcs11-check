"""Mechanism-driven key generation tests.

Parametrized by mech_keygen_entry -- tests every keygen mechanism
advertised by the module that also has a registry config.

Key types covered:
- Symmetric variable-length (AES, Camellia, ChaCha20, ARIA, generic):
  uses CKA_VALUE_LEN
- Symmetric fixed-length (DES, DES3, SEED): no CKA_VALUE_LEN, module determines size
- RSA keypairs: CKA_MODULUS_BITS in public template
- EC (Weierstrass / Edwards / Montgomery) keypairs: CKA_EC_PARAMS (P-256 default)
- PQC keypairs (ML-KEM, ML-DSA, SLH-DSA): CKA_PARAMETER_SET
- DSA / DH / X9.42 DH keypairs: published domain parameters in the public template
- KEA / GOSTR: need domain parameters -- skipped

`TestGeneratedKeyBytes` reads the values of generated secret keys and looks for bytes that
were not generated.
"""

from __future__ import annotations

from collections.abc import Sequence
from itertools import groupby
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import classify, fail_as, get_records, raise_for_record, xfail_as
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import destroy_quietly, read_attributes
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    expect_rv,
    is_standard_ckr,
    is_vendor_defined_ckr,
    refusal_name,
)
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKA_LOCAL,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKK_CDMF,
    CKK_DES,
    CKK_DES2,
    CKK_DES3,
    CKM_PKCS5_PBKD2,
    CKM_SSL3_PRE_MASTER_KEY_GEN,
    CKM_TLS_PRE_MASTER_KEY_GEN,
    CKM_WTLS_PRE_MASTER_KEY_GEN,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    refusal_for,
)
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases.conftest import skip_refused
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    ask_for_symmetric_key,
    gen_keypair_for_mech,
    gen_symmetric_key,
    skip_if_judged_with_the_generator,
)

pytestmark = [pytest.mark.mechanism_coverage, pytest.mark.keygen, pytest.mark.key_is_a_means]

_LOCAL_READ_UNSUPPORTED_RVS = (
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_TEMPLATE_INCONSISTENT,
)

_LOCAL_READ_NONCLEAN_RVS = (CKR_ATTRIBUTE_VALUE_INVALID,)


def _read_local_flag(rs: RawSession, handle: int, label: str) -> Any:
    """Read CKA_LOCAL and classify clean provider refusals."""
    try:
        attrs = read_attributes(rs.raw, rs.sh, handle, [CKA_LOCAL])
        before = len(get_records())
        value = attr_or_record(
            attrs,
            CKA_LOCAL,
            inherit_mechanism=False,
            label=f"{label}:CKA_LOCAL",
            reason="not_operational",
            kind="metadata",
        )
        if value is MISSING_ATTRIBUTE:
            records = get_records()
            if len(records) > before:
                raise_for_record(records[-1])
            fail_as(
                "harness_error",
                kind="metadata",
                label=f"{label}:CKA_LOCAL",
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                summary=f"{label} CKA_LOCAL: missing attribute produced no classification",
            )
        return value
    except AssertionError as exc:
        if not isinstance(exc, CkrAssertionError):
            raise
        rv = int(exc.rv)
        if rv in _LOCAL_READ_NONCLEAN_RVS:
            xfail_as(
                "not_operational",
                kind="metadata",
                label=f"{label}:CKA_LOCAL",
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                actual=rv,
                summary=f"{label} CKA_LOCAL read rejected with non-clean CKR: {ckr_name(rv)}",
            )
        if is_standard_ckr(rv) or is_vendor_defined_ckr(rv):
            xfail_as(
                "not_operational",
                kind="metadata",
                label=f"{label}:CKA_LOCAL",
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                actual=rv,
                summary=f"{label} CKA_LOCAL read rejected with clean CKR: {ckr_name(rv)}",
            )
        classify(
            "self_contradiction",
            kind="metadata",
            label=f"{label}:CKA_LOCAL",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            expected=_LOCAL_READ_UNSUPPORTED_RVS + _LOCAL_READ_NONCLEAN_RVS,
            actual=rv,
            summary=f"{label} CKA_LOCAL read returned undefined CK_RV: {ckr_name(rv)}",
        )
        raise AssertionError("unreachable: undefined CK_RV classification must fail")


def _fail_generated_local_false(mech_name: str, label: str) -> NoReturn:
    """Fail a present CKA_LOCAL=False readback after successful generation.

    N-005: generated keys must report CKA_LOCAL=True; a present False is
    contradictory output after the module already claimed generation
    success -- a self-contradiction with metadata attribution. Missing /
    refused readbacks never reach here (handled upstream).
    """
    from pkcs11_check.compliance import ComplianceLevel, note

    note(
        f"{mech_name} {label} CKA_LOCAL=False for generated key",
        ComplianceLevel.NOT_RECOMMENDED,
        reference="PKCS#11 v3.2: CKA_LOCAL True if key generated on token",
    )
    fail_as(
        "self_contradiction",
        kind="metadata",
        label=f"{mech_name}:{label}:CKA_LOCAL",
        mechanism=mech_name,
        summary=f"{mech_name} {label}: CKA_LOCAL=False for generated key",
    )


class TestMechKeygen:
    """Key generation for every advertised keygen mechanism with a registry config."""

    def test_generate_key(
        self, p11_module_session: RawSession, mech_keygen_entry: MechEntry
    ) -> None:
        """Generate a key/keypair and verify the returned handle is non-zero."""
        rs = p11_module_session
        entry = mech_keygen_entry
        config = entry.config
        if config is None:
            pytest.skip("No registry config")
        if config.is_param_gen:
            pytest.skip("Domain parameter generation not covered by this test")

        if config.is_keypair:
            pub, priv = gen_keypair_for_mech(rs, entry, config, needs=KeyUse.ANY)
            try:
                assert pub != 0, f"{entry.mech_name}: public key handle is 0"
                assert priv != 0, f"{entry.mech_name}: private key handle is 0"
            finally:
                destroy_quietly(rs.raw, rs.sh, pub)
                destroy_quietly(rs.raw, rs.sh, priv)
        else:
            key = gen_symmetric_key(rs, entry, config)
            try:
                assert key != 0, f"{entry.mech_name}: secret key handle is 0"
            finally:
                destroy_quietly(rs.raw, rs.sh, key)

    def test_local_flag(self, p11_module_session: RawSession, mech_keygen_entry: MechEntry) -> None:
        """Keys generated by C_GenerateKey/C_GenerateKeyPair must have CKA_LOCAL=True."""
        rs = p11_module_session
        entry = mech_keygen_entry
        config = entry.config
        if config is None:
            pytest.skip("No registry config")
        if config.is_param_gen:
            pytest.skip("Domain parameter generation not covered by this test")
        skip_if_judged_with_the_generator(rs, entry, config)

        if config.is_keypair:
            pub, priv = gen_keypair_for_mech(rs, entry, config, needs=KeyUse.ANY)
            try:
                for label, handle in (("public", pub), ("private", priv)):
                    local = _read_local_flag(rs, handle, f"{entry.mech_name} {label} key")
                    if local is False:
                        _fail_generated_local_false(entry.mech_name, f"{label} key")
                    assert local is True, (
                        f"{entry.mech_name}: CKA_LOCAL should be True on generated "
                        f"{label} key (got {local!r})"
                    )
            finally:
                destroy_quietly(rs.raw, rs.sh, pub)
                destroy_quietly(rs.raw, rs.sh, priv)
        else:
            key = gen_symmetric_key(rs, entry, config)
            try:
                local = _read_local_flag(rs, key, f"{entry.mech_name} key")
                if local is False:
                    _fail_generated_local_false(entry.mech_name, "key")
                assert local is True, (
                    f"{entry.mech_name}: CKA_LOCAL should be True on generated key (got {local!r})"
                )
            finally:
                destroy_quietly(rs.raw, rs.sh, key)


#: Enough keys that a byte with the same value in all of them is no accident: 2^-56 for each
#: byte, and 2^-49 for one with a parity bit.
_KEYS_TO_COMPARE = 8

#: Each byte of these keys has a parity bit, which is not random.
_WITH_PARITY = frozenset({CKK_DES, CKK_DES2, CKK_DES3, CKK_CDMF})

#: A pre-master secret begins with the version from the mechanism parameter.
_VERSION_BYTES = {
    int(CKM_SSL3_PRE_MASTER_KEY_GEN): 2,
    int(CKM_TLS_PRE_MASTER_KEY_GEN): 2,
    int(CKM_WTLS_PRE_MASTER_KEY_GEN): 1,
}


def _read_value(rs: RawSession, key: int, name: str) -> tuple[bytes, str]:
    """CKA_VALUE of a readable key, or nothing and the reason.

    An error instead of an answer is an expected failure.
    """
    label = f"{name} key:CKA_VALUE"
    try:
        answer = read_attributes(rs.raw, rs.sh, key, [CKA_VALUE])
    except CkrAssertionError as exc:
        if not (is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv)):
            raise
        xfail_as(
            "not_operational",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            mechanism=name,
            actual=int(exc.rv),
            summary=f"{name}: the value of a key made with CKA_SENSITIVE=False and "
            f"CKA_EXTRACTABLE=True cannot be read: {ckr_name(int(exc.rv))}",
        )
    refusal = refusal_for(answer, CKA_VALUE)
    value = attr_or_record(
        answer,
        CKA_VALUE,
        label=label,
        mechanism=name,
        inherit_mechanism=False,
        sensitive_is_conformant=True,
    )
    if value is MISSING_ATTRIBUTE:
        return b"", "no value" if refusal is None else refusal_name(refusal.ckr)
    return bytes(value), "no bytes"


def _constant_bytes(values: Sequence[bytes], *, first: int = 0, parity: bool = False) -> list[int]:
    """The positions from ``first`` on at which all ``values`` have the same byte."""
    mask = 0xFE if parity else 0xFF
    return [
        position
        for position, column in enumerate(zip(*values, strict=False))
        if position >= first and len({byte & mask for byte in column}) == 1
    ]


def _as_ranges(positions: Sequence[int]) -> str:
    """Rising numbers as text, such as "0-3, 9"."""
    runs = groupby(enumerate(positions), key=lambda pair: pair[1] - pair[0])
    ends = [(run[0][1], run[-1][1]) for run in (list(group) for _, group in runs)]
    return ", ".join(str(low) if low == high else f"{low}-{high}" for low, high in ends)


class TestGeneratedKeyBytes:
    """The values of generated secret keys, for every generator with a registry config."""

    def test_every_byte_is_generated(
        self, p11_module_session: RawSession, mech_keygen_entry: MechEntry
    ) -> None:
        """No byte of a key has the same value in all of eight generated keys.

        A short read of the random source, or a buffer that is filled only in part, gives keys
        that differ from each other and work, but of which most is known to everybody.
        """
        rs, entry = p11_module_session, mech_keygen_entry
        name, config = entry.mech_name, entry.config
        if config is None or config.is_keypair or config.is_param_gen:
            pytest.skip(f"{name}: no generator of secret keys in the registry")
        if config.keygen_mech != entry.mech_id or entry.mech_id == CKM_PKCS5_PBKD2:
            pytest.skip(f"{name}: the key follows from the mechanism parameter, it is not random")

        readable = {int(CKA_SENSITIVE): False, int(CKA_EXTRACTABLE): True}
        unread = "so the bytes of generated keys are not checked"
        values: list[bytes] = []
        for _ in range(_KEYS_TO_COMPARE):
            rv, key = ask_for_symmetric_key(rs, entry, config, extra_attrs=readable)
            if rv != CKR_OK and not values:
                skip_refused(
                    rv,
                    f"C_GenerateKey with {name} refused CKA_SENSITIVE false and CKA_EXTRACTABLE "
                    f"true ({ckr_name(rv)}), {unread}",
                    label=f"{name}: a key whose value may be read",
                    operation="C_GenerateKey",
                    mechanism=name,
                )
            expect_rv(rv, CKR_OK, operation="C_GenerateKey")
            try:  # one key after the other: a token may have room for a few objects only
                value, why = _read_value(rs, key, name)
            finally:
                destroy_quietly(rs.raw, rs.sh, key)
            if not value:
                pytest.skip(f"{name}: the value of a generated key is not shown ({why}), {unread}")
            values.append(value)

        parity = config.key_type in _WITH_PARITY
        constant = _constant_bytes(
            values, first=_VERSION_BYTES.get(entry.mech_id, 0), parity=parity
        )
        if constant:
            length = min(map(len, values))
            what = "bytes" if len(constant) > 1 else "byte"
            fail_as(
                "wrong_result",
                kind="crypto",
                label=f"{name}: random bytes of generated keys",
                operation="C_GenerateKey",
                mechanism=name,
                expected=f"{length} bytes that change from key to key",
                actual=f"{what} {_as_ranges(constant)} never change",
                summary=f"{name}: {len(constant)} of the {length} bytes are the same in all "
                f"{len(values)} generated keys: {what} {_as_ranges(constant)}, counted from 0"
                + (" (without the parity bits)" if parity else ""),
                detail={"constant_bytes": constant, "keys": len(values)},
            )
