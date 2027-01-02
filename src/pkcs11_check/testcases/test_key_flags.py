"""Key attribute flag tests.

Verifies CKA_NEVER_EXTRACTABLE, CKA_LOCAL, CKA_ALWAYS_SENSITIVE,
and other security-critical attribute flags that catch real bugs
in module implementations.

Uses the raw PKCS#11 API via pkcs11_check.raw.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest

from pkcs11_check.classification import (
    Classification,
    fail_as,
    raise_for_record,
    record_as,
)
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.recipes import (
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    import_secret_key,
    input_random_bytes,
    read_attributes,
    set_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_ALWAYS_SENSITIVE,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_LOCAL,
    CKA_NEVER_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKK_AES,
    CKM_AES_CBC_PAD,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    token_default_property,
)
from pkcs11_check.testcases._copy_mutability import SET_FORBIDDEN_REFUSE_RVS
from pkcs11_check.testcases._key_pairs import KeyUse, gen_rsa_keypair
from pkcs11_check.testcases._unwrapped_key import unwrapped_aes_key
from pkcs11_check.testcases._usable_sizes import gen_aes_key
from pkcs11_check.testcases._wrong_refusal import fail_if_done, told_as
from pkcs11_check.testcases.conftest import (
    AES_KEYGEN_RUNTIME_REJECT_RVS,
    assert_correct,
    import_secret_key_negotiated,
    skip_refused,
    xfail_if_known_ckr,
)

pytestmark = pytest.mark.security


def _required_flag(
    attrs: Mapping[Any, Any], attr: int, *, label: str, strict_delivery: bool = False
) -> Any:
    return attr_or_record(
        attrs,
        attr,
        inherit_mechanism=False,
        label=label,
        reason="honest_deviation",
        kind="metadata",
        strict_delivery=strict_delivery,
    )


def _assert_required_flag(value: Any, expected: bool, *, label: str) -> None:
    if value is MISSING_ATTRIBUTE:
        return
    if value is not expected:
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{label}: expected {expected!r}, got {value!r}",
        )


def _gen_aes_key_or_xfail(
    rs: Any,
    bits: int = 256,
    *,
    attrs: Mapping[Any, Any] | None = None,
) -> int:
    """Generate an AES setup key, xfail-ing explicit advertised-runtime rejects."""
    has_mechanism = getattr(rs, "has_mechanism", None)
    if callable(has_mechanism) and not has_mechanism("AES_KEY_GEN"):
        pytest.skip("AES_KEY_GEN not supported by module")
    try:
        return gen_aes_key(rs.raw, rs.sh, bits, attrs=attrs)
    except AssertionError as exc:
        xfail_if_known_ckr(
            exc,
            AES_KEYGEN_RUNTIME_REJECT_RVS,
            "AES_KEY_GEN advertised but key generation is not operational",
        )
    raise


def _read_bool_attr_safe(
    rs: Any,
    handle: int,
    attr: int,
) -> Any:
    """Read a bool attribute, recording exact unsupported-attribute evidence."""
    import ctypes

    from pkcs11_check.raw.types_std import CK_ATTRIBUTE, CK_BBOOL, CK_VOID_PTR

    val = CK_BBOOL(0)
    tmpl = (CK_ATTRIBUTE * 1)()
    tmpl[0].type = attr
    tmpl[0].pValue = ctypes.cast(ctypes.pointer(val), CK_VOID_PTR)
    tmpl[0].ulValueLen = ctypes.sizeof(val)
    rv = rs.raw.C_GetAttributeValue(rs.sh, handle, tmpl, 1)
    if rv == CKR_ATTRIBUTE_TYPE_INVALID:
        record_as(
            "honest_deviation",
            kind="metadata",
            label=f"{ATTR_NAMES.get(int(attr), hex(int(attr)))}:required-key-flag",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            actual=rv,
            summary=(
                f"Module does not expose required key flag "
                f"{ATTR_NAMES.get(int(attr), hex(int(attr)))}"
            ),
            detail={
                "attribute": {
                    "name": ATTR_NAMES.get(int(attr), hex(int(attr))),
                    "id": int(attr),
                }
            },
        )
        return MISSING_ATTRIBUTE
    expect_rv(rv, CKR_OK, context="C_GetAttributeValue(CKA flag)")
    return val.value != 0


class TestNeverExtractable:
    """Verify CKA_NEVER_EXTRACTABLE flag semantics."""

    def test_generated_non_extractable_is_never_extractable(
        self,
        p11_raw_session: Any,
    ) -> None:
        """Key generated with EXTRACTABLE=False has NEVER_EXTRACTABLE=True."""
        rs = p11_raw_session
        key = _gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_EXTRACTABLE: False},
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, key, [CKA_NEVER_EXTRACTABLE])
            never_extractable = _required_flag(
                attrs,
                CKA_NEVER_EXTRACTABLE,
                label="CKA_NEVER_EXTRACTABLE:generated-non-extractable",
            )
            _assert_required_flag(
                never_extractable,
                True,
                label="CKA_NEVER_EXTRACTABLE:generated-non-extractable",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_generated_extractable_is_not_never_extractable(
        self,
        p11_raw_session: Any,
    ) -> None:
        """Key generated with EXTRACTABLE=True has NEVER_EXTRACTABLE=False."""
        rs = p11_raw_session
        key = _gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False},
        )
        try:
            attrs = read_attributes(rs.raw, rs.sh, key, [CKA_NEVER_EXTRACTABLE])
            never_extractable = _required_flag(
                attrs,
                CKA_NEVER_EXTRACTABLE,
                label="CKA_NEVER_EXTRACTABLE:generated-extractable",
            )
            _assert_required_flag(
                never_extractable,
                False,
                label="CKA_NEVER_EXTRACTABLE:generated-extractable",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_extractable_and_never_extractable_consistent(
        self,
        p11_raw_session: Any,
        request: pytest.FixtureRequest,
    ) -> None:
        """Freshly generated keys have opposite EXTRACTABLE and NEVER_EXTRACTABLE flags."""
        rs = p11_raw_session
        # v3.2 Table 30, note 9: omission does not request a particular polarity.
        key_default = _gen_aes_key_or_xfail(rs, 256)
        try:
            attrs_d = read_attributes(rs.raw, rs.sh, key_default, [CKA_EXTRACTABLE])
            extractable_default = _required_flag(
                attrs_d,
                CKA_EXTRACTABLE,
                label="CKA_EXTRACTABLE:default",
            )
            if extractable_default is not MISSING_ATTRIBUTE:
                if not isinstance(extractable_default, bool):
                    fail_as(
                        "wrong_result",
                        kind="metadata",
                        label="CKA_EXTRACTABLE:default",
                        operation="C_GetAttributeValue",
                        inherit_mechanism=False,
                        summary="Malformed CKA_EXTRACTABLE Boolean readback",
                    )
                request.node.user_properties.append(
                    token_default_property(
                        CKA_EXTRACTABLE, extractable_default, object_class="CKO_SECRET_KEY"
                    )
                )
            never_ext_default = _read_bool_attr_safe(rs, key_default, CKA_NEVER_EXTRACTABLE)
            if extractable_default is not MISSING_ATTRIBUTE:
                _assert_required_flag(
                    never_ext_default,
                    not extractable_default,
                    label=f"CKA_NEVER_EXTRACTABLE:generated(CKA_EXTRACTABLE={extractable_default})",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_default)

        # Extractable key
        key_ext = _gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False},
        )
        try:
            attrs_e = read_attributes(rs.raw, rs.sh, key_ext, [CKA_EXTRACTABLE])
            extractable = _required_flag(
                attrs_e,
                CKA_EXTRACTABLE,
                label="CKA_EXTRACTABLE:requested-extractable",
            )
            _assert_required_flag(
                extractable,
                True,
                label="CKA_EXTRACTABLE:requested-extractable",
            )
            never_ext = _read_bool_attr_safe(rs, key_ext, CKA_NEVER_EXTRACTABLE)
            _assert_required_flag(
                never_ext,
                False,
                label="CKA_NEVER_EXTRACTABLE:requested-extractable",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key_ext)


class TestLocalFlag:
    """Verify CKA_LOCAL flag distinguishes generated vs imported keys."""

    def test_generated_key_is_local(self, p11_raw_session: Any) -> None:
        """Keys generated on the token have LOCAL=True.

        PKCS#11 v3.2, 4.8, Table 26: CKA_LOCAL is True for keys generated on the token
        (C_GenerateKey / C_GenerateKeyPair), False for keys imported via C_CreateObject.

        Some modules do not set CKA_LOCAL on generated keys.
        """
        rs = p11_raw_session
        key = _gen_aes_key_or_xfail(rs, 256)
        try:
            local_val = _read_bool_attr_safe(rs, key, CKA_LOCAL)
            if local_val is MISSING_ATTRIBUTE:
                return
            if local_val is not True:
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    "CKA_LOCAL=False on generated key (spec requires True for C_GenerateKey)",
                    ComplianceLevel.NOT_RECOMMENDED,
                    reference="PKCS#11 v3.2, 4.8, Table 26",
                )
                fail_as(
                    "self_contradiction",
                    kind="metadata",
                    label="CKA_LOCAL:generated-key",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary="Generated key reports CKA_LOCAL=False (PKCS#11 v3.2, 4.8, Table 26)",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_imported_key_is_not_local(self, p11_raw_session: Any) -> None:
        """Imported keys have LOCAL=False."""
        rs = p11_raw_session
        key = import_secret_key(
            rs.raw,
            rs.sh,
            CKK_AES,
            b"\x00" * 32,
            attrs={
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: True,
            },
        )
        try:
            local_val = _read_bool_attr_safe(rs, key, CKA_LOCAL)
            if local_val is MISSING_ATTRIBUTE:
                return
            if local_val is not False:
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    "CKA_LOCAL=True on imported key (spec requires False for C_CreateObject)",
                    ComplianceLevel.NOT_RECOMMENDED,
                    reference="PKCS#11 v3.2, 4.8, Table 26",
                )
                fail_as(
                    "self_contradiction",
                    kind="metadata",
                    label="CKA_LOCAL:imported-key",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary="Imported key reports CKA_LOCAL=True (PKCS#11 v3.2, 4.8, Table 26)",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_generated_rsa_keypair_is_local(self, p11_raw_session: Any) -> None:
        """Generated RSA keypair has LOCAL=True on both keys.

        PKCS#11 v3.2, 4.8, Table 26: CKA_LOCAL is True for keys generated via
        C_GenerateKeyPair.

        Some modules do not set CKA_LOCAL=True on the generated public key.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("RSA_PKCS_KEY_PAIR_GEN"):
            pytest.skip("RSA key generation not supported")

        pub, priv = gen_rsa_keypair(rs.raw, rs.sh, 2048, KeyUse.SIGN)
        try:
            pub_local = _read_bool_attr_safe(rs, pub, CKA_LOCAL)
            priv_local = _read_bool_attr_safe(rs, priv, CKA_LOCAL)
            present_wrong = (pub_local is not MISSING_ATTRIBUTE and pub_local is not True) or (
                priv_local is not MISSING_ATTRIBUTE and priv_local is not True
            )
            if present_wrong:
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    f"CKA_LOCAL not True on generated RSA keypair: "
                    f"pub={pub_local}, priv={priv_local} "
                    f"(spec requires LOCAL=True for C_GenerateKeyPair)",
                    ComplianceLevel.NOT_RECOMMENDED,
                    reference="PKCS#11 v3.2, 4.8, Table 26",
                )
                fail_as(
                    "self_contradiction",
                    kind="metadata",
                    label="CKA_LOCAL:generated-rsa-keypair",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary=(
                        f"Module does not set CKA_LOCAL=True on generated RSA keypair: "
                        f"pub={pub_local}, priv={priv_local} "
                        f"(PKCS#11 v3.2, 4.8, Table 26: CK_TRUE for a key of C_GenerateKeyPair)"
                    ),
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestAlwaysSensitive:
    """Verify CKA_ALWAYS_SENSITIVE flag semantics."""

    def test_sensitive_key_always_sensitive(self, p11_raw_session: Any) -> None:
        """Key generated sensitive has ALWAYS_SENSITIVE=True."""
        rs = p11_raw_session
        key = _gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_SENSITIVE: True},
        )
        try:
            attrs = read_attributes(
                rs.raw,
                rs.sh,
                key,
                [CKA_SENSITIVE, CKA_ALWAYS_SENSITIVE],
            )
            sensitive = _required_flag(
                attrs,
                CKA_SENSITIVE,
                label="CKA_SENSITIVE:generated-sensitive",
                strict_delivery=True,
            )
            always_sensitive = _required_flag(
                attrs,
                CKA_ALWAYS_SENSITIVE,
                label="CKA_ALWAYS_SENSITIVE:generated-sensitive",
                strict_delivery=True,
            )
            _assert_required_flag(
                sensitive,
                True,
                label="CKA_SENSITIVE:generated-sensitive",
            )
            _assert_required_flag(
                always_sensitive,
                True,
                label="CKA_ALWAYS_SENSITIVE:generated-sensitive",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_non_sensitive_key_not_always_sensitive(self, p11_raw_session: Any) -> None:
        """Key generated non-sensitive has ALWAYS_SENSITIVE=False."""
        rs = p11_raw_session
        key = _gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_SENSITIVE: False},
        )
        try:
            attrs = read_attributes(
                rs.raw,
                rs.sh,
                key,
                [CKA_SENSITIVE, CKA_ALWAYS_SENSITIVE],
            )
            sensitive = _required_flag(
                attrs,
                CKA_SENSITIVE,
                label="CKA_SENSITIVE:generated-non-sensitive",
                strict_delivery=True,
            )
            always_sensitive = _required_flag(
                attrs,
                CKA_ALWAYS_SENSITIVE,
                label="CKA_ALWAYS_SENSITIVE:generated-non-sensitive",
                strict_delivery=True,
            )
            _assert_required_flag(
                sensitive,
                False,
                label="CKA_SENSITIVE:generated-non-sensitive",
            )
            _assert_required_flag(
                always_sensitive,
                False,
                label="CKA_ALWAYS_SENSITIVE:generated-non-sensitive",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestHistoryAfterChange:
    """A later change of the key does not change what the key was before."""

    @pytest.mark.parametrize(
        ("attribute", "before", "history"),
        [
            pytest.param(CKA_EXTRACTABLE, True, CKA_NEVER_EXTRACTABLE, id="extractable"),
            pytest.param(CKA_SENSITIVE, False, CKA_ALWAYS_SENSITIVE, id="sensitive"),
        ],
    )
    def test_change_leaves_the_history(
        self, p11_raw_session: Any, attribute: int, before: bool, history: int
    ) -> None:
        """The two are true only if the key was so all the time (PKCS#11 v3.2, table 29)."""
        rs = p11_raw_session
        name = ATTR_NAMES[int(attribute)]
        key = _gen_aes_key_or_xfail(rs, 256, attrs={attribute: before, CKA_TOKEN: False})
        try:
            try:
                set_attributes(rs.raw, rs.sh, key, {attribute: not before})
            except CkrAssertionError as exc:
                what = f"change of {name}"
                fail_if_done(
                    exc,
                    SET_FORBIDDEN_REFUSE_RVS,
                    function="C_SetAttributeValue",
                    label=what,
                    happened=lambda: told_as(rs, key, attribute, not before),
                )
                skip_refused(
                    exc.rv,
                    f"{name} of this key cannot be changed: {ckr_name(exc.rv)}",
                    label=what,
                    operation="C_SetAttributeValue",
                )
            read = read_attributes(rs.raw, rs.sh, key, [attribute, history])
            for each, expected in ((attribute, not before), (history, False)):
                label = f"{ATTR_NAMES[int(each)]} after a change of {name}"
                _assert_required_flag(
                    _required_flag(read, each, label=label, strict_delivery=True),
                    expected,
                    label=label,
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestHistoryOfAGivenKey:
    """A key that comes from outside may have been readable there."""

    @pytest.mark.parametrize("sealed", [True, False], ids=["sealed", "open"])
    @pytest.mark.parametrize("maker", ["C_CreateObject", "C_UnwrapKey"])
    def test_flags_do_not_claim_a_history(
        self, p11_raw_session: Any, maker: str, sealed: bool
    ) -> None:
        """CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE are false, whatever the template says.

        PKCS#11 v3.2, sections 5.7.1 and 5.18.4. An unwrapped key is not CKA_LOCAL either;
        `test_imported_key_is_not_local` has this check for an imported one.
        """
        rs = p11_raw_session
        attrs: dict[int, Any] = {
            CKA_TOKEN: False,
            CKA_SENSITIVE: sealed,
            CKA_EXTRACTABLE: not sealed,
        }
        flags: list[int] = [CKA_ALWAYS_SENSITIVE, CKA_NEVER_EXTRACTABLE]
        if maker == "C_UnwrapKey":
            key = unwrapped_aes_key(rs, attrs)
            flags.append(CKA_LOCAL)
        else:
            key = import_secret_key_negotiated(
                rs, CKK_AES, bytes(range(32)), attrs=attrs, preserve_policy_attrs=True
            )
        wrong: list[Classification] = []
        try:
            read = read_attributes(rs.raw, rs.sh, key, flags)
            for flag in flags:
                label = f"{ATTR_NAMES[flag]} of an AES key from {maker}"
                value = _required_flag(read, flag, label=label, strict_delivery=True)
                if value is not MISSING_ATTRIBUTE and value is not False:
                    wrong.append(
                        record_as(
                            "self_contradiction",
                            kind="metadata",
                            label=label,
                            operation=maker,
                            inherit_mechanism=False,
                            summary=f"{label} is {value!r}; the standard sets it to CK_FALSE",
                        )
                    )
            if wrong:
                raise_for_record(wrong[-1])
        finally:
            destroy_quietly(rs.raw, rs.sh, key)


class TestAutopadding:
    """Verify AES-CBC-PAD handles automatic PKCS#7 padding correctly."""

    @pytest.mark.parametrize("plaintext_len", [1, 7, 15, 16, 17, 31, 32, 100])
    def test_aes_cbc_pad_variable_length(
        self,
        p11_raw_session: Any,
        plaintext_len: int,
    ) -> None:
        """AES-CBC-PAD roundtrip works for non-block-aligned plaintext lengths."""
        rs = p11_raw_session
        key = _gen_aes_key_or_xfail(
            rs,
            256,
            attrs={CKA_ENCRYPT: True, CKA_DECRYPT: True},
        )
        iv, _ = input_random_bytes(rs.raw, rs.sh, 16, context=rs)
        plaintext = bytes(range(256))[:plaintext_len]
        try:
            ct = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CBC_PAD,
                plaintext,
                mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
            )
            # Ciphertext should be padded to next block boundary
            assert len(ct) % 16 == 0
            assert len(ct) >= plaintext_len

            pt = decrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CBC_PAD,
                ct,
                mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
            )
            assert_correct(
                actual=pt,
                expected=plaintext,
                label="AES_CBC_PAD:decrypt(encrypt(pt)) roundtrip",
                operation="C_Decrypt",
                mechanism="CKM_AES_CBC_PAD",
            )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
