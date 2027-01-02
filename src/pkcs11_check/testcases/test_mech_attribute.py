"""Key attribute verification tests for mechanism-generated keys and domain parameters.

Parametrized by mech_keygen_entry -- verifies that what C_GenerateKey / C_GenerateKeyPair
generate carries the correct attribute values.

Tests:
  - CKA_KEY_TYPE matches the expected key type from the registry
  - CKA_LOCAL is True for generated objects (PKCS#11 spec requirement)
  - CKA_TOKEN matches the value requested in the template
  - CKA_CLASS is the one of a secret, OTP, public or private key, or of domain parameters

These tests complement test_mech_keygen.py (which only checks handle validity)
with full attribute readback.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import classify, fail_as, get_records, raise_for_record, xfail_as
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import destroy_quietly, gen_secret_key, read_attributes
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_LOCAL,
    CKA_PRIME_BITS,
    CKA_SUBPRIME_BITS,
    CKA_TOKEN,
    CKK_ACTI,
    CKK_HOTP,
    CKK_SECURID,
    CKM_DH_PKCS_PARAMETER_GEN,
    CKM_DSA_PARAMETER_GEN,
    CKM_X9_42_DH_PARAMETER_GEN,
    CKO_DOMAIN_PARAMETERS,
    CKO_OTP_KEY,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    require_bool_attr,
    require_ulong_attr,
)
from pkcs11_check.testcases._domain_parameters import PRIME_SEARCH_LIMIT
from pkcs11_check.testcases._signature_schemes import Signer
from pkcs11_check.testcases._usable_sizes import DOMAIN_PARAMETERS, with_usable_size
from pkcs11_check.testcases.conftest import assert_correct, skip_refused
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import (
    gen_keypair_for_mech,
    gen_symmetric_key,
    needs_domain_params,
    skip_if_judged_with_the_generator,
)
from pkcs11_check.testcases.mechanism_registry import MechConfig

pytestmark = [pytest.mark.mechanism_coverage, pytest.mark.keygen]

_ATTRIBUTE_READ_UNSUPPORTED_RVS = (
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_TEMPLATE_INCONSISTENT,
)

_ATTRIBUTE_READ_NONCLEAN_RVS = (CKR_ATTRIBUTE_VALUE_INVALID,)


#: PKCS#11 v3.2, 6.53.8.1, 6.53.9.1 and 6.53.10.1: their keys have the class CKO_OTP_KEY.
_OTP_KEYS = (CKK_SECURID, CKK_HOTP, CKK_ACTI)

#: The generators of domain parameters without a mechanism parameter. They take the bits of the
#: prime, and X9.42 those of the subprime too (PKCS#11 v3.2, 6.2.7, 6.4.9 and 6.4.13).
_PARAMETER_GENERATORS = (
    CKM_DSA_PARAMETER_GEN,
    CKM_DH_PKCS_PARAMETER_GEN,
    CKM_X9_42_DH_PARAMETER_GEN,
)
_SUBPRIME_BITS = {1024: 160, 2048: 256}


def _read_attr_safe(rs: RawSession, handle: int, attr_id: int, label: str) -> Any:
    """Read a required generated-key attribute and classify clean refusals."""
    try:
        attrs = read_attributes(rs.raw, rs.sh, handle, [attr_id])
        before = len(get_records())
        value = attr_or_record(
            attrs,
            attr_id,
            inherit_mechanism=False,
            label=label,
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
                label=label,
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                summary=f"{label}: missing attribute produced no classification",
            )
        return value
    except AssertionError as exc:
        if not isinstance(exc, CkrAssertionError):
            raise
        rv = int(exc.rv)
        if rv in _ATTRIBUTE_READ_NONCLEAN_RVS:
            xfail_as(
                "nonspec_reject",
                kind="metadata",
                label=label,
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                actual=rv,
                summary=(f"{label} attribute read rejected with non-clean CKR: {ckr_name(rv)}"),
            )
        if is_standard_ckr(rv) or is_vendor_defined_ckr(rv):
            xfail_as(
                "not_operational",
                kind="metadata",
                label=label,
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                actual=rv,
                summary=f"{label} attribute read rejected with clean CKR: {ckr_name(rv)}",
            )
        classify(
            "self_contradiction",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            expected=_ATTRIBUTE_READ_UNSUPPORTED_RVS + _ATTRIBUTE_READ_NONCLEAN_RVS,
            actual=rv,
            summary=f"{label} attribute read returned undefined CK_RV: {ckr_name(rv)}",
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
        f"{mech_name} {label} CKA_LOCAL=False for a generated object",
        ComplianceLevel.NOT_RECOMMENDED,
        reference="PKCS#11 v3.2: CKA_LOCAL True if generated on token",
    )
    fail_as(
        "self_contradiction",
        kind="metadata",
        label=f"{mech_name} {label} CKA_LOCAL",
        mechanism=mech_name,
        spec_ref="PKCS#11 v3.2",
        summary=f"{mech_name} {label}: CKA_LOCAL=False for a generated object",
    )


def _domain_parameters(rs: RawSession, entry: MechEntry) -> int:
    """A generated set. The DSA, DH and X9.42 tests judge the refusal of it."""

    def generate(bits: int) -> int:
        wanted: dict[Any, Any] = {CKA_PRIME_BITS: bits, CKA_TOKEN: False}
        if entry.mech_id == CKM_X9_42_DH_PARAMETER_GEN:
            wanted[CKA_SUBPRIME_BITS] = _SUBPRIME_BITS[bits]
        return gen_secret_key(rs.raw, rs.sh, entry.mech_id, wanted)

    try:
        return with_usable_size(
            DOMAIN_PARAMETERS,
            1024,
            generate,
            asked=f"session object of {entry.mech_name}",
            discard=lambda made: destroy_quietly(rs.raw, rs.sh, made),
        )[1]
    except CkrAssertionError as exc:
        what = f"{entry.mech_name}: domain parameters"
        refused = f"{what} were refused with {ckr_name(exc.rv)}, so their attributes are not read"
        skip_refused(int(exc.rv), refused, label=what, operation="C_GenerateKey")


class KeptParameters(Signer):
    """One set for each mechanism and session, for all tests of this file."""

    def of(self, entry: MechEntry) -> int:
        if entry.mech_id not in _PARAMETER_GENERATORS:
            pytest.skip(f"{entry.mech_name} takes a structure: test_dsa_complete.py has its tests")
        what = f"domain parameters with {entry.mech_name}"
        handle: int = self._once(what, lambda: _domain_parameters(self.rs, entry))
        return handle


@pytest.fixture(scope="module")
def _kept_parameters() -> KeptParameters:
    return KeptParameters()


@pytest.fixture
def parameters(
    p11_module_session: RawSession,
    _p11_module_session_holder: Any,
    _kept_parameters: KeptParameters,
) -> KeptParameters:
    """The domain parameters of this file, for the session of this test."""
    rs, holder = p11_module_session, _p11_module_session_holder
    _kept_parameters.use(rs, lambda: (rs.sh, holder.reopen_count))
    return _kept_parameters


def _config(entry: MechEntry) -> MechConfig:
    """What the registry says of the mechanism. Skips one that generates nothing by itself."""
    config = entry.config
    if config is None:
        pytest.skip(f"{entry.mech_name}: no registry config")
    if needs_domain_params(config):
        pytest.skip(f"{entry.mech_name}: requires domain parameters -- skipped")
    return config


@contextmanager
def _generated(
    rs: RawSession, entry: MechEntry, parameters: KeptParameters
) -> Iterator[list[tuple[str, int, int]]]:
    """Each object that the mechanism generates: which one of a pair it is, handle and class."""
    config = _config(entry)
    if config.is_param_gen:
        yield [("", parameters.of(entry), int(CKO_DOMAIN_PARAMETERS))]
        return
    if config.is_keypair:
        pub, priv = gen_keypair_for_mech(rs, entry, config)
        made = [("public", pub, int(CKO_PUBLIC_KEY)), ("private", priv, int(CKO_PRIVATE_KEY))]
    else:
        right = CKO_OTP_KEY if config.key_type in _OTP_KEYS else CKO_SECRET_KEY
        made = [("", gen_symmetric_key(rs, entry, config), int(right))]
    try:
        yield made
    finally:
        for _, handle, _ in made:
            destroy_quietly(rs.raw, rs.sh, handle)


def _check(
    rs: RawSession,
    entry: MechEntry,
    parameters: KeptParameters,
    attribute: int,
    name: str,
    expected: Any,
) -> None:
    """``attribute`` of each generated object is ``expected``, or with None the right class."""
    require = require_bool_attr if isinstance(expected, bool) else require_ulong_attr
    with _generated(rs, entry, parameters) as made:
        for which, handle, right_class in made:
            shown = _read_attr_safe(rs, handle, attribute, f"{name} on {which}" if which else name)
            its = f"{which} {name}" if which else name
            assert_correct(
                actual=require(shown, f"{entry.mech_name} {its}"),
                expected=right_class if expected is None else expected,
                label=f"{entry.mech_name}:{its} readback",
                operation="C_GetAttributeValue",
                mechanism=f"CKM_{entry.mech_name}",
                kind="metadata",
            )


@pytest.mark.timeout(PRIME_SEARCH_LIMIT)
class TestKeyAttributes:
    """Verify attributes of what each keygen mechanism generates."""

    def test_key_type_matches_template(
        self,
        p11_module_session: RawSession,
        mech_keygen_entry: MechEntry,
        parameters: KeptParameters,
    ) -> None:
        """CKA_KEY_TYPE must match the registry config.

        Domain parameters have the type of the keys that they are for (PKCS#11 v3.2, 4.12).
        """
        rs, entry = p11_module_session, mech_keygen_entry
        key_type = _config(entry).key_type
        if key_type is None:
            pytest.skip(f"{entry.mech_name}: no key_type defined in registry config")
        _check(rs, entry, parameters, CKA_KEY_TYPE, "CKA_KEY_TYPE", int(key_type))

    def test_local_flag_on_generated_key(
        self,
        p11_module_session: RawSession,
        mech_keygen_entry: MechEntry,
        parameters: KeptParameters,
    ) -> None:
        """CKA_LOCAL must be True for what C_GenerateKey / C_GenerateKeyPair generated.

        PKCS#11 v3.2 says that in section 4.8 for keys and in 4.12 for domain parameters.
        """
        rs, entry = p11_module_session, mech_keygen_entry
        config = _config(entry)
        if not config.is_param_gen:
            skip_if_judged_with_the_generator(rs, entry, config)
        kind = "domain parameters" if config.is_param_gen else "key"
        with _generated(rs, entry, parameters) as made:
            for which, handle, _ in made:
                label = f"CKA_LOCAL on {which}" if which else "CKA_LOCAL"
                shown = _read_attr_safe(rs, handle, CKA_LOCAL, label)
                what = f"{which} {kind}" if which else kind
                if not require_bool_attr(shown, f"{entry.mech_name} {what} CKA_LOCAL"):
                    _fail_generated_local_false(entry.mech_name, what)

    def test_token_flag_matches_template(
        self,
        p11_module_session: RawSession,
        mech_keygen_entry: MechEntry,
        parameters: KeptParameters,
    ) -> None:
        """CKA_TOKEN read back must match the False value we put in the template.

        All keygen helpers in this suite request CKA_TOKEN=False (session objects).
        The module must honour this.
        """
        _check(p11_module_session, mech_keygen_entry, parameters, CKA_TOKEN, "CKA_TOKEN", False)

    def test_class_attribute(
        self,
        p11_module_session: RawSession,
        mech_keygen_entry: MechEntry,
        parameters: KeptParameters,
    ) -> None:
        """CKA_CLASS is the one of a secret, OTP, public or private key, or of parameters."""
        _check(p11_module_session, mech_keygen_entry, parameters, CKA_CLASS, "CKA_CLASS", None)
