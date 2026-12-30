"""What the draft of PKCS #11 3.3 adds to mechanism objects: the flags and the parameter sets.

"This is used to signal to applications partial implementations of mechanisms where not all the
parameter sets are supported." So the list has to be true in both directions. A module without
these attributes is not asked for more, and a difference is an expected failure: the draft can
still change.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.draft33 import (
    CKA_FLAGS,
    CKA_SUPPORTED_PARAMETER_SETS,
    CKM_COMP_KEM_KEY_PAIR_GEN,
    CKM_COMP_SIG_KEY_PAIR_GEN,
    CKM_FRODOKEM_KEY_PAIR_GEN,
    DRAFT_MECHANISMS,
)
from pkcs11_check.raw.pack import attr_ulong
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    gen_keypair,
    get_mechanism_info,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, is_refusal
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA,
    CKA_DECAPSULATE,
    CKA_ENCAPSULATE,
    CKA_PARAMETER_SET,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKF_GENERATE_KEY_PAIR,
    CKM,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_SLH_DSA_KEY_PAIR_GEN,
    CKR_ATTRIBUTE_TYPE_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._draft_kems import COMPOSITE_KEM_SETS, FRODO_KEMS
from pkcs11_check.testcases._draft_signatures import DRAFT_SIGNATURES
from pkcs11_check.testcases.conftest import reject_or_classify
from pkcs11_check.testcases.test_mechanism_objects import _mechanism_objects, _mechanism_type

pytestmark = pytest.mark.object


def _named(prefix: str) -> dict[int, str]:
    names = [name for name in dir(types_std) if name.startswith(prefix)]
    return {int(getattr(types_std, name)): name for name in names}


#: The mechanisms that make keys of a parameter set: the sets with their names.
_SETS: dict[CKM, dict[int, str]] = {
    CKM_ML_DSA_KEY_PAIR_GEN: _named("CKP_ML_DSA_"),
    CKM_ML_KEM_KEY_PAIR_GEN: _named("CKP_ML_KEM_"),
    CKM_SLH_DSA_KEY_PAIR_GEN: _named("CKP_SLH_DSA_"),
    CKM_FRODOKEM_KEY_PAIR_GEN: {each.number: each.name for each in FRODO_KEMS},
    CKM_COMP_KEM_KEY_PAIR_GEN: {each.number: each.name for each in COMPOSITE_KEM_SETS},
    CKM_COMP_SIG_KEY_PAIR_GEN: {each.number: each.name for each in DRAFT_SIGNATURES},
}
_OF_SIGNATURES = (CKM_ML_DSA_KEY_PAIR_GEN, CKM_SLH_DSA_KEY_PAIR_GEN, CKM_COMP_SIG_KEY_PAIR_GEN)


def _numbers(rs: Any, handle: int, attribute: CKA) -> list[int] | None:
    """The value of a mechanism object as an array of CK_ULONG, or None if it has no such one."""
    try:
        read = read_attributes(rs.raw, rs.sh, handle, [attribute])
    except CkrAssertionError as exc:
        reject_or_classify(
            exc, (CKR_ATTRIBUTE_TYPE_INVALID,), label=f"read {attribute}", kind="metadata"
        )
        return None
    label = f"{attribute} of a mechanism object"
    value = attr_or_record(
        read, attribute, label=label, inherit_mechanism=False, optional_if_absent=True
    )
    if value is MISSING_ATTRIBUTE:
        return None
    size = len(bytes(CK_ULONG()))
    if len(value) % size or (attribute == CKA_FLAGS and len(value) != size):
        C.fail_as(
            "wrong_result",
            kind="metadata",
            label=f"length of {attribute}",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=f"{attribute} has {len(value)} bytes, and a CK_ULONG has {size}",
        )
    parts = [value[at : at + size] for at in range(0, len(value), size)]
    return [CK_ULONG.from_buffer_copy(part).value for part in parts]


def _told(rs: Any, attribute: CKA) -> dict[int, list[int]]:
    """What the mechanism objects say, by mechanism; the test is skipped if they say nothing."""
    told = {}
    for handle in _mechanism_objects(rs):
        mechanism = _mechanism_type(rs, handle)
        if mechanism is not MISSING_ATTRIBUTE:
            numbers = _numbers(rs, handle, attribute)
            if numbers is not None:
                told[int(mechanism)] = numbers
    if not told:
        pytest.skip(f"No CKO_MECHANISM object has {attribute} (draft of PKCS #11 3.3)")
    return told


def _differs(label: str, mechanism: int, summary: str, *, actual: int | None = None) -> Any:
    name = DRAFT_MECHANISMS.get(int(mechanism)) or ckm_name(mechanism)
    return C.record_as(
        "honest_deviation",
        kind="metadata",
        label=label,
        mechanism=name,
        actual=actual,
        summary=f"{name}: {summary}",
    )


def test_flags(p11_raw_session: Any) -> None:
    """CKA_FLAGS says the same about a mechanism as C_GetMechanismInfo."""
    rs = p11_raw_session
    records = []
    for mechanism, (flags,) in _told(rs, CKA_FLAGS).items():
        try:
            announced = get_mechanism_info(rs.raw, rs.slot_id, mechanism)["flags"]
        except CkrAssertionError as exc:
            if not is_refusal(exc.rv):
                raise
            what = f"it has an object, and C_GetMechanismInfo returns {ckr_name(exc.rv)}"
            records.append(_differs("mechanism of an object", mechanism, what, actual=exc.rv))
            continue
        if flags != announced:
            what = f"CKA_FLAGS is 0x{flags:x}, and C_GetMechanismInfo gives 0x{announced:x}"
            records.append(_differs("flags of a mechanism object", mechanism, what))
    C.raise_strongest(records)


def _refused(rs: Any, mechanism: CKM, number: int) -> int | None:
    """The code if the token does not make a key pair of this set."""
    signs = mechanism in _OF_SIGNATURES
    public, private = (CKA_VERIFY, CKA_SIGN) if signs else (CKA_ENCAPSULATE, CKA_DECAPSULATE)
    try:
        pair = gen_keypair(
            *(rs.raw, rs.sh, mechanism),
            pub_base=[attr_ulong(CKA_PARAMETER_SET, number)],
            priv_base=[],
            public_attrs={CKA_TOKEN: False, public: True},
            private_attrs={CKA_TOKEN: False, private: True},
            pub_skip={CKA_PARAMETER_SET},
        )
    except CkrAssertionError as exc:
        if not is_refusal(exc.rv):
            raise
        return exc.rv
    for handle in pair:
        destroy_quietly(rs.raw, rs.sh, handle)
    return None


@pytest.mark.pqc
@pytest.mark.keymgmt
@pytest.mark.parametrize("mechanism", _SETS, ids=str)
def test_parameter_sets(p11_raw_session: Any, mechanism: CKM) -> None:
    """The token makes keys of the sets in its list, and of no other set."""
    rs = p11_raw_session
    listed = _told(rs, CKA_SUPPORTED_PARAMETER_SETS).get(int(mechanism))
    if listed is None:
        pytest.skip(f"The object of {mechanism} has no list of parameter sets")
    if not rs.has_mechanism_flag(mechanism, CKF_GENERATE_KEY_PAIR):
        pytest.skip(f"{mechanism} is not offered for key pairs")
    records = []
    for number, name in _SETS[mechanism].items():
        code = _refused(rs, mechanism, number)
        if number in listed and code is not None:
            what = f"{name} is in the list, and C_GenerateKeyPair returns {ckr_name(code)}"
            records.append(_differs("a set in the list", mechanism, what, actual=code))
        elif number not in listed and code is None:
            what = f"{name} is not in the list, and C_GenerateKeyPair makes such keys"
            records.append(_differs("a set that is not in the list", mechanism, what))
    C.raise_strongest(records)
