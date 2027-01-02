"""The code for a parameter set that the token does not have.

"Tokens may support a subset of the defined parameter sets" (PKCS#11 v3.2, 6.67.2, 6.68.2 and
6.69.2), and no call lists them. So the many tests that need one set skip if it is refused, and
this one judges the code.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import ckr_name, is_refusal
from pkcs11_check.raw.types_std import (
    CKF_GENERATE_KEY_PAIR,
    CKM,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
)
from pkcs11_check.testcases._capability_claims import validation_objects_present
from pkcs11_check.testcases._key_strength import LENGTHS
from pkcs11_check.testcases._pairs_of_a_set import SETS, refusal_of_a_set
from pkcs11_check.testcases._parameter_sets import skip_if_never_offered
from pkcs11_check.testcases.conftest import reject_or_classify, skip_unless_mechanism_flag

pytestmark = [pytest.mark.pqc, pytest.mark.keymgmt]

#: 5.1.6: "This parameter set is not supported by this token", and "The requested operation
#: violates one or more of the token's validation policies".
_RIGHT = (CKR_PARAMETER_SET_NOT_SUPPORTED, CKR_OPERATION_NOT_VALIDATED)


@pytest.mark.parametrize(
    ("mechanism", "number"),
    [
        pytest.param(mechanism, number, id=name.removeprefix("CKP_"))
        for mechanism, sets in SETS.items()
        for number, name in sets.items()
    ],
)
def test_code_for_a_refused_parameter_set(
    p11_raw_session: Any, mechanism: CKM, number: int
) -> None:
    """A refusal of a set that the standard defines has the code for it.

    It is a skip if the token has the set, if the announced limits or the validation policies of
    the token explain the refusal, and if no other set of the mechanism works.
    """
    rs, sets, generator = p11_raw_session, SETS[mechanism], ckm_name(mechanism)
    skip_unless_mechanism_flag(rs, mechanism, CKF_GENERATE_KEY_PAIR)
    exc = refusal_of_a_set(rs, mechanism, number)
    if exc is None:
        pytest.skip(f"the token has {sets[number]}, so there is no refusal to judge")
    if exc.rv not in _RIGHT and is_refusal(exc.rv):
        lengths = {each: LENGTHS[mechanism, each][0] for each in sets}
        skip_if_never_offered(rs, mechanism, exc, lengths[number], lengths.values())
        if exc.rv == CKR_ATTRIBUTE_VALUE_INVALID and validation_objects_present(rs) != "False":
            # 5.1.6 lets a token with such policies "return a more specific error" like this one.
            pytest.skip(f"{ckr_name(exc.rv)} may come from a validation policy of the token")
        if all(refusal_of_a_set(rs, mechanism, each) for each in sets if each != number):
            pytest.skip(f"{generator} makes no key pair of any set here: {ckr_name(exc.rv)}")
    reject_or_classify(
        exc,
        _RIGHT,
        label=f"{generator} with {sets[number]}",
        kind="metadata",
        operation="C_GenerateKeyPair",
        mechanism=generator,
    )
