"""A template with key material for a call that gets or makes the key material itself.

PKCS#11 v3.2, Table 13: footnote 4 is "MUST not be specified when object is generated with
C_GenerateKey or C_GenerateKeyPair", and footnote 6 says the same of C_UnwrapKey. CKA_VALUE of an
AES key has both of them, the modulus and the private exponent of an RSA pair have footnote 4, and
so have the point and the private value of an EC pair.

Section 4.1.1 item 5 says "should fail" of such a template. A module that takes it and goes on
without the value tells nothing wrong about the key, so this is a deviation, as with
C_GenerateKey. It is a failure if the new key has the value of the template: that key was not
generated, or it is not the one that was wrapped.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from pkcs11_check.classification import classify
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_OK, CKR_TEMPLATE_INCONSISTENT
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._wrong_refusal import fail_if_left_over
from pkcs11_check.testcases.conftest import classify_refusal


def judge_given_material(
    rs: Any,
    function: str,
    attribute: int,
    make: Callable[..., tuple[int, ...]],
    has_it: Callable[[int], bool | None],
    *,
    objects: int = 1,
    which: int = 0,
) -> None:
    """Call ``make``, whose template has ``attribute`` with a value that it must not have.

    It gets a new label for each of its ``objects`` and returns their handles. ``has_it`` tells
    whether the object number ``which`` has the value of the template, or None if the module does
    not show it. The caller has shown that the same call works without the attribute.
    """
    name = ATTR_NAMES[int(attribute)]
    label = f"{function} with {name} in the template"
    labels = [new_label() for _ in range(objects)]
    try:
        made = make(*labels)
    except CkrAssertionError as exc:
        rv = int(exc.rv)
        for own in labels:
            fail_if_left_over(rs, rv, own, asked=label, function=function)
        classify_refusal(rv, label=label, operation=function, kind="metadata")
        return
    try:
        taken = has_it(made[which])
    finally:
        for handle in made:
            destroy_quietly(rs.raw, rs.sh, handle)
    what = {
        True: "the new key has this value",
        False: "the value was ignored",
        None: "the module does not show whether the new key has this value",
    }[taken]
    classify(
        "accepted_invalid" if taken else "honest_deviation",
        kind="metadata",
        label=label,
        operation=function,
        inherit_mechanism=False,
        expected=CKR_TEMPLATE_INCONSISTENT,
        actual=CKR_OK,
        summary=f"{label}: accepted, and {what}",
    )
