"""What a test asked for with an object, if its verdict depends on it.

A module may accept a template and silently make something else. The next function then does what
the object says, and the one that made the object is to blame.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.recipes import told_attribute
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKA_LABEL, CKA_PRIVATE, CKA_SENSITIVE

#: These protect an object if they are true. The others allow something.
_PROTECTIONS = (CKA_PRIVATE, CKA_SENSITIVE)


def told_before_a_failure(
    rs: Any, handle: int, attribute: int, *, session: int | None = None
) -> Any:
    """The value of ``attribute``, or None if the module does not tell it, for whatever reason.

    For a test that fails in any case, and only has to find out against which function. The
    call is not worth it before that, and an error of the module would be lost here.
    """
    try:
        return told_attribute(rs.raw, rs.sh if session is None else session, handle, attribute)
    except (CkrAssertionError, AttributeError):  # refused, or there is no C_GetAttributeValue
        return None


def fail_if_made_differently(
    rs: Any, handle: int, attribute: int, asked: bool, maker: str, *, session: int | None = None
) -> None:
    """Before another function is blamed: fail against ``maker`` if the object is not as asked."""
    told = told_before_a_failure(rs, handle, attribute, session=session)
    fail_if_other(told, attribute, asked, maker)


def fail_if_public(rs: Any, session: int, found: Iterable[int], label: str) -> None:
    """Before a search is blamed that shows ``found``: was the key with ``label`` made public?

    The test generated it as a private one, under a label of its own. A search that ignores its
    template also shows what somebody else made.
    """
    for key in found:
        its = told_before_a_failure(rs, key, CKA_LABEL, session=session)
        if its not in (label, label.encode()):
            continue
        fail_if_made_differently(rs, key, CKA_PRIVATE, True, "C_GenerateKey", session=session)


def fail_if_other(told: Any, attribute: int, asked: bool, maker: str) -> None:
    """Fail against ``maker`` if ``told``, the value of ``attribute``, is not the one asked for."""
    if not isinstance(told, bool) or told is asked:
        return
    name = ATTR_NAMES.get(int(attribute), hex(int(attribute)))
    lost_protection = asked is (attribute in _PROTECTIONS)
    fail_as(
        "self_contradiction" if lost_protection else "wrong_result",
        kind="policy" if lost_protection else "metadata",
        label=f"{maker}: {name} as asked for",
        operation=maker,
        inherit_mechanism=False,
        expected=f"{name}={str(asked).upper()}",
        actual=f"{name}={str(told).upper()}",
        summary=f"{maker} returned CKR_OK and made an object with {name}={str(told).upper()}, "
        f"although {str(asked).upper()} was asked for",
    )


def must_be_as_asked(told: Any, attribute: int, asked: bool, maker: str = "C_GenerateKey") -> None:
    """For a test that is about the attribute: ``told`` has to be the value asked for.

    A value that is no boolean is a failure here too.
    """
    fail_if_other(told, attribute, asked, maker)
    name = ATTR_NAMES.get(int(attribute), hex(int(attribute)))
    assert told is asked, f"{name} is no boolean: {told!r}"
