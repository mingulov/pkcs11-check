"""The form of an EC point, compressed or not, that a token says it has.

PKCS#11 v3.2, section 6.3: CKF_EC_UNCOMPRESS and CKF_EC_COMPRESS name the forms, a token sets one
of them or both for each EC mechanism, and a key of another form is refused with
CKR_TEMPLATE_INCONSISTENT.
"""

from __future__ import annotations

from typing import Any

from pkcs11_check.raw.types_std import CKF_EC_COMPRESS, CKF_EC_UNCOMPRESS


def says_no_compressed_points(rs: Any, mechanism: Any) -> bool:
    """Whether only the other form is announced. Without both flags the token says nothing."""
    return bool(
        rs.has_mechanism_flag(mechanism, int(CKF_EC_UNCOMPRESS))
        and not rs.has_mechanism_flag(mechanism, int(CKF_EC_COMPRESS))
    )
