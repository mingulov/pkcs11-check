"""Values of a mechanism parameter that a token need not take.

PKCS#11 v3.2, section 5.1.6, CKR_MECHANISM_PARAM_INVALID: "Which parameter values are supported by a
given mechanism can vary from token to token." No flag announces them. So a test with such a value
is a skip that names it if the token refuses the parameter. A value that the token announces by
another mechanism, or that each token with the mechanism takes, is not such a choice.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from pkcs11_check.raw import types_std
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKG_MGF1_SHA1,
    CKG_MGF1_SHA256,
    CKM_SHA256,
    CKM_SHA_1,
    CKP_PKCS5_PBKD2_HMAC_SHA256,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases._mechanism_requirements import FLAG_OF_FUNCTION
from pkcs11_check.testcases.conftest import skip_refused

#: The bytes of each hash that has an RSA-PSS mechanism of its own.
_HASHES = {
    **{"SHA1": 20, "SHA224": 28, "SHA256": 32, "SHA384": 48, "SHA512": 64},
    **{"SHA3_224": 28, "SHA3_256": 32, "SHA3_384": 48, "SHA3_512": 64},
}


def _constant(name: str) -> int:
    return int(getattr(types_std, name))


_MASKS = {_constant(f"CKG_MGF1_{name}"): f"MGF1-{name}" for name in _HASHES}
#: The hash and the mask function of each RSA-PSS mechanism that hashes, with its name.
_PSS_OF = {
    (
        CKM_SHA_1 if name == "SHA1" else _constant(f"CKM_{name}"),
        _constant(f"CKG_MGF1_{name}"),
    ): f"{name}_RSA_PKCS_PSS"
    for name in _HASHES
}
#: The default of OAEP, and the usual one of today. One of the two has to work.
_USUAL_OAEP = {(int(CKM_SHA_1), int(CKG_MGF1_SHA1)), (int(CKM_SHA256), int(CKG_MGF1_SHA256))}

#: SP 800-132, section 5.2, names 10,000,000 iterations for "especially critical keys".
_MOST_ITERATIONS = 10_000_000


def skip_if_it_stays(refused: BaseException, attribute: str) -> None:
    """A skip if ``refused`` says that ``attribute`` of this object cannot be changed.

    "If a Cryptoki attribute is described as being modifiable, that really means only that it is
    modifiable insofar as the Cryptoki specification is concerned. A particular token might not
    actually support modification of some such attributes" (v3.2, section 4.1.2).
    CKR_ATTRIBUTE_READ_ONLY is the code for that (4.1.1).
    """
    if isinstance(refused, CkrAssertionError) and refused.rv == CKR_ATTRIBUTE_READ_ONLY:
        pytest.skip(f"The module does not let {attribute} be changed, as section 4.1.2 allows")


@contextmanager
def optional_choice(choice: str | None, *, is_mechanism: bool = False) -> Iterator[None]:
    """A skip if the request inside is refused because of a value that a token need not take.

    ``choice`` names this value, or is None if the token has to take it. CKR_ARGUMENTS_BAD says
    the same with fewer words: "the arguments supplied to the Cryptoki function were in some way
    not appropriate" (5.1.6). That counts for a call that gets the parameter.

    ``is_mechanism``: the value is a mechanism itself, such as a hash. CKR_MECHANISM_INVALID fits
    too then, "if an unknown mechanism was specified", although the outer mechanism worked before.
    """
    try:
        yield
    except CkrAssertionError as exc:
        about_it = exc.rv == CKR_MECHANISM_PARAM_INVALID or (
            exc.rv == CKR_ARGUMENTS_BAD and (exc.called or exc.operation) in FLAG_OF_FUNCTION
        )
        refused = about_it and not exc.accepted_before
        if is_mechanism and exc.rv == CKR_MECHANISM_INVALID:
            refused = not exc.contradicts
        if choice is not None and refused:
            pytest.skip(f"the token does not take {choice}: {ckr_name(exc.rv)}")
        raise


def pss_choice(rs: Any, mechanism: int, hash_mech: int, mgf: int, salt_len: int) -> str | None:
    """The values of CK_RSA_PKCS_PSS_PARAMS as a choice for `optional_choice`.

    The token announces a hash with its own mask function by the mechanism for both, such as
    CKM_SHA256_RSA_PKCS_PSS. If it lists none, CKM_RSA_PKCS_PSS has to work with SHA-256. Of the
    salt, the "typical values are the length of the message hash and zero" (6.1.9).
    """
    announced = [pair for pair, name in _PSS_OF.items() if rs.has_mechanism(name)]
    name = _PSS_OF.get((hash_mech, mgf))
    usual = announced or [(int(CKM_SHA256), int(CKG_MGF1_SHA256))]
    if (hash_mech, mgf) in usual and name and salt_len in (0, _HASHES[name.split("_RSA")[0]]):
        return None
    return (
        f"{_MASKS.get(mgf, hex(mgf))} and a salt of {salt_len} bytes with {ckm_name(hash_mech)} "
        f"for {ckm_name(mechanism)}"
    )


def oaep_choice(hash_mech: int, mgf: int) -> str | None:
    """The hash and the mask function of CK_RSA_PKCS_OAEP_PARAMS as such a choice."""
    if (hash_mech, mgf) in _USUAL_OAEP:
        return None
    return f"{ckm_name(hash_mech)} with {_MASKS.get(mgf, hex(mgf))} for CKM_RSA_PKCS_OAEP"


def pbkdf2_choice(prf: int, iterations: int = 1) -> str | None:
    """The function and the iterations of CKM_PKCS5_PBKD2: HMAC with SHA-256 has to work."""
    if prf == CKP_PKCS5_PBKD2_HMAC_SHA256 and iterations <= _MOST_ITERATIONS:
        return None
    return f"{prf} with {iterations} iterations for CKM_PKCS5_PBKD2"


@contextmanager
def three_primes_may_be_refused(has_three: bool, label: str) -> Iterator[None]:
    """Skip if C_UnwrapKey refuses an RSA key with a third prime.

    The object has no attribute for it, and PKCS#11 v3.2, 6.7, wraps what the object has.
    """
    try:
        yield
    except CkrAssertionError as exc:
        if not has_three:
            raise
        reason = f"the token does not take an RSA key with three primes ({ckr_name(exc.rv)})"
        skip_refused(exc.rv, reason, label=f"{label}: three primes", operation="C_UnwrapKey")
