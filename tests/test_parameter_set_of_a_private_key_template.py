"""A key pair is generated with CKA_PARAMETER_SET in the public template only.

PKCS#11 v3.2, tables of the ML-DSA and ML-KEM private keys, footnote 4: "MUST not be specified
when object is generated".
A module that refuses it there is right, and must not be reported as unable to generate a key.
"""

from __future__ import annotations

import ctypes
from typing import Any

import pytest

from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_PARAMETER_SET,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases.acvp import test_acvp_mldsa as acvp
from pkcs11_check.testcases.ckr import test_ckr_keygen as ckr

_CASES = [(where, length) for where in ("public", "private") for length in (1, 9)]


def _parameter_set_lengths(template: Any, count: int) -> list[int]:
    return [
        int(template[i].ulValueLen) for i in range(count) if template[i].type == CKA_PARAMETER_SET
    ]


class _Module:
    """Refuses the attribute in a private template, and a wrong length in a public one."""

    def C_GenerateKeyPair(  # noqa: N802
        self, _sh: int, _mech: Any, pub: Any, pub_n: int, priv: Any, priv_n: int, *_handles: Any
    ) -> int:
        if _parameter_set_lengths(priv, priv_n):
            return int(CKR_ATTRIBUTE_READ_ONLY)
        if _parameter_set_lengths(pub, pub_n) != [ctypes.sizeof(CK_ULONG)]:
            return int(CKR_ATTRIBUTE_VALUE_INVALID)
        return int(CKR_OK)

    def C_DestroyObject(self, *_args: Any) -> int:  # noqa: N802
        return int(CKR_OK)


class _Session:
    raw = _Module()
    sh = 1

    def has_mechanism(self, _name: str) -> bool:
        return True


@pytest.mark.parametrize(("where", "length"), _CASES)
@pytest.mark.parametrize("algorithm", ["ml_kem", "ml_dsa"])
def test_a_wrong_length_is_judged_on_such_a_module(algorithm: str, where: str, length: int) -> None:
    test = getattr(
        ckr.TestGenerateKeyPairErrors(), f"test_{algorithm}_parameter_set_ulong_malformed_length"
    )
    test(_Session(), where, length, "wrong length")


def test_the_acvp_key_generation_names_it_in_the_public_template_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class AskedError(Exception):
        pass

    def generate(*_args: Any, priv_base: list[Any] | None = None, **_kwargs: Any) -> None:
        raise AskedError(
            [attr for attr in priv_base or [] if attr.attribute.type == CKA_PARAMETER_SET]
        )

    if not acvp._KEYGEN_VECTORS:
        pytest.skip("no ACVP data")
    monkeypatch.setattr(acvp, "gen_keypair", generate)
    monkeypatch.setattr(acvp, "skip_duplicate_pkcs11_input", lambda *_a, **_k: None)
    with pytest.raises(AskedError) as asked:
        acvp.TestMlDsaKeyGen().test_mldsa_keygen(_Session(), *acvp._KEYGEN_VECTORS[0])
    assert asked.value.args == ([],)
