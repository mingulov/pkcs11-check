from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.security import test_kdf_output_cap as subject
from pkcs11_check.testcases.security.test_kdf_output_cap import hkdf_max_output
from tests._scripted_objects import ObjectStore, parse, session, ulong


def test_hkdf_cap_sha256() -> None:
    assert hkdf_max_output(32) == 8160


def test_hkdf_cap_sha1() -> None:
    assert hkdf_max_output(20) == 5100


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


class _Hkdf(ObjectStore):
    """Looks at the base key first, as the standard asks for, and then at the length."""

    def C_DeriveKey(  # noqa: N802
        self, _sh: int, mechanism: Any, base: int, template: Any, count: int, out: Any
    ) -> int:
        asked = parse(template, count)
        size = {ck.CKM_SHA256: 32, ck.CKM_SHA512: 64}[
            ck.CK_HKDF_PARAMS.from_address(mechanism._obj.pParameter).prfHashMechanism
        ]
        if self.objects[base].get(int(ck.CKA_DERIVE)) != b"\1":
            return int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED)
        if len(self.objects[base][int(ck.CKA_VALUE)]) != size:
            return int(ck.CKR_KEY_SIZE_RANGE)
        length = asked[int(ck.CKA_VALUE_LEN)]
        assert length == ulong(255 * size + 1)
        if self.fault != "no cap":
            return int(ck.CKR_KEY_SIZE_RANGE if self.fault != "other code" else ck.CKR_HOST_MEMORY)
        return self.add(asked, out, "C_DeriveKey")


def _run(fault: str, hash_mech: int, name: str, size: int) -> None:
    module = _Hkdf(fault)
    try:
        subject.TestHKDFOutputCap().test_hkdf_over_cap_rejected(
            session(module), hash_mech, "HKDF_DERIVE", name, size
        )
    finally:
        assert not module.objects


_HASHES = [(ck.CKM_SHA256, "sha256", 32), (ck.CKM_SHA512, "sha512", 64)]


@pytest.mark.parametrize("which", _HASHES, ids=lambda which: which[1])
def test_a_module_with_the_cap_passes(which: tuple[int, str, int]) -> None:
    _run("", *which)
    assert not classification.get_records()


def test_no_cap_is_a_failure_and_another_code_a_deviation() -> None:
    with pytest.raises(pytest.fail.Exception, match="accepted output length"):
        _run("no cap", *_HASHES[0])
    with pytest.raises(pytest.xfail.Exception):
        _run("other code", *_HASHES[0])
