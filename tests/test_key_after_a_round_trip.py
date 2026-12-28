"""The key from C_UnwrapKey is the key that C_WrapKey wrapped, and the text says so if not."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKM_AES_KEY_WRAP,
    CKR_KEY_SIZE_RANGE,
)
from pkcs11_check.testcases import test_key_sizes
from pkcs11_check.testcases._usable_sizes import SizedKey
from pkcs11_check.testcases.test_mech_wrap import _check_same_key, _perhaps_another_key
from tests._scripted_objects import ObjectStore, session, ulong
from tests.test_unnamed_refusals import outcome

_VALUE = bytes(range(16))
_ENTRY: Any = SimpleNamespace(mech_id=int(CKM_AES_KEY_WRAP), mech_name="AES_KEY_WRAP")


@pytest.mark.parametrize("readable", [True, False])
@pytest.mark.parametrize(
    "after",
    [_VALUE, _VALUE + b"\0", _VALUE[:15], bytes(16)],
    ids=["same", "longer", "shorter", "other"],
)
def test_another_key_is_named(after: bytes, readable: bool) -> None:
    module = ObjectStore()
    module.objects[7] = {
        int(CKA_VALUE): after,
        int(CKA_SENSITIVE): bytes([not readable]),
        int(CKA_EXTRACTABLE): b"\1",
    }
    found = after != _VALUE and readable
    ends = outcome(lambda: _check_same_key(session(module), _ENTRY, 7, _VALUE))
    assert ends == ("fail" if found else "pass")
    records = [r for r in classification.get_records() if r.outcome != "pass"]
    assert [(r.reason, r.operation, r.mechanism) for r in records] == (
        [("wrong_result", "C_UnwrapKey", "CKM_AES_KEY_WRAP")] if found else []
    )


def test_a_refused_key_puts_the_unwrapping_in_doubt() -> None:
    """The size of an unwrapped key is not known here, so the request may not be the same."""
    with pytest.raises(CkrAssertionError) as caught, _perhaps_another_key():
        raise CkrAssertionError("refused", int(CKR_KEY_SIZE_RANGE), "C_DecryptInit")
    assert "C_UnwrapKey may have made another one" in caught.value.did_before


@pytest.mark.parametrize(
    ("length", "ends"), [(32, "pass"), (0, "fail"), (256, "fail"), (None, "xfail")]
)
def test_the_length_of_an_unwrapped_key(
    monkeypatch: pytest.MonkeyPatch, length: int | None, ends: str
) -> None:
    module = ObjectStore()
    module.objects[7] = {} if length is None else {int(CKA_VALUE_LEN): ulong(length)}
    monkeypatch.setattr(
        test_key_sizes, "unwrapped_aes_key", lambda _rs, _attrs: SizedKey(7, "AES key", 256)
    )
    test = test_key_sizes.TestUnwrappedKeySize().test_unwrapped_key_tells_its_length
    result = outcome(lambda: test(session(module)))
    records = classification.get_records()
    assert not module.objects
    if length is None:
        assert result in {"pass", "xfail"} and records
        return
    assert result == ends
    assert [(r.reason, r.kind, r.operation) for r in records] == (
        [("wrong_result", "metadata", "C_UnwrapKey")] if ends == "fail" else []
    )
