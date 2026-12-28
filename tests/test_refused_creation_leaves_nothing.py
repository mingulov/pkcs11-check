"""A refused C_CreateObject or C_CopyObject that made its object all the same is a failure."""

from __future__ import annotations

from collections.abc import Callable
from ctypes import c_ubyte, sizeof, string_at
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import known_state
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_attribute_fuzz as attribute_fuzz
from pkcs11_check.testcases.ckr import test_ckr_object as ckr_object
from pkcs11_check.testcases.ckr import test_ckr_spec_compliance as spec
from pkcs11_check.testcases.security import test_scalar_attr_length_extended as lengths
from tests._scripted_objects import ObjectStore
from tests.test_general_error_for_a_bad_request import _session
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True
WORD = sizeof(ck.CK_ULONG)
SPARE = {
    int(ck.CKA_CLASS): int(ck.CKO_DATA).to_bytes(WORD, "little"),
    int(ck.CKA_VALUE): b"spare",
    int(ck.CKA_TOKEN): b"\0",
}
#: The attributes that have a size of their own.
SIZES = {int(kind): WORD for kind in (ck.CKA_CLASS, ck.CKA_KEY_TYPE, ck.CKA_VALUE_LEN)}
SIZES |= {
    int(kind): 1
    for kind in (ck.CKA_TOKEN, ck.CKA_ENCRYPT, ck.CKA_SENSITIVE, ck.CKA_EXTRACTABLE, ck.CKA_WRAP)
}


class Module(ObjectStore):
    """It refuses each bad template; with ``leaves`` the object is there all the same."""

    def __init__(self, leaves: bool, code: int) -> None:
        super().__init__()
        self.leaves, self.code = leaves, code

    def _is_bad(self, template: Any, count: int, copy: bool) -> bool:
        entries = [(int(each.type), int(each.ulValueLen)) for each in template[:count]]
        kinds = {kind for kind, _ in entries}
        if any(SIZES.get(kind, size) != size or size > 1 << 24 for kind, size in entries):
            return True
        if any(size and not each.pValue for (_, size), each in zip(entries, template[:count])):
            return True
        if copy:
            return False
        given = {int(each.type): each for each in template[:count]}
        kind = given.get(int(ck.CKA_CLASS))
        number = kind and int.from_bytes(string_at(kind.pValue, WORD), "little")
        if number == ck.CKO_DATA:
            return int(ck.CKA_KEY_TYPE) in kinds
        if number == ck.CKO_SECRET_KEY:
            size = dict(entries).get(int(ck.CKA_VALUE), 0)
            return int(ck.CKA_KEY_TYPE) not in kinds or size not in (16, 24, 32)
        return True

    def _leave(self, template: Any, count: int) -> int:
        if self.leaves:
            label = next(e for e in template[:count] if e.type == ck.CKA_LABEL)
            text = string_at(label.pValue, label.ulValueLen)
            self.objects[max(self.objects, default=8) + 1] = {**SPARE, int(ck.CKA_LABEL): text}
        return self.code

    def C_CreateObject(self, session: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        if self._is_bad(template, count, copy=False):
            return self._leave(template, count)
        return super().C_CreateObject(session, template, count, out)

    def C_CopyObject(self, session: int, key: int, template: Any, count: int, out: Any) -> int:  # noqa: N802
        if self._is_bad(template, count, copy=True):
            return self._leave(template, count)
        return super().C_CopyObject(session, key, template, count, out)


CREATE = ckr_object.TestCreateObjectErrors()
COPY = ckr_object.TestCopyObjectErrors()
SPEC = spec.TestCKRTemplateCompliance()
FUZZ = attribute_fuzz.TestMalformedAttributes()
PERMISSION = lengths.TestOperationPermissionBoolOverlong()
SENSITIVITY = lengths.TestSensitivityBoolOverlong()
WILD = lengths.TestWildOversizedAttrInCreate()
TESTS: list[Callable[[Any], None]] = [
    CREATE.test_missing_class,
    CREATE.test_missing_key_type,
    CREATE.test_invalid_class_value,
    CREATE.test_conflicting_class_keytype,
    CREATE.test_token_bool_overlong_length,
    lambda rs: CREATE.test_class_ulong_malformed_length(rs, 1, "underlong"),
    lambda rs: CREATE.test_key_type_ulong_malformed_length(rs, 9, "overlong"),
    CREATE.test_allowed_mechanisms_null_pointer_nonzero_length,
    CREATE.test_rsa_public_key_import_missing_modulus,
    CREATE.test_rsa_public_key_import_missing_exponent,
    COPY.test_copy_token_bool_overlong_length,
    SPEC.test_missing_class_returns_template_incomplete,
    SPEC.test_invalid_class_returns_attribute_value_invalid,
    FUZZ.test_invalid_class_value,
    FUZZ.test_empty_value_on_aes_key,
    FUZZ.test_wrong_size_aes_value,
    FUZZ.test_missing_class_attribute,
    FUZZ.test_conflicting_class_and_keytype,
    lambda rs: PERMISSION.test_op_permission_bool_overlong_in_create(rs, int(ck.CKA_ENCRYPT)),
    lambda rs: SENSITIVITY.test_sensitivity_bool_overlong_in_create(rs, int(ck.CKA_SENSITIVE)),
    WILD.test_wild_oversized_bool_attr,
    WILD.test_wild_oversized_ulong_attr,
]


@pytest.mark.parametrize("test", TESTS)
@pytest.mark.parametrize("code", [ck.CKR_TEMPLATE_INCONSISTENT, ck.CKR_FUNCTION_FAILED])
def test_the_object_that_is_left_is_the_finding(
    test: Callable[[Any], None], code: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    # This module looks only at the length, and not every system has 4 GiB for the value.
    monkeypatch.setattr(lengths, "free_memory", lambda: None)
    memory = SimpleNamespace(ptr=(c_ubyte * 4096)())
    monkeypatch.setattr(lengths, "demand_zero_region", lambda _length: memory)
    known_state.forget_everything()
    clean, leaving = Module(False, int(code)), Module(True, int(code))
    assert outcome(lambda: test(_session(clean))) != "fail"  # type: ignore[arg-type]
    assert outcome(lambda: test(_session(leaving))) == "fail"  # type: ignore[arg-type]
    assert any("all the same" in r.summary for r in C.get_records())
    assert not leaving.objects, "what is left has to be removed"
