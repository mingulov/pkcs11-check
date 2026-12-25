# ruff: noqa: N802 - the functions of a module
"""Handles that do not count, and keys after a failure: modules with a fault and right ones."""

from __future__ import annotations

import ctypes
import hashlib
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.compliance import get_notes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import _left_keys as left_keys
from pkcs11_check.testcases import test_ssl3 as ssl3
from pkcs11_check.testcases import test_unused_handle_fields as unused
from tests._scripted_objects import ObjectStore, parse, through_the_call_layer, ulong
from tests.test_unnamed_refusals import UNDEFINED, VENDOR, outcome
from tests.test_vendor_code_sites import gives

NO_SKIP_OR_XFAIL = True

INVALID = int(ck.CKR_KEY_HANDLE_INVALID)
INCONSISTENT = int(ck.CKR_TEMPLATE_INCONSISTENT)
_PARAMS = {
    int(ck.CKM_HKDF_DERIVE): ck.CK_HKDF_PARAMS,
    int(ck.CKM_IKE1_PRF_DERIVE): ck.CK_IKE1_PRF_DERIVE_PARAMS,
    int(ck.CKM_IKE1_EXTENDED_DERIVE): ck.CK_IKE1_EXTENDED_DERIVE_PARAMS,
    int(ck.CKM_IKE2_PRF_PLUS_DERIVE): ck.CK_IKE2_PRF_PLUS_DERIVE_PARAMS,
    int(ck.CKM_TLS12_KEY_AND_MAC_DERIVE): ck.CK_TLS12_KEY_MAT_PARAMS,
    int(ck.CKM_SSL3_KEY_AND_MAC_DERIVE): ck.CK_SSL3_KEY_MAT_PARAMS,
    int(ck.CKM_TLS_KEY_AND_MAC_DERIVE): ck.CK_SSL3_KEY_MAT_PARAMS,
}
#: Faults with a field that does not count: it is looked up, or it is mixed into the key.
LOOKS_UP, MIXES_IN = "looks up", "mixes in"
#: Faults of a refused derivation: the keys made until then stay, with or without their handles.
LEAVES, LEAVES_SILENTLY, LEAVES_NUMBER = "leaves", "leaves silently", "leaves number"


class Module(ObjectStore):
    def __init__(self, fault: str = "", code: int = INVALID, searches: bool = True) -> None:
        super().__init__(fault)
        self.code = code
        if not searches:
            self.C_FindObjectsInit = gives(int(ck.CKR_FUNCTION_FAILED))  # type: ignore[method-assign]

    def C_GetAttributeValue(self, session: int, handle: int, template: Any, count: int) -> int:
        if handle not in self.objects:
            return int(ck.CKR_OBJECT_HANDLE_INVALID)
        return super().C_GetAttributeValue(session, handle, template, count)

    def C_DeriveKey(self, _s: int, mechanism: Any, base: int, template: Any, *rest: Any) -> int:
        count, out = rest
        asked = parse(template, count)
        kind = int(mechanism._obj.mechanism)
        given = ctypes.cast(mechanism._obj.pParameter, ctypes.POINTER(_PARAMS.get(kind) or WTLS))
        if out is None:
            return self._key_material(given.contents, base, asked)
        field = next(c.field for c in unused.UNUSED_FIELDS.values() if int(c.mechanism) == kind)
        number = int(getattr(given.contents, field))
        if number and self.fault == LOOKS_UP and number not in self.objects:
            return self.code
        mixed = b"%d" % number if self.fault == MIXES_IN else b""
        value = hashlib.sha256(self.objects[base][int(ck.CKA_VALUE)] + mixed).digest()
        return self.add(asked | {int(ck.CKA_VALUE): value}, out, "C_DeriveKey")

    def _key_material(self, params: Any, base: int, asked: dict[int, bytes]) -> int:
        kind = WTLS_OUT if isinstance(params, WTLS) else ck.CK_SSL3_KEY_MAT_OUT
        output = ctypes.cast(params.pReturnedKeyMaterial, ctypes.POINTER(kind)).contents
        names = list(left_keys.handle_fields(output))
        given = left_keys.handle_fields(output)
        if self.fault == LOOKS_UP and any(given.values()):
            return self.code
        fits = params.ulKeySizeInBits == 128 and asked[int(ck.CKA_SENSITIVE)] == b"\0"
        if not fits and self.fault == LEAVES_NUMBER:
            setattr(output, names[0], 12345)
        if not fits and self.fault not in (LEAVES, LEAVES_SILENTLY):
            return INCONSISTENT
        for name in names if fits else names[:1]:
            handle = ctypes.pointer(ctypes.c_ulong())
            mixed = b"%d" % given[name] if self.fault == MIXES_IN else b""
            value = {int(ck.CKA_VALUE): hashlib.sha256(name.encode() + mixed).digest()}
            self.add(asked | value, SimpleNamespace(_obj=handle.contents), "C_DeriveKey")
            if fits or self.fault == LEAVES:
                setattr(output, name, handle.contents.value)
        return 0 if fits else INCONSISTENT


WTLS, WTLS_OUT = ck.CK_WTLS_KEY_MAT_PARAMS, ck.CK_WTLS_KEY_MAT_OUT


def _run(module: Module, test: Callable[..., None], *args: Any) -> str:
    rs = SimpleNamespace(
        raw=through_the_call_layer(module),
        sh=1,
        slot_id=0,
        has_mechanism=gives(True),
        has_mechanism_flag=gives(True),
    )
    return outcome(lambda: test(rs, *args))


@pytest.fixture(autouse=True)
def _every_mechanism(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(unused, "skip_unless_mechanism_flag", gives(None))


_FIELDS = unused.TestUnusedHandleFields()
_AFTER = unused.TestKeysAfterAFailedDerivation()
CASES = [(_FIELDS.test_input_handle, name) for name in unused.UNUSED_FIELDS]
CASES += [(_FIELDS.test_output_handles, mechanism) for mechanism in unused.KEY_MATERIAL]  # type: ignore[misc]


@pytest.mark.parametrize(("test", "case"), CASES)
@pytest.mark.parametrize(
    ("fault", "code", "wanted"),
    [
        ("", 0, "pass"),
        (LOOKS_UP, INVALID, "xfail"),
        # A code without a reason, for what it did a moment ago. The call layer knows that of
        # a request with one key only.
        (LOOKS_UP, VENDOR, "fail"),
        (LOOKS_UP, UNDEFINED, "fail"),
        (MIXES_IN, 0, "fail"),
    ],
)
def test_a_field_that_does_not_count(
    test: Any, case: Any, fault: str, code: int, wanted: str
) -> None:
    module = Module(fault, code)
    if code == VENDOR and test == _FIELDS.test_output_handles:
        wanted = "xfail"
    assert _run(module, test, case) == wanted
    assert not module.objects


def test_a_value_that_the_module_keeps_proves_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(unused, "told_attribute", gives(None))
    before = len(get_notes())
    assert _run(Module(MIXES_IN), _FIELDS.test_input_handle, "hkdf-salt-key") == "pass"
    (told,) = get_notes()[before:]
    assert "does not show the values of the derived keys" in str(told)


@pytest.mark.parametrize("mechanism", unused.KEY_MATERIAL)
@pytest.mark.parametrize("searches", [True, False])
@pytest.mark.parametrize(
    ("fault", "wanted", "words"),
    [
        ("", "pass", ""),
        (LEAVES, "fail", "in the output names a key"),
        (LEAVES_SILENTLY, "fail", "1 more session objects exist than before"),
        # A number that is no object is not nice, and no key either.
        (LEAVES_NUMBER, "pass", ""),
    ],
)
def test_keys_after_a_failure(
    mechanism: int, searches: bool, fault: str, wanted: str, words: str
) -> None:
    if fault == LEAVES_SILENTLY and not searches:
        wanted = "pass"  # nobody can see them
    module = Module(fault, searches=searches)
    assert _run(module, _AFTER.test_key_size_that_does_not_fit, mechanism) == wanted
    if wanted == "fail":
        assert words in str(C.get_records()[-1].summary)


@pytest.mark.parametrize(("fault", "wanted"), [("", "pass"), (LEAVES, "fail")])
def test_the_older_tests_look_as_well(fault: str, wanted: str) -> None:
    test = ssl3.TestSSL3KeyAndMacDerive().test_rejects_template_protection_conflict
    assert _run(Module(fault), test) == wanted


def test_a_session_object_of_its_own_type() -> None:
    """The search asks for session objects, so a key in the token does not count."""
    module = Module()
    module.objects[7] = {int(ck.CKA_TOKEN): b"\1", int(ck.CKA_CLASS): ulong(4)}
    rs = SimpleNamespace(raw=through_the_call_layer(module), sh=1)
    assert left_keys._count_session_objects(rs) == 0
