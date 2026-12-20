"""Public scalar-only metadata on three ordinary domain generation cases."""

import ctypes
import sys
from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization.admission import ERROR_PROPERTY
from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_bytes, mech_simple, template
from pkcs11_check.raw.recipes import pack_attrs
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from pkcs11_check.testcases.characterization_disposable.probe_domain_parameter_generation import (
    test_generated_domain_public_metadata as run_probe,
)

_CASES = {
    ck.CKM_DSA_PARAMETER_GEN: (ck.CKK_DSA, 1024, 0),
    ck.CKM_DH_PKCS_PARAMETER_GEN: (ck.CKK_DH, 2048, 0),
    ck.CKM_X9_42_DH_PARAMETER_GEN: (ck.CKK_X9_42_DH, 2048, 256),
}
_ID = (ck.CKA_CLASS, ck.CKA_KEY_TYPE)


class Module:
    def __init__(self, mechanism, mode):
        self.mechanism = mechanism
        self.mode = mode
        self.calls = []
        self.reads = 0

    def available_function_names(self):
        names = {"C_GetMechanismInfo", "C_GenerateKey", "C_DestroyObject", "C_GetAttributeValue"}
        if self.mode == "missing-readback":
            names.remove("C_GetAttributeValue")
        return names

    def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
        assert (slot, kind) == (7, self.mechanism)
        ptr._obj.ulMinKeySize, ptr._obj.ulMaxKeySize = 1024, 2048
        ptr._obj.flags = 0 if self.mode == "no-generate-flag" else ck.CKF_GENERATE
        return ck.CKR_OK

    def C_GenerateKey(self, sh, mechanism, ptr, n, handle):  # noqa: N802
        self.calls.append("generate")
        cfg = mechanism._obj
        assert sh == 3 and cfg.mechanism == self.mechanism
        assert not cfg.pParameter and not cfg.ulParameterLen
        _, prime, subprime = _CASES[self.mechanism]
        expected = {ck.CKA_TOKEN: 0, ck.CKA_PRIVATE: 0, ck.CKA_PRIME_BITS: prime}
        if subprime:
            expected[ck.CKA_SUBPRIME_BITS] = subprime
        assert {
            a.type: int.from_bytes(ctypes.string_at(a.pValue, a.ulValueLen), sys.byteorder)
            for a in ptr[:n]
        } == expected
        if self.mode == "generation-refusal":
            return ck.CKR_KEY_SIZE_RANGE
        handle._obj.value = 19
        return ck.CKR_OK

    def C_GetAttributeValue(self, sh, key, ptr, n):  # noqa: N802
        self.reads += 1
        attrs = tuple(a.type for a in ptr[:n])
        self.calls.append(attrs)
        assert sh == 3 and key == 19
        key_type, prime, subprime = _CASES[self.mechanism]
        widths = (ck.CKA_PRIME_BITS, ck.CKA_SUBPRIME_BITS) if subprime else (ck.CKA_PRIME_BITS,)
        assert attrs in (_ID, widths)
        if self.mode == "unavailable-metadata":
            return ck.CKR_ATTRIBUTE_TYPE_INVALID
        if self.mode == "device-error":
            return ck.CKR_DEVICE_ERROR
        if self.mode == "unwritten" and attrs == widths:
            return ck.CKR_OK
        values = {
            ck.CKA_CLASS: ck.CKO_SECRET_KEY
            if self.mode == "wrong-class"
            else ck.CKO_DOMAIN_PARAMETERS,
            ck.CKA_KEY_TYPE: key_type,
            ck.CKA_PRIME_BITS: prime - 64 if self.mode == "wrong-prime-width" else prime,
            ck.CKA_SUBPRIME_BITS: subprime,
        }
        for item in ptr[:n]:
            assert item.ulValueLen == ctypes.sizeof(ck.CK_ULONG)
            ck.CK_ULONG.from_address(item.pValue).value = values[item.type]
        return ck.CKR_OK

    def C_DestroyObject(self, sh, handle):  # noqa: N802
        self.calls.append("destroy")
        assert sh == 3 and handle == 19
        return ck.CKR_OK


def _case(mechanism, mode):
    mock = Module(mechanism, mode)
    return mock, SimpleNamespace(
        raw=SessionObjectGuard(mock, session=3, slot=7),
        sh=3,
        slot_id=7,
        has_mechanism=lambda _: True,
    )


def _run(mechanism, mode):
    mock, session = _case(mechanism, mode)
    objects = OwnedObjects(session)
    records = []
    try:
        try:
            run_probe(objects, lambda name, item: records.append((name, item)), mechanism)
        except CkrAssertionError as exc:
            assert mode == "device-error" and exc.rv == ck.CKR_DEVICE_ERROR
        except pytest.skip.Exception:
            assert mode == "no-generate-flag"
    finally:
        objects.close()
    assert all(valid_observation(item) for name, item in records if name == OBSERVATION_PROPERTY)
    return mock, records


@pytest.mark.parametrize("mechanism", tuple(_CASES))
def test_domain_generation_reports_public_metadata_separately_and_reads_no_values(mechanism):
    mock, records = _run(mechanism, "ok")
    primary, metadata = [item for name, item in records if name == OBSERVATION_PROPERTY]
    assert (primary["operation"], primary["mechanism"], primary["ckr"]) == (
        "C_GenerateKey",
        str(mechanism),
        ck.CKR_OK,
    )
    assert primary["oracle"]["comparison"] == "not_applicable"
    assert "check_method" not in primary["parameters"]
    assert metadata["operation"] == "C_GetAttributeValue" and metadata["mechanism"] is None
    assert metadata["parameters"]["input_form"] == f"C_GenerateKey.{mechanism}"
    assert metadata["parameters"]["check_method"] == "public_invariant"
    assert metadata["oracle"]["comparison"] == "match"
    assert mock.calls[:3] == ["generate", _ID, _ID] and mock.calls[-1] == "destroy"
    expected = (
        (ck.CKA_PRIME_BITS, ck.CKA_SUBPRIME_BITS) if _CASES[mechanism][-1] else (ck.CKA_PRIME_BITS,)
    )
    assert mock.calls[3:-1] == [expected, expected]


@pytest.mark.parametrize(
    ("mode", "comparison"),
    (
        ("wrong-class", "mismatch"),
        ("wrong-prime-width", "mismatch"),
        ("unwritten", "not_applicable"),
        ("unavailable-metadata", "not_applicable"),
        ("missing-readback", None),
        ("device-error", None),
        ("generation-refusal", None),
        ("no-generate-flag", None),
    ),
)
def test_domain_metadata_problem_cannot_erase_or_become_primary_generation(mode, comparison):
    mechanism = ck.CKM_X9_42_DH_PARAMETER_GEN
    mock, records = _run(mechanism, mode)
    items = [item for name, item in records if name == OBSERVATION_PROPERTY]
    if mode == "no-generate-flag":
        assert not mock.calls and not items
        return
    assert items[0]["operation"] == "C_GenerateKey"
    if mode == "generation-refusal":
        assert mock.calls == ["generate"] and items[0]["ckr"] == ck.CKR_KEY_SIZE_RANGE
        return
    assert items[0]["ckr"] == ck.CKR_OK and mock.calls[-1] == "destroy"
    if comparison is None:
        assert len(items) == 1
    else:
        assert items[1]["operation"] == "C_GetAttributeValue"
        assert items[1]["oracle"]["comparison"] == comparison
    if mode == "wrong-class":
        assert mock.calls == ["generate", _ID, _ID, "destroy"]
    if mode == "device-error":
        assert [item for name, item in records if name == ERROR_PROPERTY] == [
            {
                "operation": "C_GetAttributeValue",
                "stage": "C_GetAttributeValue",
                "mechanism_id": None,
                "ckr": int(ck.CKR_DEVICE_ERROR),
            }
        ]


@pytest.mark.parametrize("shape", ("unexpected-output-class", "width", "explicit-parameter"))
def test_domain_guard_admits_only_bounded_standard_generation(shape):
    mechanism = ck.CKM_X9_42_DH_PARAMETER_GEN
    mock, session = _case(mechanism, "ok")
    raw = session.raw
    attrs = {
        ck.CKA_TOKEN: False,
        ck.CKA_PRIVATE: False,
        ck.CKA_PRIME_BITS: 2048,
        ck.CKA_SUBPRIME_BITS: 256,
    }
    if shape == "unexpected-output-class":
        attrs[ck.CKA_CLASS] = ck.CKO_SECRET_KEY
    if shape == "width":
        attrs[ck.CKA_PRIME_BITS] = 4096
    packed = (
        mech_bytes(mechanism, b"\0") if shape == "explicit-parameter" else mech_simple(mechanism)
    )
    stored = template(*pack_attrs(attrs))
    with pytest.raises(AdmissionError):
        raw.C_GenerateKey(
            3, packed.byref(), stored.ptr, stored.count, ctypes.byref(ck.CK_OBJECT_HANDLE(0))
        )
    assert not mock.calls


def test_generated_domain_handle_cannot_be_used_as_an_ordinary_object_or_read_after_destroy():
    mechanism = ck.CKM_DSA_PARAMETER_GEN
    mock, session = _case(mechanism, "ok")
    raw = session.raw
    tpl = template(
        *pack_attrs({ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, ck.CKA_PRIME_BITS: 1024})
    )
    handle = ck.CK_OBJECT_HANDLE(0)
    assert (
        raw.C_GenerateKey(
            3, mech_simple(mechanism).byref(), tpl.ptr, tpl.count, ctypes.byref(handle)
        )
        == ck.CKR_OK
    )
    with pytest.raises(AdmissionError):
        raw.C_GetObjectSize(3, handle.value, ctypes.byref(ck.CK_ULONG(0)))
    with pytest.raises(AdmissionError):
        raw.C_GetAttributeValue(3, handle.value, None, 0)
    assert mock.calls == ["generate"]
    assert raw.C_DestroyObject(3, handle.value) == ck.CKR_OK
    with pytest.raises(AdmissionError):
        raw.read_generated_domain_metadata(handle.value)
    assert mock.calls == ["generate", "destroy"]
