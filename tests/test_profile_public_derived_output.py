"""Inert ABI and native-replay controls for ordinary public-only derivation."""

import ctypes
import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pkcs11_check.core.characterization.admission import ERROR_PROPERTY
from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_hkdf, mech_simple, template
from pkcs11_check.raw.recipes import create_object, pack_attrs
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.report.profile import main
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from tests.test_characterization_native_profile import capture, phase, session

_IKM = bytes(range(32))
_SALT = bytes(range(13))
_INFO = bytes(range(0xF0, 0xFA))
_ANSWER = bytes.fromhex(
    "194109eabd17e0cb6c156d2bcbb8e54f9aa71ab5cdcf4a730b827c03ee4090f4f15a82b81a3b5856e57c"
)
_HKDF = ck.CKM_HKDF_DATA
_HKDF_TEMPLATE = {ck.CKA_CLASS: ck.CKO_DATA, ck.CKA_PRIVATE: False, ck.CKA_TOKEN: False}
_ID = (ck.CKA_CLASS, ck.CKA_TOKEN, ck.CKA_PRIVATE)
_NODE = (
    "src/pkcs11_check/testcases/characterization_disposable/"
    "probe_public_derived_output.py::test_hkdf_data_public_input_known_answer"
)


def _template_fields(ptr, n):
    return {entry.type: ctypes.string_at(entry.pValue, entry.ulValueLen) for entry in ptr[:n]}


def _packed_fields(attrs):
    packed = template(*pack_attrs(attrs))
    return _template_fields(packed.ptr, packed.count)


class HkdfDouble:
    def __init__(self, mode):
        self.mode = mode
        self.calls = []

    def available_function_names(self):
        names = {
            "C_GetMechanismInfo",
            "C_CreateObject",
            "C_DeriveKey",
            "C_DestroyObject",
            "C_GetAttributeValue",
        }
        if self.mode == "missing-readback":
            names.remove("C_GetAttributeValue")
        return names

    def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
        assert (slot, kind) == (7, _HKDF)
        ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 32
        ptr._obj.flags = ck.CKF_DERIVE
        return ck.CKR_OK

    def C_CreateObject(self, sh, attrs, n, handle):  # noqa: N802
        self.calls.append("create")
        assert sh == 3 and _template_fields(attrs, n) == _packed_fields(
            {**_HKDF_TEMPLATE, ck.CKA_VALUE: _IKM}
        )
        handle._obj.value = 11
        return ck.CKR_OK

    def C_DeriveKey(self, sh, mech, key, attrs, n, handle):  # noqa: N802
        self.calls.append("derive")
        assert (sh, key, mech._obj.mechanism) == (3, 11, _HKDF)
        assert _template_fields(attrs, n) == _packed_fields(
            {**_HKDF_TEMPLATE, ck.CKA_VALUE_LEN: len(_ANSWER)}
        )
        assert mech._obj.ulParameterLen == ctypes.sizeof(ck.CK_HKDF_PARAMS)
        p = ck.CK_HKDF_PARAMS.from_address(mech._obj.pParameter)
        assert (p.bExtract, p.bExpand, p.prfHashMechanism, p.ulSaltType, p.hSaltKey) == (
            1,
            1,
            ck.CKM_SHA256,
            ck.CKF_HKDF_SALT_DATA,
            0,
        )
        assert ctypes.string_at(p.pSalt, p.ulSaltLen) == _SALT
        assert ctypes.string_at(p.pInfo, p.ulInfoLen) == _INFO
        if self.mode == "refused-derive":
            return ck.CKR_MECHANISM_PARAM_INVALID
        handle._obj.value = 19
        return ck.CKR_OK

    def C_GetAttributeValue(self, sh, key, attrs, n):  # noqa: N802
        kinds = tuple(a.type for a in attrs[:n])
        self.calls.append(kinds)
        assert (sh, key) == (3, 19)  # No input readback, not even class/type.
        if kinds == _ID:
            if self.mode == "refused-id":
                return ck.CKR_ATTRIBUTE_TYPE_INVALID
            if self.mode == "device-error":
                return ck.CKR_DEVICE_ERROR
            wrong_class = self.mode == "non-data"
            for item in attrs[:n]:
                if item.type == ck.CKA_CLASS:
                    field = ck.CK_ULONG
                    value = ck.CKO_SECRET_KEY if wrong_class else ck.CKO_DATA
                else:
                    field = ck.CK_BBOOL
                    value = int(
                        (item.type == ck.CKA_TOKEN and self.mode == "token-flag")
                        or (item.type == ck.CKA_PRIVATE and self.mode == "private-flag")
                    )
                assert item.ulValueLen == ctypes.sizeof(field)
                if self.mode != "unwritten-id":
                    field.from_address(item.pValue).value = value
        else:
            assert kinds == (ck.CKA_VALUE,) and attrs[0].ulValueLen == len(_ANSWER)
            if self.mode == "refused-value":
                return ck.CKR_ATTRIBUTE_TYPE_INVALID
            answer = bytes([_ANSWER[0] ^ 1]) + _ANSWER[1:] if self.mode == "different" else _ANSWER
            if self.mode == "partial-value":
                answer = answer[:-1]
            ctypes.memmove(attrs[0].pValue, answer, len(answer))
        return ck.CKR_OK

    def C_DestroyObject(self, sh, handle):  # noqa: N802
        self.calls.append(("destroy", handle))
        assert sh == 3 and handle in (11, 19)
        return ck.CKR_OK


def _setup(mode):
    native = HkdfDouble(mode)
    raw = SessionObjectGuard(native, session=3, slot=7)
    return native, OwnedObjects(
        SimpleNamespace(raw=raw, sh=3, slot_id=7, has_mechanism=lambda _: True)
    )


def _exercise(mode):
    from pkcs11_check.testcases.characterization_disposable.probe_public_derived_output import (
        test_hkdf_data_public_input_known_answer,
    )

    native, objects = _setup(mode)
    props = []
    try:
        try:
            test_hkdf_data_public_input_known_answer(
                objects, lambda name, item: props.append((name, item))
            )
        except CkrAssertionError as exc:
            assert mode == "device-error" and exc.rv == ck.CKR_DEVICE_ERROR
    finally:
        objects.close()
    assert all(valid_observation(item) for name, item in props if name == OBSERVATION_PROPERTY)
    return native, props


@pytest.mark.parametrize(
    ("mode", "comparison"),
    (
        ("ok", "match"),
        ("different", "mismatch"),
        ("partial-value", "not_applicable"),
        ("refused-value", "not_applicable"),
    ),
)
def test_only_hkdf_data_output_is_proven_and_read_once(mode, comparison):
    native, props = _exercise(mode)
    primary, identity, answer = [item for name, item in props if name == OBSERVATION_PROPERTY]
    assert (primary["operation"], primary["mechanism"], primary["ckr"]) == (
        "C_DeriveKey",
        str(_HKDF),
        ck.CKR_OK,
    )
    assert primary["oracle"]["comparison"] == "not_applicable"
    assert identity["oracle"]["comparison"] == "match"
    assert identity["parameters"]["check_method"] == "public_invariant"
    assert answer["parameters"]["check_method"] == "known_answer"
    assert answer["oracle"]["comparison"] == comparison
    assert {identity["operation"], answer["operation"]} == {"C_GetAttributeValue"}
    assert identity["mechanism"] is None and answer["mechanism"] is None
    assert native.calls == [
        "create",
        "derive",
        _ID,
        _ID,
        (ck.CKA_VALUE,),
        ("destroy", 19),
        ("destroy", 11),
    ]
    assert _ANSWER.hex() not in json.dumps(props)


@pytest.mark.parametrize(
    "mode",
    (
        "non-data",
        "token-flag",
        "private-flag",
        "unwritten-id",
        "refused-id",
        "missing-readback",
        "device-error",
        "refused-derive",
    ),
)
def test_hkdf_never_reads_value_without_proven_fresh_public_output(mode):
    native, props = _exercise(mode)
    rows = [item for name, item in props if name == OBSERVATION_PROPERTY]
    assert rows[0]["operation"] == "C_DeriveKey"
    assert (ck.CKA_VALUE,) not in native.calls
    if mode == "refused-derive":
        assert rows[0]["ckr"] == ck.CKR_MECHANISM_PARAM_INVALID
        assert native.calls[-1:] == [("destroy", 11)]
    else:
        assert rows[0]["ckr"] == ck.CKR_OK
        assert native.calls[-2:] == [("destroy", 19), ("destroy", 11)]
    if mode == "device-error":
        assert [item for name, item in props if name == ERROR_PROPERTY] == [
            {
                "operation": "C_GetAttributeValue",
                "stage": "C_GetAttributeValue",
                "mechanism_id": None,
                "ckr": int(ck.CKR_DEVICE_ERROR),
            }
        ]
    if mode in ("non-data", "token-flag", "private-flag"):
        assert rows[1]["oracle"]["comparison"] == "mismatch"
    elif mode in ("unwritten-id", "refused-id"):
        assert rows[1]["oracle"]["comparison"] == "not_applicable"


def test_both_hkdf_owned_roles_forbid_generic_use_and_unproven_output():
    native, objects = _setup("ok")
    raw = objects.session.raw
    source = objects.add(raw.create_hkdf_public_input)
    tpl = template(*pack_attrs({**_HKDF_TEMPLATE, ck.CKA_VALUE_LEN: len(_ANSWER)}))
    answer = ck.CK_OBJECT_HANDLE(0)
    with pytest.raises(AdmissionError):
        raw.C_DeriveKey(
            3,
            mech_simple(ck.CKM_SHA256_KEY_DERIVATION).byref(),
            source,
            tpl.ptr,
            tpl.count,
            ctypes.byref(answer),
        )
    mech = mech_hkdf(_HKDF, hash_mech=ck.CKM_SHA256, salt=_SALT, info=_INFO)
    assert (
        raw.C_DeriveKey(3, mech.byref(), source, tpl.ptr, tpl.count, ctypes.byref(answer))
        == ck.CKR_OK
    )
    objects.add(lambda: answer.value)
    for handle in (source, answer.value):
        with pytest.raises(AdmissionError):
            raw.C_GetObjectSize(3, handle, ctypes.byref(ck.CK_ULONG(0)))
        with pytest.raises(AdmissionError):
            raw.compare_hkdf_public_output(handle)
    objects.close()
    with pytest.raises(AdmissionError):
        raw.prove_hkdf_public_output(answer.value)
    assert native.calls == ["create", "derive", ("destroy", 19), ("destroy", 11)]


def test_hkdf_receipts_have_correct_native_offline_attribution(tmp_path, capsys):
    for mode in ("ok", "refused-value"):
        _, props = _exercise(mode)
        rows = [item for name, item in props if name == OBSERVATION_PROPERTY]
        path = capture(
            tmp_path / f"{mode}.jsonl",
            session(
                phase("setup", node=_NODE),
                phase("call", node=_NODE, facts=rows),
                phase("teardown", node=_NODE),
            ),
        )
        assert main(["--report", f"{mode}={path}", "--json"]) == 0
        data = json.loads(capsys.readouterr().out)
        profile = data["profiles"][mode]
        [attempt] = profile["attempts"]
        assert attempt["collection"] == "passed" and attempt["observations"] == rows
        assert profile["source"]["invalid_observations"] == 0
        [mechanism] = [row for row in data["mechanism_matrix"] if str(_HKDF) in row["names"]]
        assert set(mechanism["profiles"][mode]["operations"]) == {"CKF_DERIVE"}


def test_fixed_hkdf_answer_has_an_independent_host_confirmation():
    assert (
        HKDF(algorithm=hashes.SHA256(), length=len(_ANSWER), salt=_SALT, info=_INFO).derive(_IKM)
        == _ANSWER
    )


@pytest.mark.parametrize("shape", ("wrong-input-role", "wrong-output-width", "other-info"))
def test_hkdf_guard_rejects_another_recipe_without_native_derivation(shape):
    native, objects = _setup("ok")
    raw = objects.session.raw
    source = objects.add(
        (lambda: create_object(raw, 3, {**_HKDF_TEMPLATE, ck.CKA_VALUE: _IKM}))
        if shape == "wrong-input-role"
        else raw.create_hkdf_public_input
    )
    width = len(_ANSWER) + int(shape == "wrong-output-width")
    tpl = template(*pack_attrs({**_HKDF_TEMPLATE, ck.CKA_VALUE_LEN: width}))
    info = bytes([_INFO[0] ^ 1]) + _INFO[1:] if shape == "other-info" else _INFO
    mechanism = mech_hkdf(_HKDF, hash_mech=ck.CKM_SHA256, salt=_SALT, info=info)
    try:
        with pytest.raises(AdmissionError):
            raw.C_DeriveKey(
                3,
                mechanism.byref(),
                source,
                tpl.ptr,
                tpl.count,
                ctypes.byref(ck.CK_OBJECT_HANDLE(0)),
            )
    finally:
        objects.close()
    assert native.calls == ["create", ("destroy", 11)]
