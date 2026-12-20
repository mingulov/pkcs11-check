"""Public Ed25519 point from an ordinary case-owned private fixture, never read."""

import ctypes
import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_bytes, mech_simple, template
from pkcs11_check.raw.recipes import pack_attrs
from pkcs11_check.report.profile import main
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from tests.test_characterization_native_profile import capture, phase, session
from tests.test_profile_public_derived_output import _packed_fields, _template_fields

# RFC 8032 §7.1, test 1. Publicly published test inputs, not application keys.
_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
_POINT = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
_OID = bytes.fromhex("06032b6570")
_MECH = ck.CKM_PUB_KEY_FROM_PRIV_KEY
_OUTPUT = {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, ck.CKA_DESTROYABLE: True}
_ID = (ck.CKA_CLASS, ck.CKA_KEY_TYPE, ck.CKA_TOKEN, ck.CKA_PRIVATE)
_NODE = (
    "src/pkcs11_check/testcases/characterization_disposable/"
    "probe_public_derived_output.py::test_ed25519_public_key_from_private_known_answer"
)


class PublicKeyDouble:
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
        assert (slot, kind) == (7, _MECH)
        ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 255
        ptr._obj.flags = ck.CKF_DERIVE
        return ck.CKR_OK

    def C_CreateObject(self, sh, attrs, n, handle):  # noqa: N802
        self.calls.append("create")
        assert sh == 3 and _template_fields(attrs, n) == _packed_fields(
            {
                ck.CKA_CLASS: ck.CKO_PRIVATE_KEY,
                ck.CKA_KEY_TYPE: ck.CKK_EC_EDWARDS,
                ck.CKA_TOKEN: False,
                ck.CKA_PRIVATE: False,
                ck.CKA_DERIVE: True,
                ck.CKA_SENSITIVE: True,
                ck.CKA_EXTRACTABLE: False,
                ck.CKA_EC_PARAMS: _OID,
                ck.CKA_VALUE: _SEED,
            }
        )
        handle._obj.value = 11
        return ck.CKR_OK

    def C_DeriveKey(self, sh, mech, key, attrs, n, handle):  # noqa: N802
        self.calls.append("derive")
        assert (sh, key, mech._obj.mechanism) == (3, 11, _MECH)
        assert not mech._obj.pParameter and mech._obj.ulParameterLen == 0
        assert _template_fields(attrs, n) == _packed_fields(_OUTPUT)
        if self.mode == "refused-derive":
            return ck.CKR_KEY_FUNCTION_NOT_PERMITTED
        handle._obj.value = 19
        return ck.CKR_OK

    def C_GetAttributeValue(self, sh, key, attrs, n):  # noqa: N802
        kinds = tuple(a.type for a in attrs[:n])
        self.calls.append(kinds)
        assert (sh, key) == (3, 19)  # No reads at all from the private fixture.
        if kinds == _ID:
            for item in attrs[:n]:
                if item.type == ck.CKA_CLASS:
                    field = ck.CK_ULONG
                    value = ck.CKO_PRIVATE_KEY if self.mode == "wrong-class" else ck.CKO_PUBLIC_KEY
                elif item.type == ck.CKA_KEY_TYPE:
                    field = ck.CK_ULONG
                    value = ck.CKK_EC if self.mode == "wrong-type" else ck.CKK_EC_EDWARDS
                else:
                    field = ck.CK_BBOOL
                    value = int(
                        (item.type == ck.CKA_PRIVATE and self.mode == "private-flag")
                        or (item.type == ck.CKA_TOKEN and self.mode == "token-flag")
                    )
                assert item.ulValueLen == ctypes.sizeof(field)
                if self.mode != "unwritten-identity":
                    field.from_address(item.pValue).value = value
            if self.mode == "refused-id":
                return ck.CKR_ATTRIBUTE_TYPE_INVALID
        else:
            assert kinds == (ck.CKA_EC_POINT,) and attrs[0].ulValueLen == len(_POINT)
            if self.mode == "refused-point":
                return ck.CKR_ATTRIBUTE_TYPE_INVALID
            if self.mode == "short-point":
                attrs[0].ulValueLen = len(_POINT) - 1
                return ck.CKR_OK
            answer = bytes([_POINT[0] ^ 1]) + _POINT[1:] if self.mode == "different" else _POINT
            ctypes.memmove(attrs[0].pValue, answer, len(answer))
        return ck.CKR_OK

    def C_DestroyObject(self, sh, handle):  # noqa: N802
        self.calls.append(("destroy", handle))
        assert sh == 3 and handle in (11, 19)
        return ck.CKR_OK


def _setup(mode):
    native = PublicKeyDouble(mode)
    raw = SessionObjectGuard(native, session=3, slot=7)
    return native, OwnedObjects(
        SimpleNamespace(raw=raw, sh=3, slot_id=7, has_mechanism=lambda _: True)
    )


def _exercise(mode):
    from pkcs11_check.testcases.characterization_disposable.probe_public_derived_output import (
        test_ed25519_public_key_from_private_known_answer,
    )

    native, objects = _setup(mode)
    props = []
    try:
        test_ed25519_public_key_from_private_known_answer(
            objects, lambda name, item: props.append((name, item))
        )
    finally:
        objects.close()
    assert all(valid_observation(item) for name, item in props if name == OBSERVATION_PROPERTY)
    return native, [item for name, item in props if name == OBSERVATION_PROPERTY]


@pytest.mark.parametrize(
    ("mode", "comparison"),
    (
        ("ok", "match"),
        ("different", "mismatch"),
        ("short-point", "not_applicable"),
        ("refused-point", "not_applicable"),
    ),
)
def test_only_the_proved_derived_ed25519_public_point_is_checked(mode, comparison):
    native, (derive, identity, point) = _exercise(mode)
    assert (derive["operation"], derive["mechanism"], derive["ckr"]) == (
        "C_DeriveKey",
        str(_MECH),
        ck.CKR_OK,
    )
    assert identity["oracle"]["comparison"] == "match"
    assert identity["parameters"]["check_method"] == "public_invariant"
    assert point["oracle"]["comparison"] == comparison and point["mechanism"] is None
    assert point["parameters"]["check_method"] == "known_answer"
    assert native.calls == [
        "create",
        "derive",
        _ID,
        _ID,
        (ck.CKA_EC_POINT,),
        ("destroy", 19),
        ("destroy", 11),
    ]
    assert _POINT.hex() not in json.dumps(point)
    assert _SEED.hex() not in json.dumps(point)


@pytest.mark.parametrize(
    "mode",
    (
        "wrong-class",
        "wrong-type",
        "private-flag",
        "token-flag",
        "unwritten-identity",
        "refused-id",
        "missing-readback",
        "refused-derive",
    ),
)
def test_ed25519_point_access_requires_proven_public_shape_and_provenance(mode):
    native, rows = _exercise(mode)
    assert rows[0]["operation"] == "C_DeriveKey" and (ck.CKA_EC_POINT,) not in native.calls
    if mode == "refused-derive":
        assert rows[0]["ckr"] == ck.CKR_KEY_FUNCTION_NOT_PERMITTED
        assert native.calls[-1:] == [("destroy", 11)]
    else:
        assert rows[0]["ckr"] == ck.CKR_OK
        assert native.calls[-2:] == [("destroy", 19), ("destroy", 11)]


def test_ed25519_guard_denies_explicit_parameters_and_both_roles_are_not_exportable():
    native, objects = _setup("ok")
    raw = objects.session.raw
    source = objects.add(raw.create_ed25519_public_derive_fixture)
    tpl = template(*pack_attrs(_OUTPUT))
    produced = ck.CK_OBJECT_HANDLE(0)
    try:
        with pytest.raises(AdmissionError):
            raw.C_DeriveKey(
                3,
                mech_bytes(_MECH, b"\x00").byref(),
                source,
                tpl.ptr,
                tpl.count,
                ctypes.byref(produced),
            )
        assert (
            raw.C_DeriveKey(
                3, mech_simple(_MECH).byref(), source, tpl.ptr, tpl.count, ctypes.byref(produced)
            )
            == ck.CKR_OK
        )
        objects.add(lambda: produced.value)
        for handle in (source, produced.value):
            with pytest.raises(AdmissionError):
                raw.C_GetObjectSize(3, handle, ctypes.byref(ck.CK_ULONG(0)))
            with pytest.raises(AdmissionError):
                raw.compare_derived_ed25519_point(handle)
    finally:
        objects.close()
    with pytest.raises(AdmissionError):
        raw.prove_derived_ed25519_public(produced.value)
    assert native.calls == ["create", "derive", ("destroy", 19), ("destroy", 11)]


def test_rfc8032_input_produces_published_public_point_in_host_library():
    assert Ed25519PrivateKey.from_private_bytes(_SEED).public_key().public_bytes_raw() == _POINT


def test_ed25519_derived_public_point_refusal_preserves_primary_receipt(tmp_path, capsys):
    for mode in ("ok", "refused-point"):
        _, rows = _exercise(mode)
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
        [mechanism] = [row for row in data["mechanism_matrix"] if str(_MECH) in row["names"]]
        assert set(mechanism["profiles"][mode]["operations"]) == {"CKF_DERIVE"}
