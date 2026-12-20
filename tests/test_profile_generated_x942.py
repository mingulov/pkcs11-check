"""Standard generated X9.42 pair, observed only through public and opaque effects."""

import ctypes
import json
from types import SimpleNamespace

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.core.characterization.admission import ERROR_PROPERTY
from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_simple, template
from pkcs11_check.raw.recipes import pack_attrs
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.report.profile import main
from pkcs11_check.testcases._x942_positive_fixture import (
    X942_APPENDIX_A3_BOB,
    X942_APPENDIX_A3_TRAILING_32,
    X942_GEN,
    X942_PRIME_2048,
    X942_SUBPRIME,
)
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from tests.test_characterization_native_profile import capture, phase, session
from tests.test_profile_public_derived_output import _packed_fields, _template_fields

# RFC 5114 Appendix A.3 publishes the test-only yA and expected Z.
_PUBLIC = bytes.fromhex(
    "2E9380C8323AF97545BC4941DEB0EC3742C62FE0ECE824A6ABDBE66C59BEE024"
    "2911BFB967235CEBA35AE13E4EC752BE630B92DC4BDE2847A9C62CB815274542"
    "1FB7EB60A63C0FE9159FCCE726CE7CD8523D7450667EF840E4919121EB5F01C8"
    "C9B0D3D648A93BFB75689E8244AC134AF544711CE79A02DCC34226684780DDDC"
    "B498594106C37F5BC79856487AF5AB022A2E5E42F09897C1A85A11EA0212AF04"
    "D9B4CEBC937C3C1A3E15A8A0342E337615C84E7FE3B8B9B87FB1E73A15AF12A3"
    "0D746E06DFC34F290D797CE51AA13AA785BF6658AFF5E4B093003CBEAF665B3C"
    "2E113A3A4E905269341DC0711426685F4EF37E868A8126FF3F2279B57CA67E29"
)
_GENERIC = {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False}
_PUB_TEMPLATE = {
    **_GENERIC,
    ck.CKA_PRIME: X942_PRIME_2048,
    ck.CKA_BASE: X942_GEN,
    ck.CKA_SUBPRIME: X942_SUBPRIME,
}
_PRIV_TEMPLATE = {
    **_GENERIC,
    ck.CKA_SENSITIVE: True,
    ck.CKA_EXTRACTABLE: False,
    ck.CKA_DERIVE: True,
}
_ID = (ck.CKA_CLASS, ck.CKA_KEY_TYPE, ck.CKA_TOKEN, ck.CKA_PRIVATE)
_GEN = ck.CKM_X9_42_DH_KEY_PAIR_GEN
_DERIVE = ck.CKM_X9_42_DH_DERIVE
_NODE = (
    "src/pkcs11_check/testcases/characterization_disposable/"
    "probe_generated_x942.py::test_generated_x942_pair_public_effect"
)


class X942Double:
    def __init__(self, mode):
        self.mode = mode
        self.calls = []

    def available_function_names(self):
        names = {
            "C_GetMechanismInfo",
            "C_GenerateKeyPair",
            "C_DeriveKey",
            "C_DestroyObject",
            "C_GetAttributeValue",
            "C_EncryptInit",
            "C_Encrypt",
        }
        if self.mode == "derive-unavailable":
            names.remove("C_DeriveKey")
        return names

    def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
        assert slot == 7
        ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 2048
        if kind == _DERIVE:
            if self.mode == "derive-flags-unproven":
                return ck.CKR_OK
            if self.mode == "derive-flags-missing":
                ptr._obj.flags = 0
                return ck.CKR_OK
            if self.mode == "derive-metadata-error":
                return ck.CKR_DEVICE_ERROR
        ptr._obj.flags = {
            _GEN: ck.CKF_GENERATE_KEY_PAIR,
            _DERIVE: ck.CKF_DERIVE,
            ck.CKM_AES_ECB: ck.CKF_ENCRYPT,
        }[kind]
        return ck.CKR_OK

    def C_GenerateKeyPair(self, sh, mech, pub, pn, priv, sn, out_pub, out_priv):  # noqa: N802
        self.calls.append("generate")
        cfg = mech._obj
        assert sh == 3 and cfg.mechanism == _GEN and not cfg.pParameter and not cfg.ulParameterLen
        assert _template_fields(pub, pn) == _packed_fields(_PUB_TEMPLATE)
        assert _template_fields(priv, sn) == _packed_fields(_PRIV_TEMPLATE)
        if self.mode == "generation-refused":
            return ck.CKR_KEY_SIZE_RANGE
        out_pub._obj.value, out_priv._obj.value = 11, 19
        return ck.CKR_OK

    def C_GetAttributeValue(self, sh, key, attrs, n):  # noqa: N802
        kinds = tuple(a.type for a in attrs[:n])
        self.calls.append(kinds)
        assert (sh, key) == (3, 11)
        if kinds == _ID:
            for a in attrs[:n]:
                if a.type in (ck.CKA_CLASS, ck.CKA_KEY_TYPE):
                    assert a.ulValueLen == ctypes.sizeof(ck.CK_ULONG)
                    values = {
                        ck.CKA_CLASS: ck.CKO_PRIVATE_KEY
                        if self.mode == "wrong-class"
                        else ck.CKO_PUBLIC_KEY,
                        ck.CKA_KEY_TYPE: ck.CKK_X9_42_DH,
                    }
                    ck.CK_ULONG.from_address(a.pValue).value = values[a.type]
                else:
                    assert a.ulValueLen == ctypes.sizeof(ck.CK_BBOOL)
                    ck.CK_BBOOL.from_address(a.pValue).value = 0
        else:
            assert kinds == (ck.CKA_VALUE,) and attrs[0].ulValueLen == 256
            if self.mode == "refused-public":
                return ck.CKR_ATTRIBUTE_TYPE_INVALID
            if self.mode != "unwritten-public":
                public = _PUBLIC[1:] if self.mode == "short-representation" else _PUBLIC
                attrs[0].ulValueLen = len(public)
                ctypes.memmove(attrs[0].pValue, public, len(public))
        return ck.CKR_OK

    def C_DeriveKey(self, sh, mech, key, attrs, n, handle):  # noqa: N802
        self.calls.append("derive")
        assert (sh, key, mech._obj.mechanism) == (3, 19, _DERIVE)
        params = ck.CK_X9_42_DH1_DERIVE_PARAMS.from_address(mech._obj.pParameter)
        assert params.kdf == ck.CKD_NULL and not params.pOtherInfo and not params.ulOtherInfoLen
        assert ctypes.string_at(params.pPublicData, params.ulPublicDataLen) == X942_APPENDIX_A3_BOB
        assert _template_fields(attrs, n) == _packed_fields(
            {
                **_GENERIC,
                ck.CKA_SENSITIVE: True,
                ck.CKA_EXTRACTABLE: False,
                ck.CKA_CLASS: ck.CKO_SECRET_KEY,
                ck.CKA_KEY_TYPE: ck.CKK_AES,
                ck.CKA_ENCRYPT: True,
                ck.CKA_VALUE_LEN: 32,
            }
        )
        handle._obj.value = 31
        return ck.CKR_OK

    def C_EncryptInit(self, sh, mech, key):  # noqa: N802
        self.calls.append("encrypt-init")
        assert (sh, mech._obj.mechanism, key) == (3, ck.CKM_AES_ECB, 31)
        return ck.CKR_OK

    def C_Encrypt(self, sh, data, n, output, size):  # noqa: N802
        self.calls.append("encrypt")
        block = bytes(data[:n])
        assert sh == 3 and block == bytes(range(16)) and size._obj.value == 16
        cipher = Cipher(algorithms.AES(X942_APPENDIX_A3_TRAILING_32), modes.ECB()).encryptor()  # nosec B305
        result = cipher.update(block) + cipher.finalize()
        ctypes.memmove(output, result, len(result))
        return ck.CKR_OK

    def C_DestroyObject(self, sh, handle):  # noqa: N802
        self.calls.append(("destroy", handle))
        assert sh == 3 and handle in (11, 19, 31)
        return ck.CKR_OK


def _setup(mode):
    native = X942Double(mode)
    raw = SessionObjectGuard(native, session=3, slot=7)
    return native, OwnedObjects(
        SimpleNamespace(raw=raw, sh=3, slot_id=7, has_mechanism=lambda _: True)
    )


def _exercise(mode):
    from pkcs11_check.testcases.characterization_disposable.probe_generated_x942 import (
        test_generated_x942_pair_public_effect,
    )

    native, objects = _setup(mode)
    props = []
    try:
        test_generated_x942_pair_public_effect(
            objects, lambda name, item: props.append((name, item))
        )
    finally:
        objects.close()
    assert all(valid_observation(item) for name, item in props if name == OBSERVATION_PROPERTY)
    return native, [item for name, item in props if name == OBSERVATION_PROPERTY]


def test_x942_generated_pair_matches_independent_application_and_keeps_scope(tmp_path, capsys):
    native, (generated, identity, public, derived, aes) = _exercise("ok")
    assert generated["operation"] == "C_GenerateKeyPair" and generated["ckr"] == ck.CKR_OK
    assert derived["operation"] == "C_DeriveKey" and derived["ckr"] == ck.CKR_OK
    assert (identity["operation"], public["operation"]) == ("C_GetAttributeValue",) * 2
    assert all(
        row["parameters"]["check_method"] == "public_invariant" for row in (identity, public)
    )
    assert aes["parameters"]["check_method"] == "independent_implementation"
    assert aes["oracle"]["comparison"] == "match" and aes["operation"] == "C_Encrypt"
    assert native.calls == [
        "generate",
        _ID,
        _ID,
        (ck.CKA_VALUE,),
        (ck.CKA_VALUE,),
        "derive",
        "encrypt-init",
        "encrypt",
        ("destroy", 31),
        ("destroy", 19),
        ("destroy", 11),
    ]
    rows = (generated, identity, public, derived, aes)
    assert _PUBLIC.hex() not in json.dumps(rows)
    path = capture(
        tmp_path / "generated.jsonl",
        session(
            phase("setup", node=_NODE),
            phase("call", node=_NODE, facts=rows),
            phase("teardown", node=_NODE),
        ),
    )
    assert main(["--report", f"generated={path}", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    [attempt] = data["profiles"]["generated"]["attempts"]
    assert attempt["collection"] == "passed" and attempt["observations"] == list(rows)


@pytest.mark.parametrize(
    "mode", ("wrong-class", "unwritten-public", "refused-public", "derive-unavailable")
)
def test_x942_generated_success_remains_when_effect_cannot_be_measured(mode):
    native, rows = _exercise(mode)
    assert rows[0]["operation"] == "C_GenerateKeyPair" and rows[0]["ckr"] == ck.CKR_OK
    assert "derive" not in native.calls
    assert native.calls[-2:] == [("destroy", 19), ("destroy", 11)]
    if mode == "wrong-class":
        assert rows[1]["oracle"]["comparison"] == "mismatch"
        assert (ck.CKA_VALUE,) not in native.calls


@pytest.mark.parametrize("mode", ("ok", "short-representation"))
def test_x942_readback_only_accepts_the_proved_owned_public_half(mode):
    native, objects = _setup(mode)
    raw = objects.session.raw
    p, s = (template(*pack_attrs(attrs)) for attrs in (_PUB_TEMPLATE, _PRIV_TEMPLATE))
    pub, priv = ck.CK_OBJECT_HANDLE(0), ck.CK_OBJECT_HANDLE(0)
    try:
        assert (
            raw.C_GenerateKeyPair(
                3,
                mech_simple(_GEN).byref(),
                p.ptr,
                p.count,
                s.ptr,
                s.count,
                ctypes.byref(pub),
                ctypes.byref(priv),
            )
            == ck.CKR_OK
        )
        objects.add_pair(lambda: (pub.value, priv.value))
        for handle in (pub.value, priv.value):
            with pytest.raises(AdmissionError):
                raw.read_generated_x942_public_integer(handle)
        with pytest.raises(AdmissionError):
            raw.prove_generated_x942_public(priv.value)
        assert raw.prove_generated_x942_public(pub.value) == (ck.CKR_OK, True)
        rv, value = raw.read_generated_x942_public_integer(pub.value)
        assert rv == ck.CKR_OK and value == (
            _PUBLIC[1:] if mode == "short-representation" else _PUBLIC
        )
    finally:
        objects.close()
    assert native.calls[-2:] == [("destroy", 19), ("destroy", 11)]


def test_x942_clean_generation_refusal_records_no_output_handle():
    native, (row,) = _exercise("generation-refused")
    assert row["operation"] == "C_GenerateKeyPair" and row["ckr"] == ck.CKR_KEY_SIZE_RANGE
    assert native.calls == ["generate"]


def test_x942_guard_does_not_dispatch_other_group_parameters():
    native, objects = _setup("ok")
    raw = objects.session.raw
    p, s = (
        template(*pack_attrs(attrs))
        for attrs in ({**_PUB_TEMPLATE, ck.CKA_BASE: b"\x02"}, _PRIV_TEMPLATE)
    )
    pub, priv = ck.CK_OBJECT_HANDLE(0), ck.CK_OBJECT_HANDLE(0)
    with pytest.raises(AdmissionError):
        raw.C_GenerateKeyPair(
            3,
            mech_simple(_GEN).byref(),
            p.ptr,
            p.count,
            s.ptr,
            s.count,
            ctypes.byref(pub),
            ctypes.byref(priv),
        )
    assert native.calls == []


@pytest.mark.parametrize(
    ("mode", "reason"),
    (
        ("derive-flags-unproven", "derive-flags-unproven"),
        ("derive-flags-missing", "derive-flag-not-advertised"),
        ("host-unavailable", "host-agreement-unavailable"),
        ("host-refused", "host-agreement-input-unusable"),
    ),
)
def test_incomplete_agreement_has_only_actual_receipts_and_a_saved_reason(
    mode,
    reason,
    monkeypatch,
    tmp_path,
    capsys,
):
    from pkcs11_check.testcases.characterization_disposable import probe_generated_x942 as probe

    def blocked_reference(_):
        if mode == "host-unavailable":
            raise UnsupportedAlgorithm("offline test lacks host agreement backend")
        raise ValueError("offline test host cannot use returned public input")

    if mode.startswith("host-"):
        monkeypatch.setattr(probe, "_host_x942_reference", blocked_reference)
    native, rows = _exercise(mode)
    assert [row["operation"] for row in rows] == [
        "C_GenerateKeyPair",
        "C_GetAttributeValue",
        "C_GetAttributeValue",
    ]
    assert rows[-1]["oracle"]["comparison"] == "match"
    assert rows[-1]["context"]["effect"] == reason
    assert "derive" not in native.calls
    path = capture(
        tmp_path / f"{mode}.jsonl",
        session(
            phase("setup", node=_NODE),
            phase("call", node=_NODE, facts=rows),
            phase("teardown", node=_NODE),
        ),
    )
    assert main(["--report", f"generated={path}", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    [attempt] = data["profiles"]["generated"]["attempts"]
    assert attempt["collection"] == "passed" and attempt["observations"] == rows


def test_unexpected_dependent_metadata_error_leaves_successful_public_prefix(tmp_path, capsys):
    from pkcs11_check.testcases.characterization_disposable import probe_generated_x942 as probe

    native, objects = _setup("derive-metadata-error")
    props = []
    try:
        with pytest.raises(CkrAssertionError) as exc:
            probe.test_generated_x942_pair_public_effect(
                objects, lambda name, item: props.append((name, item))
            )
        assert exc.value.rv == ck.CKR_DEVICE_ERROR
    finally:
        objects.close()
    assert "derive" not in native.calls
    assert [kind for kind, _ in props] == [OBSERVATION_PROPERTY] * 3 + [ERROR_PROPERTY]
    error = {
        "operation": "C_GetMechanismInfo",
        "stage": "C_GetMechanismInfo",
        "mechanism_id": int(_DERIVE),
        "ckr": int(ck.CKR_DEVICE_ERROR),
    }
    assert props[-1][1] == error
    assert props[2][1]["context"]["effect"] == "derive-flags-unavailable"
    call = phase("call", "failed", node=_NODE, user_properties=props)
    path = capture(
        tmp_path / "device-error.jsonl",
        session(
            phase("setup", node=_NODE),
            call,
            phase("teardown", node=_NODE),
        ),
    )
    assert main(["--report", f"generated={path}", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    [attempt] = data["profiles"]["generated"]["attempts"]
    assert attempt["collection"] == "failed"
    assert attempt["measurement_error"] == error
    assert attempt["observations"] == [item for _, item in props[:3]]
