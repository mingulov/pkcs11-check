"""Normal generated PKCS #3 pair in RFC3526 Group 14, with a public-only oracle."""

import ctypes
import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_bytes, mech_simple, template
from pkcs11_check.raw.recipes import pack_attrs
from pkcs11_check.report.profile import main
from pkcs11_check.testcases._dh_fixture import (
    DH_GEN,
    DH_PRIME_2048,
    GROUP14_ALICE_PRIVATE,
    GROUP14_BOB_PUBLIC,
    GROUP14_EXPECTED_SECRET_32,
)
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from tests.test_characterization_native_profile import capture, phase, session
from tests.test_profile_generated_x942 import X942Double
from tests.test_profile_public_derived_output import _packed_fields, _template_fields

_GEN = ck.CKM_DH_PKCS_KEY_PAIR_GEN
_DERIVE = ck.CKM_DH_PKCS_DERIVE
_ID = (ck.CKA_CLASS, ck.CKA_KEY_TYPE, ck.CKA_TOKEN, ck.CKA_PRIVATE)
_PUBLIC = {
    ck.CKA_TOKEN: False,
    ck.CKA_PRIVATE: False,
    ck.CKA_PRIME: DH_PRIME_2048,
    ck.CKA_BASE: DH_GEN,
}
_PRIVATE = {
    ck.CKA_TOKEN: False,
    ck.CKA_PRIVATE: False,
    ck.CKA_SENSITIVE: True,
    ck.CKA_EXTRACTABLE: False,
    ck.CKA_DERIVE: True,
}
_AES = {
    ck.CKA_TOKEN: False,
    ck.CKA_PRIVATE: False,
    ck.CKA_SENSITIVE: True,
    ck.CKA_EXTRACTABLE: False,
    ck.CKA_CLASS: ck.CKO_SECRET_KEY,
    ck.CKA_KEY_TYPE: ck.CKK_AES,
    ck.CKA_ENCRYPT: True,
    ck.CKA_VALUE_LEN: 32,
}
_NODE = (
    "src/pkcs11_check/testcases/characterization_disposable/"
    "probe_generated_x942.py::test_generated_pkcs_dh_pair_public_effect"
)


class PkcsDhDouble(X942Double):
    def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
        assert slot == 7
        ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 2048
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
        assert _template_fields(pub, pn) == _packed_fields(_PUBLIC)
        assert _template_fields(priv, sn) == _packed_fields(_PRIVATE)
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
                        ck.CKA_CLASS: ck.CKO_PUBLIC_KEY,
                        ck.CKA_KEY_TYPE: ck.CKK_X9_42_DH
                        if self.mode == "other-family"
                        else ck.CKK_DH,
                    }
                    ck.CK_ULONG.from_address(a.pValue).value = values[a.type]
                else:
                    assert a.ulValueLen == ctypes.sizeof(ck.CK_BBOOL)
                    ck.CK_BBOOL.from_address(a.pValue).value = 0
        else:
            assert kinds == (ck.CKA_VALUE,) and attrs[0].ulValueLen == 256
            ctypes.memmove(attrs[0].pValue, GROUP14_BOB_PUBLIC, len(GROUP14_BOB_PUBLIC))
        return ck.CKR_OK

    def C_DeriveKey(self, sh, mech, key, attrs, n, handle):  # noqa: N802
        self.calls.append("derive")
        assert (sh, key, mech._obj.mechanism) == (3, 19, _DERIVE)
        assert mech._obj.ulParameterLen == 256
        # Independently tie the supplied raw peer to the public operand of
        # the established repository Group14 positive fixture.
        public = pow(
            int.from_bytes(DH_GEN),
            int.from_bytes(GROUP14_ALICE_PRIVATE),
            int.from_bytes(DH_PRIME_2048),
        ).to_bytes(256)
        assert ctypes.string_at(mech._obj.pParameter, mech._obj.ulParameterLen) == public
        assert _template_fields(attrs, n) == _packed_fields(_AES)
        handle._obj.value = 31
        return ck.CKR_OK

    def C_Encrypt(self, sh, data, n, output, size):  # noqa: N802
        self.calls.append("encrypt")
        block = bytes(data[:n])
        assert sh == 3 and block == bytes(range(16)) and size._obj.value == 16
        cipher = Cipher(algorithms.AES(GROUP14_EXPECTED_SECRET_32), modes.ECB()).encryptor()  # nosec B305
        result = cipher.update(block) + cipher.finalize()
        ctypes.memmove(output, result, len(result))
        return ck.CKR_OK


def _setup(mode):
    native = PkcsDhDouble(mode)
    raw = SessionObjectGuard(native, session=3, slot=7)
    return native, OwnedObjects(
        SimpleNamespace(raw=raw, sh=3, slot_id=7, has_mechanism=lambda _: True)
    )


def _exercise(mode):
    from pkcs11_check.testcases.characterization_disposable.probe_generated_x942 import (
        test_generated_pkcs_dh_pair_public_effect,
    )

    native, objects = _setup(mode)
    props = []
    try:
        test_generated_pkcs_dh_pair_public_effect(
            objects, lambda name, item: props.append((name, item))
        )
    finally:
        objects.close()
    assert all(valid_observation(item) for name, item in props if name == OBSERVATION_PROPERTY)
    return native, [item for name, item in props if name == OBSERVATION_PROPERTY]


def test_generated_group14_pair_matches_known_fixture_and_offline_report(tmp_path, capsys):
    native, (generated, identity, public, derived, effect) = _exercise("ok")
    assert generated["mechanism"] == str(_GEN) and generated["ckr"] == ck.CKR_OK
    assert derived["mechanism"] == str(_DERIVE) and derived["ckr"] == ck.CKR_OK
    assert identity["parameters"]["key_type"] == "CKK_DH"
    assert (
        identity["parameters"]["check_method"]
        == public["parameters"]["check_method"]
        == "public_invariant"
    )
    assert effect["parameters"]["check_method"] == "independent_implementation"
    assert effect["oracle"]["comparison"] == "match"
    assert native.calls[-5:] == [
        "encrypt-init",
        "encrypt",
        ("destroy", 31),
        ("destroy", 19),
        ("destroy", 11),
    ]
    rows = (generated, identity, public, derived, effect)
    assert GROUP14_BOB_PUBLIC.hex() not in json.dumps(rows)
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


def test_x942_identity_is_not_a_pkcs_generated_public_handle():
    native, (generated, identity) = _exercise("other-family")
    assert generated["ckr"] == ck.CKR_OK
    assert identity["oracle"]["comparison"] == "mismatch"
    assert native.calls == ["generate", _ID, _ID, ("destroy", 19), ("destroy", 11)]


def test_generated_group14_roles_deny_another_public_operand_or_proof():
    native, objects = _setup("ok")
    raw = objects.session.raw
    p, s = (template(*pack_attrs(attrs)) for attrs in (_PUBLIC, _PRIVATE))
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
        with pytest.raises(AdmissionError):
            raw.prove_generated_x942_public(pub.value)
        with pytest.raises(AdmissionError):
            raw.prove_generated_pkcs_dh_public(priv.value)
        with pytest.raises(AdmissionError):
            raw.read_generated_pkcs_dh_public_integer(pub.value)
        tpl = template(*pack_attrs(_AES))
        other = mech_bytes(_DERIVE, GROUP14_BOB_PUBLIC)
        with pytest.raises(AdmissionError):
            raw.C_DeriveKey(
                3,
                other.byref(),
                priv.value,
                tpl.ptr,
                tpl.count,
                ctypes.byref(ck.CK_OBJECT_HANDLE(0)),
            )
    finally:
        objects.close()
    assert native.calls == ["generate", ("destroy", 19), ("destroy", 11)]
