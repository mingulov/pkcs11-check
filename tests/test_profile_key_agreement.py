"""Standard ECDH control paths, with no reads of the derived secret."""

import ctypes
import sys
from importlib.util import find_spec
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_PROBE = "pkcs11_check.testcases.characterization_disposable.probe_key_agreement"


class Module:
    def __init__(self, curve, mode):
        self.curve = curve
        self.mode = mode
        self.calls = []
        self.secret = b""

    def available_function_names(self):
        return {name for name in dir(self) if name.startswith("C_")}

    def C_GetMechanismInfo(self, slot, mechanism, ptr):  # noqa: N802
        assert slot == 7
        modes = {
            ck.CKM_ECDH1_DERIVE: ck.CKF_DERIVE,
            ck.CKM_ECDH1_COFACTOR_DERIVE: ck.CKF_DERIVE,
            ck.CKM_AES_ECB: ck.CKF_ENCRYPT,
        }
        ptr._obj.flags = modes[mechanism]
        ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 32
        return ck.CKR_OK

    def C_CreateObject(self, sh, attrs, count, out):  # noqa: N802
        assert sh == 3
        fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
        assert fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == fields[ck.CKA_EXTRACTABLE] == b"\0"
        assert fields[ck.CKA_DERIVE] == fields[ck.CKA_SENSITIVE] == b"\1"
        assert int.from_bytes(fields[ck.CKA_CLASS], sys.byteorder) == ck.CKO_PRIVATE_KEY
        assert int.from_bytes(fields[ck.CKA_KEY_TYPE], sys.byteorder) == (
            ck.CKK_EC if self.curve.startswith("P-") else ck.CKK_EC_MONTGOMERY
        )
        self.secret = fields[ck.CKA_VALUE]
        self.calls.append("create")
        out._obj.value = 19
        return ck.CKR_OK

    def C_DeriveKey(self, sh, packed, base, attrs, count, out):  # noqa: N802
        assert (sh, base) == (3, 19)
        self.calls.append("derive")
        fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
        assert int.from_bytes(fields[ck.CKA_VALUE_LEN], sys.byteorder) == 32
        assert ck.CKA_VALUE not in fields
        assert fields[ck.CKA_SENSITIVE] == b"\1" and fields[ck.CKA_EXTRACTABLE] == b"\0"
        mechanism = packed._obj
        assert mechanism.mechanism == (
            ck.CKM_ECDH1_COFACTOR_DERIVE if self.curve == "P-256" else ck.CKM_ECDH1_DERIVE
        )
        assert mechanism.ulParameterLen == ctypes.sizeof(ck.CK_ECDH1_DERIVE_PARAMS)
        p = ctypes.cast(mechanism.pParameter, ctypes.POINTER(ck.CK_ECDH1_DERIVE_PARAMS)).contents
        assert p.kdf == ck.CKD_NULL and not p.pSharedData and not p.ulSharedDataLen
        peer = ctypes.string_at(p.pPublicData, p.ulPublicDataLen)
        if self.curve.startswith("P-"):
            curve = ec.SECP256R1() if self.curve == "P-256" else ec.SECP384R1()
            assert len(peer) == (65 if self.curve == "P-256" else 97) and peer[0] == 4
            base_key = ec.derive_private_key(int.from_bytes(self.secret, "big"), curve)
            peer_key = ec.EllipticCurvePublicKey.from_encoded_point(curve, peer)
            shared = base_key.exchange(ec.ECDH(), peer_key)
        elif self.curve == "X25519":
            assert len(peer) == 32
            host = x25519.X25519PrivateKey.from_private_bytes(self.secret)
            shared = host.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
        else:
            assert len(peer) == 56
            host = x448.X448PrivateKey.from_private_bytes(self.secret)
            shared = host.exchange(x448.X448PublicKey.from_public_bytes(peer))
        if self.mode == "derive-refusal":
            return ck.CKR_MECHANISM_PARAM_INVALID
        self.derived = shared[:32] if self.mode == "wrong-end" else shared[-32:]
        out._obj.value = 31
        return ck.CKR_OK

    def C_EncryptInit(self, sh, mechanism, key):  # noqa: N802
        assert (sh, mechanism._obj.mechanism, key) == (3, ck.CKM_AES_ECB, 31)
        self.calls.append("init")
        return ck.CKR_OK

    def C_Encrypt(self, sh, data, n, out, length):  # noqa: N802
        assert sh == 3 and length._obj.value == n == 16
        crypt = Cipher(algorithms.AES(self.derived), modes.ECB()).encryptor()  # nosec B305
        self.calls.append("effect")
        out[:16] = crypt.update(bytes(data[:n])) + crypt.finalize()
        length._obj.value = 16
        return ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert (sh, key) in ((3, 19), (3, 31))
        self.calls.append(("destroy", key))
        return ck.CKR_OK


def _exercise(curve, mode="ok"):
    assert find_spec(_PROBE) is not None, "Missing agreement workflow"
    from pkcs11_check.testcases.characterization_disposable import probe_key_agreement as p

    raw = Module(curve, mode)
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=7),
            sh=3,
            slot_id=7,
            has_mechanism=lambda _: True,
        )
    )
    records = []
    try:
        p.test_ec_agreement_public_effect(objects, lambda k, v: records.append([k, v]), curve)
    finally:
        objects.close()
    assert all(
        valid_observation(row) for tag, row in records if tag == "pkcs11_characterization_v2"
    )
    return raw, [row for tag, row in records if tag == "pkcs11_characterization_v2"]


@pytest.mark.parametrize("curve", ("P-256", "P-384", "X25519", "X448"))
def test_agreement_preserves_curve_encoding_and_independent_effect(curve):
    raw, (primary, effect) = _exercise(curve)
    assert primary["operation"] == "C_DeriveKey" and primary["ckr"] == ck.CKR_OK
    assert primary["oracle"]["comparison"] == "not_applicable"
    assert effect["operation"] == "C_Encrypt" and effect["oracle"]["comparison"] == "match"
    assert effect["parameters"]["curve"] == curve
    assert effect["parameters"]["check_method"] == "independent_implementation"
    assert raw.calls == ["create", "derive", "init", "effect", ("destroy", 31), ("destroy", 19)]
    assert raw.secret.hex() not in repr((primary, effect))


@pytest.mark.parametrize("curve", ("P-384", "X448"))
def test_agreement_wrong_truncation_cannot_pass_effect(curve):
    _, (_, effect) = _exercise(curve, "wrong-end")
    assert effect["oracle"]["comparison"] == "mismatch"


def test_agreement_refused_derivation_keeps_return_without_claiming_effect():
    raw, (primary,) = _exercise("X448", "derive-refusal")
    assert primary["operation"] == "C_DeriveKey"
    assert primary["ckr"] == ck.CKR_MECHANISM_PARAM_INVALID
    assert raw.calls == ["create", "derive", ("destroy", 19)]


class DhModule(Module):
    def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
        if kind == ck.CKM_DH_PKCS_DERIVE:
            assert slot == 7
            ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 2048
            ptr._obj.flags = ck.CKF_DERIVE
            return ck.CKR_OK
        return super().C_GetMechanismInfo(slot, kind, ptr)

    def C_CreateObject(self, sh, attrs, count, out):  # noqa: N802
        from pkcs11_check.testcases import _dh_fixture as fixture

        assert sh == 3
        fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
        assert fields[ck.CKA_PRIME] == fixture.DH_PRIME_2048
        assert fields[ck.CKA_BASE] == fixture.DH_GEN
        assert fields[ck.CKA_VALUE] == fixture.GROUP14_ALICE_PRIVATE
        assert int.from_bytes(fields[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_DH
        assert fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == fields[ck.CKA_EXTRACTABLE] == b"\0"
        assert fields[ck.CKA_DERIVE] == fields[ck.CKA_SENSITIVE] == b"\1"
        self.calls.append("create")
        out._obj.value = 19
        return ck.CKR_OK

    def C_DeriveKey(self, sh, packed, base, attrs, count, out):  # noqa: N802
        from pkcs11_check.testcases import _dh_fixture as fixture

        assert (sh, base, packed._obj.mechanism) == (3, 19, ck.CKM_DH_PKCS_DERIVE)
        mech = packed._obj
        assert ctypes.string_at(mech.pParameter, mech.ulParameterLen) == fixture.GROUP14_BOB_PUBLIC
        fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
        assert ck.CKA_VALUE not in fields
        assert int.from_bytes(fields[ck.CKA_VALUE_LEN], sys.byteorder) == 32
        assert fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == fields[ck.CKA_EXTRACTABLE] == b"\0"
        self.derived = (
            bytes(reversed(fixture.GROUP14_EXPECTED_SECRET_32))
            if self.mode == "different-key"
            else fixture.GROUP14_EXPECTED_SECRET_32
        )
        self.calls.append("derive")
        out._obj.value = 31
        return ck.CKR_OK


@pytest.mark.parametrize(
    ("mode", "comparison"), (("normal", "match"), ("different-key", "mismatch"))
)
def test_group14_reference_is_checked_without_reading_the_derived_secret(mode, comparison):
    from pkcs11_check.testcases.characterization_disposable import probe_key_agreement as p

    assert hasattr(p, "test_dh_agreement_public_effect"), "Missing Group14 workflow"
    raw = DhModule("MODP-2048", mode)
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=7),
            sh=3,
            slot_id=7,
            has_mechanism=lambda _: True,
        )
    )
    receipts = []
    try:
        p.test_dh_agreement_public_effect(objects, lambda name, row: receipts.append(row))
    finally:
        objects.close()
    assert len(receipts) == 2 and all(map(valid_observation, receipts))
    primary, effect = receipts
    assert (primary["operation"], primary["mechanism"]) == ("C_DeriveKey", "CKM_DH_PKCS_DERIVE")
    assert effect["operation"] == "C_Encrypt"
    assert effect["oracle"]["comparison"] == comparison
    assert raw.calls == ["create", "derive", "init", "effect", ("destroy", 31), ("destroy", 19)]
