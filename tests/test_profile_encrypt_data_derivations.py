"""Standard block-cipher derive shapes and opaque AES effects."""

import ctypes
import sys
from importlib.util import find_spec
from types import SimpleNamespace

import pytest
from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia, TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_PROBE = "pkcs11_check.testcases.characterization_disposable.probe_encrypt_data_derivations"

_FAMILIES = {
    "aes": (ck.CKK_AES, algorithms.AES, bytes(range(16)), 16, ck.CK_AES_CBC_ENCRYPT_DATA_PARAMS),
    "aria": (
        ck.CKK_ARIA,
        None,
        bytes(range(16)),
        16,
        ck.CK_ARIA_CBC_ENCRYPT_DATA_PARAMS,
    ),
    "camellia": (
        ck.CKK_CAMELLIA,
        Camellia,
        bytes(range(16)),
        16,
        ck.CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS,
    ),
    "des": (
        ck.CKK_DES,
        TripleDES,
        bytes.fromhex("133457799bbcdff1"),
        8,
        ck.CK_DES_CBC_ENCRYPT_DATA_PARAMS,
    ),
    "des3": (
        ck.CKK_DES3,
        TripleDES,
        bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123"),
        8,
        ck.CK_DES_CBC_ENCRYPT_DATA_PARAMS,
    ),
}


@pytest.mark.parametrize("family", tuple(_FAMILIES))
@pytest.mark.parametrize("mode", ("ecb", "cbc"))
def test_encrypt_data_dispatch_uses_exact_abi_and_independent_effect(family, mode):
    assert find_spec(_PROBE) is not None, "Missing block cipher encrypt-data workflow"
    from pkcs11_check.testcases.characterization_disposable import (
        probe_encrypt_data_derivations as p,
    )

    key_kind, algorithm, key, block, cbc_params = _FAMILIES[family]
    mechanism = getattr(ck, f"CKM_{family.upper()}_{mode.upper()}_ENCRYPT_DATA")
    public = bytes(range(32, 48))
    iv = bytes(range(80, 80 + block)) if mode == "cbc" else b""
    if family == "aria":
        rfc_input = bytes.fromhex("00112233445566778899aabbccddeeff")
        public = bytes(a ^ b for a, b in zip(rfc_input, iv, strict=True)) if iv else rfc_input

    class Module:
        def __init__(self):
            self.calls = []

        def available_function_names(self):
            return {name for name in dir(self) if name.startswith("C_")}

        def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
            assert slot == 7 and kind in (mechanism, ck.CKM_AES_ECB)
            ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 16
            ptr._obj.flags = ck.CKF_DERIVE if kind == mechanism else ck.CKF_ENCRYPT
            return ck.CKR_OK

        def C_CreateObject(self, sh, attrs, count, out):  # noqa: N802
            assert sh == 3
            f = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
            assert int.from_bytes(f[ck.CKA_KEY_TYPE], sys.byteorder) == key_kind
            assert f[ck.CKA_TOKEN] == f[ck.CKA_PRIVATE] == f[ck.CKA_EXTRACTABLE] == b"\0"
            assert f[ck.CKA_SENSITIVE] == f[ck.CKA_DERIVE] == b"\1"
            assert f[ck.CKA_VALUE] == key
            self.calls.append("create")
            out._obj.value = 19
            return ck.CKR_OK

        def C_DeriveKey(self, sh, ref, base, attrs, count, out):  # noqa: N802
            m = ref._obj
            assert (sh, base, m.mechanism) == (3, 19, mechanism)
            f = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
            assert ck.CKA_VALUE not in f
            assert f[ck.CKA_SENSITIVE] == b"\1" and f[ck.CKA_EXTRACTABLE] == b"\0"
            assert int.from_bytes(f[ck.CKA_VALUE_LEN], sys.byteorder) == 16
            if mode == "cbc":
                assert m.ulParameterLen == ctypes.sizeof(cbc_params)
                params = cbc_params.from_address(m.pParameter)
                assert bytes(params.iv) == iv
                actual = ctypes.string_at(params.pData, params.length)
            else:
                assert m.ulParameterLen == ctypes.sizeof(ck.CK_KEY_DERIVATION_STRING_DATA)
                params = ck.CK_KEY_DERIVATION_STRING_DATA.from_address(m.pParameter)
                actual = ctypes.string_at(params.pData, params.ulLen)
            assert actual == public
            if algorithm is None:
                self.output = bytes.fromhex("d718fbd6ab644c739da95f3be6451778")
            else:
                oracle_key = key * 3 if family == "des" else key
                worker = Cipher(
                    algorithm(oracle_key),
                    modes.CBC(iv) if iv else modes.ECB(),  # nosec B305
                ).encryptor()
                self.output = worker.update(actual) + worker.finalize()
            out._obj.value = 31
            self.calls.append("derive")
            return ck.CKR_OK

        def C_EncryptInit(self, sh, mech, handle):  # noqa: N802
            assert (sh, mech._obj.mechanism, handle) == (3, ck.CKM_AES_ECB, 31)
            self.calls.append("init")
            return ck.CKR_OK

        def C_Encrypt(self, sh, data, n, out, length):  # noqa: N802
            assert (sh, n, length._obj.value) == (3, 16, 16)
            worker = Cipher(algorithms.AES(self.output), modes.ECB()).encryptor()  # nosec B305
            out[:16] = worker.update(bytes(data[:16])) + worker.finalize()
            self.calls.append("effect")
            return ck.CKR_OK

        def C_DestroyObject(self, sh, handle):  # noqa: N802
            assert sh == 3 and handle in (19, 31)
            self.calls.append(("destroy", handle))
            return ck.CKR_OK

    raw = Module()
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
        p.test_encrypt_data_derivation_public_effect(
            objects, lambda name, row: receipts.append(row), family, mode
        )
    finally:
        objects.close()
    assert len(receipts) == 2 and all(map(valid_observation, receipts))
    assert receipts[0]["operation"] == "C_DeriveKey" and receipts[0]["mechanism"] == str(mechanism)
    assert (
        receipts[1]["operation"] == "C_Encrypt" and receipts[1]["oracle"]["comparison"] == "match"
    )
    assert receipts[1]["parameters"]["check_method"] == (
        "known_answer" if family == "aria" else "independent_implementation"
    )
    assert raw.calls == ["create", "derive", "init", "effect", ("destroy", 31), ("destroy", 19)]
