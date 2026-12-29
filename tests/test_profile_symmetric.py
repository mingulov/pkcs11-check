"""Profile symmetric directions, parameter forms and external positive checks."""

import ctypes
from types import SimpleNamespace

import pytest
from cryptography.hazmat.decrepit.ciphers.modes import OFB
from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard


class Raw:
    def __init__(self, mode):
        self.mode = mode
        self.calls = []
        self.key = None

    def available_function_names(self) -> set[str]:
        return {
            "C_CreateObject",
            "C_DestroyObject",
            "C_SignInit",
            "C_Sign",
            "C_VerifyInit",
            "C_Verify",
        }

    def C_CreateObject(self, sh, ptr, n, out):  # noqa: N802
        self.calls.append("create")
        fields = {v.type: v for v in ptr[:n]}
        field = fields[ck.CKA_VALUE]
        self.key = ctypes.string_at(field.pValue, field.ulValueLen)
        self.key_type = ctypes.cast(
            fields[ck.CKA_KEY_TYPE].pValue, ctypes.POINTER(ck.CK_ULONG)
        ).contents.value
        if self.mode == "failed-import":
            return ck.CKR_TEMPLATE_INCOMPLETE
        out._obj.value = 27
        return ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert (sh, key) == (3, 27)
        self.calls.append("destroy")
        return 0

    def _init(self, sh, mech, key):
        self.calls.append("init")
        assert sh == 3 and key == 27
        self.mech = mech._obj
        return ck.CKR_FUNCTION_NOT_SUPPORTED if self.mode == "init-refusal" else 0

    C_EncryptInit = C_DecryptInit = C_SignInit = C_VerifyInit = _init

    def _crypt(self, data, n, out, count, encrypt):
        self.calls.append("encrypt" if encrypt else "decrypt")
        assert out is not None
        m = self.mech
        if self.mode == "error":
            return ck.CKR_DEVICE_ERROR
        if self.mode == "refusal":
            return ck.CKR_MECHANISM_PARAM_INVALID
        iv = ctypes.string_at(m.pParameter, m.ulParameterLen)
        if m.mechanism == ck.CKM_CHACHA20:
            params = ctypes.cast(m.pParameter, ck.CK_CHACHA20_PARAMS_PTR).contents
            assert params.blockCounterBits == 32 and params.ulNonceBits == 96
            nonce = ctypes.string_at(params.pBlockCounter, 4) + ctypes.string_at(params.pNonce, 12)
            assert nonce[:4] == b"\x01\0\0\0"
            cipher = Cipher(algorithms.ChaCha20(self.key, nonce), None)
        else:
            mode = {ck.CKM_AES_XTS: modes.XTS, ck.CKM_AES_OFB: OFB}[m.mechanism](iv)
            cipher = Cipher(algorithms.AES(self.key), mode)
        worker = cipher.encryptor() if encrypt else cipher.decryptor()
        value = worker.update(bytes(data[:n])) + worker.finalize()
        assert len(value) <= count._obj.value
        out[: len(value)] = value if self.mode != "bad" else bytes(len(value))
        count._obj.value = len(value)
        return 0

    def C_Encrypt(self, sh, data, n, out, count):  # noqa: N802
        return self._crypt(data, n, out, count, True)

    def C_Decrypt(self, sh, data, n, out, count):  # noqa: N802
        return self._crypt(data, n, out, count, False)

    def _tag(self, message):
        m = self.mech
        if m.mechanism == ck.CKM_AES_GMAC:
            if m.ulParameterLen == 12:
                iv = ctypes.string_at(m.pParameter, 12)
            else:
                params = ctypes.cast(m.pParameter, ck.CK_AES_GCM_PARAMS_PTR).contents
                assert not params.pAAD and params.ulTagBits == 128
                iv = ctypes.string_at(params.pIv, params.ulIvLen)
            return AESGCM(self.key).encrypt(iv, b"", message)
        if m.mechanism in (ck.CKM_AES_MAC, ck.CKM_AES_MAC_GENERAL):
            cipher = Cipher(algorithms.AES(self.key), modes.CBC(bytes(16))).encryptor()
            full = (cipher.update(message) + cipher.finalize())[-16:]
        else:
            mac = cmac.CMAC(algorithms.AES(self.key))
            mac.update(message)
            full = mac.finalize()
        if m.ulParameterLen:
            length = ctypes.cast(m.pParameter, ctypes.POINTER(ck.CK_ULONG)).contents.value
            return full[:length]
        return full[:8] if m.mechanism == ck.CKM_AES_MAC else full

    def C_Sign(self, sh, data, n, out, count):  # noqa: N802
        self.calls.append("sign")
        tag = self._tag(bytes(data[:n]))
        assert len(tag) == count._obj.value
        out[: len(tag)] = tag if self.mode != "bad" else bytes(len(tag))
        count._obj.value = len(tag)
        return 0

    def C_Verify(self, sh, data, n, tag, length):  # noqa: N802
        self.calls.append("verify")
        assert self._tag(bytes(data[:n])) == bytes(tag[:length])
        return ck.CKR_SIGNATURE_INVALID if self.mode == "bad" else ck.CKR_OK


def measure(name, direction, mode="ok"):
    from pkcs11_check.testcases.characterization_disposable import probe_symmetric as p

    raw = Raw(mode)
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=1), sh=3, has_mechanism=lambda _: True
        )
    )
    values = []
    selector = (
        p.test_symmetric_positive
        if direction in ("encrypt", "decrypt")
        else p.test_block_mac_positive
    )
    try:
        try:
            selector(objects, lambda k, v: values.append((k, v)), name, direction)
        except pytest.skip.Exception:
            assert mode == "failed-import"
    finally:
        objects.close()
    [(key, item)] = values
    assert key == "pkcs11_characterization_v2" and valid_observation(item)
    assert raw.key.hex() not in repr(item)
    return raw, item


@pytest.mark.parametrize(
    "name,key_type",
    [("aes_ofb", ck.CKK_AES), ("aes_xts", ck.CKK_AES_XTS), ("chacha20", ck.CKK_CHACHA20)],
)
@pytest.mark.parametrize("direction", ("encrypt", "decrypt"))
def test_cipher_directions_are_checked_against_distinct_reference_inputs(name, key_type, direction):
    raw, item = measure(name, direction)
    assert raw.key_type == key_type and raw.calls == ["create", "init", direction, "destroy"]
    assert item["oracle"]["comparison"] == "match"
    assert item["parameters"]["key_bits"] == len(raw.key) * 8
    assert item["parameters"]["check_method"] == "known_answer"
    assert item["mechanism"] == "CKM_" + name.upper()
    _, bad = measure(name, direction, "bad")
    assert bad["oracle"]["comparison"] == "mismatch"


@pytest.mark.parametrize(
    "name",
    ("aes_mac", "aes_mac_general", "aes_cmac", "aes_cmac_general", "aes_gmac", "aes_gmac_iv"),
)
@pytest.mark.parametrize("direction", ("sign", "verify"))
def test_mac_verification_receives_the_external_answer_and_exact_form(name, direction):
    raw, item = measure(name, direction)
    assert raw.calls == ["create", "init", direction, "destroy"]
    assert item["oracle"]["comparison"] == "match"
    expected_method = "known_answer" if name.startswith("aes_mac") else "independent_implementation"
    assert item["parameters"]["check_method"] == expected_method
    if name.startswith("aes_gmac"):
        assert item["parameters"]["iv_length"] == 12
        assert item["parameters"]["mode"] == ("iv-bytes" if name.endswith("_iv") else "gcm-params")
    _, bad = measure(name, direction, "bad")
    assert bad["parameters"] == item["parameters"]
    if direction == "sign":
        assert bad["oracle"]["comparison"] == "mismatch"
    else:
        assert bad["ckr"] == ck.CKR_SIGNATURE_INVALID


def test_symmetric_families_require_explicit_public_inputs_and_keep_stages():
    from pkcs11_check.testcases.characterization_disposable import probe_symmetric as p

    assert {
        "des_ecb",
        "des3_cbc_pad",
        "aria_ecb",
        "camellia_cbc",
        "camellia_ctr",
        "aes_cfb1",
        "aes_cfb128",
        "aes_cfb8",
        "aes_ofb",
        "aes_xts",
        "chacha20",
    } <= set(p.CIPHERS)
    assert {
        "des3_cmac",
        "des3_mac_general",
        "aria_mac",
        "camellia_mac",
        "poly1305",
        "aes_gmac",
        "aes_cmac",
    } <= set(p.MACS)
    for name in p.CIPHERS:
        raw, item = measure(name, "decrypt", "init-refusal")
        assert raw.calls == ["create", "init", "destroy"]
        assert (
            item["context"]["returned_stage"] == "C_DecryptInit" and item["behavior"] == "refused"
        )
    for name in p.MACS:
        raw, item = measure(name, "sign", "init-refusal")
        assert item["context"]["returned_stage"] == "C_SignInit"
    raw, item = measure("aes_ofb", "encrypt", "failed-import")
    # The second one with a label, which such a code may ask for.
    assert raw.calls == ["create", "create"] and item["operation"] == "C_CreateObject"
    _, item = measure("aes_ofb", "decrypt", "refusal")
    assert item["ckr"] == 0x71 and item["context"]["returned_stage"] == "C_Decrypt"
    with pytest.raises(CkrAssertionError):
        measure("aes_xts", "decrypt", "error")


@pytest.mark.parametrize("name", ["aes_cmac", "aes_gmac", "poly1305"])
def test_missing_host_mac_implementation_stops_before_key_import(monkeypatch, name):
    from cryptography.exceptions import UnsupportedAlgorithm

    from pkcs11_check.testcases.characterization_disposable import probe_symmetric as p

    def unavailable(*args):
        raise UnsupportedAlgorithm("missing on this host")

    monkeypatch.setattr(p, "AESGCM", unavailable)
    monkeypatch.setattr(p.cmac, "CMAC", unavailable)
    monkeypatch.setattr(p, "Poly1305", SimpleNamespace(generate_tag=unavailable))
    raw = Raw("ok")
    values = []
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=1), sh=3, has_mechanism=lambda _: True
        )
    )
    with pytest.raises(pytest.skip.Exception):
        p.test_block_mac_positive(objects, lambda k, v: values.append((k, v)), name, "verify")
    assert raw.calls == []
    [(tag, receipt)] = values
    assert tag == "pkcs11_admission_v2" and receipt["reason"] == "host_oracle_unavailable"
    assert receipt["operation"] == "C_Verify" and receipt["mechanism"] == "CKM_" + name.upper()


@pytest.mark.parametrize(
    "name", ["camellia_cbc_pad", "aria_cbc_pad", "des_cbc_pad", "des3_cbc_pad"]
)
def test_padding_capacity_uses_its_own_result_and_cleans_up_pending_operations(name):
    from pkcs11_check.testcases.characterization_disposable import probe_symmetric as p

    case = p._cipher(name)
    exact = len(case.answer)
    upper = exact + case.iv_length

    class Padded(Raw):
        pending = False

        def C_Encrypt(self, sh, data, n, out, length):  # noqa: N802
            assert bytes(data[:n]) == case.message
            assert self.mech.mechanism == case.mechanism
            capacity = length._obj.value
            self.calls.append(capacity)
            if capacity == exact:
                self.pending = True
                length._obj.value = n + case.iv_length
                return ck.CKR_BUFFER_TOO_SMALL
            self.pending = False
            length._obj.value = exact
            out[:exact] = case.answer if self.mode == "ok" else bytes(exact)
            return ck.CKR_OK

        def C_DestroyObject(self, sh, key):  # noqa: N802
            assert not self.pending
            return super().C_DestroyObject(sh, key)

    for mode in ("ok", "wrong"):
        for compact in (True, False):
            raw = Padded(mode)
            objects = OwnedObjects(
                SimpleNamespace(
                    raw=SessionObjectGuard(raw, session=3, slot=1),
                    sh=3,
                    has_mechanism=lambda _: True,
                )
            )
            values = []
            try:
                if compact:
                    p.test_symmetric_positive(
                        objects, lambda _, v: values.append(v), name, "encrypt"
                    )
                else:
                    p.test_padded_encryption_upper_bound(
                        objects, lambda _, v: values.append(v), name
                    )
            finally:
                objects.close()
            [item] = values
            assert valid_observation(item)
            facts = item["context"]
            assert item["parameters"]["output_capacity"] == (exact if compact else upper)
            if compact:
                assert raw.calls == ["create", "init", exact, 64, "destroy"]
                assert (
                    item["ckr"] == ck.CKR_BUFFER_TOO_SMALL
                    and facts["returned_length"] == len(case.message) + case.iv_length
                )
                assert facts["cleanup_length"] == exact and facts["cleanup_ckr"] == 0
                assert item["oracle"]["comparison"] == "not_applicable"
            else:
                assert raw.calls == ["create", "init", upper, "destroy"]
                assert item["ckr"] == 0 and facts["returned_length"] == exact
                assert item["oracle"]["comparison"] == ("match" if mode == "ok" else "mismatch")
