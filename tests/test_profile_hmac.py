"""The MAC input shape and result refer to the same owned operation."""

import ctypes
import hashlib
import hmac
from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard


class Mac:
    def __init__(self, mode):
        self.mode = mode
        self.operations = []

    def available_function_names(self) -> set[str]:
        return {
            "C_CreateObject",
            "C_DestroyObject",
            "C_SignInit",
            "C_Sign",
            "C_VerifyInit",
            "C_Verify",
        }

    def C_CreateObject(self, sh, attrs, n, out):  # noqa: N802
        item = next(a for a in attrs[:n] if a.type == ck.CKA_VALUE)
        self.key = ctypes.string_at(item.pValue, item.ulValueLen)
        if self.mode == "import":
            return ck.CKR_TEMPLATE_INCONSISTENT
        out._obj.value = 4
        return ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        self.operations.append("destroy")
        assert sh == 7 and key == 4
        return ck.CKR_OK

    def C_SignInit(self, sh, m, key):  # noqa: N802
        self.operations.append("init")
        assert (sh, key) == (7, 4)
        self.mechanism = m._obj.mechanism
        self.width = None
        if m._obj.ulParameterLen:
            assert m._obj.ulParameterLen == ctypes.sizeof(ck.CK_ULONG)
            self.width = ctypes.cast(m._obj.pParameter, ctypes.POINTER(ck.CK_ULONG)).contents.value
        return ck.CKR_KEY_SIZE_RANGE if self.mode == "short-key" else ck.CKR_OK

    C_VerifyInit = C_SignInit

    def _expected(self, data, n):
        self.message = bytes(data[:n])
        from pkcs11_check.raw.metadata_std import MECHANISM_NAMES

        name = MECHANISM_NAMES[self.mechanism].removeprefix("CKM_").split("_HMAC")[0]
        if name.startswith("BLAKE2B_"):
            width = int(name.rsplit("_", 1)[1]) // 8
            return hmac.new(
                self.key, self.message, lambda msg=b"": hashlib.blake2b(msg, digest_size=width)
            ).digest()[: self.width]
        return hmac.digest(self.key, self.message, name.lower().replace("sha_1", "sha1"))[
            : self.width
        ]

    def C_Sign(self, sh, data, n, out, length):  # noqa: N802
        self.operations.append("sign")
        if self.mode == "device":
            return ck.CKR_DEVICE_ERROR
        tag = self._expected(data, n)
        assert length._obj.value == len(tag)
        out[: len(tag)] = tag if self.mode != "bad" else bytes(len(tag))
        length._obj.value = len(tag)
        return ck.CKR_OK

    def C_Verify(self, sh, data, n, sig, length):  # noqa: N802
        self.operations.append("verify")
        expected = self._expected(data, n)
        assert bytes(sig[:length]) == expected
        return ck.CKR_SIGNATURE_INVALID if self.mode == "bad" else ck.CKR_OK


def measure(name, mode="ok"):
    from pkcs11_check.testcases.characterization_disposable import probe_hmac

    raw = Mac(mode)
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=7, slot=3), sh=7, has_mechanism=lambda _: True
        )
    )
    values = []
    try:
        try:
            probe_hmac.test_hmac_shapes(objects, lambda k, v: values.append((k, v)), name)
        except pytest.skip.Exception:
            assert mode == "import"
    finally:
        objects.close()
    [(key, item)] = values
    assert key == "pkcs11_characterization_v2" and valid_observation(item)
    return raw, item


@pytest.mark.parametrize(
    "hash_name,width", [("sha224", 28), ("sha256", 32), ("sha384", 48), ("sha512", 64)]
)
@pytest.mark.parametrize("direction", ["sign", "verify"])
def test_digest_width_and_long_rfc_inputs_are_distinct(hash_name, width, direction):
    short, a = measure(f"{hash_name}-width-{direction}")
    long, b = measure(f"{hash_name}-case6-{direction}")
    assert short.key == bytes([11]) * width and short.message == b"Hi There"
    assert (
        long.key == bytes([170]) * 131
        and long.message == b"Test Using Larger Than Block-Size Key - Hash Key First"
    )
    assert len(long.message) == 54
    assert a["oracle"]["id"] != b["oracle"]["id"]
    for raw, obs in ((short, a), (long, b)):
        assert raw.operations == ["init", direction, "destroy"]
        assert obs["parameters"]["key_bits"] == len(raw.key) * 8
        assert obs["parameters"]["message_length"] == len(raw.message)
        assert obs["parameters"]["tag_bits"] == width * 8
        assert obs["parameters"]["check_method"] == "independent_implementation"
        assert obs["oracle"]["comparison"] == "match"
        assert raw.key.hex() not in repr(obs)


@pytest.mark.parametrize("name", ["sha_1", "sha224", "sha512_224", "sha3_256", "blake2b_384"])
@pytest.mark.parametrize("direction", ["sign", "verify"])
def test_general_mac_truncates_external_reference_and_preserves_ckr(name, direction):
    raw, item = measure(f"{name}-general-{direction}")
    assert raw.width < len(raw.key) and item["oracle"]["comparison"] == "match"
    assert item["parameters"]["tag_bits"] == raw.width * 8
    raw, obs = measure(f"{name}-general-{direction}", "bad")
    assert item["parameters"]["check_method"] == "independent_implementation"
    assert obs["parameters"] == item["parameters"]
    if direction == "sign":
        assert obs["ckr"] == 0 and obs["oracle"]["comparison"] == "mismatch"
    else:
        assert obs["ckr"] == ck.CKR_SIGNATURE_INVALID and obs["behavior"] == "rejected"


def test_hmac_import_sign_init_and_data_are_not_interchangeable():
    raw, obs = measure("sha256-width-sign", "import")
    assert obs["operation"] == "C_CreateObject" and not raw.operations
    raw, obs = measure("sha256-width-sign", "short-key")
    assert (
        raw.operations == ["init", "destroy"] and obs["context"]["returned_stage"] == "C_SignInit"
    )
    assert obs["behavior"] == "rejected" and obs["ckr"] == ck.CKR_KEY_SIZE_RANGE
    with pytest.raises(CkrAssertionError):
        measure("sha256-width-sign", "device")
