"""Generated session keys keep their own receipts and verified use, if available."""

import ctypes
import hmac
import sys
from importlib.util import find_spec
from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_PROBE = "pkcs11_check.testcases.characterization_disposable.probe_key_generation"


class Module:
    def __init__(self, mode):
        self.mode = mode
        self.calls = []
        self.ready = None

    def available_function_names(self):
        return {name for name in dir(self) if name.startswith("C_")}

    def C_GetMechanismInfo(self, slot, mechanism, ptr):  # noqa: N802
        assert slot == 7
        ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 32
        if mechanism == ck.CKM_GENERIC_SECRET_KEY_GEN:
            ptr._obj.flags = ck.CKF_GENERATE
        else:
            assert mechanism == ck.CKM_SHA256_HMAC
            ptr._obj.flags = (
                ck.CKF_SIGN if self.mode == "missing-verify-flag" else ck.CKF_SIGN | ck.CKF_VERIFY
            )
        return ck.CKR_OK

    def C_GenerateKey(self, sh, mechanism, attrs, count, out):  # noqa: N802
        assert sh == 3 and mechanism._obj.mechanism == ck.CKM_GENERIC_SECRET_KEY_GEN
        assert not mechanism._obj.pParameter and not mechanism._obj.ulParameterLen
        fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
        assert ck.CKA_VALUE not in fields
        assert int.from_bytes(fields[ck.CKA_VALUE_LEN], sys.byteorder) == 32
        assert fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == fields[ck.CKA_EXTRACTABLE] == b"\0"
        assert fields[ck.CKA_SIGN] == fields[ck.CKA_VERIFY] == fields[ck.CKA_SENSITIVE] == b"\1"
        self.calls.append("generate")
        if self.mode == "generation-refusal":
            return ck.CKR_TEMPLATE_INCONSISTENT
        out._obj.value = 19
        return ck.CKR_OK

    def C_GetAttributeValue(self, sh, key, attrs, count):  # noqa: N802
        assert (sh, key) == (3, 19)
        self.calls.append("read")
        outputs = {
            ck.CKA_KEY_TYPE: int(ck.CKK_GENERIC_SECRET).to_bytes(
                ctypes.sizeof(ck.CK_ULONG), sys.byteorder
            ),
            ck.CKA_VALUE_LEN: (31 if self.mode == "wrong-width" else 32).to_bytes(
                ctypes.sizeof(ck.CK_ULONG), sys.byteorder
            ),
        }
        for a in attrs[:count]:
            assert a.type in outputs
            value = outputs[a.type]
            if a.pValue:
                ctypes.memmove(a.pValue, value, len(value))
            a.ulValueLen = len(value)
        return ck.CKR_OK

    def C_SignInit(self, sh, packed, key):  # noqa: N802
        assert (sh, packed._obj.mechanism, key) == (3, ck.CKM_SHA256_HMAC, 19)
        self.calls.append("sign-init")
        self.ready = "sign"
        return ck.CKR_OK

    def C_Sign(self, sh, msg, length, out, out_len):  # noqa: N802
        assert sh == 3 and self.ready == "sign" and out_len._obj.value == 32
        self.calls.append("sign")
        out[:32] = hmac.digest(b"public-test-double-key", bytes(msg[:length]), "sha256")
        out_len._obj.value = 32
        return ck.CKR_OK

    def C_VerifyInit(self, sh, packed, key):  # noqa: N802
        assert (sh, packed._obj.mechanism, key) == (3, ck.CKM_SHA256_HMAC, 19)
        self.calls.append("verify-init")
        self.ready = "verify"
        return ck.CKR_OK

    def C_Verify(self, sh, msg, n, signature, width):  # noqa: N802
        assert sh == 3 and self.ready == "verify" and width == 32
        assert bytes(signature[:width]) == hmac.digest(
            b"public-test-double-key", bytes(msg[:n]), "sha256"
        )
        self.calls.append("verify")
        return ck.CKR_SIGNATURE_INVALID if self.mode == "verify-refusal" else ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert (sh, key) == (3, 19)
        self.calls.append("destroy")
        return ck.CKR_OK


def _exercise(mode):
    assert find_spec(_PROBE) is not None, "Missing generated-key workflow"
    from pkcs11_check.testcases.characterization_disposable import probe_key_generation as p

    raw = Module(mode)
    session = SimpleNamespace(
        raw=SessionObjectGuard(raw, session=3, slot=7),
        sh=3,
        slot_id=7,
        has_mechanism=lambda _: True,
    )
    objects = OwnedObjects(session)
    records = []
    try:
        p.test_generated_secret_key_workflow(
            objects, lambda k, v: records.append([k, v]), "generic"
        )
    finally:
        objects.close()
    assert all(
        valid_observation(row) for tag, row in records if tag == "pkcs11_characterization_v2"
    )
    return raw, [row for tag, row in records if tag == "pkcs11_characterization_v2"]


@pytest.mark.parametrize("mode, expected", [("ok", "match"), ("wrong-width", "mismatch")])
def test_generation_readback_and_actual_roundtrip_are_separate(mode, expected):
    raw, rows = _exercise(mode)
    keep = [r for r in rows if r["operation"] != "C_GetAttributeValue"]
    assert [r["operation"] for r in keep] == ["C_GenerateKey", "C_Sign", "C_Verify"]
    assert keep[0]["ckr"] == ck.CKR_OK
    assert keep[-1]["oracle"]["comparison"] == "match"
    assert keep[-1]["parameters"]["check_method"] == "same_provider_round_trip"
    meta = next(r for r in rows if r["operation"] == "C_GetAttributeValue")
    assert meta["oracle"]["comparison"] == expected
    assert meta["context"]["observed_key_bits"] == (248 if mode == "wrong-width" else 256)
    assert raw.calls[-5:] == ["sign-init", "sign", "verify-init", "verify", "destroy"]
    assert "public-test-double-key" not in repr(rows)


def test_refused_verify_does_not_change_successful_generation_or_sign():
    _, rows = _exercise("verify-refusal")
    assert rows[-2]["operation"] == "C_Sign" and rows[-2]["ckr"] == ck.CKR_OK
    assert rows[-1]["operation"] == "C_Verify" and rows[-1]["ckr"] == ck.CKR_SIGNATURE_INVALID


def test_missing_verify_flag_keeps_completed_prefix_without_dispatch():
    raw, rows = _exercise("missing-verify-flag")
    assert rows[-1]["operation"] == "C_Sign" and rows[-1]["ckr"] == ck.CKR_OK
    assert "verify-init" not in raw.calls and raw.calls[-1] == "destroy"


def test_refused_generation_does_not_claim_metadata_or_use():
    raw, rows = _exercise("generation-refusal")
    assert len(rows) == 1 and rows[0]["operation"] == "C_GenerateKey"
    assert rows[0]["ckr"] == ck.CKR_TEMPLATE_INCONSISTENT
    assert raw.calls == ["generate"]
