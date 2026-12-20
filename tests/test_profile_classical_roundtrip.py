"""One ordinary classical signature round trip through inert PKCS #11 calls."""

import ctypes
from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_MESSAGE = b"pkcs11-check positive XEdDSA signature v1"
_SIGNATURE = bytes(range(64))


class XEdSignatureDouble:
    def __init__(self, mode):
        self.mode = mode
        self.calls = []
        self.sign_mechanism = None

    def available_function_names(self):
        names = {
            "C_GenerateKeyPair",
            "C_GetMechanismInfo",
            "C_DestroyObject",
            "C_SignInit",
            "C_Sign",
            "C_VerifyInit",
            "C_Verify",
        }
        if self.mode == "missing-verify":
            names.remove("C_Verify")
        if self.mode == "missing-destroy":
            names.remove("C_DestroyObject")
        return names

    def C_GetMechanismInfo(self, slot, kind, output):  # noqa: N802
        assert (slot, kind) == (7, ck.CKM_EC_MONTGOMERY_KEY_PAIR_GEN)
        output._obj.flags = ck.CKF_GENERATE_KEY_PAIR
        return ck.CKR_OK

    def C_GenerateKeyPair(self, sh, mech, pub, pn, priv, sn, out_pub, out_priv):  # noqa: N802
        self.calls.append("generate")
        assert sh == 3 and mech._obj.mechanism == ck.CKM_EC_MONTGOMERY_KEY_PAIR_GEN
        assert mech._obj.ulParameterLen == 0 and not mech._obj.pParameter
        public = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in pub[:pn]}
        private = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in priv[:sn]}
        assert public == {
            ck.CKA_PRIVATE: b"\0",
            ck.CKA_TOKEN: b"\0",
            ck.CKA_VERIFY: b"\1",
            ck.CKA_EC_PARAMS: b"\x06\x03\x2b\x65\x6e",
        }
        assert private == {
            ck.CKA_TOKEN: b"\0",
            ck.CKA_PRIVATE: b"\0",
            ck.CKA_SENSITIVE: b"\1",
            ck.CKA_EXTRACTABLE: b"\0",
            ck.CKA_SIGN: b"\1",
        }
        if self.mode == "generate-refused":
            return ck.CKR_TEMPLATE_INCONSISTENT
        out_pub._obj.value = 19
        out_priv._obj.value = 31
        return ck.CKR_OK

    def _parameter(self, mech):
        structure = mech._obj
        assert structure.mechanism == ck.CKM_XEDDSA
        assert structure.ulParameterLen == ctypes.sizeof(ck.CK_XEDDSA_PARAMS)
        return ck.CK_XEDDSA_PARAMS.from_address(structure.pParameter)

    def C_SignInit(self, sh, mech, handle):  # noqa: N802
        self.calls.append("sign-init")
        assert (sh, handle) == (3, 31)
        assert self._parameter(mech).hash == ck.CKM_SHA512
        self.sign_mechanism = mech
        return ck.CKR_OK

    def C_Sign(self, sh, data, n, signature, length):  # noqa: N802
        self.calls.append("sign")
        assert sh == 3 and bytes(data[:n]) == _MESSAGE
        assert length._obj.value == len(signature) == 64
        if self.mode == "short-buffer":
            length._obj.value = 65
            return ck.CKR_BUFFER_TOO_SMALL
        n = 63 if self.mode == "short-signature" else 64
        signature[:n] = _SIGNATURE[:n]
        length._obj.value = n
        assert self.sign_mechanism is not None
        # The Verify init must get a fresh input structure, not the one
        # delivered to Sign init even if that call changed its fields.
        self._parameter(self.sign_mechanism).hash = ck.CKM_SHA256
        return ck.CKR_OK

    def C_VerifyInit(self, sh, mech, handle):  # noqa: N802
        self.calls.append("verify-init")
        assert (sh, handle) == (3, 19)
        assert self._parameter(mech).hash == ck.CKM_SHA512
        return ck.CKR_OK

    def C_Verify(self, sh, data, n, signature, width):  # noqa: N802
        self.calls.append("verify")
        assert sh == 3 and bytes(data[:n]) == _MESSAGE
        assert width == 64 and bytes(signature[:width]) == _SIGNATURE
        return ck.CKR_SIGNATURE_INVALID if self.mode == "verify-refused" else ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert sh == 3
        self.calls.append(("destroy", key))
        return ck.CKR_OK


@pytest.mark.parametrize(
    "mode,ops,terminal_ckr",
    [
        ("ok", ("C_GenerateKeyPair", "C_Sign", "C_Verify"), ck.CKR_OK),
        ("verify-refused", ("C_GenerateKeyPair", "C_Sign", "C_Verify"), ck.CKR_SIGNATURE_INVALID),
        ("generate-refused", ("C_GenerateKeyPair",), ck.CKR_TEMPLATE_INCONSISTENT),
        ("short-signature", ("C_GenerateKeyPair", "C_Sign"), ck.CKR_OK),
        ("short-buffer", ("C_GenerateKeyPair", "C_Sign"), ck.CKR_BUFFER_TOO_SMALL),
        ("missing-verify", (), None),
        ("missing-destroy", (), None),
    ],
)
def test_xeddsa_reports_production_and_same_provider_check_separately(mode, ops, terminal_ckr):
    from pkcs11_check.testcases.characterization_disposable import probe_classical_roundtrip as p

    provider = XEdSignatureDouble(mode)
    guard = SessionObjectGuard(provider, session=3, slot=7)
    objects = OwnedObjects(
        SimpleNamespace(raw=guard, sh=3, slot_id=7, has_mechanism=lambda _: True)
    )
    receipts = []
    record = lambda tag, row: receipts.append((tag, row))  # noqa: E731
    try:
        if mode.startswith("missing"):
            with pytest.raises(pytest.skip.Exception):
                p.test_xeddsa_x25519_roundtrip(objects, record)
        else:
            p.test_xeddsa_x25519_roundtrip(objects, record)
    finally:
        objects.close()
    measured = [row for tag, row in receipts if tag == OBSERVATION_PROPERTY]
    assert all(valid_observation(row) for row in measured)
    assert tuple(row["operation"] for row in measured) == ops
    if mode.startswith("missing"):
        [(tag, row)] = [(t, r) for t, r in receipts if t != OBSERVATION_PROPERTY]
        assert tag == "pkcs11_admission_v2" and row["operation_attempted"] is False
        assert row["prerequisite"] == (
            "C_Verify" if mode == "missing-verify" else "C_DestroyObject"
        )
    if mode.startswith("missing"):
        assert not provider.calls
        return
    assert measured[-1]["ckr"] == terminal_ckr
    if mode == "generate-refused":
        assert provider.calls == ["generate"]
        return
    if mode == "short-buffer":
        signature = measured[1]
        assert signature["context"]["cleanup_deferred_to_session_close"] is True
        assert signature["context"]["returned_length"] == 65
        assert guard.is_destroy_deferred(31)
        assert provider.calls == ["generate", "sign-init", "sign", ("destroy", 19)]
        return
    assert provider.calls[-2:] == [("destroy", 31), ("destroy", 19)]
    if not ops or ops[-1] != "C_Verify":
        assert "verify" not in provider.calls
        assert measured[1]["oracle"]["comparison"] == (
            "mismatch" if mode == "short-signature" else "not_applicable"
        )
        return
    assert measured[1]["oracle"]["comparison"] == "not_applicable"
    assert measured[2]["parameters"]["check_method"] == "same_provider_round_trip"
    assert measured[2]["parameters"]["digest_name"] == "sha512"
    assert measured[2]["oracle"]["comparison"] == ("match" if mode == "ok" else "not_applicable")
