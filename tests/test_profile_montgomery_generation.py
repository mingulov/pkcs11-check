"""Provider-free generated Montgomery public-only agreement controls."""

import ctypes
from importlib.util import find_spec
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric import x448, x25519

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from tests.test_profile_key_agreement import Module

_PROBE = "pkcs11_check.testcases.characterization_disposable.probe_montgomery_generation"


class GeneratedDouble(Module):
    def C_GetMechanismInfo(self, slot, mechanism, ptr):  # noqa: N802
        if mechanism == ck.CKM_ECDH1_DERIVE:
            if self.mode == "derive-info-error":
                return ck.CKR_DEVICE_ERROR
            if self.mode == "flags-unproven":
                return ck.CKR_OK  # No delivery claims from the metadata buffer.
            if self.mode == "derive-flag-absent":
                rv = super().C_GetMechanismInfo(slot, mechanism, ptr)
                ptr._obj.flags = 0
                return rv
        if mechanism != ck.CKM_EC_MONTGOMERY_KEY_PAIR_GEN:
            return super().C_GetMechanismInfo(slot, mechanism, ptr)
        assert slot == 7
        ptr._obj.flags = ck.CKF_GENERATE_KEY_PAIR
        ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 255 if self.curve == "X25519" else 448
        return ck.CKR_OK

    def C_GenerateKeyPair(self, sh, mech, pub, np, priv, ns, public, private):  # noqa: N802
        assert (sh, mech._obj.mechanism) == (3, ck.CKM_EC_MONTGOMERY_KEY_PAIR_GEN)
        assert not mech._obj.pParameter and mech._obj.ulParameterLen == 0
        pubattrs, privattrs = (
            {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in values[:count]}
            for values, count in ((pub, np), (priv, ns))
        )
        for form in (pubattrs, privattrs):
            assert form[ck.CKA_TOKEN] == form[ck.CKA_PRIVATE] == b"\0"
            assert ck.CKA_VALUE not in form
        assert privattrs[ck.CKA_DERIVE] == privattrs[ck.CKA_SENSITIVE] == b"\1"
        assert privattrs[ck.CKA_EXTRACTABLE] == b"\0"
        is255 = self.curve == "X25519"
        assert pubattrs[ck.CKA_EC_PARAMS] == bytes.fromhex("06032b656e" if is255 else "06032b656f")
        self.secret = bytes(range(1, 33 if is255 else 57))
        cls = x25519.X25519PrivateKey if is255 else x448.X448PrivateKey
        self.point = cls.from_private_bytes(self.secret).public_key().public_bytes_raw()
        public._obj.value = 20
        private._obj.value = 19
        self.calls.append("generate")
        return ck.CKR_OK

    def C_GetAttributeValue(self, sh, key, attrs, count):  # noqa: N802
        assert (sh, key) == (3, 20)
        kinds = [entry.type for entry in attrs[:count]]
        if kinds == [ck.CKA_CLASS, ck.CKA_KEY_TYPE]:
            self.calls.append("identity")
            for attr, value in zip(
                attrs[:count],
                (
                    ck.CKO_PRIVATE_KEY if self.mode == "not-public" else ck.CKO_PUBLIC_KEY,
                    ck.CKK_EC_MONTGOMERY,
                ),
                strict=True,
            ):
                assert attr.ulValueLen == ctypes.sizeof(ck.CK_ULONG)
                ctypes.cast(attr.pValue, ctypes.POINTER(ck.CK_ULONG)).contents.value = value
        else:
            assert kinds == [ck.CKA_EC_POINT] and self.mode != "not-public"
            self.calls.append("point")
            assert attrs[0].ulValueLen == len(self.point)
            if self.mode == "point-refused":
                return ck.CKR_ATTRIBUTE_TYPE_INVALID
            if self.mode == "point-buffer-too-small":
                attrs[0].ulValueLen += 2
                return ck.CKR_BUFFER_TOO_SMALL
            ctypes.memmove(attrs[0].pValue, self.point, len(self.point))
        return ck.CKR_OK

    def C_DeriveKey(self, sh, packed, base, attrs, count, out):  # noqa: N802
        params = ck.CK_ECDH1_DERIVE_PARAMS.from_address(packed._obj.pParameter)
        peer = ctypes.string_at(params.pPublicData, params.ulPublicDataLen)
        assert peer == bytes.fromhex(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
            if self.curve == "X25519"
            else (
                "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430"
                "27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"
            )
        )
        return super().C_DeriveKey(sh, packed, base, attrs, count, out)

    def C_DestroyObject(self, sh, key):  # noqa: N802
        if key == 20:
            assert sh == 3
            self.calls.append(("destroy", key))
            return ck.CKR_OK
        return super().C_DestroyObject(sh, key)


@pytest.mark.parametrize(
    ("curve", "mode", "comparison"),
    (
        ("X25519", "ok", "match"),
        ("X448", "ok", "match"),
        ("X448", "wrong-end", "mismatch"),
        ("X25519", "point-refused", None),
        ("X448", "point-buffer-too-small", None),
        ("X25519", "not-public", None),
        ("X25519", "gen-only", None),
        ("X448", "derive-flag-absent", None),
        ("X25519", "flags-unproven", None),
    ),
)
def test_generated_montgomery_proves_public_only_and_checks_the_derived_effect(
    curve, mode, comparison
):
    assert find_spec(_PROBE) is not None, "Missing generated Montgomery positive workflow"
    from pkcs11_check.testcases.characterization_disposable import probe_montgomery_generation as p

    raw = GeneratedDouble(curve, mode)
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=7),
            sh=3,
            slot_id=7,
            has_mechanism=lambda name: (
                mode != "gen-only" or name == "CKM_EC_MONTGOMERY_KEY_PAIR_GEN"
            ),
        )
    )
    receipts = []
    try:
        if mode == "not-public":
            with pytest.raises(AdmissionError, match="expected public key"):
                p.test_generated_montgomery_agreement(
                    objects, lambda _, row: receipts.append(row), curve
                )
        else:
            p.test_generated_montgomery_agreement(
                objects, lambda _, row: receipts.append(row), curve
            )
    finally:
        objects.close()

    assert all(map(valid_observation, receipts))
    assert receipts[0]["operation"] == "C_GenerateKeyPair"
    assert receipts[0]["oracle"]["comparison"] == "not_applicable"
    if mode == "not-public":
        assert raw.calls == ["generate", "identity", ("destroy", 19), ("destroy", 20)]
        assert len(receipts) == 1
    elif mode in ("gen-only", "derive-flag-absent", "flags-unproven"):
        reason = {
            "gen-only": "mechanism-not-advertised",
            "derive-flag-absent": "flag-not-advertised",
            "flags-unproven": "flags-unproven",
        }[mode]
        assert raw.calls == ["generate", ("destroy", 19), ("destroy", 20)]
        assert receipts[0]["context"]["effect"] == reason
        assert len(receipts) == 1
    elif mode in ("point-refused", "point-buffer-too-small"):
        assert raw.calls == [
            "generate",
            "identity",
            "identity",
            "point",
            ("destroy", 19),
            ("destroy", 20),
        ]
        assert receipts[1]["operation"] == "C_GetAttributeValue"
        assert receipts[1]["ckr"] == (
            ck.CKR_ATTRIBUTE_TYPE_INVALID if mode == "point-refused" else ck.CKR_BUFFER_TOO_SMALL
        )
        assert (
            receipts[1]["behavior"] == "refused" and "returned_length" not in receipts[1]["context"]
        )
        assert len(receipts) == 2
    else:
        assert raw.calls == [
            "generate",
            "identity",
            "identity",
            "point",
            "point",
            "derive",
            "init",
            "effect",
            ("destroy", 31),
            ("destroy", 19),
            ("destroy", 20),
        ]
        assert receipts[1]["operation"] == "C_GetAttributeValue"
        assert receipts[1]["context"]["returned_length"] == len(raw.point)
        assert receipts[2]["operation"] == "C_DeriveKey"
        assert receipts[3]["operation"] == "C_Encrypt"
        assert receipts[3]["parameters"]["check_method"] == "independent_implementation"
        assert receipts[3]["oracle"]["comparison"] == comparison
        assert raw.point.hex() not in repr(receipts)


def test_generation_receipt_survives_metadata_error_in_offline_report(tmp_path):
    from pkcs11_check.core.characterization.admission import ERROR_PROPERTY
    from pkcs11_check.core.characterization.native_profile import profile_report
    from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY
    from pkcs11_check.raw.rv import CkrAssertionError
    from pkcs11_check.testcases.characterization_disposable import probe_montgomery_generation as p
    from tests.test_characterization_native_profile import capture, phase, session

    raw = GeneratedDouble("X25519", "derive-info-error")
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
        with pytest.raises(CkrAssertionError) as raised:
            p.test_generated_montgomery_agreement(
                objects, lambda name, row: receipts.append((name, row)), "X25519"
            )
    finally:
        objects.close()
    assert raised.value.rv == ck.CKR_DEVICE_ERROR
    assert raw.calls == ["generate", ("destroy", 19), ("destroy", 20)]
    [generation] = [row for name, row in receipts if name == OBSERVATION_PROPERTY]
    [error] = [row for name, row in receipts if name == ERROR_PROPERTY]
    assert generation["operation"] == "C_GenerateKeyPair" and generation["ckr"] == ck.CKR_OK
    assert generation["context"]["effect"] == "flags-unavailable"
    assert error["stage"] == "C_GetMechanismInfo" and error["ckr"] == ck.CKR_DEVICE_ERROR
    node = (
        "testcases/characterization_disposable/probe_montgomery_generation.py"
        "::test_generated_montgomery_agreement[X25519]"
    )
    log = capture(
        tmp_path / "report.jsonl",
        session(
            phase("setup", node=node),
            phase("call", "failed", node=node, user_properties=receipts),
            phase("teardown", node=node),
        ),
    )
    [attempt] = profile_report(log)["attempts"]
    assert attempt["collection"] == "failed"
    assert attempt["observations"] == [generation]
    assert attempt["measurement_error"] == error
