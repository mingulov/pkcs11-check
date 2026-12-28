"""Generated session keys keep their own receipts and verified use, if available."""

import ctypes
import hmac
import sys
from importlib.util import find_spec
from types import SimpleNamespace

import pytest

from pkcs11_check.core.characterization.admission import ERROR_PROPERTY
from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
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
    assert rows[-1]["context"]["effect"] == "C_Verify-flag-not-advertised"


def test_refused_generation_does_not_claim_metadata_or_use():
    raw, rows = _exercise("generation-refusal")
    assert len(rows) == 1 and rows[0]["operation"] == "C_GenerateKey"
    assert rows[0]["ckr"] == ck.CKR_TEMPLATE_INCONSISTENT
    assert raw.calls == ["generate"]


@pytest.mark.parametrize(
    ("case", "kind", "bits", "mechanism", "width"),
    (
        ("rsa-2048", ck.CKM_RSA_PKCS_KEY_PAIR_GEN, 2048, ck.CKM_SHA256_RSA_PKCS, 256),
        ("rsa-3072", ck.CKM_RSA_PKCS_KEY_PAIR_GEN, 3072, ck.CKM_SHA256_RSA_PKCS, 384),
        ("rsa-x931", ck.CKM_RSA_X9_31_KEY_PAIR_GEN, 2048, ck.CKM_SHA256_RSA_PKCS, 256),
        ("dsa-2048", ck.CKM_DSA_KEY_PAIR_GEN, 2048, ck.CKM_DSA_SHA256, 64),
        ("ec-extra-p256", ck.CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS, 256, ck.CKM_ECDSA_SHA256, 64),
        ("ec-extra-p384", ck.CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS, 384, ck.CKM_ECDSA_SHA384, 96),
        ("ed25519", ck.CKM_EC_EDWARDS_KEY_PAIR_GEN, 255, ck.CKM_EDDSA, 64),
        ("ed448", ck.CKM_EC_EDWARDS_KEY_PAIR_GEN, 448, ck.CKM_EDDSA, 114),
    ),
)
@pytest.mark.parametrize(
    "mode", ("ok", "missing-verify-flag", "short-signature", "refused-signature")
)
def test_new_signing_pair_has_independent_producer_and_native_role_evidence(
    case, kind, bits, mechanism, width, mode
):
    from pkcs11_check.testcases.characterization_disposable import probe_key_generation as p

    assert hasattr(p, "test_generated_signing_pair_workflow"), "Missing generated pair workflow"

    class SigningPairModule(Module):
        def available_function_names(self):
            return super().available_function_names() - {"C_GetAttributeValue"}

        def C_GetMechanismInfo(self, slot, mech, ptr):  # noqa: N802
            assert slot == 7 and mech in (kind, mechanism)
            ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = bits
            if mech == kind:
                ptr._obj.flags = ck.CKF_GENERATE_KEY_PAIR
            else:
                ptr._obj.flags = ck.CKF_SIGN
                if mode != "missing-verify-flag":
                    ptr._obj.flags |= ck.CKF_VERIFY
            return ck.CKR_OK

        def C_GenerateKeyPair(self, sh, ref, pub, pub_n, priv, priv_n, h_pub, h_priv):  # noqa: N802
            assert sh == 3 and ref._obj.mechanism == kind
            assert ref._obj.ulParameterLen == 0 and not ref._obj.pParameter
            public, private = (
                {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in arr[:count]}
                for arr, count in ((pub, pub_n), (priv, priv_n))
            )
            for f in (public, private):
                assert f[ck.CKA_TOKEN] == f[ck.CKA_PRIVATE] == b"\0"
                assert ck.CKA_VALUE not in f
            assert public[ck.CKA_VERIFY] == private[ck.CKA_SIGN] == b"\1"
            assert private[ck.CKA_SENSITIVE] == b"\1" and private[ck.CKA_EXTRACTABLE] == b"\0"
            if kind == ck.CKM_EC_EDWARDS_KEY_PAIR_GEN:
                assert public[ck.CKA_EC_PARAMS] == bytes.fromhex(
                    "06032b6570" if case == "ed25519" else "06032b6571"
                )
            elif kind == ck.CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS:
                assert public[ck.CKA_EC_PARAMS] == bytes.fromhex(
                    "06082a8648ce3d030107" if bits == 256 else "06052b81040022"
                )
                assert ck.CKA_EC_PARAMS not in private and ck.CKA_MODULUS_BITS not in public
            elif kind == ck.CKM_DSA_KEY_PAIR_GEN:
                from pkcs11_check.testcases import _dsa_fixture as fixture

                assert public[ck.CKA_PRIME] == fixture.DSA_2048_P
                assert public[ck.CKA_SUBPRIME] == fixture.DSA_2048_Q
                assert public[ck.CKA_BASE] == fixture.DSA_2048_G
                assert all(k not in private for k in (ck.CKA_PRIME, ck.CKA_SUBPRIME, ck.CKA_BASE))
            else:
                assert int.from_bytes(public[ck.CKA_MODULUS_BITS], sys.byteorder) == bits
                assert public[ck.CKA_PUBLIC_EXPONENT] == bytes.fromhex("010001")
            self.calls.append("generate-pair")
            h_pub._obj.value, h_priv._obj.value = 19, 20
            return ck.CKR_OK

        def _mechanism(self, packed):
            assert packed._obj.mechanism == mechanism
            # PKCS #11 3.2 table 73: Ed448 needs the parameter, plain Ed25519 has none.
            if mechanism == ck.CKM_EDDSA and bits == 448:
                assert packed._obj.ulParameterLen == ctypes.sizeof(ck.CK_EDDSA_PARAMS)
                p = ck.CK_EDDSA_PARAMS.from_address(packed._obj.pParameter)
                assert p.phFlag == p.ulContextDataLen == 0 and not p.pContextData
            else:
                assert packed._obj.ulParameterLen == 0 and not packed._obj.pParameter

        def C_SignInit(self, sh, packed, key):  # noqa: N802
            assert (sh, key) == (3, 20)
            self._mechanism(packed)
            self.calls.append("sign-init")
            return ck.CKR_OK

        def C_Sign(self, sh, msg, length, out, out_len):  # noqa: N802
            assert sh == 3 and out_len._obj.value == width
            out[:width] = bytes([55]) * width
            out_len._obj.value = width - 1 if mode == "short-signature" else width
            self.calls.append("sign")
            if mode == "refused-signature":
                return ck.CKR_FUNCTION_NOT_SUPPORTED
            return ck.CKR_OK

        def C_VerifyInit(self, sh, packed, key):  # noqa: N802
            assert (sh, key) == (3, 19)
            self._mechanism(packed)
            self.calls.append("verify-init")
            return ck.CKR_OK

        def C_Verify(self, sh, msg, n, signature, sn):  # noqa: N802
            assert sh == 3 and sn == width and bytes(signature[:sn]) == bytes([55]) * width
            self.calls.append("verify")
            return ck.CKR_OK

        def C_DestroyObject(self, sh, handle):  # noqa: N802
            assert sh == 3 and handle in (19, 20)
            self.calls.append(("destroy", handle))
            return ck.CKR_OK

    raw = SigningPairModule(mode)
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
        p.test_generated_signing_pair_workflow(
            objects, lambda name, row: receipts.append(row), case
        )
    finally:
        objects.close()
    assert all(map(valid_observation, receipts))
    assert receipts[0]["operation"] == "C_GenerateKeyPair" and receipts[0]["ckr"] == ck.CKR_OK
    sign = receipts[1]
    assert sign["operation"] == "C_Sign"
    # Same requested comparator inputs for all four outcomes of the same call.
    assert sign["parameters"]["check_method"] == "public_invariant"
    assert sign["parameters"]["signature_length"] == width
    assert sign["oracle"]["id"] == "generated-signature-length"
    assert (
        sign["oracle"]["comparison"]
        == {
            "ok": "match",
            "missing-verify-flag": "match",
            "short-signature": "mismatch",
            "refused-signature": "not_applicable",
        }[mode]
    )
    if mode == "ok":
        assert receipts[2]["operation"] == "C_Verify"
        assert receipts[2]["parameters"]["check_method"] == "same_provider_round_trip"
        assert receipts[2]["oracle"]["comparison"] == "match"
    else:
        assert len(receipts) == 2 and "verify-init" not in raw.calls
    assert raw.calls[-2:] == [("destroy", 20), ("destroy", 19)]


@pytest.mark.parametrize(("digest", "bits"), (("sha1", 128), ("sha256", 256)))
def test_pbkdf2_params2_generates_only_an_opaque_key_and_anchors_effect(digest, bits):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    from pkcs11_check.testcases.characterization_disposable import probe_key_generation as p

    assert hasattr(p, "test_pbkdf2_generation_public_effect"), "Missing PBKDF2 positive workflow"

    class KdfModule(Module):
        function_table_source = "C_GetInterface"
        interface_version = "3.1"

        def C_GetMechanismInfo(self, slot, mech, ptr):  # noqa: N802
            assert slot == 7 and mech in (ck.CKM_PKCS5_PBKD2, ck.CKM_AES_ECB)
            ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = bits // 8
            ptr._obj.flags = ck.CKF_GENERATE if mech == ck.CKM_PKCS5_PBKD2 else ck.CKF_ENCRYPT
            return ck.CKR_OK

        def C_GenerateKey(self, sh, ref, attrs, count, out):  # noqa: N802
            abi = ref._obj
            assert (sh, abi.mechanism) == (3, ck.CKM_PKCS5_PBKD2)
            assert abi.ulParameterLen == ctypes.sizeof(ck.CK_PKCS5_PBKD2_PARAMS2)
            fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
            assert ck.CKA_VALUE not in fields
            assert (
                fields[ck.CKA_TOKEN]
                == fields[ck.CKA_PRIVATE]
                == fields[ck.CKA_EXTRACTABLE]
                == b"\0"
            )
            assert fields[ck.CKA_SENSITIVE] == fields[ck.CKA_ENCRYPT] == b"\1"
            assert int.from_bytes(fields[ck.CKA_VALUE_LEN], sys.byteorder) == bits // 8
            params = ck.CK_PKCS5_PBKD2_PARAMS2.from_address(abi.pParameter)
            assert params.saltSource == ck.CKZ_SALT_SPECIFIED
            assert not params.pPrfData and params.ulPrfDataLen == 0
            phrase = ctypes.string_at(params.pPassword, params.ulPasswordLen)
            salt = ctypes.string_at(params.pSaltSourceData, params.ulSaltSourceDataLen)
            if digest == "sha1":
                assert (phrase, salt, params.iterations) == (b"password", b"salt", 2)
                assert params.prf == ck.CKP_PKCS5_PBKD2_HMAC_SHA1
                algorithm = hashes.SHA1()  # nosec B303
            else:
                assert (phrase, salt, params.iterations) == (
                    b"public-profile-password",
                    b"pkcs11-check-profile-salt",
                    1024,
                )
                assert params.prf == ck.CKP_PKCS5_PBKD2_HMAC_SHA256
                algorithm = hashes.SHA256()
            self.key = PBKDF2HMAC(
                algorithm=algorithm, length=bits // 8, salt=salt, iterations=params.iterations
            ).derive(phrase)
            out._obj.value = 19
            self.calls.append("generate")
            return ck.CKR_OK

        def C_EncryptInit(self, sh, packed, key):  # noqa: N802
            assert (sh, packed._obj.mechanism, key) == (3, ck.CKM_AES_ECB, 19)
            self.calls.append("init")
            return ck.CKR_OK

        def C_Encrypt(self, sh, data, n, out, length):  # noqa: N802
            assert (sh, n, length._obj.value) == (3, 16, 16)
            enc = Cipher(algorithms.AES(self.key), modes.ECB()).encryptor()  # nosec B305
            out[:16] = enc.update(bytes(data[:16])) + enc.finalize()
            self.calls.append("effect")
            return ck.CKR_OK

    raw = KdfModule("ordinary")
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
        p.test_pbkdf2_generation_public_effect(
            objects, lambda name, row: receipts.append(row), digest
        )
    finally:
        objects.close()
    assert len(receipts) == 2 and all(map(valid_observation, receipts))
    assert receipts[0]["operation"] == "C_GenerateKey" and receipts[0]["ckr"] == ck.CKR_OK
    assert (
        receipts[1]["operation"] == "C_Encrypt" and receipts[1]["oracle"]["comparison"] == "match"
    )
    assert receipts[1]["parameters"]["check_method"] == "independent_implementation"
    assert raw.calls == ["generate", "init", "effect", "destroy"]


def test_pbkdf2_guard_rejects_unbounded_local_recipe_before_dispatch():
    from pkcs11_check.core.characterization.disposable_admission import AdmissionError
    from pkcs11_check.raw.pack import mech_pbkdf2, template
    from pkcs11_check.raw.recipes import pack_attrs

    raw = Module("ordinary")
    raw.function_table_source = "C_GetInterface"
    raw.interface_version = "3.1"
    guard = SessionObjectGuard(raw, session=3, slot=7)
    params = mech_pbkdf2(
        ck.CKM_PKCS5_PBKD2,
        salt=b"fixed local fixture",
        iterations=4097,
        prf=ck.CKP_PKCS5_PBKD2_HMAC_SHA256,
        password=b"public test phrase",
    )
    attrs = template(*pack_attrs({ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False}))
    with pytest.raises(AdmissionError, match="requires bounded positive public fixture"):
        guard.C_GenerateKey(
            3, params.byref(), attrs.ptr, attrs.count, ctypes.byref(ck.CK_OBJECT_HANDLE())
        )
    assert not raw.calls


@pytest.mark.parametrize(
    ("source", "version"),
    (("C_GetInterface", "2.40"), ("C_GetFunctionList", "3.2"), ("C_GetInterface", "unknown")),
)
def test_pbkdf2_skips_unproven_params2_abi_without_native_dispatch(source, version, tmp_path):
    from pkcs11_check.core.characterization.admission import valid_prerequisite
    from pkcs11_check.core.characterization.native_profile import profile_report
    from pkcs11_check.testcases.characterization_disposable import probe_key_generation as p
    from tests.test_characterization_native_profile import capture, phase, session

    raw = Module("ordinary")
    raw.function_table_source = source
    raw.interface_version = version
    objects = OwnedObjects(
        SimpleNamespace(
            raw=SessionObjectGuard(raw, session=3, slot=7),
            sh=3,
            slot_id=7,
            has_mechanism=lambda _: pytest.fail("No inventory lookup before definite ABI"),
        )
    )
    receipts = []
    try:
        with pytest.raises(pytest.skip.Exception):
            p.test_pbkdf2_generation_public_effect(
                objects, lambda name, row: receipts.append((name, row)), "sha256"
            )
    finally:
        objects.close()
    assert not raw.calls
    [(tag, blocked)] = receipts
    assert tag == "pkcs11_admission_v2" and valid_prerequisite(blocked)
    assert blocked["reason"] == "parameter_abi_unconfirmed" and not blocked["operation_attempted"]
    assert (
        blocked["source"] == "function_table"
        and blocked["prerequisite"] == "CK_PKCS5_PBKD2_PARAMS2"
    )
    assert not valid_prerequisite({**blocked, "call_shape": "single"})
    assert not valid_prerequisite({**blocked, "prerequisite": "unknown_layout"})
    node = (
        "testcases/characterization_disposable/probe_key_generation.py"
        "::test_pbkdf2_generation_public_effect[sha256]"
    )
    path = capture(
        tmp_path / "report.jsonl",
        session(
            phase("setup", node=node),
            phase("call", "skipped", node=node, user_properties=receipts),
            phase("teardown", node=node),
        ),
    )
    [attempt] = profile_report(path)["attempts"]
    assert attempt["admission"] == blocked and attempt["observations"] == []


def test_generation_admission_requires_a_typed_mechanism():
    from pkcs11_check.core.characterization.disposable_admission import AdmissionError
    from pkcs11_check.testcases.characterization_disposable._session_guard import _validate_pbkdf2

    # Internal recipe contract only. This never dispatches anything to a module.
    with pytest.raises(AdmissionError, match="typed mechanism"):
        _validate_pbkdf2(object(), Module("ordinary"))


@pytest.mark.parametrize(
    "mode",
    (
        "metadata-match",
        "metadata-other-size",
        "missing-readback",
        "metadata-unwritten",
        "metadata-refused",
    ),
)
def test_hotp_key_generation_checks_public_type_length_only(mode):
    from pkcs11_check.testcases.characterization_disposable import probe_key_generation as p

    assert hasattr(p, "test_generated_hotp_key_public_metadata"), "Missing HOTP generation Profile"

    class HotpModule(Module):
        def available_function_names(self):
            names = super().available_function_names()
            if mode == "missing-readback":
                names.remove("C_GetAttributeValue")
            return names

        def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
            assert (slot, kind) == (7, ck.CKM_HOTP_KEY_GEN)
            ptr._obj.ulMinKeySize, ptr._obj.ulMaxKeySize = 16, 20
            ptr._obj.flags = ck.CKF_GENERATE
            return ck.CKR_OK

        def C_GenerateKey(self, sh, ref, attrs, count, out):  # noqa: N802
            m = ref._obj
            assert (sh, m.mechanism, m.pParameter, m.ulParameterLen) == (
                3,
                ck.CKM_HOTP_KEY_GEN,
                None,
                0,
            )
            fields = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
            for attribute, expected in {
                ck.CKA_CLASS: ck.CKO_OTP_KEY,
                ck.CKA_KEY_TYPE: ck.CKK_HOTP,
                ck.CKA_VALUE_LEN: 20,
                ck.CKA_OTP_FORMAT: ck.CK_OTP_FORMAT_DECIMAL,
                ck.CKA_OTP_LENGTH: 6,
            }.items():
                assert int.from_bytes(fields[attribute], sys.byteorder) == expected
            assert (
                fields[ck.CKA_TOKEN]
                == fields[ck.CKA_PRIVATE]
                == fields[ck.CKA_EXTRACTABLE]
                == b"\0"
            )
            assert fields[ck.CKA_SENSITIVE] == b"\1"
            assert ck.CKA_OTP_COUNTER not in fields and ck.CKA_VALUE not in fields
            self.calls.append("generate")
            out._obj.value = 19
            return ck.CKR_OK

        def C_GetAttributeValue(self, sh, key, attrs, count):  # noqa: N802
            assert (sh, key) == (3, 19) and 1 <= count <= 2
            self.calls.append("public-metadata")
            if mode == "metadata-refused":
                for attr in attrs[:count]:
                    attr.ulValueLen = ck.CK_UNAVAILABLE_INFORMATION
                return ck.CKR_ATTRIBUTE_TYPE_INVALID
            for attr in attrs[:count]:
                assert attr.type in (ck.CKA_KEY_TYPE, ck.CKA_VALUE_LEN)
                value = (
                    ck.CKK_HOTP
                    if attr.type == ck.CKA_KEY_TYPE
                    else 19
                    if mode == "metadata-other-size"
                    else 20
                )
                if attr.pValue and not (
                    mode == "metadata-unwritten" and attr.type == ck.CKA_VALUE_LEN
                ):
                    ctypes.cast(attr.pValue, ctypes.POINTER(ck.CK_ULONG)).contents.value = int(
                        value
                    )
                attr.ulValueLen = ctypes.sizeof(ck.CK_ULONG)
            return ck.CKR_OK

    raw = HotpModule(mode)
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
        p.test_generated_hotp_key_public_metadata(objects, lambda name, row: receipts.append(row))
    finally:
        objects.close()
    assert all(map(valid_observation, receipts))
    assert receipts[0]["operation"] == "C_GenerateKey" and receipts[0]["ckr"] == ck.CKR_OK
    assert raw.calls[0] == "generate" and raw.calls[-1] == "destroy"
    if mode == "missing-readback":
        assert raw.calls == ["generate", "destroy"] and len(receipts) == 1
    else:
        assert set(raw.calls) == {"generate", "public-metadata", "destroy"}
        assert receipts[1]["operation"] == "C_GetAttributeValue"
        assert receipts[1]["parameters"]["check_method"] == "public_invariant"
        expected = {"metadata-match": "match", "metadata-other-size": "mismatch"}
        assert receipts[1]["oracle"]["comparison"] == expected.get(mode, "not_applicable")
        if mode in ("metadata-unwritten", "metadata-refused"):
            assert "observed_key_bits" not in receipts[1]["context"]
            assert receipts[1]["ckr"] == (
                ck.CKR_ATTRIBUTE_TYPE_INVALID if mode == "metadata-refused" else ck.CKR_OK
            )
            assert receipts[1]["behavior"] == (
                "refused" if mode == "metadata-refused" else "returned"
            )


def _exercise_cipher(mode):
    from pkcs11_check.testcases.characterization_disposable import probe_key_generation as p

    class CipherModule(Module):
        def available_function_names(self):
            functions = super().available_function_names()
            if mode == "metadata-entry-absent":
                functions.remove("C_GetAttributeValue")
            if mode == "encrypt-entry-absent":
                functions.remove("C_Encrypt")
            return functions

        def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
            assert slot == 7
            ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 16
            if kind == ck.CKM_AES_KEY_GEN:
                ptr._obj.flags = ck.CKF_GENERATE
            else:
                assert kind == ck.CKM_AES_ECB
                if mode == "effect-info-error":
                    return ck.CKR_DEVICE_ERROR
                if mode == "effect-flags-unproved":
                    return ck.CKR_OK
                ptr._obj.flags = (
                    ck.CKF_ENCRYPT
                    if mode == "decrypt-flag-absent"
                    else ck.CKF_ENCRYPT | ck.CKF_DECRYPT
                )
            return ck.CKR_OK

        def C_GenerateKey(self, sh, mechanism, attrs, count, out):  # noqa: N802
            assert (sh, mechanism._obj.mechanism) == (3, ck.CKM_AES_KEY_GEN)
            self.calls.append("generate")
            out._obj.value = 19
            return ck.CKR_OK

        def C_GetAttributeValue(self, sh, key, attrs, count):  # noqa: N802
            assert (sh, key) == (3, 19)
            self.calls.append("read")
            for attr in attrs[:count]:
                assert attr.type in (ck.CKA_KEY_TYPE, ck.CKA_VALUE_LEN)
                if attr.pValue:
                    ck.CK_ULONG.from_address(attr.pValue).value = (
                        ck.CKK_AES if attr.type == ck.CKA_KEY_TYPE else 16
                    )
                attr.ulValueLen = ctypes.sizeof(ck.CK_ULONG)
            return ck.CKR_OK

        def C_EncryptInit(self, sh, mechanism, key):  # noqa: N802
            assert (sh, mechanism._obj.mechanism, key) == (3, ck.CKM_AES_ECB, 19)
            self.calls.append("encrypt-init")
            return ck.CKR_OK

        def C_Encrypt(self, sh, data, n, out, length):  # noqa: N802
            self.calls.append("encrypt")
            assert sh == 3 and length._obj.value == n == 32
            if mode == "encrypt-refusal":
                return ck.CKR_KEY_FUNCTION_NOT_PERMITTED
            n = 31 if mode == "short" else 32
            out[:n] = bytes(data[:n])[::-1]
            length._obj.value = n
            return ck.CKR_OK

        def C_DecryptInit(self, sh, mechanism, key):  # noqa: N802
            assert (sh, mechanism._obj.mechanism, key) == (3, ck.CKM_AES_ECB, 19)
            self.calls.append("decrypt-init")
            return ck.CKR_OK

        def C_Decrypt(self, sh, data, n, out, length):  # noqa: N802
            self.calls.append("decrypt")
            assert sh == 3 and length._obj.value == n == 32
            out[:n] = bytes(data[:n])[::-1]
            length._obj.value = n
            return ck.CKR_OK

    raw = CipherModule(mode)
    session = SimpleNamespace(
        raw=SessionObjectGuard(raw, session=3, slot=7),
        sh=3,
        slot_id=7,
        has_mechanism=lambda mechanism: (
            not (mode == "cipher-absent" and mechanism == "CKM_AES_ECB")
        ),
    )
    owned = OwnedObjects(session)
    facts = []
    try:
        try:
            p.test_generated_secret_key_workflow(
                owned, lambda prop, entry: facts.append((prop, entry)), "aes"
            )
        except CkrAssertionError as exc:
            assert mode == "effect-info-error" and exc.rv == ck.CKR_DEVICE_ERROR
    finally:
        owned.close()
    return raw, facts


@pytest.mark.parametrize(
    ("mode", "reason"),
    (
        ("metadata-entry-absent", "metadata-entry-unavailable"),
        ("encrypt-entry-absent", "C_Encrypt-entry-unavailable"),
        ("effect-flags-unproved", "C_Encrypt-flags-unproven"),
        ("cipher-absent", "C_Encrypt-mechanism-not-listed"),
        ("effect-info-error", "C_Encrypt-flags-error"),
    ),
)
def test_cipher_producer_preserves_primary_success_when_companion_is_unavailable(mode, reason):
    mock, facts = _exercise_cipher(mode)
    assert mock.calls[-1] == "destroy"
    primary = next(row for name, row in facts if name == OBSERVATION_PROPERTY)
    assert (primary["operation"], primary["ckr"]) == ("C_GenerateKey", ck.CKR_OK)
    assert primary["context"]["effect"] == reason
    assert "effect" not in primary["parameters"]
    if mode == "metadata-entry-absent":
        assert "read" not in mock.calls and "decrypt" in mock.calls
    else:
        assert "encrypt-init" not in mock.calls
    if mode == "effect-info-error":
        assert facts[0][0] == OBSERVATION_PROPERTY and facts[-1][0] == ERROR_PROPERTY
        assert facts[-1][1]["ckr"] == ck.CKR_DEVICE_ERROR


@pytest.mark.parametrize(
    ("mode", "comparison", "length"),
    (
        ("ok", "match", 32),
        ("short", "mismatch", 31),
        ("encrypt-refusal", "not_applicable", None),
        ("decrypt-flag-absent", "match", 32),
    ),
)
def test_cipher_first_stage_checks_public_width_not_roundtrip_without_inverse(
    mode, comparison, length
):
    mock, facts = _exercise_cipher(mode)
    observations = [row for name, row in facts if name == OBSERVATION_PROPERTY]
    assert all(map(valid_observation, observations))
    enc = next(row for row in observations if row["operation"] == "C_Encrypt")
    assert enc["parameters"]["check_method"] == "public_invariant"
    assert enc["parameters"]["output_length"] == 32
    assert enc["oracle"]["comparison"] == comparison
    assert enc["context"].get("returned_length") == length
    if mode == "ok":
        assert observations[-1]["parameters"]["check_method"] == "same_provider_round_trip"
        assert observations[-1]["operation"] == "C_Decrypt" and "decrypt" in mock.calls
    else:
        assert "decrypt-init" not in mock.calls
    if mode == "decrypt-flag-absent":
        assert enc["context"]["effect"] == "C_Decrypt-flag-not-advertised"
