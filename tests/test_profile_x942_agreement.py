"""Inert wire and effect checks for the RFC 5114 Appendix A.3 positive case."""

import ctypes
import hashlib
import sys
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.observation import OBSERVATION_PROPERTY, valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import create_object, derive_key
from pkcs11_check.testcases._x942_positive_fixture import (
    X942_APPENDIX_A3_ALICE,
    X942_APPENDIX_A3_BOB,
    X942_APPENDIX_A3_TRAILING_32,
    X942_GEN,
    X942_PRIME_2048,
    X942_SUBPRIME,
)
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from pkcs11_check.testcases.characterization_disposable.probe_key_agreement import (
    _x942_mechanism,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_agreement import (
    test_x942_dh_public_effect as run_probe,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import (
    _AES_EFFECT,
    _OWNED,
)

_MECH = ck.CKM_X9_42_DH_DERIVE
# Appendix A.3 public yA, needed only to import the published host test key.
_ALICE_PUBLIC = bytes.fromhex(
    "2E9380C8323AF97545BC4941DEB0EC3742C62FE0ECE824A6ABDBE66C59BEE024"
    "2911BFB967235CEBA35AE13E4EC752BE630B92DC4BDE2847A9C62CB815274542"
    "1FB7EB60A63C0FE9159FCCE726CE7CD8523D7450667EF840E4919121EB5F01C8"
    "C9B0D3D648A93BFB75689E8244AC134AF544711CE79A02DCC34226684780DDDC"
    "B498594106C37F5BC79856487AF5AB022A2E5E42F09897C1A85A11EA0212AF04"
    "D9B4CEBC937C3C1A3E15A8A0342E337615C84E7FE3B8B9B87FB1E73A15AF12A3"
    "0D746E06DFC34F290D797CE51AA13AA785BF6658AFF5E4B093003CBEAF665B3C"
    "2E113A3A4E905269341DC0711426685F4EF37E868A8126FF3F2279B57CA67E29"
)
_EFFECT = bytes.fromhex("27acd48e22425e11727517c818826e25")


def test_rfc5114_public_control_matches_pinned_transcription_and_aes():
    for value, digest in (
        (
            X942_APPENDIX_A3_ALICE,
            "c34b4293c5bd1bb5f56f06cb4aa25304a5e47fe1d1dccc25fa8d2c7e7f5e1339",
        ),
        (X942_APPENDIX_A3_BOB, "f6c9bb57f3f682a66969bcf5471b2ba364c834dd833278e09536028d6c72553e"),
        (
            X942_APPENDIX_A3_TRAILING_32,
            "e38a0f4b268bae784d8d18f463e9afa9f9d9aefa4a41be8056c5f0fab676fc6d",
        ),
    ):
        assert hashlib.sha256(value).hexdigest() == digest
    # Match the independent OpenSSL EVP AES256 control against the published
    # sample suffix, without depending on a deprecated DH backend in CI.
    op = Cipher(algorithms.AES(X942_APPENDIX_A3_TRAILING_32), modes.ECB()).encryptor()  # nosec B305
    assert op.update(bytes(range(16))) + op.finalize() == _EFFECT


def _template(ptr, n):
    return {entry.type: ctypes.string_at(entry.pValue, entry.ulValueLen) for entry in ptr[:n]}


class Module:
    def __init__(self, mode):
        self.mode = mode
        self.calls = []

    def available_function_names(self):
        return {
            "C_GetMechanismInfo",
            "C_CreateObject",
            "C_DestroyObject",
            "C_DeriveKey",
            "C_EncryptInit",
            "C_Encrypt",
        }

    def C_GetMechanismInfo(self, slot, kind, ptr):  # noqa: N802
        assert slot == 7 and kind in (_MECH, ck.CKM_AES_ECB)
        ptr._obj.ulMinKeySize, ptr._obj.ulMaxKeySize = 1024, 2048
        if kind == ck.CKM_AES_ECB:
            ptr._obj.flags = 0 if self.mode == "missing-effect" else ck.CKF_ENCRYPT
        else:
            ptr._obj.flags = 0 if self.mode == "missing-derive" else ck.CKF_DERIVE
        return ck.CKR_OK

    def C_CreateObject(self, sh, ptr, n, handle):  # noqa: N802
        self.calls.append("create")
        fields = _template(ptr, n)
        assert sh == 3 and fields[ck.CKA_VALUE] == X942_APPENDIX_A3_ALICE
        assert int.from_bytes(fields[ck.CKA_CLASS], sys.byteorder) == ck.CKO_PRIVATE_KEY
        assert int.from_bytes(fields[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_X9_42_DH
        assert fields[ck.CKA_PRIME] == X942_PRIME_2048 and fields[ck.CKA_BASE] == X942_GEN
        assert fields[ck.CKA_SUBPRIME] == X942_SUBPRIME
        assert fields[ck.CKA_DERIVE] == fields[ck.CKA_SENSITIVE] == b"\1"
        assert fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == fields[ck.CKA_EXTRACTABLE] == b"\0"
        handle._obj.value = 19
        return ck.CKR_OK

    def C_DeriveKey(self, sh, mechanism, base, ptr, n, result):  # noqa: N802
        self.calls.append("derive")
        abi = mechanism._obj
        assert sh == 3 and base == 19 and abi.mechanism == _MECH
        assert abi.ulParameterLen == ctypes.sizeof(ck.CK_X9_42_DH1_DERIVE_PARAMS)
        p = ck.CK_X9_42_DH1_DERIVE_PARAMS.from_address(abi.pParameter)
        assert p.kdf == ck.CKD_NULL and not (p.pOtherInfo or p.ulOtherInfoLen)
        assert p.ulPublicDataLen == 256
        assert ctypes.string_at(p.pPublicData, p.ulPublicDataLen) == X942_APPENDIX_A3_BOB
        fields = _template(ptr, n)
        assert ck.CKA_VALUE not in fields
        assert int.from_bytes(fields[ck.CKA_CLASS], sys.byteorder) == ck.CKO_SECRET_KEY
        assert int.from_bytes(fields[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_AES
        assert int.from_bytes(fields[ck.CKA_VALUE_LEN], sys.byteorder) == 32
        assert fields[ck.CKA_SENSITIVE] == fields[ck.CKA_ENCRYPT] == b"\1"
        assert fields[ck.CKA_TOKEN] == fields[ck.CKA_PRIVATE] == fields[ck.CKA_EXTRACTABLE] == b"\0"
        if self.mode == "derive-refusal":
            return ck.CKR_KEY_FUNCTION_NOT_PERMITTED
        result._obj.value = 31
        return ck.CKR_OK

    def C_EncryptInit(self, sh, mechanism, key):  # noqa: N802
        self.calls.append("effect-init")
        assert sh == 3 and mechanism._obj.mechanism == ck.CKM_AES_ECB and key == 31
        if self.mode == "effect-refusal":
            return ck.CKR_KEY_FUNCTION_NOT_PERMITTED
        return ck.CKR_OK

    def C_Encrypt(self, sh, data, n, out, length):  # noqa: N802
        self.calls.append("effect")
        assert sh == 3 and bytes(data[:n]) == bytes(range(16)) and length._obj.value == 16
        out[:16] = _EFFECT if self.mode != "wrong-result" else bytes(16)
        length._obj.value = 16
        return ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert sh == 3
        self.calls.append(("destroy", key))
        return ck.CKR_OK


def _case(mode):
    module = Module(mode)
    session = SimpleNamespace(
        raw=SessionObjectGuard(module, session=3, slot=7),
        sh=3,
        slot_id=7,
        has_mechanism=lambda _: True,
    )
    return module, session


def _run(mode):
    module, session = _case(mode)
    records = []
    objects = OwnedObjects(session)
    try:
        try:
            run_probe(objects, lambda name, item: records.append((name, item)))
        except pytest.skip.Exception:
            assert mode == "missing-derive"
    finally:
        objects.close()
    observations = [item for name, item in records if name == OBSERVATION_PROPERTY]
    assert all(valid_observation(item) for item in observations)
    return module.calls, observations


@pytest.mark.parametrize(("mode", "comparison"), [("ok", "match"), ("wrong-result", "mismatch")])
def test_x942_effect_checked_via_opaque_result_then_reverse_cleanup(mode, comparison):
    calls, (primary, effect) = _run(mode)
    assert (primary["operation"], primary["mechanism"], primary["ckr"]) == (
        "C_DeriveKey",
        str(_MECH),
        ck.CKR_OK,
    )
    assert "check_method" not in primary["parameters"]
    assert effect["operation"] == "C_Encrypt" and effect["mechanism"] == "CKM_AES_ECB"
    assert effect["parameters"]["input_form"] == f"C_DeriveKey.{_MECH}"
    assert effect["parameters"]["check_method"] == "known_answer"
    assert effect["oracle"]["comparison"] == comparison
    assert calls == ["create", "derive", "effect-init", "effect", ("destroy", 31), ("destroy", 19)]


@pytest.mark.parametrize(
    "mode", ("missing-derive", "missing-effect", "derive-refusal", "effect-refusal")
)
def test_x942_literal_primary_is_not_confused_with_downstream_effect(mode):
    calls, observations = _run(mode)
    if mode == "missing-derive":
        assert not calls and not observations
        return
    assert observations[0]["operation"] == "C_DeriveKey"
    if mode == "derive-refusal":
        assert observations[0]["ckr"] == ck.CKR_KEY_FUNCTION_NOT_PERMITTED
        assert calls == ["create", "derive", ("destroy", 19)]
    else:
        assert (
            observations[0]["ckr"] == ck.CKR_OK
            and observations[0]["oracle"]["comparison"] == "not_applicable"
        )
        assert calls[-2:] == [("destroy", 31), ("destroy", 19)]
        if mode == "effect-refusal":
            assert observations[-1]["operation"] == "C_Encrypt"
            assert observations[-1]["context"]["returned_stage"] == "C_EncryptInit"
            assert observations[-1]["ckr"] == ck.CKR_KEY_FUNCTION_NOT_PERMITTED
        else:
            assert len(observations) == 1 and "effect-init" not in calls
    assert "effect" not in calls


@pytest.mark.parametrize(
    "shape", ("different-public-control", "output-width", "extractable", "unowned")
)
def test_x942_guard_dispatches_only_the_reviewed_public_control(shape):
    module, session = _case("ok")
    raw = session.raw
    base = create_object(
        raw,
        3,
        {
            **_OWNED,
            ck.CKA_CLASS: ck.CKO_PRIVATE_KEY,
            ck.CKA_KEY_TYPE: ck.CKK_X9_42_DH,
            ck.CKA_PRIME: X942_PRIME_2048,
            ck.CKA_BASE: X942_GEN,
            ck.CKA_SUBPRIME: X942_SUBPRIME,
            ck.CKA_DERIVE: True,
            ck.CKA_VALUE: X942_APPENDIX_A3_ALICE,
        },
    )
    params = _x942_mechanism(
        _ALICE_PUBLIC if shape == "different-public-control" else X942_APPENDIX_A3_BOB
    )
    try:
        with pytest.raises(AdmissionError):
            derive_key(
                raw,
                3,
                900 if shape == "unowned" else base,
                _MECH,
                {
                    **_AES_EFFECT,
                    ck.CKA_VALUE_LEN: 16 if shape == "output-width" else 32,
                    ck.CKA_EXTRACTABLE: shape == "extractable",
                },
                mech_param=params,
            )
        assert module.calls == ["create"]
    finally:
        assert raw.C_DestroyObject(3, base) == ck.CKR_OK
