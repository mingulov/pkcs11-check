"""Profile derives owned keys and checks actual effects without reading secrets."""

import ctypes
import hashlib
import sys
from importlib.util import find_spec
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pkcs11_check.core.characterization.disposable_admission import AdmissionError
from pkcs11_check.core.characterization.observation import valid_observation
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_hkdf
from pkcs11_check.raw.recipes import derive_key, import_secret_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

_PROBE = "pkcs11_check.testcases.characterization_disposable.probe_derivation_workflows"


def _fields(ptr, n):
    return {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in ptr[:n]}


_BLAKE_AES = {
    "blake2b-160": bytes.fromhex("b1b133b99f516e6c82ceda892ef5af50"),
    "blake2b-256": bytes.fromhex("cb2f5160fc1f7e05a55ef49d340b48da"),
    "blake2b-384": bytes.fromhex("7df0b7be6c29a965d6c3a8056cc72bf3"),
    "blake2b-512": bytes.fromhex("5c52920a7263e39d57920ca0cb752ac6"),
}

_USUAL_BASE = (ck.CKK_GENERIC_SECRET, bytes(range(32)))


class Module:
    def __init__(self, mechanism, digest=None, mode="ok", base=_USUAL_BASE):
        self.mechanism = mechanism
        self.digest = digest
        self.mode = mode
        self.base = base
        self.calls = []
        self.secret = b""

    def available_function_names(self):
        names = {
            "C_GetMechanismInfo",
            "C_CreateObject",
            "C_DestroyObject",
            "C_DeriveKey",
            "C_EncryptInit",
            "C_Encrypt",
        }
        if self.mode == "missing":
            names.remove("C_DeriveKey")
        if self.mode == "missing-effect":
            names.remove("C_Encrypt")
        return set(names)

    def C_GetMechanismInfo(self, slot, mechanism, ptr):  # noqa: N802
        assert slot == 7 and mechanism in (self.mechanism, ck.CKM_AES_ECB)
        ptr._obj.ulMinKeySize = 1
        ptr._obj.ulMaxKeySize = 64
        if mechanism == ck.CKM_AES_ECB:
            ptr._obj.flags = 0 if self.mode == "effect-flag" else ck.CKF_ENCRYPT
        else:
            ptr._obj.flags = 0 if self.mode == "flag" else ck.CKF_DERIVE
        return ck.CKR_OK

    def C_CreateObject(self, sh, ptr, n, handle):  # noqa: N802
        self.calls.append("create")
        fields = _fields(ptr, n)
        assert sh == 3 and fields[ck.CKA_DERIVE] == b"\1"
        assert int.from_bytes(fields[ck.CKA_KEY_TYPE], sys.byteorder) == self.base[0]
        assert fields[ck.CKA_SENSITIVE] == b"\1" and fields[ck.CKA_EXTRACTABLE] == b"\0"
        self.secret = fields[ck.CKA_VALUE]
        if self.mode == "import":
            return ck.CKR_TEMPLATE_INCONSISTENT
        handle._obj.value = 19
        return ck.CKR_OK

    def C_DeriveKey(self, sh, mechanism, base, ptr, n, handle):  # noqa: N802
        self.calls.append("derive")
        assert sh == 3 and base == 19 and mechanism._obj.mechanism == self.mechanism
        fields = _fields(ptr, n)
        assert ck.CKA_VALUE not in fields
        assert fields[ck.CKA_ENCRYPT] == b"\1" and fields[ck.CKA_EXTRACTABLE] == b"\0"
        assert fields[ck.CKA_SENSITIVE] == b"\1"
        assert int.from_bytes(fields[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_AES
        assert int.from_bytes(fields[ck.CKA_VALUE_LEN], sys.byteorder) == 16
        if self.mode == "derive":
            return ck.CKR_MECHANISM_PARAM_INVALID
        if self.mechanism == ck.CKM_HKDF_DERIVE:
            abi = mechanism._obj
            assert abi.ulParameterLen == ctypes.sizeof(ck.CK_HKDF_PARAMS)
            p = ctypes.cast(abi.pParameter, ctypes.POINTER(ck.CK_HKDF_PARAMS)).contents
            assert (p.bExtract, p.bExpand, p.prfHashMechanism) == (1, 1, ck.CKM_SHA256)
            assert p.ulSaltType == ck.CKF_HKDF_SALT_DATA and p.hSaltKey == 0
            assert self.secret == self.base[1]
            salt = ctypes.string_at(p.pSalt, p.ulSaltLen)
            info = ctypes.string_at(p.pInfo, p.ulInfoLen)
            assert salt == bytes(range(13)) and info == bytes(range(0xF0, 0xFA))
            self.derived = HKDF(algorithm=hashes.SHA256(), length=16, salt=salt, info=info).derive(
                self.secret
            )
        else:
            assert not mechanism._obj.pParameter and mechanism._obj.ulParameterLen == 0
            if self.digest in _BLAKE_AES:
                assert self.secret == bytes(range(32))
                self.derived = _BLAKE_AES[self.digest]
            else:
                self.derived = hashlib.new(self.digest, self.secret).digest()[:16]
        handle._obj.value = 31
        return ck.CKR_OK

    def C_EncryptInit(self, sh, mechanism, key):  # noqa: N802
        self.calls.append("effect-init")
        assert (sh, mechanism._obj.mechanism, key) == (3, ck.CKM_AES_ECB, 31)
        if self.mode == "effect-refusal":
            return ck.CKR_KEY_FUNCTION_NOT_PERMITTED
        if self.mode == "effect-error":
            return ck.CKR_DEVICE_ERROR
        return ck.CKR_OK

    def C_Encrypt(self, sh, data, n, out, length):  # noqa: N802
        self.calls.append("effect")
        block = bytes(data[:n])
        assert sh == 3 and block == bytes(range(16)) and length._obj.value == 16
        crypt = Cipher(algorithms.AES(self.derived), modes.ECB()).encryptor()  # nosec B305
        value = crypt.update(block) + crypt.finalize()
        out[:16] = bytes(16) if self.mode == "wrong" else value
        length._obj.value = 16
        return ck.CKR_OK

    def C_DestroyObject(self, sh, key):  # noqa: N802
        assert sh == 3
        self.calls.append(("destroy", key))
        return ck.CKR_OK


def _measure(raw, digest=None, case=None):
    assert find_spec(_PROBE) is not None, "Missing dedicated derivation workflow probe"
    from pkcs11_check.testcases.characterization_disposable import probe_derivation_workflows as p

    session = SimpleNamespace(
        raw=SessionObjectGuard(raw, session=3, slot=7),
        sh=3,
        slot_id=7,
        has_mechanism=lambda _: True,
    )
    objects = OwnedObjects(session)
    records = []
    record = lambda k, v: records.append([k, v])  # noqa: E731
    if case is None:
        case = (
            p.test_hkdf_derive_public_effect if digest is None else p.test_hash_derive_public_effect
        )
    args = () if digest is None else (digest,)
    try:
        try:
            case(objects, record, *args)
        except pytest.skip.Exception:
            assert raw.mode in ("import", "missing", "flag")
        except CkrAssertionError:
            assert raw.mode == "effect-error"
    finally:
        objects.close()
    for tag, item in records:
        if tag == "pkcs11_characterization_v2":
            assert valid_observation(item), item
    assert raw.secret.hex() not in repr(records) if raw.secret else True
    return records


@pytest.mark.parametrize("mode, comparison", [("ok", "match"), ("wrong", "mismatch")])
def test_hkdf_rfc5869_is_bound_to_the_actual_effect(mode, comparison):
    raw = Module(ck.CKM_HKDF_DERIVE, mode=mode)
    [(tag, producer), (effect_tag, item)] = _measure(raw)
    assert tag == effect_tag == "pkcs11_characterization_v2"
    assert producer["operation"] == "C_DeriveKey" and producer["ckr"] == ck.CKR_OK
    assert producer["mechanism"] == "CKM_HKDF_DERIVE"
    assert producer["parameters"]["digest_name"] == "sha256"
    assert producer["parameters"]["salt_length"] == 13
    assert producer["parameters"]["context_length"] == 10
    assert item["operation"] == "C_Encrypt" and item["mechanism"] == "CKM_AES_ECB"
    assert item["parameters"]["input_form"] == "C_DeriveKey.CKM_HKDF_DERIVE"
    assert item["oracle"]["comparison"] == comparison
    assert item["context"]["returned_stage"] == "C_Encrypt"
    assert raw.calls == [
        "create",
        "derive",
        "effect-init",
        "effect",
        ("destroy", 31),
        ("destroy", 19),
    ]


@pytest.mark.parametrize(
    "mode, stage, ckr, calls",
    [
        ("import", "C_CreateObject", ck.CKR_TEMPLATE_INCONSISTENT, ["create"]),
        (
            "derive",
            "C_DeriveKey",
            ck.CKR_MECHANISM_PARAM_INVALID,
            ["create", "derive", ("destroy", 19)],
        ),
        (
            "effect-refusal",
            "C_EncryptInit",
            ck.CKR_KEY_FUNCTION_NOT_PERMITTED,
            ["create", "derive", "effect-init", ("destroy", 31), ("destroy", 19)],
        ),
        (
            "missing-effect",
            "C_DeriveKey",
            ck.CKR_OK,
            ["create", "derive", ("destroy", 31), ("destroy", 19)],
        ),
    ],
)
def test_hkdf_preserves_the_exact_stage_and_partial_attempt(mode, stage, ckr, calls):
    raw = Module(ck.CKM_HKDF_DERIVE, mode=mode)
    records = _measure(raw)
    _, item = records[-1]
    assert item["context"]["returned_stage"] == stage
    assert item["ckr"] == ckr
    if mode == "effect-refusal":
        assert len(records) == 2 and item["operation"] == "C_Encrypt"
        assert records[0][1]["ckr"] == ck.CKR_OK
        assert records[0][1]["context"]["completed_steps"] == 1
    elif mode == "missing-effect":
        assert item["context"]["effect"] == "function-unavailable"
        assert item["context"]["completed_steps"] == 1
    assert not item["oracle"] or item["oracle"]["comparison"] == "not_applicable"
    assert raw.calls == calls


def test_hkdf_effect_error_keeps_successful_derivation_and_original_error():
    raw = Module(ck.CKM_HKDF_DERIVE, mode="effect-error")
    items = dict(_measure(raw))
    result = items["pkcs11_characterization_v2"]
    assert result["ckr"] == ck.CKR_OK and result["context"]["completed_steps"] == 1
    assert items["pkcs11_profile_error_v1"]["stage"] == "C_EncryptInit"
    assert items["pkcs11_profile_error_v1"]["ckr"] == ck.CKR_DEVICE_ERROR
    assert raw.calls[-2:] == [("destroy", 31), ("destroy", 19)]


@pytest.mark.parametrize(
    "mode, reason",
    [("missing", "function_entry_point_unavailable"), ("flag", "mechanism_flag_not_advertised")],
)
def test_hkdf_unavailable_prerequisite_never_creates_objects(mode, reason):
    raw = Module(ck.CKM_HKDF_DERIVE, mode=mode)
    assert dict(_measure(raw))["pkcs11_admission_v2"]["reason"] == reason
    assert raw.calls == []


@pytest.mark.parametrize(
    "mechanism, digest",
    [
        (ck.CKM_SHA1_KEY_DERIVATION, "sha1"),
        (ck.CKM_SHA224_KEY_DERIVATION, "sha224"),
        (ck.CKM_SHA256_KEY_DERIVATION, "sha256"),
        (ck.CKM_SHA384_KEY_DERIVATION, "sha384"),
        (ck.CKM_SHA512_KEY_DERIVATION, "sha512"),
        (ck.CKM_SHA512_224_KEY_DERIVATION, "sha512_224"),
        (ck.CKM_SHA512_256_KEY_DERIVATION, "sha512_256"),
        (ck.CKM_SHA3_224_KEY_DERIVATION, "sha3_224"),
        (ck.CKM_SHA3_256_KEY_DERIVATION, "sha3_256"),
        (ck.CKM_SHA3_384_KEY_DERIVATION, "sha3_384"),
        (ck.CKM_SHA3_512_KEY_DERIVATION, "sha3_512"),
        (ck.CKM_BLAKE2B_160_KEY_DERIVE, "blake2b-160"),
        (ck.CKM_BLAKE2B_256_KEY_DERIVE, "blake2b-256"),
        (ck.CKM_BLAKE2B_384_KEY_DERIVE, "blake2b-384"),
        (ck.CKM_BLAKE2B_512_KEY_DERIVE, "blake2b-512"),
    ],
)
def test_fixed_digest_derivation_matches_independent_aes_effect(mechanism, digest):
    raw = Module(mechanism, digest)
    [(_, producer), (_, item)] = _measure(raw, digest=digest)
    assert producer["mechanism"] == str(mechanism)
    assert producer["parameters"]["digest_name"] == digest
    assert producer["parameters"]["target_key_bits"] == 128
    assert item["mechanism"] == "CKM_AES_ECB"
    assert item["oracle"]["comparison"] == "match"


def test_guard_refuses_hkdf_salt_handle_before_native_dispatch():
    raw = Module(ck.CKM_HKDF_DERIVE)
    guard = SessionObjectGuard(raw, session=3, slot=7)
    base = import_secret_key(
        guard,
        3,
        ck.CKK_GENERIC_SECRET,
        bytes(range(32)),
        {
            ck.CKA_TOKEN: False,
            ck.CKA_PRIVATE: False,
            ck.CKA_DERIVE: True,
            ck.CKA_SENSITIVE: True,
            ck.CKA_EXTRACTABLE: False,
        },
    )
    packed = mech_hkdf(
        ck.CKM_HKDF_DERIVE, hash_mech=ck.CKM_SHA256, salt_type=ck.CKF_HKDF_SALT_KEY, salt_key=19
    )
    with pytest.raises(AdmissionError, match="HKDF"):
        derive_key(
            guard,
            3,
            base,
            ck.CKM_HKDF_DERIVE,
            {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False},
            mech_param=packed,
        )
    assert raw.calls == ["create"]


def test_missing_effect_flag_does_not_skip_or_dispatch():
    raw = Module(ck.CKM_HKDF_DERIVE, mode="effect-flag")
    [(_, primary)] = _measure(raw)
    assert primary["operation"] == "C_DeriveKey" and primary["ckr"] == ck.CKR_OK
    assert primary["context"]["effect"] == "flag-not-advertised"
    assert raw.calls == ["create", "derive", ("destroy", 31), ("destroy", 19)]


def test_native_report_does_not_attribute_effect_refusal_to_derivation(tmp_path):
    from pkcs11_check.core.characterization.native_profile import (
        compare_profiles,
        format_profile,
        profile_report,
    )
    from tests.test_characterization_native_profile import capture, phase, session

    raw = Module(ck.CKM_HKDF_DERIVE, mode="effect-refusal")
    rows = _measure(raw)
    node = (
        "testcases/characterization_disposable/probe_derivation_workflows.py"
        "::test_hkdf_derive_public_effect"
    )
    path = capture(
        tmp_path / "report.jsonl",
        session(
            phase("setup", node=node),
            phase("call", node=node, user_properties=rows),
            phase("teardown", node=node),
        ),
    )
    report = profile_report(path)
    [attempt] = report["attempts"]
    assert attempt["collection"] == "passed"
    assert [row["operation"] for row in attempt["observations"]] == ["C_DeriveKey", "C_Encrypt"]
    assert [row["ckr"] for row in attempt["observations"]] == [
        ck.CKR_OK,
        ck.CKR_KEY_FUNCTION_NOT_PERMITTED,
    ]
    comparison = compare_profiles({"known-shape": report})
    assert {row["scope"]["operation"] for row in comparison} == {"C_DeriveKey", "C_Encrypt"}
    assert "refused" in "\n".join(format_profile(report))


@pytest.mark.parametrize(
    ("case", "mechanism", "fixture_answer"),
    (
        ("base-data", ck.CKM_CONCATENATE_BASE_AND_DATA, bytes(range(16)) + bytes(range(80, 96))),
        ("data-base", ck.CKM_CONCATENATE_DATA_AND_BASE, bytes(range(80, 96)) + bytes(range(16))),
        ("base-key", ck.CKM_CONCATENATE_BASE_AND_KEY, bytes(range(16)) + bytes(range(80, 96))),
        ("xor", ck.CKM_XOR_BASE_AND_DATA, bytes([80]) * 16),
        ("extract", ck.CKM_EXTRACT_KEY_FROM_KEY, bytes(range(8, 24))),
    ),
)
def test_simple_derivation_native_forms_and_effect(case, mechanism, fixture_answer):
    from pkcs11_check.testcases.characterization_disposable import probe_derivation_workflows as p

    assert hasattr(p, "test_simple_derive_public_effect"), (
        "Missing fixed simple derivation workflow"
    )

    class SimpleModule(Module):
        extra: int | None = None

        def C_CreateObject(self, sh, ptr, n, handle):  # noqa: N802
            f = _fields(ptr, n)
            assert f[ck.CKA_TOKEN] == f[ck.CKA_PRIVATE] == f[ck.CKA_EXTRACTABLE] == b"\0"
            assert f[ck.CKA_DERIVE] == f[ck.CKA_SENSITIVE] == b"\1"
            if self.calls:
                assert f[ck.CKA_VALUE] == bytes(range(80, 96)) and case == "base-key"
                self.extra = handle._obj.value = 20
            else:
                assert f[ck.CKA_VALUE] == bytes(range(32 if case == "extract" else 16))
                handle._obj.value = 19
            self.calls.append("create")
            return ck.CKR_OK

        def C_DeriveKey(self, sh, ref, base, ptr, n, handle):  # noqa: N802
            kind = ref._obj
            assert (sh, base, kind.mechanism) == (3, 19, mechanism)
            f = _fields(ptr, n)
            assert int.from_bytes(f[ck.CKA_VALUE_LEN], sys.byteorder) == len(fixture_answer)
            assert ck.CKA_VALUE not in f
            assert f[ck.CKA_EXTRACTABLE] == b"\0" and f[ck.CKA_SENSITIVE] == b"\1"
            if case in ("base-data", "data-base", "xor"):
                assert kind.ulParameterLen == ctypes.sizeof(ck.CK_KEY_DERIVATION_STRING_DATA)
                value = ck.CK_KEY_DERIVATION_STRING_DATA.from_address(kind.pParameter)
                assert ctypes.string_at(value.pData, value.ulLen) == bytes(range(80, 96))
            elif case == "base-key":
                assert kind.ulParameterLen == ctypes.sizeof(ck.CK_OBJECT_HANDLE)
                assert ck.CK_OBJECT_HANDLE.from_address(kind.pParameter).value == self.extra
            else:
                assert kind.ulParameterLen == ctypes.sizeof(ck.CK_EXTRACT_PARAMS)
                assert ck.CK_EXTRACT_PARAMS.from_address(kind.pParameter).value == 64
            self.derived = fixture_answer
            self.calls.append("derive")
            handle._obj.value = 31
            return ck.CKR_OK

    raw = SimpleModule(mechanism)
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
        p.test_simple_derive_public_effect(objects, lambda name, row: receipts.append(row), case)
    finally:
        objects.close()
    assert len(receipts) == 2 and all(map(valid_observation, receipts))
    assert receipts[0]["mechanism"] == str(mechanism)
    assert receipts[1]["oracle"]["comparison"] == "match"
    assert raw.calls[-2:] == (
        [("destroy", 20), ("destroy", 19)]
        if case == "base-key"
        else [("destroy", 31), ("destroy", 19)]
    )


def test_guard_rejects_nonowned_concat_key_before_native_call():
    from pkcs11_check.raw.pack import mech_ulong

    raw = Module(ck.CKM_CONCATENATE_BASE_AND_KEY)
    guard = SessionObjectGuard(raw, session=3, slot=7)
    base = import_secret_key(
        guard,
        3,
        ck.CKK_GENERIC_SECRET,
        bytes(range(16)),
        {
            ck.CKA_TOKEN: False,
            ck.CKA_PRIVATE: False,
            ck.CKA_DERIVE: True,
            ck.CKA_SENSITIVE: True,
            ck.CKA_EXTRACTABLE: False,
        },
    )
    attrs = {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, ck.CKA_VALUE_LEN: 32}
    with pytest.raises(AdmissionError, match="second owned key"):
        derive_key(
            guard,
            3,
            base,
            ck.CKM_CONCATENATE_BASE_AND_KEY,
            attrs,
            mech_param=mech_ulong(ck.CKM_CONCATENATE_BASE_AND_KEY, 87),
        )
    assert raw.calls == ["create"]
    guard.C_DestroyObject(3, base)


@pytest.mark.parametrize(
    ("form", "kind", "width", "iv"),
    (
        ("feedback-empty", ck.CKM_SP800_108_FEEDBACK_KDF, 16, b""),
        ("feedback-iv", ck.CKM_SP800_108_FEEDBACK_KDF, 16, bytes(range(32))),
        ("double-pipeline", ck.CKM_SP800_108_DOUBLE_PIPELINE_KDF, 32, b""),
    ),
)
def test_sp800_single_output_abi_and_independent_effect(form, kind, width, iv):
    from cryptography.hazmat.primitives import hmac as host_hmac

    from pkcs11_check.testcases.characterization_disposable import probe_derivation_workflows as p

    assert hasattr(p, "test_sp800_single_output_public_effect"), "Missing single-output KDF case"

    class Sp800Module(Module):
        def C_DeriveKey(self, sh, ref, base, ptr, n, handle):  # noqa: N802
            mech = ref._obj
            assert (sh, base, mech.mechanism) == (3, 19, kind)
            abi = (
                ck.CK_SP800_108_KDF_PARAMS
                if form == "double-pipeline"
                else ck.CK_SP800_108_FEEDBACK_KDF_PARAMS
            )
            p = abi.from_address(mech.pParameter)
            assert mech.ulParameterLen == ctypes.sizeof(abi)
            assert p.prfType == ck.CKM_SHA256_HMAC and p.ulNumberOfDataParams == 3
            assert (p.ulAdditionalDerivedKeys, p.pAdditionalDerivedKeys) == (0, None)
            if form != "double-pipeline":
                assert p.ulIVLen == len(iv)
                assert (ctypes.string_at(p.pIV, p.ulIVLen) if p.pIV else b"") == iv
            parts = (ck.CK_PRF_DATA_PARAM * 3).from_address(p.pDataParams)
            assert [x.type for x in parts] == [
                ck.CK_SP800_108_ITERATION_VARIABLE,
                ck.CK_SP800_108_BYTE_ARRAY,
                ck.CK_SP800_108_DKM_LENGTH,
            ]
            assert not parts[0].pValue and parts[0].ulValueLen == 0
            suffix = ctypes.string_at(parts[1].pValue, parts[1].ulValueLen)
            assert suffix == b"pkcs11-check profile\x00sp800-108 positive"
            length = ck.CK_SP800_108_DKM_LENGTH_FORMAT.from_address(parts[2].pValue)
            assert length.dkmLengthMethod == ck.CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS
            assert length.bLittleEndian == 0 and length.ulWidthInBits == 32
            assert int.from_bytes(_fields(ptr, n)[ck.CKA_VALUE_LEN], sys.byteorder) == width
            fixed = suffix + (width * 8).to_bytes(4, "big")

            def mac(data):
                signer = host_hmac.HMAC(self.secret, hashes.SHA256())
                signer.update(data)
                return signer.finalize()

            previous = mac(fixed) if form == "double-pipeline" else iv
            self.derived = mac(previous + fixed)[:width]
            self.calls.append("derive")
            handle._obj.value = 31
            return ck.CKR_OK

    raw = Sp800Module(kind)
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
        p.test_sp800_single_output_public_effect(
            objects, lambda name, row: receipts.append(row), form
        )
    finally:
        objects.close()
    assert len(receipts) == 2 and all(map(valid_observation, receipts))
    assert receipts[0]["mechanism"] == str(kind)
    assert receipts[0]["parameters"]["target_key_bits"] == width * 8
    assert receipts[1]["oracle"]["comparison"] == "match"
    assert raw.calls[-2:] == [("destroy", 31), ("destroy", 19)]


@pytest.mark.parametrize(
    "kind", (ck.CKM_SP800_108_FEEDBACK_KDF, ck.CKM_SP800_108_DOUBLE_PIPELINE_KDF)
)
def test_sp800_guard_blocks_additional_outputs_before_native_dispatch(kind):
    from pkcs11_check.testcases.characterization_disposable import probe_derivation_workflows as p

    raw = Module(kind)
    guard = SessionObjectGuard(raw, session=3, slot=7)
    base = import_secret_key(
        guard,
        3,
        ck.CKK_GENERIC_SECRET,
        bytes(range(32)),
        {
            ck.CKA_TOKEN: False,
            ck.CKA_PRIVATE: False,
            ck.CKA_DERIVE: True,
            ck.CKA_EXTRACTABLE: False,
            ck.CKA_SENSITIVE: True,
        },
    )
    params = p._sp800_params(kind, b"")
    params.params.ulAdditionalDerivedKeys = 1
    try:
        with pytest.raises(AdmissionError, match="requires one reviewed output"):
            derive_key(
                guard,
                3,
                base,
                kind,
                {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False},
                mech_param=params,
            )
    finally:
        guard.C_DestroyObject(3, base)
    assert raw.calls == ["create", ("destroy", 19)]


@pytest.mark.parametrize("kind", (ck.CKM_TLS_KDF, ck.CKM_TLS12_KDF))
@pytest.mark.parametrize("context", (None, b"profile-context"))
def test_tls_exporter_matches_single_opaque_aes_effect(kind, context):
    from cryptography.hazmat.primitives import hmac as host_hmac

    from pkcs11_check.testcases.characterization_disposable import probe_derivation_workflows as p

    assert hasattr(p, "test_tls_exporter_public_effect"), "Missing scoped TLS exporter profile"

    class ExporterModule(Module):
        def C_DeriveKey(self, sh, ref, base, ptr, n, handle):  # noqa: N802
            mech = ref._obj
            assert (sh, base, mech.mechanism) == (3, 19, kind)
            assert mech.ulParameterLen == ctypes.sizeof(ck.CK_TLS_KDF_PARAMS)
            kdf = ck.CK_TLS_KDF_PARAMS.from_address(mech.pParameter)
            assert kdf.prfMechanism == ck.CKM_SHA256
            label = ctypes.string_at(kdf.pLabel, kdf.ulLabelLength)
            assert label == b"EXPORTER-pkcs11-check-profile"
            client = ctypes.string_at(
                kdf.RandomInfo.pClientRandom, kdf.RandomInfo.ulClientRandomLen
            )
            server = ctypes.string_at(
                kdf.RandomInfo.pServerRandom, kdf.RandomInfo.ulServerRandomLen
            )
            assert client == bytes(range(32)) and server == bytes(range(80, 112))
            seed = label + client + server
            if context is not None:
                assert bool(kdf.pContextData) and kdf.ulContextDataLength == len(context)
                assert ctypes.string_at(kdf.pContextData, kdf.ulContextDataLength) == context
                seed += len(context).to_bytes(2, "big") + context
            else:
                assert not kdf.pContextData and kdf.ulContextDataLength == 0
            assert self.secret == bytes(range(48))
            f = _fields(ptr, n)
            assert ck.CKA_VALUE not in f
            assert int.from_bytes(f[ck.CKA_VALUE_LEN], sys.byteorder) == 16
            assert f[ck.CKA_SENSITIVE] == b"\1" and f[ck.CKA_EXTRACTABLE] == b"\0"

            def digest(data):
                signer = host_hmac.HMAC(self.secret, hashes.SHA256())
                signer.update(data)
                return signer.finalize()

            self.derived = digest(digest(seed) + seed)[:16]
            handle._obj.value = 31
            self.calls.append("derive")
            return ck.CKR_OK

    raw = ExporterModule(kind)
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
        p.test_tls_exporter_public_effect(
            objects,
            lambda name, row: receipts.append(row),
            kind,
            context,
        )
    finally:
        objects.close()
    assert len(receipts) == 2 and all(map(valid_observation, receipts))
    assert receipts[0]["operation"] == "C_DeriveKey" and receipts[0]["mechanism"] == str(kind)
    assert receipts[1]["operation"] == "C_Encrypt"
    assert receipts[1]["parameters"]["check_method"] == "independent_implementation"
    assert receipts[1]["oracle"]["comparison"] == "match"
    assert raw.calls == [
        "create",
        "derive",
        "effect-init",
        "effect",
        ("destroy", 31),
        ("destroy", 19),
    ]


@pytest.mark.parametrize("kind", (ck.CKM_TLS_MAC, ck.CKM_TLS12_MAC))
@pytest.mark.parametrize("role", ("server", "client"))
@pytest.mark.parametrize("direction", ("sign", "verify"))
def test_tls_finished_has_distinct_explicit_sign_and_verify_oracles(kind, role, direction):
    from cryptography.hazmat.primitives import hmac as host_hmac

    from pkcs11_check.testcases.characterization_disposable import probe_derivation_workflows as p

    assert hasattr(p, "test_tls_finished_mac_positive"), "Missing scoped native TLS Finished MAC"
    transcript = hashlib.sha256(b"public profile TLS1.2 handshake transcript fixture").digest()
    label = b"server finished" if role == "server" else b"client finished"
    expected_role = 1 if role == "server" else 2
    fixture = bytes(range(48))

    class FinishedModule(Module):
        def available_function_names(self):
            return super().available_function_names() | {
                "C_Sign",
                "C_SignInit",
                "C_Verify",
                "C_VerifyInit",
            }

        def C_GetMechanismInfo(self, slot, mechanism, ptr):  # noqa: N802
            assert (slot, mechanism) == (7, kind)
            ptr._obj.ulMinKeySize = ptr._obj.ulMaxKeySize = 48
            ptr._obj.flags = ck.CKF_SIGN if direction == "sign" else ck.CKF_VERIFY
            return ck.CKR_OK

        def C_CreateObject(self, sh, attrs, count, out):  # noqa: N802
            assert sh == 3
            f = _fields(attrs, count)
            assert f[ck.CKA_VALUE] == fixture
            assert f[ck.CKA_TOKEN] == f[ck.CKA_PRIVATE] == f[ck.CKA_EXTRACTABLE] == b"\0"
            assert (
                f[ck.CKA_SENSITIVE]
                == f[ck.CKA_SIGN if direction == "sign" else ck.CKA_VERIFY]
                == b"\1"
            )
            out._obj.value = 19
            self.calls.append("create")
            return ck.CKR_OK

        def _init(self, sh, ref, key):
            mac = ref._obj
            assert (sh, key, mac.mechanism) == (3, 19, kind)
            assert mac.ulParameterLen == ctypes.sizeof(ck.CK_TLS_MAC_PARAMS)
            params = ck.CK_TLS_MAC_PARAMS.from_address(mac.pParameter)
            assert (params.prfHashMechanism, params.ulMacLength, params.ulServerOrClient) == (
                ck.CKM_SHA256,
                12,
                expected_role,
            )
            self.calls.append("init")
            return ck.CKR_OK

        C_SignInit = C_VerifyInit = _init

        def _expected(self, msg, length):
            assert bytes(msg[:length]) == transcript

            def digest(data):
                signer = host_hmac.HMAC(fixture, hashes.SHA256())
                signer.update(data)
                return signer.finalize()

            seed = label + transcript
            return digest(digest(seed) + seed)[:12]

        def C_Sign(self, sh, msg, length, out, capacity):  # noqa: N802
            assert sh == 3 and capacity._obj.value == 12 and direction == "sign"
            out[:12] = self._expected(msg, length)
            self.calls.append("sign")
            return ck.CKR_OK

        def C_Verify(self, sh, msg, length, tag, tag_n):  # noqa: N802
            assert sh == 3 and tag_n == 12 and direction == "verify"
            assert bytes(tag[:tag_n]) == self._expected(msg, length)
            self.calls.append("verify")
            return ck.CKR_OK

    raw = FinishedModule(kind)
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
        p.test_tls_finished_mac_positive(
            objects, lambda name, row: receipts.append(row), kind, role, direction
        )
    finally:
        objects.close()
    assert len(receipts) == 1 and valid_observation(receipts[0])
    assert receipts[0]["operation"] == ("C_Sign" if direction == "sign" else "C_Verify")
    assert receipts[0]["parameters"]["check_method"] == "independent_implementation"
    assert receipts[0]["oracle"]["comparison"] == "match"
    assert raw.calls == ["create", "init", direction, ("destroy", 19)]


@pytest.mark.parametrize("name", ["shorter", "longer", "type-hkdf", "type-aes"])
@pytest.mark.parametrize("mode", ["ok", "wrong", "derive"])
def test_hkdf_is_tried_with_other_base_keys(name: str, mode: str) -> None:
    from pkcs11_check.testcases.characterization_disposable import probe_derivation_workflows as p

    key_type, encoding, value = p.OTHER_BASE_KEYS[name]
    raw = Module(ck.CKM_HKDF_DERIVE, mode=mode, base=(key_type, value))
    records = _measure(raw, case=lambda *given: p.test_hkdf_derive_from_other_keys(*given, name))
    first = records[0][1]
    assert first["parameters"]["key_encoding"] == encoding
    assert first["parameters"]["key_bits"] == 8 * len(value)
    if mode == "derive":
        assert first["ckr"] == ck.CKR_MECHANISM_PARAM_INVALID and len(records) == 1
    else:
        expected = "match" if mode == "ok" else "mismatch"
        assert records[1][1]["oracle"]["comparison"] == expected
