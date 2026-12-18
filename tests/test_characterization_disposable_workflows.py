"""Provider-free regression tests for only the optional workflow sources."""

import ctypes
import hashlib
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed448,
    ed25519,
    padding,
    rsa,
    utils,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap

from pkcs11_check.core._unit_discovery import discover_pytest_units
from pkcs11_check.core.test_selection import get_testcases_root
from pkcs11_check.raw.recipes import AttrReadResult, AttrRefusal
from pkcs11_check.raw.types_std import (
    CK_ECDH1_DERIVE_PARAMS,
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_COEFFICIENT,
    CKA_EXPONENT_1,
    CKA_EXPONENT_2,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_MODULUS,
    CKA_PRIME_1,
    CKA_PRIME_2,
    CKA_PRIVATE,
    CKA_PRIVATE_EXPONENT,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKD_NULL,
    CKK_AES,
    CKM_AES_KEY_WRAP,
    CKM_ECDH1_DERIVE,
    CKM_ECDSA,
    CKM_ECDSA_SHA3_256,
    CKM_EDDSA,
    CKM_RSA_PKCS_PSS,
    CKM_SHA256_KEY_DERIVATION,
    CKM_SHA256_RSA_PKCS_PSS,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases.characterization import probe_files
from pkcs11_check.testcases.characterization_disposable import probe_key_workflows, probe_sign
from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects


def test_independent_sign_workflow_is_separate_from_default_selection() -> None:
    root = get_testcases_root()
    case = root / "characterization_disposable" / "probe_sign.py"
    assert case.is_file()
    assert case not in probe_files(root)
    assert str(case) not in discover_pytest_units([str(root)], root)
    assert [Path(p) for p in discover_pytest_units([str(case)], root)] == [case]


def test_key_workflows_are_separate_from_default_selection() -> None:
    root = get_testcases_root()
    case = root / "characterization_disposable" / "probe_key_workflows.py"
    assert case.is_file()
    assert case not in probe_files(root)
    assert str(case) not in discover_pytest_units([str(root)], root)


class WorkflowDouble:
    """Bounded Python synthetic binding; never import a provider module."""

    def __init__(self) -> None:
        self.objects: dict[int, tuple[dict[int, bytes], bytes]] = {}
        self.initialized: tuple[int, int] | None = None
        self.call_log: dict[str, int] = {}
        self.operations: list[str] = []
        self.wrong_output = False
        self.refuse_derive = False

    def _create(self, attrs, count: int, output, data: bytes = b"") -> int:
        values = {int(a.type): ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
        assert values[CKA_TOKEN] == b"\x00" and values[CKA_PRIVATE] == b"\x00"
        handle = 7 + len(self.objects)
        output._obj.value = handle
        self.objects[handle] = (values, values.get(CKA_VALUE, data))
        return int(CKR_OK)

    def C_CreateObject(self, s, attrs, count, output) -> int:  # noqa: N802
        assert s == 3
        self.operations.append("create")
        return self._create(attrs, count, output)

    def C_DestroyObject(self, s, handle) -> int:  # noqa: N802
        assert s == 3
        self.operations.append("destroy")
        del self.objects[handle]
        return int(CKR_OK)

    def C_SignInit(self, s, mechanism, handle) -> int:  # noqa: N802
        assert s == 3
        self.operations.append("sign_init")
        self.initialized = (int(mechanism._obj.mechanism), handle)
        return int(CKR_OK)

    def C_Sign(self, s, data, n, output, output_len) -> int:  # noqa: N802
        assert s == 3 and self.initialized is not None
        mech, handle = self.initialized
        fields, raw = self.objects[handle]
        assert fields[CKA_SENSITIVE] == b"\x01" and fields[CKA_EXTRACTABLE] == b"\x00"
        message = bytes(data[:n])
        if mech == CKM_EDDSA:
            cls = ed25519.Ed25519PrivateKey if len(raw) == 32 else ed448.Ed448PrivateKey
            signature = cls.from_private_bytes(raw).sign(message)
        elif mech in (CKM_ECDSA, CKM_ECDSA_SHA3_256):
            digest = hashes.SHA3_256()
            algorithm = ec.ECDSA(utils.Prehashed(digest) if mech == CKM_ECDSA else digest)
            key = ec.derive_private_key(int.from_bytes(raw, "big"), ec.SECP256R1())
            r, sig_s = utils.decode_dss_signature(key.sign(message, algorithm))
            signature = r.to_bytes(32, "big") + sig_s.to_bytes(32, "big")
        else:
            assert mech in (CKM_RSA_PKCS_PSS, CKM_SHA256_RSA_PKCS_PSS)

            def number(attribute: int) -> int:
                return int.from_bytes(fields[attribute], "big")

            key = rsa.RSAPrivateNumbers(
                number(CKA_PRIME_1),
                number(CKA_PRIME_2),
                number(CKA_PRIVATE_EXPONENT),
                number(CKA_EXPONENT_1),
                number(CKA_EXPONENT_2),
                number(CKA_COEFFICIENT),
                rsa.RSAPublicNumbers(number(CKA_PUBLIC_EXPONENT), number(CKA_MODULUS)),
            ).private_key()
            pad = padding.PSS(padding.MGF1(hashes.SHA256()), salt_length=32)
            digest = hashes.SHA256()
            signature = key.sign(
                message, pad, utils.Prehashed(digest) if mech == CKM_RSA_PKCS_PSS else digest
            )
        self.operations.append("sign")
        return self._write(signature, output, output_len)

    def _write(self, result: bytes, dst, length) -> int:
        assert len(result) <= length._obj.value
        dst[: len(result)] = bytes(len(result)) if self.wrong_output else result
        length._obj.value = len(result)
        return int(CKR_OK)

    def C_WrapKey(self, s, mechanism, wrapping, target, out, length) -> int:  # noqa: N802
        assert s == 3 and mechanism._obj.mechanism == CKM_AES_KEY_WRAP
        self.operations.append("wrap")
        fields, target_data = self.objects[target]
        assert fields[CKA_EXTRACTABLE] == b"\x01"
        return self._write(aes_key_wrap(self.objects[wrapping][1], target_data), out, length)

    def C_UnwrapKey(self, s, mechanism, kek, cipher, n, attrs, count, out) -> int:  # noqa: N802
        assert s == 3 and mechanism._obj.mechanism == CKM_AES_KEY_WRAP
        self.operations.append("unwrap")
        return self._create(
            attrs, count, out, aes_key_unwrap(self.objects[kek][1], bytes(cipher[:n]))
        )

    def C_DeriveKey(self, s, mechanism, base, attrs, count, out) -> int:  # noqa: N802
        assert s == 3
        self.operations.append("derive")
        if self.refuse_derive:
            return int(CKR_TEMPLATE_INCONSISTENT)
        value = self.objects[base][1]
        selected = mechanism._obj
        if selected.mechanism == CKM_SHA256_KEY_DERIVATION:
            derived = hashlib.sha256(value).digest()
        else:
            assert selected.mechanism == CKM_ECDH1_DERIVE
            params = ctypes.cast(
                selected.pParameter, ctypes.POINTER(CK_ECDH1_DERIVE_PARAMS)
            ).contents
            assert params.kdf == CKD_NULL and params.ulPublicDataLen == 65
            peer = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(),
                ctypes.string_at(params.pPublicData, params.ulPublicDataLen),
            )
            key = ec.derive_private_key(int.from_bytes(value, "big"), ec.SECP256R1())
            derived = key.exchange(ec.ECDH(), peer)
        return self._create(attrs, count, out, derived)

    def C_EncryptInit(self, s, mech, handle) -> int:  # noqa: N802
        assert s == 3
        self.initialized = (int(mech._obj.mechanism), handle)
        self.operations.append("encrypt_init")
        return int(CKR_OK)

    def C_Encrypt(self, s, data, n, out, length) -> int:  # noqa: N802
        assert s == 3 and self.initialized is not None and n == 16
        fields, key = self.objects[self.initialized[1]]
        assert fields[CKA_EXTRACTABLE] == b"\x00"
        # One public reference block in the deterministic fixture.
        encrypt = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # nosec B305
        self.operations.append("encrypt")
        return self._write(encrypt.update(bytes(data[:n])) + encrypt.finalize(), out, length)

    def C_GenerateKey(self, s, mechanism, attrs, count, out) -> int:  # noqa: N802
        assert s == 3
        self.operations.append("generate")
        return self._create(attrs, count, out)


@pytest.mark.parametrize(
    ("case", "parameter", "corrupt"),
    [
        (probe_sign.test_rsa_pss_sign_checked_by_host, "provider_message", False),
        (probe_sign.test_rsa_pss_sign_checked_by_host, "host_digest", False),
        (probe_sign.test_ecdsa_p256_sha3_sign_checked_by_host, "provider_message", False),
        (probe_sign.test_ecdsa_p256_sha3_sign_checked_by_host, "host_digest", False),
        (probe_sign.test_eddsa_sign_checked_by_host, "Ed25519", False),
        (probe_sign.test_eddsa_sign_checked_by_host, "Ed448", False),
        (probe_sign.test_eddsa_sign_checked_by_host, "Ed25519", True),
    ],
)
def test_positive_signing_checks_provider_bytes_externally(case, parameter: str, corrupt: bool):
    raw = WorkflowDouble()
    raw.wrong_output = corrupt
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
    values: list[dict[str, Any]] = []
    try:
        case(objects, lambda _, value: values.append(value), parameter)
    finally:
        objects.close()
    [value] = values
    assert raw.operations == ["create", "sign_init", "sign", "destroy"]
    assert not raw.objects
    assert value["operation"] == "C_Sign" and value["context"]["returned_stage"] == "C_Sign"
    assert value["oracle"]["id"].startswith("host-external-verify-")
    assert value["oracle"]["comparison"] == ("mismatch" if corrupt else "match")
    assert "signature_hex" not in repr(value)


@pytest.mark.parametrize(
    ("case", "operation", "effect_missing"),
    [
        (probe_key_workflows.test_aes_wrap_external_rfc3394_answer, "C_WrapKey", False),
        (
            probe_key_workflows.test_aes_unwrap_external_rfc3394_and_use_nonextractable_result,
            "C_UnwrapKey",
            False,
        ),
        (
            probe_key_workflows.test_aes_unwrap_external_rfc3394_and_use_nonextractable_result,
            "C_UnwrapKey",
            True,
        ),
        (
            probe_key_workflows.test_sha256_derive_full_width_and_use_nonextractable_result,
            "C_DeriveKey",
            False,
        ),
        (
            probe_key_workflows.test_ecdh_p256_null_kdf_derive_and_use_nonextractable_result,
            "C_DeriveKey",
            False,
        ),
    ],
)
def test_key_workflow_uses_owned_handles_and_checks_independent_effect(
    case, operation: str, effect_missing: bool
):
    raw = WorkflowDouble()
    session = SimpleNamespace(
        raw=raw, sh=3, has_mechanism=lambda name: not (effect_missing and name == "CKM_AES_ECB")
    )
    objects = OwnedObjects(session)
    values: list[dict[str, Any]] = []
    try:
        case(objects, lambda _, value: values.append(value))
    finally:
        objects.close()
    [value] = values
    assert not raw.objects
    assert raw.operations[-2:] == ["destroy", "destroy"]
    assert value["ckr"] == 0 and value["operation"] == operation
    assert value["oracle"]["comparison"] == ("not_applicable" if effect_missing else "match")
    if operation != "C_WrapKey":
        assert ("encrypt" in raw.operations) != effect_missing
        assert value["context"]["completed_steps"] == (1 if effect_missing else 2)


@pytest.mark.parametrize(
    "shape", ("match", "not_session", "unavailable_length", "unproved_token", "explicit_refusal")
)
def test_keygen_metadata_never_queries_secret_and_keeps_unknown_width(
    monkeypatch: pytest.MonkeyPatch, shape: str
):
    raw = WorkflowDouble()
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))

    def attrs(_, session, handle, names, **kwargs):
        assert session == 3 and handle in raw.objects
        assert CKA_VALUE not in names and CKA_CLASS not in names
        assert kwargs == {"raw_bool": True, "verify_delivery": True}
        result = AttrReadResult()
        result.update(
            {
                CKA_KEY_TYPE: int(CKK_AES),
                CKA_VALUE_LEN: int(CK_UNAVAILABLE_INFORMATION)
                if shape == "unavailable_length"
                else 16,
                CKA_TOKEN: int(shape == "not_session"),
                CKA_SENSITIVE: 1,
                CKA_EXTRACTABLE: 0,
            }
        )
        if shape == "unproved_token":
            result.unproved_delivery.add(CKA_TOKEN)
        if shape == "explicit_refusal":
            del result[CKA_TOKEN]
            result.refusals[CKA_TOKEN] = AttrRefusal(int(CKR_ATTRIBUTE_TYPE_INVALID))
        return result

    monkeypatch.setattr(probe_key_workflows, "read_attributes", attrs)
    values: list[dict[str, Any]] = []
    expected_error = {
        "unproved_token": "Could not verify required AES key metadata delivery",
        "unavailable_length": "Could not interpret required AES key metadata",
    }.get(shape)
    try:
        with pytest.raises(RuntimeError, match=expected_error) if expected_error else nullcontext():
            probe_key_workflows.test_aes_session_keygen_and_readback_public_attributes(
                objects, lambda _, value: values.append(value), 128
            )
    finally:
        objects.close()
    [value] = values
    assert raw.operations == ["generate", "destroy"]
    assert value["operation"] == "C_GenerateKey"
    if expected_error:
        assert value["oracle"]["comparison"] == "not_applicable"
        assert value["context"]["returned_stage"] == "C_GenerateKey"
        assert value["context"]["completed_steps"] == 1
        assert "observed_key_bits" not in value["context"]
    elif shape == "explicit_refusal":
        assert value["context"]["returned_stage"] == "C_GetAttributeValue"
        assert value["behavior"] == "rejected" and value["ckr"] == int(CKR_ATTRIBUTE_TYPE_INVALID)
        assert value["oracle"]["comparison"] == "not_applicable"
    else:
        assert value["context"]["observed_key_bits"] == 128
        assert value["context"]["observed_token"] == (shape == "not_session")
        assert value["oracle"]["comparison"] == ("match" if shape == "match" else "mismatch")


def test_valid_positive_derive_template_rejection_is_a_precise_observation() -> None:
    raw = WorkflowDouble()
    raw.refuse_derive = True
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
    values: list[dict[str, Any]] = []
    try:
        probe_key_workflows.test_sha256_derive_full_width_and_use_nonextractable_result(
            objects, lambda _, value: values.append(value)
        )
    finally:
        objects.close()
    [value] = values
    assert raw.operations == ["create", "derive", "destroy"]
    assert value["operation"] == "C_DeriveKey"
    assert value["context"]["returned_stage"] == "C_DeriveKey"
    assert value["behavior"] == "rejected" and value["ckr"] == int(CKR_TEMPLATE_INCONSISTENT)
    assert value["oracle"]["comparison"] == "not_applicable"
