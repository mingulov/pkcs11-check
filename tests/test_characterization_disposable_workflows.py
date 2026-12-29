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
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from pkcs11_check.core._unit_discovery import discover_pytest_units
from pkcs11_check.core.test_selection import get_testcases_root
from pkcs11_check.raw.recipes import AttrReadResult, AttrRefusal, read_attributes
from pkcs11_check.raw.types_std import (
    CK_ECDH1_DERIVE_PARAMS,
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_COEFFICIENT,
    CKA_EC_POINT,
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
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases.characterization import probe_files
from pkcs11_check.testcases.characterization_disposable import (
    probe_key_workflows,
    probe_keypair,
    probe_sign,
    probe_verify,
)
from pkcs11_check.testcases.characterization_disposable._attribute_observation import (
    clean_refusal_ckr,
    describe_delivery_failure,
    profile_attr_is_delivered,
)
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

    def available_function_names(self) -> set[str]:
        # The receipt subclass also implements ordinary Verify.
        return {name for name in dir(self) if name.startswith("C_")}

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
    assert value["parameters"]["check_method"] == "independent_implementation"
    assert value["oracle"]["id"].startswith("host-external-verify-")
    assert value["oracle"]["comparison"] == ("mismatch" if corrupt else "match")
    assert "signature_hex" not in repr(value)


@pytest.mark.parametrize(
    ("case", "args", "method"),
    (
        (probe_sign.test_eddsa_sign_checked_by_host, ("Ed25519",), "independent_implementation"),
        *(
            (probe_verify.test_mldsa_verify_public_signature, (fixture,), "known_answer")
            for fixture in ("mldsa44-empty", "mldsa65-empty", "mldsa65-context", "mldsa87-empty")
        ),
        (
            probe_verify.test_rsa_pss_verify_public_signature,
            ("rsa2048-sha256-mgf-sha256-salt32-msg5", "host_digest"),
            "known_answer",
        ),
        (
            probe_verify.test_ecdsa_verify_public_signature,
            ("p256-sha3_256", "host_digest"),
            "known_answer",
        ),
        (
            probe_verify.test_eddsa_verify_public_signature,
            ("ed25519", "raw", "null"),
            "known_answer",
        ),
    ),
)
def test_classical_signature_method_is_stable_across_refusal(case, args, method):
    from pkcs11_check.core.characterization.observation import valid_observation

    class ReceiptDouble(WorkflowDouble):
        def __init__(self, refuse):
            super().__init__()
            self.refuse = refuse

        def C_SignInit(self, s, mechanism, handle):  # noqa: N802
            rv = super().C_SignInit(s, mechanism, handle)
            return int(CKR_FUNCTION_NOT_SUPPORTED) if self.refuse else rv

        def C_VerifyInit(self, s, mechanism, handle):  # noqa: N802
            assert s == 3 and handle in self.objects
            return int(CKR_FUNCTION_NOT_SUPPORTED) if self.refuse else int(CKR_OK)

        def C_Verify(self, s, data, n, signature, sn):  # noqa: N802
            assert s == 3 and sn > 0 and not self.refuse
            return int(CKR_OK)

    rows = []
    for refuse in (False, True):
        raw = ReceiptDouble(refuse)
        objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
        receipts = []
        try:
            case(objects, lambda _, row: receipts.append(row), *args)
        finally:
            objects.close()
        [row] = receipts
        assert valid_observation(row)
        rows.append(row)
    positive, refusal = rows
    assert positive["parameters"]["check_method"] == method
    assert positive["parameters"] == refusal["parameters"]
    assert positive["oracle"]["comparison"] == "match"
    assert refusal["ckr"] == CKR_FUNCTION_NOT_SUPPORTED
    assert refusal["oracle"]["comparison"] == "not_applicable"
    assert refusal["context"]["returned_stage"] == refusal["operation"] + "Init"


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
    assert value["parameters"]["check_method"] in ("known_answer", "independent_implementation")
    assert value["oracle"]["comparison"] == ("not_applicable" if effect_missing else "match")
    if operation != "C_WrapKey":
        assert ("encrypt" in raw.operations) != effect_missing
        assert value["context"]["completed_steps"] == (1 if effect_missing else 2)


@pytest.mark.parametrize(
    "shape",
    (
        *("match", "another_true", "not_sensitive", "not_session"),
        *("unavailable_length", "unproved_token", "explicit_refusal"),
    ),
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
                CKA_SENSITIVE: {"another_true": 0xFF, "not_sensitive": 0}.get(shape, 1),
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
        assert value["context"]["observed_sensitive"] == (shape != "not_sensitive")
        right = shape in ("match", "another_true")
        assert value["oracle"]["comparison"] == ("match" if right else "mismatch")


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


_AES_METADATA = (CKA_KEY_TYPE, CKA_VALUE_LEN, CKA_TOKEN, CKA_SENSITIVE, CKA_EXTRACTABLE)
_REFUSAL_CKRS = (int(CKR_ATTRIBUTE_SENSITIVE), int(CKR_ATTRIBUTE_TYPE_INVALID))


_CKR_NAMES = {
    int(CKR_ATTRIBUTE_SENSITIVE): "CKR_ATTRIBUTE_SENSITIVE",
    int(CKR_ATTRIBUTE_TYPE_INVALID): "CKR_ATTRIBUTE_TYPE_INVALID",
}
_ATTR_NAMES = {
    CKA_KEY_TYPE: "CKA_KEY_TYPE",
    CKA_VALUE_LEN: "CKA_VALUE_LEN",
    CKA_TOKEN: "CKA_TOKEN",
    CKA_SENSITIVE: "CKA_SENSITIVE",
    CKA_EXTRACTABLE: "CKA_EXTRACTABLE",
    CKA_EC_POINT: "CKA_EC_POINT",
}


def _aggregate(ckr: int) -> str:
    return f"aggregate RV {_CKR_NAMES[ckr]}, unattributed"


# shape -> (refusal factory | None, unproved mark, expected rendering from the CKR).
# The composite rows mirror the AttrRefusal constructors in raw/recipes.py: the
# bounded and overrun aggregate withholds (capacity + malformed), the paired-proof
# upgrade of an aggregate record (+ leaked_len), and the single-call record that
# gains the paired call's own RV (leaked_len + paired_ckr, no capacity).
_DELIVERY_SHAPES: dict[str, tuple[Any, bool, Any]] = {
    "missing": (None, False, lambda k: "[no reply]"),
    "unproved": (None, True, lambda k: "[unproved delivery]"),
    "malformed_length": (
        lambda k: AttrRefusal(k, malformed=True, reported_len=3),
        False,
        lambda k: f"{_CKR_NAMES[k]} [malformed length]",
    ),
    "leaked_length": (
        lambda k: AttrRefusal(k, leaked_len=4, reported_len=4),
        False,
        lambda k: f"{_CKR_NAMES[k]} [leaked length]",
    ),
    "malformed_unproved": (
        lambda k: AttrRefusal(k, malformed=True, reported_len=3),
        True,
        lambda k: f"{_CKR_NAMES[k]} [malformed length, unproved delivery]",
    ),
    "aggregate_bounded": (
        lambda k: AttrRefusal(k, malformed=True, reported_len=4, capacity=8),
        False,
        lambda k: f"{_aggregate(k)} [malformed length]",
    ),
    "aggregate_overrun": (
        lambda k: AttrRefusal(k, malformed=True, reported_len=12, capacity=8),
        False,
        lambda k: f"{_aggregate(k)} [reported length exceeds capacity, malformed length]",
    ),
    "aggregate_paired_leak_unproved": (
        lambda k: AttrRefusal(k, leaked_len=4, malformed=True, reported_len=4, capacity=4),
        True,
        lambda k: f"{_aggregate(k)} [leaked length, malformed length, unproved delivery]",
    ),
    "single_with_paired_leak": (
        lambda k: AttrRefusal(k, leaked_len=2, reported_len=4, paired_ckr=int(CKR_OK)),
        True,
        lambda k: (
            f"single re-read {_CKR_NAMES[k]}, paired call CKR_OK [leaked length, unproved delivery]"
        ),
    ),
    "single_with_paired_leak_malformed": (
        lambda k: AttrRefusal(
            k, leaked_len=2, malformed=True, reported_len=4, paired_ckr=int(CKR_OK)
        ),
        False,
        lambda k: (
            f"single re-read {_CKR_NAMES[k]}, paired call CKR_OK [leaked length, malformed length]"
        ),
    ),
}
# One attribute read on its own can never be an aggregate or paired record.
_SINGLE_ATTRIBUTE_SHAPES = (
    "missing",
    "unproved",
    "malformed_length",
    "leaked_length",
    "malformed_unproved",
)


def _aes_metadata_read(blocked: int, shape: str, ckr: int) -> AttrReadResult:
    """Fully proved AES metadata with exactly one attribute degraded."""
    result = AttrReadResult()
    result.update(
        {
            CKA_KEY_TYPE: int(CKK_AES),
            CKA_VALUE_LEN: 16,
            CKA_TOKEN: 0,
            CKA_SENSITIVE: 1,
            CKA_EXTRACTABLE: 0,
        }
    )
    if shape == "refused":
        del result[blocked]
        result.refusals[blocked] = AttrRefusal(ckr)
        return result
    factory, unproved, _expected = _DELIVERY_SHAPES[shape]
    if factory is not None:
        del result[blocked]
        result.refusals[blocked] = factory(ckr)
    elif shape == "missing":
        del result[blocked]
    if unproved:
        result.unproved_delivery.add(blocked)
    return result


def _failure_fragment(attribute: int, shape: str, ckr: int) -> str:
    """Expected failure text: attribute, CKR provenance where one was returned, shape bits."""
    return f"{_ATTR_NAMES[attribute]}: {_DELIVERY_SHAPES[shape][2](ckr)}"


@pytest.mark.parametrize("ckr", _REFUSAL_CKRS)
@pytest.mark.parametrize("shape", ("refused", *_DELIVERY_SHAPES))
@pytest.mark.parametrize("blocked", _AES_METADATA)
def test_keygen_metadata_credits_no_match_for_any_undelivered_attribute(
    monkeypatch: pytest.MonkeyPatch, blocked: int, shape: str, ckr: int
) -> None:
    raw = WorkflowDouble()
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
    monkeypatch.setattr(
        probe_key_workflows,
        "read_attributes",
        lambda *_a, **_k: _aes_metadata_read(blocked, shape, ckr),
    )
    values: list[dict[str, Any]] = []
    failure = ""
    try:
        if shape == "refused":
            probe_key_workflows.test_aes_session_keygen_and_readback_public_attributes(
                objects, lambda _, value: values.append(value), 128
            )
        else:
            with pytest.raises(
                RuntimeError, match="Could not verify required AES key metadata"
            ) as caught:
                probe_key_workflows.test_aes_session_keygen_and_readback_public_attributes(
                    objects, lambda _, value: values.append(value), 128
                )
            failure = str(caught.value)
    finally:
        objects.close()
    [value] = values
    assert raw.operations == ["generate", "destroy"]
    assert value["oracle"]["comparison"] == "not_applicable"
    assert not any(key.startswith("observed_") for key in value["context"])
    if shape == "refused":
        assert value["behavior"] == "rejected" and value["ckr"] == ckr
        assert value["context"]["returned_stage"] == "C_GetAttributeValue"
    else:
        assert value["behavior"] == "returned" and value["ckr"] == int(CKR_OK)
        assert value["context"]["returned_stage"] == "C_GenerateKey"
        assert value["context"]["completed_steps"] == 1
        # The exact read CKR survives in the failure, never in the measurement.
        # Complete string: no byte, number or provider text can ride along.
        assert failure == (
            "Could not verify required AES key metadata delivery "
            f"({_failure_fragment(blocked, shape, ckr)})"
        )


@pytest.mark.parametrize("ckr", _REFUSAL_CKRS)
def test_keygen_metadata_refusal_retains_the_exact_ckr(
    monkeypatch: pytest.MonkeyPatch, ckr: int
) -> None:
    raw = WorkflowDouble()
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
    monkeypatch.setattr(
        probe_key_workflows,
        "read_attributes",
        lambda *_a, **_k: _aes_metadata_read(CKA_VALUE_LEN, "refused", ckr),
    )
    values: list[dict[str, Any]] = []
    try:
        probe_key_workflows.test_aes_session_keygen_and_readback_public_attributes(
            objects, lambda _, value: values.append(value), 128
        )
    finally:
        objects.close()
    [value] = values
    assert value["ckr"] == ckr and value["behavior"] == "rejected"


class KeypairDouble(WorkflowDouble):
    """Signs with a host P-256 key so the probe's own verification can run."""

    def __init__(self) -> None:
        super().__init__()
        self.key = ec.generate_private_key(ec.SECP256R1())

    def point(self) -> bytes:
        raw_point = self.key.public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint
        )
        return b"\x04" + bytes([len(raw_point)]) + raw_point

    def C_Sign(self, s, data, n, output, output_len) -> int:  # noqa: N802
        assert s == 3 and self.initialized is not None
        self.operations.append("sign")
        r, sig_s = utils.decode_dss_signature(
            self.key.sign(bytes(data[:n]), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        )
        return self._write(r.to_bytes(32, "big") + sig_s.to_bytes(32, "big"), output, output_len)


def _run_keypair_probe(
    monkeypatch: pytest.MonkeyPatch, raw: KeypairDouble, read: Any
) -> tuple[list[dict[str, Any]], BaseException | None]:
    monkeypatch.setattr(probe_keypair, "gen_ec_keypair", lambda *_a, **_k: (7, 8))
    monkeypatch.setattr(probe_keypair, "read_attributes", lambda *_a, **_k: read())
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
    values: list[dict[str, Any]] = []
    error: BaseException | None = None
    try:
        probe_keypair.test_generated_ec_keypair_signs_under_its_own_public_key(
            objects, lambda _, value: values.append(value), "P-256"
        )
    except RuntimeError as exc:
        error = exc
    finally:
        # The double never created these handles; closing only walks them.
        raw.objects = {7: ({}, b""), 8: ({}, b"")}
        objects.close()
    return values, error


def test_keypair_point_with_proved_delivery_is_credited_as_a_match(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = KeypairDouble()

    def read() -> AttrReadResult:
        result = AttrReadResult()
        result[CKA_EC_POINT] = raw.point()
        return result

    values, error = _run_keypair_probe(monkeypatch, raw, read)
    [value] = values
    assert error is None
    assert raw.operations[:2] == ["sign_init", "sign"]
    assert value["oracle"]["comparison"] == "match"
    assert value["context"]["completed_steps"] == 3
    assert value["context"]["effect_mechanism_id"] == CKM_ECDSA


@pytest.mark.parametrize("ckr", _REFUSAL_CKRS)
@pytest.mark.parametrize("shape", _SINGLE_ATTRIBUTE_SHAPES)
def test_keypair_point_not_delivered_never_signs_or_matches(
    monkeypatch: pytest.MonkeyPatch, shape: str, ckr: int
) -> None:
    raw = KeypairDouble()

    def read() -> AttrReadResult:
        result = AttrReadResult()
        if shape == "unproved":
            result[CKA_EC_POINT] = raw.point()
        factory, unproved, _expected = _DELIVERY_SHAPES[shape]
        if factory is not None:
            result.refusals[CKA_EC_POINT] = factory(ckr)
        if unproved:
            result.unproved_delivery.add(CKA_EC_POINT)
        return result

    values, error = _run_keypair_probe(monkeypatch, raw, read)
    [value] = values
    assert isinstance(error, RuntimeError)
    assert str(error) == (
        "Could not obtain the fresh public EC point for verification "
        f"({_failure_fragment(CKA_EC_POINT, shape, ckr)})"
    )
    assert "sign_init" not in raw.operations and "sign" not in raw.operations
    assert value["oracle"]["comparison"] == "not_applicable"
    assert value["ckr"] == int(CKR_OK) and value["behavior"] == "returned"
    assert value["context"]["completed_steps"] == 1
    assert value["context"]["returned_stage"] == "C_GenerateKeyPair"


@pytest.mark.parametrize("ckr", _REFUSAL_CKRS)
def test_keypair_point_clean_refusal_is_recorded_with_its_exact_ckr(
    monkeypatch: pytest.MonkeyPatch, ckr: int
) -> None:
    raw = KeypairDouble()

    def read() -> AttrReadResult:
        result = AttrReadResult()
        result.refusals[CKA_EC_POINT] = AttrRefusal(ckr)
        return result

    values, error = _run_keypair_probe(monkeypatch, raw, read)
    [value] = values
    assert error is None
    assert "sign_init" not in raw.operations and "sign" not in raw.operations
    assert value["ckr"] == ckr
    assert value["behavior"] == "rejected"
    assert value["operation"] == "C_GenerateKeyPair"
    assert value["context"]["returned_stage"] == "C_GetAttributeValue"
    assert value["context"]["completed_steps"] == 1
    assert value["oracle"]["comparison"] == "not_applicable"


def test_keypair_point_refusal_outside_accepted_codes_keeps_raising(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = KeypairDouble()

    def read() -> AttrReadResult:
        result = AttrReadResult()
        result.refusals[CKA_EC_POINT] = AttrRefusal(int(CKR_TEMPLATE_INCONSISTENT))
        return result

    values, error = _run_keypair_probe(monkeypatch, raw, read)
    [diagnostic, value] = values
    assert diagnostic["stage"] == "C_GetAttributeValue"
    assert diagnostic["ckr"] == int(CKR_TEMPLATE_INCONSISTENT)
    assert isinstance(error, RuntimeError)
    assert "sign_init" not in raw.operations
    assert str(error) == (
        "Could not obtain the fresh public EC point for verification "
        "(CKA_EC_POINT: CKR_TEMPLATE_INCONSISTENT [refused])"
    )
    # Same as the AES readback: the record still describes the generate call.
    assert value["context"]["returned_stage"] == "C_GenerateKeyPair"
    assert value["oracle"]["comparison"] == "not_applicable"


def test_keygen_metadata_refusal_outside_accepted_codes_keeps_raising(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = WorkflowDouble()
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
    monkeypatch.setattr(
        probe_key_workflows,
        "read_attributes",
        lambda *_a, **_k: _aes_metadata_read(CKA_TOKEN, "refused", int(CKR_TEMPLATE_INCONSISTENT)),
    )
    values: list[dict[str, Any]] = []
    try:
        with pytest.raises(
            RuntimeError, match="Could not verify required AES key metadata"
        ) as caught:
            probe_key_workflows.test_aes_session_keygen_and_readback_public_attributes(
                objects, lambda _, value: values.append(value), 128
            )
    finally:
        objects.close()
    [diagnostic, value] = values
    assert diagnostic["stage"] == "C_GetAttributeValue"
    assert diagnostic["ckr"] == int(CKR_TEMPLATE_INCONSISTENT)
    assert str(caught.value) == (
        "Could not verify required AES key metadata delivery "
        "(CKA_TOKEN: CKR_TEMPLATE_INCONSISTENT [refused])"
    )
    assert value["context"]["returned_stage"] == "C_GenerateKey"
    assert value["oracle"]["comparison"] == "not_applicable"


@pytest.mark.parametrize(
    "point",
    (b"\x04\x03abc", b"\x04\x41" + b"\x00" * 65),
    ids=("truncated", "not_on_curve"),
)
def test_keypair_delivered_but_undecodable_point_is_a_mismatch_without_signing(
    monkeypatch: pytest.MonkeyPatch, point: bytes
) -> None:
    raw = KeypairDouble()

    def read() -> AttrReadResult:
        result = AttrReadResult()
        result[CKA_EC_POINT] = point
        return result

    values, error = _run_keypair_probe(monkeypatch, raw, read)
    [value] = values
    assert error is None
    assert "sign_init" not in raw.operations
    assert value["oracle"]["comparison"] == "mismatch"
    assert value["context"]["completed_steps"] == 2


_S = int(CKR_ATTRIBUTE_SENSITIVE)
_I = int(CKR_ATTRIBUTE_TYPE_INVALID)
_FORMATTER_TABLE = [
    # no refusal: an unproved mark or nothing at all
    (None, False, "[no reply]"),
    (None, True, "[unproved delivery]"),
    # plain refusal, then every orthogonal bit alone and combined
    (AttrRefusal(_S), False, "CKR_ATTRIBUTE_SENSITIVE [refused]"),
    (AttrRefusal(_S), True, "CKR_ATTRIBUTE_SENSITIVE [unproved delivery]"),
    (AttrRefusal(_I, malformed=True), False, "CKR_ATTRIBUTE_TYPE_INVALID [malformed length]"),
    (AttrRefusal(_S, leaked_len=4), False, "CKR_ATTRIBUTE_SENSITIVE [leaked length]"),
    (
        AttrRefusal(_S, leaked_len=4, malformed=True),
        False,
        "CKR_ATTRIBUTE_SENSITIVE [leaked length, malformed length]",
    ),
    (
        AttrRefusal(_S, leaked_len=4, malformed=True),
        True,
        "CKR_ATTRIBUTE_SENSITIVE [leaked length, malformed length, unproved delivery]",
    ),
    (
        AttrRefusal(_S, malformed=True),
        True,
        "CKR_ATTRIBUTE_SENSITIVE [malformed length, unproved delivery]",
    ),
    # aggregate RV: never a per-attribute cause, with or without other bits
    (AttrRefusal(_S, capacity=8), False, "aggregate RV CKR_ATTRIBUTE_SENSITIVE, unattributed"),
    (
        AttrRefusal(_S, malformed=True, reported_len=4, capacity=8),
        False,
        "aggregate RV CKR_ATTRIBUTE_SENSITIVE, unattributed [malformed length]",
    ),
    (
        AttrRefusal(_I, leaked_len=4, malformed=True, reported_len=4, capacity=4),
        True,
        "aggregate RV CKR_ATTRIBUTE_TYPE_INVALID, unattributed "
        "[leaked length, malformed length, unproved delivery]",
    ),
    # a reported length beyond the buffer is explicit; fit and shortfall are not overruns
    (
        AttrRefusal(_S, malformed=True, reported_len=12, capacity=8),
        False,
        "aggregate RV CKR_ATTRIBUTE_SENSITIVE, unattributed "
        "[reported length exceeds capacity, malformed length]",
    ),
    (
        AttrRefusal(_S, leaked_len=9, malformed=True, reported_len=9, capacity=8),
        True,
        "aggregate RV CKR_ATTRIBUTE_SENSITIVE, unattributed "
        "[reported length exceeds capacity, leaked length, malformed length, "
        "unproved delivery]",
    ),
    (
        AttrRefusal(_S, malformed=True, reported_len=8, capacity=8),
        False,
        "aggregate RV CKR_ATTRIBUTE_SENSITIVE, unattributed [malformed length]",
    ),
    (
        AttrRefusal(_S, malformed=True, reported_len=3, capacity=8),
        False,
        "aggregate RV CKR_ATTRIBUTE_SENSITIVE, unattributed [malformed length]",
    ),
    # no capacity, no overrun claim, whatever the reported length
    (
        AttrRefusal(_S, malformed=True, reported_len=99),
        False,
        "CKR_ATTRIBUTE_SENSITIVE [malformed length]",
    ),
    # paired-only leak: both calls named with their roles
    (
        AttrRefusal(_I, leaked_len=2, paired_ckr=_S),
        False,
        "single re-read CKR_ATTRIBUTE_TYPE_INVALID, paired call CKR_ATTRIBUTE_SENSITIVE "
        "[leaked length]",
    ),
    (
        AttrRefusal(_S, leaked_len=2, malformed=True, paired_ckr=int(CKR_OK)),
        True,
        "single re-read CKR_ATTRIBUTE_SENSITIVE, paired call CKR_OK "
        "[leaked length, malformed length, unproved delivery]",
    ),
    # a paired CKR beside an aggregate record keeps both roles, aggregate first
    (
        AttrRefusal(_S, leaked_len=2, capacity=4, paired_ckr=int(CKR_OK)),
        False,
        "aggregate RV CKR_ATTRIBUTE_SENSITIVE, unattributed; paired call CKR_OK [leaked length]",
    ),
]


@pytest.mark.parametrize(("refusal", "unproved", "expected"), _FORMATTER_TABLE)
def test_delivery_failure_formatter_renders_every_applicable_bit(
    refusal: AttrRefusal | None, unproved: bool, expected: str
) -> None:
    assert (
        describe_delivery_failure([(CKA_TOKEN, refusal, unproved, False)])
        == f"CKA_TOKEN: {expected}"
    )


@pytest.mark.parametrize(
    ("refusal", "unproved", "expected"),
    [
        (None, False, "[unavailable length on success]"),
        (None, True, "[unavailable length on success, unproved delivery]"),
        (
            AttrRefusal(_S, malformed=True),
            False,
            "CKR_ATTRIBUTE_SENSITIVE [unavailable length on success, malformed length]",
        ),
        (AttrRefusal(_S), False, "CKR_ATTRIBUTE_SENSITIVE [unavailable length on success]"),
    ],
)
def test_delivery_failure_formatter_names_the_sentinel_on_success(
    refusal: AttrRefusal | None, unproved: bool, expected: str
) -> None:
    assert (
        describe_delivery_failure([(CKA_TOKEN, refusal, unproved, True)])
        == f"CKA_TOKEN: {expected}"
    )


def test_keypair_sentinel_on_success_derived_by_the_real_reader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def get_attribute(_session: int, _handle: int, tmpl: Any, _count: int) -> int:
        tmpl[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        return int(CKR_OK)

    fake = SimpleNamespace(C_GetAttributeValue=get_attribute)
    raw = KeypairDouble()

    def read() -> AttrReadResult:
        return read_attributes(fake, 1, 1, [CKA_EC_POINT], verify_delivery=True)

    assert CKA_EC_POINT in read().unavailable_without_ckr
    values, error = _run_keypair_probe(monkeypatch, raw, read)
    assert isinstance(error, RuntimeError)
    assert str(error) == (
        "Could not obtain the fresh public EC point for verification "
        "(CKA_EC_POINT: [unavailable length on success])"
    )
    assert "sign_init" not in raw.operations
    assert values[0]["oracle"]["comparison"] == "not_applicable"
    assert values[0]["ckr"] == int(CKR_OK)


def test_keygen_sentinel_on_success_derived_by_the_real_reader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    widths = {int(CKA_KEY_TYPE): 8, int(CKA_VALUE_LEN): 8}

    def get_attribute(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        for i in range(count):
            kind = int(tmpl[i].type)
            if kind == int(CKA_KEY_TYPE):
                tmpl[i].ulValueLen = CK_UNAVAILABLE_INFORMATION
                continue
            width = widths.get(kind, 1)
            if tmpl[i].pValue is not None:
                ctypes.memmove(tmpl[i].pValue, bytes([1]) + bytes(width - 1), width)
            tmpl[i].ulValueLen = width
        return int(CKR_OK)

    real = read_attributes(
        SimpleNamespace(C_GetAttributeValue=get_attribute),
        1,
        1,
        list(_AES_METADATA),
        verify_delivery=True,
    )
    assert set(real.unavailable_without_ckr) == {CKA_KEY_TYPE} and not real.refusals
    raw = WorkflowDouble()
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
    monkeypatch.setattr(probe_key_workflows, "read_attributes", lambda *_a, **_k: real)
    values: list[dict[str, Any]] = []
    try:
        with pytest.raises(RuntimeError) as caught:
            probe_key_workflows.test_aes_session_keygen_and_readback_public_attributes(
                objects, lambda _, value: values.append(value), 128
            )
    finally:
        objects.close()
    assert str(caught.value) == (
        "Could not verify required AES key metadata delivery "
        "(CKA_KEY_TYPE: [unavailable length on success])"
    )
    assert values[0]["oracle"]["comparison"] == "not_applicable"
    assert values[0]["ckr"] == int(CKR_OK)


def test_delivery_failure_formatter_joins_attributes_and_carries_no_provider_text() -> None:
    text = describe_delivery_failure(
        [
            (CKA_TOKEN, AttrRefusal(_S, malformed=True, reported_len=1234567), False, False),
            (CKA_SENSITIVE, None, False, False),
        ]
    )
    assert (
        text == "CKA_TOKEN: CKR_ATTRIBUTE_SENSITIVE [malformed length]; CKA_SENSITIVE: [no reply]"
    )
    assert "1234567" not in text


def test_keygen_aggregate_refusal_derived_by_the_real_reader_keeps_its_provenance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Run the real read_attributes against a fake module; no hand-built refusal.

    The aggregate call refuses and one attribute's paired buffer receives
    non-zero bytes, so the reader emits aggregate/paired composites (the same
    scenario the reader's own refusal tests use).
    """
    secret = b"sek!"
    fields = list(_AES_METADATA)

    def get_attribute(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = len(secret)
        elif count > 1:
            ctypes.memmove(tmpl[1].pValue, secret, len(secret))
            tmpl[1].ulValueLen = len(secret)
        # Single re-reads claim success without writing anything.
        return int(CKR_ATTRIBUTE_SENSITIVE) if count > 1 else int(CKR_OK)

    fake = SimpleNamespace(C_GetAttributeValue=get_attribute)
    real = read_attributes(fake, 1, 1, fields, verify_delivery=True)
    refusals = real.refusals
    assert refusals, "the reader must have produced refusal records"
    assert all(r.capacity is not None for r in refusals.values())
    assert any(r.leaked_len is not None for r in refusals.values())

    raw = WorkflowDouble()
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
    monkeypatch.setattr(probe_key_workflows, "read_attributes", lambda *_a, **_k: real)
    values: list[dict[str, Any]] = []
    try:
        with pytest.raises(RuntimeError, match="Could not verify required AES key metadata") as e:
            probe_key_workflows.test_aes_session_keygen_and_readback_public_attributes(
                objects, lambda _, value: values.append(value), 128
            )
    finally:
        objects.close()
    plain = (
        "aggregate RV CKR_ATTRIBUTE_SENSITIVE, unattributed [malformed length, unproved delivery]"
    )
    assert str(e.value) == (
        "Could not verify required AES key metadata delivery ("
        f"CKA_KEY_TYPE: {plain}; "
        "CKA_VALUE_LEN: aggregate RV CKR_ATTRIBUTE_SENSITIVE, unattributed "
        "[leaked length, malformed length, unproved delivery]; "
        f"CKA_TOKEN: {plain}; CKA_SENSITIVE: {plain}; CKA_EXTRACTABLE: {plain})"
    )
    assert values[0]["oracle"]["comparison"] == "not_applicable"
    assert values[0]["ckr"] == int(CKR_OK)


def test_keygen_aggregate_overrun_derived_by_the_real_reader_is_explicit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One attribute reports 12 bytes against an 8-byte buffer under an aggregate refusal."""

    def get_attribute(_session: int, _handle: int, tmpl: Any, count: int) -> int:
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = 8
        elif count > 1:
            tmpl[1].ulValueLen = 12
        return int(CKR_ATTRIBUTE_SENSITIVE) if count > 1 else int(CKR_OK)

    real = read_attributes(
        SimpleNamespace(C_GetAttributeValue=get_attribute),
        1,
        1,
        list(_AES_METADATA),
        verify_delivery=True,
    )
    overrun = real.refusals[CKA_VALUE_LEN]
    assert (overrun.reported_len, overrun.capacity) == (12, 8)
    raw = WorkflowDouble()
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3, has_mechanism=lambda _: True))
    monkeypatch.setattr(probe_key_workflows, "read_attributes", lambda *_a, **_k: real)
    values: list[dict[str, Any]] = []
    try:
        with pytest.raises(RuntimeError) as caught:
            probe_key_workflows.test_aes_session_keygen_and_readback_public_attributes(
                objects, lambda _, value: values.append(value), 128
            )
    finally:
        objects.close()
    bounded = (
        "aggregate RV CKR_ATTRIBUTE_SENSITIVE, unattributed [malformed length, unproved delivery]"
    )
    assert str(caught.value) == (
        "Could not verify required AES key metadata delivery ("
        f"CKA_KEY_TYPE: {bounded}; "
        "CKA_VALUE_LEN: aggregate RV CKR_ATTRIBUTE_SENSITIVE, unattributed "
        "[reported length exceeds capacity, malformed length]; "
        f"CKA_TOKEN: {bounded}; CKA_SENSITIVE: {bounded}; CKA_EXTRACTABLE: {bounded})"
    )
    assert values[0]["oracle"]["comparison"] == "not_applicable"


def test_clean_refusal_selection_rejects_a_sentinel_marked_row() -> None:
    clean = (CKA_TOKEN, AttrRefusal(_S), False, False)
    assert clean_refusal_ckr([clean]) == _S
    assert clean_refusal_ckr([(CKA_TOKEN, AttrRefusal(_S), False, True)]) is None
    assert clean_refusal_ckr([clean, (CKA_SENSITIVE, AttrRefusal(_S), False, True)]) is None


def test_profile_delivery_predicate_rejects_a_sentinel_marked_value() -> None:
    delivered = AttrReadResult()
    delivered[CKA_TOKEN] = 0
    assert profile_attr_is_delivered(delivered, CKA_TOKEN)
    delivered.unavailable_without_ckr.add(CKA_TOKEN)
    assert not profile_attr_is_delivered(delivered, CKA_TOKEN)
    refused = AttrReadResult()
    refused.unavailable_without_ckr.add(CKA_TOKEN)
    assert not profile_attr_is_delivered(refused, CKA_TOKEN)


def test_a_refused_destruction_names_the_answers_of_the_module() -> None:
    """The reader sees what C_DestroyObject returned, each answer once."""
    from pkcs11_check.raw.types_std import CKR_FUNCTION_FAILED, CKR_KEY_HANDLE_INVALID, CKR_OK
    from pkcs11_check.testcases.characterization_disposable._crypto import OwnedObjects

    answers = {
        4: int(CKR_FUNCTION_FAILED),
        5: int(CKR_OK),
        6: int(CKR_KEY_HANDLE_INVALID),
        7: int(CKR_FUNCTION_FAILED),
    }
    raw = SimpleNamespace(C_DestroyObject=lambda _session, handle: answers[int(handle)])
    objects = OwnedObjects(SimpleNamespace(raw=raw, sh=3))
    for handle in answers:
        objects.add(lambda handle=handle: handle)
    with pytest.raises(RuntimeError, match="C_DestroyObject refused 3 of 4 own objects") as error:
        objects.close()
    assert str(error.value).endswith(": CKR_FUNCTION_FAILED, CKR_KEY_HANDLE_INVALID")
