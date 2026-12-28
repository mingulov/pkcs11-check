"""Test-only stand-in for signed-vectors / owner admission, no native library."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, rsa, utils
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.cmac import CMAC

from pkcs11_check import fixtures
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.ec import encode_named_curve_parameters

_ROOT, _MODULE, _RECEIPT, _LOG, _ATTEMPTS = map(Path, sys.argv[1:6])
_MODE = sys.argv[6]
_INTERFACE = "3.0" if _MODE.startswith(("aead-", "message-", "hotp-")) else "2.40"
_AEAD_FORMS = _MODE.removeprefix("aead-forms-") if _MODE.startswith("aead-forms-") else ""
if _MODE.startswith(("message-pq-", "verify-signature-")):
    _INTERFACE = "3.2"
_CLASSICAL = _MODE.startswith("message-signature-")
_EDWARDS = _MODE.startswith("message-eddsa-")
_PQ = _MODE.startswith("message-pq-")
_SIGNATURE_FIRST = _MODE.startswith("verify-signature-")
_HOTP = _MODE.startswith("hotp-")
_ASYMMETRIC_SIGNATURE = _CLASSICAL or _EDWARDS or _PQ
_SIGNATURE_MODE = _ASYMMETRIC_SIGNATURE or _MODE.startswith("message-mac-")
_CALLS: Counter[str] = Counter()
_AES_KEY_METADATA: dict[int, dict[int, bytes]] = {}
_TRACE: dict[str, list[str]] = {}
_CURRENT: str | None = None
_MECHANISMS = sorted(
    {int(v) for k, v in vars(ck).items() if k.startswith("CKM_") and isinstance(v, int)}
)
_OPEN: set[int] = set()
_HANDLES: dict[int, int] = {}
_VALUES: dict[int, bytes] = {}
_DIGESTS: dict[int, Any] = {}
_AEAD: dict[int, Any] = {}
_MESSAGE_AEAD: dict[int, tuple[int, int, bool, bytearray, bytes | None]] = {}
_MESSAGE_AEAD_CALLS = {"C_SessionCancel"} | {
    name
    for action in ("Encrypt", "Decrypt")
    for name in (
        f"C_Message{action}Init",
        f"C_{action}Message",
        f"C_{action}MessageBegin",
        f"C_{action}MessageNext",
        f"C_Message{action}Final",
    )
}
_XOF_AES: dict[int, int] = {}
_EC_PAIRS: dict[int, tuple[ec.EllipticCurvePrivateKey, bool]] = {}
_EC_SIGN: dict[int, int] = {}
_CIPHER: dict[int, tuple[int, Any]] = {}
_SIGNATURE_INITS = {"C_SignInit", "C_VerifyInit", "C_MessageSignInit", "C_MessageVerifyInit"}
_SIGNATURE_CALLS = _SIGNATURE_INITS | {
    "C_Sign",
    "C_Verify",
    "C_SignUpdate",
    "C_VerifyUpdate",
    "C_SignFinal",
    "C_VerifyFinal",
    "C_SignMessage",
    "C_VerifyMessage",
    "C_SignMessageBegin",
    "C_VerifyMessageBegin",
    "C_SignMessageNext",
    "C_VerifyMessageNext",
    "C_MessageSignFinal",
    "C_MessageVerifyFinal",
    "C_SessionCancel",
}
_SIGNATURES: dict[int, tuple[int, int, bytearray, bytes | None]] = {}
_SIGNATURE_KEYS: dict[int, dict[int, bytes]] = {}
_SIGNATURE_FIRST_CALLS = {
    "C_VerifySignatureInit",
    "C_VerifySignature",
    "C_VerifySignatureUpdate",
    "C_VerifySignatureFinal",
    "C_SessionCancel",
}
_SIGNATURE_FIRST_WIDTHS = {
    ck.CKM_SHA256_HMAC: 32,
    ck.CKM_AES_CMAC: 16,
    ck.CKM_SHA256_RSA_PKCS: 256,
    ck.CKM_SHA256_RSA_PKCS_PSS: 256,
    ck.CKM_ECDSA_SHA256: 64,
    ck.CKM_EDDSA: 64,
    ck.CKM_ML_DSA: 3309,
    ck.CKM_SLH_DSA: 7856,
}
_FIRST_SIGNATURES: dict[int, tuple[int, int, bytes, bytearray, bytes]] = {}
_HOTP_OPERATIONS = {"C_SignInit", "C_Sign", "C_SessionCancel"}
_HOTP_ACTIVE: dict[int, int] = {}
_CLASSICAL_MECHANISMS = {ck.CKM_SHA256_RSA_PKCS, ck.CKM_SHA256_RSA_PKCS_PSS, ck.CKM_ECDSA_SHA256}
_PQ_MECHANISMS = {
    ck.CKM_ML_DSA,
    ck.CKM_SLH_DSA,
    ck.CKM_HASH_ML_DSA_SHA256,
    ck.CKM_HASH_SLH_DSA_SHA3_256,
    ck.CKM_ML_DSA_KEY_PAIR_GEN,
    ck.CKM_SLH_DSA_KEY_PAIR_GEN,
}
_MLDSA_KEYS = {
    ck.CKP_ML_DSA_44: (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, 2420),
    ck.CKP_ML_DSA_65: (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 3309),
    ck.CKP_ML_DSA_87: (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 4627),
}


def _signature_key(handle: int, sign: bool) -> dict[int, bytes]:
    attrs = _SIGNATURE_KEYS[handle]
    assert int.from_bytes(attrs[ck.CKA_CLASS], sys.byteorder) == (
        ck.CKO_PRIVATE_KEY if sign else ck.CKO_PUBLIC_KEY
    )
    assert attrs[ck.CKA_SIGN if sign else ck.CKA_VERIFY] == b"\x01"
    assert (ck.CKA_VERIFY if sign else ck.CKA_SIGN) not in attrs
    if sign:
        assert attrs[ck.CKA_SENSITIVE] == b"\x01" and attrs[ck.CKA_EXTRACTABLE] == b"\0"
    return attrs


def _classical_effect(
    mechanism: int, handle: int, data: bytes, inputs: tuple[Any, ...], sign: bool
) -> int:
    attrs = _signature_key(handle, sign)
    digest = hashes.SHA256()

    if mechanism == ck.CKM_ECDSA_SHA256:
        assert int.from_bytes(attrs[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_EC
        assert attrs[ck.CKA_EC_PARAMS] == encode_named_curve_parameters("secp256r1")
        algorithm = ec.ECDSA(digest)
        curve = ec.SECP256R1()
        width = 64
        if sign:
            scalar = int.from_bytes(attrs[ck.CKA_VALUE], "big")
            key = ec.derive_private_key(scalar, curve)
            r, s = utils.decode_dss_signature(key.sign(data, algorithm))
            answer = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        else:
            point = attrs[ck.CKA_EC_POINT]
            assert len(point) == 67 and point[:3] == b"\x04\x41\x04"
            ec_public = ec.EllipticCurvePublicKey.from_encoded_point(curve, point[2:])
            native = bytes(inputs[0][: inputs[1]])
            assert len(native) == inputs[1] == width
            signature = utils.encode_dss_signature(
                int.from_bytes(native[:32], "big"), int.from_bytes(native[32:], "big")
            )
            ec_public.verify(signature, data, algorithm)
    else:
        assert int.from_bytes(attrs[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_RSA
        public = rsa.RSAPublicNumbers(
            int.from_bytes(attrs[ck.CKA_PUBLIC_EXPONENT], "big"),
            int.from_bytes(attrs[ck.CKA_MODULUS], "big"),
        )
        pad = (
            rsa_padding.PSS(mgf=rsa_padding.MGF1(digest), salt_length=32)
            if mechanism == ck.CKM_SHA256_RSA_PKCS_PSS
            else rsa_padding.PKCS1v15()
        )
        width = 256
        if sign:
            private = rsa.RSAPrivateNumbers(
                p=int.from_bytes(attrs[ck.CKA_PRIME_1], "big"),
                q=int.from_bytes(attrs[ck.CKA_PRIME_2], "big"),
                d=int.from_bytes(attrs[ck.CKA_PRIVATE_EXPONENT], "big"),
                dmp1=int.from_bytes(attrs[ck.CKA_EXPONENT_1], "big"),
                dmq1=int.from_bytes(attrs[ck.CKA_EXPONENT_2], "big"),
                iqmp=int.from_bytes(attrs[ck.CKA_COEFFICIENT], "big"),
                public_numbers=public,
            ).private_key()
            answer = private.sign(data, pad, digest)
        else:
            assert ck.CKA_PRIVATE_EXPONENT not in attrs and inputs[1] == width
            public.public_key().verify(bytes(inputs[0][: inputs[1]]), data, pad, digest)
    if sign:
        assert inputs[1]._obj.value == width == len(answer)
        if _MODE == "message-signature-mismatch":
            answer = bytes((answer[0] ^ 1,)) + answer[1:]
        _write_output(inputs, answer)
    return ck.CKR_OK


def _edwards_effect(
    handle: int, data: bytes, context: bytes | None, inputs: tuple[Any, ...], sign: bool
) -> int:
    attrs = _signature_key(handle, sign)
    assert int.from_bytes(attrs[ck.CKA_KEY_TYPE], sys.byteorder) == ck.CKK_EC_EDWARDS
    curve = attrs[ck.CKA_EC_PARAMS]
    if context is None:
        assert curve in (b"\x06\x03\x2b\x65\x70", b"\x06\x03\x2b\x65\x71")
        is_255 = curve[-1] == 0x70
    else:
        assert curve in (b"\x13\x0cedwards25519", b"\x13\x0aedwards448")
        is_255 = curve.endswith(b"25519")
        assert bool(context) == is_255
    width = 64 if is_255 else 114
    if sign:
        assert not context and inputs[1]._obj.value == width
        key_class = ed25519.Ed25519PrivateKey if is_255 else ed448.Ed448PrivateKey
        answer = key_class.from_private_bytes(attrs[ck.CKA_VALUE]).sign(data)
        if _MODE == "message-eddsa-cancel-interrupted":
            inputs[1]._obj.value = width + 1
            return ck.CKR_BUFFER_TOO_SMALL
        if _MODE == "message-eddsa-mismatch":
            answer = bytes((answer[0] ^ 1,)) + answer[1:]
        _write_output(inputs, answer)
        return ck.CKR_OK

    assert ck.CKA_VALUE not in attrs and inputs[1] == width
    point = attrs[ck.CKA_EC_POINT]
    signature = bytes(inputs[0][: inputs[1]])
    if context:
        from pkcs11_check.testcases.characterization_disposable.probe_verify import public_vector

        # This branch checks the exact published input tuple at the ABI.
        # The host Ed25519 verifier does not implement Ed25519ctx.
        vector = {b"foo": "ed25519ctx-foo", b"bar": "ed25519ctx-bar"}[context]
        row = public_vector(vector)
        assert bytes.fromhex(row["message_hex"]) == data
        assert bytes.fromhex(row["public_hex"]) == point
        assert bytes.fromhex(row["signature_hex"]) == signature
    else:
        verifier = ed25519.Ed25519PublicKey if is_255 else ed448.Ed448PublicKey
        verifier.from_public_bytes(point).verify(signature, data)
    return ck.CKR_OK


def _slh_keypair(args: tuple[Any, ...]) -> int:
    session, mech, pub, pub_count, priv, priv_count, public, private = args
    native = mech._obj
    assert session in _OPEN and native.mechanism == ck.CKM_SLH_DSA_KEY_PAIR_GEN
    assert not native.pParameter and not native.ulParameterLen
    public_attrs, private_attrs = _attributes(pub, pub_count), _attributes(priv, priv_count)
    for attrs in (public_attrs, private_attrs):
        assert attrs[ck.CKA_TOKEN] == attrs[ck.CKA_PRIVATE] == b"\0"
    assert ck.CKA_PARAMETER_SET not in private_attrs
    parameter = public_attrs[ck.CKA_PARAMETER_SET]
    assert int.from_bytes(parameter, sys.byteorder) in (
        ck.CKP_SLH_DSA_SHA2_128S,
        ck.CKP_SLH_DSA_SHAKE_128S,
    )
    if _MODE == "message-pq-gen-refused":
        return ck.CKR_TEMPLATE_INCONSISTENT
    public_handle = 1000 + 2 * sum(_CALLS.values())
    for output, handle, key_class, attrs in (
        (public, public_handle, ck.CKO_PUBLIC_KEY, public_attrs),
        (private, public_handle + 1, ck.CKO_PRIVATE_KEY, private_attrs),
    ):
        output._obj.value = handle
        _HANDLES[handle] = session
        _SIGNATURE_KEYS[handle] = {
            **attrs,
            ck.CKA_CLASS: bytes(ck.CK_ULONG(key_class)),
            ck.CKA_KEY_TYPE: bytes(ck.CK_ULONG(ck.CKK_SLH_DSA)),
            ck.CKA_PARAMETER_SET: parameter,
        }
    return ck.CKR_OK


def _is_mldsa(mech: Any) -> bool:
    return bool(mech._obj.mechanism == ck.CKM_ML_DSA_KEY_PAIR_GEN)


def _mldsa_keypair(args: tuple[Any, ...]) -> int:
    session, mech, pub, pub_count, priv, priv_count, public, private = args
    assert session in _OPEN and mech._obj.mechanism == ck.CKM_ML_DSA_KEY_PAIR_GEN
    if _MODE == "message-pq-import-refused":
        return ck.CKR_TEMPLATE_INCONSISTENT
    public_attrs, private_attrs = _attributes(pub, pub_count), _attributes(priv, priv_count)
    parameter = public_attrs[ck.CKA_PARAMETER_SET]
    key = _MLDSA_KEYS[int.from_bytes(parameter, sys.byteorder)][0].generate()
    handle = 1000 + 2 * sum(_CALLS.values())
    for output, number, key_class, attrs in (
        (public, handle, ck.CKO_PUBLIC_KEY, public_attrs),
        (private, handle + 1, ck.CKO_PRIVATE_KEY, private_attrs),
    ):
        output._obj.value = number
        _HANDLES[number] = session
        _SIGNATURE_KEYS[number] = {
            **attrs,
            ck.CKA_CLASS: bytes(ck.CK_ULONG(key_class)),
            ck.CKA_KEY_TYPE: bytes(ck.CK_ULONG(ck.CKK_ML_DSA)),
            ck.CKA_PARAMETER_SET: parameter,
        }
    _SIGNATURE_KEYS[handle][ck.CKA_VALUE] = key.public_key().public_bytes_raw()
    _SIGNATURE_KEYS[handle + 1][ck.CKA_SEED] = key.private_bytes_raw()
    return ck.CKR_OK


def _held_pq_verification(
    mechanism: int, parameter: int, public: bytes, data: bytes, context: bytes, signature: bytes
) -> int:
    from pkcs11_check.testcases.characterization_disposable.probe_pq_vectors import (
        _KEYS,
        load_positive_vector,
    )

    if mechanism == ck.CKM_SLH_DSA:
        vectors = (load_positive_vector(case) for case in (258, 33, 98, 120, 148, 309, 405))
    elif mechanism == ck.CKM_HASH_SLH_DSA_SHA3_256:
        vectors = iter((load_positive_vector(271),))
    else:
        assert mechanism == ck.CKM_HASH_ML_DSA_SHA256
        vectors = iter((load_positive_vector(82, "ml"),))
    # These are wire checks against held external positives. The stand-in
    # makes no claim to implement SLH-DSA or the named prehash algorithms.
    for vector in vectors:
        if _KEYS[vector.parameter_set].parameter == parameter and (
            vector.public,
            vector.message,
            vector.context,
            vector.signature,
        ) == (public, data, context, signature):
            return ck.CKR_OK
    return ck.CKR_SIGNATURE_INVALID


def _pq_effect(
    mechanism: int, handle: int, data: bytes, context: bytes, inputs: tuple[Any, ...], sign: bool
) -> int:
    attrs = _signature_key(handle, sign)
    parameter = int.from_bytes(attrs[ck.CKA_PARAMETER_SET], sys.byteorder)
    key_type = int.from_bytes(attrs[ck.CKA_KEY_TYPE], sys.byteorder)
    if mechanism == ck.CKM_SLH_DSA and ck.CKA_VALUE not in attrs:
        assert key_type == ck.CKK_SLH_DSA and not context
        # Script a signature for the generated pair, tied to the exact public
        # input and the pair identity. No SLH-DSA implementation is simulated.
        pair = handle - int(sign)
        stamp = hashlib.sha256(data + pair.to_bytes(8, "big")).digest()
        width = 7856
        answer = (stamp * ((width + len(stamp) - 1) // len(stamp)))[:width]
        if sign:
            assert inputs[1]._obj.value == width
            _write_output(inputs, answer)
            return ck.CKR_OK
        return (
            ck.CKR_OK
            if inputs[1] == width and bytes(inputs[0][:width]) == answer
            else ck.CKR_SIGNATURE_INVALID
        )

    if mechanism != ck.CKM_ML_DSA:
        assert not sign
        return _held_pq_verification(
            mechanism, parameter, attrs[ck.CKA_VALUE], data, context, bytes(inputs[0][: inputs[1]])
        )
    assert key_type == ck.CKK_ML_DSA
    private_cls, public_cls, width = _MLDSA_KEYS[parameter]
    if not sign:
        assert inputs[1] == width and ck.CKA_SEED not in attrs
        public_cls.from_public_bytes(attrs[ck.CKA_VALUE]).verify(
            bytes(inputs[0][:width]), data, context
        )
        return ck.CKR_OK
    assert inputs[1]._obj.value == width
    if _MODE == "message-pq-cancel-interrupted":
        inputs[1]._obj.value = width + 1
        return ck.CKR_BUFFER_TOO_SMALL
    assert len(attrs[ck.CKA_SEED]) == 32 and ck.CKA_VALUE not in attrs
    answer = private_cls.from_seed_bytes(attrs[ck.CKA_SEED]).sign(data, context)
    if _MODE == "message-pq-mismatch":
        answer = bytes((answer[0] ^ 1,)) + answer[1:]
    _write_output(inputs, answer)
    return ck.CKR_OK


def _hotp_call(name: str, args: tuple[Any, ...]) -> int:
    sh = args[0]
    if name == "C_SignInit":
        _, mech_arg, handle = args
        assert sh not in _HOTP_ACTIVE and _HANDLES[handle] == sh
        attrs = _SIGNATURE_KEYS[handle]
        assert attrs[ck.CKA_CLASS] == bytes(ck.CK_ULONG(ck.CKO_OTP_KEY))
        assert attrs[ck.CKA_KEY_TYPE] == bytes(ck.CK_ULONG(ck.CKK_HOTP))
        assert attrs[ck.CKA_SIGN] == attrs[ck.CKA_SENSITIVE] == b"\x01"
        assert attrs[ck.CKA_EXTRACTABLE] == b"\x00" and ck.CKA_VERIFY not in attrs
        assert attrs[ck.CKA_VALUE] == b"12345678901234567890"
        assert attrs[ck.CKA_OTP_COUNTER] == bytes(8)
        mandatory = bytes(ck.CK_ULONG(ck.CK_OTP_PARAM_MANDATORY))
        assert attrs[ck.CKA_OTP_COUNTER_REQUIREMENT] == mandatory
        for field in (
            ck.CKA_OTP_PIN_REQUIREMENT,
            ck.CKA_OTP_TIME_REQUIREMENT,
            ck.CKA_OTP_CHALLENGE_REQUIREMENT,
        ):
            assert attrs[field] == bytes(ck.CK_ULONG(ck.CK_OTP_PARAM_IGNORED))
        assert attrs[ck.CKA_OTP_FORMAT] == bytes(ck.CK_ULONG(ck.CK_OTP_FORMAT_DECIMAL))
        assert attrs[ck.CKA_OTP_LENGTH] == bytes(ck.CK_ULONG(6))
        mech = mech_arg._obj
        assert mech.mechanism == ck.CKM_HOTP
        assert mech.ulParameterLen == ctypes.sizeof(ck.CK_OTP_PARAMS)
        params = ck.CK_OTP_PARAMS.from_address(mech.pParameter)
        assert params.ulCount == 2
        entries = (ck.CK_OTP_PARAM * 2).from_address(params.pParams)
        fields = [
            (entry.type, ctypes.string_at(entry.pValue, entry.ulValueLen)) for entry in entries
        ]
        assert fields == [
            (ck.CK_OTP_COUNTER, (1).to_bytes(8, "big")),
            (ck.CK_OTP_FLAGS, bytes(ck.CK_FLAGS(ck.CKF_EXCLUDE_PIN))),
        ]
        if _MODE == "hotp-init-refused":
            return ck.CKR_MECHANISM_PARAM_INVALID
        _HOTP_ACTIVE[sh] = handle
        return ck.CKR_OK

    assert _HOTP_ACTIVE[sh] in _SIGNATURE_KEYS
    if name == "C_SessionCancel":
        assert args[1] == ck.CKF_SIGN and _MODE == "hotp-cancel-interrupted"
        raise RuntimeError("Scripted interruption during HOTP cancellation")
    assert name == "C_Sign"
    _, data, data_size, output, size_arg = args
    assert data is None and data_size == 0 and output is not None
    size = size_arg._obj
    assert size.value == 512
    if _MODE == "hotp-cancel-interrupted":
        size.value += 1
        return ck.CKR_BUFFER_TOO_SMALL
    del _HOTP_ACTIVE[sh]
    if _MODE == "hotp-data-refused":
        return ck.CKR_FUNCTION_NOT_SUPPORTED
    _write_hotp_output(output, size)
    return ck.CKR_OK


def _write_hotp_output(output: ctypes.Array[ck.CK_BYTE], size: ck.CK_ULONG) -> None:
    base = ctypes.addressof(output)
    header_size = ctypes.sizeof(ck.CK_OTP_SIGNATURE_INFO)
    entries_size = ctypes.sizeof(ck.CK_OTP_PARAM) * 2
    value_start = header_size + entries_size
    otp = b"287083" if _MODE == "hotp-wrong-code" else b"287082"
    counter = (1).to_bytes(8, "big")
    total = value_start + len(counter) + len(otp)
    assert total < size.value
    if _MODE != "hotp-no-output":
        header = ck.CK_OTP_SIGNATURE_INFO.from_buffer(output)
        header.pParams = base + header_size
        header.ulCount = 2
        entries = (ck.CK_OTP_PARAM * 2).from_buffer(output, header_size)
        other = ck.CK_OTP_VALUE if _MODE == "hotp-duplicate" else ck.CK_OTP_COUNTER
        entries[0] = ck.CK_OTP_PARAM(other, base + value_start, len(counter))
        entries[1] = ck.CK_OTP_PARAM(ck.CK_OTP_VALUE, base + value_start + len(counter), len(otp))
        output[value_start:total] = counter + otp
    if _MODE == "hotp-outside-params":
        total = header_size
    elif _MODE == "hotp-outside-value":
        total = value_start + len(counter)
    size.value = total


def _signature_first_call(name: str, args: tuple[Any, ...]) -> int:
    sh = args[0]
    if name == "C_VerifySignatureInit":
        _, mech_arg, handle, signature, width = args
        assert sh not in _FIRST_SIGNATURES and _HANDLES[handle] == sh
        mech = mech_arg._obj
        mechanism = mech.mechanism
        assert signature is not None and width == _SIGNATURE_FIRST_WIDTHS[mechanism]
        context = b""
        if mechanism == ck.CKM_SHA256_RSA_PKCS_PSS:
            assert mech.ulParameterLen == ctypes.sizeof(ck.CK_RSA_PKCS_PSS_PARAMS)
            pss = ck.CK_RSA_PKCS_PSS_PARAMS.from_address(mech.pParameter)
            assert (pss.hashAlg, pss.mgf, pss.sLen) == (ck.CKM_SHA256, ck.CKG_MGF1_SHA256, 32)
        elif mechanism in (ck.CKM_ML_DSA, ck.CKM_SLH_DSA):
            assert mech.ulParameterLen == ctypes.sizeof(ck.CK_SIGN_ADDITIONAL_CONTEXT)
            pq = ck.CK_SIGN_ADDITIONAL_CONTEXT.from_address(mech.pParameter)
            assert pq.hedgeVariant == ck.CKH_HEDGE_PREFERRED and 0 < pq.ulContextLen <= 255
            assert pq.pContext
            context = ctypes.string_at(pq.pContext, pq.ulContextLen)
        else:
            assert not mech.pParameter and mech.ulParameterLen == 0
        if _MODE == "verify-signature-init":
            return ck.CKR_SIGNATURE_LEN_RANGE
        _FIRST_SIGNATURES[sh] = (mechanism, handle, bytes(signature[:width]), bytearray(), context)
        return ck.CKR_OK

    mechanism, handle, signature, data, context = _FIRST_SIGNATURES[sh]
    if name == "C_SessionCancel":
        assert args[1] == ck.CKF_VERIFY
        if _MODE == "verify-signature-cancel-interrupted":
            raise RuntimeError("Scripted interruption during signature verification cancellation")
        if _MODE == "verify-signature-cancel-refused":
            return ck.CKR_OPERATION_CANCEL_FAILED
        del _FIRST_SIGNATURES[sh]
        return ck.CKR_OK
    if name == "C_VerifySignatureUpdate":
        _, part, length = args
        if _MODE.startswith("verify-signature-cancel-"):
            # Script an unexpected size refusal and an unconfirmed operation.
            return ck.CKR_BUFFER_TOO_SMALL
        if _MODE == "verify-signature-update" and data:
            del _FIRST_SIGNATURES[sh]
            return ck.CKR_DATA_LEN_RANGE
        data.extend(ctypes.string_at(part, length))
        return ck.CKR_OK
    if name == "C_VerifySignature":
        assert not data
        _, part, length = args
        data.extend(ctypes.string_at(part, length))
    else:
        assert name == "C_VerifySignatureFinal" and len(args) == 1 and data
    del _FIRST_SIGNATURES[sh]
    if _MODE in {"verify-signature-data", "verify-signature-final"}:
        return ck.CKR_SIGNATURE_INVALID
    if _MODE == "verify-signature-device":
        return ck.CKR_DEVICE_ERROR

    if mechanism in (ck.CKM_SHA256_HMAC, ck.CKM_AES_CMAC):
        attrs = _SIGNATURE_KEYS[handle]
        assert int.from_bytes(attrs[ck.CKA_CLASS], sys.byteorder) == ck.CKO_SECRET_KEY
        assert attrs[ck.CKA_VERIFY] == b"\x01" and ck.CKA_SIGN not in attrs
        key_type = int.from_bytes(attrs[ck.CKA_KEY_TYPE], sys.byteorder)
        key = attrs[ck.CKA_VALUE]
        if mechanism == ck.CKM_AES_CMAC:
            assert key_type == ck.CKK_AES
            mac = CMAC(algorithms.AES(key))
            mac.update(bytes(data))
            expected = mac.finalize()
        else:
            assert key_type == ck.CKK_GENERIC_SECRET
            expected = hmac.digest(key, data, "sha256")
        return ck.CKR_OK if hmac.compare_digest(signature, expected) else ck.CKR_SIGNATURE_INVALID
    inputs = (signature, len(signature))
    if mechanism == ck.CKM_EDDSA:
        return _edwards_effect(handle, bytes(data), None, inputs, False)
    if mechanism in (ck.CKM_ML_DSA, ck.CKM_SLH_DSA):
        return _pq_effect(mechanism, handle, bytes(data), context, inputs, False)
    return _classical_effect(mechanism, handle, bytes(data), inputs, False)


def _signature_call(name: str, args: tuple[Any, ...]) -> int:
    sh = args[0]
    if name in _SIGNATURE_INITS:
        assert sh not in _SIGNATURES and _HANDLES[args[2]] == sh
        mech = args[1]._obj
        context: bytes | None = None
        if _CLASSICAL and mech.mechanism == ck.CKM_SHA256_RSA_PKCS_PSS:
            assert mech.ulParameterLen == ctypes.sizeof(ck.CK_RSA_PKCS_PSS_PARAMS)
            pss = ck.CK_RSA_PKCS_PSS_PARAMS.from_address(mech.pParameter)
            assert (pss.hashAlg, pss.mgf, pss.sLen) == (ck.CKM_SHA256, ck.CKG_MGF1_SHA256, 32)
        elif _EDWARDS and mech.pParameter:
            assert mech.ulParameterLen == ctypes.sizeof(ck.CK_EDDSA_PARAMS)
            eddsa = ck.CK_EDDSA_PARAMS.from_address(mech.pParameter)
            assert eddsa.phFlag == 0 and eddsa.ulContextDataLen in (0, 3)
            assert bool(eddsa.pContextData) == bool(eddsa.ulContextDataLen)
            context = (
                ctypes.string_at(eddsa.pContextData, eddsa.ulContextDataLen)
                if eddsa.pContextData
                else b""
            )
        elif _PQ and mech.pParameter:
            assert mech.ulParameterLen == ctypes.sizeof(ck.CK_SIGN_ADDITIONAL_CONTEXT)
            pq = ck.CK_SIGN_ADDITIONAL_CONTEXT.from_address(mech.pParameter)
            assert pq.hedgeVariant == ck.CKH_HEDGE_PREFERRED and 0 < pq.ulContextLen <= 255
            assert pq.pContext
            context = ctypes.string_at(pq.pContext, pq.ulContextLen)
        else:
            assert not mech.pParameter and mech.ulParameterLen == 0
        if _MODE == "message-mac-init-refused":
            return ck.CKR_FUNCTION_NOT_SUPPORTED
        if _MODE == "message-eddsa-init-refused":
            assert context == b""
            return ck.CKR_MECHANISM_PARAM_INVALID
        _SIGNATURES[sh] = (mech.mechanism, args[2], bytearray(), context)
        return ck.CKR_OK
    mechanism, key, data, context = _SIGNATURES[sh]
    if name == "C_SessionCancel":
        flag = (
            ck.CKF_MESSAGE_VERIFY
            if _MODE.startswith("message-mac-verify-")
            else ck.CKF_MESSAGE_SIGN
        )
        assert args[1] == flag
        if (
            _MODE
            in {
                "message-mac-cancel-interrupted",
                "message-eddsa-cancel-interrupted",
                "message-pq-cancel-interrupted",
            }
            or _MODE.startswith("message-mac-device-")
            and _MODE.endswith("-interrupted")
        ):
            raise RuntimeError("Scripted interruption during cancellation")
        if _MODE == "message-mac-cancel-refused" or (
            _MODE.startswith("message-mac-device-") and _MODE.endswith("-refused")
        ):
            return ck.CKR_OPERATION_CANCEL_FAILED
        del _SIGNATURES[sh]
        return ck.CKR_OK
    if name in {"C_MessageSignFinal", "C_MessageVerifyFinal"}:
        assert len(args) == 1 and data
        if _MODE.startswith(("message-mac-final-refused", "message-mac-verify-final-refused")):
            return ck.CKR_FUNCTION_NOT_SUPPORTED
        if _MODE == "message-mac-final-device":
            return ck.CKR_DEVICE_ERROR
        del _SIGNATURES[sh]
        return ck.CKR_OK
    is_message = "Message" in name
    inputs = args[1:]
    if is_message:
        assert inputs[:2] == (None, 0)
        inputs = inputs[2:]
    if name.endswith("Begin"):
        assert not inputs and not data
        if _MODE == "message-signature-begin-refused":
            return ck.CKR_FUNCTION_NOT_SUPPORTED
        return ck.CKR_OK
    if not name.endswith("Final"):
        data.extend(ctypes.string_at(inputs[0], inputs[1]))
        inputs = inputs[2:]
    signing = "Sign" in name
    if name == "C_SignMessageNext" and _MODE.startswith("message-mac-device-"):
        position = "first" if inputs[0] is None else "last"
        if _MODE.startswith(f"message-mac-device-{position}-"):
            return ck.CKR_DEVICE_ERROR
    if name.endswith("Update") or (name.endswith("Next") and inputs[0] is None):
        assert inputs == (() if name.endswith("Update") else (None, None if signing else 0))
        return ck.CKR_OK
    assert inputs[0] is not None  # The terminal data call is never an output query.
    if _MODE == "message-mac-data-refused":
        return ck.CKR_FUNCTION_NOT_SUPPORTED
    if _MODE == "message-mac-device":
        return ck.CKR_DEVICE_ERROR
    if _ASYMMETRIC_SIGNATURE:
        if _PQ:
            result = _pq_effect(mechanism, key, bytes(data), context or b"", inputs, signing)
        elif _EDWARDS:
            result = _edwards_effect(key, bytes(data), context, inputs, signing)
        else:
            result = _classical_effect(mechanism, key, bytes(data), inputs, signing)
        if not is_message and result == ck.CKR_OK:
            del _SIGNATURES[sh]
        return result
    if mechanism == ck.CKM_AES_CMAC:
        ctx = CMAC(algorithms.AES(_VALUES[key]))
        ctx.update(bytes(data))
        tag = ctx.finalize()
    else:
        assert mechanism == ck.CKM_SHA256_HMAC
        tag = hmac.digest(_VALUES[key], bytes(data), "sha256")
    if signing:
        assert inputs[1]._obj.value == len(tag)
        if _MODE in {
            "message-mac-cancel-refused",
            "message-mac-cancel-interrupted",
            "message-mac-no-cancel",
        }:
            inputs[1]._obj.value = len(tag) + 1
            return ck.CKR_BUFFER_TOO_SMALL
        if _MODE in {"message-mac-mismatch", "message-mac-final-refused-mismatch"}:
            tag = bytes((tag[0] ^ 1,)) + tag[1:]
        _write_output(inputs, tag)
    else:
        assert bytes(inputs[0][: inputs[1]]) == tag and inputs[1] == len(tag)
        if _MODE in {"message-mac-verify-rejected", "message-mac-verify-final-refused-rejected"}:
            return ck.CKR_SIGNATURE_INVALID
    if not is_message:
        del _SIGNATURES[sh]
    return ck.CKR_OK


class InertRaw(RawPKCS11):
    def _load_from_lib(self, path: str, *, interface: str = "auto") -> None:
        assert Path(path) == _MODULE and interface == _INTERFACE
        names = {
            "C_GetSlotList",
            "C_GetSessionInfo",
            "C_OpenSession",
            "C_CloseSession",
            "C_GetMechanismList",
            "C_GetMechanismInfo",
            "C_CreateObject",
            "C_DestroyObject",
            "C_EncryptInit",
            "C_Encrypt",
            "C_DecryptInit",
            "C_Decrypt",
            "C_SignInit",
            "C_Sign",
            "C_SignUpdate",
            "C_SignFinal",
            "C_VerifyInit",
            "C_Verify",
            "C_WrapKey",
            "C_UnwrapKey",
            "C_DeriveKey",
            "C_GenerateKey",
            "C_GetAttributeValue",
            "C_DigestInit",
            "C_DigestUpdate",
            "C_DigestKey",
            "C_DigestFinal",
            "C_Finalize",
            "C_Login",
            "C_Logout",
            "C_InitToken",
            "C_CloseAllSessions",
        }
        if _MODE.startswith("aead-"):
            names.update(
                {
                    "C_EncryptUpdate",
                    "C_EncryptFinal",
                    "C_DecryptUpdate",
                    "C_DecryptFinal",
                    "C_MessageEncryptInit",
                    "C_MessageDecryptInit",
                    "C_EncryptMessage",
                    "C_DecryptMessage",
                    "C_MessageEncryptFinal",
                    "C_MessageDecryptFinal",
                }
            )
            if _MODE == "aead-missing":
                names.remove("C_EncryptMessage")
        if _AEAD_FORMS:
            names.update(_MESSAGE_AEAD_CALLS)
            if _AEAD_FORMS == "missing-next":
                names.remove("C_EncryptMessageNext")
            if _AEAD_FORMS == "no-cancel":
                names.remove("C_SessionCancel")
        if _MODE.startswith("keypair-"):
            names.add("C_GenerateKeyPair")
        if _SIGNATURE_MODE:
            names.update(_SIGNATURE_CALLS)
            if _PQ:
                names.add("C_GenerateKeyPair")
            if _MODE == "message-mac-missing":
                names.remove("C_SignMessageNext")
            if _MODE == "message-mac-no-cancel":
                names.remove("C_SessionCancel")
            if _MODE == "message-signature-missing":
                names.remove("C_VerifyMessageNext")
            if _MODE == "message-eddsa-missing":
                names.remove("C_SignMessageBegin")
            if _MODE == "message-pq-missing":
                names.remove("C_MessageVerifyFinal")
            if _MODE == "message-pq-gen-missing-verify":
                names.remove("C_Verify")
        if _SIGNATURE_FIRST:
            names.update(_SIGNATURE_FIRST_CALLS)
            if _MODE == "verify-signature-missing":
                names.remove("C_VerifySignatureUpdate")
        if _HOTP:
            names.add("C_SessionCancel")
            if _MODE == "hotp-missing":
                names.remove("C_Sign")
        self._interface_version = _INTERFACE
        self._selected_function_list_names = names
        self._funcs = {name: self._stub(name) for name in names}

    def _stub(self, name: str) -> Any:
        def dispatch(*args: Any) -> int:
            _CALLS[name] += 1
            if _CURRENT is not None:
                _TRACE[_CURRENT].append(name)
            if _SIGNATURE_MODE and name in _SIGNATURE_CALLS:
                return _signature_call(name, args)
            if _SIGNATURE_FIRST and name in _SIGNATURE_FIRST_CALLS:
                return _signature_first_call(name, args)
            if _HOTP and name in _HOTP_OPERATIONS:
                return _hotp_call(name, args)
            if _AEAD_FORMS and name in _MESSAGE_AEAD_CALLS:
                return _message_aead_call(name, args)
            if name in {"C_Login", "C_Logout", "C_InitToken", "C_CloseAllSessions"}:
                assert False, f"Unexpected call: {name}"
            if name == "C_GetSlotList":
                assert args[0] == 1
                if args[1] is not None:
                    args[1][0] = 27
                args[2]._obj.value = 1
            elif name == "C_OpenSession":
                assert args[0] == 27 and args[1] == ck.CKF_SERIAL_SESSION
                handle = 100 + _CALLS[name]
                args[-1]._obj.value = handle
                _OPEN.add(handle)
            elif name == "C_GetSessionInfo":
                assert args[0] in _OPEN
                info = args[1]._obj
                info.slotID = 28 if _MODE == "other-slot" else 27
                info.flags = ck.CKF_SERIAL_SESSION
                info.state = (
                    ck.CKS_RO_USER_FUNCTIONS if _MODE == "logged-in" else ck.CKS_RO_PUBLIC_SESSION
                )
            elif name == "C_CloseSession":
                _OPEN.remove(args[0])
                _DIGESTS.pop(args[0], None)
                _AEAD.pop(args[0], None)
                if message := _MESSAGE_AEAD.pop(args[0], None):
                    key = message[0]
                    assert _HANDLES.pop(key) == args[0]
                    _VALUES.pop(key)
                _XOF_AES.pop(args[0], None)
                _EC_SIGN.pop(args[0], None)
                _CIPHER.pop(args[0], None)
                if args[0] in _SIGNATURES:
                    # Session close owns a key whose operation was never confirmed terminated.
                    _, handle, _, _ = _SIGNATURES.pop(args[0])
                    assert _HANDLES.pop(handle) == args[0]
                    if _ASYMMETRIC_SIGNATURE:
                        _SIGNATURE_KEYS.pop(handle)
                    else:
                        _VALUES.pop(handle)
                if args[0] in _FIRST_SIGNATURES:
                    _, handle, _, _, _ = _FIRST_SIGNATURES.pop(args[0])
                    assert _HANDLES.pop(handle) == args[0]
                    _SIGNATURE_KEYS.pop(handle)
                if args[0] in _HOTP_ACTIVE:
                    handle = _HOTP_ACTIVE.pop(args[0])
                    assert _HANDLES.pop(handle) == args[0]
                    _SIGNATURE_KEYS.pop(handle)
                assert not _HANDLES or args[0] not in _HANDLES.values()
                if _MODE == "close-failed":
                    return ck.CKR_GENERAL_ERROR
            elif name == "C_GetMechanismList":
                assert args[0] == 27
                supported = [
                    m for m in _MECHANISMS if not (_MODE == "unadvertised" and m == ck.CKM_AES_CTS)
                ]
                if args[1] is not None:
                    args[1][: len(supported)] = supported
                args[2]._obj.value = len(supported)
            elif name == "C_GetMechanismInfo" and _MODE.startswith("aead-"):
                assert args[0] == 27 and args[1] in (
                    (ck.CKM_AES_GCM, ck.CKM_AES_CCM, ck.CKM_CHACHA20_POLY1305)
                    if _AEAD_FORMS
                    else (ck.CKM_AES_GCM,)
                )
                args[2]._obj.flags = ck.CKF_MESSAGE_ENCRYPT | ck.CKF_MESSAGE_DECRYPT
                if _AEAD_FORMS and _AEAD_FORMS != "no-multi":
                    args[2]._obj.flags |= ck.CKF_MULTI_MESSAGE
            elif name == "C_GetMechanismInfo" and _SIGNATURE_FIRST:
                assert args[0] == 27 and args[1] in _SIGNATURE_FIRST_WIDTHS
                info = args[2]._obj
                info.ulMinKeySize, info.ulMaxKeySize = 1, 2048
                info.flags = (
                    ck.CKF_MESSAGE_VERIFY | ck.CKF_MULTI_MESSAGE
                    if _MODE == "verify-signature-no-flag"
                    else ck.CKF_VERIFY
                )
            elif name == "C_GetMechanismInfo" and _HOTP:
                assert args[:2] == (27, ck.CKM_HOTP)
                args[2]._obj.flags = ck.CKF_MESSAGE_SIGN if _MODE == "hotp-no-flag" else ck.CKF_SIGN
            elif name == "C_GetMechanismInfo" and _SIGNATURE_MODE:
                mechanisms = (
                    _CLASSICAL_MECHANISMS if _CLASSICAL else {ck.CKM_SHA256_HMAC, ck.CKM_AES_CMAC}
                )
                if _EDWARDS:
                    mechanisms = {ck.CKM_EDDSA}
                if _PQ:
                    mechanisms = _PQ_MECHANISMS
                assert args[0] == 27 and args[1] in mechanisms
                flags = ck.CKF_SIGN | ck.CKF_VERIFY | ck.CKF_MESSAGE_VERIFY
                if _MODE != "message-mac-no-flag":
                    flags |= ck.CKF_MESSAGE_SIGN
                if _MODE != "message-signature-no-multi":
                    flags |= ck.CKF_MULTI_MESSAGE
                if args[1] in (ck.CKM_SLH_DSA_KEY_PAIR_GEN, ck.CKM_ML_DSA_KEY_PAIR_GEN):
                    flags = ck.CKF_GENERATE_KEY_PAIR
                args[2]._obj.flags = flags
                args[2]._obj.ulMinKeySize = 255 if _EDWARDS else 1
                args[2]._obj.ulMaxKeySize = 448 if _EDWARDS else (2048 if _CLASSICAL else 256)
            elif name == "C_GenerateKeyPair" and _PQ and _is_mldsa(args[1]):
                return _mldsa_keypair(args)
            elif name == "C_GenerateKeyPair" and _PQ:
                return _slh_keypair(args)
            elif name == "C_GenerateKeyPair":
                session, mech, ptr_pub, n_pub, ptr_priv, n_priv, pub, priv = args
                assert session in _OPEN and mech._obj.mechanism == ck.CKM_EC_KEY_PAIR_GEN
                pub_attrs = _attributes(ptr_pub, n_pub)
                priv_attrs = _attributes(ptr_priv, n_priv)
                for attrs in (pub_attrs, priv_attrs):
                    assert attrs[ck.CKA_TOKEN] == attrs[ck.CKA_PRIVATE] == b"\0"
                assert pub_attrs[ck.CKA_VERIFY] == priv_attrs[ck.CKA_SIGN] == b"\1"
                assert (
                    priv_attrs[ck.CKA_SENSITIVE] == b"\1"
                    and priv_attrs[ck.CKA_EXTRACTABLE] == b"\0"
                )
                curve = {
                    encode_named_curve_parameters("secp256r1"): ec.SECP256R1(),
                    encode_named_curve_parameters("secp384r1"): ec.SECP384R1(),
                }[pub_attrs[ck.CKA_EC_PARAMS]]
                if _MODE == "keypair-refused":
                    return ck.CKR_CURVE_NOT_SUPPORTED
                private_key = ec.derive_private_key(7, curve)
                for offset, arg in enumerate((pub, priv)):
                    obj = 1000 + 2 * sum(_CALLS.values()) + offset
                    arg._obj.value = obj
                    _HANDLES[obj] = session
                    _EC_PAIRS[obj] = (private_key, offset == 0)
            elif name in {"C_CreateObject", "C_DeriveKey", "C_UnwrapKey", "C_GenerateKey"}:
                assert args[0] in _OPEN
                bounds = {
                    "C_CreateObject": (1, 2),
                    "C_DeriveKey": (3, 4),
                    "C_UnwrapKey": (5, 6),
                    "C_GenerateKey": (2, 3),
                }
                ptr, count = bounds[name]
                attrs = ctypes.cast(args[ptr], ck.CK_ATTRIBUTE_PTR)
                for field in (ck.CKA_TOKEN, ck.CKA_PRIVATE):
                    entries = [attrs[i] for i in range(args[count]) if attrs[i].type == field]
                    assert len(entries) == 1
                    assert not ctypes.cast(
                        entries[0].pValue, ctypes.POINTER(ck.CK_BBOOL)
                    ).contents.value
                if name == "C_CreateObject" and _MODE.startswith("import-"):
                    return {
                        "import-refused": ck.CKR_ACTION_PROHIBITED,
                        "import-rejected": ck.CKR_TEMPLATE_INCONSISTENT,
                        "import-inconclusive": ck.CKR_DEVICE_ERROR,
                    }[_MODE]
                if name == "C_CreateObject" and _MODE in {
                    "hotp-import-refused",
                    "message-mac-import-refused",
                    "message-pq-import-refused",
                    "message-pq-seed-refused",
                }:
                    return ck.CKR_TEMPLATE_INCONSISTENT
                if name == "C_DeriveKey" and _MODE == "xof-derive-refusal":
                    return ck.CKR_FUNCTION_NOT_SUPPORTED
                handle = 1000 + sum(_CALLS.values())
                args[-1]._obj.value = handle
                _HANDLES[handle] = args[0]
                if name == "C_CreateObject" and (
                    _ASYMMETRIC_SIGNATURE or _SIGNATURE_FIRST or _HOTP
                ):
                    _SIGNATURE_KEYS[handle] = _attributes(args[1], args[2])
                if name == "C_GenerateKey":
                    public_attrs = {
                        int(ck.CKA_VALUE_LEN),
                        int(ck.CKA_TOKEN),
                        int(ck.CKA_SENSITIVE),
                        int(ck.CKA_EXTRACTABLE),
                    }
                    _AES_KEY_METADATA[handle] = {
                        int(entry.type): ctypes.string_at(entry.pValue, entry.ulValueLen)
                        for entry in attrs[: args[count]]
                        if int(entry.type) in public_attrs
                    }
                    _AES_KEY_METADATA[handle][int(ck.CKA_KEY_TYPE)] = bytes(ck.CK_ULONG(ck.CKK_AES))
                if (
                    _MODE.startswith(("digest-", "aead-", "xof-", "cipher-", "message-mac-"))
                    and name == "C_CreateObject"
                ):
                    key_values = [
                        attrs[i] for i in range(args[count]) if attrs[i].type == ck.CKA_VALUE
                    ]
                    assert len(key_values) == 1
                    entry = key_values[0]
                    _VALUES[handle] = ctypes.string_at(entry.pValue, entry.ulValueLen)
                    if _MODE.startswith("digest-"):
                        assert _VALUES[handle] == bytes(range(16))
                if name == "C_DeriveKey" and _MODE.startswith("xof-"):
                    session, mechanism, base = args[:3]
                    assert _HANDLES[base] == session
                    native = mechanism._obj
                    assert not native.pParameter and not native.ulParameterLen
                    cb = {
                        ck.CKM_SHAKE_128_KEY_DERIVATION: hashlib.shake_128,
                        ck.CKM_SHAKE_256_KEY_DERIVATION: hashlib.shake_256,
                    }[native.mechanism]
                    count = next(attr for attr in attrs[: args[4]] if attr.type == ck.CKA_VALUE_LEN)
                    width = ctypes.cast(count.pValue, ctypes.POINTER(ck.CK_ULONG)).contents.value
                    _VALUES[handle] = cb(_VALUES[base]).digest(width)
                    if _MODE == "xof-mismatch":
                        _VALUES[handle] = bytes(width)

            elif name == "C_DestroyObject":
                if message := _MESSAGE_AEAD.get(args[0]):
                    assert args[1] != message[0], "Destroyed a key before message cleanup"
                assert _HANDLES.pop(args[1]) == args[0]
                _VALUES.pop(args[1], None)
                _AES_KEY_METADATA.pop(args[1], None)
                _EC_PAIRS.pop(args[1], None)
                _SIGNATURE_KEYS.pop(args[1], None)
            elif name in (
                "C_EncryptInit",
                "C_DecryptInit",
                "C_SignInit",
                "C_VerifyInit",
                "C_MessageEncryptInit",
                "C_MessageDecryptInit",
            ):
                assert _HANDLES[args[2]] == args[0]
                if _MODE.startswith("cipher-"):
                    assert name in {"C_EncryptInit", "C_DecryptInit"}
                    _CIPHER[args[0]] = (args[2], args[1]._obj)
                if _MODE.startswith("keypair-"):
                    assert name == "C_SignInit" and args[1]._obj.mechanism == ck.CKM_ECDSA
                    assert not _EC_PAIRS[args[2]][1]
                    if _MODE == "keypair-init-refusal":
                        return ck.CKR_FUNCTION_NOT_SUPPORTED
                    _EC_SIGN[args[0]] = args[2]
                if _MODE.startswith("xof-"):
                    assert name == "C_EncryptInit" and args[1]._obj.mechanism == ck.CKM_AES_ECB
                    _XOF_AES[args[0]] = args[2]
                if _MODE.startswith("aead-"):
                    s, mech, key = args
                    mech = mech._obj
                    assert mech.mechanism == ck.CKM_AES_GCM
                    if name.startswith("C_Message"):
                        assert not mech.pParameter and not mech.ulParameterLen
                        _AEAD[s] = (_VALUES[key],)
                    else:
                        p = ctypes.cast(mech.pParameter, ctypes.POINTER(ck.CK_GCM_PARAMS)).contents
                        assert p.ulTagBits == 128
                        _AEAD[s] = (
                            _VALUES[key],
                            ctypes.string_at(p.pIv, p.ulIvLen),
                            ctypes.string_at(p.pAAD, p.ulAADLen) if p.pAAD else None,
                            bytearray(),
                        )
            elif name in {"C_EncryptUpdate", "C_DecryptUpdate"}:
                _AEAD[args[0]][3].extend(ctypes.string_at(args[1], args[2]))
                args[-1]._obj.value = 0  # correct whole-input buffering is an allowed shape
            elif name in {"C_EncryptFinal", "C_DecryptFinal"}:
                key, iv, aad, data = _AEAD.pop(args[0])
                operation = AESGCM(key).encrypt if name == "C_EncryptFinal" else AESGCM(key).decrypt
                _write_output(args, operation(iv, bytes(data), aad))
            elif name in {"C_EncryptMessage", "C_DecryptMessage"}:
                if _MODE == "aead-rejected":
                    return ck.CKR_MECHANISM_PARAM_INVALID
                if _MODE == "aead-refused":
                    return ck.CKR_FUNCTION_NOT_SUPPORTED
                if _MODE == "aead-unknown":
                    return ck.CKR_DEVICE_ERROR
                (key,) = _AEAD[args[0]]
                p = ctypes.cast(args[1], ctypes.POINTER(ck.CK_GCM_MESSAGE_PARAMS)).contents
                assert args[2] == ctypes.sizeof(p) and p.ulTagBits == 128
                assert p.ivGenerator == ck.CKG_NO_GENERATE
                iv = ctypes.string_at(p.pIv, p.ulIvLen)
                aad = ctypes.string_at(args[3], args[4]) if args[3] else None
                data = ctypes.string_at(args[5], args[6])
                if name == "C_EncryptMessage":
                    result = AESGCM(key).encrypt(iv, data, aad)
                    ciphertext, tag = result[:-16], result[-16:]
                    if _MODE == "aead-mismatch":
                        tag = bytes(16)  # wrong returned tag; keep ciphertext correct
                    ctypes.memmove(p.pTag, tag, len(tag))
                    _write_output(args, ciphertext)
                else:
                    _write_output(
                        args, AESGCM(key).decrypt(iv, data + ctypes.string_at(p.pTag, 16), aad)
                    )
            elif name in {"C_MessageEncryptFinal", "C_MessageDecryptFinal"}:
                assert _AEAD.pop(args[0])
            elif name == "C_Encrypt" and _MODE.startswith("xof-"):
                if _MODE == "xof-effect-device":
                    return ck.CKR_DEVICE_ERROR
                if _MODE == "xof-effect-refusal":
                    return ck.CKR_FUNCTION_NOT_SUPPORTED
                key = _VALUES[_XOF_AES.pop(args[0])]
                # One public reference block in the deterministic fixture.
                enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # nosec B305
                _write_output(args, enc.update(ctypes.string_at(args[1], args[2])) + enc.finalize())
            elif name in {"C_Encrypt", "C_Decrypt"} and _MODE == "cipher-match":
                handle, mech = _CIPHER.pop(args[0])
                out = _normal_cipher(
                    mech, _VALUES[handle], ctypes.string_at(args[1], args[2]), name == "C_Encrypt"
                )
                _write_output(args, out)
            elif name in {"C_Encrypt", "C_Decrypt"}:
                size = args[-1]._obj
                if args[-2] is None:
                    size.value = args[2]
                else:
                    assert 0 <= size.value <= 512
                    ctypes.memset(args[-2], 0, size.value)
            elif name == "C_Sign" and _MODE.startswith("keypair-"):
                if _MODE == "keypair-sign-unknown":
                    return 0x80000022
                if _MODE == "keypair-sign-refusal":
                    return ck.CKR_FUNCTION_NOT_SUPPORTED
                private_key, is_public = _EC_PAIRS[_EC_SIGN.pop(args[0])]
                assert not is_public
                digest = ctypes.string_at(args[1], args[2])
                algorithm = hashes.SHA256() if private_key.key_size == 256 else hashes.SHA384()
                length = private_key.key_size // 8
                signature = private_key.sign(digest, ec.ECDSA(utils.Prehashed(algorithm)))
                r, s = utils.decode_dss_signature(signature)
                wire = r.to_bytes(length, "big") + s.to_bytes(length, "big")
                _write_output(args, bytes(len(wire)) if _MODE == "keypair-mismatch" else wire)
            elif name in {"C_Sign", "C_SignFinal", "C_WrapKey"}:
                return ck.CKR_FUNCTION_NOT_SUPPORTED
            elif name == "C_Verify":
                return ck.CKR_SIGNATURE_INVALID
            elif name == "C_DigestInit":
                assert args[0] in _OPEN and args[1]._obj.mechanism == ck.CKM_SHA256
                _DIGESTS[args[0]] = hashlib.sha256()
            elif name == "C_DigestUpdate":
                _DIGESTS[args[0]].update(ctypes.string_at(args[1], args[2]))
            elif name == "C_DigestKey":
                assert _HANDLES[args[1]] == args[0]
                if _MODE == "digest-indigestible":
                    return ck.CKR_KEY_INDIGESTIBLE
                _DIGESTS[args[0]].update(_VALUES[args[1]])
            elif name == "C_DigestFinal":
                data = _DIGESTS.pop(args[0]).digest()
                if _MODE == "digest-mismatch":
                    data = bytes(32)
                assert args[-1]._obj.value == len(data)
                ctypes.memmove(args[1], data, len(data))
            elif name == "C_GetAttributeValue" and _MODE.startswith("keypair-"):
                session, handle, ptr, count = args
                if _MODE == "keypair-read-device":
                    return ck.CKR_DEVICE_ERROR
                key, public = _EC_PAIRS[handle]
                assert public and count == 1 and _HANDLES[handle] == session
                entry = ctypes.cast(ptr, ck.CK_ATTRIBUTE_PTR)[0]
                assert entry.type == ck.CKA_EC_POINT
                point = key.public_key().public_bytes(
                    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
                )
                der = bytes((4, len(point))) + point
                if entry.pValue:
                    assert entry.ulValueLen >= len(der)
                    ctypes.memmove(entry.pValue, der, len(der))
                entry.ulValueLen = len(der)
            elif name == "C_GetAttributeValue" and _MODE == "message-pq-seed-refused":
                session, handle, ptr, count = args
                assert _HANDLES[handle] == session
                for attr in ctypes.cast(ptr, ck.CK_ATTRIBUTE_PTR)[:count]:
                    value = _SIGNATURE_KEYS[handle][attr.type]
                    if attr.pValue:
                        assert attr.ulValueLen >= len(value)
                        ctypes.memmove(attr.pValue, value, len(value))
                    attr.ulValueLen = len(value)
            elif name == "C_GetAttributeValue" and args[1] in _AES_KEY_METADATA:
                session, handle, ptr, count = args
                assert _HANDLES[handle] == session
                if _MODE == "keygen-read-device":
                    return ck.CKR_DEVICE_ERROR
                metadata = _AES_KEY_METADATA[handle]
                for attr in ctypes.cast(ptr, ck.CK_ATTRIBUTE_PTR)[:count]:
                    value = metadata[attr.type]
                    if attr.pValue:
                        assert attr.ulValueLen >= len(value)
                        if not (
                            _MODE == "keygen-attribute-undelivered" and attr.type == ck.CKA_TOKEN
                        ):
                            ctypes.memmove(attr.pValue, value, len(value))
                    attr.ulValueLen = len(value)
            elif name == "C_GetAttributeValue":
                return ck.CKR_ATTRIBUTE_TYPE_INVALID
            elif name == "C_Finalize":
                assert not _OPEN and not _HANDLES
            return ck.CKR_OK

        return dispatch


def _normal_cipher(mech: Any, key: bytes, data: bytes, encrypt: bool) -> bytes:
    mechanism = mech.mechanism
    if mechanism == ck.CKM_AES_CTR:
        p = ctypes.cast(mech.pParameter, ctypes.POINTER(ck.CK_AES_CTR_PARAMS)).contents
        assert p.ulCounterBits == 128
        cipher = Cipher(algorithms.AES(key), modes.CTR(bytes(p.cb)))
        crypto = cipher.encryptor() if encrypt else cipher.decryptor()
        return crypto.update(data) + crypto.finalize()
    if mechanism == ck.CKM_AES_CBC_PAD:
        assert mech.ulParameterLen == 16
        iv = ctypes.string_at(mech.pParameter, mech.ulParameterLen)
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        if encrypt:
            padder = padding.PKCS7(128).padder()
            crypto = cipher.encryptor()
            return crypto.update(padder.update(data) + padder.finalize()) + crypto.finalize()
        crypto = cipher.decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(crypto.update(data) + crypto.finalize()) + unpadder.finalize()
    if mechanism == ck.CKM_AES_CCM:
        p = ctypes.cast(mech.pParameter, ctypes.POINTER(ck.CK_CCM_PARAMS)).contents
        assert p.ulDataLen == len(data) - (0 if encrypt else p.ulMACLen)
        aead = AESCCM(key, tag_length=p.ulMACLen)
        nonce_size = p.ulNonceLen
    else:
        assert mechanism == ck.CKM_CHACHA20_POLY1305
        p = ctypes.cast(
            mech.pParameter, ctypes.POINTER(ck.CK_SALSA20_CHACHA20_POLY1305_PARAMS)
        ).contents
        assert p.ulNonceLen == 96
        aead = ChaCha20Poly1305(key)
        nonce_size = p.ulNonceLen // 8
    nonce = ctypes.string_at(p.pNonce, nonce_size)
    aad = ctypes.string_at(p.pAAD, p.ulAADLen) if p.pAAD else None
    return aead.encrypt(nonce, data, aad) if encrypt else aead.decrypt(nonce, data, aad)


def _attributes(ptr: Any, count: int) -> dict[int, bytes]:
    attrs = ctypes.cast(ptr, ck.CK_ATTRIBUTE_PTR)
    result = {a.type: ctypes.string_at(a.pValue, a.ulValueLen) for a in attrs[:count]}
    assert len(result) == count
    return result


def _message_aead_call(name: str, args: tuple[Any, ...]) -> int:
    session = args[0]
    if name.endswith("Init"):
        mechanism, key = args[1]._obj, args[2]
        assert (
            _HANDLES[key] == session and not mechanism.pParameter and not mechanism.ulParameterLen
        )
        _MESSAGE_AEAD[session] = (key, mechanism.mechanism, "Encrypt" in name, bytearray(), None)
        return int(ck.CKR_OK)
    key, mechanism, encrypt, data, aad = _MESSAGE_AEAD[session]
    action = "Encrypt" if encrypt else "Decrypt"
    if name == "C_SessionCancel":
        assert args[1] == (ck.CKF_MESSAGE_ENCRYPT if encrypt else ck.CKF_MESSAGE_DECRYPT)
        if _AEAD_FORMS == "cancel-interrupted":
            raise TimeoutError("synthetic interruption during message cancellation")
        if _AEAD_FORMS == "cancel-refused":
            return int(ck.CKR_OPERATION_CANCEL_FAILED)
        del _MESSAGE_AEAD[session]
        return int(ck.CKR_OK)
    if name == f"C_Message{action}Final":
        assert len(args) == 1
        if _AEAD_FORMS.startswith("final-refused"):
            return int(ck.CKR_FUNCTION_NOT_SUPPORTED)
        if _AEAD_FORMS == "device-final":
            return int(ck.CKR_DEVICE_ERROR)
        del _MESSAGE_AEAD[session]
        return int(ck.CKR_OK)

    begin = name == f"C_{action}MessageBegin"
    next_part = name == f"C_{action}MessageNext"
    assert begin or next_part or name == f"C_{action}Message"
    generated = False
    if mechanism == ck.CKM_AES_GCM:
        p = ctypes.cast(args[1], ctypes.POINTER(ck.CK_GCM_MESSAGE_PARAMS)).contents
        assert p.ulIvLen == 12 and p.ulTagBits == 128 and p.ivGenerator == ck.CKG_NO_GENERATE
        nonce_ptr, nonce_size, tag_ptr, tag_len = p.pIv, p.ulIvLen, p.pTag, p.ulTagBits // 8
        cipher = AESGCM(_VALUES[key])
    elif mechanism == ck.CKM_AES_CCM:
        p = ctypes.cast(args[1], ctypes.POINTER(ck.CK_CCM_MESSAGE_PARAMS)).contents
        nonce_ptr, nonce_size, tag_ptr, tag_len = p.pNonce, p.ulNonceLen, p.pMAC, p.ulMACLen
        assert p.ulNonceFixedBits == 0 and p.nonceGenerator in (ck.CKG_NO_GENERATE, ck.CKG_GENERATE)
        generated = p.nonceGenerator == ck.CKG_GENERATE
        cipher = AESCCM(_VALUES[key], tag_length=tag_len)
    else:
        assert mechanism == ck.CKM_CHACHA20_POLY1305
        p = ctypes.cast(
            args[1], ctypes.POINTER(ck.CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS)
        ).contents
        assert p.ulNonceLen == 96
        nonce_ptr, nonce_size, tag_ptr, tag_len = p.pNonce, p.ulNonceLen // 8, p.pTag, 16
        cipher = ChaCha20Poly1305(_VALUES[key])
    assert args[2] == ctypes.sizeof(p) and nonce_ptr and tag_ptr
    if not next_part:
        assert bool(args[3]) == bool(args[4])
        aad = ctypes.string_at(args[3], args[4]) if args[3] else None
        if generated and _AEAD_FORMS not in ("nonce-unchanged", "nonce-length-only"):
            assert ctypes.string_at(nonce_ptr, nonce_size) == bytes(nonce_size)
            ctypes.memmove(nonce_ptr, bytes(range(1, nonce_size + 1)), nonce_size)
    if begin:
        assert len(args) == 5
        if _AEAD_FORMS == "begin-refused":
            return int(ck.CKR_FUNCTION_NOT_SUPPORTED)
        _MESSAGE_AEAD[session] = (key, mechanism, encrypt, data, aad)
        return int(ck.CKR_OK)

    assert len(args) == 8 + (not next_part)
    offset = 3 if next_part else 5
    part = ctypes.string_at(args[offset], args[offset + 1])
    output_args = args[:-1] if next_part else args
    assert output_args[-2] is not None
    if next_part and not data:
        assert args[-1] == 0 and len(part) == 13
        if _AEAD_FORMS in ("next-refused", "cancel-interrupted", "cancel-refused", "no-cancel"):
            return int(ck.CKR_BUFFER_TOO_SMALL)
        if _AEAD_FORMS == "device-first":
            return int(ck.CKR_DEVICE_ERROR)
        data.extend(part)
        prefix = b""
        if _AEAD_FORMS in ("partial-output", "device-terminal"):
            nonce = ctypes.string_at(nonce_ptr, nonce_size)
            prefix = cipher.encrypt(nonce, part, aad)[: len(part)]
        _write_output(output_args, prefix)
        return int(ck.CKR_OK)
    if next_part:
        assert args[-1] == ck.CKF_END_OF_MESSAGE
    if _AEAD_FORMS == "device-terminal":
        return int(ck.CKR_DEVICE_ERROR)
    data.extend(part)
    if mechanism == ck.CKM_AES_CCM:
        assert p.ulDataLen == len(data), "CCM length excludes the separate MAC"
    assert output_args[-1]._obj.value == len(data)
    if _AEAD_FORMS.startswith("no-output") or _AEAD_FORMS == "partial-output":
        if _AEAD_FORMS.endswith("zero-length"):
            output_args[-1]._obj.value = 0
        return int(ck.CKR_OK)
    nonce = ctypes.string_at(nonce_ptr, nonce_size)
    if encrypt:
        seed_coincidence = _AEAD_FORMS.endswith("-seed-coincidence")
        if seed_coincidence:
            # This fixed test nonce makes the first correct byte equal the seed.
            nonce = (144).to_bytes(nonce_size, "big")
            ctypes.memmove(nonce_ptr, nonce, nonce_size)
        answer = cipher.encrypt(nonce, bytes(data), aad)
        if seed_coincidence:
            assert answer[0] == output_args[-2][0]
        if not _AEAD_FORMS.startswith("tag-unwritten-"):
            tag = bytes(tag_len) if _AEAD_FORMS == "wrong-tag" else answer[-tag_len:]
            ctypes.memmove(tag_ptr, tag, len(tag))
        answer = answer[:-tag_len]
    else:
        tag = ctypes.string_at(tag_ptr, tag_len)
        answer = cipher.decrypt(nonce, bytes(data) + tag, aad)
    if "-mutated-" in _AEAD_FORMS:
        answer = bytes([answer[0] ^ 1]) + answer[1:]
    if _AEAD_FORMS.startswith("sparse-"):
        indexes = {
            "sparse-prefix": range(7),
            "sparse-interior": [i for i in range(len(answer)) if i != 5],
            "sparse-one": [0],
        }[_AEAD_FORMS]
        for i in indexes:
            output_args[-2][i] = answer[i]
        output_args[-1]._obj.value = len(answer)
    else:
        _write_output(output_args, answer)
    if _AEAD_FORMS == "nonce-length-only":
        p.ulNonceLen = nonce_size - 1
    return int(ck.CKR_OK)


def _write_output(args: tuple[Any, ...], data: bytes) -> None:
    size = args[-1]._obj
    assert size.value >= len(data)
    ctypes.memmove(args[-2], data, len(data))
    size.value = len(data)


def load_module(path: Path, interface: str) -> Any:
    assert _MODE != "hold", "No admission must not load even the inert module"
    _CALLS["synthetic_loader"] += 1
    return SimpleNamespace(raw=InertRaw(lib_path=str(path), interface=interface), reinit_count=0)


fixtures.load_module = load_module
argv = [
    "-c",
    str(_LOG.parent / "pytest.ini"),
    "--rootdir",
    str(_ROOT.parent),
    "-p",
    "pkcs11_check.plugin",
    "-p",
    "pytest_reportlog.plugin",
    "-p",
    "pytest_timeout",
    "--report-log",
    str(_LOG),
    "--p11-module",
    str(_MODULE),
    "--p11-interface",
    _INTERFACE,
    "--p11-slot",
    "0",
    "-p",
    "no:cacheprovider",
    "--tb=short",
    "-q",
]
if _MODE != "hold":
    argv.extend(["--p11-profile-disposable-receipt", str(_RECEIPT)])
if _MODE in {"logged-in", "other-slot", "close-failed", "unadvertised"}:
    argv.append(str(_ROOT / "probe_cts.py") + "::test_aes_cts_variant[128]")
elif _MODE.startswith("digest-"):
    argv.append(str(_ROOT / "probe_digest_key.py"))
elif _MODE == "cipher-match":
    argv.append(str(_ROOT / "probe_cipher_modes.py"))
elif _MODE.startswith("keygen-"):
    argv.append(
        str(_ROOT / "probe_key_workflows.py")
        + "::test_aes_session_keygen_and_readback_public_attributes[128]"
    )
elif _MODE.startswith("keypair-"):
    keypair = str(_ROOT / "probe_keypair.py")
    if _MODE != "keypair-match":
        keypair += "::test_generated_ec_keypair_signs_under_its_own_public_key[P-256]"
    argv.append(keypair)
elif _MODE.startswith("xof-"):
    xof = str(_ROOT / "probe_xof.py")
    if _MODE != "xof-match":
        xof += "::test_shake_derivation_with_independent_aes_effect[aes128-shake128]"
    argv.append(xof)
elif _MODE.startswith("import-"):
    argv.append(
        str(_ROOT / "probe_mac.py") + "::test_public_mac_known_answer[sha384-general-48-24-48]"
    )
elif _MODE.startswith("aead-"):
    aead = str(_ROOT / "probe_aead_message.py")
    if _AEAD_FORMS:
        aead += "::test_aead_message_public_answer"
        if _AEAD_FORMS != "match":
            generated = _AEAD_FORMS.startswith("nonce-") or "generated" in _AEAD_FORMS
            nonce = "generated" if generated else "caller"
            shape = "message" if "generated" in _AEAD_FORMS else "message_multipart"
            direction = "decrypt" if _AEAD_FORMS.endswith("-decrypt") else "encrypt"
            if "-single-" in _AEAD_FORMS:
                shape = "message"
            elif "-multipart-" in _AEAD_FORMS:
                shape = "message_multipart"
            aead += f"[{shape}-{direction}-aes_ccm_128_with_aad-{nonce}]"
    else:
        aead += "::test_aes_gcm_public_answer_by_call_shape"
        if _MODE != "aead-match":
            aead += "[message-encrypt-aes_gcm_128_with_aad]"
    argv.append(aead)
elif _MODE.startswith("message-mac-"):
    mac = str(_ROOT / "probe_message_mac.py")
    if _MODE != "message-mac-match":
        direction = "verify" if _MODE.startswith("message-mac-verify-") else "sign"
        mac += f"::test_mac_call_forms[hmac-sha256-short-message_multipart-{direction}]"
    argv.append(mac)
elif _MODE.startswith("message-signature-"):
    probe = str(_ROOT / "probe_message_signatures.py")
    if _MODE == "message-signature-missing":
        probe += "::test_signature_call_forms[ecdsa-sha256-message_multipart-verify]"
    elif _MODE == "message-signature-no-multi":
        argv.append(probe + "::test_signature_call_forms[ecdsa-sha256-message-verify]")
        probe += "::test_signature_call_forms[ecdsa-sha256-message_multipart-verify]"
    elif _MODE != "message-signature-match":
        probe += "::test_signature_call_forms[rsa-pss-sha256-message_multipart-sign]"
    argv.append(probe)
elif _MODE.startswith("message-eddsa-"):
    probe = str(_ROOT / "probe_message_eddsa.py")
    if _MODE != "message-eddsa-match":
        probe += "::test_eddsa_call_forms[ed448-explicit-message_multipart-sign]"
    argv.append(probe)
elif _MODE.startswith("message-pq-"):
    probe = str(_ROOT / "probe_message_pq.py")
    ml_sign = "test_mldsa_sign_call_forms[mldsa65-context-message_multipart]"
    slh_sign = "test_slhdsa_sign_call_forms[SLH-DSA-SHA2-128s-message]"
    nodes = {
        "message-pq-missing": "test_pq_verify_call_forms[slh-pure-258-message]",
        "message-pq-gen-refused": slh_sign,
        "message-pq-gen-missing-verify": slh_sign,
        "message-pq-import-refused": ml_sign,
        "message-pq-seed-refused": ml_sign,
        "message-pq-mismatch": ml_sign,
        "message-pq-cancel-interrupted": ml_sign,
        "message-pq-roundtrip": slh_sign,
    }
    if _MODE != "message-pq-match":
        probe += "::" + nodes[_MODE]
    argv.append(probe)
elif _MODE.startswith("verify-signature-"):
    probe = str(_ROOT / "probe_verify_signature.py")
    if _MODE != "verify-signature-match":
        shape = (
            "single"
            if _MODE in {"verify-signature-data", "verify-signature-device"}
            else "multipart"
        )
        probe += f"::test_public_verify_signature_forms[rsa-pss-{shape}]"
    argv.append(probe)
elif _HOTP:
    argv.append(str(_ROOT / "probe_hotp.py"))
else:
    argv.extend(
        str(_ROOT / f"probe_{file}.py")
        for file in (
            "aes",
            "cts",
            "key_workflows",
            "mac",
            "sign",
            "verify",
        )
    )


class CaseCalls:
    def pytest_runtest_logstart(self, nodeid: str) -> None:
        global _CURRENT
        assert _CURRENT is None and nodeid not in _TRACE
        _CURRENT = nodeid
        _TRACE[nodeid] = []

    def pytest_runtest_logfinish(self, nodeid: str) -> None:
        global _CURRENT
        assert _CURRENT == nodeid
        _CURRENT = None


rc = pytest.main(argv, plugins=[CaseCalls()])
assert not any(
    (
        _OPEN,
        _HANDLES,
        _VALUES,
        _DIGESTS,
        _AEAD,
        _MESSAGE_AEAD,
        _XOF_AES,
        _EC_PAIRS,
        _EC_SIGN,
        _CIPHER,
        _SIGNATURES,
        _FIRST_SIGNATURES,
        _HOTP_ACTIVE,
        _SIGNATURE_KEYS,
    )
)
_ATTEMPTS.write_text(json.dumps({"totals": _CALLS, "cases": _TRACE}), encoding="utf-8")
raise SystemExit(int(rc))
