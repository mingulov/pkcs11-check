from __future__ import annotations

import ctypes
import datetime
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.raw.pack import attr_auto
from pkcs11_check.raw.types_std import (
    CKA_ALLOWED_MECHANISMS,
    CKA_CLASS,
    CKA_EC_PARAMS,
    CKA_ENCRYPT,
    CKA_LABEL,
    CKA_MODULUS_BITS,
    CKA_START_DATE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_WRAP_TEMPLATE,
)


def _provider_write(ptr: Any, data: bytes) -> None:
    assert ptr is not None
    ctypes.memmove(ptr, data, len(data))


def _provider_read(ptr: Any, length: int) -> bytes:
    assert ptr is not None
    return ctypes.string_at(ptr, length)


def test_pack_template_keeps_pointer_and_length_separate() -> None:
    from pkcs11_check.raw.pack import LengthArg, attr_ulong

    attr = attr_ulong(0x00000161, 32, length=LengthArg.explicit_value(1))
    assert attr.attribute.ulValueLen == 1


def test_pack_nested_templates_are_supported() -> None:
    from pkcs11_check.raw.pack import attr_bool, attr_template, template

    inner = template(attr_bool(0x00000104, True))
    outer = template(attr_template(0x40000211, inner))
    assert outer.count == 1


def test_pack_retains_pointer_and_length_provenance_metadata() -> None:
    from pkcs11_check.raw.pack import LengthArg, attr_bytes

    attr = attr_bytes(0x00000011, b"abcd", length=LengthArg.explicit_value(2))

    assert attr.pointer_arg.kind == "bytes"
    assert attr.pointer_arg.origin == "attr_bytes"
    assert attr.pointer_arg.native_length == 4
    assert len(attr.storage) == 4
    assert attr.length_arg.explicit is True
    assert attr.length_arg.value == 2


def test_template_retains_packed_attributes_for_inspection() -> None:
    from pkcs11_check.raw.pack import attr_bool, attr_ulong, template

    value = template(attr_bool(0x00000104, True), attr_ulong(0x00000161, 32))

    assert len(value.attributes) == 2
    assert value.attributes[0].pointer_arg.kind == "scalar"


def test_pack_mech_bytes_native_length_matches_payload_length() -> None:
    from pkcs11_check.raw.pack import mech_bytes

    value = mech_bytes(0x80010099, b"abc")
    assert value.pointer_arg.native_length == 3
    assert len(value.storage) == 3


def test_mech_gcm_packs_iv_and_aad_len_and_tag_bits() -> None:
    from pkcs11_check.raw.pack import mech_gcm
    from pkcs11_check.raw.types_std import CK_AES_GCM_PARAMS, CKM_AES_GCM

    iv = b"\x00" * 12
    mech = mech_gcm(CKM_AES_GCM, iv, aad_len=0, tag_bits=128)

    assert mech.ck.mechanism == CKM_AES_GCM
    params = mech.params
    assert isinstance(params, CK_AES_GCM_PARAMS)
    assert params.ulIvLen == 12
    assert params.ulIvBits == 96
    assert params.ulAADLen == 0
    assert params.ulTagBits == 128


def test_mech_gcm_generated_iv_strict_owns_writable_iv_buffer() -> None:
    from pkcs11_check.raw.pack import mech_gcm_generated_iv
    from pkcs11_check.raw.types_std import CK_AES_GCM_PARAMS, CKM_AES_GCM

    mech = mech_gcm_generated_iv(CKM_AES_GCM, iv_len=12, convention="strict")

    assert mech.ck.mechanism == CKM_AES_GCM
    params = mech.params
    assert isinstance(params, CK_AES_GCM_PARAMS)
    assert params.pIv is not None
    assert params.ulIvLen == 0
    assert params.ulIvBits == 96
    assert mech.buffer_bytes("iv") == b"\x00" * 12


def test_mech_gcm_generated_iv_zeroed_convention_keeps_len_and_zero_bits() -> None:
    from pkcs11_check.raw.pack import mech_gcm_generated_iv
    from pkcs11_check.raw.types_std import CK_AES_GCM_PARAMS, CKM_AES_GCM

    mech = mech_gcm_generated_iv(CKM_AES_GCM, iv_len=12, convention="zeroed")

    params = mech.params
    assert isinstance(params, CK_AES_GCM_PARAMS)
    assert params.ulIvLen == 12
    assert params.ulIvBits == 0
    assert mech.buffer_bytes("iv") == b"\x00" * 12


def test_mech_gcm_generated_iv_buffers_reflect_provider_writes() -> None:
    from pkcs11_check.raw.pack import mech_gcm_generated_iv
    from pkcs11_check.raw.types_std import CKM_AES_GCM

    for convention in ("strict", "zeroed"):
        mech = mech_gcm_generated_iv(CKM_AES_GCM, iv_len=12, convention=convention)
        iv = bytes(range(1, 13))

        _provider_write(mech.params.pIv, iv)

        assert mech.buffer_bytes("iv") == iv


def test_mech_gcm_message_tag_buffer_reflects_provider_writes() -> None:
    from pkcs11_check.raw.pack import mech_gcm_message
    from pkcs11_check.raw.types_std import CKM_AES_GCM

    mech = mech_gcm_message(CKM_AES_GCM, b"\x00" * 12, tag_bits=96)
    tag = b"tag-output12"

    _provider_write(mech.params.pTag, tag)

    assert mech.buffer_bytes("tag") == tag


def test_mech_gcm_message_tag_buffer_uses_ceiling_byte_length() -> None:
    from pkcs11_check.raw.pack import mech_gcm_message
    from pkcs11_check.raw.types_std import CKM_AES_GCM

    mech = mech_gcm_message(CKM_AES_GCM, b"\x00" * 12, tag_bits=97)
    tag = bytes(range(13))

    _provider_write(mech.params.pTag, tag)

    assert mech.buffer_bytes("tag") == tag


def test_mech_gcm_message_generated_iv_exposes_iv_and_tag_buffers() -> None:
    from pkcs11_check.raw.pack import mech_gcm_message_generated_iv
    from pkcs11_check.raw.types_std import CK_GCM_MESSAGE_PARAMS, CKG_GENERATE_RANDOM, CKM_AES_GCM

    mech = mech_gcm_message_generated_iv(CKM_AES_GCM, iv_len=12, tag_bits=128)

    params = mech.params
    assert isinstance(params, CK_GCM_MESSAGE_PARAMS)
    assert params.ulIvLen == 12
    assert params.ulIvFixedBits == 0
    assert params.ivGenerator == CKG_GENERATE_RANDOM
    assert params.ulTagBits == 128
    assert mech.buffer_bytes("iv") == b"\x00" * 12
    assert mech.buffer_bytes("tag") == b"\x00" * 16


def test_mech_gcm_message_generated_iv_buffers_reflect_provider_writes() -> None:
    from pkcs11_check.raw.pack import mech_gcm_message_generated_iv
    from pkcs11_check.raw.types_std import CKM_AES_GCM

    mech = mech_gcm_message_generated_iv(CKM_AES_GCM, iv_len=12, tag_bits=128)
    iv = b"generated-iv"
    tag = b"generated-tag-16"

    _provider_write(mech.params.pIv, iv)
    _provider_write(mech.params.pTag, tag)

    assert mech.buffer_bytes("iv") == iv
    assert mech.buffer_bytes("tag") == tag


def test_mech_ccm_message_generated_nonce_exposes_nonce_and_mac_buffers() -> None:
    from pkcs11_check.raw.pack import mech_ccm_message_generated_nonce
    from pkcs11_check.raw.types_std import CK_CCM_MESSAGE_PARAMS, CKG_GENERATE_RANDOM, CKM_AES_CCM

    mech = mech_ccm_message_generated_nonce(CKM_AES_CCM, data_len=32, nonce_len=12, mac_len=16)

    params = mech.params
    assert isinstance(params, CK_CCM_MESSAGE_PARAMS)
    assert params.ulDataLen == 32
    assert params.ulNonceLen == 12
    assert params.ulNonceFixedBits == 0
    assert params.nonceGenerator == CKG_GENERATE_RANDOM
    assert params.ulMACLen == 16
    assert mech.buffer_bytes("nonce") == b"\x00" * 12
    assert mech.buffer_bytes("mac") == b"\x00" * 16


def test_mech_ccm_message_generated_nonce_buffers_reflect_provider_writes() -> None:
    from pkcs11_check.raw.pack import mech_ccm_message_generated_nonce
    from pkcs11_check.raw.types_std import CKM_AES_CCM

    mech = mech_ccm_message_generated_nonce(CKM_AES_CCM, data_len=32, nonce_len=12, mac_len=16)
    nonce = b"nonce-output"
    mac = b"generated-mac-16"

    _provider_write(mech.params.pNonce, nonce)
    _provider_write(mech.params.pMAC, mac)

    assert mech.buffer_bytes("nonce") == nonce
    assert mech.buffer_bytes("mac") == mac


def test_mech_gcm_wrap_generated_iv_exposes_iv_buffer() -> None:
    from pkcs11_check.raw.pack import mech_gcm_wrap_generated_iv
    from pkcs11_check.raw.types_std import CK_GCM_WRAP_PARAMS, CKG_GENERATE_RANDOM, CKM_AES_GCM

    mech = mech_gcm_wrap_generated_iv(CKM_AES_GCM, iv_len=12, aad=b"aad", tag_bits=128)

    params = mech.params
    assert isinstance(params, CK_GCM_WRAP_PARAMS)
    assert params.ulIvLen == 12
    assert params.ulIvFixedBits == 0
    assert params.ivGenerator == CKG_GENERATE_RANDOM
    assert params.ulAADLen == 3
    assert params.ulTagBits == 128
    assert mech.buffer_bytes("iv") == b"\x00" * 12


def test_mech_gcm_wrap_generated_iv_buffer_reflects_provider_writes() -> None:
    from pkcs11_check.raw.pack import mech_gcm_wrap_generated_iv
    from pkcs11_check.raw.types_std import CKM_AES_GCM

    mech = mech_gcm_wrap_generated_iv(CKM_AES_GCM, iv_len=12, aad=b"aad", tag_bits=128)
    iv = b"wrap-gcm-iv!"

    _provider_write(mech.params.pIv, iv)

    assert mech.buffer_bytes("iv") == iv


def test_mech_gcm_wrap_explicit_iv_packs_unwrap_params() -> None:
    from pkcs11_check.raw.pack import mech_gcm_wrap
    from pkcs11_check.raw.types_std import CK_GCM_WRAP_PARAMS, CKM_AES_GCM

    iv = bytes(range(12))
    mech = mech_gcm_wrap(CKM_AES_GCM, iv, aad=b"aad", tag_bits=128)

    params = mech.params
    assert isinstance(params, CK_GCM_WRAP_PARAMS)
    assert params.ulIvLen == 12
    assert params.ivGenerator == 0
    assert params.ulAADLen == 3
    assert params.ulTagBits == 128


def test_mech_ccm_wrap_generated_nonce_exposes_nonce_buffer() -> None:
    from pkcs11_check.raw.pack import mech_ccm_wrap_generated_nonce
    from pkcs11_check.raw.types_std import CK_CCM_WRAP_PARAMS, CKG_GENERATE_RANDOM, CKM_AES_CCM

    mech = mech_ccm_wrap_generated_nonce(
        CKM_AES_CCM,
        data_len=24,
        nonce_len=12,
        aad=b"aad",
        mac_len=16,
    )

    params = mech.params
    assert isinstance(params, CK_CCM_WRAP_PARAMS)
    assert params.ulDataLen == 24
    assert params.ulNonceLen == 12
    assert params.ulNonceFixedBits == 0
    assert params.nonceGenerator == CKG_GENERATE_RANDOM
    assert params.ulAADLen == 3
    assert params.ulMACLen == 16
    assert mech.buffer_bytes("nonce") == b"\x00" * 12


def test_mech_ccm_wrap_generated_nonce_buffer_reflects_provider_writes() -> None:
    from pkcs11_check.raw.pack import mech_ccm_wrap_generated_nonce
    from pkcs11_check.raw.types_std import CKM_AES_CCM

    mech = mech_ccm_wrap_generated_nonce(CKM_AES_CCM, data_len=24, nonce_len=12, mac_len=16)
    nonce = b"wrap-ccm-nn!"

    _provider_write(mech.params.pNonce, nonce)

    assert mech.buffer_bytes("nonce") == nonce


def test_mech_ccm_wrap_explicit_nonce_packs_unwrap_params() -> None:
    from pkcs11_check.raw.pack import mech_ccm_wrap
    from pkcs11_check.raw.types_std import CK_CCM_WRAP_PARAMS, CKM_AES_CCM

    nonce = bytes(range(12))
    mech = mech_ccm_wrap(CKM_AES_CCM, nonce, data_len=24, aad=b"aad", mac_len=16)

    params = mech.params
    assert isinstance(params, CK_CCM_WRAP_PARAMS)
    assert params.ulDataLen == 24
    assert params.ulNonceLen == 12
    assert params.nonceGenerator == 0
    assert params.ulAADLen == 3
    assert params.ulMACLen == 16


def test_tls_key_material_packers_expose_iv_output_buffers() -> None:
    from pkcs11_check.raw.pack import mech_ssl3_key_mat, mech_tls12_key_mat, mech_wtls_key_mat
    from pkcs11_check.raw.types_std import (
        CKM_SHA256,
        CKM_SSL3_KEY_AND_MAC_DERIVE,
        CKM_TLS12_KEY_AND_MAC_DERIVE,
        CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE,
    )

    ssl3 = mech_ssl3_key_mat(
        CKM_SSL3_KEY_AND_MAC_DERIVE,
        b"c" * 32,
        b"s" * 32,
        iv_size_bits=128,
    )
    tls12 = mech_tls12_key_mat(
        CKM_TLS12_KEY_AND_MAC_DERIVE,
        b"c" * 32,
        b"s" * 32,
        CKM_SHA256,
        iv_size_bits=128,
    )
    wtls = mech_wtls_key_mat(
        CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE,
        CKM_SHA256,
        b"c" * 32,
        b"s" * 32,
        iv_size_bits=64,
    )

    assert ssl3.buffer_bytes("iv_client") == b"\x00" * 16
    assert ssl3.buffer_bytes("iv_server") == b"\x00" * 16
    assert tls12.buffer_bytes("iv_client") == b"\x00" * 16
    assert tls12.buffer_bytes("iv_server") == b"\x00" * 16
    assert wtls.buffer_bytes("iv") == b"\x00" * 8


def test_tls_key_material_iv_buffers_reflect_provider_writes() -> None:
    from pkcs11_check.raw.pack import mech_ssl3_key_mat, mech_tls12_key_mat, mech_wtls_key_mat
    from pkcs11_check.raw.types_std import (
        CKM_SHA256,
        CKM_SSL3_KEY_AND_MAC_DERIVE,
        CKM_TLS12_KEY_AND_MAC_DERIVE,
        CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE,
    )

    ssl3 = mech_ssl3_key_mat(
        CKM_SSL3_KEY_AND_MAC_DERIVE,
        b"c" * 32,
        b"s" * 32,
        iv_size_bits=128,
    )
    tls12 = mech_tls12_key_mat(
        CKM_TLS12_KEY_AND_MAC_DERIVE,
        b"c" * 32,
        b"s" * 32,
        CKM_SHA256,
        iv_size_bits=128,
    )
    wtls = mech_wtls_key_mat(
        CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE,
        CKM_SHA256,
        b"c" * 32,
        b"s" * 32,
        iv_size_bits=64,
    )

    _provider_write(ssl3.key_mat_out.pIVClient, bytes(range(16)))
    _provider_write(ssl3.key_mat_out.pIVServer, bytes(range(16, 32)))
    _provider_write(tls12.key_mat_out.pIVClient, bytes(range(32, 48)))
    _provider_write(tls12.key_mat_out.pIVServer, bytes(range(48, 64)))
    _provider_write(wtls.key_mat_out.pIV, bytes(range(64, 72)))

    assert ssl3.buffer_bytes("iv_client") == bytes(range(16))
    assert ssl3.buffer_bytes("iv_server") == bytes(range(16, 32))
    assert tls12.buffer_bytes("iv_client") == bytes(range(32, 48))
    assert tls12.buffer_bytes("iv_server") == bytes(range(48, 64))
    assert wtls.buffer_bytes("iv") == bytes(range(64, 72))


def test_sp800_108_additional_key_handles_are_writable() -> None:
    """Provider writes to ``phKey`` inside CK_DERIVED_KEY entries must be observable.

    Exercises ``_additional_derived_keys`` (the helper used by the real
    SP800-108 KDF tests), not bare ctypes mechanics, so any change that
    breaks the ownership/keepalive chain shows up here.
    """
    from pkcs11_check.raw.types_std import CK_OBJECT_HANDLE
    from pkcs11_check.testcases.test_sp800_108_kdf import _additional_derived_keys

    derived, handles, _keepalive = _additional_derived_keys(count=3, key_bits=128)

    for index, handle in enumerate(handles):
        slot = ctypes.cast(derived[index].phKey, ctypes.POINTER(CK_OBJECT_HANDLE))
        slot[0] = CK_OBJECT_HANDLE(1000 + index)

    assert [h.value for h in handles] == [1000, 1001, 1002]


def test_prf_output_buffers_reflect_provider_writes() -> None:
    from pkcs11_check.raw.pack import mech_tls_prf, mech_wtls_prf
    from pkcs11_check.raw.types_std import CKM_SHA256, CKM_TLS_PRF, CKM_WTLS_PRF

    tls = mech_tls_prf(CKM_TLS_PRF, seed=b"seed", label=b"label", output_len=16)
    wtls = mech_wtls_prf(
        CKM_WTLS_PRF,
        digest_mechanism=CKM_SHA256,
        seed=b"seed",
        label=b"label",
        output_len=8,
    )

    _provider_write(tls.params.pOutput, bytes(range(16)))
    _provider_write(wtls.params.pOutput, bytes(range(16, 24)))

    assert tls.buffer_bytes("output") == bytes(range(16))
    assert wtls.buffer_bytes("output") == bytes(range(16, 24))


def test_ike_prf_derive_packer_uses_typed_oasis_struct() -> None:
    from pkcs11_check.raw.pack import mech_ike_prf_derive
    from pkcs11_check.raw.types_std import (
        CK_IKE_PRF_DERIVE_PARAMS,
        CKM_IKE_PRF_DERIVE,
        CKM_SHA256_HMAC,
    )

    mech = mech_ike_prf_derive(
        CKM_IKE_PRF_DERIVE,
        prf_mechanism=CKM_SHA256_HMAC,
        initiator_nonce=b"i" * 16,
        responder_nonce=b"r" * 16,
        data_as_key=True,
    )

    assert mech.ck.mechanism == CKM_IKE_PRF_DERIVE
    params = mech.params
    assert isinstance(params, CK_IKE_PRF_DERIVE_PARAMS)
    assert params.prfMechanism == CKM_SHA256_HMAC
    assert params.bDataAsKey == 1
    assert params.bRekey == 0
    assert params.hNewKey == 0
    assert params.ulNiLen == 16
    assert params.ulNrLen == 16
    assert _provider_read(params.pNi, params.ulNiLen) == b"i" * 16
    assert _provider_read(params.pNr, params.ulNrLen) == b"r" * 16


def test_ike1_prf_derive_packer_uses_typed_oasis_struct() -> None:
    from pkcs11_check.raw.pack import mech_ike1_prf_derive
    from pkcs11_check.raw.types_std import (
        CK_IKE1_PRF_DERIVE_PARAMS,
        CKM_IKE1_PRF_DERIVE,
        CKM_SHA256_HMAC,
    )

    mech = mech_ike1_prf_derive(
        CKM_IKE1_PRF_DERIVE,
        prf_mechanism=CKM_SHA256_HMAC,
        keygxy_handle=123,
        initiator_cookie=b"i" * 8,
        responder_cookie=b"r" * 8,
        key_number=2,
        previous_key_handle=456,
    )

    assert mech.ck.mechanism == CKM_IKE1_PRF_DERIVE
    params = mech.params
    assert isinstance(params, CK_IKE1_PRF_DERIVE_PARAMS)
    assert params.prfMechanism == CKM_SHA256_HMAC
    assert params.bHasPrevKey == 1
    assert params.hKeygxy == 123
    assert params.hPrevKey == 456
    assert params.ulCKYiLen == 8
    assert params.ulCKYrLen == 8
    assert params.keyNumber == 2
    assert _provider_read(params.pCKYi, params.ulCKYiLen) == b"i" * 8
    assert _provider_read(params.pCKYr, params.ulCKYrLen) == b"r" * 8


def test_ike1_extended_derive_packer_uses_typed_oasis_struct() -> None:
    from pkcs11_check.raw.pack import mech_ike1_extended_derive
    from pkcs11_check.raw.types_std import (
        CK_IKE1_EXTENDED_DERIVE_PARAMS,
        CKM_IKE1_EXTENDED_DERIVE,
        CKM_SHA256_HMAC,
    )

    mech = mech_ike1_extended_derive(
        CKM_IKE1_EXTENDED_DERIVE,
        prf_mechanism=CKM_SHA256_HMAC,
        keygxy_handle=123,
        extra_data=b"extra",
    )

    assert mech.ck.mechanism == CKM_IKE1_EXTENDED_DERIVE
    params = mech.params
    assert isinstance(params, CK_IKE1_EXTENDED_DERIVE_PARAMS)
    assert params.prfMechanism == CKM_SHA256_HMAC
    assert params.bHasKeygxy == 1
    assert params.hKeygxy == 123
    assert params.ulExtraDataLen == 5
    assert _provider_read(params.pExtraData, params.ulExtraDataLen) == b"extra"

    no_keygxy = mech_ike1_extended_derive(
        CKM_IKE1_EXTENDED_DERIVE,
        prf_mechanism=CKM_SHA256_HMAC,
        extra_data=b"",
    )

    params = no_keygxy.params
    assert isinstance(params, CK_IKE1_EXTENDED_DERIVE_PARAMS)
    assert params.bHasKeygxy == 0
    assert params.hKeygxy == 0
    assert params.ulExtraDataLen == 0
    assert params.pExtraData is None


def test_ike2_prf_plus_derive_packer_uses_typed_oasis_struct() -> None:
    from pkcs11_check.raw.pack import mech_ike2_prf_plus_derive
    from pkcs11_check.raw.types_std import (
        CK_IKE2_PRF_PLUS_DERIVE_PARAMS,
        CKM_IKE2_PRF_PLUS_DERIVE,
        CKM_SHA256_HMAC,
    )

    seed_only = mech_ike2_prf_plus_derive(
        CKM_IKE2_PRF_PLUS_DERIVE,
        prf_mechanism=CKM_SHA256_HMAC,
        seed_data=b"seed",
    )

    assert seed_only.ck.mechanism == CKM_IKE2_PRF_PLUS_DERIVE
    params = seed_only.params
    assert isinstance(params, CK_IKE2_PRF_PLUS_DERIVE_PARAMS)
    assert params.prfMechanism == CKM_SHA256_HMAC
    assert params.bHasSeedKey == 0
    assert params.hSeedKey == 0
    assert params.ulSeedDataLen == 4
    assert _provider_read(params.pSeedData, params.ulSeedDataLen) == b"seed"

    seed_key = mech_ike2_prf_plus_derive(
        CKM_IKE2_PRF_PLUS_DERIVE,
        prf_mechanism=CKM_SHA256_HMAC,
        seed_key_handle=123,
    )

    params = seed_key.params
    assert isinstance(params, CK_IKE2_PRF_PLUS_DERIVE_PARAMS)
    assert params.prfMechanism == CKM_SHA256_HMAC
    assert params.bHasSeedKey == 1
    assert params.hSeedKey == 123
    assert params.pSeedData is None
    assert params.ulSeedDataLen == 0


def test_mech_pss_packs_hash_mgf_salt() -> None:
    from pkcs11_check.raw.pack import mech_pss
    from pkcs11_check.raw.types_std import (
        CK_RSA_PKCS_PSS_PARAMS,
        CKG_MGF1_SHA256,
        CKM_SHA256,
        CKM_SHA256_RSA_PKCS_PSS,
    )

    mech = mech_pss(CKM_SHA256_RSA_PKCS_PSS, hash_mech=CKM_SHA256, mgf=CKG_MGF1_SHA256, salt_len=32)

    assert mech.ck.mechanism == CKM_SHA256_RSA_PKCS_PSS
    params = mech.params
    assert isinstance(params, CK_RSA_PKCS_PSS_PARAMS)
    assert params.hashAlg == CKM_SHA256
    assert params.mgf == CKG_MGF1_SHA256
    assert params.sLen == 32


def test_mech_oaep_packs_hash_mgf_source() -> None:
    from pkcs11_check.raw.pack import mech_oaep
    from pkcs11_check.raw.types_std import (
        CK_RSA_PKCS_OAEP_PARAMS,
        CKG_MGF1_SHA256,
        CKM_RSA_PKCS_OAEP,
        CKM_SHA256,
        CKZ_DATA_SPECIFIED,
    )

    mech = mech_oaep(CKM_RSA_PKCS_OAEP, hash_mech=CKM_SHA256, mgf=CKG_MGF1_SHA256)

    assert mech.ck.mechanism == CKM_RSA_PKCS_OAEP
    params = mech.params
    assert isinstance(params, CK_RSA_PKCS_OAEP_PARAMS)
    assert params.hashAlg == CKM_SHA256
    assert params.mgf == CKG_MGF1_SHA256
    assert params.source == CKZ_DATA_SPECIFIED
    assert params.pSourceData is None
    assert params.ulSourceDataLen == 0


def test_mech_oaep_with_source_data() -> None:
    from pkcs11_check.raw.pack import mech_oaep
    from pkcs11_check.raw.types_std import CKG_MGF1_SHA1, CKM_RSA_PKCS_OAEP, CKM_SHA_1

    label = b"test-label"
    mech = mech_oaep(CKM_RSA_PKCS_OAEP, hash_mech=CKM_SHA_1, mgf=CKG_MGF1_SHA1, source_data=label)

    params = mech.params
    assert params.ulSourceDataLen == 10
    assert params.pSourceData is not None


def test_mech_ecdh_packs_kdf_and_public_data() -> None:
    from pkcs11_check.raw.pack import mech_ecdh
    from pkcs11_check.raw.types_std import CK_ECDH1_DERIVE_PARAMS, CKD_NULL, CKM_ECDH1_DERIVE

    pub = b"\x04" + b"\x01" * 64
    mech = mech_ecdh(CKM_ECDH1_DERIVE, kdf=CKD_NULL, public_data=pub)

    assert mech.ck.mechanism == CKM_ECDH1_DERIVE
    params = mech.params
    assert isinstance(params, CK_ECDH1_DERIVE_PARAMS)
    assert params.kdf == CKD_NULL
    assert params.ulPublicDataLen == 65
    assert params.ulSharedDataLen == 0
    assert params.pSharedData is None


def test_mech_hkdf_packs_extract_expand_and_hash() -> None:
    from pkcs11_check.raw.pack import mech_hkdf
    from pkcs11_check.raw.types_std import (
        CK_HKDF_PARAMS,
        CKF_HKDF_SALT_NULL,
        CKM_HKDF_DERIVE,
        CKM_SHA256,
    )

    info = b"context-info"
    mech = mech_hkdf(
        CKM_HKDF_DERIVE,
        hash_mech=CKM_SHA256,
        extract=True,
        expand=True,
        salt_type=CKF_HKDF_SALT_NULL,
        info=info,
    )

    assert mech.ck.mechanism == CKM_HKDF_DERIVE
    params = mech.params
    assert isinstance(params, CK_HKDF_PARAMS)
    assert params.bExtract == 1
    assert params.bExpand == 1
    assert params.prfHashMechanism == CKM_SHA256
    assert params.ulSaltType == CKF_HKDF_SALT_NULL
    assert params.ulInfoLen == 12


def test_mech_kmac_packs_key_handle_mac_length_and_customization() -> None:
    from pkcs11_check.raw.pack import mech_kmac
    from pkcs11_check.raw.types_std import CK_KMAC_PARAMS, CKM

    customization = b"custom"
    mech = mech_kmac(
        CKM(0x80010001, "CKM_TEST_KMAC"),
        key_handle=42,
        mac_len=32,
        customization=customization,
    )

    assert mech.ck.mechanism == 0x80010001
    params = mech.params
    assert isinstance(params, CK_KMAC_PARAMS)
    assert params.hKey == 42
    assert params.ulMacLength == 32
    assert params.ulCustomizationStringLen == len(customization)
    assert params.pCustomizationString is not None
    assert (
        _provider_read(params.pCustomizationString, params.ulCustomizationStringLen)
        == customization
    )


def test_mech_cbc_pad_sets_mechanism_and_iv_length() -> None:
    from pkcs11_check.raw.pack import mech_cbc_pad
    from pkcs11_check.raw.types_std import CKM_AES_CBC_PAD

    iv = b"\x01" * 16
    m = mech_cbc_pad(CKM_AES_CBC_PAD, iv)

    assert m.ck.mechanism == CKM_AES_CBC_PAD
    assert m.length_arg.value == 16
    assert m.params is None  # mech_bytes path, no struct


def test_mech_cbc_pad_aes_cbc_variant() -> None:
    from pkcs11_check.raw.pack import mech_cbc_pad
    from pkcs11_check.raw.types_std import CKM_AES_CBC

    m = mech_cbc_pad(CKM_AES_CBC, b"\x00" * 16)
    assert m.ck.mechanism == CKM_AES_CBC
    assert m.length_arg.value == 16


def test_mech_ctr_sets_counter_bits_and_zeroed_block() -> None:
    from pkcs11_check.raw.pack import mech_ctr
    from pkcs11_check.raw.types_std import CK_AES_CTR_PARAMS, CKM_AES_CTR

    m = mech_ctr(CKM_AES_CTR, bits=64)

    assert m.ck.mechanism == CKM_AES_CTR
    params = m.params
    assert isinstance(params, CK_AES_CTR_PARAMS)
    assert params.ulCounterBits == 64
    assert all(params.cb[i] == 0 for i in range(16))


def test_mech_ctr_default_bits() -> None:
    from pkcs11_check.raw.pack import mech_ctr
    from pkcs11_check.raw.types_std import CK_AES_CTR_PARAMS, CKM_AES_CTR

    m = mech_ctr(CKM_AES_CTR)
    assert isinstance(m.params, CK_AES_CTR_PARAMS)
    assert m.params.ulCounterBits == 128


def test_mech_ctr_packs_given_counter_block() -> None:
    from pkcs11_check.raw.pack import mech_ctr
    from pkcs11_check.raw.types_std import CK_AES_CTR_PARAMS, CKM_AES_CTR

    cb = bytes(range(16))
    m = mech_ctr(CKM_AES_CTR, bits=64, cb=cb)
    assert isinstance(m.params, CK_AES_CTR_PARAMS)
    assert m.params.ulCounterBits == 64
    assert bytes(m.params.cb[i] for i in range(16)) == cb


def test_mech_ctr_rejects_short_counter_block() -> None:
    from pkcs11_check.raw.pack import mech_ctr
    from pkcs11_check.raw.types_std import CKM_AES_CTR

    with pytest.raises(ValueError, match="16"):
        mech_ctr(CKM_AES_CTR, bits=64, cb=b"\x00" * 15)


def test_mech_chacha20_sets_nonce_bits_and_counter() -> None:
    from pkcs11_check.raw.pack import mech_chacha20
    from pkcs11_check.raw.types_std import CK_CHACHA20_PARAMS, CKM_CHACHA20

    nonce = b"\xab" * 12
    m = mech_chacha20(CKM_CHACHA20, nonce, counter=1)

    assert m.ck.mechanism == CKM_CHACHA20
    params = m.params
    assert isinstance(params, CK_CHACHA20_PARAMS)
    assert params.ulNonceBits == 96
    assert params.blockCounterBits == 32
    assert params.pNonce is not None
    assert params.pBlockCounter is not None


def test_mech_chacha20_default_counter() -> None:
    from pkcs11_check.raw.pack import mech_chacha20
    from pkcs11_check.raw.types_std import CKM_CHACHA20

    m = mech_chacha20(CKM_CHACHA20, b"\x00" * 12)
    assert m.params.blockCounterBits == 32
    assert m.params.pBlockCounter is not None


def test_mech_chacha20_counter_bytes_are_little_endian() -> None:
    """F-031: the 32-bit block counter packs little-endian.

    Rationale: ChaCha20's block counter is state word 12, a 32-bit
    little-endian word (RFC 8439 s2.3); CK_CHACHA20_PARAMS carries it via
    pBlockCounter/blockCounterBits. 0x01020304 discriminates LE
    (04 03 02 01) from BE (01 02 03 04).
    """
    from pkcs11_check.raw.pack import mech_chacha20
    from pkcs11_check.raw.types_std import CK_CHACHA20_PARAMS, CKM_CHACHA20

    m = mech_chacha20(CKM_CHACHA20, b"\x00" * 12, counter=0x01020304)
    assert m.ck.mechanism == CKM_CHACHA20
    params = m.params
    assert isinstance(params, CK_CHACHA20_PARAMS)
    assert params.blockCounterBits == 32
    assert params.pBlockCounter is not None
    assert ctypes.string_at(params.pBlockCounter, 4) == b"\x04\x03\x02\x01"


def test_mech_salsa20_sets_64_bit_counter_and_nonce_bits() -> None:
    from pkcs11_check.raw.pack import mech_salsa20
    from pkcs11_check.raw.types_std import CK_SALSA20_PARAMS, CKM_SALSA20

    nonce = b"\xab" * 8
    mech = mech_salsa20(CKM_SALSA20, nonce, counter=1)

    assert mech.ck.mechanism == CKM_SALSA20
    params = mech.params
    assert isinstance(params, CK_SALSA20_PARAMS)
    assert params.ulNonceBits == 64
    assert params.pNonce is not None
    assert ctypes.string_at(params.pNonce, len(nonce)) == nonce
    assert params.pBlockCounter is not None
    assert ctypes.string_at(params.pBlockCounter, 8) == (1).to_bytes(8, "little")


def test_mech_chacha20_poly1305_sets_nonce_and_no_aad() -> None:
    from pkcs11_check.raw.pack import mech_chacha20_poly1305
    from pkcs11_check.raw.types_std import (
        CK_SALSA20_CHACHA20_POLY1305_PARAMS,
        CKM_CHACHA20_POLY1305,
    )

    nonce = b"\x11" * 12
    m = mech_chacha20_poly1305(CKM_CHACHA20_POLY1305, nonce)

    assert m.ck.mechanism == CKM_CHACHA20_POLY1305
    params = m.params
    assert isinstance(params, CK_SALSA20_CHACHA20_POLY1305_PARAMS)
    assert params.ulNonceLen == 96
    assert ctypes.string_at(params.pNonce, len(nonce)) == nonce
    assert params.ulAADLen == 0
    assert params.pAAD is None


def test_mech_chacha20_poly1305_with_aad() -> None:
    from pkcs11_check.raw.pack import mech_chacha20_poly1305
    from pkcs11_check.raw.types_std import CKM_CHACHA20_POLY1305

    aad = b"additional"
    m = mech_chacha20_poly1305(CKM_CHACHA20_POLY1305, b"\x00" * 12, aad=aad)
    assert m.params.ulAADLen == 10
    assert m.params.pAAD is not None


def test_mech_salsa20_poly1305_sets_nonce_and_aad() -> None:
    from pkcs11_check.raw.pack import mech_salsa20_poly1305
    from pkcs11_check.raw.types_std import (
        CK_SALSA20_CHACHA20_POLY1305_PARAMS,
        CKM_SALSA20_POLY1305,
    )

    nonce = b"\x22" * 8
    aad = b"aad"
    mech = mech_salsa20_poly1305(CKM_SALSA20_POLY1305, nonce, aad=aad)

    assert mech.ck.mechanism == CKM_SALSA20_POLY1305
    params = mech.params
    assert isinstance(params, CK_SALSA20_CHACHA20_POLY1305_PARAMS)
    assert params.ulNonceLen == 64
    assert ctypes.string_at(params.pNonce, len(nonce)) == nonce
    assert params.ulAADLen == len(aad)
    assert params.pAAD is not None


def test_mech_eddsa_no_context_data() -> None:
    from pkcs11_check.raw.pack import mech_eddsa
    from pkcs11_check.raw.types_std import CK_EDDSA_PARAMS, CKM_EDDSA

    m = mech_eddsa(CKM_EDDSA)

    assert m.ck.mechanism == CKM_EDDSA
    params = m.params
    assert isinstance(params, CK_EDDSA_PARAMS)
    assert params.phFlag == 0
    assert params.ulContextDataLen == 0
    assert params.pContextData is None


def test_mech_eddsa_with_context_data() -> None:
    from pkcs11_check.raw.pack import mech_eddsa
    from pkcs11_check.raw.types_std import CK_EDDSA_PARAMS, CKM_EDDSA

    ctx = b"test-context"
    m = mech_eddsa(CKM_EDDSA, context_data=ctx)

    params = m.params
    assert isinstance(params, CK_EDDSA_PARAMS)
    assert params.phFlag == 0
    assert params.ulContextDataLen == 12
    assert params.pContextData is not None


def test_mech_eddsa_context_without_prehash_selects_ctx_mode() -> None:
    """Context alone selects Ed25519ctx/Ed448 mode: phFlag stays false."""
    from pkcs11_check.raw.pack import mech_eddsa
    from pkcs11_check.raw.types_std import CK_EDDSA_PARAMS, CKM_EDDSA

    m = mech_eddsa(CKM_EDDSA, context_data=b"ctx", prehash=False)

    params = m.params
    assert isinstance(params, CK_EDDSA_PARAMS)
    assert params.phFlag == 0
    assert params.ulContextDataLen == 3
    assert params.pContextData is not None


def test_mech_eddsa_prehash_without_context() -> None:
    """Prehash without context is packable: phFlag true, zero-length context."""
    from pkcs11_check.raw.pack import mech_eddsa
    from pkcs11_check.raw.types_std import CK_EDDSA_PARAMS, CKM_EDDSA

    m = mech_eddsa(CKM_EDDSA, prehash=True)

    params = m.params
    assert isinstance(params, CK_EDDSA_PARAMS)
    assert params.phFlag == 1
    assert params.ulContextDataLen == 0


def test_mech_eddsa_prehash_with_context() -> None:
    """Prehash and context are orthogonal: both may be set at once."""
    from pkcs11_check.raw.pack import mech_eddsa
    from pkcs11_check.raw.types_std import CK_EDDSA_PARAMS, CKM_EDDSA

    m = mech_eddsa(CKM_EDDSA, context_data=b"ctx", prehash=True)

    params = m.params
    assert isinstance(params, CK_EDDSA_PARAMS)
    assert params.phFlag == 1
    assert params.ulContextDataLen == 3
    assert params.pContextData is not None


def test_mech_eddsa_rejects_context_longer_than_255_bytes() -> None:
    from pkcs11_check.raw.pack import mech_eddsa
    from pkcs11_check.raw.types_std import CKM_EDDSA

    with pytest.raises(ValueError, match="255"):
        mech_eddsa(CKM_EDDSA, context_data=bytes(256))

    m = mech_eddsa(CKM_EDDSA, context_data=bytes(255))
    assert m.params.ulContextDataLen == 255


def test_mech_pbkdf2_sets_salt_iterations_prf() -> None:
    from pkcs11_check.raw.pack import mech_pbkdf2
    from pkcs11_check.raw.types_std import CK_PKCS5_PBKD2_PARAMS2, CKM_PKCS5_PBKD2

    salt = b"saltsalt"
    m = mech_pbkdf2(CKM_PKCS5_PBKD2, salt=salt, iterations=1000, prf=0x00000002)

    assert m.ck.mechanism == CKM_PKCS5_PBKD2
    params = m.params
    assert isinstance(params, CK_PKCS5_PBKD2_PARAMS2)
    assert params.saltSource == 1  # CKZ_SALT_SPECIFIED
    assert params.ulSaltSourceDataLen == 8
    assert params.pSaltSourceData is not None
    assert params.iterations == 1000
    assert params.prf == 0x00000002
    assert params.ulPasswordLen == 0
    assert params.pPassword is None


def test_mech_pbkdf2_with_password() -> None:
    from pkcs11_check.raw.pack import mech_pbkdf2
    from pkcs11_check.raw.types_std import CKM_PKCS5_PBKD2

    m = mech_pbkdf2(CKM_PKCS5_PBKD2, salt=b"s", iterations=1, prf=1, password=b"secret")
    assert m.params.ulPasswordLen == 6
    assert m.params.pPassword is not None


def test_mech_rc2_mac_general_sets_effective_bits_and_mac_length() -> None:
    from pkcs11_check.raw import pack
    from pkcs11_check.raw.types_std import CK_RC2_MAC_GENERAL_PARAMS, CKM_RC2_MAC_GENERAL

    mech = pack.mech_rc2_mac_general(CKM_RC2_MAC_GENERAL, effective_bits=128, mac_len=8)

    assert mech.ck.mechanism == CKM_RC2_MAC_GENERAL
    params = mech.params
    assert isinstance(params, CK_RC2_MAC_GENERAL_PARAMS)
    assert params.ulEffectiveBits == 128
    assert params.ulMacLength == 8


def test_mech_rc5_sets_wordsize_and_rounds() -> None:
    from pkcs11_check.raw import pack
    from pkcs11_check.raw.types_std import CK_RC5_PARAMS, CKM_RC5_ECB

    mech = pack.mech_rc5(CKM_RC5_ECB, word_bits=32, rounds=12)

    assert mech.ck.mechanism == CKM_RC5_ECB
    params = mech.params
    assert isinstance(params, CK_RC5_PARAMS)
    assert params.ulWordsize == 32
    assert params.ulRounds == 12


def test_mech_rc5_cbc_sets_wordsize_rounds_and_iv_pointer() -> None:
    from pkcs11_check.raw import pack
    from pkcs11_check.raw.types_std import CK_RC5_CBC_PARAMS, CKM_RC5_CBC

    iv = b"12345678"
    mech = pack.mech_rc5_cbc(CKM_RC5_CBC, word_bits=32, rounds=12, iv=iv)

    assert mech.ck.mechanism == CKM_RC5_CBC
    params = mech.params
    assert isinstance(params, CK_RC5_CBC_PARAMS)
    assert params.ulWordsize == 32
    assert params.ulRounds == 12
    assert params.ulIvLen == len(iv)
    assert ctypes.string_at(params.pIv, params.ulIvLen) == iv


def test_mech_rc5_mac_general_sets_wordsize_rounds_and_mac_length() -> None:
    from pkcs11_check.raw import pack
    from pkcs11_check.raw.types_std import CK_RC5_MAC_GENERAL_PARAMS, CKM_RC5_MAC_GENERAL

    mech = pack.mech_rc5_mac_general(CKM_RC5_MAC_GENERAL, word_bits=32, rounds=12, mac_len=8)

    assert mech.ck.mechanism == CKM_RC5_MAC_GENERAL
    params = mech.params
    assert isinstance(params, CK_RC5_MAC_GENERAL_PARAMS)
    assert params.ulWordsize == 32
    assert params.ulRounds == 12
    assert params.ulMacLength == 8


def test_mech_pbe_exposes_init_vector_output_buffer() -> None:
    from pkcs11_check.raw.pack import mech_pbe
    from pkcs11_check.raw.types_std import CK_PBE_PARAMS, CKM_PBE_SHA1_DES3_EDE_CBC

    mech = mech_pbe(
        CKM_PBE_SHA1_DES3_EDE_CBC,
        password=b"password",
        salt=b"12345678",
        iteration=1024,
    )

    params = mech.params
    assert isinstance(params, CK_PBE_PARAMS)
    assert params.pInitVector is not None
    assert params.ulPasswordLen == 8
    assert params.ulSaltLen == 8
    assert params.ulIteration == 1024
    assert mech.buffer_bytes("init_vector") == b"\x00" * 8


def test_mech_pbe_init_vector_buffer_reflects_provider_writes() -> None:
    from pkcs11_check.raw.pack import mech_pbe
    from pkcs11_check.raw.types_std import CKM_PBE_SHA1_DES3_EDE_CBC

    mech = mech_pbe(
        CKM_PBE_SHA1_DES3_EDE_CBC,
        password=b"password",
        salt=b"12345678",
        iteration=1024,
    )
    iv = b"pbe-iv!!"

    _provider_write(mech.params.pInitVector, iv)

    assert mech.buffer_bytes("init_vector") == iv


def test_mech_pbe_accepts_initial_init_vector_bytes() -> None:
    from pkcs11_check.raw.pack import mech_pbe
    from pkcs11_check.raw.types_std import CKM_PBE_SHA1_DES3_EDE_CBC

    mech = mech_pbe(
        CKM_PBE_SHA1_DES3_EDE_CBC,
        password=b"password",
        salt=b"12345678",
        iteration=1024,
        init_vector=b"12345678",
    )

    assert mech.buffer_bytes("init_vector") == b"12345678"


def test_mech_pbe_can_build_null_init_vector_shape() -> None:
    from pkcs11_check.raw.pack import mech_pbe
    from pkcs11_check.raw.types_std import CKM_PBE_SHA1_DES3_EDE_CBC

    mech = mech_pbe(
        CKM_PBE_SHA1_DES3_EDE_CBC,
        password=b"password",
        salt=b"12345678",
        iteration=1024,
        iv_len=None,
    )

    assert mech.params.pInitVector is None
    with pytest.raises(KeyError):
        mech.buffer_bytes("init_vector")


def test_mech_pbe_rejects_init_vector_without_output_length() -> None:
    from pkcs11_check.raw.pack import mech_pbe
    from pkcs11_check.raw.types_std import CKM_PBE_SHA1_DES3_EDE_CBC

    with pytest.raises(ValueError, match="init_vector requires iv_len"):
        mech_pbe(
            CKM_PBE_SHA1_DES3_EDE_CBC,
            password=b"password",
            salt=b"12345678",
            iteration=1024,
            iv_len=None,
            init_vector=b"12345678",
        )


def test_mech_string_data_sets_pointer_and_length() -> None:
    from pkcs11_check.raw.pack import mech_string_data
    from pkcs11_check.raw.types_std import (
        CK_KEY_DERIVATION_STRING_DATA,
        CKM_CONCATENATE_BASE_AND_KEY,
    )

    data = b"derivation-label"
    m = mech_string_data(CKM_CONCATENATE_BASE_AND_KEY, data)

    assert m.ck.mechanism == CKM_CONCATENATE_BASE_AND_KEY
    params = m.params
    assert isinstance(params, CK_KEY_DERIVATION_STRING_DATA)
    assert params.ulLen == 16
    assert params.pData is not None


class TestAttrAutoBool:
    """attr_auto with 'bool' type attributes."""

    def test_bool_true(self) -> None:
        pa = attr_auto(int(CKA_TOKEN), True)
        assert pa.storage.value == 1

    def test_bool_false(self) -> None:
        pa = attr_auto(int(CKA_TOKEN), False)
        assert pa.storage.value == 0

    def test_bool_from_int_1(self) -> None:
        """int 1 coerced to True for bool attrs."""
        pa = attr_auto(int(CKA_ENCRYPT), 1)
        assert pa.storage.value == 1

    def test_bool_from_int_0(self) -> None:
        """int 0 coerced to False for bool attrs."""
        pa = attr_auto(int(CKA_ENCRYPT), 0)
        assert pa.storage.value == 0


class TestAttrAutoUlong:
    """attr_auto with 'ulong' type attributes."""

    TEST_CLASS_VALUE = 3

    def test_ulong_int(self) -> None:
        pa = attr_auto(int(CKA_CLASS), self.TEST_CLASS_VALUE)
        # CK_ULONG is platform-sized, just verify it roundtrips
        assert pa.storage.value == self.TEST_CLASS_VALUE

    def test_ulong_from_bool(self) -> None:
        """bool True coerced to int 1 for ulong attrs."""
        pa = attr_auto(int(CKA_MODULUS_BITS), True)
        assert pa.storage.value == 1


class TestAttrAutoStr:
    """attr_auto with 'str' type attributes."""

    TEST_STR_HELLO = "hello"
    TEST_STR_LABEL = b"raw-label"
    TEST_STR_CAFE = "café"

    def test_str_from_str(self) -> None:
        pa = attr_auto(int(CKA_LABEL), self.TEST_STR_HELLO)
        assert bytes(pa.storage[: len(self.TEST_STR_HELLO)]) == self.TEST_STR_HELLO.encode()

    def test_str_from_bytes(self) -> None:
        """bytes passed to str attr stay as bytes (no double-encoding)."""
        pa = attr_auto(int(CKA_LABEL), self.TEST_STR_LABEL)
        assert bytes(pa.storage[: len(self.TEST_STR_LABEL)]) == self.TEST_STR_LABEL

    def test_str_utf8(self) -> None:
        pa = attr_auto(int(CKA_LABEL), self.TEST_STR_CAFE)
        expected = self.TEST_STR_CAFE.encode("utf-8")
        assert bytes(pa.storage[: len(expected)]) == expected


class TestAttrAutoBytes:
    """attr_auto with 'bytes' type attributes."""

    TEST_BYTES_DATA = b"\x01\x02\x03"
    TEST_BYTES_EC_PARAMS = b"\x06\x05"
    TEST_BYTES_INT = 42
    TEST_BYTES_STR = "hello"

    def test_bytes_from_bytes(self) -> None:
        pa = attr_auto(int(CKA_VALUE), self.TEST_BYTES_DATA)
        assert bytes(pa.storage[: len(self.TEST_BYTES_DATA)]) == self.TEST_BYTES_DATA

    def test_bytes_from_bytearray(self) -> None:
        pa = attr_auto(int(CKA_EC_PARAMS), bytearray(self.TEST_BYTES_EC_PARAMS))
        assert bytes(pa.storage[: len(self.TEST_BYTES_EC_PARAMS)]) == self.TEST_BYTES_EC_PARAMS

    def test_bytes_rejects_int(self) -> None:
        with pytest.raises(TypeError, match="bytes.*expects bytes"):
            attr_auto(int(CKA_VALUE), self.TEST_BYTES_INT)

    def test_bytes_from_str_encodes_utf8(self) -> None:
        """str is accepted for 'bytes' attrs via UTF-8 encoding."""
        pa = attr_auto(int(CKA_VALUE), self.TEST_BYTES_STR)
        expected = self.TEST_BYTES_STR.encode()
        assert bytes(pa.storage[: len(expected)]) == expected


class TestAttrAutoDate:
    """attr_auto with 'date' type attributes."""

    TEST_DATE_STR = "20260325"
    TEST_DATE_BYTES = TEST_DATE_STR.encode()
    TEST_DATE_INT = 20260325

    def test_date_from_datetime(self) -> None:
        d = datetime.date(2026, 3, 25)
        pa = attr_auto(int(CKA_START_DATE), d)
        assert bytes(pa.storage[: len(self.TEST_DATE_BYTES)]) == self.TEST_DATE_BYTES

    def test_date_from_str(self) -> None:
        pa = attr_auto(int(CKA_START_DATE), self.TEST_DATE_STR)
        assert bytes(pa.storage[: len(self.TEST_DATE_BYTES)]) == self.TEST_DATE_BYTES

    def test_date_from_bytes(self) -> None:
        pa = attr_auto(int(CKA_START_DATE), self.TEST_DATE_BYTES)
        assert bytes(pa.storage[: len(self.TEST_DATE_BYTES)]) == self.TEST_DATE_BYTES

    def test_bytes_that_are_no_date_are_sent_as_they_are(self) -> None:
        pa = attr_auto(int(CKA_START_DATE), b"2026")
        assert bytes(pa.storage) == b"2026"

    def test_date_rejects_bad_str(self) -> None:
        with pytest.raises(ValueError, match="YYYYMMDD"):
            attr_auto(int(CKA_START_DATE), "not-a-date")

    def test_date_rejects_int(self) -> None:
        with pytest.raises(TypeError, match="date"):
            attr_auto(int(CKA_START_DATE), self.TEST_DATE_INT)


class TestAttrAutoUlongArray:
    """attr_auto with 'ulong_array' type attributes."""

    CKM_SHA256_HMAC = 0x00000250
    CKM_AES_CBC = 0x00001082
    TEST_ULONG_INT = 42

    def test_ulong_array_list(self) -> None:
        mechs = [self.CKM_SHA256_HMAC, self.CKM_AES_CBC]
        pa = attr_auto(int(CKA_ALLOWED_MECHANISMS), mechs)
        ulong_size = ctypes.sizeof(ctypes.c_ulong)
        assert len(bytes(pa.storage)) == len(mechs) * ulong_size
        v0 = int.from_bytes(bytes(pa.storage[:ulong_size]), byteorder=sys.byteorder)
        v1 = int.from_bytes(bytes(pa.storage[ulong_size : 2 * ulong_size]), byteorder=sys.byteorder)
        assert v0 == self.CKM_SHA256_HMAC
        assert v1 == self.CKM_AES_CBC

    def test_ulong_array_empty(self) -> None:
        pa = attr_auto(int(CKA_ALLOWED_MECHANISMS), [])
        assert len(bytes(pa.storage)) == 0

    def test_ulong_array_rejects_int(self) -> None:
        with pytest.raises(TypeError, match="ulong_array.*list"):
            attr_auto(int(CKA_ALLOWED_MECHANISMS), self.TEST_ULONG_INT)


class TestAttrAutoTemplate:
    """attr_auto with 'template' type attributes."""

    TEST_TEMPLATE_BYTES = b"\x00"

    def test_template_raises(self) -> None:
        with pytest.raises(TypeError, match="template.*cannot be auto-packed"):
            attr_auto(int(CKA_WRAP_TEMPLATE), self.TEST_TEMPLATE_BYTES)


class TestAttrAutoUnknown:
    """attr_auto with unknown (vendor) attributes."""

    VENDOR_ATTR = 0x80000001
    TEST_BOOL_TRUE = 1
    TEST_INT = 42
    TEST_BYTES = b"\xab\xcd"
    TEST_LIST = [1, 2, 3]

    def test_unknown_bool(self) -> None:
        """Unknown attr with bool value uses Python type inference."""
        pa = attr_auto(self.VENDOR_ATTR, True)
        assert pa.storage.value == self.TEST_BOOL_TRUE

    def test_unknown_int(self) -> None:
        pa = attr_auto(self.VENDOR_ATTR, self.TEST_INT)
        assert pa.storage.value == self.TEST_INT

    def test_unknown_bytes(self) -> None:
        pa = attr_auto(self.VENDOR_ATTR, self.TEST_BYTES)
        assert bytes(pa.storage[: len(self.TEST_BYTES)]) == self.TEST_BYTES

    def test_unknown_rejects_unsupported_type(self) -> None:
        with pytest.raises(TypeError, match="cannot infer"):
            attr_auto(self.VENDOR_ATTR, self.TEST_LIST)


_STANDARD_RAW_MODULES = (
    "raw/types_std.py",
    "raw/metadata_std.py",
)

_REQUIRED_HEADERS = ("pkcs11.h",)  # Always required — single-file or multi-file
_OPTIONAL_HEADERS = ("pkcs11f.h", "pkcs11t.h")  # Only in OASIS 3-file format

_HEADERS_SOURCE_DIR = Path(__file__).resolve().parents[1] / "third_party/pkcs11-headers/3.2"


def _assert_standard_raw_pack_contents(
    archive_names: set[str], *, module_prefix: str, header_prefix: str | None
) -> None:
    for module in _STANDARD_RAW_MODULES:
        assert f"{module_prefix}/{module}" in archive_names
    if header_prefix is None:
        # Archive intentionally omits the upstream header (wheel: end users
        # consume only generated modules; the header is dev-time-only).
        for header in _REQUIRED_HEADERS + _OPTIONAL_HEADERS:
            assert not any(name.endswith(f"/{header}") for name in archive_names), (
                f"unexpected upstream header {header!r} in archive"
            )
        return
    for header in _REQUIRED_HEADERS:
        assert f"{header_prefix}/{header}" in archive_names
    for header in _OPTIONAL_HEADERS:
        if (_HEADERS_SOURCE_DIR / header).exists():
            assert f"{header_prefix}/{header}" in archive_names


@pytest.mark.timeout(300)
def test_sdist_and_wheel_ship_generated_raw_modules_without_the_vendored_header(
    tmp_path: Path,
) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    dist_dir = tmp_path / "dist"

    result = subprocess.run(
        ["uv", "build", "--sdist", "--wheel", "--out-dir", str(dist_dir)],
        cwd=repo_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    assert result.returncode == 0, result.stderr

    wheel_path = next(dist_dir.glob("*.whl"))
    with zipfile.ZipFile(wheel_path) as wheel:
        wheel_names = set(wheel.namelist())
        metadata_name = next(name for name in wheel_names if name.endswith(".dist-info/METADATA"))
        wheel_metadata = wheel.read(metadata_name).decode("utf-8")

    assert any(
        line.startswith("Requires-Dist: pytest-benchmark") for line in wheel_metadata.splitlines()
    )
    assert "pkcs11_check/testcases/test_benchmark.py" in wheel_names

    smoke = subprocess.run(
        [
            "uv",
            "run",
            "--isolated",
            "--no-project",
            "--with",
            str(wheel_path),
            "--",
            "python",
            "-m",
            "pytest",
            "--pyargs",
            "pkcs11_check.testcases.test_benchmark",
            "--collect-only",
            "-q",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert smoke.returncode == 0, smoke.stderr

    sdist_path = next(dist_dir.glob("*.tar.gz"))
    with tarfile.open(sdist_path, mode="r:gz") as sdist:
        sdist_names = {
            member.name.split("/", 1)[1]
            for member in sdist.getmembers()
            if member.isfile() and "/" in member.name
        }

    _assert_standard_raw_pack_contents(
        wheel_names,
        module_prefix="pkcs11_check",
        header_prefix=None,
    )
    # The vendored header is a dev-time codegen input only; it ships in neither
    # the wheel nor the sdist (see pyproject [tool.hatch.build] exclude).
    _assert_standard_raw_pack_contents(
        sdist_names,
        module_prefix="src/pkcs11_check",
        header_prefix=None,
    )


# ---------------------------------------------------------------------------
# Writable-pointer ownership invariant + KeyMatMechanism
# ---------------------------------------------------------------------------


def test_mech_gcm_message_tag_buffer_aliases_struct_field() -> None:
    """Writes through params.pTag are visible via the registered ``tag`` buffer.

    Locks the ownership invariant that the internal allocator helper relies on:
    the bytes ``buffer_bytes("tag")`` returns must be the same memory the
    mechanism param struct points at.
    """
    from pkcs11_check.raw.pack import mech_gcm_message
    from pkcs11_check.raw.types_std import CKM_AES_GCM

    mech = mech_gcm_message(CKM_AES_GCM, bytes(12), tag_bits=128)
    ctypes.cast(mech.params.pTag, ctypes.POINTER(ctypes.c_ubyte * 16))[0][3] = 0x42
    assert mech.buffer_bytes("tag")[3] == 0x42


def test_packed_mechanism_buffer_storage_exposes_underlying_buffer() -> None:
    """``buffer_storage`` returns the live ctypes array for shared mutation."""
    from pkcs11_check.raw.pack import mech_gcm_message
    from pkcs11_check.raw.types_std import CKM_AES_GCM

    mech = mech_gcm_message(CKM_AES_GCM, bytes(12), tag_bits=128)
    storage, length = mech.buffer_storage("tag")
    assert length == 16
    storage[5] = 0x99
    assert mech.buffer_bytes("tag")[5] == 0x99


def test_key_mat_mechanism_owns_key_mat_out_struct() -> None:
    """mech_*_key_mat packers return KeyMatMechanism with key_mat_out populated."""
    from pkcs11_check.raw.pack import KeyMatMechanism, mech_ssl3_key_mat
    from pkcs11_check.raw.types_std import (
        CK_SSL3_KEY_MAT_OUT,
        CKM_SSL3_KEY_AND_MAC_DERIVE,
    )

    mech = mech_ssl3_key_mat(
        CKM_SSL3_KEY_AND_MAC_DERIVE,
        client_random=bytes(28),
        server_random=bytes(28),
        mac_size_bits=160,
        key_size_bits=128,
        iv_size_bits=128,
    )
    assert isinstance(mech, KeyMatMechanism)
    assert isinstance(mech.key_mat_out, CK_SSL3_KEY_MAT_OUT)


def test_key_mat_mechanism_iv_buffers_round_trip_provider_writes() -> None:
    """IV buffers registered by mech_tls12_key_mat reflect provider writes."""
    from pkcs11_check.raw.pack import mech_tls12_key_mat
    from pkcs11_check.raw.types_std import CKM_SHA256, CKM_TLS12_KEY_AND_MAC_DERIVE

    mech = mech_tls12_key_mat(
        CKM_TLS12_KEY_AND_MAC_DERIVE,
        client_random=bytes(32),
        server_random=bytes(32),
        hash_mech=CKM_SHA256,
        mac_size_bits=256,
        key_size_bits=128,
        iv_size_bits=128,
    )
    iv_client_addr = mech.key_mat_out.pIVClient
    iv_client_buf = ctypes.cast(iv_client_addr, ctypes.POINTER(ctypes.c_ubyte * 16))
    iv_client_buf[0][3] = 0xAB
    assert mech.buffer_bytes("iv_client")[3] == 0xAB


def test_mech_gcm_message_inherit_tag_shares_buffer_with_source() -> None:
    """unwrap-side mech sees the same tag bytes as the wrap-side source."""
    from pkcs11_check.raw.pack import mech_gcm_message, mech_gcm_message_inherit_tag
    from pkcs11_check.raw.types_std import CKM_AES_GCM

    iv = bytes(range(12))
    wrap = mech_gcm_message(CKM_AES_GCM, iv, tag_bits=128)
    # Simulate provider writing the tag.
    ctypes.cast(wrap.params.pTag, ctypes.POINTER(ctypes.c_ubyte * 16))[0][0] = 0x7E

    unwrap = mech_gcm_message_inherit_tag(CKM_AES_GCM, iv, source=wrap)
    assert unwrap.buffer_bytes("tag") == wrap.buffer_bytes("tag")
    assert unwrap.buffer_bytes("tag")[0] == 0x7E


def test_mech_ccm_message_packs_caller_nonce_and_mac_buffer() -> None:
    from pkcs11_check.raw.pack import mech_ccm_message
    from pkcs11_check.raw.types_std import CK_CCM_MESSAGE_PARAMS, CKM_AES_CCM

    nonce = bytes(range(12))
    mech = mech_ccm_message(CKM_AES_CCM, nonce, data_len=32, mac_len=16)

    params = mech.params
    assert isinstance(params, CK_CCM_MESSAGE_PARAMS)
    assert params.ulDataLen == 32
    assert params.ulNonceLen == 12
    assert params.ulNonceFixedBits == 0
    assert params.ulMACLen == 16
    assert mech.buffer_bytes("mac") == b"\x00" * 16


def test_mech_ccm_message_mac_buffer_reflects_provider_writes() -> None:
    import ctypes

    from pkcs11_check.raw.pack import mech_ccm_message
    from pkcs11_check.raw.types_std import CKM_AES_CCM

    mech = mech_ccm_message(CKM_AES_CCM, bytes(range(12)), data_len=32, mac_len=16)
    mac = b"written-mac-1234"
    ctypes.memmove(mech.params.pMAC, mac, len(mac))
    assert mech.buffer_bytes("mac") == mac


def test_mech_ccm_message_rejects_negative_lengths() -> None:
    import pytest

    from pkcs11_check.raw.pack import mech_ccm_message
    from pkcs11_check.raw.types_std import CKM_AES_CCM

    with pytest.raises(ValueError):
        mech_ccm_message(CKM_AES_CCM, b"\x00" * 12, data_len=-1)
    with pytest.raises(ValueError):
        mech_ccm_message(CKM_AES_CCM, b"\x00" * 12, mac_len=-1)


@pytest.mark.parametrize(("nonce_size", "nonce_bits"), [(8, 64), (12, 96), (24, 192)])
def test_mech_chacha20_poly1305_message_packs_caller_nonce_and_tag_buffer(
    nonce_size: int, nonce_bits: int
) -> None:
    from pkcs11_check.raw.pack import mech_chacha20_poly1305_message
    from pkcs11_check.raw.types_std import (
        CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS,
        CKM_CHACHA20_POLY1305,
    )

    nonce = bytes(range(nonce_size))
    mech = mech_chacha20_poly1305_message(CKM_CHACHA20_POLY1305, nonce)

    params = mech.params
    assert isinstance(params, CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS)
    assert params.ulNonceLen == nonce_bits
    assert ctypes.string_at(params.pNonce, nonce_size) == nonce
    assert mech.buffer_bytes("tag") == b"\x00" * 16


def test_mech_chacha20_poly1305_message_tag_buffer_reflects_provider_writes() -> None:
    import ctypes

    from pkcs11_check.raw.pack import mech_chacha20_poly1305_message
    from pkcs11_check.raw.types_std import CKM_CHACHA20_POLY1305

    mech = mech_chacha20_poly1305_message(CKM_CHACHA20_POLY1305, bytes(range(12)))
    tag = b"written-tag-1234"
    ctypes.memmove(mech.params.pTag, tag, len(tag))
    assert mech.buffer_bytes("tag") == tag


def test_mech_chacha20_poly1305_message_rejects_negative_tag_len() -> None:
    import pytest

    from pkcs11_check.raw.pack import mech_chacha20_poly1305_message
    from pkcs11_check.raw.types_std import CKM_CHACHA20_POLY1305

    with pytest.raises(ValueError):
        mech_chacha20_poly1305_message(CKM_CHACHA20_POLY1305, b"\x00" * 12, tag_len=-1)


@pytest.mark.parametrize(("nonce_size", "nonce_bits"), [(8, 64), (12, 96), (24, 192)])
def test_chacha_classic_and_message_pack_nonce_bit_lengths(
    nonce_size: int, nonce_bits: int
) -> None:
    from pkcs11_check.raw.pack import (
        mech_chacha20_poly1305,
        mech_chacha20_poly1305_message,
    )
    from pkcs11_check.raw.types_std import CKM_CHACHA20_POLY1305

    nonce = bytes(range(nonce_size))
    classic = mech_chacha20_poly1305(CKM_CHACHA20_POLY1305, nonce)
    message = mech_chacha20_poly1305_message(CKM_CHACHA20_POLY1305, nonce)
    assert classic.params.ulNonceLen == message.params.ulNonceLen == nonce_bits
    assert ctypes.string_at(classic.params.pNonce, nonce_size) == nonce
    assert ctypes.string_at(message.params.pNonce, nonce_size) == nonce


@pytest.mark.parametrize(("nonce_size", "nonce_bits"), [(8, 64), (24, 192)])
def test_mech_salsa20_poly1305_message_packs_msg_struct(nonce_size: int, nonce_bits: int) -> None:
    from pkcs11_check.raw.pack import mech_salsa20_poly1305_message
    from pkcs11_check.raw.types_std import (
        CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS,
        CKM_SALSA20_POLY1305,
    )

    nonce = bytes(range(nonce_size))
    m = mech_salsa20_poly1305_message(CKM_SALSA20_POLY1305, nonce)

    assert m.ck.mechanism == CKM_SALSA20_POLY1305
    params = m.params
    assert isinstance(params, CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS)
    assert params.ulNonceLen == nonce_bits
    assert ctypes.string_at(params.pNonce, nonce_size) == nonce
    assert m.buffer_bytes("tag") == b"\x00" * 16


def test_mech_salsa20_poly1305_message_rejects_negative_tag_len() -> None:
    import pytest

    from pkcs11_check.raw.pack import mech_salsa20_poly1305_message
    from pkcs11_check.raw.types_std import CKM_SALSA20_POLY1305

    with pytest.raises(ValueError):
        mech_salsa20_poly1305_message(CKM_SALSA20_POLY1305, b"\x00" * 8, tag_len=-1)
