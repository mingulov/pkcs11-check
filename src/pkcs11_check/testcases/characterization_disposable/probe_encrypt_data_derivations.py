"""Standard block-cipher encrypt-data derivation viewed through an opaque AES key."""

from typing import Any, Literal, NamedTuple

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia, TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import _mech_struct, _pack_bytes, mech_string_data
from pkcs11_check.raw.recipes import import_secret_key
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable._session_guard import (
    ENCRYPT_DATA_CBC_ABIS,
)
from pkcs11_check.testcases.characterization_disposable.probe_derivation_workflows import (
    _derive_aes,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import _OWNED


class _Family(NamedTuple):
    ecb: ck.CKM
    cbc: ck.CKM
    key_type: ck.CKK
    algorithm: type[algorithms.AES | Camellia | TripleDES] | None
    key: bytes


_FAMILIES = {
    "aes": _Family(
        ck.CKM_AES_ECB_ENCRYPT_DATA,
        ck.CKM_AES_CBC_ENCRYPT_DATA,
        ck.CKK_AES,
        algorithms.AES,
        bytes(range(16)),
    ),
    "aria": _Family(
        ck.CKM_ARIA_ECB_ENCRYPT_DATA,
        ck.CKM_ARIA_CBC_ENCRYPT_DATA,
        ck.CKK_ARIA,
        None,
        bytes(range(16)),
    ),
    "camellia": _Family(
        ck.CKM_CAMELLIA_ECB_ENCRYPT_DATA,
        ck.CKM_CAMELLIA_CBC_ENCRYPT_DATA,
        ck.CKK_CAMELLIA,
        Camellia,
        bytes(range(16)),
    ),
    # A three-component DES key with identical components has the one-key
    # DES effect; the PKCS #11 fixture itself is the native 8-byte CKK_DES.
    "des": _Family(
        ck.CKM_DES_ECB_ENCRYPT_DATA,
        ck.CKM_DES_CBC_ENCRYPT_DATA,
        ck.CKK_DES,
        TripleDES,
        bytes.fromhex("133457799bbcdff1"),
    ),
    "des3": _Family(
        ck.CKM_DES3_ECB_ENCRYPT_DATA,
        ck.CKM_DES3_CBC_ENCRYPT_DATA,
        ck.CKK_DES3,
        TripleDES,
        bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123"),
    ),
}
_PUBLIC = bytes(range(32, 48))
# Published 128-bit ECB positive case. For one CBC block the standard input
# to the primitive is plaintext XOR IV, so choose the left operand such
# that this block remains the exact RFC 5794 Appendix A.1 ECB input.
_ARIA_RFC_PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")
_ARIA_RFC_RESULT = bytes.fromhex("d718fbd6ab644c739da95f3be6451778")


@pytest.mark.parametrize("family", tuple(_FAMILIES))
@pytest.mark.parametrize("mode", ("ecb", "cbc"))
def test_encrypt_data_derivation_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty, family: str, mode: str
) -> None:
    recipe = _FAMILIES[family]
    cbc = mode == "cbc"
    mechanism = recipe.cbc if cbc else recipe.ecb
    oracle_key = recipe.key * 3 if family == "des" else recipe.key
    algorithm = recipe.algorithm(oracle_key) if recipe.algorithm is not None else None
    block_size = algorithm.block_size // 8 if algorithm is not None else 16
    iv = bytes(range(80, 80 + block_size)) if cbc else b""
    public = _PUBLIC
    check_method: Literal["known_answer", "independent_implementation"] = (
        "independent_implementation"
    )
    if algorithm is None:
        public = (
            bytes(a ^ b for a, b in zip(_ARIA_RFC_PLAINTEXT, iv, strict=True))
            if cbc
            else _ARIA_RFC_PLAINTEXT
        )
        check_method = "known_answer"
    obs = CryptoObservation(
        operation="C_DeriveKey",
        mechanism=mechanism,
        parameters={
            "key_bits": 8 * len(recipe.key),
            "key_type": str(recipe.key_type),
            "key_usage": "derive",
            "key_encoding": f"{family}-secret",
            "input_length": len(public),
            "iv_length": len(iv),
            "target_key_bits": 8 * len(public),
            "mode": mode,
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id=(
            f"rfc5794-a.1-{mode}-aria-aes128-effect"
            if algorithm is None
            else f"host-{family}-{mode}-encrypt-data-aes128-effect"
        ),
        record_property=record_property,
        call_shape="sequence",
    )
    s = disposable_objects.session
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(
        s,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        "C_DeriveKey",
        check_flag=True,
    )
    if algorithm is None:
        reference = _ARIA_RFC_RESULT
    else:
        try:
            # A small public test fixture only, not a cipher implementation.
            enc = Cipher(algorithm, modes.CBC(iv) if cbc else modes.ECB()).encryptor()  # nosec B305
            reference = enc.update(public) + enc.finalize()
        except UnsupportedAlgorithm:
            obs.not_attempted("host_oracle_unavailable")
            return
    if cbc:
        params = ENCRYPT_DATA_CBC_ABIS[mechanism]()
        params.iv[:] = iv
        backing: list[Any] = []
        params.pData, params.length = _pack_bytes(public, backing)
        packed = _mech_struct(mechanism, params, "profile-cbc-encrypt-data", backing)
    else:
        packed = mech_string_data(mechanism, public)
    base = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            s.raw, s.sh, recipe.key_type, recipe.key, {**_OWNED, ck.CKA_DERIVE: True}
        ),
    )
    _derive_aes(disposable_objects, obs, base, reference, packed, check_method=check_method)
