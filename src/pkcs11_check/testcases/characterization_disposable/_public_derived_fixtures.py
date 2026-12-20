"""Public positive fixture used only by the scoped output workflows."""

from pkcs11_check.raw import types_std as ck

# RFC 5869 extract-and-expand; the 32-byte public data input follows the
# PKCS #11 v3.2 §6.62.3 hash-width rule, not RFC 5869 Appendix A.1's IKM length.
HKDF_PUBLIC_INPUT = bytes(range(32))
HKDF_PUBLIC_SALT = bytes(range(13))
HKDF_PUBLIC_INFO = bytes(range(0xF0, 0xFA))
HKDF_PUBLIC_ANSWER = bytes.fromhex(
    "194109eabd17e0cb6c156d2bcbb8e54f9aa71ab5cdcf4a730b827c03ee4090f4f15a82b81a3b5856e57c"
)
HKDF_PUBLIC_OUTPUT = {
    ck.CKA_CLASS: ck.CKO_DATA,
    ck.CKA_TOKEN: False,
    ck.CKA_PRIVATE: False,
    ck.CKA_VALUE_LEN: len(HKDF_PUBLIC_ANSWER),
}

# RFC 8032 §7.1 TEST 1, and RFC 8410 §3 id-Ed25519.
# These fixtures are published test constants, never module-supplied secrets.
ED25519_FIXTURE_OID = bytes.fromhex("06032b6570")
ED25519_FIXTURE_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
ED25519_PUBLIC_ANSWER = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)
# CKM_PUB_KEY_FROM_PRIV_KEY defaults CKA_DESTROYABLE to false (v3.2 §6.43.8).
ED25519_DERIVED_PUBLIC_OUTPUT: dict[ck.CKA, int | bool] = {
    ck.CKA_TOKEN: False,
    ck.CKA_PRIVATE: False,
    ck.CKA_DESTROYABLE: True,
}
