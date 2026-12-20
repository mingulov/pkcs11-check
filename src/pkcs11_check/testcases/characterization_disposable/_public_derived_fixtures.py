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
