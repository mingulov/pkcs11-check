"""Cross HMAC digest width, RFC 4231 inputs, truncation and operation direction."""

import hashlib
import hmac
from dataclasses import dataclass
from functools import partial

import pytest
from cryptography.exceptions import InvalidSignature

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_simple, mech_ulong
from pkcs11_check.raw.recipes import import_secret_key
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)
from pkcs11_check.testcases.characterization_disposable.probe_sign import sign_and_check
from pkcs11_check.testcases.characterization_disposable.probe_verify import verify_positive

# A width is always the full hash output in bytes, independent of the requested tag.
_WIDTHS = {
    "md5": 16,
    "ripemd160": 20,
    "sha_1": 20,
    "sha224": 28,
    "sha256": 32,
    "sha384": 48,
    "sha512": 64,
    "sha512_224": 28,
    "sha512_256": 32,
    "sha3_224": 28,
    "sha3_256": 32,
    "sha3_384": 48,
    "sha3_512": 64,
    "blake2b_160": 20,
    "blake2b_256": 32,
    "blake2b_384": 48,
    "blake2b_512": 64,
}
_CASE6 = ("sha224", "sha256", "sha384", "sha512")
_MESSAGE = b"Hi There"
_LONG_MESSAGE = b"Test Using Larger Than Block-Size Key - Hash Key First"


@dataclass(frozen=True)
class _Mac:
    digest: str
    form: str
    sign: bool

    @property
    def mechanism(self) -> ck.CKM:
        suffix = "_GENERAL" if self.form == "general" else ""
        mechanism: ck.CKM = getattr(ck, f"CKM_{self.digest.upper()}_HMAC{suffix}")
        return mechanism


_CASES = {
    f"{digest}-{form}-{direction}": _Mac(digest, form, direction == "sign")
    for digest in _WIDTHS
    for form in ("width", "general", "case6")
    if form != "case6" or digest in _CASE6
    for direction in ("sign", "verify")
}


def _reference(digest: str, key: bytes, message: bytes) -> bytes:
    if digest.startswith("blake2b_"):
        width = _WIDTHS[digest]
        # HMAC using BLAKE2b with this digest size, distinct from keyed BLAKE2b.
        return hmac.new(key, message, partial(hashlib.blake2b, digest_size=width)).digest()
    return hmac.digest(key, message, "sha1" if digest == "sha_1" else digest)


@pytest.mark.parametrize("plan", tuple(_CASES))
def test_hmac_shapes(
    disposable_objects: OwnedObjects, record_property: RecordProperty, plan: str
) -> None:
    """Signatures are checked externally. Verification uses a host-generated tag."""
    s = disposable_objects.session
    case = _CASES[plan]
    mechanism = case.mechanism
    width = _WIDTHS[case.digest]
    general = case.form == "general"
    length = width // 2 if general else width
    if case.form == "case6":
        key = bytes([0xAA]) * 131
        message = _LONG_MESSAGE
        oracle = f"rfc4231-case6-{case.digest}"
    else:
        key = bytes([0x0B]) * width
        message = _MESSAGE
        oracle = f"host-hmac-digest-width-{case.digest}"
    obs = CryptoObservation(
        "C_Sign" if case.sign else "C_Verify",
        mechanism,
        {
            "check_method": "independent_implementation",
            "key_bits": len(key) * 8,
            "key_usage": "sign" if case.sign else "verify",
            "key_type": "CKK_GENERIC_SECRET",
            "message_length": len(message),
            "tag_bits": length * 8,
            "hash": case.digest,
            "input_form": "rfc4231-case6" if case.form == "case6" else "digest-width",
            "output_buffer": "single_known_capacity" if case.sign else "host_tag",
        },
        oracle,
        record_property,
        import_key_encoding="generic-secret",
    )
    obs.no_operation_if_unadvertised(s)
    try:
        full = _reference(case.digest, key, message)
    except ValueError:
        # Some host builds omit legacy digest implementations.
        obs.not_attempted("host_oracle_unavailable")
    assert len(full) == width
    expected = full[:length]

    def create() -> int:
        return import_secret_key(
            s.raw,
            s.sh,
            ck.CKK_GENERIC_SECRET,
            key,
            {
                ck.CKA_TOKEN: False,
                ck.CKA_PRIVATE: False,
                ck.CKA_SENSITIVE: True,
                ck.CKA_EXTRACTABLE: False,
                ck.CKA_SIGN if case.sign else ck.CKA_VERIFY: True,
            },
        )

    def check(actual: bytes) -> None:
        if not hmac.compare_digest(actual, expected):
            raise InvalidSignature

    packed = mech_ulong(mechanism, length) if general else mech_simple(mechanism)
    if case.sign:
        sign_and_check(disposable_objects, obs, create, packed, message, length, check)
    else:
        verify_positive(disposable_objects, obs, create, packed, message, expected)
