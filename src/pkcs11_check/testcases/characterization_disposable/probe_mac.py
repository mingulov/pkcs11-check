"""Fixed public HMAC vectors and an exact same-session tag-length sequence."""

import hmac

import pytest

from pkcs11_check.raw.pack import mech_simple, mech_ulong
from pkcs11_check.raw.recipes import import_secret_key, sign_single
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKK_GENERIC_SECRET,
    CKM_SHA224_HMAC,
    CKM_SHA256_HMAC,
    CKM_SHA256_HMAC_GENERAL,
    CKM_SHA384_HMAC,
    CKM_SHA384_HMAC_GENERAL,
    CKM_SHA512_HMAC,
    CKM_SHA512_HMAC_GENERAL,
)
from pkcs11_check.testcases.characterization._measure import PublicFields, RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)

# Public RFC 4231 test case 1 input; no live credential or generated key.
_KEY = bytes([0x0B] * 20)
_MESSAGE = b"Hi There"

_MAC_CASES = {
    "sha224-full": (CKM_SHA224_HMAC, "sha224", False, (28,)),
    "sha256-full": (CKM_SHA256_HMAC, "sha256", False, (32,)),
    "sha384-full": (CKM_SHA384_HMAC, "sha384", False, (48,)),
    "sha512-full": (CKM_SHA512_HMAC, "sha512", False, (64,)),
    "sha256-general-16": (CKM_SHA256_HMAC_GENERAL, "sha256", True, (16,)),
    "sha384-general-24": (CKM_SHA384_HMAC_GENERAL, "sha384", True, (24,)),
    "sha512-general-32": (CKM_SHA512_HMAC_GENERAL, "sha512", True, (32,)),
    "sha384-general-48-24-48": (CKM_SHA384_HMAC_GENERAL, "sha384", True, (48, 24, 48)),
}


@pytest.mark.parametrize("plan", tuple(_MAC_CASES))
def test_public_mac_known_answer(
    disposable_objects: OwnedObjects, record_property: RecordProperty, plan: str
) -> None:
    """Compare exact returned bytes independently, including each step of the sequence."""
    s = disposable_objects.session
    mech, hash_name, general, tag_lengths = _MAC_CASES[plan]
    obs = CryptoObservation(
        operation="C_Sign",
        mechanism=mech,
        parameters={
            "check_method": "independent_implementation",
            "key_bits": len(_KEY) * 8,
            "key_usage": "sign",
            "message_length": len(_MESSAGE),
            "tag_lengths": list(tag_lengths),
            "output_buffer": "single_known_capacity",
        },
        oracle_id=f"rfc4231-case1-{hash_name}",
        record_property=record_property,
        import_key_encoding="generic-secret",
        call_shape="sequence" if len(tag_lengths) > 1 else "single",
    )
    obs.no_operation_if_unadvertised(s)
    obj = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            s.raw,
            s.sh,
            CKK_GENERIC_SECRET,
            _KEY,
            {
                CKA_TOKEN: False,
                CKA_PRIVATE: False,
                CKA_SENSITIVE: True,
                CKA_EXTRACTABLE: False,
                CKA_SIGN: True,
            },
        ),
    )

    expected = hmac.digest(_KEY, _MESSAGE, hash_name)
    mask = 0
    facts: PublicFields = {"completed_steps": 0, "mac_match_mask": 0}
    for index, length in enumerate(tag_lengths):
        try:
            actual = sign_single(
                s.raw,
                s.sh,
                obj,
                mech,
                _MESSAGE,
                mech_param=mech_ulong(mech, length) if general else mech_simple(mech),
                output_size_hint=length,
            )
        except CkrAssertionError as exc:
            if not obs.refusal_after_steps(
                int(exc.rv),
                exc.operation or "C_SignInit",
                facts=facts,
                wrong_before=mask != (1 << index) - 1,
            ):
                raise
            return
        if actual == expected[:length]:
            mask |= 1 << index
        facts["completed_steps"] = index + 1
        facts["mac_match_mask"] = mask
    obs.complete(
        comparison="match" if mask == (1 << len(tag_lengths)) - 1 else "mismatch", facts=facts
    )
