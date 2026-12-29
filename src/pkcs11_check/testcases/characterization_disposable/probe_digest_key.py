"""C_DigestKey KATs on one public session-only test object, never a borrowed key."""

from collections.abc import Callable
from ctypes import byref
from typing import Literal

import pytest

from pkcs11_check.core.characterization.admission import REASON_ENTRY_POINT, record_admission
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import import_secret_key, to_ubyte_buf
from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CK_ULONG,
    CKA_EXTRACTABLE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKK_GENERIC_SECRET,
    CKM_SHA256,
    CKR_KEY_INDIGESTIBLE,
    CKR_OK,
)
from pkcs11_check.testcases.characterization._digest import (
    _require_digest_mechanism,
)
from pkcs11_check.testcases.characterization._inventory import is_listed
from pkcs11_check.testcases.characterization._measure import RecordProperty
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)

_KEY = bytes(range(16))  # Deliberately public deterministic test octets.
_PREFIX = b"public-prefix:"
_SUFFIX = b":public-suffix"
# Independent host SHA-256 of the exact byte transcripts. Fixed vectors allow
# the token's implementation to differ from the host library doing verification.
_KEY_ANSWER = bytes.fromhex("be45cb2605bf36bebde684841a28f0fd43c69850a3dce5fedba69928ee3a8991")
_INTERLEAVED_ANSWER = bytes.fromhex(
    "b0207d88e18ef3b6b5142ad86b78ad0f898213a5427be126a1825e0015e339f1"
)


@pytest.mark.parametrize("form", ("key-only", "prefix-key-suffix"))
def test_sha256_digest_session_key_public_known_answer(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    form: Literal["key-only", "prefix-key-suffix"],
) -> None:
    """Distinguish digesting a session key itself from inserting it in a transcript."""
    session = disposable_objects.session
    interleaved = form == "prefix-key-suffix"
    chunks = [len(_PREFIX), len(_SUFFIX)] if interleaved else []
    expected = _INTERLEAVED_ANSWER if interleaved else _KEY_ANSWER
    obs = CryptoObservation(
        operation="C_DigestKey",
        mechanism=CKM_SHA256,
        parameters={
            "check_method": "independent_implementation",
            "key_bits": len(_KEY) * 8,
            "message_length": len(_KEY) + sum(chunks),
            "chunk_lengths": chunks,  # Explicit C_DigestUpdate calls, not the key bytes.
            "key_usage": "digest-key",
            "key_encoding": "generic-secret",
            "input_form": form,
            "output_buffer": "single_known_capacity",
        },
        oracle_id=f"host-sha256-public-session-digest-key-{form}",
        record_property=record_property,
        import_key_encoding="generic-secret",
        call_shape="sequence",
    )
    _require_digest_mechanism(
        session, CKM_SHA256, record_property=record_property, operation="C_DigestKey"
    )
    if "C_DigestKey" not in session.raw.available_function_names():
        # The entry-point fact is only recorded beside a freshly proven, stable inventory
        # that lists the mechanism; refusals raise, an unproven list records nothing.
        if is_listed(session, CKM_SHA256, record_property):
            record_admission(
                record_property,
                operation="C_DigestKey",
                mechanism=str(CKM_SHA256),
                reason=REASON_ENTRY_POINT,
            )
        pytest.skip("C_DigestKey is unavailable; session-key digest not attempted")
    key = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            session.raw,
            session.sh,
            CKK_GENERIC_SECRET,
            _KEY,
            {
                CKA_TOKEN: False,
                CKA_PRIVATE: False,
                CKA_SENSITIVE: False,
                CKA_EXTRACTABLE: False,
            },
        ),
    )

    raw, sh = session.raw, session.sh
    mechanism = mech_simple(CKM_SHA256)
    output = (CK_BYTE * len(expected))()
    length = CK_ULONG(len(output))
    steps: list[tuple[str, Callable[[], int]]] = [
        ("C_DigestInit", lambda: raw.C_DigestInit(sh, mechanism.byref()))
    ]
    if interleaved:
        steps.append(
            ("C_DigestUpdate", lambda: raw.C_DigestUpdate(sh, to_ubyte_buf(_PREFIX), len(_PREFIX)))
        )
    steps.append(("C_DigestKey", lambda: raw.C_DigestKey(sh, key)))
    if interleaved:
        steps.append(
            ("C_DigestUpdate", lambda: raw.C_DigestUpdate(sh, to_ubyte_buf(_SUFFIX), len(_SUFFIX)))
        )
    steps.append(("C_DigestFinal", lambda: raw.C_DigestFinal(sh, output, byref(length))))
    for stage, call in steps:
        rv = call()
        if rv != CKR_OK:
            extra = (int(CKR_KEY_INDIGESTIBLE),) if stage == "C_DigestKey" else ()
            if not obs.refusal_if_measured(int(rv), stage, extra_rejections=extra):
                expect_rv(rv, CKR_OK, operation=stage)
            return
    matches = length.value == len(expected) and bytes(output) == expected
    obs.complete(comparison="match" if matches else "mismatch", stage="C_DigestFinal")
