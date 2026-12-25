"""An IV of the client for AES-GCM and AES-CCM, or one of the token if it takes no other.

With ``CKG_NO_GENERATE`` the client gives the IV. A token may have a rule against that for
encryption, because an IV that is used twice under one key breaks these modes. It refuses the
parameters then, and works with ``CKG_GENERATE``. The first refusal decides this for all later
requests of the kind, so a token that takes the IV gets no additional calls.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.pack_mechanisms import (
    mech_ccm_message_generated_nonce,
    mech_gcm_message_generated_iv,
)
from pkcs11_check.raw.rv import ever_accepted, note_kind_accepted
from pkcs11_check.raw.types_std import (
    CKG,
    CKG_GENERATE,
    CKG_NO_GENERATE,
    CKM_AES_GCM,
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._generated_iv import AeadCase

_OTHER_PARAMETERS = (CKR_ARGUMENTS_BAD, CKR_MECHANISM_PARAM_INVALID)
_WORKED = (CKR_OK, CKR_BUFFER_TOO_SMALL)
_TAG_LEN = 16


def with_any_iv[T](
    function: str,
    mechanism: int,
    send: Callable[[CKG], T],
    code: Callable[[T], int],
    *,
    proves: bool = True,
) -> T:
    """The answer to ``send(generator)``, a valid request; ``code`` gives its CK_RV.

    ``function`` stands for what is encrypted: a message, or a key.

    If the token refuses the parameters with an IV of the client, it is asked again with
    ``CKG_GENERATE``. A token that took such an IV before gets no second question: then the
    refusal has another reason. ``proves=False`` is for a call that may succeed without a look
    at the IV, such as an Init.
    """
    takes_it = ("takes the IV of the client", function, int(mechanism))
    makes_it = ("makes the IV itself", function, int(mechanism))
    if makes_it in ever_accepted:
        return send(CKG_GENERATE)
    answer = send(CKG_NO_GENERATE)
    if code(answer) in _WORKED and proves:
        note_kind_accepted(takes_it)
    if code(answer) not in _OTHER_PARAMETERS or takes_it in ever_accepted:
        return answer
    other = send(CKG_GENERATE)
    if code(other) in _OTHER_PARAMETERS:
        return answer
    if code(other) in _WORKED:  # audit-ok: a valid request, which has to work
        note_kind_accepted(makes_it)
        note(
            f"{function} ({ckm_name(int(mechanism))}) refuses an IV of the client, so the tests "
            "let the token make the IV with CKG_GENERATE",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 v3.2 section 6.13, CK_GENERATOR_FUNCTION",
        )
    return other


def message_params(
    case: AeadCase,
    iv: bytes,
    *,
    data_len: int,
    tag: bytes = b"",
    generator: CKG = CKG_NO_GENERATE,
) -> PackedMechanism:
    """The message parameters with ``iv`` and ``tag`` in the buffers that the module may write."""
    if case.mechanism == CKM_AES_GCM:
        packed = mech_gcm_message_generated_iv(
            case.mechanism,
            iv_len=len(iv),
            iv_fixed_bits=0,
            iv_generator=generator,
            tag_bits=_TAG_LEN * 8,
        )
    else:
        packed = mech_ccm_message_generated_nonce(
            case.mechanism,
            data_len=data_len,
            nonce_len=len(iv),
            nonce_fixed_bits=0,
            nonce_generator=generator,
            mac_len=_TAG_LEN,
        )
    for name, data in ((case.iv_buffer, iv), (case.tag_buffer, tag)):
        storage, size = packed.buffer_storage(name)
        ctypes.memmove(storage, data, min(size, len(data)))
    return packed
