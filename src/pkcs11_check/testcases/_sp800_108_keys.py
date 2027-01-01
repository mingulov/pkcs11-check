"""Several keys from one SP 800-108 derivation: the parameters, and the right values.

PKCS#11 v3.2, section 6.42.6: the first key comes from the template of C_DeriveKey and the others
from ``pAdditionalDerivedKeys``, in this order. "All keys must be created from disjoint segments",
where a segment is the output of one round of the PRF, here HMAC with SHA-256.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
from collections.abc import Callable, Iterator, Mapping, Sequence
from itertools import count, islice
from typing import Any

from pkcs11_check.raw.pack import PackedMechanism, template
from pkcs11_check.raw.recipes import pack_attrs
from pkcs11_check.raw.types_std import (
    CK_DERIVED_KEY,
    CK_OBJECT_HANDLE,
    CK_UNAVAILABLE_INFORMATION,
    CK_VOID_PTR,
)
from pkcs11_check.testcases.test_sp800_108_kdf import (
    _BASE_KEY_BYTES,
    _CONTEXT,
    _LABEL,
    _build_counter_kdf_mech,
    _build_double_pipeline_kdf_mech,
    _build_feedback_kdf_mech,
)

BASE_KEY = _BASE_KEY_BYTES
COUNTER, FEEDBACK, PIPELINE = (
    f"SP800_108_{each}_KDF" for each in ("COUNTER", "FEEDBACK", "DOUBLE_PIPELINE")
)
_BUILDERS: dict[str, Callable[[], PackedMechanism]] = {
    COUNTER: _build_counter_kdf_mech,
    FEEDBACK: _build_feedback_kdf_mech,
    PIPELINE: _build_double_pipeline_kdf_mech,
}
KDFS = tuple(_BUILDERS)
SEGMENT = hashlib.sha256().digest_size
#: What each ``phKey`` holds before the call. No object has this number.
NOT_SET = int(CK_UNAVAILABLE_INFORMATION)


def parameters(
    name: str, more: Sequence[Mapping[Any, Any]], *, dkm_length: bool
) -> tuple[PackedMechanism, list[CK_OBJECT_HANDLE]]:
    """The mechanism with a template for each additional key, and what their ``phKey`` name.

    Without ``dkm_length`` the input of the PRF does not depend on the lengths of the keys.
    """
    mechanism = _BUILDERS[name]()
    if not dkm_length:
        mechanism.params.ulNumberOfDataParams -= 1  # it is the last one
    handles = [CK_OBJECT_HANDLE(NOT_SET) for _ in more]
    if more:
        keys = (CK_DERIVED_KEY * len(more))()
        for key, attributes, handle in zip(keys, more, handles, strict=True):
            packed = template(*pack_attrs(attributes))
            key.pTemplate = ctypes.cast(packed.ptr, CK_VOID_PTR)
            key.ulAttributeCount = packed.count
            key.phKey = ctypes.cast(ctypes.pointer(handle), CK_VOID_PTR)
            mechanism._keepalive.extend((packed, handle))
        mechanism._keepalive.append(keys)
        mechanism.params.ulAdditionalDerivedKeys = len(more)
        mechanism.params.pAdditionalDerivedKeys = ctypes.cast(keys, CK_VOID_PTR)
    return mechanism, handles


def _prf(data: bytes) -> bytes:
    return hmac.new(BASE_KEY, data, hashlib.sha256).digest()


def segments(name: str, fixed: bytes) -> Iterator[bytes]:
    """NIST SP 800-108, sections 4.1 to 4.3, with the data in the order of the builders."""
    feedback, pipeline = b"", fixed
    for number in count(1):
        if name == COUNTER:
            yield _prf(number.to_bytes(4, "big") + fixed)
        elif name == FEEDBACK:
            feedback = _prf(feedback + fixed)
            yield feedback
        else:
            pipeline = _prf(pipeline)
            yield _prf(pipeline + fixed)


def right_values(name: str, lengths: Sequence[int], *, dkm_length: bool) -> list[bytes]:
    """The value of each key: it begins with a new segment and takes as many as it needs."""
    fixed = _LABEL + b"\0" + _CONTEXT
    if dkm_length:
        fixed += (8 * sum(lengths)).to_bytes(4, "big")
    stream = segments(name, fixed)
    return [b"".join(islice(stream, -(-each // SEGMENT)))[:each] for each in lengths]
