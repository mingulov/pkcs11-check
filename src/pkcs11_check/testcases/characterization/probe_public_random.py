"""Observe a bounded RNG call's CKR; do not record output or infer quality."""

import pytest

from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.recipes import _token_advertises_rng, generate_random
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_OK, CKR_RANDOM_NO_RNG
from pkcs11_check.testcases.characterization._measure import (
    EXPLICIT_REFUSALS,
    PublicFields,
    RecordProperty,
    emit,
)

_REQUESTED_BYTES = 16


def test_advertised_random_return(
    p11_public_raw_session: RawSession, record_property: RecordProperty
) -> None:
    """A single 16-byte request only on a token that reports CKF_RNG."""
    s = p11_public_raw_session
    if not _token_advertises_rng(s.raw, s.slot_id):
        pytest.skip("Token did not report CKF_RNG; random generation not attempted")
    operation = "C_GenerateRandom"
    parameters: PublicFields = {"requested_bytes": _REQUESTED_BYTES}
    context: PublicFields = {
        "profile": "common",
        "fixture": "public_serial_session",
        "call_shape": "single",
        "returned_stage": operation,
        "advertised": True,
    }
    try:
        # A CKR_OK return is neither evidence of entropy nor an output oracle.
        # The returned bytes are deliberately never emitted or used as input.
        generate_random(s.raw, s.sh, _REQUESTED_BYTES)
    except CkrAssertionError as exc:
        rv = int(exc.rv)
        if rv != CKR_RANDOM_NO_RNG and rv not in EXPLICIT_REFUSALS:
            raise
        emit(
            record_property,
            operation=operation,
            mechanism=None,
            parameters=parameters,
            context=context,
            ckr=rv,
            behavior="refused",
            oracle_id=None,
        )
        return

    emit(
        record_property,
        operation=operation,
        mechanism=None,
        parameters=parameters,
        context=context,
        ckr=int(CKR_OK),
        behavior="returned",
        oracle_id=None,
    )
