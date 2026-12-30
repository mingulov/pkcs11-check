"""Padding oracle detection - Bleichenbacher/Vaudenay style.

Tests whether the module exposes a demonstrated padding-validity distinction
through error codes or timing. Different errors for two merely malformed
inputs are reported as posture evidence, not treated as an oracle by themselves.

Based on Bardou et al. "Efficient Padding Oracle Attacks on Cryptographic
Hardware" (CRYPTO 2012) and Manger (CRYPTO 2001).
"""

from __future__ import annotations

import ctypes
import itertools
import secrets
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable
from statistics import median
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import (
    Classification,
    classify,
    fail_as,
    raise_for_record,
    record_as,
    xfail_as,
)
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.crash_codes import ctypes_access_violation_code
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw import key_login
from pkcs11_check.raw.pack import mech_bytes, mech_simple
from pkcs11_check.raw.recipes import (
    OutputLengthOverrunError,
    _alloc_module_output,
    _cancel_operation,
    _init_or_recover,
    decrypt_single,
    destroy_quietly,
    encrypt_single,
    input_random_bytes,
    read_attributes,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKA_TOKEN,
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKM_AES_CBC_PAD,
    CKM_RSA_PKCS,
    CKM_RSA_PKCS_OAEP,
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
)
from pkcs11_check.testcases._attribute_values import delivery_unproved
from pkcs11_check.testcases._genuine_data import calls_data_invalid, fail_if_code_calls_invalid
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._oaep import oaep_for
from pkcs11_check.testcases._rsa_range import lower_below_every_modulus
from pkcs11_check.testcases._rsa_rejection import (
    V15Assessment,
    V15Attempt,
    V15SampleObservation,
    V15ValidControl,
    assess_v15_samples,
    assessment_evidence,
    attempt_evidence,
    control_evidence,
    observe_v15_sample,
    sample_evidence,
)
from pkcs11_check.testcases._usable_sizes import rsa_len
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    gen_aes_key_or_xfail,
    gen_rsa_keypair_or_xfail,
    is_refusal_without_a_reason,
    reject_or_classify,
    require_operational_aes_keygen,
    skip_if_start_not_offered,
    skip_if_start_refused,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)
from pkcs11_check.testcases.security import _leak_statistics
from pkcs11_check.testcases.security._leak_statistics import TwoLooks

pytestmark = [pytest.mark.security, pytest.mark.key_is_a_means]

#: For the two structured RSA tests, which make up to 1,100 calls.
_ORACLE_LIMIT = stretched(600)
_SECONDS_TO_ASK = stretched(480.0)  # the rest is for the fixtures and for the last call


@pytest.fixture
def ask_until(request: pytest.FixtureRequest) -> float:
    """When a structured RSA test has to stop asking questions.

    The runner ends the process of a test that it runs alone 60 s after the ``--timeout`` of the
    run, whatever limit the test has itself. For the tests of a file together it waits for at
    least 900 s or 30 times the ``--timeout``; two of them can ask this long.
    """
    seconds = _SECONDS_TO_ASK
    limit = float(request.config.getoption("timeout", None) or 0)
    if limit:
        alone = len(request.session.items) == 1
        seconds = min(seconds, limit if alone else 0.4 * max(30 * limit, stretched(900)))
    return _leak_statistics.now() + seconds


def _abort_decrypt_operation(raw: Any, session: int) -> None:
    """Abort an expected decrypt error; clean teardown errors are best-effort."""
    try:
        out_buf = (ctypes.c_ubyte * 4096)()
        out_len = CK_ULONG(4096)
        raw.C_DecryptFinal(session, out_buf, ctypes.byref(out_len))
    except OSError as exc:
        if ctypes_access_violation_code(exc) is not None:
            raise
    except (AttributeError, ctypes.ArgumentError):
        pass


def _timed_decrypt(
    raw: Any,
    session: int,
    key: int,
    mechanism: int,
    ciphertext: bytes,
    *,
    mech_param: Any | None = None,
) -> tuple[float, int]:
    """Time ONE module decrypt. Returns ``(seconds, rv)``; rv is the raw CK_RV.

    Only ``C_Decrypt`` is inside the timer: ``C_DecryptInit`` runs before it and any
    teardown after it. That scoping is what makes valid-vs-invalid timings comparable.

    Timing the single-shot ``decrypt_single`` recipe instead measures the harness on
    the failure path: a rejected decrypt leaves the operation ACTIVE, the recipe's
    best-effort ``C_SessionCancel`` is a no-op on a pre-v3.0 module that does not
    export it, and every following ``C_DecryptInit`` then returns
    CKR_OPERATION_ACTIVE and pays a session-recovery round trip. Measured against
    SoftHSM2 2.5.0 that recovery is ~130us versus ~8us for the decrypt itself -- a
    12x "timing oracle" that is entirely harness teardown (the module's real
    valid/invalid ratio there is 1.5x).

    A single pre-allocated output buffer is used rather than the two-call NULL-size
    probe so both legs issue exactly one ``C_Decrypt``.
    """
    mech = mech_param if mech_param is not None else mech_simple(mechanism)
    in_buf = (ctypes.c_ubyte * len(ciphertext)).from_buffer_copy(ciphertext)
    out_size = max(len(ciphertext), 16) + 64
    out_buf = (ctypes.c_ubyte * out_size)()
    out_len = CK_ULONG(out_size)

    rv_init = raw.C_DecryptInit(session, mech.byref(), key)
    if rv_init != CKR_OK:
        return (0.0, int(rv_init))
    key_login.log_in(raw, session, key)

    start = time.perf_counter()
    rv = raw.C_Decrypt(session, in_buf, len(ciphertext), out_buf, ctypes.byref(out_len))
    elapsed = time.perf_counter() - start

    if rv != CKR_OK:
        _abort_decrypt_operation(raw, session)
    if key_login.wanted(raw, session, key, int(rv)):
        return _timed_decrypt(raw, session, key, mechanism, ciphertext, mech_param=mech_param)
    return (elapsed, int(rv))


# Absolute gap of the medians a timing difference must clear before it is reported, on top of the
# ratio threshold. These probes explicitly detect only GROSS oracles (see the test
# docstrings: think 100ms vs 5ms, not Lucky13's sub-microsecond signal). Once the
# measurement window covers the module call alone, the medians land in the microseconds,
# where a bare ratio test turns ordinary scheduler jitter into a 3x-plus "oracle": real
# SoftHSM2 2.7.0 samples of 2us vs 10us give 5.7x. Requiring a millisecond of absolute
# separation keeps every gross oracle in range (a 95ms gap clears it trivially) while
# refusing to accuse a conformant module over microsecond noise that this environment --
# no CPU pinning, no jitter calibration -- cannot resolve anyway.
_MIN_TIMING_GAP_S = 0.001


def _timing_ratio(valid: list[float], invalid: list[float]) -> float | None:
    """Slower/faster ratio of the medians, or None when the comparison is not meaningful.

    Returns None for empty or non-positive samples, and for gaps below
    ``_MIN_TIMING_GAP_S`` -- a ratio computed on microsecond medians is noise, not signal.
    The median, because one pause of the machine, the network or the token would decide
    the mean.
    """
    if not valid or not invalid:
        return None
    usual = median(valid), median(invalid)
    if min(usual) <= 0 or abs(usual[1] - usual[0]) < _MIN_TIMING_GAP_S:
        return None
    return max(usual) / min(usual)


def _time_in_turns(
    valid: Callable[[], float], invalid: Callable[[], float], *, pairs: int = 50
) -> tuple[list[float], list[float]]:
    """The times of both kinds, measured in pairs with a random order inside each.

    So a machine that is slow for a while slows both kinds. The first pair starts with the
    valid one: what a module that refuses everything is told must not depend on chance.
    """
    times: tuple[list[float], list[float]] = ([], [])
    for number in range(pairs):
        first = secrets.randbelow(2) if number else 0
        for kind in (first, 1 - first):
            times[kind].append((valid, invalid)[kind]())
    return times


def _decrypt_result_or_error(
    raw: Any,
    session: int,
    key: int,
    mechanism: int,
    ciphertext: bytes,
    *,
    mech_param: Any | None = None,
    on_refusal: Callable[[CkrAssertionError], None] | None = None,
) -> tuple[bytes | None, str | None]:
    """The plaintext, or the name of the error. ``on_refusal`` sees the error first."""
    try:
        result = decrypt_single(
            raw,
            session,
            key,
            mechanism,
            ciphertext,
            mech_param=mech_param,
        )
    except CkrAssertionError as exc:
        _abort_decrypt_operation(raw, session)
        if on_refusal is not None:
            on_refusal(exc)
        return None, ckr_name(exc.rv)
    return result, None


def _fail_accepted_encoding(result: bytes, *, label: str, mechanism: str) -> NoReturn:
    fail_as(
        "accepted_invalid",
        kind="crypto",
        label=label,
        operation="C_Decrypt",
        mechanism=mechanism,
        actual="CKR_OK",
        summary=(
            f"{label}: module decrypted a deliberately invalid encoding ({len(result)} bytes)"
        ),
    )


def _names(rvs: Iterable[int]) -> dict[str, int]:
    """How often each code was there."""
    return {ckr_name(rv): count for rv, count in sorted(Counter(rvs).items())}


def _record_unsteady_codes(
    rvs: list[int], *, what: str, mechanism: str, unfinished: str | None
) -> Classification | None:
    """Several codes for bad blocks, and none of them is proved to belong to one kind of block.

    A caller cannot rely on such a code, so it stays visible. An error of the module itself,
    or an undefined code, is no answer to a bad block: then the returned record is a failure.
    It is an expected failure when the token was too slow to find out more (``unfinished``).
    """
    codes = _names(rvs)
    if len(codes) < 2:
        return None
    shown = ", ".join(f"{name}: {count}" for name, count in codes.items())
    for rv in sorted(set(rvs)):
        if rv != CKR_OK and is_refusal_without_a_reason(rv):
            return record_as(
                "self_contradiction",
                kind="metadata",
                label=what,
                operation="C_Decrypt",
                mechanism=mechanism,
                actual=rv,
                summary=f"{what}: {ckr_name(rv)} came for some of the blocks, which is no "
                f"refusal of a bad block ({shown})",
                detail={"codes": codes},
            )
    if unfinished is not None:
        return record_as(
            "honest_deviation",
            kind="crypto",
            label=what,
            operation="C_Decrypt",
            mechanism=mechanism,
            expected="the same code for every bad block",
            actual=shown,
            summary=f"{what}: answers differ, not examined further: {unfinished} in the time "
            f"there was ({shown}). Whether the code tells the kind of the block is open",
            detail={"codes": codes, "second_look": unfinished},
        )
    note(
        f"{what}: the code is not always the same, and it does not tell the kind of the block "
        f"({shown}).",
        ComplianceLevel.EXTENDED,
    )
    return None


def _read_rsa_public_numbers_or_xfail(
    rs: Any,
    pub: int,
    *,
    min_modulus_bytes: int = 11,
) -> tuple[int, int, int]:
    """Read usable RSA public numbers for structured-oracle construction.

    A provider that successfully generates an RSA keypair but returns malformed
    public attributes is an advertised-but-not-operational finding. Report that
    as xfail evidence instead of allowing unrelated Python arithmetic errors.
    """
    try:
        attrs = read_attributes(rs.raw, rs.sh, pub, [CKA_MODULUS, CKA_PUBLIC_EXPONENT])
    except CkrAssertionError as exc:
        reject_or_classify(
            exc,
            (),
            label="RSA public-number readback after advertised key generation",
            kind="crypto",
        )
        raise

    # This helper must return a concrete (n, e, k) triple -- there is no "missing"
    # sentinel it can propagate to callers -- so an absent attribute terminates the
    # test here via an explicit membership guard (recognized by the access-guard
    # analyzer) rather than attr_or_record()'s continue-with-sentinel contract.
    if CKA_MODULUS not in attrs:
        xfail_as(
            "not_operational",
            kind="crypto",
            label="RSA public-number readback",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary="unusable RSA public modulus/exponent: CKA_MODULUS attribute unavailable",
            detail={"attribute": {"name": "CKA_MODULUS", "id": int(CKA_MODULUS)}},
        )
    if CKA_PUBLIC_EXPONENT not in attrs:
        xfail_as(
            "not_operational",
            kind="crypto",
            label="RSA public-number readback",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            summary=(
                "unusable RSA public modulus/exponent: CKA_PUBLIC_EXPONENT attribute unavailable"
            ),
            detail={"attribute": {"name": "CKA_PUBLIC_EXPONENT", "id": int(CKA_PUBLIC_EXPONENT)}},
        )
    # An unproved delivery is unusable input for oracle construction,
    # exactly like an absent attribute: the oracle must never be built
    # from bytes the read did not establish.
    for _attr, _name in (
        (CKA_MODULUS, "CKA_MODULUS"),
        (CKA_PUBLIC_EXPONENT, "CKA_PUBLIC_EXPONENT"),
    ):
        if delivery_unproved(attrs, _attr):
            xfail_as(
                "not_operational",
                kind="crypto",
                label="RSA public-number readback",
                operation="C_GetAttributeValue",
                inherit_mechanism=False,
                summary=(
                    "unusable RSA public modulus/exponent: "
                    f"{_name} delivery unproved (value read but not established)"
                ),
                detail={
                    "attribute": {"name": _name, "id": int(_attr)},
                    "unproved_delivery": True,
                },
            )
    n_bytes = attrs[CKA_MODULUS]
    e_bytes = attrs[CKA_PUBLIC_EXPONENT]

    if not isinstance(n_bytes, bytes) or not isinstance(e_bytes, bytes):
        classify(
            "not_operational",
            kind="crypto",
            label="RSA public-number readback",
            operation="C_GenerateKeyPair",
            summary="unusable RSA public modulus/exponent: attributes are not bytes",
        )

    n = int.from_bytes(n_bytes, "big")
    e = int.from_bytes(e_bytes, "big")
    k = (n.bit_length() + 7) // 8
    if n < 3 or e < 3 or k < min_modulus_bytes:
        classify(
            "not_operational",
            kind="crypto",
            label="RSA public-number readback",
            operation="C_GenerateKeyPair",
            summary="unusable RSA public modulus/exponent: generated key attributes "
            f"cannot support structured padding-oracle probes (n_bits={n.bit_length()}, e={e})",
        )

    return n, e, k


def _sample_bleichenbacher_cat1(n: int, k: int) -> bytes:
    """Sample a ``00 02``-prefixed, separator-less PKCS#1 v1.5 representative.

    The leading ``0x00`` keeps the integer below ``B = 2**(8*(k-1)) <= n``
    structurally, so no modulo reduction is applied and the claimed category
    cannot shift after construction. Membership is asserted on the final
    encoded bytes.
    """
    ps_body = bytes([b if b != 0 else 0x01 for b in secrets.token_bytes(k - 2)])
    encoded = b"\x00\x02" + ps_body
    assert len(encoded) == k
    assert encoded[0] == 0x00 and encoded[1] == 0x02
    assert int.from_bytes(encoded, "big") < n
    return encoded


def _sample_bleichenbacher_cat2(n: int, k: int) -> bytes:
    """Sample a PKCS#1 v1.5 representative outside the ``00 02`` category.

    Samples the final integer representative directly with ``B <= m < n``
    (``B = 2**(8*(k-1))``), then encodes it. The top byte is therefore
    nonzero, so the encoding cannot begin ``00 02``. Never select bytes and
    then reduce ``% n``: the reduction can reintroduce a leading zero byte --
    even a ``00 02`` prefix -- and move the sample into the category the
    predicate claims to exclude (P11C-0198-015). Membership is asserted on
    the final encoded bytes.
    """
    boundary = 1 << (8 * (k - 1))
    m = boundary + secrets.randbelow(n - boundary)
    encoded = m.to_bytes(k, "big")
    assert not (encoded[0] == 0x00 and encoded[1] == 0x02)
    return encoded


def _v15_decrypt_attempt(raw: Any, session: int, key: int, ciphertext: bytes) -> V15Attempt:
    """One CKM_RSA_PKCS decrypt attempt with phase-specific evidence.

    Narrow v1.5-local driver with ``decrypt_single``'s exact provider-visible
    shape (init-or-recover, NULL size query, output call; best-effort cancel
    on failure): CKR outcomes are returned as evidence instead of raised so
    the structured collector retains every phase RV, the query estimate, the
    final reported length, and the real capacity. Unexpected faults still
    propagate after best-effort cancel, and a CKR_OK length beyond capacity
    raises ``OutputLengthOverrunError`` exactly like the generic recipe.
    """
    mech = mech_simple(CKM_RSA_PKCS)
    init_rv = _init_or_recover(raw, session, lambda: raw.C_DecryptInit(session, mech.byref(), key))
    if init_rv != CKR_OK:
        return V15Attempt(rv=int(init_rv), phase="init", init_rv=int(init_rv))
    in_buf = to_ubyte_buf(ciphertext)
    key_login.log_in(raw, session, key)
    try:
        query_len = CK_ULONG(0)
        query_rv = raw.C_Decrypt(session, in_buf, len(ciphertext), None, ctypes.byref(query_len))
        estimate = query_len.value
        if query_rv not in (CKR_OK, CKR_BUFFER_TOO_SMALL):
            _cancel_operation(raw, session, int(CKF_DECRYPT))
            if key_login.wanted(raw, session, key, int(query_rv)):
                return _v15_decrypt_attempt(raw, session, key, ciphertext)
            return V15Attempt(
                rv=int(query_rv),
                phase="query",
                init_rv=int(init_rv),
                query_rv=int(query_rv),
                query_estimate=estimate,
            )
        out_buf = _alloc_module_output(estimate, what="C_Decrypt")
        size = len(out_buf)
        out_len = CK_ULONG(size)
        output_rv = raw.C_Decrypt(session, in_buf, len(ciphertext), out_buf, ctypes.byref(out_len))
        reported = out_len.value
        if output_rv != CKR_OK:
            _cancel_operation(raw, session, int(CKF_DECRYPT))
            return V15Attempt(
                rv=int(output_rv),
                phase="output",
                init_rv=int(init_rv),
                query_rv=int(query_rv),
                query_estimate=estimate,
                output_rv=int(output_rv),
                reported_len=reported,
                capacity=size,
            )
        if reported > size:
            raise _V15OverrunError(
                call="C_Decrypt",
                capacity=size,
                reported=reported,
                attempt=V15Attempt(
                    rv=int(CKR_OK),
                    phase="output",
                    init_rv=int(init_rv),
                    query_rv=int(query_rv),
                    query_estimate=estimate,
                    output_rv=int(CKR_OK),
                    reported_len=reported,
                    capacity=size,
                    output=None,  # over-capacity bytes were never safely captured
                ),
            )
        return V15Attempt(
            rv=int(CKR_OK),
            phase="output",
            init_rv=int(init_rv),
            query_rv=int(query_rv),
            query_estimate=estimate,
            output_rv=int(output_rv),
            reported_len=reported,
            capacity=size,
            output=bytes(out_buf[:reported]),
        )
    except BaseException:
        _cancel_operation(raw, session, int(CKF_DECRYPT))
        raise


class _V15OverrunError(OutputLengthOverrunError):
    """Local overrun carrying the captured phase evidence (AMEND-4).

    The generic exception keeps only call/capacity/reported; the structured
    collector already validated the Init/query/output RVs and the query
    estimate, so they ride along for the retained record instead of being
    discarded on malformed provider output.
    """

    def __init__(self, *, call: str, capacity: int, reported: int, attempt: V15Attempt) -> None:
        super().__init__(call=call, capacity=capacity, reported=reported)
        self.attempt = attempt


class _V15CollectionIncompleteError(Exception):
    """Internal signal: collection stopped fail-closed after a retained finding."""


def _v15_attempt_or_retain_overrun(
    raw: Any,
    session: int,
    key: int,
    ciphertext: bytes,
    *,
    sample_id: str,
    category: str,
    attempt_label: str,
    encoded: bytes | None,
    retained: list[Classification],
) -> V15Attempt:
    """Run one attempt; retain an overrun as ``wrong_result`` and stop closed.

    A CKR_OK length beyond capacity makes safe collection impossible, so the
    finding is recorded immediately and collection halts via
    ``_V15CollectionIncompleteError`` (the terminal outcome is still the first
    retained fail, which may predate this sample).
    """
    try:
        return _v15_decrypt_attempt(raw, session, key, ciphertext)
    except OutputLengthOverrunError as exc:
        overrun_attempt = exc.attempt if isinstance(exc, _V15OverrunError) else None
        retained.append(
            record_as(
                "wrong_result",
                kind="crypto",
                label="RSA PKCS#1 v1.5 malformed output length",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS",
                summary=(
                    f"RSA PKCS#1 v1.5 sample {sample_id}: module returned CKR_OK "
                    f"claiming {exc.reported} output bytes but buffer capacity was "
                    f"{exc.capacity}; malformed output length, not a proved "
                    "plaintext exposure"
                ),
                detail={
                    "sample_id": sample_id,
                    "category": category,
                    "attempt": attempt_label,
                    "encoded_hex": None if encoded is None else encoded.hex(),
                    "ciphertext_hex": ciphertext.hex(),
                    "capacity": exc.capacity,
                    "reported": exc.reported,
                    "attempt_evidence": None
                    if overrun_attempt is None
                    else attempt_evidence(overrun_attempt),
                },
            )
        )
        raise _V15CollectionIncompleteError(sample_id) from exc


def _retain_v15_sample_findings(
    obs: V15SampleObservation,
    *,
    k: int,
    e: int,
    n: int,
    retained: list[Classification],
    skip_witness: bool = False,
    skip_overlong: bool = False,
) -> None:
    """Retain one observation's validated hard findings (nonterminal).

    Called during collection, before any later risky call, so a witnessed
    exposure or malformed length survives a subsequent raw-call fault. Only
    the terminal pytest outcome waits for the complete collection. The skip
    flags support incremental retention: the witness first attempt is retained
    before its risky exact repeat, and the completed observation then retains
    only kinds the first attempt did not already establish (no duplicates).
    """
    if obs.witness and not skip_witness:
        retained.append(
            record_as(
                "accepted_invalid",
                kind="crypto",
                label="RSA PKCS#1 v1.5 known-payload padding bypass",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS",
                actual="CKR_OK",
                summary=(
                    f"SECURITY: RSA PKCS#1 v1.5 sample {obs.sample_id}: module "
                    "returned CKR_OK with output exactly equal to the known "
                    "would-be plaintext of the deliberately invalid short-PS "
                    "encoding — observed padding bypass for this sample only; "
                    "no timing/side-channel claim"
                ),
                detail={
                    "sample_id": obs.sample_id,
                    "k": k,
                    "e": e,
                    "n_hex": n.to_bytes(k, "big").hex(),
                    "sample": sample_evidence(obs),
                },
            )
        )
    if obs.overlong_attempts and not skip_overlong:
        retained.append(
            record_as(
                "wrong_result",
                kind="crypto",
                label="RSA PKCS#1 v1.5 malformed output length",
                operation="C_Decrypt",
                mechanism="CKM_RSA_PKCS",
                actual="CKR_OK",
                summary=(
                    f"RSA PKCS#1 v1.5 sample {obs.sample_id}: module returned "
                    "CKR_OK with an output length exceeding the CKM_RSA_PKCS "
                    f"k-11 maximum ({k - 11} bytes for k={k}); malformed output "
                    "length, not a proved plaintext exposure"
                ),
                detail={
                    "sample_id": obs.sample_id,
                    "k": k,
                    "mechanism_max": k - 11,
                    "sample": sample_evidence(obs),
                },
            )
        )


def _raise_v15_terminal(retained: list[Classification]) -> None:
    """Raise the terminal outcome: exposure first, else first fail/xfail, else pass.

    Retention order is discovery order and stays untouched, but a witnessed
    plaintext exposure (``accepted_invalid``) is terminally primary: when
    the witness first attempt retains an overlength finding and only the
    repeat exposes the exact known suffix, the terminal pytest outcome must
    be the exposure, not the earlier-retained length finding.
    """
    for rec in retained:
        if rec.outcome == "fail" and rec.reason == "accepted_invalid":
            raise_for_record(rec)
    for rec in retained:
        if rec.outcome == "fail":
            raise_for_record(rec)
    for rec in retained:
        if rec.outcome == "xfail":
            raise_for_record(rec)


def _v15_unresolved_reasons(assessment: V15Assessment) -> str:
    """Summarize which synthetic gates failed (unresolved-posture detail)."""
    reasons: list[str] = []
    if assessment.valid_status != "correct":
        reasons.append(f"valid control {assessment.valid_status}")
    if assessment.oracle.status != "none":
        reasons.append(f"category statuses {assessment.oracle.status}")
    gates = assessment.gates
    if not gates["no_rejects"]:
        reasons.append("mixed accept/reject across invalid attempts")
    if not gates["witness_accepted_stable"]:
        reasons.append("no stable accepted witness repeat")
    if not gates["cat1_variation"] or not gates["cat2_variation"]:
        reasons.append("insufficient cross-input output variation")
    if not gates["complete_evidence"]:
        reasons.append("incomplete accepted-output evidence (missing bytes/length)")
    if not gates["nonzero_outputs"]:
        reasons.append("most accepted outputs are empty or zero")
    return "; ".join(reasons) if reasons else "uncharacterized evidence gap"


def _retain_v15_unresolved_posture(
    assessment: V15Assessment,
    evidence: dict[str, Any],
    accepts: int,
    retained: list[Classification],
    *,
    hard_fails: int = 0,
) -> None:
    """Retain the unresolved posture record (nonterminal; terminal picks it up).

    Called only when something needs characterizing (accepted invalid
    attempts or a transient status distinction); uniform rejection with no
    status signal leaves the valid-control record (if any) as the terminal.
    On completed runs with hard findings the record doubles as the corpus
    carrier, preserving the full assessment evidence independently of the
    fail terminal so replay and receipt cross-checking remain possible.
    """
    if hard_fails:
        posture_label = "RSA PKCS#1 v1.5 completed-assessment corpus"
        posture_summary = (
            "RSA PKCS#1 v1.5 completed-assessment corpus preserved alongside "
            f"{hard_fails} hard finding(s) for replay and receipt cross-checking "
            f"({accepts} accepted invalid attempts; "
            f"{_v15_unresolved_reasons(assessment)}; category statuses "
            f"{assessment.oracle.status}) — assessment posture unresolved, "
            "terminal severity carried by the hard finding(s); no "
            "timing/side-channel claim"
        )
    elif accepts == 0 and assessment.oracle.status == "transient":
        posture_label = "RSA PKCS#1 v1.5 transient status distinction"
        posture_summary = (
            "RSA PKCS#1 v1.5 first-attempt category statuses differ, but new blocks "
            "do not prove that the status depends on the category "
            f"(cat-1 {assessment.oracle.cat1} vs cat-2 {assessment.oracle.cat2}); "
            "no CKR_OK was observed and no proved category oracle exists — "
            "visible unresolved evidence, no timing/side-channel claim"
        )
    else:
        posture_label = "RSA PKCS#1 v1.5 unresolved CKR_OK evidence"
        posture_summary = (
            "RSA PKCS#1 v1.5 invalid-ciphertext CKR_OK evidence is unresolved "
            f"({accepts} accepted invalid attempts; "
            f"{_v15_unresolved_reasons(assessment)}); no plaintext exposure "
            "proved and no implicit rejection established — visible unresolved "
            "evidence, no timing/side-channel claim"
        )
    retained.append(
        record_as(
            "honest_deviation",
            kind="crypto",
            label=posture_label,
            operation="C_Decrypt",
            mechanism="CKM_RSA_PKCS",
            summary=posture_summary,
            detail={**evidence, "assessment": "unresolved"},
        )
    )


def _destroy_v15_keys_scoped(raw: Any, session: int, handles: tuple[int, ...]) -> None:
    """Destroy each owned key; attempts are independent and exception-safe.

    A first-destroy fault neither skips the remaining destroys nor replaces an
    in-flight primary finding (each cleanup fault is recorded as a distinct
    teardown note). With no primary outcome in flight, the first fault is
    re-raised after every destroy was attempted, preserving loud teardown.
    """
    from pkcs11_check.compliance import ComplianceLevel, note

    faults: list[tuple[int, Exception]] = []
    for handle in handles:
        try:
            destroy_quietly(raw, session, handle)
        except Exception as exc:
            faults.append((handle, exc))
    for handle, fault in faults:
        note(
            "RSA PKCS#1 v1.5 structured-oracle teardown: C_DestroyObject for key "
            f"{handle} raised {type(fault).__name__}: {fault}; the primary "
            "finding (if any) is preserved and every owned key was still "
            "destroy-attempted",
            ComplianceLevel.EXTENDED,
            reference="scoped exception-safe cleanup",
        )
    if faults and sys.exception() is None:
        raise faults[0][1]


#: Fixed plaintext of the independent v1.5 valid control (deterministic).
_V15_CONTROL_MESSAGE = b"QF4-v15-valid-control-plaintext"
#: Minimum modulus length admitting the valid control (2 + PS>=8 + 1 + M).
_V15_MIN_CONTROL_K = 3 + 8 + len(_V15_CONTROL_MESSAGE)


def _build_v15_ps7_witness(k: int) -> tuple[bytes, bytes]:
    """Build the deterministic invalid short-PS witness block.

    Returns ``(encoded, would_be_plaintext)`` for ``00 02 || PS7 nonzero ||
    00 || payload`` padded to exactly ``k`` bytes, so the would-be naive-unpad
    suffix is ``k-10`` bytes: one byte above the legal ``k-11`` maximum. Seven
    padding bytes make the block invalid by construction (PS >= 8 required).
    """
    ps = bytes(range(1, 8))
    assert len(ps) == 7 and all(b != 0 for b in ps)
    payload = bytes((i * 37 + 11) % 256 for i in range(k - 10))
    encoded = b"\x00\x02" + ps + b"\x00" + payload
    assert len(encoded) == k
    assert encoded[9] == 0x00
    return encoded, payload


def _build_v15_valid_control(k: int) -> tuple[bytes, bytes]:
    """Build the deterministic valid control block and its expected plaintext.

    Returns ``(encoded, expected)`` for ``00 02 || PS>=8 nonzero || 00 || M``
    with a fixed bounded ``M``. Requires ``k >= _V15_MIN_CONTROL_K``; the
    caller premise-checks that before any provider call.
    """
    ps_len = k - 3 - len(_V15_CONTROL_MESSAGE)
    assert ps_len >= 8, f"modulus too small for the valid control (k={k})"
    ps = bytes(((i * 53 + 7) % 255) + 1 for i in range(ps_len))
    assert all(b != 0 for b in ps)
    encoded = b"\x00\x02" + ps + b"\x00" + _V15_CONTROL_MESSAGE
    assert len(encoded) == k
    return encoded, _V15_CONTROL_MESSAGE


def _sample_manger_cat1(boundary: int) -> int:
    """Sample an OAEP/Manger cat-1 representative: ``m`` in ``[1, B)``."""
    return secrets.randbelow(boundary - 1) + 1


def _sample_manger_cat2(boundary: int, n: int) -> int:
    """Sample an OAEP/Manger cat-2 representative: ``m`` in ``[B, n)``."""
    return boundary + secrets.randbelow(n - boundary)


def _invalidate_cbc_padding_byte(ciphertext: bytes) -> bytes:
    """Corrupt the last byte of the penultimate block of a CBC ciphertext.

    CBC decryption XORs the previous ciphertext block into the decrypted
    plaintext block, so this flips the aligned byte of the final plaintext
    block. Callers apply this to a ciphertext whose final plaintext byte is
    known ``0x07`` PKCS#7 padding (the fixed 105-byte probe plaintext); the
    flipped byte is then guaranteed invalid under any pad length.
    """
    corrupted = bytearray(ciphertext)
    corrupted[len(corrupted) - 17] ^= 0xFF
    return bytes(corrupted)


class TestRSAPaddingOracle:
    """Check if RSA decryption leaks padding validity via error codes."""

    def test_pkcs1v15_error_uniformity(self, p11_raw_session: Any) -> None:
        """RSA PKCS#1 v1.5: characterize error codes for random invalid ciphertexts.

        Random malformed ciphertexts overwhelmingly share one decoded
        category, so error diversity across them is posture evidence, not a
        demonstrated Bleichenbacher oracle. A named-oracle finding needs the
        controlled ``00 02``-prefix vs no-prefix predicate in
        test_pkcs1v15_bleichenbacher_structured_oracle.
        """
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
            private_attrs={CKA_DECRYPT: True, CKA_TOKEN: False},
        )

        try:
            # Generate several types of invalid ciphertext
            error_types: set[str] = set()
            for _ in range(10):
                # Random garbage ciphertext
                bad_ct, _ = input_random_bytes(
                    rs.raw, rs.sh, rsa_len(pub), context=rs
                )  # 256 bytes = 2048 bits
                bad_ct = lower_below_every_modulus(bad_ct)
                _, error = _decrypt_result_or_error(
                    rs.raw,
                    rs.sh,
                    priv,
                    CKM_RSA_PKCS,
                    bad_ct,
                    on_refusal=lambda exc: skip_if_start_not_offered(rs, exc, int(CKM_RSA_PKCS)),
                )
                if error is not None:
                    error_types.add(error)

            # Error diversity across merely malformed random ciphertexts is a
            # serialized posture diagnostic: no controlled Bleichenbacher
            # (00 02-prefix vs no-prefix) predicate was shown.
            if len(error_types) > 1:
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    "RSA PKCS#1 v1.5 returns non-uniform error codes across "
                    "merely malformed random ciphertexts "
                    f"({sorted(error_types)}); error diversity alone is posture "
                    "evidence — no controlled Bleichenbacher predicate "
                    "(00 02-prefix vs no-prefix categories) was shown, so no "
                    "padding-oracle finding is established.",
                    ComplianceLevel.EXTENDED,
                    reference="Bleichenbacher 'Chosen Ciphertext Attacks "
                    "Against Protocols Based on the RSA Encryption Standard "
                    "PKCS #1' (CRYPTO 1998); RFC 3218",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_oaep_error_uniformity(self, p11_raw_session: Any) -> None:
        """RSA-OAEP: characterize error codes for random invalid ciphertexts.

        Random malformed ciphertexts are not a controlled Manger predicate
        (m < B vs m >= B); error diversity across them is posture evidence,
        not a demonstrated OAEP oracle. See
        test_oaep_manger_structured_oracle.
        """
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
            private_attrs={CKA_DECRYPT: True, CKA_TOKEN: False},
        )

        try:
            oaep = oaep_for(rs, pub).packed
            error_types: set[str] = set()
            for _ in range(10):
                bad_ct, _ = input_random_bytes(rs.raw, rs.sh, rsa_len(pub), context=rs)
                bad_ct = lower_below_every_modulus(bad_ct)
                _, error = _decrypt_result_or_error(
                    rs.raw,
                    rs.sh,
                    priv,
                    CKM_RSA_PKCS_OAEP,
                    bad_ct,
                    mech_param=oaep,
                    on_refusal=lambda exc: skip_if_start_not_offered(
                        rs, exc, int(CKM_RSA_PKCS_OAEP)
                    ),
                )
                if error is not None:
                    error_types.add(error)

            # Error diversity across merely malformed random ciphertexts is a
            # serialized posture diagnostic: no controlled Manger
            # (m < B vs m >= B) predicate was shown.
            if len(error_types) > 1:
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    "RSA-OAEP returns non-uniform error codes across merely "
                    "malformed random ciphertexts "
                    f"({sorted(error_types)}); error diversity alone is posture "
                    "evidence — no controlled Manger predicate (m < B vs m >= B "
                    "categories) was shown, so no padding-oracle finding is "
                    "established.",
                    ComplianceLevel.EXTENDED,
                    reference="Manger 'A Chosen Ciphertext Attack on RSA "
                    "Optimal Asymmetric Encryption Padding (OAEP) as "
                    "Standardized in PKCS #1 v2.0' (CRYPTO 2001); PKCS#11 v3.2: "
                    "implementations SHOULD return CKR_ENCRYPTED_DATA_INVALID "
                    "uniformly",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.timeout(_ORACLE_LIMIT)
    def test_pkcs1v15_bleichenbacher_structured_oracle(
        self, p11_raw_session: Any, ask_until: float
    ) -> None:
        """RSA PKCS#1 v1.5 Bleichenbacher 1998 structured-ciphertext oracle.

        Bleichenbacher's attack distinguishes ciphertexts whose decryption
        starts with the correct ``00 02`` PKCS#1 v1.5 prefix (cat-1, "valid
        padding format / bad content") from those that don't (cat-2,
        "invalid padding format"). A secure module returns identical
        errors for both categories — distinct CKRs are the leak channel.

        The pre-existing test_pkcs1v15_error_uniformity uses 10 random
        ciphertexts which overwhelmingly fall in cat-2 because random m
        almost never starts with ``00 02``. This test explicitly
        constructs cat-1 ciphertexts by choosing m with the ``00 02``
        prefix and short / no PS-separator, ensuring the per-category
        error sets are populated.

        QF4 assessment model: per-sample evidence is collected without
        emitting a verdict (100 cat-1/cat-2 attempts in a random
        order, then one deterministic invalid short-PS witness, its exact
        repeat, and one independently constructed valid control: exactly 103
        semantic decrypts), then assessed. Only exact output equality to a
        known would-be payload witnesses exposure (fail); behavior consistent
        with deterministic implicit rejection is a visible posture xfail, never
        a security certificate; anything short of either stays a visible
        unresolved xfail. When the return codes of the categories differ, 200
        to 500 new blocks of each decide (``_leak_statistics.py``): only a code
        that one category gets more often there fails as an oracle.

        Closes Phase 4.5 GAP-P2 (HIGH).
        """
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
            private_attrs={CKA_DECRYPT: True, CKA_TOKEN: False},
        )

        try:
            n, e, k = _read_rsa_public_numbers_or_xfail(rs, pub)
            if k < _V15_MIN_CONTROL_K:
                classify(
                    "not_operational",
                    kind="crypto",
                    label="RSA PKCS#1 v1.5 valid-control construction",
                    operation="C_Decrypt",
                    mechanism="CKM_RSA_PKCS",
                    summary=(
                        "RSA modulus too small for the independent valid control "
                        f"(k={k}, need at least {_V15_MIN_CONTROL_K}); "
                        "assessment unresolved"
                    ),
                    detail={"k": k, "minimum_k": _V15_MIN_CONTROL_K},
                )
            witness_encoded, witness_payload = _build_v15_ps7_witness(k)
            control_encoded, control_expected = _build_v15_valid_control(k)
            retained: list[Classification] = []
            try:
                samples: dict[str, int] = {"cat1": 0, "cat2": 0}
                sequence = itertools.count()
                found: list[V15SampleObservation] = []

                def ask(category: str) -> int:
                    """Attempt one new block of the category, and keep what was observed."""
                    # Cat-1: 00 02 and non-zero bytes through to the end, so the prefix is
                    # right and there is no separator. Cat-2: B <= m < n, so the top byte is
                    # nonzero and the encoding cannot begin 00 02 (P11C-0198-015).
                    if category == "cat1":
                        encoded = _sample_bleichenbacher_cat1(n, k)
                    else:
                        encoded = _sample_bleichenbacher_cat2(n, k)
                    ciphertext = pow(int.from_bytes(encoded, "big"), e, n).to_bytes(k, "big")
                    sample_id = f"{category}-{samples[category]:02d}"
                    samples[category] += 1
                    first = _v15_attempt_or_retain_overrun(
                        rs.raw,
                        rs.sh,
                        priv,
                        ciphertext,
                        sample_id=sample_id,
                        category=category,
                        attempt_label="first",
                        encoded=encoded,
                        retained=retained,
                    )
                    if first.phase == "init":
                        skip_if_start_refused(rs, first.rv, "C_DecryptInit", int(CKM_RSA_PKCS))
                    if first.rv != CKR_OK:
                        _abort_decrypt_operation(rs.raw, rs.sh)
                    obs = observe_v15_sample(
                        sample_id=sample_id,
                        category=category,
                        historical=True,
                        encoded=encoded,
                        ciphertext=ciphertext,
                        first=first,
                        repeated=None,
                        would_be_plaintext=None,
                        modulus_len=k,
                        seq=next(sequence),
                    )
                    found.append(obs)
                    _retain_v15_sample_findings(obs, k=k, e=e, n=n, retained=retained)
                    return int(first.rv)

                looks = TwoLooks(("cat1", "cat2"), ask, ask_until)
                looks.look()
                observations, found = found, []
                witness_seq = next(sequence)

                # Known-payload witness plus its exact repeat: new strengthening,
                # not historical coverage. Membership is asserted like cat-1.
                w_int = int.from_bytes(witness_encoded, "big")
                assert w_int < n
                w_ct = pow(w_int, e, n).to_bytes(k, "big")
                w_first = _v15_attempt_or_retain_overrun(
                    rs.raw,
                    rs.sh,
                    priv,
                    w_ct,
                    sample_id="witness",
                    category="witness",
                    attempt_label="first",
                    encoded=witness_encoded,
                    retained=retained,
                )
                if w_first.rv != CKR_OK:
                    _abort_decrypt_operation(rs.raw, rs.sh)
                # The first attempt's validated findings are retained BEFORE
                # the risky exact repeat, so a repeat fault cannot erase an
                # established exposure or overlength finding (AMEND-1).
                w_first_only = observe_v15_sample(
                    sample_id="witness",
                    category="witness",
                    historical=False,
                    encoded=witness_encoded,
                    ciphertext=w_ct,
                    first=w_first,
                    repeated=None,
                    would_be_plaintext=witness_payload,
                    modulus_len=k,
                    seq=witness_seq,
                )
                _retain_v15_sample_findings(w_first_only, k=k, e=e, n=n, retained=retained)
                w_repeat = _v15_attempt_or_retain_overrun(
                    rs.raw,
                    rs.sh,
                    priv,
                    w_ct,
                    sample_id="witness",
                    category="witness",
                    attempt_label="repeat",
                    encoded=witness_encoded,
                    retained=retained,
                )
                if w_repeat.rv != CKR_OK:
                    _abort_decrypt_operation(rs.raw, rs.sh)
                w_obs = observe_v15_sample(
                    sample_id="witness",
                    category="witness",
                    historical=False,
                    encoded=witness_encoded,
                    ciphertext=w_ct,
                    first=w_first,
                    repeated=w_repeat,
                    would_be_plaintext=witness_payload,
                    modulus_len=k,
                    seq=witness_seq,
                )
                observations.append(w_obs)
                _retain_v15_sample_findings(
                    w_obs,
                    k=k,
                    e=e,
                    n=n,
                    retained=retained,
                    skip_witness=w_first_only.witness,
                    skip_overlong=bool(w_first_only.overlong_attempts),
                )

                # Independent valid control (never provider-encrypted, so a
                # mutually broken encrypt/decrypt pair cannot confirm itself).
                v_int = int.from_bytes(control_encoded, "big")
                assert v_int < n
                v_ct = pow(v_int, e, n).to_bytes(k, "big")
                v_attempt = _v15_attempt_or_retain_overrun(
                    rs.raw,
                    rs.sh,
                    priv,
                    v_ct,
                    sample_id="valid-control",
                    category="control",
                    attempt_label="first",
                    encoded=control_encoded,
                    retained=retained,
                )
                if v_attempt.rv != CKR_OK:
                    _abort_decrypt_operation(rs.raw, rs.sh)
                valid = V15ValidControl(
                    encoded=control_encoded,
                    ciphertext=v_ct,
                    expected_plaintext=control_expected,
                    attempt=v_attempt,
                )
                if valid.status == "wrong_output":
                    retained.append(
                        record_as(
                            "wrong_result",
                            kind="crypto",
                            label="RSA PKCS#1 v1.5 valid-control decryption",
                            operation="C_Decrypt",
                            mechanism="CKM_RSA_PKCS",
                            actual="CKR_OK",
                            summary=(
                                "independently constructed valid RSA PKCS#1 v1.5 "
                                "ciphertext decrypted to the wrong plaintext; "
                                "broken valid decryption"
                            ),
                            detail={
                                "k": k,
                                "e": e,
                                "control": control_evidence(valid),
                            },
                        )
                    )
                elif valid.status == "rejected":
                    retained.append(
                        record_as(
                            "wrong_result"
                            if calls_data_invalid(
                                CkrAssertionError("valid control", v_attempt.rv, "C_Decrypt")
                            )
                            else "not_operational",
                            kind="crypto",
                            label="RSA PKCS#1 v1.5 valid-control decryption",
                            operation="C_Decrypt",
                            mechanism="CKM_RSA_PKCS",
                            actual=int(v_attempt.rv),
                            summary=(
                                "independently constructed valid RSA PKCS#1 v1.5 "
                                "ciphertext rejected "
                                f"({ckr_name(int(v_attempt.rv))} at "
                                f"{v_attempt.phase}); advertised positive "
                                "operation unavailable, assessment unresolved"
                            ),
                            detail={
                                "k": k,
                                "e": e,
                                "rv": ckr_name(int(v_attempt.rv)),
                                "phase": v_attempt.phase,
                                "control": control_evidence(valid),
                            },
                        )
                    )

                looks.look_again()
                assessment = assess_v15_samples(
                    observations, valid, modulus_len=k, second_look=found
                )
                evidence = assessment_evidence(
                    assessment, modulus_len=k, public_exponent=e, modulus=n
                )
                if assessment.oracle.status == "persistent":
                    note(
                        "RSA PKCS#1 v1.5 returns category-distinguishable error "
                        "codes — cat-1 is 00 02 prefix, bad PS; cat-2 is no 00 02 prefix: "
                        f"{assessment.oracle.second_look}. This is the "
                        "Bleichenbacher 1998 leak channel.",
                        ComplianceLevel.CRITICAL,
                        reference="Bleichenbacher 'Chosen Ciphertext Attacks "
                        "Against Protocols Based on the RSA Encryption Standard "
                        "PKCS #1' (CRYPTO 1998); RFC 3218",
                    )
                    retained.append(
                        record_as(
                            "oracle",
                            kind="crypto",
                            label="RSA PKCS#1 v1.5 Bleichenbacher 1998 oracle",
                            operation="C_Decrypt",
                            mechanism="CKM_RSA_PKCS",
                            summary="SECURITY: RSA PKCS#1 v1.5 Bleichenbacher 1998 oracle — "
                            "category-correlated status distinction, also with new blocks: "
                            f"{assessment.oracle.second_look} "
                            f"(correlated: {assessment.oracle.correlated}). "
                            "The module distinguishes the controlled 00 02-prefix "
                            "category from the no-prefix category via error codes.",
                            detail=evidence,
                        )
                    )
                if assessment.oracle.status != "persistent":
                    unsteady = _record_unsteady_codes(
                        looks.answers,
                        what="RSA PKCS#1 v1.5 decryption of bad blocks",
                        mechanism="CKM_RSA_PKCS",
                        unfinished=looks.unfinished,
                    )
                    if unsteady is not None:
                        retained.append(unsteady)
                    # The oracle record above already carries the full evidence;
                    # every other completed assessment preserves its corpus via
                    # the posture record, independently of fail terminals.
                    if assessment.posture == "synthetic_consistent":
                        retained.append(
                            record_as(
                                "honest_deviation",
                                kind="crypto",
                                label="RSA PKCS#1 v1.5 implicit-rejection posture",
                                operation="C_Decrypt",
                                mechanism="CKM_RSA_PKCS",
                                summary=(
                                    "RSA PKCS#1 v1.5 invalid ciphertexts returned "
                                    "stable per-input, cross-input-varying outputs "
                                    "and the independent valid control decrypted "
                                    "exactly; consistent with deterministic "
                                    "implicit rejection (OpenSSL/NSS-style "
                                    "countermeasure), not a proved bypass — "
                                    "posture evidence only, not a security "
                                    "certificate; timing/side-channel safety "
                                    "not assessed"
                                ),
                                detail={**evidence, "assessment": "synthetic_consistent"},
                            )
                        )
                    elif assessment.posture == "unresolved":
                        accepts = sum(1 for obs in (*observations, *found) if obs.any_accepted)
                        hard_fails = sum(1 for rec in retained if rec.outcome == "fail")
                        if accepts > 0 or assessment.oracle.status == "transient" or hard_fails > 0:
                            _retain_v15_unresolved_posture(
                                assessment,
                                evidence,
                                accepts,
                                retained,
                                hard_fails=hard_fails,
                            )
                _raise_v15_terminal(retained)
            except _V15CollectionIncompleteError:
                _raise_v15_terminal(retained)
                raise AssertionError("incomplete collection returned without a finding")
        finally:
            _destroy_v15_keys_scoped(rs.raw, rs.sh, (pub, priv))

    @pytest.mark.timeout(_ORACLE_LIMIT)
    def test_oaep_manger_structured_oracle(self, p11_raw_session: Any, ask_until: float) -> None:
        """RSA-OAEP Manger 2001 structured-ciphertext oracle.

        Manger's attack distinguishes ciphertexts whose decryption m falls
        below B = 2^(8*(k-1)) (top byte zero) from those at or above B
        (top byte non-zero). A secure RSA-OAEP implementation returns
        identical errors for both categories — the bug is otherwise the
        primary lever for the Manger chosen-ciphertext attack.

        This goes beyond the existing test_oaep_error_uniformity (which
        uses 10 random ciphertexts) by:
        - reading the actual public modulus n and computing B from it,
        - constructing 50 cat-1 ciphertexts (m < B, top byte zero) and
          50 cat-2 ciphertexts (m >= B, top byte non-zero) via raw
          modular exponentiation c = m^e mod n outside PKCS#11,
        - comparing the return codes per category. When they differ, 200 to 500
          new ciphertexts of each category decide (``_leak_statistics.py``).

        Closes Phase 4.5 GAP-P1 (HIGH).
        """
        rs = p11_raw_session
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
            private_attrs={CKA_DECRYPT: True, CKA_TOKEN: False},
        )

        try:
            n, e, k = _read_rsa_public_numbers_or_xfail(rs, pub)
            boundary = 1 << (8 * (k - 1))

            oaep = oaep_for(rs, pub).packed

            accepted: dict[str, bytes] = {}

            def ask(category: str) -> int:
                """The code for one new ciphertext of the category."""
                if category == "cat1":
                    m = _sample_manger_cat1(boundary)
                else:
                    m = _sample_manger_cat2(boundary, n)
                try:
                    result = decrypt_single(
                        rs.raw,
                        rs.sh,
                        priv,
                        CKM_RSA_PKCS_OAEP,
                        pow(m, e, n).to_bytes(k, "big"),
                        mech_param=oaep,
                    )
                except CkrAssertionError as exc:
                    _abort_decrypt_operation(rs.raw, rs.sh)
                    skip_if_start_not_offered(rs, exc, int(CKM_RSA_PKCS_OAEP))
                    return int(exc.rv)
                if category == "cat2":
                    _fail_accepted_encoding(
                        result,
                        label="RSA-OAEP invalid cat-2 encoding",
                        mechanism="CKM_RSA_PKCS_OAEP",
                    )
                accepted.setdefault(category, result)
                return int(CKR_OK)

            looks = TwoLooks(("cat1", "cat2"), ask, ask_until)
            looks.look()
            looks.look_again()

            # Manger leak: one category gets a code more often, also with new ciphertexts.
            if looks.leak:
                cat1_errors, cat2_errors = (_names(rvs) for rvs in looks.again.values())
                note(
                    f"RSA-OAEP returns category-distinguishable error codes — "
                    f"cat-1 (m<B, top-byte=0): {cat1_errors}, "
                    f"cat-2 (m>=B, top-byte!=0): {cat2_errors}. This is the "
                    f"Manger 2001 leak channel.",
                    ComplianceLevel.CRITICAL,
                    reference="Manger 'A Chosen Ciphertext Attack on RSA "
                    "Optimal Asymmetric Encryption Padding (OAEP) as "
                    "Standardized in PKCS #1 v2.0' (CRYPTO 2001)",
                )
                classify(
                    "oracle",
                    kind="crypto",
                    label="RSA-OAEP Manger 2001 padding oracle",
                    operation="C_Decrypt",
                    mechanism="CKM_RSA_PKCS_OAEP",
                    summary="SECURITY: RSA-OAEP Manger 2001 padding oracle — "
                    f"cat-1 errors {cat1_errors} != cat-2 errors {cat2_errors}. "
                    f"The module distinguishes the controlled m < B category "
                    f"from the m >= B category via error codes.",
                    detail={
                        "channel": "error_code",
                        "cat1": cat1_errors,
                        "cat2": cat2_errors,
                    },
                )
            if "cat1" in accepted:
                _fail_accepted_encoding(
                    accepted["cat1"],
                    label="RSA-OAEP invalid cat-1 encoding",
                    mechanism="CKM_RSA_PKCS_OAEP",
                )
            unsteady = _record_unsteady_codes(
                looks.answers,
                what="RSA-OAEP decryption of bad blocks",
                mechanism="CKM_RSA_PKCS_OAEP",
                unfinished=looks.unfinished,
            )
            if unsteady is not None:
                raise_for_record(unsteady)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


#: Verdicts of the CBC-PAD corruption sweep that are module DEFECTS. The inherent
#: Vaudenay channel is deliberately absent: see :func:`cbc_pad_verdict`.
CBC_PAD_FINDING_VERDICTS = frozenset({"accepted_corruption_match", "unchecked_malleability"})


def cbc_pad_verdict(outcomes: Iterable[str]) -> str:
    """Classify a CBC-PAD last-block corruption sweep. Pure; no pytest side effects.

    Returns one of:

    ``uniform_reject``
        Every corruption was rejected with the same code. The module either validates
        padding in a way no probe defeated, or no probe happened to produce valid
        padding. Not a finding.
    ``inherent_channel``
        Rejections *and* CKR_OK results are both present -- the Vaudenay 2002 / POODLE
        channel. NOT a finding: this is what every conforming CBC-PAD implementation
        does. Accepting a ciphertext whose padding really is valid is correct behaviour,
        and the leak is a property of the mode, mitigated at the application layer
        (AES-GCM, RFC 7366 encrypt-then-MAC) rather than by the module. The caller still
        records a CRITICAL compliance note so the channel is reported.
    ``reject_code_variance``
        Every corruption was rejected, but with more than one CKR. This is useful
        characterization; without a controlled valid-vs-invalid padding split it
        does not establish an exploitable oracle and is not a finding.
    ``unchecked_malleability``
        Every corruption returned CKR_OK with altered plaintext: no padding validation at
        all, which is strictly worse than the channel and a genuine defect.
    ``accepted_corruption_match``
        At least one corrupted ciphertext returned CKR_OK with the original plaintext.
        This is a self-contradictory provider result and a genuine defect, regardless of
        any other outcomes in the sweep.

    Why this is a pure function and why the channel is not a fail: the previous inline
    rule was ``len(set(outcomes)) > 1 -> CRITICAL fail``, which made the verdict depend on
    chance. Corrupting the LAST ciphertext block randomises that entire block's plaintext,
    and for the 32-byte probe plaintext that block is pure padding, so a corruption yields
    valid padding only when the final byte lands on 0x01 (or 0x0202, ...) -- about 1/256
    per probe, not the 6/256 originally assumed. Over 320 probes P(no such probe) =
    (1 - 1/256)**320 ~= 29%, so the same conforming module raised a CRITICAL in roughly
    71% of runs and passed in the rest. Three pool rounds recorded exactly that: fail
    counts 10 -> 17 -> 14, flipping in both directions on one provider across five
    commits. A fail that lands on the majority of conforming providers, at random, is the
    false accusation the classification model exists to prevent -- while the genuinely
    broken case (validates nothing) is stable and still reported.
    """
    distinct = set(outcomes)
    if not distinct:
        return "uniform_reject"
    ok_outcomes = {outcome for outcome in distinct if outcome.startswith("CKR_OK")}
    reject_outcomes = distinct - ok_outcomes
    if "CKR_OK_MATCH" in ok_outcomes:
        return "accepted_corruption_match"
    if ok_outcomes and reject_outcomes:
        return "inherent_channel"
    if ok_outcomes:
        if "CKR_OK_DIFFERENT" in ok_outcomes:
            return "unchecked_malleability"
        return "unexpected_uniform_ok"
    if len(reject_outcomes) > 1:
        return "reject_code_variance"
    return "uniform_reject"


class TestAESPaddingOracle:
    """Check if AES-CBC padding errors leak information."""

    def test_cbc_pad_error_uniformity(self, p11_raw_session: Any) -> None:
        """Characterize errors for AES-CBC-PAD corruptions at two positions.

        Both samples are malformed and do not form a controlled padding-validity
        oracle. Distinct reject codes are therefore report-only evidence.
        """
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC_PAD"):
            pytest.skip("CKM_AES_CBC_PAD not supported")
        require_operational_aes_keygen(rs)
        key = gen_aes_key_or_xfail(rs, purpose="AES-CBC-PAD oracle setup")
        iv, _ = input_random_bytes(rs.raw, rs.sh, 16, context=rs)
        plaintext = b"padding oracle!!"  # 16 bytes

        try:
            ct = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CBC_PAD,
                plaintext,
                mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
            )

            error_last_byte: str | None = None
            error_middle_byte: str | None = None

            # Corrupt last byte (affects padding)
            ct_bad_pad = bytearray(ct)
            ct_bad_pad[-1] ^= 0xFF
            _, error_last_byte = _decrypt_result_or_error(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CBC_PAD,
                bytes(ct_bad_pad),
                mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
            )

            # Corrupt middle byte (affects content, not padding)
            ct_bad_mid = bytearray(ct)
            ct_bad_mid[len(ct) // 2] ^= 0xFF
            _, error_middle_byte = _decrypt_result_or_error(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CBC_PAD,
                bytes(ct_bad_mid),
                mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
            )

            if error_last_byte and error_middle_byte and error_last_byte != error_middle_byte:
                from pkcs11_check.compliance import ComplianceLevel, note

                note(
                    "AES-CBC-PAD reject-code variance across two malformed "
                    f"ciphertexts: {error_last_byte} versus {error_middle_byte}; "
                    "this alone does not establish a padding-validity oracle",
                    ComplianceLevel.EXTENDED,
                    reference="Vaudenay, Security Flaws Induced by CBC Padding (2002)",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_cbc_pad_all_last_block_positions(self, p11_raw_session: Any) -> None:
        """AES-CBC-PAD: corrupting each of the 16 byte positions of the last
        ciphertext block — sweep across many independent key+IV trials.

        Vaudenay 2002 / POODLE-style padding-oracle attacks exploit
        differences between "valid PKCS#7 padding, wrong content" and
        "invalid PKCS#7 padding". When an attacker bit-flips the last
        block of a CBC-PAD ciphertext, the resulting plaintext is
        randomly distributed — about 1/256 of corruptions produce
        accidentally-valid padding (the dominant case is a final 0x01 byte).
        A module that distinguishes the accidentally-valid path
        (CKR_OK) from the invalid-padding path
        (CKR_ENCRYPTED_DATA_INVALID) leaks the oracle bit on each
        chosen-ciphertext query.

        This is an INHERENT property of PKCS#7 padding without
        integrity — every conforming CBC-PAD implementation that
        responds with CKR_OK on accidentally-valid padding leaks the
        Vaudenay channel. The mitigation lives at the application
        layer (use AES-GCM or RFC 7366 encrypt-then-MAC), not the
        module layer. This test surfaces the channel by sweeping
        20 trials × 16 positions = 320 corruption probes; with
        ~1/256 chance per probe of producing CKR_OK, the
        chance that all 320 land on CKR_ENCRYPTED_DATA_INVALID is
        about 29%. The verdict must therefore remain independent of whether
        a round happens to hit that event.

        Closes Phase 4.5 GAP-P3 (MED).
        """
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC_PAD"):
            pytest.skip("CKM_AES_CBC_PAD not supported")
        require_operational_aes_keygen(rs)
        plaintext = b"vaudenay POODLE all 16 positions"  # 32 bytes
        assert len(plaintext) == 32

        # Classification per probe:
        #   "CKR_<X>"            — module raised; recorded CKR
        #   "CKR_OK_MATCH"       — decrypt returned CKR_OK with bytes
        #                          matching the original plaintext (only
        #                          possible if the bit-flip happened to
        #                          produce a self-consistent plaintext;
        #                          extremely unlikely for AES-CBC, but
        #                          counted distinctly for completeness)
        #   "CKR_OK_DIFFERENT"   — decrypt returned CKR_OK with garbage
        #                          plaintext (the canonical Vaudenay
        #                          leak: padding validated, content
        #                          differs from original)
        # Distinguishing "_MATCH" / "_DIFFERENT" / CKR sets disambiguates
        # the Vaudenay-vs-malleability cases: a module that silently accepts ALL
        # corrupted CTs as CKR_OK with garbage plaintext is leaking CT
        # malleability (worse than Vaudenay), distinct from a module
        # that uniformly rejects (real mitigation).
        all_errors: dict[tuple[int, int], str] = {}

        trials = 20
        for trial in range(trials):
            key = gen_aes_key_or_xfail(rs, purpose="AES-CBC-PAD oracle sweep setup")
            try:
                iv, _ = input_random_bytes(rs.raw, rs.sh, 16, context=rs)
                ct = encrypt_single(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_CBC_PAD,
                    plaintext,
                    mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
                )
                assert len(ct) >= 32, f"Unexpectedly short CT: {len(ct)}"
                last_block_start = len(ct) - 16
                for pos in range(16):
                    corrupted = bytearray(ct)
                    corrupted[last_block_start + pos] ^= 0xFF
                    result, error = _decrypt_result_or_error(
                        rs.raw,
                        rs.sh,
                        key,
                        CKM_AES_CBC_PAD,
                        bytes(corrupted),
                        mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
                    )
                    if error is not None:
                        all_errors[(trial, pos)] = error
                    else:
                        assert result is not None
                        # Decrypt succeeded — disambiguate match vs
                        # different plaintext (Vaudenay-vs-malleability disambiguation).
                        all_errors[(trial, pos)] = (
                            "CKR_OK_MATCH" if result == plaintext else "CKR_OK_DIFFERENT"
                        )
            finally:
                # A small token has no room for the keys of all rounds.
                destroy_quietly(rs.raw, rs.sh, key)

        from collections import Counter

        tally = Counter(all_errors.values())
        verdict = cbc_pad_verdict(all_errors.values())

        if verdict == "accepted_corruption_match":
            from pkcs11_check.compliance import ComplianceLevel, note

            note(
                "AES-CBC-PAD returned CKR_OK with the original plaintext for at "
                f"least one corrupted ciphertext over {trials * 16} probes: "
                f"{dict(tally)}. This is a provider defect, not the inherent "
                "Vaudenay channel.",
                ComplianceLevel.CRITICAL,
                reference="PKCS#11 v3.2: padding validation expected on padded mechanisms",
            )
            classify(
                "accepted_invalid",
                kind="crypto",
                label="AES-CBC-PAD accepted corrupted ciphertext",
                operation="C_Decrypt",
                mechanism="CKM_AES_CBC_PAD",
                summary="SECURITY: AES-CBC-PAD returned CKR_OK with the original "
                "plaintext for a corrupted ciphertext (CKR_OK_MATCH). This "
                "self-contradictory result indicates broken corruption/padding "
                "handling.",
                detail={"outcome": "CKR_OK_MATCH", "probes": trials * 16},
            )

        if verdict == "inherent_channel":
            # Reported, NOT a finding -- see cbc_pad_verdict for why. Every conforming
            # CBC-PAD module lands here whenever a probe happens to produce valid
            # padding, which is a ~1/256-per-probe coin flip, so failing on it both
            # accused conforming providers and made the verdict irreproducible.
            from pkcs11_check.compliance import ComplianceLevel, note

            note(
                f"AES-CBC-PAD returns distinguishable outcomes across "
                f"corruption positions over {trials} trials: "
                f"{dict(tally)}. This is the Vaudenay 2002 / POODLE "
                f"leak channel — a module that returns "
                f"CKR_OK_DIFFERENT (accidentally valid padding) "
                f"distinguishably from CKR_ENCRYPTED_DATA_INVALID "
                f"leaks the padding-validity bit per chosen-CT query. "
                f"Inherent to CBC-PAD without integrity; mitigate at the "
                f"application layer (AES-GCM / encrypt-then-MAC).",
                ComplianceLevel.CRITICAL,
                reference="Vaudenay 'Security Flaws Induced by CBC "
                "Padding' (EUROCRYPT 2002); POODLE (CVE-2014-3566); "
                "RFC 7366 (encrypt-then-MAC mitigation)",
            )

        if verdict == "reject_code_variance":
            from pkcs11_check.compliance import ComplianceLevel, note

            note(
                f"AES-CBC-PAD returned multiple reject codes across malformed "
                f"ciphertexts: {dict(tally)}. This is characterization only; "
                "the sweep did not establish a valid-vs-invalid padding oracle.",
                ComplianceLevel.EXTENDED,
                reference="Vaudenay, Security Flaws Induced by CBC Padding (2002)",
            )

        if verdict == "unchecked_malleability":
            from pkcs11_check.compliance import ComplianceLevel, note

            note(
                f"AES-CBC-PAD accepts ALL bit-flipped ciphertexts and "
                f"returns CKR_OK with corrupted plaintext over "
                f"{trials * 16} probes — ciphertext malleability is "
                f"unchecked. This is strictly worse than the Vaudenay "
                f"channel (the channel needs distinguishability; "
                f"unchecked malleability allows direct plaintext "
                f"manipulation).",
                ComplianceLevel.CRITICAL,
                reference="PKCS#11 v3.2: padding validation expected on padded mechanisms",
            )
            classify(
                "accepted_invalid",
                kind="crypto",
                label="AES-CBC-PAD unchecked malleability",
                operation="C_Decrypt",
                mechanism="CKM_AES_CBC_PAD",
                summary="SECURITY: AES-CBC-PAD silently accepts every bit-"
                "flipped ciphertext (CKR_OK with mismatched "
                "plaintext) — no padding validation at all. CT "
                "malleability is unchecked.",
                detail={"outcome": "CKR_OK_DIFFERENT", "probes": trials * 16},
            )


class TestTimingBasic:
    """Basic timing difference checks.

    NOTE: These are sanity checks, not lab-grade timing analysis.
    Proper timing analysis requires controlled environments.
    """

    def test_rsa_decrypt_timing_sanity(self, p11_raw_session: Any) -> None:
        """RSA decrypt: characterize valid vs random-ciphertext latency.

        We measure wall-clock time for 50 valid and 50 invalid decryptions, in turns,
        and compare the medians. A gross gap (>3x with ≥1ms absolute separation) is a
        serialized latency diagnostic, not a named timing oracle: exploitability and
        any key/plaintext recovery are not established by this probe.
        """
        rs = p11_raw_session
        # Needs BOTH directions: this encrypts a probe, then times decryptions.
        # CKM_RSA_PKCS signature and encryption are separately gated -- PKCS#1 v1.5
        # signature is FIPS-approved while v1.5 encryption is not -- so a FIPS-strict
        # module advertises the mechanism for signing only (GH #7). Gate on the
        # operation flags rather than mere presence: a module that DOES advertise
        # CKF_ENCRYPT/CKF_DECRYPT and then refuses is still a finding.
        skip_unless_mechanism_flag(rs, "RSA_PKCS", CKF_ENCRYPT)
        skip_unless_mechanism_flag(rs, "RSA_PKCS", CKF_DECRYPT)
        pub, priv = gen_rsa_keypair_or_xfail(
            rs,
            2048,
            KeyUse.DECRYPT,
            public_attrs={CKA_ENCRYPT: True, CKA_TOKEN: False},
            private_attrs={CKA_DECRYPT: True, CKA_TOKEN: False},
        )

        try:
            # Valid ciphertext. The flag guard above means the module DID advertise
            # CKF_ENCRYPT, so a clean refusal here is advertised-but-not-operational
            # -- an xfail finding per the classification model, not a hard failure.
            try:
                valid_ct = encrypt_single(rs.raw, rs.sh, pub, CKM_RSA_PKCS, b"timing test")
            except AssertionError as exc:
                xfail_if_known_ckr(
                    exc,
                    CIPHER_OP_RUNTIME_REJECT_RVS,
                    "RSA-PKCS encrypt advertised (CKF_ENCRYPT) but not operational",
                )
                raise

            # Both legs measure the module's C_Decrypt alone (see _timed_decrypt):
            # timing the recipe wrapper would charge the failure path for harness
            # session recovery and manufacture an oracle finding.
            bad_cts = []
            for _ in range(50):
                bad_ct, _ = input_random_bytes(rs.raw, rs.sh, rsa_len(pub), context=rs)
                # Below any modulus of that length: a module may refuse a larger number at
                # once, and that quick answer says nothing about the padding.
                bad_cts.append(lower_below_every_modulus(bad_ct))

            def decrypt_time(ciphertext: bytes) -> float:
                return _timed_decrypt(rs.raw, rs.sh, priv, CKM_RSA_PKCS, ciphertext)[0]

            def valid_time() -> float:
                elapsed, rv = _timed_decrypt(rs.raw, rs.sh, priv, CKM_RSA_PKCS, valid_ct)
                if rv != CKR_OK:
                    label = "RSA-PKCS valid decrypt"
                    fail_if_code_calls_invalid(
                        rv, "C_Decrypt", label=label, mechanism="CKM_RSA_PKCS"
                    )
                    classify(
                        "not_operational",
                        kind="crypto",
                        label=label,
                        operation="C_Decrypt",
                        mechanism="CKM_RSA_PKCS",
                        actual=rv,
                        summary=f"{label} was refused with {ckr_name(rv)}, so there is no time "
                        "to compare",
                    )
                return elapsed

            valid_times, invalid_times = _time_in_turns(
                valid_time, lambda: decrypt_time(bad_cts.pop())
            )

            ratio = _timing_ratio(valid_times, invalid_times)
            if ratio is not None:
                valid_usual = median(valid_times)
                invalid_usual = median(invalid_times)
                if ratio > 3.0:
                    from pkcs11_check.compliance import ComplianceLevel, note

                    note(
                        f"RSA decrypt valid-vs-random-ciphertext latency ratio "
                        f"{ratio:.1f}x (median valid={valid_usual * 1000:.2f}ms, "
                        f"invalid={invalid_usual * 1000:.2f}ms); gross latency "
                        f"asymmetry is a hardening diagnostic only — "
                        f"exploitability and any key/plaintext recovery are "
                        f"not established.",
                        ComplianceLevel.EXTENDED,
                        reference="Bardou et al. 'Efficient Padding Oracle "
                        "Attacks on Cryptographic Hardware' (CRYPTO 2012)",
                    )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_aes_cbc_pad_decrypt_timing_sanity(self, p11_raw_session: Any) -> None:
        """AES-CBC-PAD decrypt: characterize valid vs controlled-invalid latency.

        Lucky13 (CVE-2013-0169, Al Fardan & Paterson 2013) exploits
        sub-microsecond timing differences amplified across millions of
        samples. **This test does NOT detect Lucky13-class signals** —
        the 3x threshold + N=50 sample size only catch GROSS latency
        differences (e.g. 100ms vs 5ms). Real Lucky13-resistance testing
        requires N ≥ 10⁶ samples + Welch's t-test in a controlled
        environment with cgroups CPU pinning, jitter calibration, and
        clock-source disambiguation — well beyond the scope of a unit
        test.

        Use this test as an "obvious-asymmetry detector" only. A
        diagnostic here means the valid-vs-controlled-invalid gap is large
        enough to be visible without statistical machinery (likely a
        missing constant-time path); it is a hardening lead, not a
        demonstrated timing oracle. Neither outcome establishes or rules
        out a Lucky13-class signal — exploitability is not established
        by this probe.

        Phase 4.5 GAP-P4 status: gross-timing sanity covered here.
        Lab-grade Lucky13 detection remains future work (would belong
        in an offline timing-analysis tool, not a pytest unit).
        """
        rs = p11_raw_session
        if not rs.has_mechanism("AES_CBC_PAD"):
            pytest.skip("CKM_AES_CBC_PAD not supported")
        require_operational_aes_keygen(rs)

        key = gen_aes_key_or_xfail(rs, purpose="AES-CBC-PAD timing setup")
        try:
            iv, _ = input_random_bytes(rs.raw, rs.sh, 16, context=rs)
            plaintext = b"lucky13 timing probe " * 5  # 105 bytes (7 blocks of 16)
            valid_ct = encrypt_single(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CBC_PAD,
                plaintext,
                mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
            )
            assert len(valid_ct) % 16 == 0

            # Valid decrypts: CT with intact PKCS#7 padding. The valid
            # path MUST NOT raise — if it does, that is itself a finding
            # (and timing measurement of failures is meaningless).
            # Both legs time the module's C_Decrypt alone (see _timed_decrypt): timing the
            # recipe wrapper would charge the rejection path for harness session recovery
            # and manufacture a Lucky13 finding out of teardown cost.

            def valid_time() -> float:
                elapsed, rv = _timed_decrypt(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_CBC_PAD,
                    valid_ct,
                    mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
                )
                if rv != CKR_OK:
                    fail_if_code_calls_invalid(
                        rv,
                        "C_Decrypt",
                        label="AES-CBC-PAD valid decrypt",
                        mechanism="CKM_AES_CBC_PAD",
                    )
                    classify(
                        "not_operational",
                        kind="crypto",
                        label="AES-CBC-PAD valid decrypt",
                        operation="C_Decrypt",
                        mechanism="CKM_AES_CBC_PAD",
                        actual=rv,
                        summary=f"Valid CBC-PAD decrypt failed unexpectedly "
                        f"({ckr_name(rv)}) — timing comparison invalid",
                    )
                return elapsed

            # Invalid decrypts: a CONTROLLED guaranteed-invalid corpus. Flipping
            # the last byte of the penultimate ciphertext block flips the
            # final plaintext byte; the 105-byte probe plaintext ends in 0x07
            # PKCS#7 padding, so the flipped byte (0xF8) is invalid under any
            # pad length. Every sample is therefore known-invalid before it is
            # timed, and only expected rejections enter the timing comparison.
            # A CKR_OK acceptance is emitted separately as FAIL
            # accepted_invalid; unrelated CKRs stay adverse.
            invalid_path_codes = (
                "CKR_ENCRYPTED_DATA_INVALID",
                "CKR_DATA_INVALID",
                "CKR_DATA_LEN_RANGE",
            )

            def invalid_time() -> float:
                bad_ct = _invalidate_cbc_padding_byte(valid_ct)
                elapsed, rv = _timed_decrypt(
                    rs.raw,
                    rs.sh,
                    key,
                    CKM_AES_CBC_PAD,
                    bad_ct,
                    mech_param=mech_bytes(CKM_AES_CBC_PAD, iv),
                )
                if rv == CKR_OK:
                    classify(
                        "accepted_invalid",
                        kind="crypto",
                        label="AES-CBC-PAD guaranteed-invalid padding",
                        operation="C_Decrypt",
                        mechanism="CKM_AES_CBC_PAD",
                        actual="CKR_OK",
                        summary="AES-CBC-PAD accepted a guaranteed-invalid "
                        "padding (final 0x07 pad byte flipped to 0xF8): "
                        "CKR_OK on known-invalid input",
                    )
                if ckr_name(rv) not in invalid_path_codes:
                    classify(
                        "nonspec_reject",
                        label="AES-CBC-PAD corrupted decrypt",
                        operation="C_Decrypt",
                        mechanism="CKM_AES_CBC_PAD",
                        expected=invalid_path_codes,
                        actual=rv,
                        summary=f"Unexpected non-padding error on "
                        f"guaranteed-invalid CBC-PAD decrypt: {ckr_name(rv)} — "
                        f"timing comparison invalid",
                    )
                return elapsed

            valid_times, invalid_times = _time_in_turns(valid_time, invalid_time)
            ratio = _timing_ratio(valid_times, invalid_times)
            if ratio is not None:
                valid_usual = median(valid_times)
                invalid_usual = median(invalid_times)
                if ratio > 3.0:
                    from pkcs11_check.compliance import ComplianceLevel, note

                    note(
                        f"AES-CBC-PAD valid-vs-controlled-invalid decrypt "
                        f"latency ratio {ratio:.1f}x "
                        f"(median valid={valid_usual * 1000:.2f}ms, "
                        f"invalid={invalid_usual * 1000:.2f}ms); gross latency "
                        f"asymmetry is a hardening diagnostic only — "
                        f"exploitability is not established.",
                        ComplianceLevel.EXTENDED,
                        reference="Al Fardan & Paterson 'Lucky Thirteen' "
                        "(IEEE S&P 2013, CVE-2013-0169)",
                    )
        finally:
            destroy_quietly(rs.raw, rs.sh, key)
