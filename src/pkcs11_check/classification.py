"""At-source test-outcome classification for pkcs11-check.

Tests emit a structured :class:`Classification` record at the moment they decide
``fail``/``xfail``/``pass``, instead of flattening everything into a free-text
``pytest.fail``/``pytest.xfail`` string.  This is the foundation of the migration
to at-source classification and is a sibling of :mod:`pkcs11_check.compliance`.

The model table is encoded once in :func:`derive_verdict`: given a provider-general
``reason`` (and an optional finding ``kind``) it returns the ``(outcome, severity)``
pair.  :func:`classify` is the emit API used by tests — it builds the record, stores
it in the per-test collector, and raises ``pytest.fail``/``pytest.xfail`` as needed.

Usage in tests::

    from pkcs11_check import classification as C

    C.classify("accepted_invalid", kind="crypto", label="RSA:decrypt",
               operation="C_Decrypt", expected=[CKR_ENCRYPTED_DATA_INVALID],
               actual=rv)
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Any, Literal, NamedTuple, NoReturn, cast

import pytest

from pkcs11_check.raw.rv import (
    CkrAssertionError,
    SizeAsked,
    answer_contradicts,
    calls_of_test,
    ckr_name,
    general_errors,
    is_undefined_ckr,
    is_vendor_defined_ckr,
    mechanisms_of_test,
    refusal_name,
    refused_mechanisms,
    refused_uses,
    unsupported_functions,
)
from pkcs11_check.raw.types_std import CKR_FUNCTION_NOT_SUPPORTED, CKR_MECHANISM_INVALID

Outcome = Literal["pass", "xfail", "fail"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

_REASON_OUTCOME: dict[str, Outcome] = {
    "wrong_result": "fail",
    "accepted_invalid": "fail",
    "self_contradiction": "fail",
    "oracle": "fail",
    "crash": "fail",
    "not_operational": "xfail",
    "nonspec_reject": "xfail",
    "honest_deviation": "xfail",
    "undeclared_capability": "xfail",  # over-advertised: performed more than advertised, benign
    "sanctioned_refusal": "pass",
    "unclassified": "fail",
    # Not a provider verdict: OUR code broke (GH #9/#11). Still a fail so it is loud and
    # can never pass silently, but reports must not count it against the module.
    "harness_error": "fail",
    # Attribution genuinely unresolved: a probe child exited without completing a
    # recognized protocol, so we know the measurement is missing but NOT whose fault that
    # is. Deliberately NOT a harness reason -- claiming "our bug" here suppressed real
    # provider findings (a module writing past a caller-declared output length reached the
    # report as a pkcs11-check defect, excluded from the provider's counts). It stays a
    # loud provider-side fail until something identifies the cause.
    # Exception (D5): a parent-side protocol parser may record this reason itself for an
    # UNEXPECTED provider CKR that leaves the required measurement incomplete, when
    # recorded BEFORE the parent selects or raises the terminal disposition verdict.
    # Expected CKRs keep their specific reasons regardless of timing.
    "probe_incomplete": "fail",
}

# Reasons that describe the harness rather than the module under test. Report surfaces
# use this to keep them out of provider finding counts.
#
# Membership is a POSITIVE claim that pkcs11-check itself is at fault, and it is costly:
# a reason in this set is removed from the provider fail total and severity sections
# (report/render.py), from the fail buckets (report/health.py), and from cross-provider
# correlation (report/correlate.py). Only add a reason here when the harness announced its
# own defect -- never on inference from an exit code we do not recognize. Unresolved
# attribution belongs in "probe_incomplete", which stays in the provider's counts.
HARNESS_REASONS = frozenset({"harness_error"})


def _severity(reason: str, kind: str | None) -> Severity:
    if reason == "wrong_result":
        return "CRITICAL" if kind == "crypto" else "MEDIUM"
    if reason in ("accepted_invalid", "self_contradiction"):
        return "CRITICAL" if kind in ("crypto", "policy") else "HIGH"
    if reason in ("oracle", "crash", "unclassified", "harness_error", "probe_incomplete"):
        return "HIGH"
    if reason in ("not_operational", "nonspec_reject", "honest_deviation", "undeclared_capability"):
        return "LOW"
    if reason == "sanctioned_refusal":
        return "INFO"
    # guards a reason present in _REASON_OUTCOME but missing a severity rule here
    raise ValueError(f"unknown reason: {reason!r}")


def derive_verdict(reason: str, kind: str | None) -> tuple[Outcome, Severity]:
    """Return the ``(outcome, severity)`` for a ``reason``/``kind`` pair.

    Raises ``ValueError`` for an unknown ``reason``.
    """
    if reason not in _REASON_OUTCOME:
        raise ValueError(f"unknown reason: {reason!r}")
    return _REASON_OUTCOME[reason], _severity(reason, kind)


@dataclass
class Classification:
    """A single at-source classification record emitted by a test."""

    reason: str
    outcome: str
    severity: str
    kind: str | None = None
    label: str = ""
    summary: str = ""
    operation: str | None = None
    mechanism: str | None = None
    expected_ckr: list[str] | None = None
    actual_ckr: str | None = None
    spec_ref: str = ""
    source: str | None = None
    vector_id: str | None = None
    params: dict[str, str] | None = None
    detail: dict[str, Any] | None = None
    #: What the module was asked and what it answered, see `call_facts`. The fields above are what
    #: the test says, and lists of known failures compare them. This one is only for reports.
    call: dict[str, Any] | None = None
    schema: int = 1


#: The most mechanisms that `call_facts` names.
_MOST_MECHANISMS = 8


def call_facts(rec: Classification, exc: BaseException | None) -> dict[str, Any] | None:
    """The module call that ``rec`` is about: ``function``, ``mechanism`` and ``answer``.

    Only what is certain. ``exc`` is the refusal that led to the record, if there is one.
    If the test names no function, a refusal is that of the only function that gave this code.
    Without a mechanism, ``mechanisms`` are those that the test had used until then.
    """
    from pkcs11_check.raw.api import ckm_name

    function, calls = rec.operation, calls_of_test.get(rec.operation or "", ())
    if isinstance(exc, CkrAssertionError) and exc.called is not None:
        if rec.actual_ckr in (None, ckr_name(exc.rv)):
            function, calls = exc.called, ((exc.mechanism, int(exc.rv)),)
    if function is None and rec.actual_ckr not in (None, "CKR_OK"):
        gave = [
            name
            for name, answers in calls_of_test.items()
            if any(ckr_name(rv) == rec.actual_ckr for _mechanism, rv in answers)
        ]
        if len(gave) == 1:
            function, calls = gave[0], calls_of_test[gave[0]]
    if rec.actual_ckr is not None:
        calls = tuple(call for call in calls if ckr_name(call[1]) == rec.actual_ckr)
    out: dict[str, Any] = {}
    if calls and function is not None:
        out["function"] = function
        if len({rv for _mechanism, rv in calls}) == 1:
            out["answer"] = ckr_name(calls[0][1])
        used = {mechanism for mechanism, _rv in calls}
        if len(used) == 1 and (mechanism := used.pop()) is not None:
            out["mechanism"] = ckm_name(mechanism)
    if "mechanism" not in out and mechanisms_of_test:
        out["mechanisms"] = [ckm_name(one) for one in list(mechanisms_of_test)[-_MOST_MECHANISMS:]]
    return out or None


#: Attribute of a record about CKR_MECHANISM_INVALID: the calls that it may be about. It is not
#: reported.
REFUSED_USES = "_pkcs11_check_refused_uses"
#: The same for CKR_FUNCTION_NOT_SUPPORTED: the functions that it may be about.
MISSING_FUNCTIONS = "_pkcs11_check_missing_functions"
#: The same for a refusal that may be about the size of a key: a `RefusedSize`.
REFUSED_SIZE = "_pkcs11_check_refused_size"


class RefusedSize(NamedTuple):
    """A refused call with a key of a known size."""

    asked: SizeAsked
    rv: int
    #: What an earlier file of the run must not have had accepted.
    unless_before: tuple[tuple[object, ...], ...]


# Global collector for the current test run.
_records: list[Classification] = []

# Params (curve/key-size/hash) attached to every classification from the current
# test; set once per test and cleared by clear() between tests.
_active_params: dict[str, str] | None = None

# Reproducer identity (vector file + case id) for the current vector-replay test;
# set once per test, inherited by every classify(), cleared by clear().
_active_source: str | None = None
_active_vector_id: str | None = None

# Operation identity (mechanism + C_* op) for the current test; set once, inherited by
# every classify() (incl. the not_operational/xfail paths), cleared by clear().
_active_mechanism: str | None = None
_active_operation: str | None = None
# Whether a PASS of this test implies the operation ran productively (returned CKR_OK).
# True only for positive/expect-success tests; a negative (rejection) vector passes WITHOUT
# any CKR_OK, so it must not count as a productive claim for the hollow-pass oracle.
_active_expect_success: bool = False


# Curve aliases: NIST P-* and ACVP ED-* names map to the canonical secp*/ed*
# forms, and all curves lower-case, so equivalent curves from different vector
# families share one report bucket instead of fragmenting.
_CURVE_ALIASES: dict[str, str] = {
    "p-192": "secp192r1",
    "p-224": "secp224r1",
    "p-256": "secp256r1",
    "p-256k": "secp256k1",
    "p-384": "secp384r1",
    "p-521": "secp521r1",
    "ed-25519": "ed25519",
    "ed-448": "ed448",
}

# Hash aliases: the CKM/CKK HMAC mechanism spellings map to the bare digest in the
# canonical dash form, so a digest named in HMAC form (SHA512_HMAC) and the same
# digest from an RSA/ECDSA vector (SHA-512) share one report bucket. Already-canonical
# dash forms (SHA-512, SHA3-256, SHA-512/256) only need lower-casing. The Wycheproof
# PBKDF2/PBES2 PRF spellings (hmacsha256 and siblings) name the same digests, so
# they join the table rather than fragmenting the hash histogram.
_HASH_ALIASES: dict[str, str] = {
    "sha_1_hmac": "sha-1",
    "sha224_hmac": "sha-224",
    "sha256_hmac": "sha-256",
    "sha384_hmac": "sha-384",
    "sha512_hmac": "sha-512",
    "sha512_224_hmac": "sha-512/224",
    "sha512_256_hmac": "sha-512/256",
    "sha3_224_hmac": "sha3-224",
    "sha3_256_hmac": "sha3-256",
    "sha3_384_hmac": "sha3-384",
    "sha3_512_hmac": "sha3-512",
    "hmacsha1": "sha-1",
    "hmacsha224": "sha-224",
    "hmacsha256": "sha-256",
    "hmacsha384": "sha-384",
    "hmacsha512": "sha-512",
}


def normalize_param(key: str, value: str) -> str:
    """Canonicalize a param value so equivalent forms share one report bucket.

    The single source of truth for param-value canonicalization, applied at emission
    (:func:`set_params`) and defensively in the report extractor. The high-cardinality
    discriminating axes - ``curve`` and ``hash`` - are normalized to one vocabulary;
    other keys (the ``*_bits`` sizes, ``mlkem``/``mldsa`` levels) are already consistent
    decimal/level strings and pass through unchanged.
    """
    if key == "curve":
        lowered = value.lower()
        return _CURVE_ALIASES.get(lowered, lowered)
    if key == "hash":
        lowered = value.lower()
        return _HASH_ALIASES.get(lowered, lowered)
    return value


def set_params(params: dict[str, str] | None) -> None:
    """Declare the discriminating params for the current test (curve/size/hash).

    Every classify() emitted afterwards inherits these unless it passes its own
    ``params``. Cleared per-test by clear(), so it cannot leak across tests.
    """
    global _active_params
    if params:
        cleaned = {k: normalize_param(k, v) for k, v in params.items() if v}
        _active_params = cleaned or None
    else:
        _active_params = None


def set_vector(source: str | None, vector_id: str | None) -> None:
    """Declare the reproducer identity (vector file + case id) for the current test.

    Every classify() afterwards inherits ``source``/``vector_id`` unless it passes its
    own. Set once per vector-replay test (e.g. by the autouse vector-context fixture);
    cleared by clear() so it cannot leak across tests.
    """
    global _active_source, _active_vector_id
    _active_source = source or None
    _active_vector_id = vector_id or None


def set_mechanism(
    mechanism: str | None, operation: str | None = None, *, expect_success: bool = False
) -> None:
    """Declare the operation identity (mechanism + C_* op) for the current test.

    Every classify() afterwards inherits ``mechanism``/``operation`` unless it passes
    its own. Set once per vector-replay test where the operation is constant, so the
    not_operational/xfail paths carry the mechanism; cleared by clear().

    ``expect_success`` declares that a PASS of this test requires ``operation`` to have
    run productively (returned CKR_OK) -- i.e. this is a positive vector. It gates the
    hollow-pass oracle's productive claim (``current_claimed_op``): a negative/rejection
    vector passes without any CKR_OK, so it must leave ``expect_success`` False (the
    default) and never count toward claimed_passes. It does NOT affect the ``operation``
    metadata carried on classify() records.
    """
    global _active_mechanism, _active_operation, _active_expect_success
    _active_mechanism = mechanism or None
    _active_operation = operation or None
    _active_expect_success = bool(expect_success) and _active_operation is not None


def record(rec: Classification) -> None:
    """Record a classification for the current test."""
    if rec.outcome == "xfail" and not hasattr(rec, REFUSED_USES) and _is_about_a_mechanism(rec):
        # The clean-up of the test may make more calls, so they are noted now.
        setattr(rec, REFUSED_USES, refused_uses(sys.exc_info()[1]))
    if rec.outcome == "xfail" and not hasattr(rec, MISSING_FUNCTIONS):
        setattr(rec, MISSING_FUNCTIONS, _missing_functions(rec))
    if rec.outcome == "xfail" and not hasattr(rec, REFUSED_SIZE):
        setattr(rec, REFUSED_SIZE, _refused_size(rec))
    if rec.call is None:
        rec.call = call_facts(rec, sys.exc_info()[1])
    _records.append(rec)


def _refused_size(rec: Classification) -> RefusedSize | None:
    """The refusal being handled, if ``rec`` is about it and the size of its key is known.

    Not if the test wanted a refusal: it names the codes that fit.
    """
    refused = sys.exc_info()[1]
    valid_request = rec.reason == "not_operational" or (
        rec.reason == "nonspec_reject" and not rec.expected_ckr
    )
    if not valid_request or not isinstance(refused, CkrAssertionError):
        return None
    if refused.key_size is None or refused.seen_accepted:
        return None
    if rec.actual_ckr not in (None, ckr_name(refused.rv)):
        return None
    return RefusedSize(refused.key_size, int(refused.rv), refused.unless_before)


def _is_about_a_mechanism(rec: Classification) -> bool:
    """Whether ``rec`` is about the code CKR_MECHANISM_INVALID.

    Some probes tell their parent only a text, which ends with the code.
    """
    if rec.actual_ckr is not None:
        return rec.actual_ckr == "CKR_MECHANISM_INVALID"
    if rec.reason != "not_operational":
        return False
    code = _code_of(sys.exc_info()[1], None)
    return (code is not None and code[0] == CKR_MECHANISM_INVALID) or rec.summary.endswith(
        ": CKR_MECHANISM_INVALID"
    )


def _missing_functions(rec: Classification) -> tuple[str, ...]:
    """The functions of this test that ``rec`` may be about, if it is about their absence.

    A record without a code tells it in its text. A text with another code beside it is
    about more than the missing function, and has to stay.
    """
    code, name = _code_of(sys.exc_info()[1], None), ckr_name(CKR_FUNCTION_NOT_SUPPORTED)
    if rec.actual_ckr is not None:
        is_about_it = rec.actual_ckr == name
    elif named := set(re.findall(r"CKR_[A-Z0-9_]+", rec.summary)):
        is_about_it = named == {name}
    else:
        is_about_it = code is not None and code[0] == CKR_FUNCTION_NOT_SUPPORTED
    if not is_about_it:
        return ()
    if rec.operation in unsupported_functions:
        return (rec.operation,)
    return tuple(sorted(unsupported_functions))


def raise_for_record(rec: Classification) -> NoReturn:
    """Raise the pytest outcome represented by an already-recorded classification.

    The record is deliberately not added to the collector here.  This is useful for
    wrappers that collect several semantic observations before choosing the strongest
    terminal outcome; tagging the exact exception lets the report hook distinguish that
    originating classification from an unrelated raw failure.
    """
    summary = rec.summary or rec.label or rec.reason
    try:
        if rec.outcome == "fail":
            pytest.fail(summary)
        if rec.outcome == "xfail":
            pytest.xfail(summary)
    except BaseException as exc:
        setattr(exc, "_pkcs11_check_classification", rec)
        raise
    raise ValueError(f"record is not terminating: {rec.outcome!r}")


#: Canonical deferred-record strength ranks, shared by every reducer.
#: Lifecycle and policy findings share one kind rank; kind-less and unknown
#: kinds rank below every known kind.
_OUTCOME_RANK = {"pass": 0, "xfail": 1, "fail": 2}
_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_KIND_RANK = {"metadata": 1, "lifecycle": 2, "policy": 2, "crypto": 3}


def _strength_key(record: Classification, index: int) -> tuple[int, int, int, int]:
    # Pass selection ignores severity/kind: a lone pass list keeps its first
    # record instead of ranking a kind="policy" pass above a kind-less one.
    if record.outcome == "pass":
        return (0, 0, 0, -index)
    return (
        _OUTCOME_RANK.get(record.outcome, 0),
        _SEVERITY_RANK.get(record.severity, 0),
        _KIND_RANK.get(record.kind or "", 0),
        -index,
    )


def strongest_record(records: list[Classification]) -> Classification | None:
    """Return the strongest deferred record under the canonical ordering.

    ``fail`` beats ``xfail`` beats ``pass``; severity breaks outcome ties,
    kind breaks severity ties, and the first occurrence breaks kind ties.
    Empty input returns ``None`` (preserving the callers' ``is not None``
    contract); a pass-only list returns its first record.
    """
    if not records:
        return None
    # max() keeps the first maximal element: full ties keep first occurrence,
    # and a pass-only list keeps its first record (pass keys ignore kind).
    return max(enumerate(records), key=lambda pair: _strength_key(pair[1], pair[0]))[1]


def raise_strongest(records: list[Classification]) -> None:
    """Raise the terminal outcome of the strongest deferred record.

    Empty and pass-only input return ``None`` and emit nothing
    (``raise_for_record`` rejects a pass record). Selection is pure: no
    record is added to the collector here.
    """
    strongest = strongest_record(records)
    if strongest is None or strongest.outcome == "pass":
        return None
    raise_for_record(strongest)


def get_records() -> list[Classification]:
    """Return all classification records collected so far."""
    return list(_records)


def current_operation() -> str | None:
    """The C_* operation the current test declared via set_mechanism(), or None.

    This is operation *metadata* (carried on classify() records regardless of outcome).
    For the hollow-pass oracle's productive claim, use current_claimed_op(), which is
    gated on expect_success. Cleared by clear() between tests."""
    return _active_operation


def current_claimed_op() -> str | None:
    """The operation a PASS of this test claims to have run productively (CKR_OK), or None.

    Returns the declared operation only when set_mechanism(..., expect_success=True) was
    used (a positive vector). Negative/rejection vectors return None so their passes do not
    inflate the hollow-pass oracle's claimed_passes. Cleared by clear() between tests."""
    return _active_operation if _active_expect_success else None


def clear() -> None:
    """Clear collected records and active context (call between tests)."""
    global _active_params, _active_source, _active_vector_id
    global _active_mechanism, _active_operation, _active_expect_success
    _records.clear()
    refused_mechanisms.clear()
    unsupported_functions.clear()
    general_errors.clear()
    calls_of_test.clear()
    mechanisms_of_test.clear()
    _active_params = None
    _active_source = None
    _active_vector_id = None
    _active_mechanism = None
    _active_operation = None
    _active_expect_success = False


def save_context() -> tuple[Any, ...]:
    """The active context, for :func:`restore_context`."""
    return (
        _active_params,
        _active_source,
        _active_vector_id,
        _active_mechanism,
        _active_operation,
        _active_expect_success,
    )


def restore_context(context: tuple[Any, ...]) -> None:
    """Set the active context back to a saved one. Records stay as they are."""
    global _active_params, _active_source, _active_vector_id
    global _active_mechanism, _active_operation, _active_expect_success
    (
        _active_params,
        _active_source,
        _active_vector_id,
        _active_mechanism,
        _active_operation,
        _active_expect_success,
    ) = context


def drop_records(records: list[Classification]) -> None:
    """Forget exactly these record objects, not others that compare equal."""
    dropped = {id(record) for record in records}
    _records[:] = [record for record in _records if id(record) not in dropped]


def serialize(records: list[Classification]) -> list[dict[str, Any]]:
    """Serialize classification records into JSON-safe artifact dicts."""
    return [asdict(r) for r in records]


def _hex(value: bytes | bytearray | memoryview) -> str:
    return value.hex() or "no bytes"


def _ckr_names(codes: object) -> list[str] | None:
    if codes is None:
        return None
    if isinstance(codes, int):
        return [ckr_name(codes)]
    if isinstance(codes, (bytes, bytearray, memoryview)):
        return [_hex(codes)]  # a value that was compared, and no list of codes
    if isinstance(codes, str):
        # A bare string is one symbolic name, not an iterable of characters.
        return [codes]
    items = cast("Iterable[object]", codes)
    return [ckr_name(c) if isinstance(c, int) else str(c) for c in items]


def _ckr_name(code: object) -> str | None:
    if code is None:
        return None
    if isinstance(code, (bytes, bytearray, memoryview)):
        return _hex(code)
    return ckr_name(code) if isinstance(code, int) else str(code)


def _template_summary(
    label: str, expected: list[str] | None, actual: str | None, reason: str
) -> str:
    head = label or reason
    if actual and expected:
        return f"{head}: expected {expected}, got {actual}"
    if actual:
        return f"{head}: got {actual}"
    if expected:
        return f"{head}: expected {expected}"
    return f"{head}: {reason}"


def classify(
    reason: str,
    *,
    kind: str | None = None,
    label: str = "",
    operation: str | None = None,
    mechanism: str | None = None,
    inherit_mechanism: bool = True,
    expected: object = None,
    actual: object = None,
    spec_ref: str | None = None,
    source: str | None = None,
    vector_id: str | None = None,
    params: dict[str, str] | None = None,
    summary: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    """Emit a classification: record it, then raise the matching pytest outcome.

    A number in ``actual``/``expected`` is a return code (resolved via ``ckr_name``).
    Anything else, such as a length, a handle or a state, is given as text
    (``f"{n} bytes"``), which passes through unchanged.  A ``fail`` raises ``pytest.fail`` and an
    ``xfail`` raises ``pytest.xfail``; ``pass`` returns normally.
    """
    rec = record_as(
        reason,
        kind=kind,
        label=label,
        operation=operation,
        mechanism=mechanism,
        inherit_mechanism=inherit_mechanism,
        expected=expected,
        actual=actual,
        spec_ref=spec_ref,
        source=source,
        vector_id=vector_id,
        params=params,
        summary=summary,
        detail=detail,
    )
    if rec.outcome in {"fail", "xfail"}:
        raise_for_record(rec)


def _contradicts(
    refused: BaseException | None, actual: object, operation: str | None
) -> str | None:
    """What the module did before, if the refusal being judged contradicts it."""
    # A vector that has to be refused, or may be: its data are no good data.
    wrong_data = _active_operation is not None and not _active_expect_success
    if not isinstance(refused, CkrAssertionError) and isinstance(actual, int):
        if wrong_data:
            return None
        by_name = operation is not None and operation.startswith("C_")
        return answer_contradicts(int(actual), operation if by_name else None)
    if not isinstance(refused, CkrAssertionError) or not refused.wanted_ok:
        return None
    if isinstance(actual, int):
        if int(actual) != refused.rv:
            return None
    # Without a code the record may be about another call than the one that was refused.
    elif operation is not None and operation not in (refused.operation, refused.called):
        return None
    if wrong_data:
        refused.had_wrong_data()
    # Last, because the verdict relies on the answer from here on.
    return refused.did_before if refused.contradicts else None


def _code_of(refused: BaseException | None, actual: object) -> tuple[int, str | None] | None:
    """The return code that a record is about and, if known, the function that returned it.

    A record without a code is about the refusal being handled, if there is one.
    """
    if actual is None and isinstance(refused, CkrAssertionError):
        return refused.rv, refused.called or refused.operation
    if isinstance(actual, int) and not isinstance(actual, bool):
        return actual, None
    return None


def record_wrong_step(
    reason: str, *, label: str, operation: str | None, actual: object, **more: Any
) -> None:
    """A step that a test needed on its way got a wrong answer, and the test goes on without it.

    The test is then a deviation, also if its end result is right. Said once in each test.
    """
    if not any((each.label, each.operation) == (label, operation) for each in get_records()):
        record_as(reason, label=label, operation=operation, actual=actual, **more)


def record_as(
    reason: str,
    *,
    kind: str | None = None,
    label: str = "",
    operation: str | None = None,
    mechanism: str | None = None,
    inherit_mechanism: bool = True,
    expected: object = None,
    actual: object = None,
    spec_ref: str | None = None,
    source: str | None = None,
    vector_id: str | None = None,
    params: dict[str, str] | None = None,
    summary: str | None = None,
    detail: dict[str, Any] | None = None,
) -> Classification:
    """Record a classification without raising its pytest outcome.

    An undefined return code is never an expected failure: a record with such a reason about
    one becomes a failure, whichever helper emits it. A vendor-defined code is named as such.
    """
    if params is None and _active_params is not None:
        params = dict(_active_params)
    if source is None:
        source = _active_source
    if vector_id is None:
        vector_id = _active_vector_id
    if mechanism is None and inherit_mechanism:
        mechanism = _active_mechanism
    if operation is None:
        operation = _active_operation
    refused = sys.exc_info()[1]
    # A module may dislike one request of a mechanism that works, but not break its own word.
    may_contradict = reason == "not_operational" or (
        reason == "honest_deviation" and getattr(refused, "broke_its_word", False)
    )
    before = _contradicts(refused, actual, operation) if may_contradict else None
    if before is not None:
        # "Advertised but not operational" is not what happened, whichever helper says it.
        reason, kind = "self_contradiction", "lifecycle"
        summary = f"{summary or label}; {before}"
    outcome, severity = derive_verdict(reason, kind)
    code, function = (outcome == "xfail" and _code_of(refused, actual)) or (None, None)
    from_vendor = code is not None and is_vendor_defined_ckr(code)
    if from_vendor:
        actual = code
    elif code is not None and is_undefined_ckr(code):
        actual = code
        reason, kind = "self_contradiction", "metadata"
        outcome, severity = derive_verdict(reason, kind)
        summary = (
            f"{summary or label}; {function or operation or 'the module'} returned the "
            f"undefined CK_RV {ckr_name(code)}"
        )
    expected_names = _ckr_names(expected)
    actual_name = _ckr_name(actual)
    if summary is None:
        summary = _template_summary(label, expected_names, actual_name, reason)
    if code is not None and from_vendor and refusal_name(code) not in summary:
        summary = f"{summary}; {refusal_name(code)}"
    if spec_ref is None:
        from pkcs11_check.spec_refs import lookup

        spec_ref = lookup(operation, mechanism, expected)
    rec = Classification(
        reason=reason,
        outcome=outcome,
        severity=severity,
        kind=kind,
        label=label,
        summary=summary,
        operation=operation,
        mechanism=mechanism,
        expected_ckr=expected_names,
        actual_ckr=actual_name,
        spec_ref=spec_ref or "",
        source=source,
        vector_id=vector_id,
        params=params,
        detail=detail,
    )
    record(rec)
    return rec


def fail_as(reason: str, **kw: Any) -> NoReturn:
    """Emit a ``fail`` classification; raises ``ValueError`` if *reason* is not a fail reason."""
    if derive_verdict(reason, kw.get("kind"))[0] != "fail":
        raise ValueError(f"fail_as requires a fail reason, got {reason!r}")
    classify(reason, **kw)
    raise AssertionError("unreachable: classify() with a fail reason must raise")


def xfail_as(reason: str, **kw: Any) -> NoReturn:
    """Emit an ``xfail`` classification.

    Raises ``ValueError`` if *reason* does not map to an xfail outcome.
    """
    if derive_verdict(reason, kw.get("kind"))[0] != "xfail":
        raise ValueError(f"xfail_as requires an xfail reason, got {reason!r}")
    classify(reason, **kw)
    raise AssertionError("unreachable: classify() with an xfail reason must raise")
