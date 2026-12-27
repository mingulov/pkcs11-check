"""Effect-based mechanism operability probe (triage H2).

KAT runners used to xfail "advertised but not operational" mechanisms via
narrow per-CKR allowlists ({MECHANISM_INVALID, MECHANISM_PARAM_INVALID}); any
other clean error on a positive-op vector hard-failed, so a module returning
e.g. CKR_GENERAL_ERROR for a wholly non-operational mechanism produced
thousands of misleading failures (observed on some modules, e.g. AES-CCM), while widening the list
blindly could mask real breaks.

This module classifies by EFFECT instead: run ONE canonical known-answer
operation per (mechanism, direction) per process and reuse the verdict:

- ``OPERATIONAL``     canonical OK + correct output. The mechanism works;
                      vector failures stay findings. Only spec-legal
                      parameter-shape rejects remain xfail material.
- ``NOT_OPERATIONAL`` canonical clean CKR error, regardless of which defined
                      code. Advertised but not operational -> vector clean
                      errors xfail. No provider identity, no CKR allowlist.
                      ("Clean" means a defined CK_RV: ``_canonical_aead_probe``
                      maps an undefined CK_RV to WRONG_OUTPUT, never here, and
                      the central ``classify_kat_clean_error`` gate fails an
                      undefined CK_RV as a metadata self-contradiction before
                      any xfail route is consulted.)
- ``WRONG_OUTPUT``    canonical OK but WRONG output: a crypto break. Never
                      masks anything; vector errors stay findings. Also used
                      by ``_canonical_aead_probe`` when the canonical op
                      returns an undefined CK_RV, which must never read as
                      "not operational".
- ``INCONCLUSIVE``    the canonical op could not be staged (key import or
                      parameter packing failed). No mechanism evidence (the
                      import path may be broken, see triage H6) -> fall back
                      to the legacy param-shape rules.

Non-CKR exceptions from the probe or the vector are harness bugs and always
propagate. See the classification model's positive-op row.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import Enum
from typing import NoReturn

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw.recipes import session_reopen_requested
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    is_standard_ckr,
    is_vendor_defined_ckr,
)
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases._genuine_data import fail_if_called_invalid


class Operability(Enum):
    OPERATIONAL = "operational"
    NOT_OPERATIONAL = "not-operational"
    WRONG_OUTPUT = "wrong-output"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class OperabilityResult:
    status: Operability
    detail: str
    #: The refused request left its operation active, so the refusal of the control shows nothing.
    blocked: bool = False


# Request-shape rejects that remain xfail material when the probe is
# INCONCLUSIVE (no effect evidence; e.g. the import path is broken, see H6):
# the module cleanly refused THIS request shape (some modules reject certain CCM
# nonces; some implementations use ARGUMENTS_BAD for input-shape
# constraints). Data-verdict and generic-failure codes stay OUT (meta-test
# pinned): with no canonical evidence, blanket-xfailing those would have
# hidden the H6 mass-import failure. With an OPERATIONAL canonical, ANY clean
# CKR is the model's honest-deviation xfail and this set is not consulted.
PARAM_SHAPE_REJECTS: tuple[int, ...] = (
    CKR_ARGUMENTS_BAD,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)

_CACHE: dict[str, OperabilityResult] = {}


def probe_operability(key: str, probe: Callable[[], OperabilityResult]) -> OperabilityResult:
    """Run ``probe`` once per ``key`` per process and cache the verdict.

    ``key`` should name the mechanism, the relevant parameter class and the
    direction, e.g. ``"AES_CCM:encrypt"`` or ``"RSA_OAEP:sha512_224:decrypt"``.
    """
    if key not in _CACHE:
        result = probe()
        # A probe that a leaked operation blocked says nothing about the mechanism.
        if session_reopen_requested():
            return replace(result, blocked=True)
        _CACHE[key] = result
    return _CACHE[key]


def reset_operability_cache() -> None:
    """Test hook: forget cached probe verdicts."""
    _CACHE.clear()


def not_operational_reason(probe_key: str, detail: str) -> str:
    """Canonical advertised-but-not-operational wording, shared across suites.

    One wording per (mechanism, operation) probe key lets report readers group
    the claim-layer signal with its corroborating per-vector xfails.
    """
    return f"{probe_key}: advertised but not operational ({detail})"


def xfail_vacuous_reject(result: OperabilityResult, *, label: str) -> None:
    """Downgrade a negative-op "rejection" on a NOT_OPERATIONAL mechanism.

    The module refuses everything, so the invalid input was never evaluated;
    counting the rejection as pass asserts conformance that was never tested
    (gap-analysis leak 1). Returns normally for every other verdict --
    OPERATIONAL rejections are genuine passes and INCONCLUSIVE (staging
    failure, no mechanism evidence) keeps legacy rules.
    """
    if result.status is Operability.NOT_OPERATIONAL:
        from pkcs11_check.classification import classify

        classify(
            "not_operational",
            label=label,
            summary=(
                f"{label}: the refusal shows nothing, the mechanism does not work "
                f"({result.detail}); input never evaluated"
            ),
        )


def classify_kat_clean_error(
    exc: AssertionError,
    *,
    result: OperabilityResult,
    label: str,
    genuine: bool = True,
) -> NoReturn:
    """Classify a clean CKR raised by a positive KAT vector operation.

    Call from the runner's ``except AssertionError`` with the canonical-probe
    verdict for the same (mechanism, direction). Either xfails (recorded
    deviation) or re-raises ``exc`` (the finding stands). ``genuine`` is False for a
    vector with wrong data: only then may the module call the data invalid.
    """
    if not isinstance(exc, CkrAssertionError):
        # Not a module return code -- a harness/ctypes bug must never be
        # classified as "not operational".
        raise exc
    if not (is_standard_ckr(exc.rv) or is_vendor_defined_ckr(exc.rv)):
        # An undefined CK_RV is a return-value-contract violation, never a
        # clean refusal: it fails before any XFAIL route is consulted.
        fail_as(
            "self_contradiction",
            kind="metadata",
            label=label,
            actual=exc.rv,
            summary=f"{label}: rejected with undefined CK_RV {ckr_name(exc.rv)}",
        )
    if genuine:
        fail_if_called_invalid(exc, label=label)
    if result.blocked and result.status is Operability.NOT_OPERATIONAL:
        xfail_as(
            "honest_deviation",
            label=label,
            actual=exc.rv,
            summary=(
                f"{label}: this request cleanly rejected, and its operation stayed active, so "
                f"nothing shows whether the mechanism works otherwise; vector: {exc}"
            ),
        )
    if result.status is Operability.NOT_OPERATIONAL:
        xfail_as(
            "not_operational",
            label=label,
            actual=exc.rv,
            summary=f"{not_operational_reason(label, result.detail)}; vector: {exc}",
        )
    if result.status is Operability.OPERATIONAL:
        # Classification model, positive-op row: a defined clean error is an
        # honest deviation (the module refused; it produced no wrong crypto) ->
        # xfail. Wrong output, a crash, a self-contradiction and, above, a
        # verdict that genuine data is invalid fail.
        xfail_as(
            "honest_deviation",
            label=label,
            actual=exc.rv,
            summary=(
                f"{label}: mechanism operational but this request cleanly rejected "
                f"({result.detail}); vector: {exc}"
            ),
        )
    if result.status is Operability.INCONCLUSIVE and exc.rv in PARAM_SHAPE_REJECTS:
        # No effect evidence either way (canonical staging failed -- e.g. a
        # broken import path, triage H6). Keep the narrow legacy param-shape
        # classification; blanket-xfailing here would have hidden H6.
        xfail_as(
            "nonspec_reject",
            label=label,
            actual=exc.rv,
            summary=f"{label}: this parameter shape rejected ({result.detail}); vector: {exc}",
        )
    # INCONCLUSIVE with a non-shape code, or canonical WRONG_OUTPUT: surface it.
    raise exc
