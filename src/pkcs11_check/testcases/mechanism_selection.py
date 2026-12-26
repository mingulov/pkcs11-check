"""Scenario-aware mechanism selection primitives.

These helpers decide whether a mechanism entry is eligible for a semantic
scenario, and return structured reasons when it is rejected.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKF_SIGN,
    CKF_UNWRAP,
    CKF_VERIFY,
    CKF_WRAP,
)
from pkcs11_check.testcases.mechanism_registry import MechConfig

ScenarioName = Literal[
    "wrap_roundtrip",
    "encrypt_roundtrip",
    "encrypt_kat",
    "aead_roundtrip",
    "sign_verify_roundtrip",
    "multipart_encrypt_roundtrip",
    "multipart_sign_verify_roundtrip",
    "mac_kat",
]

WRAP_ROUNDTRIP: ScenarioName = "wrap_roundtrip"
ENCRYPT_ROUNDTRIP: ScenarioName = "encrypt_roundtrip"
ENCRYPT_KAT: ScenarioName = "encrypt_kat"
AEAD_ROUNDTRIP: ScenarioName = "aead_roundtrip"
SIGN_VERIFY_ROUNDTRIP: ScenarioName = "sign_verify_roundtrip"
MULTIPART_ENCRYPT_ROUNDTRIP: ScenarioName = "multipart_encrypt_roundtrip"
MULTIPART_SIGN_VERIFY_ROUNDTRIP: ScenarioName = "multipart_sign_verify_roundtrip"
MAC_KAT: ScenarioName = "mac_kat"

SelectionDetail = tuple[str, ...] | bool | str | None

_FLAG_VALUES: tuple[int, ...] = (
    int(CKF_ENCRYPT),
    int(CKF_DECRYPT),
    int(CKF_SIGN),
    int(CKF_VERIFY),
    int(CKF_WRAP),
    int(CKF_UNWRAP),
)

_FLAG_NAME_BY_VALUE: dict[int, str] = {
    0x00000100: "CKF_ENCRYPT",
    0x00000200: "CKF_DECRYPT",
    0x00000800: "CKF_SIGN",
    0x00002000: "CKF_VERIFY",
    0x00020000: "CKF_WRAP",
    0x00040000: "CKF_UNWRAP",
}


class _EntryLike(Protocol):
    mech_id: int
    mech_name: str
    flags: int
    config: MechConfig | None
    info_error: str | None
    info_ckrs: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class SelectionReason:
    """Structured explanation for a selection rejection."""

    code: str
    field: str
    expected: SelectionDetail = None
    actual: SelectionDetail = None
    missing: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SelectionDecision:
    """Outcome of a scenario selection attempt."""

    scenario: str
    selected: bool
    reasons: tuple[SelectionReason, ...] = ()

    def __bool__(self) -> bool:
        return self.selected

    @property
    def rejected(self) -> bool:
        return not self.selected


def _flag_names(mask: int) -> tuple[str, ...]:
    names: list[str] = []
    for bit in _FLAG_VALUES:
        if mask & bit:
            name = _FLAG_NAME_BY_VALUE.get(bit, f"0x{bit:08x}")
            names.append(name)
    return tuple(names)


def _missing_flag_reason(
    *, field: str, required_mask: int, actual_mask: int
) -> SelectionReason | None:
    missing_mask = required_mask & ~actual_mask
    if missing_mask == 0:
        return None
    return SelectionReason(
        code="missing_flags",
        field=field,
        expected=_flag_names(required_mask),
        actual=_flag_names(actual_mask),
        missing=_flag_names(missing_mask),
    )


def _unavailable_info_decision(
    entry: _EntryLike, scenario: str, required_mask: int = 0
) -> SelectionDecision | None:
    """Unknown flags rule out the scenario before vector or input checks.

    Flags that the module set in an otherwise unreliable answer are enough to run its
    tests; the unreliable answer itself is reported by the metadata tests.
    """
    known = entry.flags and not required_mask & ~entry.flags
    if entry.info_error is None or known:
        return None
    return SelectionDecision(
        scenario=scenario,
        selected=False,
        reasons=(
            SelectionReason(
                code=(
                    "info_unconfirmed"
                    if entry.info_ckrs and not any(entry.info_ckrs)
                    else "info_refused"
                ),
                field="info",
                expected="mechanism info available",
                actual=entry.info_error,
            ),
        ),
    )


def _info_unavailable(decision: SelectionDecision) -> bool:
    return any(reason.code in ("info_refused", "info_unconfirmed") for reason in decision.reasons)


def _select_required_flags(
    entry: _EntryLike, scenario: str, required_mask: int
) -> SelectionDecision:
    reasons: list[SelectionReason] = []
    unavailable = _unavailable_info_decision(entry, scenario, required_mask)
    if unavailable is not None:
        return unavailable
    config = entry.config
    if config is None:
        reasons.append(
            SelectionReason(
                code="missing_registry_config",
                field="config",
                expected="registry config",
                actual=None,
            )
        )

    reason = _missing_flag_reason(
        field="flags",
        required_mask=required_mask,
        actual_mask=int(entry.flags),
    )
    if reason is not None:
        reasons.append(reason)

    return SelectionDecision(
        scenario=scenario,
        selected=not reasons,
        reasons=tuple(reasons),
    )


def _retag_decision(decision: SelectionDecision, scenario: str) -> SelectionDecision:
    """Return a copy of a decision with a different scenario label."""

    return SelectionDecision(
        scenario=scenario,
        selected=decision.selected,
        reasons=decision.reasons,
    )


def wrap_roundtrip(entry: _EntryLike) -> SelectionDecision:
    """Select mechanisms that support wrap and unwrap semantics."""

    return _select_required_flags(entry, WRAP_ROUNDTRIP, int(CKF_WRAP) | int(CKF_UNWRAP))


def encrypt_roundtrip(entry: _EntryLike) -> SelectionDecision:
    """Select mechanisms that support encrypt and decrypt semantics."""

    unavailable = _unavailable_info_decision(entry, ENCRYPT_ROUNDTRIP)
    if unavailable is not None:
        return unavailable
    config = entry.config
    if config is not None and config.input_constraint == "none":
        return SelectionDecision(
            scenario=ENCRYPT_ROUNDTRIP,
            selected=False,
            reasons=(
                SelectionReason(
                    code="unsupported_input_constraint",
                    field="input_constraint",
                    expected="data-capable",
                    actual="none",
                ),
            ),
        )

    return _select_required_flags(entry, ENCRYPT_ROUNDTRIP, int(CKF_ENCRYPT) | int(CKF_DECRYPT))


def aead_roundtrip(entry: _EntryLike) -> SelectionDecision:
    """Select mechanisms for encryption whose ciphertext ends with an authentication tag."""
    decision = _retag_decision(encrypt_roundtrip(entry), AEAD_ROUNDTRIP)
    config = entry.config
    if _info_unavailable(decision) or (config is not None and config.auth_tag_included):
        return decision
    reason = SelectionReason(
        code="no_authentication_tag", field="auth_tag_included", expected=True, actual=False
    )
    return SelectionDecision(
        scenario=decision.scenario, selected=False, reasons=(*decision.reasons, reason)
    )


def encrypt_kat(entry: _EntryLike) -> SelectionDecision:
    """Admit Encrypt-only entries with a usable symmetric packaged answer."""
    decision = _select_required_flags(entry, ENCRYPT_KAT, int(CKF_ENCRYPT))
    if decision.rejected or int(entry.flags) & int(CKF_DECRYPT):
        # Keep established both-direction node IDs unchanged. The body still
        # distinguishes the absence of a packaged reference answer.
        return decision
    config = entry.config
    if (
        config is not None
        and not config.is_keypair
        and config.key_type is not None
        and config.vector_file
    ):
        from pkcs11_check.testcases.mechanism_vectors import (
            is_encrypt_kat_vector,
            load_positive_vectors,
        )

        if any(
            is_encrypt_kat_vector(row, int(entry.mech_id))
            for row in load_positive_vectors(config.vector_file)
        ):
            return decision
    return SelectionDecision(
        scenario=ENCRYPT_KAT,
        selected=False,
        reasons=(
            *decision.reasons,
            SelectionReason(
                code="no_usable_encrypt_vector",
                field="vector_file",
                expected="matching positive symmetric plaintext/ciphertext row",
                actual=config.vector_file if config is not None else None,
            ),
        ),
    )


def sign_verify_roundtrip(entry: _EntryLike) -> SelectionDecision:
    """Select mechanisms that support sign and verify semantics."""

    return _select_required_flags(entry, SIGN_VERIFY_ROUNDTRIP, int(CKF_SIGN) | int(CKF_VERIFY))


def multipart_encrypt_roundtrip(entry: _EntryLike) -> SelectionDecision:
    """Select mechanisms that can encrypt/decrypt in multi-part mode."""

    decision = _retag_decision(encrypt_roundtrip(entry), MULTIPART_ENCRYPT_ROUNDTRIP)
    if _info_unavailable(decision):
        return decision
    config = entry.config
    if config is None or config.multi_part_supported:
        return decision

    reasons = list(decision.reasons)
    reasons.append(
        SelectionReason(
            code="unsupported_multi_part",
            field="multi_part_supported",
            expected=True,
            actual=False,
        )
    )
    return SelectionDecision(
        scenario=decision.scenario,
        selected=False,
        reasons=tuple(reasons),
    )


def _has_usable_mac_vector(entry: _EntryLike) -> bool:
    """Whether the registry links a one-way MAC row this entry can answer.

    Symmetric mechanisms only: a keypair KAT needs its verify half, so it
    never qualifies here. A row is usable when it selects for this entry
    under the SAME numeric predicate the KAT body applies (aliases sharing
    an id match; unknown names never do) and carries both the fixture
    key and the expected MAC -- the same two fields the KAT body requires
    before importing. A missing file loads as no rows, never an error.
    """
    config = entry.config
    if config is None or config.is_keypair or not config.vector_file:
        return False
    from pkcs11_check.testcases.mechanism_vectors import (
        load_positive_vectors,
        vector_row_matches_mechanism,
    )

    return any(
        vector_row_matches_mechanism(row, int(entry.mech_id))
        and row.get("key_hex")
        and row.get("mac_hex")
        for row in load_positive_vectors(config.vector_file)
    )


def _has_usable_rsa_public_verify_vector(entry: _EntryLike) -> bool:
    config = entry.config
    if config is None or not config.is_keypair or not config.vector_file:
        return False
    from pkcs11_check.testcases.mechanism_vectors import (
        is_rsa_public_verify_vector,
        load_positive_vectors,
        vector_row_matches_mechanism,
    )

    return any(
        vector_row_matches_mechanism(row, int(entry.mech_id)) and is_rsa_public_verify_vector(row)
        for row in load_positive_vectors(config.vector_file)
    )


def mac_kat(entry: _EntryLike) -> SelectionDecision:
    """Select mechanisms whose known-answer operation is available.

    Two-way entries retain the traditional KAT admission. A sign-only entry
    needs a usable symmetric MAC row. A verify-only entry needs such a row or a
    stored RSA public verification answer. Neither broadens the round-trip selector.
    """

    decision = _select_required_flags(entry, MAC_KAT, int(CKF_SIGN))
    if decision.rejected:
        if (
            not _info_unavailable(decision)
            and int(entry.flags) & int(CKF_VERIFY)
            and (_has_usable_mac_vector(entry) or _has_usable_rsa_public_verify_vector(entry))
        ):
            return _select_required_flags(entry, MAC_KAT, int(CKF_VERIFY))
        return decision
    if int(entry.flags) & int(CKF_VERIFY):
        return decision
    if entry.config is not None and entry.config.is_keypair:
        reasons = (
            *decision.reasons,
            SelectionReason(
                code="asymmetric_requires_verify",
                field="flags",
                expected=_flag_names(int(CKF_SIGN) | int(CKF_VERIFY)),
                actual=_flag_names(int(entry.flags)),
                missing=("CKF_VERIFY",),
            ),
        )
        return SelectionDecision(scenario=MAC_KAT, selected=False, reasons=reasons)
    if _has_usable_mac_vector(entry):
        return decision
    config = entry.config
    reasons = (
        *decision.reasons,
        SelectionReason(
            code="no_usable_mac_vector",
            field="vector_file",
            expected="positive row with key_hex and mac_hex",
            actual=config.vector_file if config is not None else None,
        ),
    )
    return SelectionDecision(scenario=MAC_KAT, selected=False, reasons=reasons)


def multipart_sign_verify_roundtrip(entry: _EntryLike) -> SelectionDecision:
    """Select mechanisms that can sign/verify in multi-part mode."""

    decision = _retag_decision(sign_verify_roundtrip(entry), MULTIPART_SIGN_VERIFY_ROUNDTRIP)
    if _info_unavailable(decision):
        return decision
    config = entry.config
    if config is None or config.multi_part_supported:
        return decision

    reasons = list(decision.reasons)
    reasons.append(
        SelectionReason(
            code="unsupported_multi_part",
            field="multi_part_supported",
            expected=True,
            actual=False,
        )
    )
    return SelectionDecision(
        scenario=decision.scenario,
        selected=False,
        reasons=tuple(reasons),
    )


def select_for_scenario(
    entry: _EntryLike,
    scenario: ScenarioName | str,
) -> SelectionDecision:
    """Dispatch to the scenario-specific selector."""

    if scenario == WRAP_ROUNDTRIP:
        return wrap_roundtrip(entry)
    if scenario == ENCRYPT_ROUNDTRIP:
        return encrypt_roundtrip(entry)
    if scenario == ENCRYPT_KAT:
        return encrypt_kat(entry)
    if scenario == AEAD_ROUNDTRIP:
        return aead_roundtrip(entry)
    if scenario == SIGN_VERIFY_ROUNDTRIP:
        return sign_verify_roundtrip(entry)
    if scenario == MULTIPART_ENCRYPT_ROUNDTRIP:
        return multipart_encrypt_roundtrip(entry)
    if scenario == MULTIPART_SIGN_VERIFY_ROUNDTRIP:
        return multipart_sign_verify_roundtrip(entry)
    if scenario == MAC_KAT:
        return mac_kat(entry)
    raise ValueError(f"unknown scenario: {scenario}")
