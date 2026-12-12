"""Finite child-side protocol adapters for missing PKCS#11 attributes."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any, Literal

from pkcs11_check.raw.metadata_std import ATTR_NAMES
from pkcs11_check.raw.recipes import read_attributes
from pkcs11_check.raw.types_std import CKA_EC_PARAMS, CKA_EC_POINT, CKA_MODULUS
from pkcs11_check.testcases._attribute_values import (
    MISSING_ATTRIBUTE,
    attr_or_record,
    delivery_unproved,
)

_RSA_CASES = frozenset(
    f"decrypt:{mechanism}:{variant}"
    for mechanism in ("pkcs", "oaep")
    for variant in ("random", "truncated", "extended", "all_zeros", "all_ff")
)
_EC_PROBE = "ecdh_aes_wrap_compressed_public_key_buffer_too_small"
_UAF_FACT_MAX_BYTES = 1024
_UAF_DIAGNOSTIC_MAX_CHARS = 256


def _emit_ec_attribute_fact(
    attribute: int,
    *,
    state: Literal["present", "unusable"],
    value: object,
) -> None:
    descriptor = _descriptor(attribute)
    value_type = type(value).__name__[:64]
    value_len = len(value) if isinstance(value, bytes) else None
    payload = {
        "schema": 1,
        "probe": _EC_PROBE,
        "event": "attribute",
        "operation": "C_GetAttributeValue",
        "attribute": descriptor,
        "state": state,
        "value_len": value_len,
    }
    if state == "unusable":
        payload["value_type"] = value_type
    print(f"EC_SETUP:{json.dumps(payload, separators=(',', ':'))}", flush=True)


def _descriptor(attribute: int) -> dict[str, int | str]:
    name = ATTR_NAMES.get(attribute)
    if name is None:
        raise ValueError(f"unknown PKCS#11 attribute ID: {attribute}")
    # The generated table contains a later duplicate for the legacy ECDSA alias;
    # the EC setup parent owns the canonical PKCS#11 spelling.
    if attribute == int(CKA_EC_PARAMS):
        name = "CKA_EC_PARAMS"
    return {"name": name, "id": attribute}


def emit_uaf_setup_fact(
    *,
    state: Literal["missing", "unusable", "read_error", "malformed_encoding", "invalid_point"],
    value: object = None,
    rv: int | None = None,
    diagnostic: str | None = None,
) -> None:
    """Emit one bounded terminal setup fact for the derive UAF child protocol."""
    payload: dict[str, object] = {
        "schema": 1,
        "probe": "derive",
        "event": "SETUP_ATTRIBUTE",
        "attribute": _descriptor(int(CKA_EC_POINT)),
        "state": state,
    }
    if state == "missing":
        payload.update(value_type=None, value_len=None)
    elif state == "unusable":
        payload.update(
            value_type=type(value).__name__[:64],
            value_len=len(value) if isinstance(value, bytes) else None,
        )
    elif state == "read_error":
        if isinstance(rv, bool) or not isinstance(rv, int) or rv == 0 or rv < 0:
            raise ValueError("UAF read-error fact requires a nonzero CK_RV integer")
        payload.update(operation="C_GetAttributeValue", rv=rv)
    elif state in {"malformed_encoding", "invalid_point"}:
        if not isinstance(diagnostic, str):
            raise TypeError("UAF point fact requires a diagnostic string")
        payload["diagnostic"] = diagnostic[:_UAF_DIAGNOSTIC_MAX_CHARS]
    else:
        raise ValueError(f"unknown UAF setup fact state: {state!r}")
    diagnostic_value = payload.get("diagnostic")
    if isinstance(diagnostic_value, str):
        diagnostic = diagnostic_value[:_UAF_DIAGNOSTIC_MAX_CHARS]
        while (
            len(
                json.dumps(payload | {"diagnostic": diagnostic}, separators=(",", ":")).encode(
                    "utf-8"
                )
            )
            > _UAF_FACT_MAX_BYTES
            and diagnostic
        ):
            diagnostic = diagnostic[:-1]
        payload["diagnostic"] = diagnostic
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(encoded) > _UAF_FACT_MAX_BYTES:
        raise ValueError("UAF setup fact exceeds bounded JSON size")
    print(f"UAF:{encoded.decode('utf-8')}", flush=True)


def emit_missing_attribute(
    attribute: int,
    *,
    protocol: Literal["RSA_ATTRIBUTE", "EC_SETUP", "UAF"],
    context: str,
    state: Literal[
        "missing", "unproved", "unusable", "read_error", "malformed_encoding", "invalid_point"
    ] = "missing",
    value: object = None,
    rv: int | None = None,
    diagnostic: str | None = None,
) -> None:
    """Emit one complete, protocol-specific fact for an omitted attribute."""
    if isinstance(attribute, bool) or not isinstance(attribute, int):
        raise TypeError("attribute must be a non-boolean integer")
    if not isinstance(context, str):
        raise TypeError("context must be a string")

    attribute_id = int(attribute)
    descriptor = _descriptor(attribute_id)
    if protocol == "RSA_ATTRIBUTE":
        if attribute_id != int(CKA_MODULUS) or context not in _RSA_CASES:
            raise ValueError("invalid RSA_ATTRIBUTE missing-attribute adapter")
        if state != "missing":
            # The RSA parent has no unproved state: fail loud rather
            # than misdescribing a doubted delivery as missing.
            raise ValueError(f"invalid RSA_ATTRIBUTE missing-attribute state: {state!r}")
        marker = "RSA_ATTRIBUTE"
        payload: dict[str, object] = {
            "schema": 1,
            "case": context,
            "operation": "C_GetAttributeValue",
            "attribute": descriptor,
            "state": "missing",
        }
    elif protocol == "EC_SETUP":
        if attribute_id not in {int(CKA_EC_POINT), int(CKA_EC_PARAMS)} or context != _EC_PROBE:
            raise ValueError("invalid EC_SETUP missing-attribute adapter")
        if state not in {"missing", "unproved"}:
            raise ValueError(f"invalid EC_SETUP missing-attribute state: {state!r}")
        marker = "EC_SETUP"
        payload = {
            "schema": 1,
            "probe": context,
            "event": "attribute",
            "operation": "C_GetAttributeValue",
            "attribute": descriptor,
            "state": state,
        }
    elif protocol == "UAF":
        if attribute_id != int(CKA_EC_POINT) or context != "derive":
            raise ValueError("invalid UAF missing-attribute adapter")
        if state == "unproved":
            # The UAF parent has no unproved state: fail loud rather
            # than misdescribing a doubted delivery as missing.
            raise ValueError("invalid UAF missing-attribute state: 'unproved'")
        emit_uaf_setup_fact(state=state, value=value, rv=rv, diagnostic=diagnostic)
        return
    else:
        raise ValueError(f"unknown missing-attribute protocol: {protocol!r}")

    print(f"{marker}:{json.dumps(payload, separators=(',', ':'))}", flush=True)


def read_required_attributes(
    raw: Any,
    sh: int,
    handle: int,
    attributes: Sequence[int],
    *,
    protocol: Literal["RSA_ATTRIBUTE", "EC_SETUP", "UAF"],
    context: str,
) -> tuple[Any, ...]:
    """Read required attributes in ONE call, emitting one child setup fact each.

    The single ``C_GetAttributeValue`` round trip keeps the parent-visible
    transcript atomic: an unexpected return code raises before ANY
    per-attribute fact is emitted, so an error record can never follow a
    fact for an attribute the failing call never requested. Results align
    with the requested order; each follows the singular contract below,
    except aggregate-refusal attribution: a paired read that observes an
    aggregate refusal re-reads each finite-length value singly on a call
    no sibling attributed via the sentinel (see ``read_attributes``) --
    proven values pass through, refused re-reads withhold with their
    own attributed record, and anything else unproven withholds with
    the aggregate CKR recorded as unattributed context rather than any
    attribute's cause. Under strict multi reads, a value the read left
    delivery-doubted emits an unproved fact (present but doubted)
    rather than a missing one.
    """
    requested = list(attributes)
    for attribute in requested:
        if isinstance(attribute, bool) or not isinstance(attribute, int):
            raise TypeError("attribute must be a non-boolean integer")
    attrs = read_attributes(raw, sh, handle, requested)
    # A child probe has no ambient mechanism to inherit (no set_mechanism in
    # _probes), so the record stays explicitly mechanism-free like the other
    # approved callers rather than inheriting whatever a parent left behind.
    # Multi reads are strict so an unproved delivery surfaces
    # verdict-visible; single reads keep the lenient contract.
    strict = len(requested) > 1
    results: list[Any] = []
    for attribute in requested:
        result = attr_or_record(
            attrs, attribute, label=context, inherit_mechanism=False, strict_delivery=strict
        )
        if result is MISSING_ATTRIBUTE:
            if strict and delivery_unproved(attrs, attribute):
                emit_missing_attribute(
                    attribute, protocol=protocol, context=context, state="unproved"
                )
            else:
                emit_missing_attribute(attribute, protocol=protocol, context=context)
            results.append(MISSING_ATTRIBUTE)
            continue
        if protocol == "EC_SETUP":
            if isinstance(result, bytes) and result:
                _emit_ec_attribute_fact(attribute, state="present", value=result)
                results.append(result)
                continue
            _emit_ec_attribute_fact(attribute, state="unusable", value=result)
            results.append(None)
            continue
        results.append(result)
    return tuple(results)


def read_required_attribute(
    raw: Any,
    sh: int,
    handle: int,
    attribute: int,
    *,
    protocol: Literal["RSA_ATTRIBUTE", "EC_SETUP", "UAF"],
    context: str,
) -> Any:
    """Read one required attribute, emitting the child setup fact when absent.

    Presence returns the provider value as-is, even a ``None`` one (EC
    callers additionally get a present/unusable setup fact). Absence --
    including a refused read, whose contradicted bytes are never surfaced --
    emits the protocol's missing fact and returns ``MISSING_ATTRIBUTE``, so
    callers can tell omission from a present ``None``. The presence check
    records through the shared helper; in a child probe that record dies
    with the process and the stdout fact is the parent-visible channel.
    """
    (result,) = read_required_attributes(
        raw, sh, handle, [attribute], protocol=protocol, context=context
    )
    return result
