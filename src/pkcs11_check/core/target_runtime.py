"""Private current-invocation target matching and continuity, not device attestation."""

from __future__ import annotations

import hmac
import json
import re
import secrets
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from pkcs11_check.core.loader import P11Module, RawSlot
from pkcs11_check.core.native_target_inventory import NativeMetadataApi, observe_target_metadata
from pkcs11_check.core.pkcs11_uri import SLOT_ID_BITS, format_pkcs11_uri, parse_pkcs11_uri
from pkcs11_check.core.target_selection import (
    ResolvedTarget,
    SlotObservation,
    TargetSelectionError,
    TargetSelector,
    TokenInventory,
    resolve_target,
)
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import UnconfirmedSlotListError, get_slot_ids
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_REMOVED,
    CKR_SLOT_ID_INVALID,
    CKR_TOKEN_NOT_PRESENT,
)

ABSENT_TARGET_CODES = frozenset(
    {int(CKR_DEVICE_REMOVED), int(CKR_SLOT_ID_INVALID), int(CKR_TOKEN_NOT_PRESENT)}
)


@dataclass(frozen=True, slots=True)
class PrivateTargetRequest:
    selector: TargetSelector = field(repr=False)
    key: bytes = field(repr=False)
    module: tuple[str, str, tuple[int, ...]] | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class PrivateTargetProof:
    slot_index: int
    raw_id: int
    fields: tuple[str, ...]
    binding: str = field(repr=False)


type ChildTarget = tuple[PrivateTargetRequest, PrivateTargetProof]


def private_target_request(selector: TargetSelector) -> PrivateTargetRequest:
    return PrivateTargetRequest(selector, secrets.token_bytes(32))


def _module_identity(module: Path, interface: str) -> tuple[str, str, tuple[int, ...]]:
    selected = module.resolve(strict=True)
    st = selected.stat()
    return (
        str(selected),
        interface,
        (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns),
    )


def bind_request_module(
    request: PrivateTargetRequest, module: Path, interface: str
) -> PrivateTargetRequest:
    try:
        return replace(request, module=_module_identity(module, interface))
    except OSError:
        raise ValueError("Cannot confirm the local target module") from None


def require_request_module(request: PrivateTargetRequest, module: Path, interface: str) -> None:
    if request.module is None:
        return
    try:
        current = _module_identity(module, interface)
    except OSError:
        current = None
    if current != request.module:
        raise ValueError("Bound target module or interface changed")


def observed_present_positions(module: P11Module) -> tuple[list[RawSlot | None], bool]:
    try:
        return [*module.get_slots(token_present=True)], True
    except UnconfirmedSlotListError as exc:
        if not exc.entries:
            raise
        return [RawSlot(i, module.raw) if i is not None else None for i in exc.entries], False


def observed_raw_positions(raw: RawPKCS11) -> tuple[Sequence[int | None], bool]:
    try:
        return get_slot_ids(raw, token_present=True), True
    except UnconfirmedSlotListError as exc:
        if not exc.entries:
            raise
        return exc.entries, False


def observe_inventory_for_selector(
    raw: NativeMetadataApi,
    positions: Sequence[int | None],
    selector: TargetSelector,
    *,
    complete: bool = True,
    include_firmware: bool = False,
) -> TokenInventory:
    rows: list[SlotObservation | None] = []
    uri = selector.uri
    ordinal = 0 if selector.slot is None else selector.slot
    query_slot = uri is not None and (
        uri.slot_description is not None or uri.slot_manufacturer is not None
    )
    for index, raw_id in enumerate(positions):
        if raw_id is None:
            rows.append(None)
            continue
        if (uri is None and index != ordinal) or (
            uri is not None and uri.slot_id is not None and raw_id != uri.slot_id
        ):
            rows.append(SlotObservation(raw_id))
            continue
        evidence = observe_target_metadata(
            raw, raw_id, include_slot=query_slot, include_firmware=include_firmware
        )
        if ABSENT_TARGET_CODES.intersection((*evidence.token_ckrs, *evidence.slot_ckrs)):
            rows.append(None)
            continue
        observed = dict(evidence.fields)
        rows.append(
            SlotObservation(
                raw_id=raw_id,
                token=observed.get("token"),
                serial=observed.get("serial"),
                manufacturer=observed.get("manufacturer"),
                model=observed.get("model"),
                slot_description=observed.get("slot-description"),
                slot_manufacturer=observed.get("slot-manufacturer"),
                token_firmware=evidence.token_firmware,
            )
        )
    return TokenInventory(tuple(rows), complete=complete)


def _digest(
    request: PrivateTargetRequest, observed: ResolvedTarget, fields: tuple[str, ...]
) -> str:
    values = observed.observation.attributes()
    uri = request.selector.uri
    data = json.dumps(
        [
            "pkcs11-check.private-target.v1",
            request.selector.slot,
            None if uri is None else format_pkcs11_uri(uri),
            request.module,
            observed.slot_index,
            observed.raw_id,
            [(name, values[name]) for name in fields],
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hmac.digest(request.key, data.encode("utf-8"), "sha256").hex()


def seal_target(request: PrivateTargetRequest, observed: ResolvedTarget) -> PrivateTargetProof:
    if request.selector != observed.selector:
        raise TargetSelectionError("changed", "Observation disagrees with the requested target")
    if not (observed.observation.token or observed.observation.serial):
        raise TargetSelectionError("unconfirmed", "Target identity fields are not confirmed")
    fields = tuple(sorted(observed.observation.attributes()))
    return PrivateTargetProof(
        observed.slot_index, observed.raw_id, fields, _digest(request, observed, fields)
    )


def verify_target(
    request: PrivateTargetRequest, proof: PrivateTargetProof, inventory: TokenInventory
) -> ResolvedTarget:
    try:
        now = resolve_target(request.selector, inventory)
    except TargetSelectionError:
        raise TargetSelectionError(
            "changed", "Bound target changed or is no longer confirmed"
        ) from None
    if (
        now.slot_index != proof.slot_index
        or now.raw_id != proof.raw_id
        or not (now.observation.serial or now.observation.token)
        or not set(proof.fields) <= now.observation.attributes().keys()
        or not hmac.compare_digest(proof.binding, _digest(request, now, proof.fields))
    ):
        raise TargetSelectionError("changed", "Bound target changed or is no longer confirmed")
    return now


TARGET_REQUEST_ENV = "PKCS11_CHECK_PRIVATE_TARGET_REQUEST"
TARGET_PROOF_ENV = "PKCS11_CHECK_PRIVATE_TARGET_PROOF"
TARGET_ATTEST_NONCE_ENV = "PKCS11_CHECK_PRIVATE_TARGET_ATTEST_NONCE"
TARGET_ATTEST_PATH_ENV = "PKCS11_CHECK_PRIVATE_TARGET_ATTEST_PATH"
_TARGET_FIELDS = frozenset(
    {"slot-id", "token", "serial", "model", "manufacturer", "slot-description", "slot-manufacturer"}
)
_HEX64 = re.compile(r"[0-9a-f]{64}")
_active_target: ContextVar[ChildTarget | None] = ContextVar("local_private_target", default=None)


def _child_transport(raw: str, keys: set[str]) -> dict[str, Any]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError
        return obj

    try:
        if len(raw) > 4096:
            raise ValueError
        obj = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(obj, dict) or obj.keys() != keys:
            raise ValueError
        return obj
    except (TypeError, ValueError, RecursionError):
        raise ValueError("Invalid private target transfer") from None


def encode_target_request(request: PrivateTargetRequest) -> str:
    uri = request.selector.uri
    return json.dumps(
        {
            "slot": request.selector.slot,
            "uri": None if uri is None else format_pkcs11_uri(uri),
            "key": request.key.hex(),
            "module": request.module,
        },
        separators=(",", ":"),
    )


def decode_target_request(raw: str) -> PrivateTargetRequest:
    row = _child_transport(raw, {"slot", "uri", "key", "module"})
    try:
        slot, uri, key, module = (row[k] for k in ("slot", "uri", "key", "module"))
        if slot is not None and (type(slot) is not int or not 0 <= slot <= 2**31 - 1):
            raise ValueError
        if uri is not None and not isinstance(uri, str):
            raise ValueError
        if not isinstance(key, str) or not _HEX64.fullmatch(key):
            raise ValueError
        selector = TargetSelector(slot=slot, uri=None if uri is None else parse_pkcs11_uri(uri))
        identity = None
        if module is not None:
            if (
                not isinstance(module, list)
                or len(module) != 3
                or not isinstance(module[0], str)
                or not Path(module[0]).is_absolute()
                or not isinstance(module[1], str)
                or not isinstance(module[2], list)
                or len(module[2]) != 5
                or any(type(value) is not int for value in module[2])
            ):
                raise ValueError
            identity = (module[0], module[1], tuple(module[2]))
        return PrivateTargetRequest(selector, bytes.fromhex(key), identity)
    except (TypeError, ValueError):
        raise ValueError("Invalid private target request") from None


def encode_target_proof(proof: PrivateTargetProof) -> str:
    return json.dumps(
        {
            "slot_index": proof.slot_index,
            "raw_id": proof.raw_id,
            "fields": proof.fields,
            "binding": proof.binding,
        },
        separators=(",", ":"),
    )


def decode_target_proof(raw: str) -> PrivateTargetProof:
    row = _child_transport(raw, {"slot_index", "raw_id", "fields", "binding"})
    slot, raw_id, fields, binding = (row[k] for k in ("slot_index", "raw_id", "fields", "binding"))
    if (
        type(slot) is not int
        or not 0 <= slot <= 2**31 - 1
        or type(raw_id) is not int
        or not 0 <= raw_id < (1 << SLOT_ID_BITS)
        or not isinstance(fields, list)
        or any(not isinstance(name, str) for name in fields)
        or not set(fields) <= _TARGET_FIELDS
        or fields != sorted(set(fields))
        or "slot-id" not in fields
        or not {"token", "serial"}.intersection(fields)
        or not isinstance(binding, str)
        or not _HEX64.fullmatch(binding)
    ):
        raise ValueError("Invalid private target proof")
    return PrivateTargetProof(slot, raw_id, tuple(fields), binding)


@contextmanager
def local_target_scope(request: PrivateTargetRequest, proof: PrivateTargetProof) -> Iterator[None]:
    handle = _active_target.set((request, proof))
    try:
        yield
    finally:
        _active_target.reset(handle)


def child_target_environment(
    base: Mapping[str, str],
    *,
    binding: ChildTarget | None = None,
    inherit_scope: bool = True,
) -> dict[str, str]:
    """Scrub private settings before adding explicit or allowed scoped authority."""
    reserved = {
        TARGET_REQUEST_ENV,
        TARGET_PROOF_ENV,
        TARGET_ATTEST_NONCE_ENV,
        TARGET_ATTEST_PATH_ENV,
    }
    result = {key: value for key, value in base.items() if key.upper() not in reserved}
    selected = binding
    if selected is None and inherit_scope:
        selected = _active_target.get()
    if selected is not None:
        result[TARGET_REQUEST_ENV] = encode_target_request(selected[0])
        result[TARGET_PROOF_ENV] = encode_target_proof(selected[1])
    return result


def read_child_target(env: Mapping[str, str]) -> ChildTarget | None:
    request, proof = env.get(TARGET_REQUEST_ENV), env.get(TARGET_PROOF_ENV)
    if request is None and proof is None:
        return None
    if request is None or proof is None:
        raise ValueError("Incomplete private target transfer")
    return decode_target_request(request), decode_target_proof(proof)


def check_child_target(
    raw: NativeMetadataApi,
    positions: Sequence[int | None],
    slot: int,
    binding: ChildTarget,
    *,
    complete: bool = True,
) -> ResolvedTarget:
    request, proof = binding
    if type(slot) is not int or slot != proof.slot_index:
        raise TargetSelectionError("changed", "Bound target ordinal disagrees with child")
    return verify_target(
        request,
        proof,
        observe_inventory_for_selector(raw, positions, request.selector, complete=complete),
    )
