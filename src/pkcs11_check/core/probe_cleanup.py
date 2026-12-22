"""Bound the initialization lifetime of a single read-only helper process."""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core.call_counters import CounterPersistenceError, counted_bucket
from pkcs11_check.core.loader import P11Module
from pkcs11_check.raw.types_std import CKR_OK

CHECKPOINT_ID_ENV = "PKCS11_CHECK_HELPER_CHECKPOINT_ID"
_MAX_CHECKPOINT_BYTES = 8 * 1024 * 1024


def checkpoint_id_for_child(env: dict[str, str]) -> str:
    checkpoint_id = uuid.uuid4().hex
    env[CHECKPOINT_ID_ENV] = checkpoint_id
    return checkpoint_id


def pending_cleanup() -> dict[str, Any]:
    return {"status": "pending", "checkpoint_id": os.environ.get(CHECKPOINT_ID_ENV)}


def read_pending_checkpoint(path: Path, checkpoint_id: str) -> dict[str, Any] | None:
    """Only usable after a reaped failure and only as non-admitting evidence."""
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with path.open("rb") as stream:
            raw = stream.read(_MAX_CHECKPOINT_BYTES + 1)
        if len(raw) > _MAX_CHECKPOINT_BYTES:
            return None
        payload = json.loads(raw)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(payload, dict) or payload.get("status") != "error":
        return None
    cleanup = payload.get("helper_cleanup")
    if (
        payload.get("reason") != "helper_finalize_pending"
        or not isinstance(cleanup, dict)
        or cleanup.get("status") != "pending"
        or cleanup.get("checkpoint_id") != checkpoint_id
    ):
        return None
    return {**payload, "helper_cleanup": {k: v for k, v in cleanup.items() if k != "checkpoint_id"}}


@dataclass
class ProbeLifetime:
    """The helper owns only the initialization actually returned as its own."""

    module: P11Module | None = None

    @property
    def owns_initialization(self) -> bool:
        return self.module is not None and getattr(self.module, "owns_initialization", None) is True

    def finish(self) -> dict[str, Any] | None:
        if not self.owns_initialization:
            return None
        module, self.module = self.module, None
        assert module is not None
        try:
            with counted_bucket("module_init"):
                rv = int(module.raw.C_Finalize(None))
        except CounterPersistenceError as exc:
            return {"status": "failed", "counter_error": str(exc)}
        except Exception as exc:  # noqa: BLE001 -- retain observation on any cleanup failure
            return {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}
        return {"status": "verified" if rv == int(CKR_OK) else "failed", "rv": rv}


def with_cleanup(payload: dict[str, Any], outcome: dict[str, Any]) -> dict[str, Any]:
    info = {
        **outcome,
        "probe_status": payload["status"],
        "probe_reason": payload.get("reason"),
        "probe_error": payload.get("error"),
    }
    result = {**payload, "helper_cleanup": info}
    match outcome["status"]:
        case "pending":
            result.update(
                status="error", reason="helper_finalize_pending", error="C_Finalize unconfirmed"
            )
        case "failed":
            if "counter_error" in outcome:
                result.update(
                    status="error",
                    reason="counter_persistence",
                    error=f"call-counter persistence failed: {outcome['counter_error']}",
                )
            else:
                detail = outcome.get("error") or f"0x{outcome['rv']:08x}"
                result.update(
                    status="error",
                    reason="helper_finalize_failed",
                    error=f"C_Finalize failed: {detail}",
                )
    if outcome["status"] != "verified" and "profile_discovery_blocked" in result:
        # A cleanup failure is not a cooperative slot refusal that qualifies
        # launching another native discovery child on the same target.
        result["profile_discovery_blocked"] = False
    return result
