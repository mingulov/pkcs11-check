"""Flush only explicitly selected public Profile observations before native gates."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal, TextIO

from pkcs11_check.core import module_end
from pkcs11_check.core.call_counters import CounterPersistenceError
from pkcs11_check.core.characterization.discovery import discovery_record
from pkcs11_check.core.characterization.fields import DIGEST_METADATA_MECHANISMS, read_fields
from pkcs11_check.core.characterization.inventory_capture import (
    InventoryTarget,
    capture_inventory,
    read_inventory,
    read_metadata,
)
from pkcs11_check.core.characterization.profile_selection import SESSION_INDEPENDENT_NODES
from pkcs11_check.core.loader import P11Module, load_module
from pkcs11_check.core.profile_budget import seconds_remaining
from pkcs11_check.core.second_token import PIN_ENVIRONMENT
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV, resolve_slot_id, slot_positions
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CK_INFO, CK_SLOT_INFO, CK_TOKEN_INFO


def capture_discovery(
    module: P11Module, module_path: Path, interface: str, slot: int, output: Path, nodes: list[str]
) -> None:
    """No login, session, object or crypto operations. Nothing here authorizes dispatch."""
    if not nodes or set(nodes) - SESSION_INDEPENDENT_NODES.keys() or slot < 0:
        raise ValueError("Invalid public Profile discovery request")
    with output.open("x", encoding="utf-8") as file:
        _capture(module, module_path, interface, slot, file, set(nodes))


def _capture(
    module: P11Module,
    module_path: Path,
    interface: str,
    slot: int,
    file: TextIO,
    requested: set[str],
) -> None:
    raw = module.raw

    def save(
        node: str, kind: Literal["field_evidence", "inventory"], receipt: dict[str, Any]
    ) -> None:
        row = discovery_record(node, kind, receipt)
        file.write(json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n")
        file.flush()

    # Isolate independent collection failures. An exception is never a CKR, absence,
    # completed test or assurance of privacy. Preserve earlier closed records.
    for node in sorted(requested):
        if (
            node.endswith("::test_library_version")
            and "C_GetInfo" in raw.available_function_names()
        ):
            save(node, "field_evidence", read_fields("C_GetInfo", CK_INFO, raw.C_GetInfo))

    if all(node.endswith("::test_library_version") for node in requested):
        return
    positions: Sequence[int | None] = []
    position_error: Exception | None = None
    selected: int | None = None
    try:
        positions = slot_positions(raw)
    except (CkrAssertionError, ValueError) as exc:
        position_error = exc
    else:
        try:
            selected = resolve_slot_id(positions, slot)
        except (ValueError, IndexError):
            pass
    if selected is not None:
        try:
            module.check_selected_slot(slot, selected)
        except ValueError:
            selected = None

    for node in sorted(requested):
        if selected is None:
            break
        if (
            node.endswith("::test_slot_metadata")
            and "C_GetSlotInfo" in raw.available_function_names()
        ):
            save(
                node,
                "field_evidence",
                read_fields(
                    "C_GetSlotInfo", CK_SLOT_INFO, lambda out: raw.C_GetSlotInfo(selected, out)
                ),
            )
        if (
            node.endswith("::test_token_metadata")
            and "C_GetTokenInfo" in raw.available_function_names()
        ):
            save(
                node,
                "field_evidence",
                read_fields(
                    "C_GetTokenInfo", CK_TOKEN_INFO, lambda out: raw.C_GetTokenInfo(selected, out)
                ),
            )

    def remembered_positions() -> list[int | None]:
        if position_error is not None:
            raise position_error
        return list(positions)

    inventory = next(
        (node for node in requested if node.endswith("::test_selected_slot_inventory")), None
    )
    if inventory:
        snap, _, _ = capture_inventory(
            module,
            module_path,
            interface,
            slot,
            lambda _: None,
            read_positions=remembered_positions,
        )
        save(inventory, "inventory", snap)

    if selected is None:
        return
    names = raw.available_function_names()
    wanted = [
        (node, m)
        for m in DIGEST_METADATA_MECHANISMS
        for node in requested
        if node.endswith(f"::test_advertised_digest_metadata[{m}]")
    ]
    if not wanted or not {"C_GetMechanismList", "C_GetMechanismInfo"} <= names:
        return
    target = InventoryTarget(raw, selected)
    try:
        ids = read_inventory(target)
    except CounterPersistenceError:
        raise
    except (CkrAssertionError, AssertionError, ValueError):
        return
    for node, mechanism in wanted:
        if ids is not None and int(mechanism) in ids:
            save(node, "field_evidence", read_metadata(target, int(mechanism))["evidence"])


def run_blocked_discovery(
    module: Path,
    interface: str,
    slot: int,
    expected_slot: int | None,
    timeout: int,
    target_binding: str | None = None,
) -> None:
    """Optional independent child after a cooperative refusal. Never retry authentication."""
    from pkcs11_check.core.characterization.discovery import discovery_request_args
    from pkcs11_check.core.preflight import preflight_child_env

    args = discovery_request_args()
    remaining = seconds_remaining()
    limit = min(float(timeout), remaining) if remaining is not None else float(timeout)
    if not args or limit <= 0:
        return
    env = {k: v for k, v in preflight_child_env(None).items() if k.upper() not in PIN_ENVIRONMENT}
    if target_binding is not None:
        env[TARGET_BINDING_ENV] = target_binding
    receipts = Path(args[1])
    env |= module_end.end_environment(receipts)
    returncode: int | None = None
    try:
        # The child's output is not authoritative. Only complete validated JSONL lines
        # can become evidence; the parent gate and exit status have already been decided.
        returncode = subprocess.run(
            [
                sys.executable,
                "-m",
                __name__,
                "--module",
                str(module),
                "--interface",
                interface,
                "--slot",
                str(slot),
                "--expected-slot",
                str(expected_slot if expected_slot is not None else -1),
                *args,
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=limit,
            check=False,
        ).returncode
    except (OSError, subprocess.TimeoutExpired):
        pass
    end = module_end.take_end(receipts, returncode, limit)
    if end.step is not None and end.text is not None:
        text = f"the module {end.text}, after the isolated public discovery was complete."
    elif returncode is None:
        text = "isolated public discovery interrupted; retaining completed receipts."
    elif returncode:
        text = "isolated public discovery incomplete; retaining completed receipts."
    else:
        return
    print(f"Profile: {text}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Isolated credential-free metadata after a blocked Profile"
    )
    parser.add_argument("--module", type=Path, required=True)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--slot", type=int, required=True)
    parser.add_argument("--expected-slot", type=int, required=True)
    parser.add_argument("--profile-discovery-path", type=Path, required=True)
    parser.add_argument("--profile-discovery-node", action="append", required=True)
    args = parser.parse_args()
    if args.slot < 0 or set(args.profile_discovery_node) - SESSION_INDEPENDENT_NODES.keys():
        parser.error("invalid metadata request")
    module_end.begin()
    mod = module_end.to_close(load_module(args.module, interface=args.interface))
    # A missing original selection is represented by -1 (never a CK_SLOT_ID).
    # If a token appeared meanwhile it is not the selected customer target.
    mod.bound_slot = (args.slot, args.expected_slot)
    capture_discovery(
        mod,
        args.module,
        args.interface,
        args.slot,
        args.profile_discovery_path,
        args.profile_discovery_node,
    )
    module_end.close()


if __name__ == "__main__":
    main()
