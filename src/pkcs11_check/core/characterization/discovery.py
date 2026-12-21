"""Provider-independent contract for records saved during native preflight."""

import os
import tempfile
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pkcs11_check.core.characterization.codec import (
    ProfileError,
    canonical,
    decode,
    open_regular,
    read_file,
)
from pkcs11_check.core.characterization.fields import field_node, valid_fields
from pkcs11_check.core.characterization.inventory import inventory_node, valid_inventory
from pkcs11_check.core.characterization.profile_selection import (
    SESSION_INDEPENDENT_NODES,
    profile_node,
)

DISCOVERY_RECORD = "ProfileDiscovery"
DISCOVERY_SCHEMA = "pkcs11-check/profile-discovery/1"
_HEADER = {"$report_type", "schema", "phase", "nodeid"}


def valid_discovery_record(row: object) -> bool:
    """Preflight only reports exact metadata selectors; never a test result."""
    if not isinstance(row, dict):
        return False
    node = row.get("nodeid")
    if (
        row.get("$report_type") != DISCOVERY_RECORD
        or row.get("schema") != DISCOVERY_SCHEMA
        or row.get("phase") != "discovery"
        or not isinstance(node, str)
        or node not in SESSION_INDEPENDENT_NODES
    ):
        return False
    if row.keys() == _HEADER | {"field_evidence"}:
        fields = row["field_evidence"]
        return valid_fields(fields) and field_node(node, fields["operation"])
    if row.keys() == _HEADER | {"inventory"}:
        inventory = row["inventory"]
        return (
            inventory_node(node)
            and valid_inventory(inventory)
            and inventory["user_authenticated"] is False
        )
    return False


def discovery_record(
    node: str, kind: Literal["field_evidence", "inventory"], receipt: dict[str, Any]
) -> dict[str, Any]:
    """Build an allowlisted preflight receipt without any pytest outcome."""
    row = {
        "$report_type": DISCOVERY_RECORD,
        "schema": DISCOVERY_SCHEMA,
        "phase": "discovery",
        "nodeid": node,
        kind: receipt,
    }
    if not valid_discovery_record(row):
        raise ValueError("Invalid Profile preflight discovery receipt")
    return row


_MAX_RECEIPT_BYTES = 16 * 1024**2
_MAX_RECEIPT_ROWS = 128
_NATIVE_DISCOVERY: ContextVar["DiscoveryRequest | None"] = ContextVar(
    "native_profile_discovery", default=None
)


@dataclass(frozen=True)
class DiscoveryRequest:
    """One explicitly planned metadata scope and its fresh, private child receipt."""

    path: Path
    nodes: tuple[str, ...]

    def fold_if_no_attempts(self, report: Path) -> int:
        """Atomically append the completed prefix only to a run with no regular phases."""
        if not self.path.exists():
            return 0
        prefix: bytes | None = None
        original = None
        if report.exists() or report.is_symlink():
            original = report.lstat()
            # Healthy runs can be large. Return at the first literal native phase
            # without copying or even reading the rest of the report.
            with open_regular(report) as stream:
                size = 0
                while line := stream.readline(_MAX_RECEIPT_BYTES + 1):
                    size += len(line)
                    if size > _MAX_RECEIPT_BYTES:
                        raise ProfileError("Native framing exceeds the discovery fold limit.")
                    if not line.strip():
                        continue
                    row = decode(line)
                    if (
                        row.get("$report_type") == "TestReport"
                        and row.get("when") in ("setup", "call", "teardown")
                        and isinstance(row.get("nodeid"), str)
                    ):
                        return 0
                stream.seek(0)
                prefix = stream.read(_MAX_RECEIPT_BYTES + 1)
        folded: list[bytes] = []
        raw = read_file(self.path, _MAX_RECEIPT_BYTES)
        for line in raw.splitlines(keepends=True):
            if not line.endswith(b"\n"):
                break  # An interrupted child can leave one torn final row.
            if not line.strip():
                continue
            row = decode(line)
            if not valid_discovery_record(row) or row["nodeid"] not in self.nodes:
                raise ProfileError("Preflight discovery receipt does not match the planned scope.")
            folded.append(canonical(row) + b"\n")
            if len(folded) > _MAX_RECEIPT_ROWS:
                raise ProfileError("Preflight discovery contains too many receipt rows.")
        if not folded:
            return 0

        temporary: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(mode="wb", dir=report.parent, delete=False) as out:
                temporary = Path(out.name)
                if prefix:
                    out.write(prefix)
                    if not prefix.endswith(b"\n"):
                        out.write(b"\n")
                out.writelines(folded)
            if original is not None:
                current = report.lstat()
                if (
                    not os.path.samestat(original, current)
                    or original.st_size != current.st_size
                    or original.st_mtime_ns != current.st_mtime_ns
                    or original.st_ctime_ns != current.st_ctime_ns
                ):
                    raise ProfileError("Native report changed before the discovery fold.")
            elif report.exists() or report.is_symlink():
                raise ProfileError("Native report appeared before the discovery fold.")
            os.replace(temporary, report)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        return len(folded)


@contextmanager
def profile_discovery_scope(
    run_dir: Path, nodes: Iterable[str]
) -> Iterator[DiscoveryRequest | None]:
    """Arm safe metadata discovery for this Profile invocation only."""
    exact = tuple(sorted({profile_node(node) for node in nodes} & SESSION_INDEPENDENT_NODES.keys()))
    request = DiscoveryRequest(run_dir / "preflight-profile.jsonl", exact) if exact else None
    token = _NATIVE_DISCOVERY.set(request)
    try:
        yield request
    finally:
        _NATIVE_DISCOVERY.reset(token)


def discovery_request_args() -> list[str]:
    """Return bounded child argv for the configured exact metadata cases, nothing else."""
    request = _NATIVE_DISCOVERY.get()
    if request is None:
        return []
    args = ["--profile-discovery-path", str(request.path)]
    for node in request.nodes:
        args.extend(("--profile-discovery-node", node))
    return args
