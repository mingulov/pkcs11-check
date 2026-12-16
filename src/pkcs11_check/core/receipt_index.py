"""Bind supplied artifacts to an optional, independent operator receipt set.

This is not a queue, lease algorithm or retry selector. An external controller
can supply a frozen index naming the one authorized attempt per shard. The
checker still requires every admitted case, parses each receipt strictly, and
validates the evidence. A missing row is not a representation of missing work.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from pkcs11_check.core.shard_execution import ShardReceiptV2, validate_bounded_id
from pkcs11_check.core.shard_plan import ShardPlan, _require_sha256, _strict_parse_json

_LIMIT = 1024 * 1024
_FIELDS = frozenset({"schema", "plan_id", "transport_id", "shards"})
_COLUMNS = frozenset({"shard_id", "attempt_id", "resource_id", "receipt_sha256"})


def _rows(path: Path, plan: ShardPlan) -> tuple[list[Any], str]:
    if not path.is_file():
        raise ValueError("expected a receipt index file")
    with path.open("rb") as stream:
        raw = stream.read(_LIMIT + 1)
    if len(raw) > _LIMIT:
        raise ValueError("receipt index exceeds 1 MiB")
    obj = _strict_parse_json(raw, "receipt index")
    if (
        not isinstance(obj, dict)
        or set(obj) != _FIELDS
        or type(obj["schema"]) is not int
        or obj["schema"] != 1
        or obj["plan_id"] != plan.plan_id
        or obj["transport_id"] != plan.transport_id
    ):
        raise ValueError("receipt index requires schema 1 and matching plan and transport")
    rows = obj["shards"]
    if not isinstance(rows, list) or len(rows) != len(plan.shards):
        raise ValueError("receipt index requires one row per planned job")
    return rows, hashlib.sha256(raw).hexdigest()


def receipt_set(
    plan: ShardPlan,
    observed: dict[int, tuple[Path, ShardReceiptV2]],
    digests: dict[int, str],
    index: Path | None,
) -> dict[str, Any]:
    """Reconcile the scheduler-side index, never excluding submitted evidence."""
    count = len(plan.shards)
    if digests.keys() != observed.keys() or not set(observed).issubset(range(count)):
        raise ValueError("unexpected receipt identities")
    if index is None:
        return dict(
            schema=1,
            transport_id=plan.transport_id,
            index_sha256=None,
            counts=dict(planned=count, supplied=len(observed), issued=None, sealed=None),
            not_issued=[],
            no_receipt=[],
            not_supplied=[],
        )
    rows, index_digest = _rows(index, plan)
    seen: set[int] = set()
    attempts: set[str] = set()
    resources: set[str] = set()
    sealed: set[str] = set()
    unissued = []
    waiting = []
    absent = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != _COLUMNS:
            raise ValueError("unexpected receipt index fields")
        i = row["shard_id"]
        if type(i) is not int or i not in range(count) or i in seen:
            raise ValueError("unknown or repeated planned job in receipt index")
        seen.add(i)
        a, r, h = row["attempt_id"], row["resource_id"], row["receipt_sha256"]
        if a is None:
            if r is not None or h is not None or i in observed:
                raise ValueError(f"unissued receipt index row contradicts shard {i}")
            unissued.append(i)
            continue
        a = validate_bounded_id(a, "receipt index attempt")
        r = validate_bounded_id(r, "receipt index resource")
        if a in attempts or r in resources:
            raise ValueError("receipt index requires unique attempt and resource IDs")
        attempts.add(a)
        resources.add(r)
        if h is None:
            if i in observed:
                raise ValueError(f"no receipt was committed for supplied shard {i}")
            waiting.append(i)
            continue
        h = _require_sha256(h, "expected receipt digest")
        if h in sealed:
            raise ValueError("duplicate receipt index digest")
        sealed.add(h)
        if i not in observed:
            absent.append(i)
            continue
        rec = observed[i][1]
        if (rec.attempt_id, rec.resource_id, digests[i]) != (a, r, h):
            raise ValueError(f"receipt index mismatch for shard {i}")
    return dict(
        schema=1,
        transport_id=plan.transport_id,
        index_sha256=index_digest,
        counts=dict(
            planned=count, supplied=len(observed), issued=len(attempts), sealed=len(sealed)
        ),
        not_issued=sorted(unissued),
        no_receipt=sorted(waiting),
        not_supplied=sorted(absent),
    )
