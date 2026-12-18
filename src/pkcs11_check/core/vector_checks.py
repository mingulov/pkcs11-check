"""Keep prior positive vector checks across compatible changes of layout.

The prior file is a policy from a trusted merge, not replayed worker
evidence. Its digest detects damage, not an untrusted issuer. Neither
its masks nor the comparison participate in selection or dispatch.
"""

from __future__ import annotations

import hashlib
import json
import re
from bisect import bisect_left
from dataclasses import fields
from pathlib import Path
from typing import Any

from pkcs11_check.core.shard_plan import (
    MAX_ROSTER_LINES,
    ShardPlan,
    _canonical_bytes,
    _read_bundle_file,
    _strict_parse_json,
)

_FILENAME = "vector-checks.json"
_LIMIT = 1024 * 1024
_DIGESTS = ("plan_id", "transport_id", "coverage_sha256", "scope_sha256", "sha256")
_COLUMNS = {"schema", "admitted", "positive", "mask", *_DIGESTS}


def _scope(plan: ShardPlan) -> str:
    """Bind the verified execution domain, not how its plan was laid out."""
    # A verified vector plan never consumes file durations. An absent or
    # explicitly ignored timing receipt remains transport provenance; its
    # presence cannot change vector admission, execution or applicability.
    placement = {"plan_id", "transport_id", "shards", "vector_algorithm", "duration_history"}
    data = {f.name: getattr(plan, f.name) for f in fields(plan) if f.name not in placement}
    data.update(
        selection=plan.selection.to_dict(),
        capability_identity=plan.capability_identity.to_dict(),
    )
    # In particular, do not flatten the three rosters into a second large string.
    encoder = json.JSONEncoder(
        sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    digest = hashlib.sha256()
    for chunk in encoder.iterencode(data):
        digest.update(chunk.encode("utf-8"))
    return digest.hexdigest()


def _set(mask: bytes, i: int) -> bool:
    return bool(mask[i // 8] & (1 << (i % 8)))


def _load(path: Path) -> tuple[dict[str, Any], bytes, str]:
    if not path.name or not path.is_file():
        raise ValueError("expected a vector checks file")
    raw = _read_bundle_file(path.parent, path.name, _LIMIT)
    ref = _strict_parse_json(raw, "vector checks")
    if (
        not isinstance(ref, dict)
        or set(ref) != _COLUMNS
        or type(ref["schema"]) is not int
        or ref["schema"] != 1
        or type(ref["admitted"]) is not int
        or type(ref["positive"]) is not int
        or not 0 < ref["positive"] <= ref["admitted"] <= MAX_ROSTER_LINES
        or not isinstance(ref["mask"], str)
        or len(ref["mask"]) != 2 * ((ref["admitted"] + 7) // 8)
        or not re.fullmatch(r"[0-9a-f]+", ref["mask"])
        or not all(
            isinstance(ref[key], str) and re.fullmatch(r"[0-9a-f]{64}", ref[key])
            for key in _DIGESTS
        )
    ):
        raise ValueError("invalid vector checks schema")
    seal = ref.pop("sha256")
    if hashlib.sha256(_canonical_bytes(ref)).hexdigest() != seal:
        raise ValueError("vector checks digest mismatch")
    mask = bytes.fromhex(ref["mask"])
    bits = int.from_bytes(mask, "little")
    if bits.bit_length() > ref["admitted"] or bits.bit_count() != ref["positive"]:
        raise ValueError("invalid vector checks bitmap")
    return ref, mask, hashlib.sha256(raw).hexdigest()


class VectorChecks:
    """Opt-in bitmap over the verified, sorted admitted roster, not shard order."""

    def __init__(self, plan: ShardPlan, *, preserve: Path | None, record: bool) -> None:
        if not plan.vector_files:
            raise ValueError("vector checks require a vector plan")
        if plan.duration_history.status not in ("absent", "ignored"):
            raise ValueError("vector checks cannot compare a plan using file timing history")
        self.plan = plan
        self.record = record
        self.scope = _scope(plan)
        self.reference_sha256: str | None = None
        self.required: bytes | None = None
        self.prior = 0
        self.retained = 0
        self.observed = 0
        self.current = bytearray((len(plan.admitted) + 7) // 8)
        if preserve is not None:
            ref, mask, self.reference_sha256 = _load(preserve)
            self.prior = ref["positive"]
            if ref["scope_sha256"] == self.scope:
                files = set(plan.vector_files)
                if ref["admitted"] != len(plan.admitted) or any(
                    _set(mask, i) and node.partition("::")[0] not in files
                    for i, node in enumerate(plan.admitted)
                ):
                    raise ValueError("vector checks outside the declared roster")
                self.required = mask

    def observe(self, nodeid: str, row: dict[str, Any], *, positive: bool) -> None:
        """Called once per audited vector, including missing and incomplete owners."""
        i = bisect_left(self.plan.admitted, nodeid)
        if i == len(self.plan.admitted) or self.plan.admitted[i] != nodeid:
            raise ValueError("vector check outside plan")
        if self.required is not None:
            prior = _set(self.required, i)
            row["reference_positive"] = prior
            self.retained += int(prior and positive)
        if positive:
            self.current[i // 8] |= 1 << (i % 8)
        self.observed += 1

    def finish(self, staging: Path, coverage: dict[str, Any], *, accepted: bool) -> dict[str, Any]:
        positive = int.from_bytes(self.current, "little").bit_count()
        if self.observed != coverage["planned"] or positive != coverage["positive_checks"]:
            raise ValueError("vector checks disagree with measured coverage")
        comparing = self.required is not None
        if self.reference_sha256 is not None and not comparing:
            status = "incompatible"
        elif not accepted:
            status = "unaccepted"
        elif comparing and self.retained != self.prior:
            status = "lost"
        elif not positive:
            status = "no-positive"
        else:
            status = "preserved" if comparing else "recorded"
        # Missing, failed and unfinished attempts still carry their row facts,
        # but cannot establish an applicability delta between clean runs.
        measured = comparing and accepted
        satisfied = status in ("recorded", "preserved")
        written = None
        if self.record and satisfied:
            policy: dict[str, Any] = dict(
                schema=1,
                plan_id=self.plan.plan_id,
                transport_id=self.plan.transport_id,
                scope_sha256=self.scope,
                coverage_sha256=coverage["sha256"],
                admitted=len(self.plan.admitted),
                positive=positive,
                mask=self.current.hex(),
            )
            policy["sha256"] = hashlib.sha256(_canonical_bytes(policy)).hexdigest()
            data = _canonical_bytes(policy) + b"\n"
            if len(data) > _LIMIT:
                raise ValueError("vector checks file too large")
            (staging / _FILENAME).write_bytes(data)
            written = hashlib.sha256(data).hexdigest()
        return dict(
            schema=1,
            scope_sha256=self.scope,
            status=status,
            satisfied=satisfied,
            reference_sha256=self.reference_sha256,
            recorded_sha256=written,
            retained=self.retained if measured else None,
            lost=self.prior - self.retained if measured else None,
            gained=positive - self.retained if measured else None,
        )
