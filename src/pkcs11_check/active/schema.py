"""In-memory shapes of validated active receipts; wire input remains untrusted.

JSON display projections are deliberately open. Operation observations and
continuation identities are fixed shapes, with None distinct from CKR_OK.
"""

from collections.abc import Callable
from typing import Any, Literal, NotRequired, TypedDict

type Document = dict[str, Any]  # Presentation only, not a validated receipt.
type Emit = Callable[[list[object]], None]
type Strategy = Literal["static", "breadth"]
type Pins = tuple[tuple[int, str], ...]


class Parameters(TypedDict):
    mechanism: int
    params: str
    session: str
    fixture: str
    segments: list[int]


class Call(TypedDict):
    i: int
    fn: str
    rv: int | None


class Oracle(TypedDict):
    kind: str
    id: str
    matched: bool | None


class Attempt(TypedDict):
    ordinal: int
    case_id: str
    effective: Parameters
    calls: list[Call]
    oracle: Oracle
    status: str
    complete: bool


class Held(TypedDict):
    case_id: str
    reason: str


class Continuation(TypedDict):
    journal_sha256: str
    reported_run_id: str
    not_repeated: dict[str, str]
    uncertain_tail: NotRequired[str]
    ancestry_uncertain: NotRequired[bool]


class Budget(TypedDict):
    seconds: int
    case_limit: int
    strategy: Strategy
    mechanism_info_limit: NotRequired[int]
    mechanism_info_ids: NotRequired[list[int]]


class InfoRecord(TypedDict):
    mechanism: int
    rv: int | None
    fields: list[int] | None


class Table(TypedDict):
    inspected: list[str]
    null: list[str]


class Recovery(TypedDict):
    journal_sha256: str
    verified_prefix_bytes: int
    total_bytes: int
    journal_format: str


class Profile(TypedDict):
    schema: str
    catalog: str
    producer: dict[str, str]
    evidence_origin: str
    run_id: str
    module_sha256: str | None
    fixture: str | None
    slot_index: int
    mode: str
    interface: str | None
    budget: Budget
    present_slot_count: int | None
    advertised: list[int] | None
    lifecycle: dict[str, int | str | list[int]]
    attempts: list[Attempt]
    not_attempted: list[Held]
    status: str
    stop_reason: str | None
    mechanism_info: NotRequired[list[InfoRecord]]
    selected_table: NotRequired[Table]
    continuation: NotRequired[Continuation]
    elapsed_ms: NotRequired[int | None]
    recovery: NotRequired[Recovery]
