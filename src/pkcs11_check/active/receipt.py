"""Validate the worker protocol before retaining any value; never relay native diagnostics."""

from __future__ import annotations

import re
import uuid
from typing import TypeGuard

from pkcs11_check import __version__

from .catalog import CASES, Case, plan
from .metadata_schedule import RECEIPT_NAMED, RECEIPT_V1, valid_limit
from .model import evaluate
from .schema import Attempt, Continuation, Profile, Strategy


def need(v: object) -> None:
    if not v:
        raise ValueError("invalid bounded worker event")


def uint(v: object) -> TypeGuard[int]:
    return type(v) is int and 0 <= v < (1 << 64)


class Receipt:
    def __init__(
        self,
        *,
        digest: str | None,
        active: bool,
        seconds: int,
        ceiling: int,
        slot: int,
        strategy: Strategy,
        origin: str = "software-fixture",
        continuation: Continuation | None = None,
        info_limit: int | None = None,
        info_targets: tuple[int, ...] | None = None,
    ) -> None:
        need(origin in ("software-fixture", "synthetic-example"))
        if info_targets is not None:
            need(not active and continuation is None)
            if info_limit is None:
                raise ValueError("Named schedule needs a bound.")
            valid_limit(info_limit, info_targets)
        self.prior = {} if continuation is None else continuation["not_repeated"]
        self.by_id = {c.case_id: c for c in CASES}
        self.active, self.ceiling, self.strategy = active, ceiling, strategy
        self.current: Attempt | None = None
        self.expected: list[Case] = []
        self.ready = self.done = False
        self.data: Profile = {
            "evidence_origin": origin,
            "catalog": "pkcs11-check/public-digest-abc/1",
            "schema": RECEIPT_V1 if info_targets is None else RECEIPT_NAMED,
            "producer": {"name": "pkcs11-check", "version": __version__},
            "run_id": str(uuid.uuid4()),
            "module_sha256": digest,
            "fixture": None,
            "slot_index": slot,
            "mode": "bounded-active" if active else "passive",
            "interface": None,
            "budget": {"seconds": seconds, "case_limit": ceiling, "strategy": strategy},
            "present_slot_count": None,
            "advertised": None,
            "lifecycle": {},
            "attempts": [],
            "not_attempted": [],
            "status": "partial",
            "stop_reason": None,
        }
        if info_limit is not None:
            need(type(info_limit) is int and 0 <= info_limit <= 16)
            self.data["budget"]["mechanism_info_limit"] = info_limit
            self.data["mechanism_info"] = []
            if info_targets is not None:
                self.data["budget"]["mechanism_info_ids"] = list(info_targets)
        if continuation is not None:
            self.data["continuation"] = continuation
        self.refresh()

    def refresh(self) -> None:
        chosen, held = plan(
            self.data["advertised"],
            active=self.active,
            strategy=self.strategy,
            ceiling=self.ceiling,
            prior=self.prior,
        )
        started = {a["case_id"] for a in self.data["attempts"]}
        self.expected = chosen
        self.data["not_attempted"] = held + [
            {"case_id": c.case_id, "reason": "not-started"}
            for c in chosen
            if c.case_id not in started
        ]

    def read(self, e: object) -> None:
        if type(e) is not list:
            raise ValueError("invalid bounded worker event")
        need(e and type(e[0]) is str and not self.done)
        kind, *args = e
        d = self.data
        life = d["lifecycle"]
        a = self.current
        if kind == "ready":
            need(not self.ready and args == [])
            self.ready = True
            return
        need(self.ready)
        if "finalize" in life:
            need(kind == "done")
        if "halt" in life:
            need(kind in ("finalize", "done"))
        if kind == "identity":
            need(
                d["module_sha256"] is None
                and len(args) == 1
                and type(args[0]) is str
                and re.fullmatch(r"[a-f0-9]{64}", args[0])
            )
            d["module_sha256"] = args[0]
        elif kind == "fixture":
            need(
                d["fixture"] is None
                and len(args) == 1
                and args[0] in ("standard", "nss-nodb", "softhsm-ephemeral-ro", "softhsm-readonly")
            )
            d["fixture"] = args[0]
        elif kind == "blocked":
            need(args == ["module-digest-mismatch"])
            d["lifecycle"]["preload"] = "module-digest-mismatch"
        elif kind == "interface":
            need(
                d["interface"] is None
                and len(args) == 1
                and type(args[0]) is str
                and re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}", args[0])
            )
            d["interface"] = args[0]
        elif kind == "function-table":
            from .views import table_result

            need(
                d["interface"] is not None
                and "selected_table" not in d
                and "init" not in life
                and len(args) == 2
            )
            inspected, null = table_result(*args)
            d["selected_table"] = {"inspected": inspected, "null": null}
        elif kind in ("init", "finalize"):
            need(len(args) == 1 and uint(args[0]) and kind not in life and a is None)
            if kind == "finalize":
                need(life.get("init") == 0)
            life[kind] = args[0]
        elif kind in ("slots", "inventory"):
            need(kind not in life and life.get("init") == 0 and len(args) == 2)
            v, rvs = args
            need(type(rvs) is list and 1 <= len(rvs) <= 2 and all(uint(i) for i in rvs))
            if kind == "slots":
                need(v is None or (uint(v) and v <= 32 and not any(rvs)))
                d["present_slot_count"] = v
            else:
                need(
                    d["present_slot_count"] is not None
                    and d["slot_index"] < d["present_slot_count"]
                )
                need(
                    v is None
                    or (
                        type(v) is list
                        and len(v) <= 4096
                        and all(uint(i) for i in v)
                        and not any(rvs)
                    )
                )
                d["advertised"] = v
                self.refresh()
            life[kind] = rvs
        elif kind in ("info-enter", "info-return"):
            from .info import accept_event

            need(a is None and len(d["attempts"]) == len(self.expected))
            need(all(a["status"] == "demonstrated" for a in d["attempts"]))
            need(life.get("init") == 0 and not life.get("halt"))
            accept_event(kind, args, d)
        elif kind == "begin":
            need(
                a is None
                and self.active
                and len(args) == 2
                and len(d["attempts"]) < len(self.expected)
            )
            ordinal, cid = args
            need(
                type(ordinal) is int
                and ordinal == len(d["attempts"]) + 1
                and cid == self.expected[ordinal - 1].case_id
            )
            case = self.by_id[cid]
            self.current = {
                "ordinal": ordinal,
                "case_id": cid,
                "effective": case.effective(),
                "calls": [],
                "oracle": {
                    "kind": "published-known-answer",
                    "id": f"rfc6234:{case.alg}:abc",
                    "matched": None,
                },
                "status": "inconclusive",
                "complete": False,
            }
            d["attempts"].append(self.current)
            self.refresh()
        elif kind == "enter":
            if a is None:
                raise ValueError("invalid bounded worker event")
            need(len(args) == 2)
            i, fn = args
            calls = a["calls"]
            case = self.by_id[a["case_id"]]
            need(type(i) is int and i == len(calls) and i <= len(case.workflow))
            need(not calls or calls[-1]["rv"] is not None)
            if fn == "C_CloseSession":
                need(calls and calls[0]["rv"] == 0 and not any(c["fn"] == fn for c in calls))
            else:
                need(
                    i < len(case.workflow)
                    and fn == case.workflow[i]
                    and all(c["rv"] == 0 for c in calls)
                )
            calls.append({"i": i, "fn": fn, "rv": None})
        elif kind == "return":
            if a is None:
                raise ValueError("invalid bounded worker event")
            need(len(args) == 2 and type(args[0]) is int and uint(args[1]))
            calls = a["calls"]
            need(calls and calls[-1]["i"] == args[0] and calls[-1]["rv"] is None)
            calls[-1]["rv"] = args[1]
        elif kind == "oracle":
            if a is None:
                raise ValueError("invalid bounded worker event")
            need(len(args) == 1 and type(args[0]) is bool and a["oracle"]["matched"] is None)
            calls = a["calls"]
            case = self.by_id[a["case_id"]]
            need(
                tuple(x["fn"] for x in calls) == case.workflow and all(x["rv"] == 0 for x in calls)
            )
            a["oracle"]["matched"] = args[0]
        elif kind == "finish":
            if a is None:
                raise ValueError("invalid bounded worker event")
            need(args == [a["ordinal"]])
            calls = a["calls"]
            cleanup = calls[-1]["rv"] if calls and calls[-1]["fn"] == "C_CloseSession" else None
            body = [[x["fn"], x["rv"]] for x in calls if x["fn"] != "C_CloseSession"]
            a["status"] = evaluate(self.by_id[a["case_id"]], body, a["oracle"]["matched"], cleanup)
            a["complete"] = True
            self.current = None
        elif kind == "halt":
            need(args == ["adverse-observation"] and a is None and d["attempts"])
            life["halt"] = args[0]
        elif kind == "done":
            need(args == [] and a is None)
            self.done = True
        else:
            raise ValueError("unknown worker event")

    def info_finished(self) -> bool:
        from .info import choose

        rows = self.data["mechanism_info"]
        planned = choose(
            self.data["advertised"],
            self.data["budget"]["mechanism_info_limit"],
            targets=self.data["budget"].get("mechanism_info_ids"),
        )
        return len(rows) == len(planned) and all(x["rv"] == 0 for x in rows)

    def end(self, reason: str) -> Profile:
        d = self.data
        life = d["lifecycle"]
        if reason == "worker-finished":
            if life.get("preload") == "module-digest-mismatch":
                reason = "module-digest-mismatch"
            elif not self.done:
                reason = "worker-incomplete"
            elif life.get("init") != 0:
                reason = "initialization-not-confirmed"
            elif life.get("finalize") != 0:
                reason = "finalization-not-confirmed"
            elif d["advertised"] is None:
                reason = "inventory-unavailable"
            elif life.get("halt"):
                reason = "adverse-observation"
            elif any(x["rv"] not in (None, 0) for x in d.get("mechanism_info", ())):
                reason = "metadata-query-refused"
            elif "mechanism_info" in d and not self.info_finished():
                reason = "metadata-query-incomplete"
            elif len(d["attempts"]) != len(self.expected):
                reason = "schedule-incomplete"
            else:
                d["status"] = "finished"
        d["stop_reason"] = reason
        return d
