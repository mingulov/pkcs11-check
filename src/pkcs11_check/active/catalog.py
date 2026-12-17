"""Small versioned catalog. Each case tests one exact workflow, never a family."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .schema import Held, Parameters, Strategy

# Public SHA-2 byte-oriented "abc" examples, RFC 6234, shatest.c test vectors.
FIXTURES = {
    "sha256": (0x250, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    "sha384": (
        0x260,
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    ),
    "sha512": (
        0x270,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    ),
}


@dataclass(frozen=True)
class Case:
    alg: str
    shape: str

    @property
    def mechanism(self) -> int:
        return FIXTURES[self.alg][0]

    @property
    def case_id(self) -> str:
        return f"digest/{self.alg}/abc/{self.shape}/v1"

    @property
    def workflow(self) -> tuple[str, ...]:
        body = (
            ("C_Digest",)
            if self.shape == "single"
            else (
                "C_DigestUpdate",
                "C_DigestUpdate",
                "C_DigestFinal",
            )
        )
        return ("C_OpenSession", "C_DigestInit", *body)

    def effective(self) -> Parameters:
        return {
            "mechanism": self.mechanism,
            "params": "none",
            "session": "read-only-public",
            "fixture": "rfc6234:abc",
            "segments": [3] if self.shape == "single" else [1, 2],
        }


CASES = tuple(Case(a, s) for a in FIXTURES for s in ("single", "stream-1-2"))


def plan(
    advertised: Sequence[int] | None,
    *,
    active: bool,
    strategy: Strategy,
    ceiling: int,
    prior: Mapping[str, str] | None = None,
) -> tuple[list[Case], list[Held]]:
    if strategy not in ("static", "breadth") or type(ceiling) is not int or ceiling < 0:
        raise ValueError("invalid case schedule")
    # Static prioritizes complete support for one algorithm. Breadth prioritizes
    # a one-shot answer across algorithms. No extrapolation across either axis.
    order = CASES if strategy == "static" else sorted(CASES, key=lambda c: c.shape != "single")
    known = None if advertised is None else set(advertised)
    prior = dict(prior or {})
    if not set(prior) <= {c.case_id for c in CASES}:
        raise ValueError("unrecognized previous case")
    chosen: list[Case] = []
    held: list[Held] = []
    for case in order:
        reason = (
            "passive-mode"
            if not active
            else "inventory-unavailable"
            if known is None
            else prior[case.case_id]
            if case.case_id in prior
            else "not-advertised"
            if case.mechanism not in known
            else "case-limit"
            if len(chosen) >= ceiling
            else None
        )
        if reason is None:
            chosen.append(case)
        else:
            held.append({"case_id": case.case_id, "reason": reason})
    return chosen, held
