"""S182: universal-theme order must not depend on argument order."""

from __future__ import annotations

import itertools
from typing import Any

from pkcs11_check.report.correlate import correlate


def _group(reason: str, kind: str | None, mechanism: str | None) -> dict[str, Any]:
    return {"reason": reason, "kind": kind, "mechanism": mechanism, "count": 1}


def _providers(order: tuple[str, ...]) -> dict[str, list[dict[str, Any]]]:
    lifecycle = _group("not_operational", "lifecycle", "CKM_SHA256_HMAC")
    metadata = _group("not_operational", "metadata", "CKM_SHA256_HMAC")
    # Nine themes shared by all three providers outrank the tied pair.
    top = [_group(f"reason_{i}", "crypto", "CKM_AES_CBC") for i in range(9)]
    groups = {
        "alpha": [metadata, *top],
        "beta": [lifecycle, *top],
        "gamma": [lifecycle, metadata, *top],
    }
    return {name: groups[name] for name in order}


def test_universal_order_independent_of_provider_order() -> None:
    orders = list(itertools.permutations(("alpha", "beta", "gamma")))
    results = []
    for order in orders:
        outcome = correlate(_providers(order))
        results.append(
            [(e["reason"], e["kind"], e["mechanism"]) for e in outcome["universal_themes"]]
        )
    assert all(r == results[0] for r in results)
    # The tied pair lands at positions 10-11 deterministically:
    # lifecycle before metadata (lexical tiebreak, not input order).
    assert results[0][9] == ("not_operational", "lifecycle", "CKM_SHA256_HMAC")
    assert results[0][10] == ("not_operational", "metadata", "CKM_SHA256_HMAC")


def test_top_ten_selection_stable() -> None:
    tops = []
    for order in itertools.permutations(("alpha", "beta", "gamma")):
        outcome = correlate(_providers(order))
        tops.append(tuple(e["kind"] for e in outcome["universal_themes"][:10]))
    assert all(t == tops[0] for t in tops)
