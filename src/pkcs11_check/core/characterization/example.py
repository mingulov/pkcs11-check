"""A built-in synthetic example. Never read or save it as a real profile."""

from __future__ import annotations

import hashlib
from itertools import combinations

from pkcs11_check.core.characterization.codec import Document, canonical
from pkcs11_check.core.characterization.profile import build_profile, project
from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS

NAMES = ("CKM_AES_GCM", "CKM_ECDSA", "CKM_ML_DSA")


def _source(names: tuple[str, ...], *, incomplete: bool = False, prior: bool = False) -> Document:
    summary: Document = dict.fromkeys(RESULT_OUTCOME_KEYS, 0)
    summary.update(passed=len(names), total=len(names), incomplete=incomplete)
    coverage = {
        "advertised_names": list(NAMES),
        "invoked_names": list(names),
        "accepted_names": list(names),
        "rejected_cleanly_names": ["CKM_ECDSA"] if "CKM_ECDSA" in names else [],
    }
    if prior:
        # A separate question: if a rejection disappears along with the
        # invocation marker, did acceptance ever appear for that spelling?
        for field in ("invoked_names", "rejected_cleanly_names"):
            coverage[field].append("CKM_HASH_ML_DSA_SHA256")
        summary.update(passed=len(names) + 1, total=len(names) + 1)
    doc = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": 1,
        "summary": summary,
        "coverage": {"mechanism_coverage": coverage},
    }
    return project(doc, hashlib.sha256(canonical(doc)).hexdigest())


def example() -> tuple[Document, Document]:
    """Every pair is present. Only an incomplete candidate records all three."""
    prior = build_profile([_source(NAMES, prior=True)])
    current = build_profile(
        [*(_source(c) for c in combinations(NAMES, 2)), _source(NAMES, incomplete=True)]
    )
    return current, prior
