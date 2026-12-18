"""Frozen small v1 sample: reading bytes, saving a profile and reopening it must agree."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from pkcs11_check.core.characterization.profile import load_inputs


def test_v1_projection_refreshes_from_identical_bytes(tmp_path: Path) -> None:
    # Entirely synthetic, deliberately incomplete, and not a provider verdict.
    raw = (
        b'{"tool":"pkcs11-check","kind":"test-run","summary":{"total":0,"incomplete":true},'
        b'"coverage":{"mechanism_coverage":{"accepted_names":[]}},'
        b'"provenance":{"framework":{"version":"1.2.3-7-g0123456","dirty":false}}}\n'
    )
    source = "41b9e53127962ba792c3760329f8b110bf1997b0fcd5cedba54018cf64a8eb95"
    identity = "b341c3c72c8ffd7f5dc4d6e88f72a9d1b5316b775f8946cbefb24b6a04899ceb"
    assert hashlib.sha256(raw).hexdigest() == source
    row = {
        "sha256": source,
        "summary": {"total": 0, "incomplete": True},
        "signals": {},
        "omitted": {"accepted": 0},
        "measured": ["accepted"],
        "partial": False,
        "merged": False,
        "mixed": False,
        "module_sha256": None,
        "library_version": None,
        "api_version": None,
        "interface": None,
        "framework_version": "1.2.3-7-g0123456",
        "framework_dirty": False,
        "isolation": None,
    }
    reference = {"schema": "pkcs11-check/characterization/1", "sources": [row], "digest": identity}
    original, saved = tmp_path / "original", tmp_path / "saved"
    original.write_bytes(raw)
    saved.write_text(json.dumps(reference), encoding="utf-8")
    for inputs in ([original], [saved], [saved, original], [original, saved]):
        assert load_inputs(inputs, expect=identity) == reference
