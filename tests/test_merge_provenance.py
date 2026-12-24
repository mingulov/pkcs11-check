"""Merge provenance honesty: no borrowed identity for unattributed shards (F-025).

Merging a payload with provenance and one without used to stamp the whole
merge with the first-known provenance while reporting incomplete=false.
Mixed merges now carry an explicit mixed marker (counts, reason, and the
shared known value kept subordinate for diagnosis) and report incomplete,
because unattributed inputs cannot prove a complete run. Differing known
provenance still refuses outright; all-unknown still omits the block.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.merge import merge_results_payloads, merge_shard_dirs

_KNOWN = {
    "framework": {"version": "v1", "dirty": False},
    "provider": {"name": "softhsm2", "commit": "abc"},
    "test_data": [{"name": "cts", "present": True}],
}


def _payload(passed: int, *, provenance: dict[str, Any] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "summary": {"passed": passed},
        "units": [],
    }
    if provenance is not None:
        payload["provenance"] = provenance
    return payload


def test_mixed_known_unknown_marks_mixed_and_incomplete() -> None:
    """F-025: the known stamp must not cover an unattributed shard."""
    merged = merge_results_payloads(
        [_payload(1, provenance=dict(_KNOWN)), _payload(2)], coverage=None
    )
    provenance = merged["provenance"]
    assert provenance["status"] == "mixed"
    assert provenance["shards_with_provenance"] == 1
    assert provenance["shards_without_provenance"] == 1
    assert "reason" in provenance
    assert provenance["known_provenance"] == _KNOWN
    assert merged["provenance"] != _KNOWN
    assert merged["summary"]["incomplete"] is True
    assert merged["summary"]["passed"] == 3


def test_non_dict_provenance_counts_as_unknown() -> None:
    """F-025: a malformed (non-dict) provenance block is unattributed, not skipped."""
    p1 = _payload(1, provenance=dict(_KNOWN))
    p2 = _payload(1)
    p2["provenance"] = "v1"
    merged = merge_results_payloads([p1, p2], coverage=None)
    assert merged["provenance"]["status"] == "mixed"
    assert merged["summary"]["incomplete"] is True


def test_all_known_agreeing_stamps() -> None:
    """Unanimous provenance still stamps the merge (no-regression pin)."""
    merged = merge_results_payloads(
        [_payload(1, provenance=dict(_KNOWN)), _payload(2, provenance=dict(_KNOWN))],
        coverage=None,
    )
    assert merged["provenance"] == _KNOWN
    assert merged["summary"]["incomplete"] is False


def _write_shard(
    d: Path,
    *,
    summary: dict[str, int],
    provenance: dict[str, Any] | None = None,
) -> None:
    d.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "summary": summary,
        "units": [],
    }
    if provenance is not None:
        payload["provenance"] = provenance
    (d / "results.json").write_text(json.dumps(payload), encoding="utf-8")
    # A stream that agrees with the counts: absent or short is the merge's designed
    # partial signal, and these tests pin provenance -- not stream -- semantics.
    records = [
        {
            "$report_type": "TestReport",
            "nodeid": f"test_{d.name}.py::test_{number}",
            "when": "call",
            "outcome": "passed",
        }
        for number in range(summary.get("passed", 0))
    ]
    (d / "report.jsonl").write_text(
        "".join(json.dumps(record) + "\n" for record in records), encoding="utf-8"
    )


def test_merge_shard_dirs_mixed_warns_and_marks(tmp_path: Path) -> None:
    """F-025 dir-level: mixed shards warn loudly and carry the marker."""
    s0 = tmp_path / "shard0"
    s1 = tmp_path / "shard1"
    _write_shard(s0, summary={"passed": 1}, provenance=dict(_KNOWN))
    _write_shard(s1, summary={"passed": 2})
    out = tmp_path / "merged"

    merged = merge_shard_dirs([s0, s1], out)

    assert merged["provenance"]["status"] == "mixed"
    assert merged["summary"]["incomplete"] is True
    warnings = merged["shards"].get("warnings", [])
    assert any("provenance" in warning for warning in warnings)


def test_merge_shard_dirs_unanimous_stamps(tmp_path: Path) -> None:
    """Dir-level unanimous provenance still stamps (no-regression pin)."""
    s0 = tmp_path / "shard0"
    s1 = tmp_path / "shard1"
    _write_shard(s0, summary={"passed": 1}, provenance=dict(_KNOWN))
    _write_shard(s1, summary={"passed": 2}, provenance=dict(_KNOWN))
    out = tmp_path / "merged"

    merged = merge_shard_dirs([s0, s1], out)

    assert merged["provenance"] == _KNOWN
    assert merged["summary"]["incomplete"] is False


_FILE = {"basename": "lib.so", "size_bytes": 3, "sha256": "abc"}
_REPORTED = {
    "manufacturer_id": "SoftHSM",
    "library_description": "SoftHSM v2",
    "library_version": "2.7",
    "cryptoki_version": "3.1",
}
_LIBC = {"name": "glibc", "version": "2.39", "source": "confstr"}


def _prov(
    *, reported: dict[str, str] | None = None, libc: dict[str, str] | None = None
) -> dict[str, Any]:
    module: dict[str, Any] = {"file": dict(_FILE)}
    if reported is not None:
        module.update(reported)
    platform: dict[str, Any] = {"system": "Linux"}
    if libc is not None:
        platform["libc"] = libc
    return {"module": module, "platform": platform}


@pytest.mark.parametrize("full_first", [True, False])
def test_one_sided_optional_keys_merge(full_first: bool) -> None:
    """Absent best-effort keys are unknown: one-sided presence merges (CX7b)."""
    full = _payload(1, provenance=_prov(reported=dict(_REPORTED), libc=dict(_LIBC)))
    partial = _payload(2, provenance=_prov())
    pair = [full, partial] if full_first else [partial, full]
    merged = merge_results_payloads(pair, coverage=None)
    module = merged["provenance"]["module"]
    assert module["file"] == _FILE
    assert module["manufacturer_id"] == "SoftHSM"
    assert module["library_version"] == "2.7"
    assert merged["provenance"]["platform"]["libc"] == _LIBC
    assert merged["summary"]["incomplete"] is False


def test_conflicting_optional_keys_refuse() -> None:
    """Both shards reporting different values still refuses (CX7b)."""
    left = _payload(1, provenance=_prov(libc=dict(_LIBC)))
    right = _payload(2, provenance=_prov(libc={"name": "musl", "source": "ldd"}))
    with pytest.raises(ValueError, match="refusing to merge"):
        merge_results_payloads([left, right], coverage=None)
    other = _payload(2, provenance=_prov(reported={**_REPORTED, "manufacturer_id": "B"}))
    with pytest.raises(ValueError, match="refusing to merge"):
        merge_results_payloads(
            [_payload(1, provenance=_prov(reported=dict(_REPORTED))), other], coverage=None
        )


def test_module_file_identity_still_gates() -> None:
    """The file block is identity, not best-effort: differences refuse."""
    left = _payload(1, provenance=_prov())
    altered = _prov()
    altered["module"]["file"] = dict(_FILE, sha256="def")
    right = _payload(2, provenance=altered)
    with pytest.raises(ValueError, match="refusing to merge"):
        merge_results_payloads([left, right], coverage=None)


def test_mixed_present_hand_built_pair_refuses() -> None:
    """CONTROL (passes on base): the compare key retains `present` today."""
    from pkcs11_check.provenance import provenance_compare_key

    left = _payload(1, provenance=dict(_KNOWN))
    right = _payload(2, provenance=dict(_KNOWN))
    right["provenance"]["test_data"] = [{"name": "cts", "present": False}]
    assert provenance_compare_key(left["provenance"]) != provenance_compare_key(right["provenance"])
    with pytest.raises(ValueError, match="refusing to merge"):
        merge_results_payloads([left, right], coverage=None)


def test_squat_present_flips_legacy_pair_to_refusal(tmp_path: Path) -> None:
    """RED (A#9): a squatting file reads absent, refusing a legacy pair.

    Frozen legacy artifact (old producer: squat read present) + live
    current-producer output generated against the SAME squat under one
    framework block, every other field frozen, empty units: merges on
    base (both True), refuses after the predicate fix (live False).
    """
    import copy

    from pkcs11_check.provenance import provenance_compare_key, test_data_provenance

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "cts").write_text("squatter", encoding="utf-8")
    manifest = {
        "cts": {"repo": "X/Y", "commit": "a" * 40, "archive_sha256": "dead"},
    }
    framework = {"version": "v1", "dirty": False}
    live = test_data_provenance(manifest, data_dir)
    legacy_entry = copy.deepcopy(live[0])
    legacy_entry["present"] = True
    live_prov = {"framework": dict(framework), "test_data": live}
    legacy_prov = {"framework": dict(framework), "test_data": [legacy_entry]}
    with pytest.raises(ValueError, match="refusing to merge"):
        merge_results_payloads(
            [
                _payload(1, provenance=legacy_prov),
                _payload(2, provenance=live_prov),
            ],
            coverage=None,
        )
    live_key = provenance_compare_key(live_prov)
    legacy_key = provenance_compare_key(legacy_prov)
    assert live_key != legacy_key
    only_present = copy.deepcopy(live_key)
    only_present["test_data"][0]["present"] = True
    assert only_present == legacy_key
