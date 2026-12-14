"""S175 (lane-RED re-derived on base): owner-aware skip counting.

When results spell nodeids absolutely and the raw log spells them
relative to the pytest root, neither per-collector dedup nor the
nodeid-coincidence merge can join them. The producer owns the
collected file identities that prove ownership; publication must
thread them into the quality builder.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pkcs11_check.core._report_records import _build_report_owner_aliases
from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.quality_audit import build_quality_audit

_REASON = "Skipped: AES_CCM not supported by module"


def test_absolute_nodeid_spellings_count_once(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    abs_file = str(root / "tests_a.py")
    abs_nodeid = f"{abs_file}::test_skip"
    results: dict[str, Any] = {
        "summary": {"passed": 0, "skipped": 1, "total": 1},
        "units": [
            {
                "target": abs_file,
                "status": "skipped",
                "tests": [
                    {
                        "nodeid": abs_nodeid,
                        "outcome": "skipped",
                        "when": "call",
                        "longrepr": _REASON,
                    }
                ],
            }
        ],
    }
    raw = [
        {
            "$report_type": "TestReport",
            "when": "call",
            "nodeid": "tests_a.py::test_skip",
            "outcome": "skipped",
            "longrepr": _REASON,
        }
    ]
    aliases = _build_report_owner_aliases(
        [abs_file],
        [
            CollectedPytestItem(
                nodeid="tests_a.py::test_skip",
                file_path=abs_file,
                markers=[],
            )
        ],
        cwd=root,
    )
    audit = build_quality_audit(results=results, report_log_records=raw, owner_aliases=aliases)
    buckets = audit["framework_skip_candidates"]
    assert len(buckets) == 1
    assert buckets[0]["count"] == 1


def test_absolute_nodeid_spellings_count_twice_without_aliases(tmp_path: Path) -> None:
    # No-aliases fallback pin: without owner identities the two spellings
    # join by reason text but still count twice (base doubling preserved).
    # Guards a wiring miss that silently collapses the fallback to 1.
    root = tmp_path / "root"
    root.mkdir()
    abs_file = str(root / "tests_a.py")
    abs_nodeid = f"{abs_file}::test_skip"
    results: dict[str, Any] = {
        "summary": {"passed": 0, "skipped": 1, "total": 1},
        "units": [
            {
                "target": abs_file,
                "status": "skipped",
                "tests": [
                    {
                        "nodeid": abs_nodeid,
                        "outcome": "skipped",
                        "when": "call",
                        "longrepr": _REASON,
                    }
                ],
            }
        ],
    }
    raw = [
        {
            "$report_type": "TestReport",
            "when": "call",
            "nodeid": "tests_a.py::test_skip",
            "outcome": "skipped",
            "longrepr": _REASON,
        }
    ]
    audit = build_quality_audit(results=results, report_log_records=raw)
    buckets = audit["framework_skip_candidates"]
    assert len(buckets) == 1
    assert buckets[0]["count"] == 2
