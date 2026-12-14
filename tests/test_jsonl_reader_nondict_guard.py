"""Regression tests for non-dict JSONL line robustness (review finding R4).

The streaming readers ``extract_coverage_from_jsonl``,
``postprocess_jsonl_to_unified`` and ``_identify_crash_culprit`` catch
``JSONDecodeError`` but then call ``rec.get(...)``. A line that is valid JSON but
not an object (a bare scalar: ``5``, ``"x"``, ``true``, ``[]``) parses fine and
would ``AttributeError`` — on the crash/final-report paths that aborts report
writing and loses the whole run's findings. These readers must skip non-dict
records like their siblings do.
"""

from __future__ import annotations

import json
from pathlib import Path

from pkcs11_check.core.file_runner import (
    _identify_crash_culprit,
    extract_coverage_from_jsonl,
    postprocess_jsonl_to_unified,
)

# A scalar, an array, and an object line interleaved (e.g. a crash-truncated or
# concatenated shard JSONL).
_SCALAR_NOISE = ["5", '"stray"', "true", "[1, 2, 3]"]


def _write(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_extract_coverage_skips_non_dict_lines(tmp_path: Path) -> None:
    jsonl = tmp_path / "report.jsonl"
    coverage_rec = json.dumps(
        {
            "$report_type": "CoverageReport",
            "function_coverage": {"available": 10, "called_names": ["C_Initialize"]},
            "mechanism_coverage": {"available_names": ["CKM_AES_CBC"], "invoked_names": []},
        }
    )
    _write(jsonl, [*_SCALAR_NOISE, coverage_rec])

    coverage = extract_coverage_from_jsonl(jsonl)

    assert coverage is not None
    assert coverage["function_coverage"]["available"] == 10


def test_postprocess_unified_skips_non_dict_lines(tmp_path: Path) -> None:
    jsonl = tmp_path / "report.jsonl"
    call_rec = json.dumps(
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_a",
            "when": "call",
            "outcome": "failed",
            "duration": 0.01,
        }
    )
    _write(jsonl, [*_SCALAR_NOISE, call_rec])

    payload = postprocess_jsonl_to_unified(jsonl, tmp_path / "results.json")

    assert payload is not None
    assert payload["summary"]["failed"] == 1


def test_identify_crash_culprit_skips_non_dict_lines(tmp_path: Path) -> None:
    jsonl = tmp_path / "report.jsonl"
    # setup started but no teardown -> this nodeid is the culprit.
    setup_rec = json.dumps(
        {
            "$report_type": "TestReport",
            "nodeid": "test_x.py::test_boom",
            "when": "setup",
            "outcome": "passed",
        }
    )
    _write(jsonl, [*_SCALAR_NOISE, setup_rec])

    culprit, _completed = _identify_crash_culprit(jsonl)

    assert culprit == "test_x.py::test_boom"


def _test_report(nodeid: object, when: object) -> str:
    return json.dumps(
        {
            "$report_type": "TestReport",
            "nodeid": nodeid,
            "when": when,
            "outcome": "passed",
        }
    )


def test_identify_crash_culprit_skips_malformed_nodeid(tmp_path: Path) -> None:
    """Unhashable/non-string nodeids must not abort culprit identification."""
    jsonl = tmp_path / "report.jsonl"
    _write(
        jsonl,
        [
            _test_report(["not", "a", "string"], "setup"),
            _test_report({"node": "id"}, "teardown"),
            _test_report(5, "setup"),
            _test_report("test_x.py::test_boom", "setup"),
        ],
    )

    culprit, _completed = _identify_crash_culprit(jsonl)

    assert culprit == "test_x.py::test_boom"


def test_identify_crash_culprit_keeps_log_position_for_unknown_phases(
    tmp_path: Path,
) -> None:
    """Unknown phases record no signal but keep the node's insertion order.

    Culprit selection scans in insertion order; a node first seen with an
    unknown phase must still win over a later node, exactly as before the
    hardening (both lack a valid teardown here).
    """
    jsonl = tmp_path / "report.jsonl"
    _write(
        jsonl,
        [
            _test_report("test_x.py::test_a", "bogus"),
            _test_report("test_x.py::test_b", "setup"),
            _test_report("test_x.py::test_b", "call"),
            _test_report("test_x.py::test_b", "corrupt-teardown"),
            _test_report("test_x.py::test_a", "setup"),
        ],
    )

    culprit, completed = _identify_crash_culprit(jsonl)

    assert culprit == "test_x.py::test_a"
    assert completed == []


def test_identify_crash_culprit_skips_falsey_when_without_inserting(
    tmp_path: Path,
) -> None:
    """Falsey phases (`[]`, `""`, `0`) record nothing, not even position.

    The base code returned before insertion for falsey `when`; inserting
    would move the node earlier in culprit-selection order. Here `B` wins
    because `A`'s empty phase leaves no trace.
    """
    jsonl = tmp_path / "report.jsonl"
    _write(
        jsonl,
        [
            _test_report("test_x.py::test_a", []),
            _test_report("test_x.py::test_b", "setup"),
            _test_report("test_x.py::test_b", "call"),
            _test_report("test_x.py::test_b", "corrupt-teardown"),
            _test_report("test_x.py::test_a", "setup"),
            _test_report("test_x.py::test_c", ""),
            _test_report("test_x.py::test_d", 0),
        ],
    )

    culprit, completed = _identify_crash_culprit(jsonl)

    assert culprit == "test_x.py::test_b"
    assert completed == []


def test_identify_crash_culprit_skips_malformed_when(tmp_path: Path) -> None:
    """Unhashable/unknown phases must not abort culprit identification."""
    jsonl = tmp_path / "report.jsonl"
    _write(
        jsonl,
        [
            _test_report("test_x.py::test_noise", ["setup"]),
            _test_report("test_x.py::test_noise", {"when": "teardown"}),
            _test_report("test_x.py::test_noise", "bogus"),
            _test_report("test_x.py::test_boom", "setup"),
        ],
    )

    culprit, _completed = _identify_crash_culprit(jsonl)

    assert culprit == "test_x.py::test_boom"
