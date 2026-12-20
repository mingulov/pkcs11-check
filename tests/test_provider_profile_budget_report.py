"""The saved profile renders budget diagnostics without inferring case outcomes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_provider_profile_report import _PRIVATE, _cli, _fixtures, _sha


def _companion(path: Path, *, incomplete: object, **fields: object) -> None:
    raw = json.loads(path.read_bytes())
    raw["summary"]["incomplete"] = incomplete
    raw.update(fields)
    path.write_text(json.dumps(raw), encoding="utf-8")


@pytest.mark.parametrize("unstarted", [0, 3])
@pytest.mark.parametrize(
    ("reason", "label"),
    [("profile_budget", "budget"), ("profile_authentication", "authentication")],
)
def test_native_limit_is_an_unverified_units_diagnostic(
    tmp_path: Path, unstarted: int, reason: str, label: str
):
    raw, results, _, _ = _fixtures(tmp_path)
    _companion(
        results,
        incomplete=True,
        execution_limit={
            "reason": reason,
            "unstarted_units": unstarted,
            "pin": _PRIVATE,
            "exception": _PRIVATE,
        },
    )
    before = (_sha(raw), _sha(results))
    args = ["--report", raw, "--results-json", results]
    machine = _cli(tmp_path, "profile", *args, "--json")
    assert machine.returncode == 0, machine.stderr
    view = json.loads(machine.stdout)
    assert view["schema"] == "pkcs11-check/native-comparison/1" and not view["input_errors"]
    profile = view["profiles"]["profile"]
    diagnostic = profile["diagnostic_summary"]
    assert diagnostic["binding"] == "unverified"
    assert diagnostic["reported_summary"]["incomplete"] is True
    assert diagnostic["execution_limit"] == {
        "reason": reason,
        "unstarted_units": unstarted,
    }
    assert diagnostic["call_counters"]["reported_total_calls"] == 5
    assert profile["source"]["session_complete"] is True  # Prior saved framing can be complete.
    assert sum(len(a["observations"]) for a in profile["attempts"]) == 2

    human = _cli(tmp_path, "profile", *args)
    assert human.returncode == 0, human.stderr
    assert "Native results summary reports incomplete (binding unverified)." in human.stdout
    assert f"{unstarted} execution unit(s) reported unstarted" in human.stdout
    assert f"Profile {label} diagnostic (binding unverified)" in human.stdout
    other = "authentication" if label == "budget" else "budget"
    assert f"Profile {other} diagnostic" not in human.stdout
    assert "held, excluded and unscheduled cases: unknown" in human.stdout
    assert "measured mismatch" in human.stdout and "measured match" in human.stdout
    assert _PRIVATE not in human.stdout + human.stderr + machine.stdout + machine.stderr
    compact = _cli(tmp_path, "profile", *args, "--summary")
    assert compact.returncode == 0, compact.stderr
    assert (
        "profile  Native results summary reports incomplete (binding unverified)." in compact.stdout
    )
    assert f"{unstarted} execution unit(s) reported unstarted" in compact.stdout
    assert f"Profile {label} diagnostic (binding unverified)" in compact.stdout
    assert _PRIVATE not in compact.stdout + compact.stderr
    assert (_sha(raw), _sha(results)) == before


def test_native_timeout_without_limit_does_not_explain_a_stop_or_change_json(tmp_path: Path):
    _, _, raw, results = _fixtures(tmp_path)
    args = ["--report", raw, "--results-json", results]
    machine = _cli(tmp_path, "profile", *args, "--json")
    assert machine.returncode == 0, machine.stderr
    profile = json.loads(machine.stdout)["profiles"]["profile"]
    assert set(profile["diagnostic_summary"]) == {
        "sha256",
        "bytes",
        "binding",
        "reported_merged",
        "reported_summary",
        "call_counters",
    }
    assert profile["source"]["lifecycle_records"]["TimeoutExpired"] == 1
    assert profile["source"]["session_complete"] is False
    human = _cli(tmp_path, "profile", *args)
    assert human.returncode == 0, human.stderr
    assert "Native session framing incomplete" in human.stdout
    assert "Profile budget diagnostic" not in human.stdout
    assert "Profile authentication diagnostic" not in human.stdout
    assert "recorded refusal" in human.stdout


@pytest.mark.parametrize(
    ("limit", "incomplete"),
    [
        (None, True),
        ({"reason": _PRIVATE, "unstarted_units": 2}, True),
        ({"reason": "profile_budget", "unstarted_units": -1}, True),
        ({"reason": "profile_budget", "unstarted_units": True}, True),
        ({"reason": "profile_budget", "unstarted_units": 1.5}, True),
        ({"reason": "profile_budget", "unstarted_units": "2"}, True),
        ({"reason": "profile_budget", "unstarted_units": 2}, False),
        ({"reason": "profile_budget", "unstarted_units": 2}, 1),
        ({"reason": "profile_authentication", "unstarted_units": True}, True),
        ({"reason": "profile_authentication", "unstarted_units": -1}, True),
        ({"reason": "profile_authentication", "unstarted_units": "2"}, True),
        ({"reason": "profile_authentication", "unstarted_units": 2}, False),
        ({"reason": [_PRIVATE], "unstarted_units": 2}, True),
    ],
)
def test_invalid_optional_execution_limit_keeps_raw_observations_and_counters(
    tmp_path: Path,
    limit: object,
    incomplete: object,
):
    raw, results, _, _ = _fixtures(tmp_path)
    _companion(results, incomplete=incomplete, execution_limit=limit)
    run = _cli(tmp_path, "profile", "--report", raw, "--results-json", results, "--json")
    assert run.returncode == 2
    assert _PRIVATE not in run.stdout + run.stderr
    data = json.loads(run.stdout)
    (error,) = data["input_errors"]
    assert error["artifact"] == "results.json" and "execution_limit" in error["error"]
    profile = data["profiles"]["profile"]
    diagnostic = profile["diagnostic_summary"]
    assert diagnostic["binding"] == "unverified"
    assert "execution_limit" not in diagnostic
    assert diagnostic["call_counters"]["status"] == "complete"
    assert profile["source"]["phase_binding"] == "recorded-segment"
    assert {a["collection"] for a in profile["attempts"]} == {"passed"}
    assert sum(len(a["observations"]) for a in profile["attempts"]) == 2
