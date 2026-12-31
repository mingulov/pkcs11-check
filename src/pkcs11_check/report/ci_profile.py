"""Profile conclusions supported by bound native observations and inventories."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from pkcs11_check.core._json_input import read_json_object
from pkcs11_check.core._report_records import run_ids_of_a_log
from pkcs11_check.core.characterization.coverage import comparison_index
from pkcs11_check.core.characterization.mechanisms import local_id, standard_names
from pkcs11_check.core.characterization.native_profile import compare_profiles, profile_report
from pkcs11_check.core.characterization.profile_selection import (
    SELECTION_FILE,
    profile_node,
    read_bound_selection,
)
from pkcs11_check.provenance import same_runs


def _inventory(view: Mapping[str, Any] | None) -> set[int] | None:
    if view is None:
        return None
    inventories = view.get("inventories") or []
    complete = {
        frozenset(entry["snapshot"]["mechanism_ids"])
        for entry in inventories
        if entry["binding"] == "recorded-segment"
        and entry["collection"] == "passed"
        and entry["snapshot"]["mechanism_ids"] is not None
    }
    if len(complete) != 1:
        return None
    return {mid for mid in complete.pop() if not local_id(mid)}


def _names(ids: set[int]) -> list[str]:
    return sorted(standard_names(mid)[0] for mid in ids)


def mechanism_delta(
    baseline: Mapping[str, Any] | None, current: Mapping[str, Any] | None
) -> tuple[list[str] | None, list[str] | None]:
    """Return lost and added standard mechanisms only with two authoritative lists."""
    before, after = _inventory(baseline), _inventory(current)
    if before is None or after is None:
        return None, None
    return _names(before - after), _names(after - before)


def _exercised(row: Mapping[str, Any]) -> bool:
    return all(
        cell is not None
        and all(
            item["ckr"] == 0 and item["comparison"] == "match"
            for item in cell["outcomes"]
            if item["count"] > item.get("partial", 0)
        )
        for cell in row["profiles"].values()
    )


def common_profile(profiles: Mapping[str, dict[str, Any] | None]) -> dict[str, Any]:
    """Summarize same-scope peer observations, with unknown states for missing legs."""
    inventories = [_inventory(view) for view in profiles.values()]
    advertised = (
        _names(set.intersection(*(ids for ids in inventories if ids is not None)))
        if inventories and all(ids is not None for ids in inventories)
        else None
    )
    matrix = compare_profiles(profiles)
    index = comparison_index(matrix)
    missing = set(index["missing"])
    common = set(index["same"]) | set(index["different"])
    tested = {
        str(matrix[i]["scope"]["mechanism"])
        for i in common - missing
        if matrix[i]["scope"].get("mechanism") is not None
        and not matrix[i]["scope"].get("local_to")
        and _exercised(matrix[i])
    }
    details = [
        {
            "scope": matrix[i]["scope"],
            "outcomes": {
                name: [
                    {key: item[key] for key in ("ckr", "behavior", "comparison")}
                    for item in cell["outcomes"]
                    if item["count"] > item.get("partial", 0)
                ]
                if cell is not None
                else None
                for name, cell in matrix[i]["profiles"].items()
            },
        }
        for i in index["different"]
        if i not in missing
    ]
    return {
        "measured": sum(view is not None for view in profiles.values()),
        "common_advertised": advertised,
        "common_exercised": sorted(tested) if profiles and all(profiles.values()) else None,
        "same": len(set(index["same"]) - missing),
        "different": len(details),
        "partial": len(missing),
        "conflicting": len(index["conflicting_attempts"]),
        "details": details,
    }


def _load_profile(report_dir: Path) -> dict[str, Any]:
    root = report_dir / "profile"
    journal = root / "report.jsonl"
    result = read_json_object(root / "results.json")
    if same_runs(result, run_ids_of_a_log(journal)) is not True:
        raise ValueError("profile report does not match the recorded run")
    summary = result.get("summary")
    if not isinstance(summary, dict) or summary.get("incomplete") is True:
        raise ValueError("profile run is incomplete")
    view = profile_report(journal)
    source = view["source"]
    planned = read_bound_selection(root / SELECTION_FILE, source)
    terminal = {
        profile_node(attempt["node"])
        for attempt in view["attempts"]
        if attempt["collection"] in {"passed", "skipped"}
    }
    if (
        not source["session_complete"]
        or source["malformed_records"]
        or source["ended_early"]
        or not planned.issubset(terminal)
        or not any(attempt["collection"] == "passed" for attempt in view["attempts"])
    ):
        raise ValueError("profile roster lacks complete measurements")
    return view


def _input_id(path: Path) -> str:
    root = path.parent if path.name == "results.json" else path
    try:
        receipt = root / "ci.json"
        if receipt.is_file():
            provenance = read_json_object(receipt).get("provenance") or {}
            if isinstance(provenance, dict) and provenance.get("variant_id"):
                return str(provenance["variant_id"])
        return str(read_json_object(root / "results.json").get("variant_id") or root.name)
    except (OSError, ValueError):
        return root.name


def _profile_requested(path: Path) -> bool:
    root = path.parent if path.name == "results.json" else path
    try:
        receipt = read_json_object(root / "ci.json")
    except ValueError:
        return False
    provenance = receipt.get("provenance")
    return isinstance(provenance, dict) and provenance.get("profile") == "full"


def attach_profiles(
    decision: dict[str, Any],
    reports: Sequence[Path],
    *,
    baseline: Path | None,
    since: Path | None = None,
    expected: Sequence[str] | None = None,
    fail_on_findings: str,
    requested: bool = False,
    require_baseline: bool = False,
) -> None:
    """Join optional profile evidence and gate an incomplete requested measurement."""
    if not reports:
        return
    views: list[dict[str, Any] | None] = []
    for path in reports:
        try:
            root = path.parent if path.name == "results.json" else path
            view = _load_profile(root) if (root / "profile").exists() else None
        except (OSError, ValueError):
            view = None
        views.append(view)
        if view is None and _profile_requested(path):
            decision["result"] = "fail"
            decision["incomplete"] = True
            decision["reasons"].append(f"{_input_id(path)}: Requested profile cannot be verified.")
    if requested and views[0] is None and decision.get("phases", {}).get("profile") != "skipped":
        decision["result"] = "fail"
        decision["incomplete"] = True
        decision["reasons"].append("Requested profile is incomplete or could not be verified.")
        decision["phases"]["profile"] = "failed"
    elif requested and views[0] is None and not decision["incomplete"]:
        decision["result"] = "fail"
        decision["incomplete"] = True
        decision["reasons"].append("Requested profile was skipped.")
    comparison = decision.get("comparison") or {}
    if comparison.get("status") == "peer":
        ids = comparison.get("reports", [])
        by_input = [_input_id(path) for path in reports]
        if sorted(by_input) == sorted(set(ids)):
            profiles = dict(zip(by_input, views, strict=True))
            for name in expected or ():
                profiles.setdefault(name, None)
            profile_comparison = common_profile(dict(sorted(profiles.items())))
            if decision["incomplete"]:
                profile_comparison["common_advertised"] = None
                profile_comparison["common_exercised"] = None
            decision["profile_comparison"] = profile_comparison
            if profile_comparison["different"] and decision["result"] == "pass":
                decision["disposition"] = "REVIEW"
    for base_path, delta, gating in (
        (baseline, comparison, True),
        (since, decision.get("since_comparison"), False),
    ):
        if (
            base_path is None
            or not isinstance(delta, dict)
            or delta.get("status")
            not in {
                "comparable",
                "limited",
            }
        ):
            continue
        try:
            prior = _load_profile(
                base_path.parent if base_path.name == "results.json" else base_path
            )
        except (OSError, ValueError):
            if _profile_requested(base_path):
                delta["status"] = "limited"
                delta["reason"] = "Requested baseline profile cannot be verified."
                if gating and require_baseline:
                    decision["result"] = "fail"
                    decision["incomplete"] = True
                    decision["reasons"].append(delta["reason"])
            continue
        lost, added = mechanism_delta(prior, views[0])
        delta["lost_capabilities"] = lost
        if added:
            new = [item for item in decision["findings"] if item.get("mechanism") in added]
            delta["new_with_failures"] = [
                {
                    "mechanism": mechanism,
                    "tests": len(
                        {
                            case
                            for item in new
                            if item["mechanism"] == mechanism
                            for case in item.get("test_ids", ())
                        }
                    ),
                }
                for mechanism in sorted({item["mechanism"] for item in new})
            ]
        if lost and gating:
            decision["regressions"] = (decision["regressions"] or 0) + len(lost)
            decision["reasons"].append(f"{len(lost)} capabilities lost from complete inventories.")
            if fail_on_findings != "false":
                decision["result"] = "fail"
