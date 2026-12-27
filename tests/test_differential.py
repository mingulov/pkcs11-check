"""Tests for the N-way differential cross-provider oracle (core/differential.py)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.cli.differential_cmd import _err as differential_error_console
from pkcs11_check.core.differential import (
    ProvenanceFingerprint,
    find_disagreements,
    is_kat_nodeid,
    load_provider_mixed_attempts,
    load_provider_outcomes,
    provenance_fingerprint,
    provenance_fingerprints_agree,
)
from tests._plain_cli_runner import PlainCliRunner

# Strips ANSI so assertions on message content hold regardless of the caller's
# terminal environment (FORCE_COLOR/TERM). See tests/_plain_cli_runner.py.
runner = PlainCliRunner()


def _write_records(path: Path, records: list[object]) -> None:
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")


def _write_report(path: Path, nodeid_outcomes: dict[str, str]) -> None:
    records: list[dict[str, object]] = [{"$report_type": "SessionStart", "pytest_version": "test"}]
    records.extend(
        {
            "$report_type": "TestReport",
            "when": "call",
            "outcome": outcome,
            "nodeid": nodeid,
        }
        for nodeid, outcome in nodeid_outcomes.items()
    )
    records.append({"$report_type": "SessionFinish", "exitstatus": 0})
    _write_records(path, records)


_KAT_A = "src/pkcs11_check/testcases/wycheproof/test_rsa.py::test_kat[a]"
_KAT_B = "src/pkcs11_check/testcases/acvp/aes/test_cbc.py::test_kat[b]"
_TEST_DATA = [
    {
        "name": "wycheproof",
        "repo": "C2SP/wycheproof",
        "commit": "abc123",
        "archive_sha256": "deadbeef",
        "present": True,
    }
]


def _write_artifact(
    root: Path,
    name: str,
    nodeid_outcomes: dict[str, str],
    *,
    framework_version: str = "v0.1.8",
    test_data: list[dict[str, object]] | None = None,
) -> Path:
    artifact = root / name
    artifact.mkdir()
    report = artifact / "report.jsonl"
    _write_report(report, nodeid_outcomes)
    (artifact / "results.json").write_text(
        json.dumps(
            {
                "provenance": {
                    "framework": {"version": framework_version, "dirty": False},
                    "test_data": _TEST_DATA if test_data is None else test_data,
                }
            }
        ),
        encoding="utf-8",
    )
    return report


def test_differential_requires_sibling_results_json(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {"t.py::x": "passed"})
    b = _write_artifact(tmp_path, "b", {"t.py::x": "passed"})
    a.with_name("results.json").unlink()
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", "--all"])
    assert result.exit_code == 2
    assert "sibling results.json not found" in result.output


@pytest.mark.parametrize("more", [[], ["--allow-unverified-provenance"]])
@pytest.mark.parametrize("version", ["2", "", None, 1])
def test_differential_compares_no_results_of_an_unknown_contract(
    tmp_path: Path, version: object, more: list[str]
) -> None:
    logs = [_write_artifact(tmp_path, name, {"t.py::x": "passed"}) for name in "ab"]
    for log in logs:
        _stamp(log, version)
    result = runner.invoke(app, ["differential", f"a={logs[0]}", f"b={logs[1]}", "--all", *more])
    assert result.exit_code == 2
    assert f"contract_version {version!r}" in " ".join(result.output.split())


@pytest.mark.parametrize("more", [[], ["--allow-unverified-provenance"]])
def test_differential_does_not_take_the_results_of_another_run(
    tmp_path: Path, more: list[str]
) -> None:
    logs = [_write_artifact(tmp_path, name, {"t.py::x": "passed"}) for name in "ab"]
    args = ["differential", f"a={logs[0]}", f"b={logs[1]}", "--all", *more]
    for log in logs:
        _name_run(log, log.parent.name, log.parent.name)
    good = runner.invoke(app, args)
    assert good.exit_code == 0 and "same run" not in good.output
    _name_run(logs[1], "c", "b")
    result = runner.invoke(app, args)
    assert result.exit_code == 2 and "different runs" in " ".join(result.output.split())
    _name_run(logs[1], None, "b")
    result = runner.invoke(app, args)
    assert result.exit_code == 0
    assert "nothing proves that" in " ".join(result.output.split())


def _name_run(log: Path, results_run: str | None, log_run: str) -> None:
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    records = [each for each in records if each["$report_type"] != "ProvenanceReport"]
    _write_records(log, [*records, {"$report_type": "ProvenanceReport", "run_ids": [log_run]}])
    results = log.with_name("results.json")
    payload = json.loads(results.read_text(encoding="utf-8"))
    payload.pop("run_ids", None)
    if results_run is not None:
        payload["run_ids"] = [results_run]
    results.write_text(json.dumps(payload), encoding="utf-8")


def test_differential_compares_a_known_contract_with_an_old_file(tmp_path: Path) -> None:
    logs = [_write_artifact(tmp_path, name, {"t.py::x": "passed"}) for name in "ab"]
    _stamp(logs[0], "1")
    result = runner.invoke(app, ["differential", f"a={logs[0]}", f"b={logs[1]}", "--all"])
    assert result.exit_code == 0, result.output


def _stamp(log: Path, version: object) -> None:
    results = log.with_name("results.json")
    payload = json.loads(results.read_text(encoding="utf-8"))
    results.write_text(json.dumps(payload | {"contract_version": version}), encoding="utf-8")


def test_differential_rejects_framework_mismatch(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {"t.py::x": "passed"})
    b = _write_artifact(tmp_path, "b", {"t.py::x": "passed"}, framework_version="v0.1.7")
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", "--all"])
    assert result.exit_code == 2
    assert "incompatible framework/test-data provenance" in result.output


def test_differential_rejects_test_data_mismatch(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {"t.py::x": "passed"})
    changed = [{**_TEST_DATA[0], "commit": "different"}]
    b = _write_artifact(tmp_path, "b", {"t.py::x": "passed"}, test_data=changed)
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", "--all"])
    assert result.exit_code == 2
    assert "incompatible framework/test-data provenance" in result.output


def _selection_test_data(
    *, expected: str | None = None, recorded: str | None = None
) -> list[dict[str, object]]:
    """One-package test_data with a controlled selection identity (FX3).

    None omits the key (unknown); "" is a KNOWN empty selection.
    """
    item: dict[str, object] = dict(_TEST_DATA[0])
    if expected is not None:
        item["include_sha256"] = expected
    if recorded is not None:
        item["fetched"] = {"include_sha256": recorded}
    return [item]


def test_differential_rejects_recorded_selection_mismatch(tmp_path) -> None:
    """Same archive, different RECORDED extraction selections: exit 2 (FX3)."""
    a = _write_artifact(
        tmp_path, "a", {"t.py::x": "passed"}, test_data=_selection_test_data(recorded="narrow")
    )
    b = _write_artifact(
        tmp_path, "b", {"t.py::x": "passed"}, test_data=_selection_test_data(recorded="wide")
    )
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", "--all"])
    assert result.exit_code == 2
    assert "incompatible framework/test-data provenance" in result.output


def test_differential_rejects_expected_selection_mismatch(tmp_path) -> None:
    """Same archive, different EXPECTED (manifest) selections: exit 2 (FX3)."""
    a = _write_artifact(
        tmp_path, "a", {"t.py::x": "passed"}, test_data=_selection_test_data(expected="sel-a")
    )
    b = _write_artifact(
        tmp_path, "b", {"t.py::x": "passed"}, test_data=_selection_test_data(expected="sel-b")
    )
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", "--all"])
    assert result.exit_code == 2
    assert "incompatible framework/test-data provenance" in result.output


def test_differential_unknown_selection_merges(tmp_path) -> None:
    """Unknown-vs-known selection merges (FX3, same unknown rule as shard merge)."""
    a = _write_artifact(tmp_path, "a", {"t.py::x": "passed"}, test_data=_selection_test_data())
    b = _write_artifact(
        tmp_path,
        "b",
        {"t.py::x": "passed"},
        test_data=_selection_test_data(expected="sel", recorded="sel"),
    )
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", "--all"])
    assert result.exit_code == 0


def _receipt_test_data(
    *, commit: str | None = None, archive: str | None = None
) -> list[dict[str, object]]:
    """One-package test_data with a controlled fetch receipt (GX4).

    None omits the receipt key (unknown); the pin stays `_TEST_DATA`'s.
    """
    item: dict[str, object] = dict(_TEST_DATA[0])
    fetched: dict[str, object] = {}
    if commit is not None:
        fetched["commit"] = commit
    if archive is not None:
        fetched["archive_sha256"] = archive
    if fetched:
        item["fetched"] = fetched
    return [item]


def test_differential_rejects_different_recorded_archives(tmp_path) -> None:
    """Identical pins but different ACTUAL installs refuse to compare (GX4).

    Both sides pin the same commit/archive, but their fetch receipts
    record different installed commits and archives: attributing a
    vector disagreement to the provider would blame it for changed
    inputs.
    """
    a = _write_artifact(
        tmp_path,
        "a",
        {"t.py::x": "passed"},
        test_data=_receipt_test_data(commit="actual-a", archive="hash-a"),
    )
    b = _write_artifact(
        tmp_path,
        "b",
        {"t.py::x": "passed"},
        test_data=_receipt_test_data(commit="actual-b", archive="hash-b"),
    )
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", "--all"])
    assert result.exit_code == 2
    assert "incompatible framework/test-data provenance" in result.output


def test_differential_unknown_receipt_merges(tmp_path) -> None:
    """A side without a fetch receipt merges with a recorded one (GX4).

    Unknown falls back to the pin; identical pins agree.
    """
    a = _write_artifact(tmp_path, "a", {"t.py::x": "passed"}, test_data=_receipt_test_data())
    b = _write_artifact(
        tmp_path,
        "b",
        {"t.py::x": "passed"},
        test_data=_receipt_test_data(commit="abc123", archive="deadbeef"),
    )
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", "--all"])
    assert result.exit_code == 0


def _pinned_receipt_test_data(
    pin_commit: str,
    pin_archive: str,
    *,
    receipt_commit: str | None = None,
    receipt_archive: str | None = None,
) -> list[dict[str, object]]:
    """One-package test_data with a controlled pin AND receipt (HX5).

    None omits the receipt key (unknown); the pin is always explicit.
    """
    item: dict[str, object] = {
        **_TEST_DATA[0],
        "commit": pin_commit,
        "archive_sha256": pin_archive,
    }
    fetched: dict[str, object] = {}
    if receipt_commit is not None:
        fetched["commit"] = receipt_commit
    if receipt_archive is not None:
        fetched["archive_sha256"] = receipt_archive
    if fetched:
        item["fetched"] = fetched
    return [item]


def test_differential_pin_conflict_survives_stale_receipt(tmp_path) -> None:
    """Different pins refuse even when a stale receipt matches the other pin (HX5).

    Side A pins commit-a but its receipt still records commit-b (stale);
    side B pins commit-b with no receipt. The expected (pin) identity
    conflicts, so the gate must refuse (exit 2) instead of letting the
    receipt override erase the conflict.
    """
    a = _write_artifact(
        tmp_path,
        "a",
        {"t.py::x": "passed"},
        test_data=_pinned_receipt_test_data(
            "commit-a",
            "hash-a",
            receipt_commit="commit-b",
            receipt_archive="hash-b",
        ),
    )
    b = _write_artifact(
        tmp_path,
        "b",
        {"t.py::x": "passed"},
        test_data=_pinned_receipt_test_data("commit-b", "hash-b"),
    )
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", "--all"])
    assert result.exit_code == 2
    assert "incompatible framework/test-data provenance" in result.output


def test_differential_stale_receipt_vs_missing_receipt_refuses(tmp_path) -> None:
    """A stale install vs an unknown one refuses to compare (IX4).

    Identical pins, but side A's receipt records a DIFFERENT installed
    commit/archive (stale) while side B has no receipt (unknown falls
    back to the pin): the actual inputs provably fork, so the gate
    must refuse (exit 2) as it did before HX5 — not report a provider
    disagreement (exit 1) on the complete logs.
    """
    a = _write_artifact(
        tmp_path,
        "a",
        {"t.py::x": "passed"},
        test_data=_pinned_receipt_test_data(
            "abc123",
            "deadbeef",
            receipt_commit="stale-commit",
            receipt_archive="stale-hash",
        ),
    )
    b = _write_artifact(
        tmp_path,
        "b",
        {"t.py::x": "failed"},
        test_data=_pinned_receipt_test_data("abc123", "deadbeef"),
    )
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", "--all"])
    assert result.exit_code == 2
    assert "incompatible framework/test-data provenance" in result.output


def test_differential_matching_receipt_vs_missing_receipt_compares(tmp_path) -> None:
    """A receipt matching the pin still merges with an unknown side (IX4).

    Compatibility guard for the stale-vs-missing refusal: when the
    known receipt EQUALS the pin, the unknown side's pin fallback
    agrees and the comparison proceeds — a genuine verdict fork
    reports the disagreement (exit 1).
    """
    a = _write_artifact(
        tmp_path,
        "a",
        {"t.py::x": "passed"},
        test_data=_pinned_receipt_test_data("abc123", "deadbeef"),
    )
    b = _write_artifact(
        tmp_path,
        "b",
        {"t.py::x": "failed"},
        test_data=_pinned_receipt_test_data(
            "abc123",
            "deadbeef",
            receipt_commit="abc123",
            receipt_archive="deadbeef",
        ),
    )
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", "--all"])
    assert result.exit_code == 1
    assert "DISAGREE" in result.output


def test_differential_override_is_visible_once(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {"t.py::x": "passed"})
    b = _write_artifact(tmp_path, "b", {"t.py::x": "passed"})
    b.with_name("results.json").unlink()
    result = runner.invoke(
        app,
        [
            "differential",
            f"a={a}",
            f"b={b}",
            "--all",
            "--allow-unverified-provenance",
        ],
    )
    assert result.exit_code == 0
    assert result.output.count("WARNING: provenance verification disabled") == 1


def test_differential_rejects_incomplete_results_even_with_provenance_override(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {"t.py::x": "passed"})
    b = _write_artifact(tmp_path, "b", {"t.py::x": "passed"})
    results_path = b.with_name("results.json")
    payload = json.loads(results_path.read_text(encoding="utf-8"))
    payload["summary"] = {"incomplete": True}
    results_path.write_text(json.dumps(payload), encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "differential",
            f"a={a}",
            f"b={b}",
            "--all",
            "--allow-unverified-provenance",
        ],
    )

    assert result.exit_code == 2
    assert "incomplete" in result.output


def test_differential_rejects_harness_error_before_provenance_override(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    b.with_name("results.json").unlink()
    report = b
    report.write_text(
        report.read_text(encoding="utf-8")
        + json.dumps(
            {
                "$report_type": "HarnessError",
                "nodeid": _KAT_A.split("::", 1)[0],
                "outcome": "error",
                "returncode": 2,
                "completion_verified": False,
                "longrepr": "harness failed",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        [
            "differential",
            f"a={a}",
            f"b={report}",
            "--all",
            "--allow-unverified-provenance",
        ],
    )

    assert result.exit_code == 2
    assert "HarnessError" in result.output or "harness" in result.output.lower()


def test_differential_cannot_combine_two_revisions_of_one_sibling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    # Neither candidate revision is admissible: the first has incompatible
    # provenance, the second is incomplete. Combining the two can look clean.
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"}, framework_version="different")
    sibling = b.with_name("results.json")
    replacement = json.loads(a.with_name("results.json").read_text(encoding="utf-8"))
    replacement["summary"] = {"incomplete": True}
    original = Path.read_text
    reads = 0

    def refresh_after_read(path: Path, *args, **kwargs) -> str:
        nonlocal reads
        data = original(path, *args, **kwargs)
        if path == sibling:
            reads += 1
            if reads == 1:
                path.write_text(json.dumps(replacement), encoding="utf-8")
        return data

    monkeypatch.setattr(Path, "read_text", refresh_after_read)
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2, result.output
    assert "incompatible framework/test-data provenance" in result.output
    assert reads == 1


@pytest.mark.parametrize("override", [False, True])
@pytest.mark.parametrize(
    "extra",
    [
        {"summary": {"timeout": 1}},
        {"summary": {"crash_limited": 1}},
        {"units": [{"status": "timeout"}]},
        {"units": [{"incomplete": True}]},
        {"units": [{"completion_verified": False}]},
        {"units": [None]},
        {"units": None},
        {"summary": {"timeout": []}},
        {"summary": {"timeout": -1}},
        {"summary": {"incomplete": 0}},
        {"summary": {"crash_limited": "invalid"}},
        {"units": [{"incomplete": "no"}]},
        {"units": [{"completion_verified": 0}]},
    ],
)
def test_differential_checks_sibling_completion_evidence(
    tmp_path: Path, override: bool, extra: dict[str, object]
) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    sibling = b.with_name("results.json")
    payload = json.loads(sibling.read_text(encoding="utf-8"))
    payload.update(extra)
    sibling.write_text(json.dumps(payload), encoding="utf-8")
    args = ["differential", f"a={a}", f"b={b}"]
    if override:
        args.append("--allow-unverified-provenance")
    result = runner.invoke(app, args)
    assert result.exit_code == 2, result.output
    assert "sibling results.json" in " ".join(result.output.split())


def test_override_allows_missing_provenance_not_unreadable_results(tmp_path: Path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    sibling = b.with_name("results.json")
    args = ["differential", f"a={a}", f"b={b}", "--allow-unverified-provenance"]
    sibling.write_text('{"units": [{}]}', encoding="utf-8")
    assert runner.invoke(app, args).exit_code == 0
    sibling.write_text("{", encoding="utf-8")
    result = runner.invoke(app, args)
    assert result.exit_code == 2, result.output
    assert "cannot read provenance" in result.output


def test_differential_rejects_malformed_results_json(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    b.with_name("results.json").write_text("{not json}\n", encoding="utf-8")
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "cannot read provenance" in result.output


def test_differential_rejects_non_utf8_results_json(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    b.with_name("results.json").write_bytes(b"\xff\xfe")
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "cannot read provenance" in result.output


@pytest.mark.parametrize("error", [OSError("denied"), RuntimeError("path loop")])
def test_differential_translates_results_is_file_error(tmp_path, monkeypatch, error) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    blocked = b.with_name("results.json")
    original_is_file = Path.is_file

    def deny_is_file(path: Path, *args, **kwargs):
        if path == blocked:
            raise error
        return original_is_file(path, *args, **kwargs)

    monkeypatch.setattr(Path, "is_file", deny_is_file)
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "cannot read provenance" in result.output


def test_differential_override_keeps_report_validation_mandatory(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = tmp_path / "malformed.jsonl"
    b.write_text("{not json}\n", encoding="utf-8")
    result = runner.invoke(
        app,
        ["differential", f"a={a}", f"b={b}", "--allow-unverified-provenance"],
    )
    assert result.exit_code == 2
    assert "malformed report log" in result.output


def test_differential_override_keeps_comparability_mandatory(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_B: "passed"})
    result = runner.invoke(
        app,
        ["differential", f"a={a}", f"b={b}", "--allow-unverified-provenance"],
    )
    assert result.exit_code == 2
    assert "no comparable deterministic KAT node-ids" in result.output


def test_provenance_fingerprint_normalizes_test_data_order() -> None:
    first = {
        "provenance": {
            "framework": {"version": "v0.1.8", "dirty": False},
            "test_data": [_TEST_DATA[0], {**_TEST_DATA[0], "name": "acvp"}],
        }
    }
    second = {
        "provenance": {
            "framework": {"version": "v0.1.8", "dirty": False},
            "test_data": list(reversed(first["provenance"]["test_data"])),
        }
    }
    assert provenance_fingerprint(first) == provenance_fingerprint(second)


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"provenance": {}},
        {
            "provenance": {
                "framework": {"version": "v0.1.8", "dirty": True},
                "test_data": _TEST_DATA,
            }
        },
        {
            "provenance": {
                "framework": {"version": "v0.1.8", "dirty": False},
                "test_data": [_TEST_DATA[0], _TEST_DATA[0]],
            }
        },
        {
            "provenance": {
                "framework": {"version": "v0.1.8", "dirty": False},
                "test_data": [{**_TEST_DATA[0], "commit": None}],
            }
        },
        {
            "provenance": {
                "framework": {"version": "v0.1.8", "dirty": False},
                "test_data": [{**_TEST_DATA[0], "archive_sha256": ""}],
            }
        },
    ],
)
def test_provenance_fingerprint_rejects_untrusted_identity(payload) -> None:
    assert provenance_fingerprint(payload) is None


@pytest.mark.parametrize("field", ["name", "repo", "commit", "archive_sha256"])
def test_provenance_fingerprint_rejects_whitespace_only_test_data_identity(field) -> None:
    payload = {
        "provenance": {
            "framework": {"version": "v0.1.8", "dirty": False},
            "test_data": [{**_TEST_DATA[0], field: " \t\n"}],
        }
    }
    assert provenance_fingerprint(payload) is None


def test_provenance_fingerprint_accepts_either_present_boolean() -> None:
    """A#9: identity type-checks `present`; True/False both admitted (Task 4)."""

    def _print_for(present: object) -> object:
        return provenance_fingerprint(
            {
                "provenance": {
                    "framework": {"version": "v0.1.8", "dirty": False},
                    "test_data": [{**_TEST_DATA[0], "present": present}],
                }
            }
        )

    true_print = _print_for(True)
    false_print = _print_for(False)
    assert true_print is not None
    assert false_print is not None
    assert true_print != false_print
    assert _print_for("yes") is None
    assert provenance_fingerprints_agree([true_print, false_print]) is False


def test_provenance_fingerprint_rejects_whitespace_only_framework_version() -> None:
    payload = {
        "provenance": {
            "framework": {"version": " \t\n", "dirty": False},
            "test_data": _TEST_DATA,
        }
    }
    assert provenance_fingerprint(payload) is None


def test_provenance_fingerprint_retains_valid_identity_values() -> None:
    payload = {
        "provenance": {
            "framework": {"version": " v0.1.8 ", "dirty": False},
            "test_data": [
                {
                    "name": " wycheproof ",
                    "repo": " C2SP/wycheproof ",
                    "commit": " abc123 ",
                    "archive_sha256": " deadbeef ",
                    "present": True,
                }
            ],
        }
    }
    assert provenance_fingerprint(payload) == (
        " v0.1.8 ",
        False,
        (
            (
                " wycheproof ",
                " C2SP/wycheproof ",
                " abc123 ",
                " deadbeef ",
                True,
                None,
                None,
                None,
                None,
            ),
        ),
    )


def test_provenance_fingerprint_ignores_nonidentity_context() -> None:
    base = {
        "provenance": {
            "framework": {"version": "v0.1.8", "dirty": False},
            "test_data": _TEST_DATA,
        }
    }
    enriched = {
        "provenance": {
            **base["provenance"],
            "framework": {
                "version": "v0.1.8",
                "dirty": False,
                "source": "git-describe",
            },
            "provider": {"name": "softhsm2"},
            "crypto_backend": {"name": "openssl"},
            "environment": {"slots": 1},
        }
    }
    assert provenance_fingerprint(base) == provenance_fingerprint(enriched)


def test_provenance_fingerprint_carries_selection_identities() -> None:
    """The fingerprint carries expected + recorded selection identities (FX3)."""
    payload = {
        "provenance": {
            "framework": {"version": "v0.1.8", "dirty": False},
            "test_data": [
                {
                    **_TEST_DATA[0],
                    "include_sha256": "sel",
                    "fetched": {"include_sha256": "rec"},
                }
            ],
        }
    }
    assert provenance_fingerprint(payload) == (
        "v0.1.8",
        False,
        (("wycheproof", "C2SP/wycheproof", "abc123", "deadbeef", True, "sel", "rec", None, None),),
    )


def test_provenance_fingerprint_unknown_selection_is_none() -> None:
    """Absent or non-string selection keys read as unknown (None), never a value (FX3)."""
    payload = {
        "provenance": {
            "framework": {"version": "v0.1.8", "dirty": False},
            "test_data": [
                {**_TEST_DATA[0], "include_sha256": 42, "fetched": {"include_sha256": None}},
            ],
        }
    }
    assert provenance_fingerprint(payload) == (
        "v0.1.8",
        False,
        (("wycheproof", "C2SP/wycheproof", "abc123", "deadbeef", True, None, None, None, None),),
    )


def test_provenance_fingerprint_prefers_receipt_commit_and_archive() -> None:
    """Pin stays in commit/archive; the receipt rides alongside (GX4, HX5).

    GX4 first fingerprinted the installed receipt, but as an override
    that erased the pin check; HX5 keeps both: the pin in its slots
    (exact match) and the receipt in its own (unknown rule).
    """
    with_receipt = {
        "provenance": {
            "framework": {"version": "v0.1.8", "dirty": False},
            "test_data": [
                {
                    **_TEST_DATA[0],
                    "fetched": {"commit": "actual123", "archive_sha256": "actualhash"},
                }
            ],
        }
    }
    assert provenance_fingerprint(with_receipt) == (
        "v0.1.8",
        False,
        (
            (
                "wycheproof",
                "C2SP/wycheproof",
                "abc123",
                "deadbeef",
                True,
                None,
                None,
                "actual123",
                "actualhash",
            ),
        ),
    )
    # Absent or non-string receipt fields read as unknown, never as values.
    without_receipt = {
        "provenance": {
            "framework": {"version": "v0.1.8", "dirty": False},
            "test_data": [{**_TEST_DATA[0], "fetched": {"commit": 42, "archive_sha256": "  "}}],
        }
    }
    assert provenance_fingerprint(without_receipt) == (
        "v0.1.8",
        False,
        (("wycheproof", "C2SP/wycheproof", "abc123", "deadbeef", True, None, None, None, None),),
    )


def _fingerprint_with_identities(
    pin_commit: str,
    pin_archive: str,
    *,
    recorded_commit: str | None = None,
    recorded_archive: str | None = None,
) -> ProvenanceFingerprint:
    """One-package fingerprint with a controlled pin + receipt (HX5)."""
    item: dict[str, object] = {
        **_TEST_DATA[0],
        "commit": pin_commit,
        "archive_sha256": pin_archive,
    }
    fetched: dict[str, object] = {}
    if recorded_commit is not None:
        fetched["commit"] = recorded_commit
    if recorded_archive is not None:
        fetched["archive_sha256"] = recorded_archive
    if fetched:
        item["fetched"] = fetched
    payload = {
        "provenance": {
            "framework": {"version": "v0.1.8", "dirty": False},
            "test_data": [item],
        }
    }
    fingerprint = provenance_fingerprint(payload)
    assert fingerprint is not None
    return fingerprint


def test_provenance_fingerprint_carries_pin_and_recorded_identities() -> None:
    """Expected (pin) and installed (receipt) identities compare independently (HX5).

    The pin stays in the commit/archive slots (exact match); the ACTUAL
    installed identity (receipt when known, else the pin) must match
    exactly across sides (IX4: unknown merges with a matching actual,
    but a stale receipt against an unknown side refuses, as do two
    known forks) -- so neither check can erase the other.
    """
    pinned = _fingerprint_with_identities(
        "abc123", "deadbeef", recorded_commit="actual123", recorded_archive="actualhash"
    )
    assert pinned == (
        "v0.1.8",
        False,
        (
            (
                "wycheproof",
                "C2SP/wycheproof",
                "abc123",
                "deadbeef",
                True,
                None,
                None,
                "actual123",
                "actualhash",
            ),
        ),
    )
    # Absent or blank receipt fields read as unknown, never as values.
    blanked = _fingerprint_with_identities(
        "abc123", "deadbeef", recorded_commit="  ", recorded_archive=""
    )
    assert blanked[2][0][7:] == (None, None)
    # Pin-vs-pin is exact: a stale receipt matching the other pin cannot
    # paper over differing pins...
    stale = _fingerprint_with_identities(
        "commit-a", "hash-a", recorded_commit="commit-b", recorded_archive="hash-b"
    )
    other = _fingerprint_with_identities("commit-b", "hash-b")
    assert provenance_fingerprints_agree([stale, other]) is False
    # ...while the actual install identity keeps the GX4 rule (IX4):
    # unknown merges with a matching actual, but a stale receipt
    # against an unknown side refuses, as do two known forks.
    matching = _fingerprint_with_identities(
        "abc123", "deadbeef", recorded_commit="abc123", recorded_archive="deadbeef"
    )
    assert provenance_fingerprints_agree([blanked, matching]) is True
    assert provenance_fingerprints_agree([blanked, pinned]) is False
    forked = _fingerprint_with_identities(
        "abc123", "deadbeef", recorded_commit="other", recorded_archive="other-hash"
    )
    assert provenance_fingerprints_agree([pinned, forked]) is False


def _fingerprint_with_selection(
    *, expected: str | None = None, recorded: str | None = None
) -> ProvenanceFingerprint:
    """One-package fingerprint with a controlled selection identity (FX3)."""
    item: dict[str, object] = dict(_TEST_DATA[0])
    if expected is not None:
        item["include_sha256"] = expected
    if recorded is not None:
        item["fetched"] = {"include_sha256": recorded}
    payload = {
        "provenance": {
            "framework": {"version": "v0.1.8", "dirty": False},
            "test_data": [item],
        }
    }
    fingerprint = provenance_fingerprint(payload)
    assert fingerprint is not None
    return fingerprint


def test_provenance_fingerprints_agree_unknown_rule() -> None:
    """Unknown merges with known; two KNOWN differing values disagree (FX3)."""
    unknown = _fingerprint_with_selection()
    narrow = _fingerprint_with_selection(expected="sel", recorded="narrow")
    wide = _fingerprint_with_selection(expected="sel", recorded="wide")
    assert provenance_fingerprints_agree([unknown, narrow]) is True
    assert provenance_fingerprints_agree([narrow, narrow]) is True
    assert provenance_fingerprints_agree([narrow, wide]) is False
    # An unknown third side never masks a conflict between two known ones:
    # the known values collect across ALL sides, not just against the first.
    assert provenance_fingerprints_agree([unknown, narrow, wide]) is False


def test_provenance_fingerprints_agree_known_empty() -> None:
    """Two KNOWN-empty selections ("") agree: no false conflict (FX3)."""
    empty = _fingerprint_with_selection(expected="", recorded="")
    assert provenance_fingerprints_agree([empty, empty]) is True
    assert (
        provenance_fingerprints_agree([empty, _fingerprint_with_selection(recorded="wide")])
        is False
    )


def test_differential_rejects_duplicate_provider_names(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    result = runner.invoke(app, ["differential", f"same={a}", f"same={b}"])
    assert result.exit_code == 2
    assert "duplicate provider name" in result.output


def test_differential_rejects_duplicate_report_paths(tmp_path) -> None:
    report = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    alias_dir = report.parent / "alias"
    alias_dir.mkdir()
    alias = alias_dir / ".." / report.name
    result = runner.invoke(app, ["differential", f"a={report}", f"b={alias}"])
    assert result.exit_code == 2
    assert "duplicate report path" in result.output


@pytest.mark.parametrize("minimum", [0, 1, 3])
def test_differential_rejects_invalid_minimum(tmp_path, minimum: int) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    result = runner.invoke(
        app,
        ["differential", f"a={a}", f"b={b}", "--min-providers", str(minimum)],
    )
    assert result.exit_code == 2
    if minimum < 2:
        assert "--min-providers must be at least 2" in result.output
    else:
        assert "--min-providers 3 exceeds 2 unique provider inputs" in result.output


def test_differential_rejects_blank_explicit_provider_name(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    result = runner.invoke(app, ["differential", f" ={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "provider name must not be empty" in result.output


def test_differential_rejects_empty_report_path(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    result = runner.invoke(app, ["differential", f"a={a}", "b="])
    assert result.exit_code == 2
    assert "report path must not be empty" in result.output


def test_differential_rejects_directory_report_path(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    directory = tmp_path / "directory"
    directory.mkdir()
    result = runner.invoke(app, ["differential", f"a={a}", f"b={directory}"])
    assert result.exit_code == 2
    assert "report log is not a file" in result.output


def test_differential_translates_is_file_oserror(tmp_path, monkeypatch) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    blocked = _write_artifact(tmp_path, "blocked", {_KAT_A: "passed"})
    original_is_file = Path.is_file

    def deny_is_file(path: Path, *args, **kwargs):
        if path == blocked:
            raise OSError("denied")
        return original_is_file(path, *args, **kwargs)

    monkeypatch.setattr(Path, "is_file", deny_is_file)
    result = runner.invoke(app, ["differential", f"a={a}", f"b={blocked}"])
    assert result.exit_code == 2
    assert "cannot resolve report path" in result.output


@pytest.mark.parametrize("method_name", ["expanduser", "resolve"])
def test_differential_translates_path_runtime_error(
    tmp_path, monkeypatch, method_name: str
) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    blocked = _write_artifact(tmp_path, "blocked", {_KAT_A: "passed"})
    original_method = getattr(Path, method_name)

    def fail_blocked(path: Path, *args, **kwargs):
        if path == blocked:
            raise RuntimeError("path loop")
        return original_method(path, *args, **kwargs)

    monkeypatch.setattr(Path, method_name, fail_blocked)
    result = runner.invoke(app, ["differential", f"a={a}", f"b={blocked}"])
    assert result.exit_code == 2
    assert "cannot resolve report path" in result.output


def test_differential_rejects_empty_report_log(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = tmp_path / "empty.jsonl"
    b.write_text(" \n", encoding="utf-8")
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "report log is empty" in result.output


def test_differential_rejects_a_line_that_is_nested_too_deep(tmp_path) -> None:
    """Exit 1 would say that the modules disagree."""
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = tmp_path / "deep.jsonl"
    b.write_text("[" * 200_000 + "\n", encoding="utf-8")
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2, result.output
    assert "malformed report log" in result.output


def test_differential_rejects_malformed_report_log(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = tmp_path / "malformed.jsonl"
    b.write_text("{not json}\n", encoding="utf-8")
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "malformed report log" in result.output


@pytest.mark.parametrize(
    ("records", "message"),
    [
        ([[]], "expected JSON object"),
        (
            [
                {
                    "$report_type": "TestReport",
                    "nodeid": _KAT_A,
                    "when": "call",
                    "outcome": "passed",
                },
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
            "first record is not SessionStart",
        ),
        (
            [
                {"$report_type": "SessionStart"},
                {"$report_type": "SessionStart"},
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
            "the session before this line has no end",
        ),
        (
            [
                {"$report_type": "SessionStart"},
                {
                    "$report_type": "TestReport",
                    "nodeid": "t.py::a[b]",
                    "when": "setup",
                    "outcome": "passed",
                },
                # up to 0.3.5 there is no record of the early end
                {"$report_type": "SessionStart"},
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
            "ended early (crash, kill or timeout) after a record of t.py::a[b]",
        ),
        (
            [
                {"$report_type": "SessionStart"},
                {"$report_type": "ProcessCutOff", "nodeid": "t.py::a[b]", "module_loaded": True},
                {"$report_type": "SessionStart"},
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
            "ended early (crash, kill or timeout) during t.py::a[b]",
        ),
        (
            [
                {"$report_type": "SessionStart"},
                {"$report_type": "SessionFinish", "exitstatus": 0},
                {"$report_type": "SessionFinish", "exitstatus": 0},
            ],
            "invalid SessionFinish",
        ),
        (
            [
                {"$report_type": "SessionStart"},
                {"$report_type": "SessionFinish", "exitstatus": True},
            ],
            "invalid SessionFinish",
        ),
        (
            [
                {"$report_type": "SessionStart"},
                {"$report_type": "SessionFinish", "exitstatus": "1"},
            ],
            "invalid SessionFinish",
        ),
    ],
)
def test_differential_rejects_structurally_malformed_report_log(
    tmp_path, monkeypatch: pytest.MonkeyPatch, records: list[object], message: str
) -> None:
    monkeypatch.setattr(differential_error_console, "_width", 30)
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = tmp_path / "structurally-invalid.jsonl"
    _write_records(b, records)
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert message in " ".join(result.output.split())


def test_differential_rejects_invalid_utf8_report_log(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = tmp_path / "invalid-utf8.jsonl"
    b.write_bytes(b"\xff\n")
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "cannot read report log" in result.output


def test_differential_rejects_report_without_test_outcomes(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = tmp_path / "session-only.jsonl"
    _write_records(
        b,
        [
            {"$report_type": "SessionStart", "pytest_version": "test"},
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "report log contains no test outcomes" in result.output


@pytest.mark.parametrize(
    "record",
    [
        {"nodeid": _KAT_A, "when": "call", "outcome": "passed"},
        {"$report_type": "TestReport", "when": "call", "outcome": "passed"},
        {"$report_type": "TestReport", "nodeid": _KAT_A, "outcome": "passed"},
        {"$report_type": "TestReport", "nodeid": _KAT_A, "when": "call"},
        {
            "$report_type": "TestReport",
            "nodeid": _KAT_A,
            "when": "unknown",
            "outcome": "passed",
        },
        {
            "$report_type": "TestReport",
            "nodeid": _KAT_A,
            "when": "call",
            "outcome": "unknown",
        },
        {
            "$report_type": "TestReport",
            "nodeid": _KAT_A,
            "when": [],
            "outcome": "passed",
        },
        {
            "$report_type": "TestReport",
            "nodeid": _KAT_A,
            "when": "call",
            "outcome": {},
        },
    ],
)
def test_differential_rejects_semantically_malformed_report_record(
    tmp_path, record: dict[str, object]
) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = tmp_path / "invalid-record.jsonl"
    _write_records(
        b,
        [
            {"$report_type": "SessionStart", "pytest_version": "test"},
            record,
            {"$report_type": "SessionFinish", "exitstatus": 0},
        ],
    )
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "malformed report log" in result.output


def test_differential_rejects_incomplete_report_log(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = tmp_path / "incomplete.jsonl"
    _write_records(
        b,
        [
            {"$report_type": "SessionStart", "pytest_version": "test"},
            {
                "$report_type": "TestReport",
                "nodeid": _KAT_A,
                "when": "call",
                "outcome": "passed",
            },
        ],
    )
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "incomplete report log" in result.output


def test_differential_rejects_unreadable_report_log(tmp_path, monkeypatch) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    blocked = _write_artifact(tmp_path, "blocked", {_KAT_A: "passed"})
    original_open = Path.open

    def deny_blocked(path: Path, *args, **kwargs):
        if path == blocked:
            raise OSError("denied")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", deny_blocked)
    result = runner.invoke(app, ["differential", f"a={a}", f"b={blocked}"])
    assert result.exit_code == 2
    assert "cannot read report log" in result.output


def test_differential_rejects_disjoint_evidence(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_B: "passed"})
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "no comparable deterministic KAT node-ids" in result.output


def test_differential_rejects_provider_outside_comparison_graph(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    c = _write_artifact(tmp_path, "c", {_KAT_B: "passed"})
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", f"c={c}"])
    assert result.exit_code == 2
    assert "provider evidence is disconnected" in result.output
    assert "c" in result.output


def test_differential_rejects_disconnected_comparison_islands(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    c = _write_artifact(tmp_path, "c", {_KAT_B: "passed"})
    d = _write_artifact(tmp_path, "d", {_KAT_B: "passed"})
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", f"c={c}", f"d={d}"])
    assert result.exit_code == 2
    assert "provider evidence is disconnected" in result.output


def test_differential_accepts_connected_comparison_chain(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed", _KAT_B: "passed"})
    c = _write_artifact(tmp_path, "c", {_KAT_B: "passed"})
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", f"c={c}"])
    assert result.exit_code == 0
    assert "2 comparable deterministic KAT node-ids" in result.output


def test_differential_reports_comparable_node_count(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 0
    assert "1 comparable deterministic KAT node-ids" in result.output


@pytest.mark.parametrize("override", [False, True])
@pytest.mark.parametrize(
    ("teardown", "finalize", "status", "reason"),
    [
        ("failed", "ok", 1, "failed teardown"),
        ("skipped", "ok", 0, "skipped teardown"),
        ("passed", "failed", 0, "TeardownFinalize"),
        ("passed", "timeout", 0, "TeardownFinalize"),
        ("passed", "crashed", 0, "TeardownFinalize"),
        ("passed", None, 0, "TeardownFinalize"),
        *(("passed", "ok", code, f"exitstatus {code}") for code in (-1, 2, 3, 4, 5, 6, 42)),
    ],
)
def test_differential_refuses_broken_lifecycle_despite_agreeing_calls(
    tmp_path: Path, override: bool, teardown: str, finalize: str | None, status: int, reason: str
) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    _write_records(
        b,
        [
            {"$report_type": "SessionStart"},
            _call(_KAT_A, "passed"),
            {
                "$report_type": "TestReport",
                "nodeid": _KAT_A,
                "when": "teardown",
                "outcome": teardown,
            },
            {"$report_type": "SessionFinish", "exitstatus": status},
            {"$report_type": "TeardownFinalize", "outcome": finalize},
        ],
    )
    args = ["differential", f"a={a}", f"b={b}"]
    if override:
        args.append("--allow-unverified-provenance")
    result = runner.invoke(app, args)
    assert result.exit_code == 2, result.output
    assert reason in " ".join(result.output.split())
    assert "DISAGREE" not in result.output


@pytest.mark.parametrize(("vote", "expected"), [("passed", 0), ("failed", 1)])
def test_differential_allows_empty_session_beside_completed_test(
    tmp_path: Path, vote: str, expected: int
) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: vote})
    _write_records(
        b,
        [
            {"$report_type": "SessionStart"},
            _call(_KAT_A, vote),
            {"$report_type": "SessionFinish", "exitstatus": expected},
            {"$report_type": "SessionStart"},
            {"$report_type": "CollectReport", "nodeid": "", "outcome": "passed"},
            {"$report_type": "SessionFinish", "exitstatus": 5},
            {"$report_type": "TeardownFinalize", "outcome": "ok"},
        ],
    )
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == expected, result.output
    assert ("DISAGREE" in result.output) == (expected == 1)


def test_differential_accepts_nonzero_integer_exitstatus_and_summary_after_finish(
    tmp_path,
) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    records = [
        {"$report_type": "SessionStart", "pytest_version": "test"},
        {
            "$report_type": "TestReport",
            "when": "call",
            "outcome": "passed",
            "nodeid": _KAT_A,
        },
        {"$report_type": "SessionFinish", "exitstatus": 1},
        {"$report_type": "TeardownFinalize", "outcome": "ok"},
    ]
    _write_records(b, records)
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 0
    assert "1 comparable deterministic KAT node-ids" in result.output


def test_differential_accepts_complete_multi_session_log_with_global_records(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    records = [
        {"$report_type": "CoverageReport", "scope": "global"},
        {"$report_type": "SessionStart", "pytest_version": "test"},
        {
            "$report_type": "TestReport",
            "when": "call",
            "outcome": "passed",
            "nodeid": _KAT_A,
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
        {"$report_type": "SelectionReport", "selected": 1},
        {"$report_type": "SessionStart", "pytest_version": "test"},
        {
            "$report_type": "TestReport",
            "when": "call",
            "outcome": "passed",
            "nodeid": _KAT_A,
        },
        {"$report_type": "SessionFinish", "exitstatus": 0},
    ]
    _write_records(b, records)

    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])

    assert result.exit_code == 0
    assert "1 comparable deterministic KAT node-ids" in result.output


def test_differential_rejects_failed_collection_before_provenance_override(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    b.with_name("results.json").unlink()
    _write_records(
        b,
        [
            {"$report_type": "SessionStart", "pytest_version": "test"},
            {
                "$report_type": "CollectReport",
                "nodeid": "test_broken.py",
                "when": "collect",
                "outcome": "failed",
                "longrepr": "SyntaxError: invalid syntax",
            },
            {
                "$report_type": "TestReport",
                "when": "call",
                "outcome": "passed",
                "nodeid": _KAT_A,
            },
            {"$report_type": "SessionFinish", "exitstatus": 2},
        ],
    )

    result = runner.invoke(
        app,
        [
            "differential",
            f"a={a}",
            f"b={b}",
            "--allow-unverified-provenance",
        ],
    )

    assert result.exit_code == 2
    assert "failed CollectReport" in result.output


def test_differential_rejects_test_report_after_session_finish(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {_KAT_A: "passed"})
    b = _write_artifact(tmp_path, "b", {_KAT_A: "passed"})
    records = [
        {"$report_type": "SessionStart", "pytest_version": "test"},
        {"$report_type": "SessionFinish", "exitstatus": 0},
        {
            "$report_type": "TestReport",
            "when": "call",
            "outcome": "passed",
            "nodeid": _KAT_A,
        },
    ]
    _write_records(b, records)
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "malformed report log" in result.output


def test_differential_cli_flags_kat_odd_one_out(tmp_path) -> None:
    kat = _KAT_A
    a = _write_artifact(tmp_path, "a", {kat: "passed"})
    b = _write_artifact(tmp_path, "b", {kat: "passed"})
    c = _write_artifact(tmp_path, "c", {kat: "failed"})
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", f"c={c}"])
    assert result.exit_code == 1  # a disagreement is a finding
    assert "DISAGREE" in result.output
    assert "odd-one-out=c" in result.output


def test_differential_cli_clean_when_unanimous(tmp_path) -> None:
    kat = _KAT_A
    a = _write_artifact(tmp_path, "a", {kat: "passed"})
    b = _write_artifact(tmp_path, "b", {kat: "passed"})
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}"])
    assert result.exit_code == 0


def test_load_provider_outcomes_uses_call_phase_and_setup_skips() -> None:
    records = [
        {"$report_type": "TestReport", "when": "setup", "outcome": "passed", "nodeid": "t::a"},
        {"$report_type": "TestReport", "when": "call", "outcome": "failed", "nodeid": "t::a"},
        {"$report_type": "TestReport", "when": "setup", "outcome": "skipped", "nodeid": "t::b"},
        {
            "$report_type": "TestReport",
            "when": "call",
            "outcome": "skipped",
            "wasxfail": "reason",
            "nodeid": "t::c",
        },
        {"$report_type": "TestReport", "when": "setup", "outcome": "failed", "nodeid": "t::d"},
        {"when": "call", "outcome": "passed", "nodeid": "t::fabricated"},
        {"$report_type": "TestReport", "when": "call", "nodeid": "t::missing-outcome"},
    ]
    got = load_provider_outcomes(records)
    assert got == {"t::a": "failed", "t::b": "skipped", "t::c": "xfailed", "t::d": "failed"}
    assert "t::fabricated" not in got
    assert "t::missing-outcome" not in got


@pytest.mark.parametrize(
    "nodeid",
    [
        "src/pkcs11_check/testcases/wycheproof/test_rsa.py::test_kat[v1]",
        "src/pkcs11_check/testcases/acvp/aes/test_cbc.py::test_kat[v1]",
        "src/pkcs11_check/testcases/test_cctv_ecdsa.py::test_kat[v1]",
        r"src\pkcs11_check\testcases\wycheproof\test_rsa.py::test_kat[v1]",
    ],
)
def test_is_kat_nodeid_accepts_only_explicit_kat_paths(nodeid: str) -> None:
    assert is_kat_nodeid(nodeid)


@pytest.mark.parametrize(
    "nodeid",
    [
        "src/pkcs11_check/testcases/x509/test_store.py::test_round_trip",
        "src/pkcs11_check/testcases/test_x509.py::test_identity",
        "src/pkcs11_check/testcases/not_wycheproof/test_fake.py::test_case",
        "src/pkcs11_check/testcases/security/test_cctv_fake.py::test_case",
        "vendor/wycheproof/test_fake.py::test_case",
    ],
)
def test_is_kat_nodeid_rejects_non_kat_paths(nodeid: str) -> None:
    assert not is_kat_nodeid(nodeid)


def test_cross_platform_nodeids_compare_as_one_test() -> None:
    windows = load_provider_outcomes(
        [
            {
                "$report_type": "TestReport",
                "when": "call",
                "outcome": "passed",
                "nodeid": r"src\pkcs11_check\testcases\wycheproof\test_rsa.py::test_kat[v1]",
            }
        ]
    )
    posix = load_provider_outcomes(
        [
            {
                "$report_type": "TestReport",
                "when": "call",
                "outcome": "failed",
                "nodeid": "src/pkcs11_check/testcases/wycheproof/test_rsa.py::test_kat[v1]",
            }
        ]
    )

    disagreements = find_disagreements({"windows": windows, "posix": posix})

    assert len(disagreements) == 1
    assert disagreements[0].nodeid == "testcases/wycheproof/test_rsa.py::test_kat[v1]"


def _call(nodeid: str, outcome: str) -> dict[str, object]:
    return {
        "$report_type": "TestReport",
        "when": "call",
        "outcome": outcome,
        "nodeid": nodeid,
    }


def test_retained_attempts_fold_by_outcome_priority() -> None:
    """S9: fail-then-pass must not collapse to a clean pass (exit-0 lie)."""
    got = load_provider_outcomes([_call("t::a", "failed"), _call("t::a", "passed")])
    assert got == {"t::a": "failed"}
    got = load_provider_outcomes([_call("t::a", "passed"), _call("t::a", "failed")])
    assert got == {"t::a": "failed"}
    got = load_provider_outcomes([_call("t::a", "passed"), _call("t::a", "passed")])
    assert got == {"t::a": "passed"}


def _setup(nodeid: str, outcome: str) -> dict[str, object]:
    return {
        "$report_type": "TestReport",
        "when": "setup",
        "outcome": outcome,
        "nodeid": nodeid,
    }


def test_retained_setup_failure_folds_and_marks_mixed_both_orders() -> None:
    """S9/F3: a retained pass beside a setup failure is mixed evidence
    in either order -- never a clean pass."""
    for records in (
        [_call("t::a", "passed"), _setup("t::a", "failed")],
        [_setup("t::a", "failed"), _call("t::a", "passed")],
    ):
        assert load_provider_outcomes(records) == {"t::a": "failed"}
        assert load_provider_mixed_attempts(records) == {"t::a": frozenset({"pass", "failure"})}
    # A setup skip beside a pass stays clean (skips are not attempts).
    records = [_call("t::a", "passed"), _setup("t::a", "skipped")]
    assert load_provider_outcomes(records) == {"t::a": "passed"}
    assert load_provider_mixed_attempts(records) == {}


def test_retained_real_xfail_form_marks_mixed() -> None:
    """The strict CLI reader's xfail shape is ``skipped`` + ``wasxfail``
    (never a literal ``xfailed`` outcome); a pass beside it is mixed."""
    xfail_rec = {
        "$report_type": "TestReport",
        "when": "call",
        "outcome": "skipped",
        "wasxfail": "provider deviation",
        "nodeid": "t::a",
    }
    records = [_call("t::a", "passed"), xfail_rec]
    assert load_provider_outcomes(records) == {"t::a": "xfailed"}
    assert load_provider_mixed_attempts(records) == {"t::a": frozenset({"pass", "xfail"})}


def test_mixed_attempts_are_preserved_as_evidence() -> None:
    mixed = load_provider_mixed_attempts(
        [
            _call("t::a", "failed"),
            _call("t::a", "passed"),
            _call("t::b", "passed"),
            _call("t::b", "skipped"),
            _call("t::c", "xfailed"),
        ]
    )
    assert mixed == {"t::a": frozenset({"pass", "failure"})}


def test_mixed_provider_disagrees_even_when_folded_outcomes_agree() -> None:
    """A intermittently passes (pass->xfailed folds to xfailed) while B is
    cleanly xfailed: folded classes agree, but A's mixture is evidence of
    disagreement and must surface."""
    per_provider = {
        "prov_a": load_provider_outcomes([_call("t::a", "passed"), _call("t::a", "xfailed")]),
        "prov_b": load_provider_outcomes([_call("t::a", "xfailed")]),
    }
    per_provider_mixed = {
        "prov_a": load_provider_mixed_attempts([_call("t::a", "passed"), _call("t::a", "xfailed")]),
        "prov_b": {},
    }
    disagreements = find_disagreements(per_provider, per_provider_mixed=per_provider_mixed)
    assert len(disagreements) == 1
    assert disagreements[0].mixed_providers == ("prov_a",)
    assert disagreements[0].minority_providers == ["prov_a"]


def test_odd_one_out_on_deterministic_vector() -> None:
    # 3 providers run the same KAT node-id; two pass, one fails -> the failer is the suspect.
    per_provider = {
        "prov_a": {"t.py::kat[v1]": "passed"},
        "prov_b": {"t.py::kat[v1]": "passed"},
        "prov_c": {"t.py::kat[v1]": "failed"},
    }
    disagreements = find_disagreements(per_provider)
    assert len(disagreements) == 1
    d = disagreements[0]
    assert d.nodeid == "t.py::kat[v1]"
    assert d.majority == "pass"
    assert d.minority_providers == ["prov_c"]


def test_unanimous_pass_is_not_flagged() -> None:
    per_provider = {
        "a": {"t.py::v": "passed"},
        "b": {"t.py::v": "passed"},
        "c": {"t.py::v": "passed"},
    }
    assert find_disagreements(per_provider) == []


def test_skips_excluded_as_capability_gaps() -> None:
    # A provider that SKIPPED (capability gap) is not a disagreement with those that ran.
    per_provider = {
        "a": {"t.py::v": "passed"},
        "b": {"t.py::v": "passed"},
        "c": {"t.py::v": "skipped"},
    }
    assert find_disagreements(per_provider) == []


def test_below_min_providers_not_flagged() -> None:
    # Only one provider actually attempted -> nothing to compare.
    per_provider = {
        "a": {"t.py::v": "passed"},
        "b": {"t.py::v": "skipped"},
    }
    assert find_disagreements(per_provider, min_providers=2) == []


def test_two_way_disagreement_flagged_without_majority() -> None:
    # With exactly 2 attempts that disagree, both are named (no majority to single one out).
    per_provider = {"a": {"t.py::v": "passed"}, "b": {"t.py::v": "failed"}}
    d = find_disagreements(per_provider, min_providers=2)
    assert len(d) == 1
    assert d[0].majority == "tie"
    assert sorted(d[0].minority_providers) == ["a", "b"]


def test_nodeid_filter_restricts_to_kat_suites() -> None:
    per_provider = {
        "a": {"wp.py::kat[v]": "passed", "other.py::x": "passed"},
        "b": {"wp.py::kat[v]": "failed", "other.py::x": "failed"},
    }
    d = find_disagreements(per_provider, nodeid_filter=frozenset({"wp.py::kat[v]"}))
    assert [x.nodeid for x in d] == ["wp.py::kat[v]"]


def test_differential_compares_installations_in_different_folders(tmp_path) -> None:
    kat = "pkcs11_check/testcases/wycheproof/test_rsa.py::test_kat[a]"
    a = _write_artifact(tmp_path, "a", {f"opt/one/site-packages/{kat}": "passed"})
    b = _write_artifact(tmp_path, "b", {f"src/{kat}": "failed"})
    c = _write_artifact(tmp_path, "c", {f"src/{kat}": "passed"})
    result = runner.invoke(app, ["differential", f"a={a}", f"b={b}", f"c={c}"])
    assert result.exit_code == 1, result.output
    assert "odd-one-out=b" in result.output and "1 comparable" in result.output


def test_differential_keeps_tests_of_other_folders_apart(tmp_path) -> None:
    a = _write_artifact(tmp_path, "a", {"one/testcases/test_x.py::t": "passed"})
    b = _write_artifact(tmp_path, "b", {"two/testcases/test_x.py::t": "failed"})
    result = runner.invoke(app, ["differential", "--all", f"a={a}", f"b={b}"])
    assert result.exit_code == 2
    assert "no comparable node-ids" in result.output
