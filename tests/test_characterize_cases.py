"""Offline occurrence profile semantics using the real product exporter."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.evidence import export_ledger, load_ledger
from tests._plain_cli_runner import PlainCliRunner

ONE = "ordinary/file.py::test_input[variant-a]"
TWO = "ordinary/file.py::test_output[variant-b]"


def run(*opts: object, ok: bool = True, human: bool = False) -> str:
    args = ["characterize", *map(str, opts)]
    if not human:
        args += ["--output", "json"]
    result = PlainCliRunner().invoke(app, args)
    assert result.exit_code == (0 if ok else 2), (result.output, result.exception)
    return result.output


def view(*opts: object) -> dict[str, Any]:
    r = json.loads(run(*opts))
    assert isinstance(r, dict)
    return r


def key(node: str) -> str:
    return hashlib.sha256(node.encode()).hexdigest()


def write(
    path: Path,
    entries: list[tuple[str, int, str]],
    *,
    complete: bool = True,
    raw: str | None = None,
) -> Path:
    records: list[dict[str, Any]] = [{"$report_type": "SessionStart"}]
    for node, attempt, outcome in entries:
        records.append({"$report_type": "IsolatedUnitReport", "target": node, "attempt": attempt})
        for when in ("setup", "call", "teardown"):
            records.append(
                {
                    "$report_type": "TestReport",
                    "nodeid": node,
                    "when": when,
                    "outcome": outcome if when == "call" else "passed",
                    "duration": 0.0,
                }
            )
    if complete:
        records.append({"$report_type": "SessionFinish", "exitstatus": 0})
    source = json.dumps(records).encode()
    identity = {
        "raw_stream_sha256": raw or hashlib.sha256(source).hexdigest(),
        "raw_stream_bytes": str(len(source)),
        "shard_id": "private-owner",
    }
    sink = io.StringIO()
    export_ledger(records, identity, sink)
    path.write_bytes(sink.getvalue().encode())
    return path


def mutate(path: Path, n: int, **values: Any) -> None:
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    rows[n].update(values)
    path.write_bytes(b"".join(json.dumps(item).encode() + b"\n" for item in rows))


def test_real_export_retry_pass_is_not_a_clean_witness(tmp_path: Path) -> None:
    a = write(tmp_path / "a", [(ONE, 0, "failed"), (ONE, 1, "passed"), (TWO, 0, "passed")])
    b = write(tmp_path / "b", [(ONE, 0, "passed")])
    profile = tmp_path / "profile"
    opts = ["--case", ONE, "--case", TWO]
    r = view("--ledger", a, "--ledger", b, *opts, "--save", profile)
    assert r["current"]["eligible_sources"] == 0 and not r["compatibility_verdict"]
    cases = r["current"]["cases"]
    assert cases["minimal_gaps"] == [sorted([key(ONE), key(TWO)])]
    assert not cases["witnesses"]
    original = next(d for d in cases["sources"] if d["rows"] == 9)
    assert original["observed"]["failed"] == 1 and original["observed"]["passed"] == 8
    first = original["requested"][key(ONE)]
    assert first["call_passes"] == 1 and not first["one_triplet"]
    assert [row[-1] for row in first["occurrences"] if row[0] == "call"] == ["failed", "passed"]
    assert view(profile, *opts) == r == view(profile, "--ledger", b, *opts)
    assert view(profile, "--case", "sha256:" + key(ONE))["current"]["cases"]["witnesses"]
    assert view(profile, "--case", ONE.replace("/", "\\")) == view(profile, "--case", ONE)
    blob = profile.read_bytes() + json.dumps(r).encode()
    for secret in (b"ordinary/", b"private-owner", b"variant-a"):
        assert secret not in blob
    text = run(profile, *opts, human=True)
    assert "failed" in text and "not" in text and "triplet" in text


def test_completion_is_not_inferred_from_unchanged_rows(tmp_path: Path) -> None:
    body = [(ONE, 0, "passed"), (TWO, 0, "passed")]
    early = write(tmp_path / "early", body, complete=False)
    later = write(tmp_path / "later", body)
    saved = tmp_path / "before"
    opts = ["--case", ONE, "--case", TWO]
    one = view("--ledger", early, *opts, "--save", saved)["current"]["cases"]
    assert one["held_matches"] and not one["witnesses"]
    result = view(saved, "--ledger", later, "--against", saved, *opts)
    assert result["change"]["gained_case_joint"]
    assert result["current"]["cases"]["held_matches"] == one["held_matches"]
    assert len(result["current"]["cases"]["witnesses"]) == 1
    assert not result["change"]["gained_joint"]


def test_conflicting_projection_of_one_raw_stream_retracts_positive(tmp_path: Path) -> None:
    a = write(tmp_path / "a", [(ONE, 0, "passed")], raw="d" * 64)
    b = write(tmp_path / "b", [(ONE, 0, "failed")], raw="d" * 64)
    prior = tmp_path / "p"
    assert view("--ledger", a, "--case", ONE, "--save", prior)["current"]["cases"]["witnesses"]
    r = view(prior, "--ledger", b, "--against", prior, "--case", ONE)
    assert r["change"]["lost_case_joint"]
    assert all("conflicting raw stream" in s["holds"] for s in r["current"]["cases"]["sources"])
    assert "failed" in json.dumps(r["current"]["cases"]["sources"])


@pytest.mark.parametrize(
    "change",
    [
        {"attempt": 2},
        {"attempts_total": 2},
        {"shard_id": "a-different-owner"},
        {"outcome": "skipped"},
    ],
)
def test_one_missing_or_different_phase_cannot_be_filled(
    tmp_path: Path, change: dict[str, Any]
) -> None:
    path = write(tmp_path / "case", [(ONE, 0, "passed")])
    mutate(path, 1, **change)
    r = view("--ledger", path, "--case", ONE)["current"]["cases"]
    assert not r["witnesses"]
    assert not r["sources"][0]["requested"][key(ONE)]["one_triplet"]


@pytest.mark.parametrize("recorded", [[1], [0, 2]])
def test_missing_attempt_ordinal_holds_but_preserves_unrelated_clean_case(
    tmp_path: Path, recorded: list[int]
) -> None:
    # Native exporter counts observed rows. Seeing only marker 2, or 1 then 3,
    # can have that correct count while missing an earlier attempt entirely.
    entries = [(ONE, attempt, "passed") for attempt in recorded]
    ledger = write(tmp_path / "ledger", [*entries, (TWO, 0, "passed")])
    saved = tmp_path / "saved"
    q = view("--ledger", ledger, "--case", TWO, "--save", saved)["current"]["cases"]
    row = q["sources"][0]
    assert row["observed"]["passed"] == 3 * len(entries) + 3
    assert row["requested"][key(TWO)]["one_triplet"]
    assert row["holds"] == ["attempt ordinal gap"]
    assert q["held_matches"] and not q["witnesses"]
    assert view(saved, "--case", TWO)["current"]["cases"] == q


def test_counter_and_malformed_holds_do_not_hide_rows(tmp_path: Path) -> None:
    p = write(tmp_path / "one", [(ONE, 0, "passed")])
    header, rows = load_ledger(p)
    mutate(p, 0, counters={**header.counters, "failed": 1}, malformed_lines=1)
    r = view("--ledger", p, "--case", ONE)["current"]["cases"]
    item = r["sources"][0]
    assert item["rows"] == len(rows)
    assert item["declared"]["failed"] == 1 and item["observed"].get("failed", 0) == 0
    assert not r["witnesses"] and r["held_matches"]
    assert {"counter mismatch", "malformed records"} <= set(item["holds"])


def test_native_loader_agreement_and_bounded_failure(tmp_path: Path) -> None:
    p = write(tmp_path / "ledger", [(ONE, 0, "passed"), (TWO, 0, "skipped")])
    original = p.read_bytes()
    pieces = original.splitlines(keepends=True)
    for malformed in (
        b"",
        original + pieces[-1],
        original[:-14],
        b"".join(pieces[::-1]),
        original.replace(b'"schema_v": 1', b'"schema_v": 2'),
        original + b"\xff",
    ):
        p.write_bytes(malformed)
        with pytest.raises((ValueError, UnicodeDecodeError)):
            load_ledger(p)
        err = run("--ledger", p, ok=False)
        assert "ordinary/" not in err and json.loads(err)["status"] == "error"
    p.write_bytes(original.replace(b'{"', b'{"schema_v":1,"', 1))
    assert json.loads(run("--ledger", p, ok=False))["status"] == "error"


def test_rehydration_validates_even_a_rehashed_profile(tmp_path: Path) -> None:
    path = write(tmp_path / "ledger", [(ONE, 0, "passed")])
    saved = tmp_path / "snapshot"
    view("--ledger", path, "--save", saved)
    d = json.loads(saved.read_bytes())
    d["ledgers"][0]["cases"][key(ONE)] = 99999
    del d["digest"]
    d["digest"] = hashlib.sha256(
        json.dumps(d, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    saved.write_text(json.dumps(d), encoding="utf-8")
    assert json.loads(run(saved, "--case", ONE, ok=False))["status"] == "error"


def test_when_only_the_call_passes_a_triplet_is_not_inferred(tmp_path: Path) -> None:
    path = write(tmp_path / "ledger", [(ONE, 0, "passed")])
    pieces = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(pieces[:-1]))
    head = json.loads(pieces[0])
    mutate(path, 0, counters={**head["counters"], "passed": 2})
    result = view("--ledger", path, "--case", ONE)
    cases = result["current"]["cases"]
    assert not cases["witnesses"] and not cases["sources"][0]["holds"]
    entry = cases["sources"][0]["requested"][key(ONE)]
    assert entry["call_passes"] == 1 and not entry["one_triplet"]


def test_query_order_is_explained_without_storing_case_labels(tmp_path: Path) -> None:
    p = write(tmp_path / "ledger", [(ONE, 0, "failed"), (TWO, 0, "passed")])
    z, a = sorted((ONE, TWO), key=key, reverse=True)
    opts = ["--ledger", p, "--case", z, "--case", a]
    result = view(*opts)
    assert result["case_ids"] == sorted([key(ONE), key(TWO)])
    assert result["case_request_order"] == [key(z), key(a)]
    assert "1=" + key(z)[:12] in run(*opts, human=True)
    assert result["current"]["cases"]["minimal_gaps"] == [[key(ONE)]]
    assert not result["cross_source_binding"]


def test_missing_shard_does_not_identify_a_device(tmp_path: Path) -> None:
    p = write(tmp_path / "ledger", [(ONE, 0, "passed")])
    for i in [1, 2, 3]:
        mutate(p, i, shard_id="")
    r = view("--ledger", p, "--case", ONE)["current"]["cases"]
    row = r["sources"][0]["requested"][key(ONE)]
    assert row["one_triplet"] and row["shard_labels"] == "absent"
    assert "unattributed" in run("--ledger", p, "--case", ONE, human=True)


def test_absent_ledger_and_invalid_queries(tmp_path: Path) -> None:
    p = write(tmp_path / "ledger", [(ONE, 0, "passed")])
    for args in (
        ["--demo", "--case", ONE],
        ["--demo", "--ledger", p],
        ["--ledger", p, "--case", "sha256:wrong"],
        ["--ledger", p, "--case", ONE, "--case", "sha256:" + key(ONE)],
        ["--ledger", p, "--case", ONE, "--case", ONE.replace("/", "\\")],
    ):
        assert json.loads(run(*args, ok=False))["status"] == "error"
    doc = {"tool": "pkcs11-check", "kind": "test-run", "summary": {}}
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(doc), encoding="utf-8")
    r = view(summary, "--case", ONE)
    assert r["current"]["cases"]["minimal_gaps"] == [[key(ONE)]]
    assert "No ledgers supplied" in run(summary, "--case", ONE, human=True)


def test_case_group_requires_each_item_not_a_percentage(tmp_path: Path) -> None:
    tokens = [f"ordinary/functions.py::test_input[case-{i:03d}]" for i in range(100)]
    p = write(
        tmp_path / "ledger",
        [(n, 0, "passed" if i != 99 else "skipped") for i, n in enumerate(tokens)],
    )
    req = {
        "schema": "pkcs11-check/requirements/1",
        "basis": "case_triplets",
        "require": {"bundle": tokens, "shared": [tokens[0]]},
    }
    path = tmp_path / "req.json"
    path.write_text(json.dumps(req), encoding="utf-8")
    snapshot = tmp_path / "profile"
    result = view("--ledger", p, "--requirements", path, "--save", snapshot)
    app = result["application"]
    assert app["distinct_items"] == 100 and app["references"] == 101
    now = app["current"]
    assert now["minimal_gaps"] == [["bundle"]] and not now["witnesses"]
    facts = now["evidence"][0]
    assert facts["met"] == ["shared"]
    assert facts["observed"]["bundle"] == {"matched": 99, "unrecorded": 0, "other": 1}
    assert "ordinary/" not in json.dumps(result) and "ordinary/" not in snapshot.read_text()
    assert result["current"]["cases"]["sources"][0]["observed"]["skipped"] == 1
    req["require"] = {
        k: ["sha256:" + key(t) for t in reversed(v)] for k, v in req["require"].items()
    }
    path.write_text(json.dumps(req), encoding="utf-8")
    assert view(snapshot, "--requirements", path) == result
    assert json.loads(run("--demo", "--requirements", path, ok=False))["status"] == "error"


def test_case_timeline_does_not_assign_a_summary_to_a_ledger_scope(tmp_path: Path) -> None:
    prior = write(tmp_path / "a", [(ONE, 0, "passed")])
    after = write(tmp_path / "b", [(ONE, 0, "failed"), (ONE, 1, "passed")])
    summary = tmp_path / "results.json"
    summary.write_text('{"tool":"pkcs11-check","kind":"test-run","summary":{}}', encoding="utf-8")
    timeline = tmp_path / "timeline.json"
    req = tmp_path / "requirements.json"
    req.write_text(
        json.dumps(
            {
                "schema": "pkcs11-check/requirements/1",
                "basis": "case_triplets",
                "require": {"audit": [ONE]},
            }
        ),
        encoding="utf-8",
    )

    def select(source: Path) -> None:
        timeline.write_text(
            json.dumps(
                {
                    "schema": "pkcs11-check/timeline/1",
                    "steps": ["first", "last"],
                    "tracks": {
                        "subject": {
                            "first": [hashlib.sha256(prior.read_bytes()).hexdigest()],
                            "last": [hashlib.sha256(source.read_bytes()).hexdigest()],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )

    args = [
        summary,
        "--ledger",
        prior,
        "--ledger",
        after,
        "--requirements",
        req,
        "--timeline",
        timeline,
    ]
    select(summary)
    assert json.loads(run(*args, ok=False))["status"] == "error"
    select(after)
    result = view(*args)
    timeline_result = result["application"]["timeline"]
    assert timeline_result["recovery"]["state"] == "not_evaluated"
    assert "conflict" in timeline_result["recovery"]["reason"]
    change = timeline_result["tracks"]["subject"]["changes"][0]
    assert change["comparable"] and change["lost"] == [["audit"]]
    assert not change["gained"]
    assert "failed" in run(*args, human=True)


def test_all_case_comparison_keeps_failures_and_distinguishes_missing(tmp_path: Path) -> None:
    nodes = [f"ordinary/file.py::test_variant[{i}]" for i in range(8)]
    before = write(tmp_path / "before", [(n, 0, "passed") for n in nodes[:6]])
    latest = write(
        tmp_path / "latest",
        [
            (nodes[0], 0, "passed"),
            (nodes[1], 0, "passed"),
            (nodes[2], 0, "failed"),
            (nodes[3], 0, "skipped"),
            (nodes[6], 0, "passed"),
        ],
    )
    mixed = write(tmp_path / "mixed", [(nodes[0], 0, "failed")])
    partial = write(
        tmp_path / "partial", [(nodes[4], 0, "passed"), (nodes[7], 0, "failed")], complete=False
    )
    snapshot = tmp_path / "before.json"
    view("--ledger", before, "--save", snapshot)
    args = ("--ledger", latest, "--ledger", mixed, "--ledger", partial, "--against", snapshot)
    diff = view(*args)["change"]["case_corpus"]
    assert diff["case_ids"] == 8
    assert diff["previous_witnessed"] == 6 and diff["current_witnessed"] == 3
    assert diff["retained"] == 2 and diff["gained"] == 1
    assert diff["lost"] == {"absent": 1, "held_only": 1, "eligible_without_triplet": 2}
    assert diff["current_witnessed_with_eligible_failure"] == 1
    assert sum(c["count"] for c in diff["transitions"]) == 8
    cells = {
        token: (cell["previous"], cell["current"])
        for cell in diff["transitions"]
        for token in cell["examples"]
    }
    assert (
        "eligible_triplet" in cells[key(nodes[0])][1]
        and "eligible_failed_phase" in cells[key(nodes[0])][1]
    )
    assert cells[key(nodes[4])][1] == ["held_triplet"]
    assert cells[key(nodes[5])][1] == []
    assert "held_failed_phase" in cells[key(nodes[7])][1]
    assert diff == view("--ledger", latest, *args)["change"]["case_corpus"]
    assert "8 distinct recorded case IDs" in run(*args, human=True)
    exact = view(*args, "--case", nodes[2])
    assert "case_corpus" not in exact["change"]
    assert exact["change"]["lost_cases"] == [key(nodes[2])]


def test_no_ledger_inventory_is_not_an_empty_corpus(tmp_path: Path) -> None:
    ledger = write(tmp_path / "leg", [(ONE, 0, "passed")])
    summary = tmp_path / "native.json"
    summary.write_text(json.dumps({"tool": "pkcs11-check", "kind": "test-run", "summary": {}}))
    saved = tmp_path / "with-ledger.json"
    view("--ledger", ledger, "--save", saved)
    for result in (
        view("--ledger", ledger, "--against", summary),
        view(summary, "--against", saved),
    ):
        assert result["change"]["case_corpus"]["state"] == "not_comparable"
        assert "lost" not in result["change"]["case_corpus"]


def test_case_corpus_preview_does_not_change_membership_digest(tmp_path: Path) -> None:
    nodes = [f"ordinary/file.py::test_variant[{i}]" for i in range(24)]
    leg = write(tmp_path / "leg", [(n, 0, "passed") for n in nodes])
    saved = tmp_path / "saved.json"
    view("--ledger", leg, "--save", saved)
    diff = view(saved, "--against", saved)["change"]["case_corpus"]
    assert diff["retained"] == 24 and not diff["gained"] and not any(diff["lost"].values())
    rows = diff["transitions"]
    assert len(rows) == 1
    row = rows[0]
    keys = sorted(key(n) for n in nodes)
    assert row["count"] == 24 and row["examples"] == keys[:8]
    assert row["members_sha256"] == hashlib.sha256(bytes.fromhex("".join(keys))).hexdigest()
