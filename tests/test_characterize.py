"""Offline mechanism evidence. No providers, external data or live calls."""

from __future__ import annotations

import hashlib
import itertools
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli.app import app
from pkcs11_check.core.characterization.codec import ProfileError
from pkcs11_check.core.characterization.profile import (
    build_profile,
    load_inputs,
    save_profile,
)
from pkcs11_check.core.characterization.question import missing_sets
from tests._plain_cli_runner import PlainCliRunner

AES, EC, ML = "CKM_AES_GCM", "CKM_ECDSA", "CKM_ML_DSA"
NEEDS = ["--need", AES, "--need", EC, "--need", ML]
runner = PlainCliRunner()


def invoke(*args: object, ok: bool = True) -> str:
    result = runner.invoke(app, ["characterize", *map(str, args)])
    assert result.exit_code == (0 if ok else 2), (result.output, result.exception)
    return result.output


def report(*args: object, ok: bool = True) -> dict[str, Any]:
    value = json.loads(invoke(*args, "--output", "json", ok=ok))
    assert isinstance(value, dict)
    return value


def document(*names: str, partial: bool = False) -> dict[str, Any]:
    return {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "summary": {
            "total": 5,
            "passed": 3,
            "failed": 1,
            "skipped": 1,
            "xfailed": 0,
            "xpassed": 0,
            "error": 0,
            "crashed": 0,
            "timeout": 0,
            "crash_limited": 0,
            "child_crash": 0,
            "child_timeout": 0,
            "incomplete": partial,
        },
        "coverage": {
            "mechanism_coverage": {
                "advertised_names": [AES, EC, ML],
                "invoked_names": list(names),
                "accepted_names": list(names),
                "rejected_cleanly_names": [EC],
            }
        },
        "provenance": {
            "framework": {"version": "0.4.0", "dirty": False},
            "environment": {"interface": "3.2"},
            "module": {
                "file": {"sha256": "a" * 64},
                "library_version": "3.1",
                "cryptoki_version": "3.2",
                "path": "sensitive-private-location",
            },
        },
        "run": {"isolation": "file"},
        "diagnostics": ["sensitive-private-debug-text"],
    }


def put(path: Path, doc: dict[str, Any]) -> Path:
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_example_explains_the_joint_gap_without_erasing_rejections() -> None:
    r = report("--demo")
    assert r["demo"] and not r["compatibility_verdict"]
    assert r["current"]["minimal_gaps"] == [[AES, EC, ML]]
    assert len(r["current"]["witnesses"]) == 0
    assert len(r["current"]["held_matches"]) == 1
    assert len(r["previous"]["witnesses"]) == 1
    assert r["change"]["lost_joint"] and not r["change"]["lost_names"]
    assert "rejected_cleanly" in json.dumps(r["current"])
    out = invoke("--demo")
    for fragment in ("Synthetic", "same", "accepted", "rejected", "incomplete", ML, "not"):
        assert fragment in out
    assert "not" in invoke("--demo", "--need", AES)


def test_save_refresh_merge_and_compare(tmp_path: Path) -> None:
    old = put(tmp_path / "old.json", document(AES, EC, ML))
    a = put(tmp_path / "a.json", document(AES, EC))
    b = put(tmp_path / "b.json", document(EC, ML))
    target, updated = tmp_path / "first.json", tmp_path / "updated.json"
    first = report(a, "--save", target, *NEEDS)
    assert first["current"]["minimal_gaps"] == [[ML]]
    result = report(target, b, a, "--save", updated, "--against", old, *NEEDS)
    assert result["current"]["minimal_gaps"] == [[AES, ML]]
    assert len(result["current"]["sources"]) == 2
    assert result["change"]["lost_names"] == []
    assert result["change"]["lost_joint"]
    assert result == report(b, a, "--against", old, *NEEDS)
    assert result == report(
        updated, "--expect", result["current"]["digest"], "--against", old, *NEEDS
    )
    assert "sensitive-private" not in (updated.read_text(encoding="utf-8") + json.dumps(result))
    payload = json.loads(updated.read_text(encoding="utf-8"))
    assert payload["schema"] == "pkcs11-check/characterization/1"
    assert payload["sources"][0]["module_sha256"] == "a" * 64
    assert payload["sources"][0]["interface"] == "3.2"
    assert payload["sources"][0]["summary"]["failed"] == 1
    assert "failed" in invoke(a)
    assert hashlib.sha256(a.read_bytes()).hexdigest() in json.dumps(result)


def test_incomplete_mixed_and_merged_never_fill_a_joint_gap(tmp_path: Path) -> None:
    clean = put(tmp_path / "one", document(AES, EC))
    partial = put(tmp_path / "two", document(AES, EC, ML, partial=True))
    mixed = put(tmp_path / "three", dict(document(AES, EC, ML), provenance={"status": "mixed"}))
    merged = put(tmp_path / "four", dict(document(AES, EC, ML), shards=[]))
    r = report(clean, partial, mixed, merged, *NEEDS)["current"]
    assert r["minimal_gaps"] == [[ML]]
    assert len(r["held_matches"]) == 3
    assert not r["witnesses"]
    assert all(c["summary"]["failed"] == 1 for c in r["sources"])
    assert report(partial, *NEEDS)["current"]["eligible_sources"] == 0


def test_missing_information_does_not_turn_into_zeros(tmp_path: Path) -> None:
    doc = document(AES)
    del doc["coverage"]["mechanism_coverage"]["accepted_names"]
    del doc["summary"]["incomplete"]
    del doc["summary"]["failed"]
    r = report(put(tmp_path / "missing", doc), *NEEDS)["current"]
    assert not r["witnesses"] and not r["eligible_sources"]
    assert "failed" not in r["sources"][0]["summary"]
    assert "accepted" not in r["sources"][0]["measured"]
    assert "unknown" in invoke(tmp_path / "missing", *NEEDS).lower()


def test_preserve_mixed_signals_without_interpreting_names(tmp_path: Path) -> None:
    doc = document(EC)
    m = doc["coverage"]["mechanism_coverage"]
    m["accepted_names"] += [
        "CKM_EC_KEY_PAIR_GEN",
        "CKM_ECDSA_KEY_PAIR_GEN",
        "sensitive-private-name",
    ]
    m["crashed_names"] = [EC]
    r = report(put(tmp_path / "signals", doc), "--need", EC)["current"]
    assert set(r["sources"][0]["signals"][EC]) == {
        "accepted",
        "invoked",
        "advertised",
        "rejected_cleanly",
        "crashed",
    }
    assert len(r["witnesses"]) == 1
    assert r["sources"][0]["omitted"]["accepted"] == 1
    assert "sensitive-private-name" not in json.dumps(r)


def test_each_missing_set_minimal_for_any_three_columns() -> None:
    names = (AES, EC, ML)
    for mask in range(256):
        recorded = [
            {n for i, n in enumerate(names) if row & (1 << i)}
            for row in range(8)
            if mask & (1 << row)
        ]
        absent = [
            set(x)
            for k in range(1, 4)
            for x in itertools.combinations(names, k)
            if not any(set(x) <= s for s in recorded)
        ]
        expected = [sorted(s) for s in absent if not any(t < s for t in absent)]
        assert missing_sets(names, recorded) == expected


def test_content_commitment_and_refuse_overwrite(tmp_path: Path) -> None:
    source = put(tmp_path / "source", document(EC))
    path = tmp_path / "profile"
    r = report(source, "--save", path)
    raw = path.read_bytes()
    assert report(source, "--save", path, ok=False)["status"] == "error"
    assert raw == path.read_bytes()
    obj = json.loads(raw)
    obj["sources"][0]["summary"]["failed"] = 0
    put(path, obj)
    assert report(path, ok=False)["status"] == "error"
    assert report(source, "--expect", "b" * 64, ok=False)["status"] == "error"
    assert report(source, "--expect", r["current"]["digest"]) == r


def test_bad_inputs_fail_closed_without_raw_diagnostics(tmp_path: Path) -> None:
    secret = "sensitive-private"
    for n, raw in enumerate(
        [
            b"{}",
            b'{"v":"sensitive-private","v":1}',
            b"[]",
            b"null",
            b"NaN",
            b'{"a":1e999}',
            b"\xff",
            b'{"a":',
            b'{"version":"sensitive-private"}',
        ]
    ):
        p = tmp_path / (secret + str(n))
        p.write_bytes(raw)
        output = invoke(p, "--output", "json", ok=False)
        assert secret not in output
        assert json.loads(output)["status"] == "error"
    p = put(tmp_path / "valid", document(EC))
    for options in (
        [],
        ["--demo", p],
        ["--demo", "--save", tmp_path / "x"],
        [p, "--need", "invalid"],
        [p, "--need", EC, "--need", EC],
        [p, "--output", "xml"],
    ):
        invoke(*options, ok=False)
    assert not (tmp_path / "x").exists()


@pytest.mark.parametrize(
    "change",
    [
        {"contract_version": True},
        {"kind": "test-plan"},
        {"summary": {"total": True}},
        {"summary": {"incomplete": "false"}},
        {"summary": {"failed": -1}},
        {"coverage": {"mechanism_coverage": {"accepted_names": [AES, AES]}}},
        {"coverage": {"mechanism_coverage": {"accepted_names": "sensitive-private"}}},
    ],
)
def test_malformed_contract(tmp_path: Path, change: dict[str, Any]) -> None:
    path = put(tmp_path / "bad", {**document(EC), **change})
    with pytest.raises(ProfileError):
        load_inputs([path])


def test_conflicting_projection_for_one_source_is_not_a_new_trial(tmp_path: Path) -> None:
    p = put(tmp_path / "source", document(EC))
    a = load_inputs([p])["sources"][0]
    with pytest.raises(ProfileError):
        build_profile([a, {**a, "module_sha256": "b" * 64}])
    with pytest.raises(ProfileError):
        save_profile(tmp_path / "bad", {"untrusted": True})
    assert not (tmp_path / "bad").exists()


def test_first_minute_demo_and_plain_summary(tmp_path: Path) -> None:
    demo = invoke("--demo")
    assert len(demo.splitlines()) <= 20
    assert "Every pair" in demo
    p = put(tmp_path / "native", document(AES, EC, ML))
    assert "CKM_ECDSA" in invoke(p)
    assert "--need" in invoke(p)
    assert "Every pair" not in invoke("--demo", "--need", EC)


def test_skipped_display_rows_cannot_hide_failures(tmp_path: Path) -> None:
    paths = [put(tmp_path / f"source-{i}", dict(document(EC), sequence=i)) for i in range(12)]
    text = invoke(*paths)
    assert "12 source(s) with recorded failures" in text
    assert "--output json" in text


def workload() -> dict[str, Any]:
    return {
        "schema": "pkcs11-check/requirements/1",
        "basis": "accepted_names",
        "require": {"storage": [AES], "archive": [EC], "new": [ML]},
        "grouping": {
            "first": ["storage", "archive"],
            "second": ["new"],
            "may_move": ["storage", "archive"],
        },
    }


def test_application_request_preserves_every_alias_but_loses_the_triple(tmp_path: Path) -> None:
    spec = put(tmp_path / "requirements.json", workload())
    result = report("--demo", "--requirements", spec)
    app = result["application"]
    now = app["current"]
    assert now["minimal_gaps"] == [["archive", "new", "storage"]]
    assert len(now["held_matches"]) == 1 and not now["witnesses"]
    assert app["previous"]["witnesses"]
    assert app["change"]["minimal_lost"] == now["minimal_gaps"]
    assert not app["change"]["minimal_gained"]
    assert now["grouping"]["minimal_moves"][0]["move"] == []
    assert app["verdict_issued"] is False
    text = invoke("--demo", "--requirements", spec)
    assert "archive + new + storage" in text
    assert "not" in text and "Synthetic" in text


def test_uploaded_sources_answer_only_the_declared_grouping(tmp_path: Path) -> None:
    p = put(tmp_path / "a", document(AES, ML))
    q = put(tmp_path / "b", document(EC, ML))
    r = put(tmp_path / "c", document(AES, EC, ML, partial=True))
    snapshot = tmp_path / "saved"
    req = workload()
    path = put(tmp_path / "app.json", req)
    first = report(p, q, r, "--requirements", path, "--save", snapshot)
    answer = first["application"]["current"]
    assert answer["minimal_gaps"] == [["archive", "storage"]]
    assert len(answer["evidence"]) == 3
    assert len(answer["held_matches"]) == 1 and not answer["witnesses"]
    assert sorted(x["met"] for x in answer["evidence"]) == [
        ["archive", "new"],
        ["archive", "new", "storage"],
        ["new", "storage"],
    ]
    split = answer["grouping"]
    assert split["forced_apart"] == [["archive", "storage"]]
    assert [m["move"] for m in split["minimal_moves"]] == [["archive"], ["storage"]]
    assert len(split["essential_sources"]) == 2
    assert report(snapshot, "--requirements", path) == first
    req["grouping"]["may_move"] = []
    fixed = report(snapshot, "--requirements", put(path, req))
    assert fixed["current"]["digest"] == first["current"]["digest"]
    assert fixed["application"]["request_digest"] != first["application"]["request_digest"]
    assert fixed["application"]["current"]["grouping"]["feasible"] == 0
    assert "application" not in json.loads(snapshot.read_bytes())
    # More evidence changes the answer without changing or deleting any earlier label.
    late = put(tmp_path / "late", document(AES, EC, ML))
    after = report(snapshot, late, "--requirements", path, "--against", snapshot)["application"]
    assert after["change"]["minimal_gained"] == [["archive", "storage"]]
    assert after["current"]["held_matches"] == answer["held_matches"]
    assert after["current"]["grouping"]["feasible"] == 1


@pytest.mark.parametrize(
    "bad",
    [
        {"schema": "other"},
        {"basis": "unknown"},
        {"require": {}},
        {"require": {"first": []}},
        {"require": {"a": [AES, AES]}},
        {"require": {"test\ntext": [EC]}},
        {"require": {"a": [False]}},
        {"require": {str(k): [AES] for k in range(13)}},
        {"extra": "unknown"},
        {"grouping": {"first": ["archive"], "second": ["storage"], "may_move": []}},
        {"grouping": {"first": ["archive", "new"], "second": ["storage", "new"], "may_move": []}},
        {"grouping": {"first": ["archive", "new"], "second": ["storage"], "may_move": ["other"]}},
        {"grouping": {"first": ["archive", "new"], "second": ["storage"]}},
    ],
)
def test_request_validation_and_no_partial_save(tmp_path: Path, bad: dict[str, Any]) -> None:
    inp = put(tmp_path / "input", document(AES))
    path = put(tmp_path / "requirements", {**workload(), **bad})
    output = tmp_path / "not-created"
    failed = report(inp, "--requirements", path, "--save", output, ok=False)
    assert failed["status"] == "error" and not output.exists()


def test_application_questions_do_not_weaken_an_existing_query(tmp_path: Path) -> None:
    spec = put(tmp_path / "req", workload())
    for missing in (["--case", "arbitrary"], ["--need", AES]):
        assert report("--demo", "--requirements", spec, *missing, ok=False)["status"] == "error"


def test_checked_in_example_answers_the_documented_question() -> None:
    root = Path(__file__).resolve().parents[1]
    example = root / "examples" / "characterization" / "migration.json"
    assert json.loads(example.read_bytes()) == workload()
    text = invoke("--demo", "--requirements", example)
    assert "moved: none" in text
    assert "Witnesses by group:" in text
    assert "not a deployment" in text


def test_demo_missing_rejection_is_not_new_acceptance() -> None:
    name = "CKM_HASH_ML_DSA_SHA256"
    options = ["--demo", "--need", name]
    answer = report(*options)
    changes = answer["change"]["signals"]
    assert changes["fields"]["rejected_cleanly"]["removed"] == [name]
    assert changes["fields"]["invoked"]["removed"] == [name]
    assert not changes["fields"]["accepted"]["added"]
    lost = changes["removed_rejections"]
    assert lost["no_longer_marked_invoked"] == [name]
    assert not lost["now_marked_not_invoked"] and not lost["acceptance_added"]
    text = invoke(*options)
    assert "0 gained acceptance" in text
    assert "invocation label" in text


def test_new_acceptance_and_rejection_must_be_related_to_the_right_source(tmp_path: Path) -> None:
    before = put(tmp_path / "older", document(AES))
    accept = document(EC, ML)
    current = put(tmp_path / "current", accept)
    second = document(AES)
    second["coverage"]["mechanism_coverage"]["rejected_cleanly_names"] = [ML]
    extra = put(tmp_path / "extra", second)
    both = report(current, extra, "--against", before)["change"]["signals"]
    assert both["fields"]["accepted"]["added"] == [EC, ML]
    gains = both["added_acceptances"]
    assert gains["rejected_same_summary"] == [EC]
    assert gains["rejected_other_summary_only"] == [ML]
    filtered = report(current, extra, "--against", before, "--need", ML)["change"]["signals"]
    assert filtered["fields"]["accepted"]["added"] == [ML]
    assert not filtered["added_acceptances"]["rejected_same_summary"]


def test_recorded_absence_requires_measurement_and_an_eligible_source(tmp_path: Path) -> None:
    before = put(tmp_path / "old", document(AES, EC))
    after = document(AES)
    coverage = after["coverage"]["mechanism_coverage"]
    del coverage["invoked_names"]
    coverage["rejected_cleanly_names"] = []
    coverage["not_invoked_names"] = [EC]
    q = put(tmp_path / "new", after)
    change = report(q, "--against", before)["change"]["signals"]
    assert not change["fields"]["invoked"]["removed"]
    assert change["fields"]["invoked"]["now_unknown"] == [AES, EC]
    assert change["removed_rejections"]["now_marked_not_invoked"] == [EC]
    assert not change["removed_rejections"]["no_longer_marked_invoked"]
    assert change["fields"]["not_invoked"]["previously_unknown"] == [EC]
    held = put(tmp_path / "held", document(ML, partial=True))
    partial = report(held, "--against", before)["change"]["signals"]
    assert not partial["fields"]["accepted"]["removed"]
    assert partial["fields"]["accepted"]["now_unknown"] == [AES, EC]
    assert not partial["fields"]["accepted"]["added"]


def test_one_missing_list_prevents_a_false_disappearance(tmp_path: Path) -> None:
    old = put(tmp_path / "old", document(EC))
    new = document(EC)
    new["coverage"]["mechanism_coverage"]["rejected_cleanly_names"] = []
    known = put(tmp_path / "known", new)
    full = report(known, "--against", old)["change"]["signals"]
    assert full["removed_rejections"]["acceptance_retained"] == [EC]
    for i, missing in enumerate((None, ["unknown-name"])):
        other = document(ML)
        cov = other["coverage"]["mechanism_coverage"]
        if missing is None:
            del cov["rejected_cleanly_names"]
        else:
            cov["rejected_cleanly_names"] = missing
        second = put(tmp_path / str(i), other)
        mixed = report(known, second, "--against", old)["change"]["signals"]
        assert mixed["fields"]["rejected_cleanly"]["now_unknown"] == [EC]
        assert not mixed["removed_rejections"]["acceptance_retained"]


def test_identity_markers_show_changed_framework_without_claiming_an_upgrade(
    tmp_path: Path,
) -> None:
    before = put(tmp_path / "prior", document(EC))
    changed = document(EC)
    changed["provenance"]["framework"]["version"] = "0.5.0"
    del changed["provenance"]["module"]["file"]
    now = put(tmp_path / "late", changed)
    flags = report(now, "--against", before)["change"]["signals"]["context"]
    assert "framework_version" in flags["different"]
    assert "module_sha256" in flags["unknown"]
    assert "library_version" in flags["same_label"]
    assert flags["continuity_confirmed"] is False


@pytest.mark.parametrize("version", ["v0.4.1-128-gabc123de", "v0.5.0", "cab1234", "ab" * 20])
def test_reported_revision_label_survives_without_conferring_identity(
    tmp_path: Path, version: str
) -> None:
    earlier = document(AES)
    earlier["provenance"]["framework"].update(version=version, dirty=True)
    reference = put(tmp_path / "original", earlier)
    second = put(tmp_path / "other", document(AES))
    query = report(second, "--against", reference)
    assert query["previous"]["sources"][0]["framework_version"] == version
    assert "framework_version" in query["change"]["signals"]["context"]["different"]
    earlier["provenance"]["framework"]["version"] = "v0.4.1-custom-user-branch"
    assert report(put(reference, earlier))["current"]["sources"][0]["framework_version"] is None


def test_held_observations_do_not_disappear_or_promote_an_edge(tmp_path: Path) -> None:
    first = put(tmp_path / "earlier", document(EC, partial=True))
    later = document(EC, partial=True)
    later["coverage"]["mechanism_coverage"]["rejected_cleanly_names"] = []
    last = put(tmp_path / "latest", later)
    incoming = report(last, "--against", first)
    fields = incoming["change"]["signals"]["fields"]
    assert fields["accepted"]["previous_held_only"] == [EC]
    assert fields["accepted"]["current_held_only"] == [EC]
    assert fields["rejected_cleanly"]["previous_held_only"] == [EC]
    assert fields["rejected_cleanly"]["current_held_only"] == []
    assert not fields["rejected_cleanly"]["removed"]
    assert not incoming["change"]["lost_names"] and not incoming["change"]["gained_names"]
    assert "held" in invoke(last, "--against", first)
    plainer = put(tmp_path / "eligible", document(EC))
    both = report(last, plainer, "--against", first)["change"]["signals"]["fields"]
    assert not both["accepted"]["current_held_only"]
    assert both["accepted"]["previously_unknown"] == [EC]


def test_application_change_focus_excludes_an_unrelated_signal(tmp_path: Path) -> None:
    spec = put(tmp_path / "request", workload())
    report_data = report("--demo", "--requirements", spec)
    assert report_data["compatibility_verdict"] is None
    signals = report_data["change"]["signals"]
    assert signals["scope"] == "application"
    assert not signals["fields"]["rejected_cleanly"]["removed"]
    assert "rejection label(s) disappeared" not in invoke("--demo", "--requirements", spec)
    assert len(invoke("--demo", "--requirements", spec).splitlines()) <= 25
    req = workload()
    req["require"]["new"] = ["CKM_HASH_ML_DSA_SHA256"]
    terms = put(spec, req)
    assert "invocation label" in invoke("--demo", "--requirements", terms)
    assert len(invoke("--demo", "--need", "CKM_HASH_ML_DSA_SHA256").splitlines()) <= 20


def test_a_case_workload_never_presents_a_name_change_as_its_own(tmp_path: Path) -> None:
    req = {
        "schema": "pkcs11-check/requirements/1",
        "basis": "case_triplets",
        "require": {"audit": ["ordinary/fixture.py::case"]},
    }
    spec = put(tmp_path / "requirements", req)
    x = put(tmp_path / "x", document(AES))
    y = put(tmp_path / "y", document(ML))
    result = report(y, "--against", x, "--requirements", spec)
    assert "signals" not in result["change"]
    assert result["application"]["current"]["minimal_gaps"] == [["audit"]]
    assert not result["application"]["change"]["minimal_gained"]
    assert not result["application"]["change"]["minimal_lost"]


def test_find_new_pairs_without_asking_for_them(tmp_path: Path) -> None:
    other = "CKM_CHACHA20_POLY1305"
    old = tmp_path / "earlier"
    first = put(tmp_path / "left", document(AES, EC))
    second = put(tmp_path / "right", document(ML, other))
    held = put(tmp_path / "held", document(AES, EC, ML, other, partial=True))
    report(first, second, held, "--save", old)
    new = put(tmp_path / "new", document(AES, EC, ML, other, "CKM_RSA_PKCS"))
    added = report(new, "--against", old)["change"]["signals"]["co_observations"]
    assert added["common_names"] == 4
    assert added["classes"] == [[AES, EC], [other, ML]]
    assert added["gained"]["pairs"] == 4 and added["lost"]["pairs"] == 0
    assert added["gained"]["class_rows"] == ["0x2", "0x0"]

    def digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    assert added["gained"]["examples"] == [
        {
            "names": [AES, other],
            "class_indices": [0, 1],
            "represents_pairs": 4,
            "separate_sources": [digest(first), digest(second)],
            "joint_source": digest(new),
        }
    ]
    removed = report(old, "--against", new)["change"]["signals"]["co_observations"]
    assert removed["lost"] == added["gained"] and removed["gained"] == added["lost"]
    human = invoke(new, "--against", old)
    assert "2 x 2 names share the same evidence" in human
    assert "4 newly together" in human and AES in human and other in human
    focused = report(new, "--against", old, "--need", AES, "--need", ML)
    assert focused["change"]["signals"]["co_observations"]["gained"]["pairs"] == 1
    workload_file = put(tmp_path / "ask", workload())
    app = report(new, "--against", old, "--requirements", workload_file)
    assert app["change"]["signals"]["co_observations"]["gained"]["pairs"] == 2
    # Pair changes are not a substitute for testing the full question.
    change = report("--demo")["change"]
    assert change["lost_joint"] and change["signals"]["co_observations"]["lost"]["pairs"] == 0


def test_only_the_direction_requiring_an_omitted_list_is_unknown(tmp_path: Path) -> None:
    old = tmp_path / "earlier"
    first = put(tmp_path / "left", document(AES, EC, "not-a-name"))
    second = put(tmp_path / "right", document(ML))
    report(first, second, "--save", old)
    left = put(tmp_path / "new1", document(AES, ML))
    right = put(tmp_path / "new2", document(EC))
    data = report(left, right, "--against", old)["change"]["signals"]["co_observations"]
    assert data["gained"]["reason"] == "incomplete_previous_lists"
    assert "pairs" not in data["gained"]
    assert data["lost"]["pairs"] == 1
    assert "not evaluated" in invoke(left, right, "--against", old)
    held = put(tmp_path / "held", document(AES, EC, ML, partial=True))
    unknown = report(held, "--against", old)["change"]["signals"]["co_observations"]
    assert unknown["gained"]["reason"] == unknown["lost"]["reason"] == "no_eligible_summaries"
    assert "pairs" not in unknown["lost"]
