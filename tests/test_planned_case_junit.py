"""The planned case report is a projection of verified IDs, not unit counters."""

from __future__ import annotations

import json
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

from pkcs11_check.cli import test_cmd
from tests.test_shard_plan_merge import _merge_cli, _plan_file, _planned_shard
from tests.test_vector_merge import reports
from tests.test_vector_shard_cli import IDS, SOURCE, run_panel
from tests.test_vector_shard_cli import _planner_env as _planner_env
from tests.test_vector_shard_cli import arithmetic as arithmetic
from tests.test_vector_shard_plan import FILE, vector_plan


def _run(root: Path, *workers: Path, code: int = 0, flags: tuple[str, ...] = ()) -> ET.Element:
    out = root / "merged"
    args = [
        "--plan",
        str(root / "plan"),
        *map(str, workers),
        "-o",
        str(out),
        "--case-junit",
        *flags,
    ]
    result = _merge_cli(args)
    assert result.exit_code == code, (result.exception, result.output)
    suite = ET.parse(out / "junit.xml").getroot()
    assert suite.tag == "testsuite"
    assert int(suite.attrib["tests"]) == len(suite.findall("testcase"))
    for bucket, name in (("errors", "error"), ("skipped", "skipped"), ("failures", "failure")):
        assert int(suite.attrib[bucket]) == len(suite.findall("testcase/" + name))
    return suite


def _cases(suite: ET.Element) -> dict[str, ET.Element]:
    nodes = suite.findall("./testcase[@classname='pkcs11-check.cases']")
    assert len({case.attrib["name"] for case in nodes}) == len(nodes)
    return {case.attrib["name"]: case for case in nodes}


@pytest.mark.parametrize(
    ("finish", "strict", "decision", "problem"),
    [
        (None, False, "unverified", "review of the list unverified"),
        (0, True, "now_passing", "now passing"),
        (0, False, "now_passing", ""),
    ],
)
def test_review_gate_is_a_plan_error_not_a_case_failure(
    tmp_path: Path, finish: int | None, strict: bool, decision: str, problem: str
) -> None:
    plan, _ = _plan_file(tmp_path)
    workers = []
    for owner in plan.shards:
        rows = [
            {"$report_type": "TestReport", "nodeid": node, "when": phase, "outcome": "passed"}
            for node in owner.nodeids
            for phase in ("setup", "call", "teardown")
        ]
        workers.append(
            _planned_shard(
                tmp_path, plan, owner.shard_id, report_rows=rows, session_exitstatus=finish
            )
        )
    policy = tmp_path / "review.toml"
    policy.write_text(
        f"version = 1\n[[case]]\nnodeid = '{plan.admitted[0]}'\n"
        "note = 'reviewed gap'\nreason = 'not_operational'\noperation = 'Sum'\n",
        encoding="utf-8",
    )
    flags: tuple[str, ...] = ("--expected-failures", str(policy))
    if strict:
        flags += ("--fail-on-now-passing",)
    suite = _run(tmp_path, *workers, code=int(bool(problem)), flags=flags)
    payload = json.loads((tmp_path / "merged" / "results.json").read_bytes())
    assert payload["expected_failures"]["cases"][0]["decision"] == decision
    assert payload["summary"]["passed"] == len(plan.admitted)
    assert list(_cases(suite)) == list(plan.admitted)
    assert all(len(case) == 0 for case in _cases(suite).values())
    errors = suite.findall("testcase[@classname='pkcs11-check.plan']/error")
    assert len(errors) == int(bool(problem))
    if errors:
        assert problem in ET.tostring(errors[0], encoding="unicode")


def test_strict_review_requires_a_policy_before_publication(tmp_path: Path) -> None:
    from pkcs11_check.core.merge import PlannedMergeRefusedError, merge_planned_shard_dirs

    plan, _ = _plan_file(tmp_path)
    out = tmp_path / "merged"
    with pytest.raises(PlannedMergeRefusedError, match="requires --expected-failures"):
        merge_planned_shard_dirs([], out, plan=plan, case_junit=True, fail_on_now_passing=True)
    assert not out.exists()


def test_complete_ids_even_without_retained_records(tmp_path: Path) -> None:
    plan, plan_file = _plan_file(tmp_path)
    workers = [_planned_shard(tmp_path, plan, i) for i in (0, 1)]
    suite = _run(tmp_path, *reversed(workers))
    out = tmp_path / "merged"
    baseline = (out / "results.json").read_bytes()
    assert json.loads(baseline)["units"] == []
    assert list(_cases(suite)) == list(plan.admitted)
    assert suite.attrib["tests"] == "4"
    assert not suite.findall(".//error")
    # An opt-out run swaps out the entire previous generation, including its XML.
    result = _merge_cli(["--plan", str(plan_file), *map(str, workers), "-o", str(out)])
    assert result.exit_code == 0
    assert (out / "results.json").read_bytes() == baseline
    assert not (out / "junit.xml").exists()


@pytest.mark.parametrize("state", ["missing", "started", "interrupted", "excluded"])
def test_incomplete_workers_never_turn_into_passes(tmp_path: Path, state: str) -> None:
    plan, _ = _plan_file(tmp_path)
    first, other = plan.shards
    workers = [_planned_shard(tmp_path, plan, 0)]
    if state == "started":
        workers.append(_planned_shard(tmp_path, plan, 1, started_only=True))
    elif state != "missing":
        workers.append(
            _planned_shard(
                tmp_path,
                plan,
                1,
                state="incomplete",
                unaccounted=other.nodeids[1:],
                worker_exit_code=1,
                terminal_reason="interrupted",
                public_exit_class="finding_or_incomplete",
                null_hashes=("report",) if state == "excluded" else (),
            )
        )
    suite = _run(tmp_path, *workers, code=1)
    nodes = _cases(suite)
    assert set(nodes) == set(plan.admitted)
    assert all(len(nodes[n]) == 0 for n in first.nodeids)
    assert all(nodes[n].find("error") is not None for n in other.nodeids)
    for n in other.nodeids:
        error = nodes[n].find("error")
        assert error is not None
        assert error.attrib["type"] == ("missing" if state == "missing" else "unfinished")
    assert suite.find("./testcase[@classname='pkcs11-check.plan']/error") is not None


def test_ledger_failures_and_skips_stay_separate(tmp_path: Path) -> None:
    plan, _ = _plan_file(tmp_path)
    workers = []
    for a in plan.shards:
        outcomes = dict.fromkeys(a.nodeids, "passed")
        outcomes[a.nodeids[0]] = "failed" if a.shard_id == 0 else "skipped"
        workers.append(
            _planned_shard(
                tmp_path,
                plan,
                a.shard_id,
                outcomes=outcomes,
                worker_exit_code=1 if a.shard_id == 0 else 0,
                public_exit_class="finding_or_incomplete" if a.shard_id == 0 else "clean",
            )
        )
    suite = _run(tmp_path, *workers, code=1)
    nodes = _cases(suite)
    assert list(nodes) == list(plan.admitted)
    assert nodes[plan.shards[0].nodeids[0]].find("failure") is not None
    assert nodes[plan.shards[1].nodeids[0]].find("skipped") is not None
    assert suite.attrib["tests"] == "4"


@pytest.mark.parametrize("require_all", [False, True])
def test_mixed_declaration_has_exact_ids_and_typed_absence(
    tmp_path: Path, require_all: bool
) -> None:
    plan = vector_plan(tmp_path / "plan", 2, 8, extra=5)
    workers = []
    absent = next(n for n in plan.admitted if n.startswith(FILE + "::"))
    for a in plan.shards:
        rows = reports(plan, a.shard_id)
        outcomes = dict.fromkeys(a.nodeids, "passed")
        for row in rows:
            if row["nodeid"] == absent and row["when"] == "call":
                evidence = row["user_properties"][0][1]
                evidence.update(
                    stage="unsupported",
                    reason={"kind": "mechanism-not-advertised", "name": "CKM_ABSENT", "id": 9},
                )
                row["outcome"] = "skipped"
                outcomes[absent] = "skipped"
        workers.append(
            _planned_shard(tmp_path, plan, a.shard_id, outcomes=outcomes, report_rows=rows)
        )
    suite = _run(
        tmp_path,
        *workers,
        code=int(require_all),
        flags=("--require-vectors", "all") if require_all else (),
    )
    nodes = _cases(suite)
    assert list(nodes) == list(plan.admitted) and len(nodes) == 13
    reason = nodes[absent].find("skipped")
    assert reason is not None and "unsupported" in reason.attrib["message"]
    assert "CKM_ABSENT" in reason.attrib["message"]
    assert all(len(case) == 0 for n, case in nodes.items() if n != absent)
    assert (
        suite.find("./testcase[@classname='pkcs11-check.plan']/error") is not None
    ) == require_all
    summary = json.loads((tmp_path / "merged" / "results.json").read_bytes())["summary"]
    assert summary["total"] == 13 and not summary["incomplete"]


def test_unbound_merge_cannot_promise_plan_ids(tmp_path: Path) -> None:
    out = tmp_path / "merged"
    result = _merge_cli(["-o", str(out), "--case-junit"])
    assert result.exit_code == 2 and "--case-junit requires --plan" in result.output
    assert not out.exists()


def test_partial_failure_survives_a_worker_diagnostic(tmp_path: Path) -> None:
    plan, _ = _plan_file(tmp_path)
    first = _planned_shard(tmp_path, plan, 0)
    failed, missing = plan.shards[1].nodeids
    second = _planned_shard(
        tmp_path,
        plan,
        1,
        outcomes={failed: "failed"},
        state="incomplete",
        terminal_reason="harness_error",
        public_exit_class="harness_or_config",
        worker_exit_code=2,
        unaccounted=(missing,),
    )
    suite = _run(tmp_path, first, second, code=2)
    assert _cases(suite)[failed].find("failure") is not None
    assert _cases(suite)[missing].find("error") is not None
    problem = suite.find("./testcase[@classname='pkcs11-check.plan']/error")
    assert problem is not None and "worker diagnostic" in problem.attrib["message"]


@pytest.mark.parametrize("mode", ["refused", "write-error"])
def test_sidecar_or_receipt_failure_never_replaces_prior_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    plan, plan_file = _plan_file(tmp_path)
    workers = [_planned_shard(tmp_path, plan, n) for n in (0, 1)]
    out = tmp_path / "merged"
    out.mkdir()
    (out / "results.json").write_bytes(b"original results")
    (out / "junit.xml").write_bytes(b"original cases")
    if mode == "refused":
        (workers[0] / "outcomes.jsonl").write_bytes(b"truncated")
    else:
        from pkcs11_check.core.case_junit import CaseReport

        def failed(self: object, path: Path, *args: object) -> None:
            path.write_bytes(b"partial")
            raise OSError("synthetic renderer error")

        monkeypatch.setattr(CaseReport, "write", failed)
    result = _merge_cli(
        ["--plan", str(plan_file), *map(str, workers), "-o", str(out), "--case-junit"]
    )
    assert result.exit_code == 2
    assert {p.name: p.read_bytes() for p in out.iterdir()} == {
        "results.json": b"original results",
        "junit.xml": b"original cases",
    }
    assert not list(tmp_path.glob(".merged.staging-*"))


@pytest.mark.parametrize("mode", ["partial", "none", "teardown", "unknown", "failed"])
def test_arithmetic_workers_keep_real_case_names_and_terminal_state(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    # Use only run_panel's generated arithmetic module and synthetic preflight.
    # The empty module sentinel is never an input to a native loader.
    def no_module(manifest: object, **kwargs: object) -> None:
        path = getattr(manifest, "module_path", None)
        assert not path or Path(path).resolve() == arithmetic["module"].resolve()
        assert arithmetic["module"].read_bytes() == b""

    monkeypatch.setattr(test_cmd, "_collect_module_reported_info", no_module)
    source = SOURCE
    root = arithmetic["root"]
    code = int(mode in ("teardown", "unknown", "failed"))
    if mode in ("none", "partial"):
        ids = tuple(f"v{i}" for i in range(7)) if mode == "none" else ("v1", "v5")
        source = source.replace(
            "# Admission", f"if vec_id in {ids!r}: p11_vector.unsupported_mechanism('CKM_ABSENT',9)"
        )
        status = "no_applicable" if mode == "none" else "partial_applicability"
        overrides = dict.fromkeys(ids, "unsupported")
    elif mode == "unknown":
        source = source.replace(
            "# Admission",
            "if vec_id=='v0': p11_vector.unavailable()\n"
            "    if vec_id=='v1': pytest.skip('no reason')",
        )
        status = "incomplete"
        overrides = {"v0": "unavailable", "v1": "skipped"}
    else:
        ending = (
            'pytest.skip("unfinished")' if mode == "teardown" else 'raise RuntimeError("failed")'
        )
        source = source.replace('emit("teardown")', f'emit("teardown")\n    {ending}')
        status = "incomplete" if mode == "teardown" else "findings"
        overrides = {} if mode == "teardown" else {"v6": "error"}
    run_panel(
        arithmetic,
        monkeypatch,
        k=1,
        source=source,
        status=status,
        overrides=overrides,
        exit_code=code,
    )
    before = (root / "events.txt").read_bytes()
    suite = _run(root, root / "attempt-0", code=code)
    cases = _cases(suite)
    assert list(cases) == list(IDS)
    assert (root / "events.txt").read_bytes() == before
    assert not any("::passed#" in name or "::skipped#" in name for name in cases)
    if mode in ("none", "partial"):
        skipped = [k for k, v in cases.items() if v.find("skipped") is not None]
        assert skipped == [f"test_sum.py::test_sum[{v}]" for v in ids]
        assert suite.attrib["errors"] == "0"
    elif mode == "unknown":
        unavailable = cases[IDS[0]].find("skipped")
        plain = cases[IDS[1]].find("skipped")
        assert unavailable is not None and "missing-data" in unavailable.attrib["message"]
        assert plain is not None and "unsupported" not in plain.attrib["message"]
        assert suite.attrib["errors"] == "1"
    else:
        error = cases[IDS[-1]].find("error")
        assert error is not None
        assert error.attrib["type"] == ("unverified-teardown" if mode == "teardown" else "error")


def test_all_outcomes_xml_escaping_and_noncase_diagnostics(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from pkcs11_check.core.case_junit import CaseReport
    from pkcs11_check.core.run_metrics import RESULT_OUTCOME_KEYS

    ids = {f"test_file.py::test_{state}": state for state in RESULT_OUTCOME_KEYS}
    ids.update(
        {
            "test_a.py::test_a[a\x01b]": "passed",
            r"test_a.py::test_a[a\x01b]": "failed",
            'test_a.py::test_a[<a & "b">]': "passed",
        }
    )
    roster = tuple(sorted(ids))
    fake = SimpleNamespace(admitted=roster, shards=(SimpleNamespace(shard_id=0, nodeids=roster),))
    report = CaseReport()
    report.accept(ids, completed=True)
    output = tmp_path / "junit.xml"
    report.write(
        output,
        fake,
        {"failed": 2, "error": 2},
        {"shards": [{"shard_id": 0, "state": "completed", "included": True}]},
    )
    suite = ET.parse(output).getroot()
    nodes = _cases(suite)
    assert len(nodes) == len(ids)
    assert len(suite.findall("testcase")) == len(ids) + 1
    assert suite.attrib["failures"] == "2" and suite.attrib["errors"] == "5"
    assert suite.attrib["skipped"] == "2"
    assert nodes["test_file.py::test_xfailed"].find("skipped") is not None
    assert len(nodes["test_file.py::test_xpassed"]) == 0
    diagnostic = suite.find("./testcase[@classname='pkcs11-check.plan']/error")
    assert diagnostic is not None and "additional error: 1" in diagnostic.attrib["message"]
    assert 'test_a.py::test_a[<a & "b">]' in nodes
    assert len([n for n in nodes if r"test_a[a\x01b]" in n]) == 2
