"""Whole-file parent and stock serialization over sealed inert handbacks."""

import hashlib
import json
import os
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree

import pytest
from rich.console import Console

from pkcs11_check.core import file_runner as runner
from pkcs11_check.core.cleanup_evidence import cleanup_sidecar_for
from pkcs11_check.core.local_workers import PreparedTarget
from pkcs11_check.core.process_observation import build_process_observation


class Ticket:
    def __init__(self, path, binding):
        self.path = path
        self.binding = binding

    def environment(self):
        return {"ARITHMETIC_PROOF_PATH": str(self.path)}


@pytest.mark.parametrize(
    ("refusal", "counter_a"),
    [
        ("none", None),
        ("wrong", None),
        ("cleanup", None),
        ("proof", None),
        ("unfinished", None),
        ("finding", None),
        ("stock-warning", None),
        ("warning-case-fields", None),
        ("contradiction", None),
        ("untyped", None),
        ("bad-status", None),
        ("missing-outcome", None),
        ("case-lifecycle", None),
        ("auxiliary-phase", None),
        ("late-metadata", None),
        ("late-collection", None),
        ("bad-finalize", None),
        ("none", "present"),
        ("none", "missing"),
        ("wrong", "present"),
        ("none", "foreign"),
        ("none", "foreign-recovery"),
        ("none", "owned-recovery"),
        ("unreaped", "present"),
        ("unobserved", "present"),
        ("none", "no-counters"),
    ],
)
def test_scoped_ordered_parent_projection(tmp_path, refusal, counter_a, monkeypatch):
    from pkcs11_check.core._counters_durability import register_worker

    real_collector = runner.collect_unit
    fake_recovery = {}

    counter_roots = {}
    accounting = None
    run_id = "20261222T123400000000Z-p123-a1b2c3d4"
    fake_pin = "private-test-pin-never-publish"
    ambient = tmp_path / "ambient-unrelated"
    monkeypatch.setenv("PKCS11_CHECK_COUNTERS_DIR", str(ambient))
    monkeypatch.setenv("PKCS11_CHECK_RUN_ID", "unrelated-stock-round")
    if counter_a is not None:
        root = tmp_path / "owned-counters"
        root.mkdir(mode=0o700)
        accounting = runner.IndependentRunAccounting(
            run_id,
            root,
            shared_provenance={
                "platform": {"machine": "x86_64", "unknown": fake_pin},
                "module": {
                    "file": {"basename": "test-provider.so", "size_bytes": 4, "sha256": "a" * 64},
                    "server_name": fake_pin,
                },
                "test_data": [
                    {
                        "name": "toy",
                        "repo": "example/toy",
                        "commit": "a" * 40,
                        "archive_sha256": "b" * 64,
                        "include_sha256": "",
                        "present": True,
                        "local": fake_pin,
                    }
                ],
                "environment": {"private": fake_pin},
            },
        )
    collect = tmp_path / "collect"
    nested = collect / "nested"
    nested.mkdir(parents=True)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    output = tmp_path / "output"
    output.mkdir()
    specs = []
    workers = []
    for alias in ("A", "B"):
        stem = f"test_toy_{alias.lower()}.py"
        filename = nested / stem
        filename.write_text("def test_one():\n    assert 2 + 3 == 5\n")
        display = f"nested/{stem}::test_one"
        specs.append(runner.IndependentFileUnit(filename, (display,), (display,), (alias,)))
        workers.append(
            runner.IndependentFileWorker(
                PreparedTarget(alias, f"reservation-{alias}", f"generation-{alias}"),
                alias,
                {"TOY_WORKER": alias, "P11TEST_PIN": fake_pin},
                ("-p", "no:cacheprovider"),
            )
        )

    def fake_child(cmd, *, cwd, env, **_kwargs):
        alias = env["TOY_WORKER"]
        spec = specs[alias == "B"]
        assert "--rootdir=" + str(collect) in cmd
        assert "-pno:cacheprovider" in cmd
        assert cwd != private and cwd.parent == private
        scope = Path(env["PKCS11_CHECK_SHARD_ALLOWED_NODEIDS"])
        assert scope.read_text().splitlines() == list(spec.display_ids)
        node = spec.display_ids[0]
        if alias == "A" and refusal == "wrong":
            node = node.replace("test_one", "test_unissued")
        report = cwd / "report.jsonl"
        events = [{"$report_type": "SessionStart"}]
        observed_pid = os.getpid()  # register only this inert test process; no signals
        if accounting is not None:
            owned = Path(env["PKCS11_CHECK_COUNTERS_DIR"])
            counter_roots[alias] = owned
            assert owned.parent == root and owned.stat().st_mode & 0o777 == 0o700
            assert env["PKCS11_CHECK_COUNTERS_UNIT"] == str(spec.source)
            assert env["PKCS11_CHECK_COUNTERS_ATTEMPT"] == "0"
            assert env["PKCS11_CHECK_COUNTERS_ROLE"] == "unit"
            assert env["PKCS11_CHECK_RUN_ID"] == run_id
            if alias == "A" and refusal == "unreaped":
                raise runner._ClosureUnconfirmedError(observed_pid)
            if alias == "A" and refusal == "unobserved":
                raise OSError("no launch observation")
            producer = alias.lower() * 32
            record = {
                "$report_type": "CallCountersReport",
                "pid": observed_pid,
                "worker_uuid": producer,
                "isolation": "file",
                "run_id": ("foreign-round" if alias == "A" and counter_a == "foreign" else run_id),
                "total_calls": (2 if alias == "A" else 3),
                "probes_lost": 0,
            }
            n = record["total_calls"]
            record["by_module"] = {
                "": {
                    "calls": n,
                    "buckets": {
                        "test": {
                            "calls": n,
                            "by_fn": {
                                "C_GetInfo": {
                                    "calls": n,
                                    "by_rv": {
                                        "0": {"name": "CKR_OK", "count": n},
                                    },
                                }
                            },
                        },
                    },
                }
            }
            # A stock registration exercises the real collector with inert data;
            # fake subprocess IDs are only recorded, no process launches/signals.
            if counter_a != "no-counters" and (alias == "B" or counter_a != "missing"):
                register_worker(
                    owned,
                    run_id=run_id,
                    unit=str(spec.source),
                    attempt=0,
                    role="unit",
                    isolation="file",
                    worker_uuid=producer,
                    pid=observed_pid,
                )
                if alias == "A" and counter_a == "owned-recovery":
                    recovered = {
                        "$report_type": "CallCountersPartial",
                        "worker_uuid": producer,
                        "pid": observed_pid,
                        "run_id": run_id,
                        "unit": str(spec.source),
                        "attempt": 0,
                        "isolation": "file",
                        "truncated": True,
                        "total_calls": n,
                        "by_module": record["by_module"],
                    }
                    fake_recovery[str(spec.source)] = recovered
                else:
                    events.append(record)
                if alias == "A" and counter_a == "foreign-recovery":
                    fake_recovery[str(spec.source)] = {
                        "$report_type": "CallCountersPartial",
                        "worker_uuid": "c" * 32,
                        "pid": observed_pid + 1,
                        "run_id": run_id,
                        "unit": str(spec.source),
                        "attempt": 0,
                        "isolation": "file",
                        "truncated": True,
                        "total_calls": n,
                        "by_module": record["by_module"],
                    }
        else:
            assert "PKCS11_CHECK_COUNTERS_DIR" not in env
            assert "PKCS11_CHECK_RUN_ID" not in env
        raw_code = int(alias == "A" and refusal == "finding")
        for phase in ("setup", "call", "teardown"):
            events.append(
                {
                    "$report_type": "TestReport",
                    "nodeid": node,
                    "when": phase,
                    "outcome": (
                        "failed"
                        if alias == "A"
                        and phase == "call"
                        and refusal in ("finding", "contradiction")
                        else "passed"
                    ),
                    "duration": 0.1,
                    "longrepr": None,
                }
            )
        if alias == "A":
            warning = {
                "$report_type": "WarningMessage",
                "category": "RuntimeWarning",
                "filename": str(spec.source),
                "lineno": 2,
                "message": "fixed arithmetic warning",
                "when": "runtest",
                "location": None,
            }
            extra = {
                "stock-warning": warning,
                "warning-case-fields": {**warning, "nodeid": node, "outcome": "passed"},
                "untyped": {
                    "nodeid": "test_unissued.py::test_two",
                    "when": "call",
                    "outcome": "passed",
                },
                "auxiliary-phase": {
                    "$report_type": "HarnessError",
                    "nodeid": "test_unissued.py::test_two",
                    "when": "call",
                    "outcome": "passed",
                },
                "late-collection": {
                    "$report_type": "CollectReport",
                    "nodeid": "nested/test_toy_a.py",
                    "when": "collect",
                    "outcome": "passed",
                },
                "bad-finalize": {"$report_type": "TeardownFinalize", "outcome": "crashed"},
            }
            if refusal in extra:
                events.append(extra[refusal])
            if refusal == "bad-status":
                events[-1]["outcome"] = "not-a-stock-status"
            elif refusal == "missing-outcome":
                del events[-2]["outcome"]
            elif refusal == "case-lifecycle":
                events[-1]["lifecycle"] = "session-teardown"
        if alias != "A" or refusal != "unfinished":
            events.append({"$report_type": "SessionFinish", "exitstatus": raw_code})
        if alias == "A" and refusal == "late-metadata":
            events.append({"$report_type": "SelectionReport", "selection_coverage": {}})
        report.write_text("".join(json.dumps(row) + "\n" for row in events))
        if alias != "A" or refusal != "cleanup":
            cleanup = []
            for kind in ("session_close", "module_finalize"):
                cleanup.extend([(kind, "intent"), (kind, "outcome")])
            cleanup_sidecar_for(report).write_text(
                "".join(
                    json.dumps(
                        {
                            "schema": 1,
                            "kind": kind,
                            "phase": phase,
                            "seq": n,
                            "pid": 42,
                            **({"rv": 0, "outcome": "ok"} if phase == "outcome" else {}),
                        }
                    )
                    + "\n"
                    for n, (kind, phase) in enumerate(cleanup, 1)
                )
            )
        if alias != "A" or refusal != "proof":
            Path(env["ARITHMETIC_PROOF_PATH"]).write_text(alias)
        observation = build_process_observation("", "unit", 0, raw_code)
        observation["pid"] = observed_pid
        return raw_code, "", "", observation

    def verify(ticket):
        value = ticket.path.read_bytes()
        assert value == ticket.binding.encode()
        return hashlib.sha256(value).hexdigest()

    config = runner.IsolatedReportConfig(
        "json", output / "results.json", output / "report.jsonl", junit_path=output / "junit.xml"
    )

    def recovered_counter(*args, **kwargs):
        rows = real_collector(*args, **kwargs)
        extra = fake_recovery.get(kwargs["unit"])
        if extra is not None:
            with kwargs["child_jsonl"].open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(extra) + "\n")
            rows.append(extra)
        return rows

    with (
        patch.object(runner, "_run_subprocess_tee", side_effect=fake_child) as tee,
        patch.object(runner, "collect_unit", side_effect=recovered_counter) as collector,
    ):
        rc, schedule = runner.run_independent_file_units(
            tuple(specs),
            tuple(workers),
            collection_root=collect,
            private_root=private,
            state_file=output / "state.json",
            report_config=config,
            requested=2,
            **({"accounting": accounting} if accounting is not None else {}),
            host_limit=2,
            timeout=10,
            prepare_attestation=Ticket,
            verify_attestation=verify,
            bind_environment=lambda env, _binding: dict(env),
            console=Console(quiet=True),
        )
    assert tee.call_count == 2
    summaries = json.loads(config.output_path.read_bytes())
    rows = [json.loads(line) for line in config.jsonl_path.read_text().splitlines()]
    passed = {x["nodeid"] for x in rows if x.get("$report_type") == "TestReport"}
    expected = {specs[1].display_ids[0]}
    if refusal in ("none", "finding", "stock-warning"):
        expected.add(specs[0].display_ids[0])
    assert passed == expected
    digest_counts = ElementTree.parse(config.junit_path).getroot().attrib
    if refusal == "finding":
        assert summaries["summary"]["failed"] == 1
        assert digest_counts["failures"] == "1"
    assert summaries["summary"]["passed"] == (len(expected) - (refusal == "finding"))
    if refusal == "stock-warning":
        warnings = [row for row in rows if row.get("$report_type") == "WarningMessage"]
        assert len(warnings) == 1 and warnings[0]["message"] == "fixed arithmetic warning"
    incomplete = refusal not in ("none", "finding", "stock-warning")
    assert bool(summaries["summary"]["incomplete"]) is incomplete
    assert rc == int(refusal not in ("none", "stock-warning"))
    assert schedule.quarantined == (("A",) if incomplete else ())
    assert len(list(private.glob("*/process.json"))) == 2
    if incomplete:
        assert any(row.get("$report_type") == "HarnessError" for row in rows)

    assert fake_pin not in config.output_path.read_text() + config.jsonl_path.read_text()
    assert not ambient.exists()
    if counter_a is None:
        collector.assert_not_called()
        return
    assert len(set(counter_roots.values())) == 2
    scoped = specs[1:] if refusal in ("unreaped", "unobserved") else specs
    assert len(collector.call_args_list) == len(scoped)
    for call, spec in zip(collector.call_args_list, scoped, strict=True):
        assert call.kwargs["unit"] == str(spec.source)
        assert call.kwargs["current_run"] == run_id
        assert call.args[0] in counter_roots.values()
    assert len([r for r in rows if r.get("$report_type") == "ProvenanceReport"]) == 1
    provenance = summaries["provenance"]
    assert provenance["module"]["file"]["basename"] == "test-provider.so"
    assert provenance["test_data"][0]["repo"] == "example/toy"
    assert provenance["platform"] == {"machine": "x86_64"}
    counts = summaries["call_counters"]
    if counter_a == "owned-recovery":
        assert counts["total_calls"] == 5 and not counts["complete"]
        assert any(
            row.get("worker_uuid") == "a" * 32 and row.get("$report_type") == "CallCountersPartial"
            for row in rows
        )
        return
    if counter_a == "foreign-recovery":
        assert counts["total_calls"] == 5 and not counts["complete"]
        assert not any(row.get("worker_uuid") == "c" * 32 for row in rows)
        assert any(
            '"worker_uuid": "' + "c" * 32 + '"' in p.read_text()
            for p in private.glob("unit-*/counter-private.jsonl")
        )
        return
    expected_calls = (
        0
        if counter_a == "no-counters"
        else 5
        if counter_a == "present" and refusal == "none"
        else 3
    )
    assert counts["total_calls"] == expected_calls
    assert counts["complete"] is (expected_calls == 5)
    assert all(r.get("run_id") != "foreign-round" for r in rows)
    if expected_calls < 5 and refusal != "unobserved":
        assert any(r.get("$report_type") == "CallCountersLost" for r in rows)
    if refusal == "unobserved":
        assert not any(r.get("$report_type") == "CallCountersLost" for r in rows)
        assert any(
            "counter scope unconfirmed" in r.get("longrepr", "")
            for r in rows
            if r.get("$report_type") == "HarnessError"
        )
    if refusal == "wrong":
        assert any(p.name == "counter-private.jsonl" for p in private.glob("unit-*/*"))

        private_rows = "".join(p.read_text() for p in private.glob("unit-*/counter-private.jsonl"))
        assert (
            "test_unissued" in private_rows and "test_unissued" not in config.jsonl_path.read_text()
        )


def test_accounting_refuses_related_or_public_roots_without_touching_them(tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    public = tmp_path / "public"
    public.mkdir(mode=0o755)
    bad = ("not-a-stock-run-id", real)
    run = "20261222T123400000000Z-p123-a1b2c3d4"
    for identity, path in (bad, (run, alias), (run, public)):
        with pytest.raises(ValueError):
            runner._reserve_independent_accounting(runner.IndependentRunAccounting(identity, path))
    assert list(real.iterdir()) == [] and list(public.iterdir()) == []
    good = runner.IndependentRunAccounting(run, real)
    runner._reserve_independent_accounting(good)
    marker = real / ".independent-invocation"
    assert marker.read_text() == run + "\n"
    with pytest.raises(ValueError, match="unused"):
        runner._reserve_independent_accounting(good)
    assert marker.read_text() == run + "\n"


def test_exact_portable_head_is_root_relative_without_tail_rewriting(tmp_path):
    root = tmp_path / "collection"
    portable_root = root / "pkg"
    portable_root.mkdir(parents=True)
    source = portable_root / "test_arithmetic.py"
    source.write_text("def test_number():\n    assert 4 + 1 == 5\n")
    item = r"pkg/test_arithmetic.py::test_number[one\two]"
    expected = r"test_arithmetic.py::test_number[one\two]"
    unrelated = r"other_arithmetic.py::test_number[one\two]"
    with pytest.raises(ValueError):
        runner._independent_roster(
            (runner.IndependentFileUnit(source, (item,), (unrelated,)),),
            root,
        )
    with pytest.raises(ValueError):
        runner._independent_roster(
            (runner.IndependentFileUnit(source, (item,), (unrelated,)),),
            root,
            portable_root=portable_root,
        )
    scheduled, admitted = runner._independent_roster(
        (runner.IndependentFileUnit(source, (item,), (expected,)),),
        root,
        portable_root=portable_root,
    )
    assert [entry.key for entry in scheduled] == [str(source)]
    assert [entry.nodeid for entry in admitted] == [item]


def test_fresh_counter_root_cannot_adopt_existing_parent_evidence(tmp_path):
    root = tmp_path / "prior"
    root.mkdir(mode=0o700)
    preflight = root / "prior-stock-parent.json"
    preflight.write_text('{"kind":"ordinary fixture evidence"}')
    with pytest.raises(ValueError, match="unused"):
        runner._reserve_independent_accounting(
            runner.IndependentRunAccounting("20261222T123400000000Z-p123-a1b2c3d4", root)
        )
    assert list(root.iterdir()) == [preflight]
