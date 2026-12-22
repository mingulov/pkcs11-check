"""Whole-file parent and stock serialization over sealed inert handbacks."""

import hashlib
import json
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
    "refusal", ["none", "wrong", "cleanup", "proof", "unfinished", "finding", "contradiction"]
)
def test_scoped_ordered_parent_projection(tmp_path, refusal):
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
                {"TOY_WORKER": alias},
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
        if alias != "A" or refusal != "unfinished":
            events.append({"$report_type": "SessionFinish", "exitstatus": raw_code})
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
        return raw_code, "", "", build_process_observation("", "unit", 0, raw_code)

    def verify(ticket):
        value = ticket.path.read_bytes()
        assert value == ticket.binding.encode()
        return hashlib.sha256(value).hexdigest()

    config = runner.IsolatedReportConfig(
        "json", output / "results.json", output / "report.jsonl", junit_path=output / "junit.xml"
    )
    with patch.object(runner, "_run_subprocess_tee", side_effect=fake_child) as tee:
        rc, schedule = runner.run_independent_file_units(
            tuple(specs),
            tuple(workers),
            collection_root=collect,
            private_root=private,
            state_file=output / "state.json",
            report_config=config,
            requested=2,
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
    if refusal in ("none", "finding"):
        expected.add(specs[0].display_ids[0])
    assert passed == expected
    digest_counts = ElementTree.parse(config.junit_path).getroot().attrib
    if refusal == "finding":
        assert summaries["summary"]["failed"] == 1
        assert digest_counts["failures"] == "1"
    assert summaries["summary"]["passed"] == (len(expected) - (refusal == "finding"))
    incomplete = refusal not in ("none", "finding")
    assert bool(summaries["summary"]["incomplete"]) is incomplete
    assert rc == int(refusal != "none")
    assert schedule.quarantined == (("A",) if incomplete else ())
    assert len(list(private.glob("*/process.json"))) == 2
    if incomplete:
        assert any(row.get("$report_type") == "HarnessError" for row in rows)
