"""Tests for --junit-file: JUnit XML alongside JSON in one run (#134)."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from io import StringIO
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

import pytest
from rich.console import Console

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.file_runner import (
    FileRunResult,
    FileRunState,
    IsolatedReportConfig,
    _run_artifact_guard_paths,
    _write_final_reports,
)
from pkcs11_check.core.preflight import CapabilityManifest
from tests._plain_cli_runner import PlainCliRunner

runner = PlainCliRunner()


def _ok_preflight(
    module: Path,
    *,
    interface: str,
    slot: int,
    timeout: int,
    output_path: Path,
    counters: object = None,
) -> CapabilityManifest:
    del timeout, counters
    output_path.write_text("{}", encoding="utf-8")
    return CapabilityManifest(
        status="ok",
        module_path=str(module),
        requested_interface=interface,
        interface_version="3.2",
        slot_index=slot,
        slot_count=1,
        mechanisms=[],
    )


def _write_stub(tmp_path: Path, name: str = "test_stub_mixed.py") -> Path:
    # Unique stub names per test: the none path runs pytest.main in-process,
    # so a repeated basename across tmp dirs trips pytest's import-mismatch
    # guard on the second run.
    stub = tmp_path / name
    stub.write_text(
        "import pytest\n"
        "\n"
        "def test_ok() -> None:\n"
        "    assert True\n"
        "\n"
        "def test_bad() -> None:\n"
        "    assert False, 'boom'\n"
        "\n"
        "def test_skip() -> None:\n"
        "    pytest.skip('not today')\n",
        encoding="utf-8",
    )
    return stub


def _renderer() -> Callable[..., None]:
    from pkcs11_check.core.file_runner import write_junit_from_results_payload

    return write_junit_from_results_payload


def _summary(payload: dict[str, Any]) -> dict[str, int]:
    summary = payload["summary"]
    assert isinstance(summary["total"], int)
    return summary


class TestJunitFileCli:
    def test_none_json_writes_both_reports(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--output json + --junit-file yields results.json AND valid JUnit XML."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        stub = _write_stub(tmp_path, "test_stub_both.py")
        results_path = tmp_path / "artifacts" / "results.json"
        junit_path = tmp_path / "artifacts" / "report.xml"

        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--junit-file",
                str(junit_path),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(stub),
            ],
        )

        assert result.exit_code == 1
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        summary = _summary(payload)
        assert summary["total"] == 3
        assert summary["failed"] == 1
        assert summary["skipped"] == 1
        assert junit_path.exists()
        suite = ET.parse(str(junit_path)).getroot()
        assert suite.tag == "testsuite"
        assert int(suite.get("tests", "-1")) == summary["total"]
        assert int(suite.get("failures", "-1")) == summary["failed"]
        assert int(suite.get("errors", "-1")) == (
            summary["error"] + summary["crashed"] + summary["timeout"] + summary["crash_limited"]
        )
        assert int(suite.get("skipped", "-1")) == summary["skipped"] + summary["xfailed"]
        assert len(suite.findall("testcase")) == summary["total"]

    @pytest.mark.parametrize("output", ["rich", "junit"])
    def test_junit_file_requires_json_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, output: str
    ) -> None:
        """--junit-file without --output json is a loud usage error, not silence."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                output,
                "--junit-file",
                str(tmp_path / "report.xml"),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path)),
            ],
        )

        assert result.exit_code == 2
        assert "--junit-file requires --output json" in result.output

    def test_junit_file_colliding_with_output_file_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The JUnit sidecar must not clobber the JSON summary at the same path."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        shared = tmp_path / "results.json"
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(shared),
                "--junit-file",
                str(shared),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path)),
            ],
        )

        assert result.exit_code == 2
        assert "must differ" in result.output
        assert not shared.exists()

    @pytest.mark.parametrize(
        "artifact", ["report.jsonl", "quality.json", "coverage.json", "provisioning.json"]
    )
    def test_junit_file_colliding_with_sibling_evidence_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, artifact: str
    ) -> None:
        """The sidecar renders last: aliasing sibling evidence would clobber it."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        victim = tmp_path / artifact
        victim.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--junit-file",
                str(victim),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, f"test_stub_cx1_{artifact.split('.')[0]}.py")),
            ],
        )

        assert result.exit_code == 2
        assert "must not overwrite" in result.output
        assert artifact in result.output
        assert victim.read_text(encoding="utf-8") == "sentinel"

    def test_junit_file_colliding_with_state_file_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Aliasing the isolation state file would destroy resume state."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        state_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--junit-file",
                str(state_file),
                "--state-file",
                str(state_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_cx1_state.py")),
            ],
        )

        assert result.exit_code == 2
        assert "must not overwrite" in result.output
        assert "state" in result.output
        assert state_file.read_text(encoding="utf-8") == "sentinel"

    @pytest.mark.parametrize(
        "journal",
        [
            "state.json.collection.jsonl",
            "state.json.recovery.jsonl",
            "state.json.preflight-counters.jsonl",
        ],
    )
    def test_junit_file_colliding_with_state_derived_journal_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, journal: str
    ) -> None:
        """Aliasing a state-derived journal would destroy resume evidence (DX1)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        victim = tmp_path / journal
        victim.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--junit-file",
                str(victim),
                "--state-file",
                str(state_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, f"test_stub_dx1_{journal.split('.')[2]}.py")),
            ],
        )

        assert result.exit_code == 2
        assert "must not overwrite" in result.output
        # Rich wraps the long path: compare against the unwrapped text.
        assert journal in result.output.replace("\n", "")
        assert victim.read_text(encoding="utf-8") == "sentinel"

    def test_junit_refused_path_colliding_with_output_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--output-file X.refused + --junit-file X: the refused JUnit would
        clobber the prior run's summary at the requested output path (DX1)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        prior = tmp_path / "results.refused.json"
        prior.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(prior),
                "--junit-file",
                str(tmp_path / "results.json"),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_dx1_refused.py")),
            ],
        )

        assert result.exit_code == 2
        assert "refused" in result.output
        assert prior.read_text(encoding="utf-8") == "sentinel"

    def test_output_refused_path_colliding_with_junit_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Mirror image: --output-file X + --junit-file X.refused would let the
        refused summary clobber the prior run's JUnit (DX1)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        prior = tmp_path / "results.refused.json"
        prior.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--junit-file",
                str(prior),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_dx1_reverse.py")),
            ],
        )

        assert result.exit_code == 2
        assert "refused" in result.output
        assert prior.read_text(encoding="utf-8") == "sentinel"

    def test_state_derived_siblings_follow_owning_helpers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The admission list derives from the owning path helpers (DX1).

        If a writer's helper moves its file, admission follows it: the
        list must not hardcode suffixes.
        """
        from pkcs11_check.core import _run_state

        state_file = tmp_path / "state.json"
        relocated = tmp_path / "moved-collection.jsonl"
        monkeypatch.setattr(_run_state, "collection_failure_sidecar_path", lambda _path: relocated)
        paths = dict(_run_state.state_derived_sibling_paths(state_file))
        assert paths[relocated] == "collection journal"

    def test_junit_file_colliding_with_selection_manifest_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Aliasing selection.json would destroy the batch-selection manifest (EX1).

        The manifest sits beside the summary and the merge reads it as
        JSON; rendering XML over it breaks the merge with "invalid JSON
        in selection manifest".
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        manifest = tmp_path / "selection.json"
        manifest.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--junit-file",
                str(manifest),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_ex1_manifest.py")),
            ],
        )

        assert result.exit_code == 2
        assert "must not overwrite" in result.output
        # Rich wraps the long path: compare against the unwrapped text.
        assert "selection.json" in result.output.replace("\n", "")
        assert manifest.read_text(encoding="utf-8") == "sentinel"

    def test_junit_file_colliding_with_policy_file_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Aliasing the isolation policy file would destroy adaptive state (NX2).

        Same gap as the MX2 policy admission, through the JUnit
        sidecar: rendering XML over the policy file silently drops
        the learned promotions on the next run.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        policy_file = tmp_path / "policy.json"
        policy_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--junit-file",
                str(policy_file),
                "--policy-file",
                str(policy_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_nx2_jpol.py")),
            ],
        )

        assert result.exit_code == 2
        assert "must not overwrite" in result.output
        assert "policy" in result.output
        assert policy_file.read_text(encoding="utf-8") == "sentinel"

    def test_junit_refused_path_colliding_with_state_file_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--junit-file run.json + --state-file run.refused.json: the refused
        JUnit would clobber live resume state, and the next state load
        would fail (EX1). The refused path is checked against the FULL
        protected set, not just the summary."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "run.refused.json"
        state_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--junit-file",
                str(tmp_path / "run.json"),
                "--state-file",
                str(state_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_ex1_rjstate.py")),
            ],
        )

        assert result.exit_code == 2
        assert "refused" in result.output
        assert "state" in result.output
        assert state_file.read_text(encoding="utf-8") == "sentinel"

    def test_output_refused_path_colliding_with_state_file_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Mirror image: --output-file s.json + --state-file s.refused.json
        would let the refused summary clobber live resume state (EX1)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "s.refused.json"
        state_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "s.json"),
                "--junit-file",
                str(tmp_path / "report.xml"),
                "--state-file",
                str(state_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_ex1_rostate.py")),
            ],
        )

        assert result.exit_code == 2
        assert "refused" in result.output
        assert "state" in result.output
        assert state_file.read_text(encoding="utf-8") == "sentinel"

    def test_json_only_output_refused_path_colliding_with_state_file_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """JSON-only runs guard the refused summary too (FX1): --output-file
        s.json + --state-file s.refused.json with NO --junit-file would
        otherwise let a refused run clobber live resume state."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "s.refused.json"
        state_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "s.json"),
                "--state-file",
                str(state_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_fx1_rostate.py")),
            ],
        )

        assert result.exit_code == 2
        assert "refused" in result.output
        assert "state" in result.output
        assert state_file.read_text(encoding="utf-8") == "sentinel"

    def test_json_only_output_refused_path_colliding_with_policy_file_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """JSON-only runs guard the refused summary against the policy file (NX2).

        FX1 shape for the policy admission: --output-file s.json +
        --policy-file s.refused.json would otherwise let a refused
        run clobber learned adaptive state with its summary.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        policy_file = tmp_path / "s.refused.json"
        policy_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "s.json"),
                "--policy-file",
                str(policy_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_nx2_fxpol.py")),
            ],
        )

        assert result.exit_code == 2
        assert "refused" in result.output
        assert "policy" in result.output
        assert policy_file.read_text(encoding="utf-8") == "sentinel"

    def test_default_junit_output_refused_path_colliding_with_state_file_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Default JUnit runs derive the refused path from the XML name (GX1).

        The isolated JUnit writer defaults to
        ``pkcs11-check-results.xml``: deriving admission from the JSON
        default missed a ``--state-file
        pkcs11-check-results.refused.xml`` collision, and a refused run
        then overwrote live resume state with XML.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "pkcs11-check-results.refused.xml"
        state_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "run_isolated_pytest_units",
            lambda units, pytest_args, *args, **kwargs: 0,  # type: ignore[arg-type]
        )
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [  # type: ignore[arg-type]
                str(default_root / "test_alpha.py")
            ],
        )

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "junit",
                "--isolation",
                "file",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 2
        assert "refused" in result.output
        assert "state" in result.output
        assert state_file.read_text(encoding="utf-8") == "sentinel"

    def test_rich_output_with_refused_shaped_state_file_is_not_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Rich runs have no report writer, so no refused path exists (GX1).

        A ``--state-file pkcs11-check-results.refused.json`` beside a
        rich run must not trip the refused-summary admission: there is
        no writer that could ever land on it.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "pkcs11-check-results.refused.json"
        state_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        # A warning about the dummy would have the name of this test in its path.
        monkeypatch.setattr(test_cmd, "_collect_module_reported_info", lambda *a, **k: None)
        monkeypatch.setattr(
            test_cmd,
            "run_isolated_pytest_units",
            lambda units, pytest_args, *args, **kwargs: 0,  # type: ignore[arg-type]
        )
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [  # type: ignore[arg-type]
                str(default_root / "test_alpha.py")
            ],
        )

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "rich",
                "--isolation",
                "file",
                "--state-file",
                str(state_file),
                "--ignore-disabled-tests",
            ],
        )

        # The run proceeds past admission (exit 0 via the fake
        # runner); the fresh-run reset legitimately owns the state
        # file itself, so only the absence of a refusal is pinned.
        assert result.exit_code == 0, result.output
        assert "refused" not in result.output

    def test_no_junit_without_flag(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A plain --output json run writes no XML (no behavior change)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        results_path = tmp_path / "artifacts" / "results.json"
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(results_path),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_plain.py")),
            ],
        )

        assert result.exit_code == 1
        assert results_path.exists()
        assert list(tmp_path.rglob("*.xml")) == []

    def test_isolated_path_threads_junit_file_to_report_config(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The isolated runner receives the sidecar path via the report config."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        junit_path = tmp_path / "report.xml"
        seen: dict[str, object] = {}

        def fake_run(units: object, pytest_args: list[str], *args: object, **kwargs: object) -> int:
            del units, pytest_args, args
            seen["report_config"] = kwargs["report_config"]
            return 0

        monkeypatch.setattr(test_cmd, "run_isolated_pytest_units", fake_run)  # type: ignore[arg-type]
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [  # type: ignore[arg-type]
                str(default_root / "test_alpha.py")
            ],
        )

        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--junit-file",
                str(junit_path),
                "--isolation",
                "file",
                "--state-file",
                str(tmp_path / "state.json"),
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 0
        config = seen["report_config"]
        assert isinstance(config, IsolatedReportConfig)
        assert config.junit_path == junit_path


class TestOutputSiblingCollision:
    def test_output_file_at_quality_path_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--output-file <dir>/quality.json would lose the results report (MX2).

        The quality audit renders AFTER the summary in every JSON path,
        so requesting the summary at the quality path exits 0 with the
        audit where the results belonged (pre-existing silent results
        loss): refuse at entry with the prior bytes untouched.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        victim = tmp_path / "quality.json"
        victim.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(victim),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_mx2_quality.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "quality.json" in result.output
        assert victim.read_text(encoding="utf-8") == "sentinel"

    def test_output_file_at_quality_symlink_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The quality-path refusal follows aliases, not just spellings (MX2)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        victim = tmp_path / "quality.json"
        victim.write_text("sentinel", encoding="utf-8")
        link = tmp_path / "link.json"
        try:
            link.symlink_to("quality.json")
        except OSError:
            pytest.skip("symlinks unavailable")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(link),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_mx2_qlink.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "quality.json" in result.output.replace("\n", "")
        assert victim.read_text(encoding="utf-8") == "sentinel"

    def test_output_file_at_state_file_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--output-file at the state file would destroy resume state (MX2)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        state_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(state_file),
                "--state-file",
                str(state_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_mx2_state.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "state" in result.output
        assert state_file.read_text(encoding="utf-8") == "sentinel"

    @pytest.mark.parametrize(
        "journal",
        [
            "state.json.collection.jsonl",
            "state.json.recovery.jsonl",
            "state.json.preflight-counters.jsonl",
        ],
    )
    def test_output_file_at_state_derived_journal_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, journal: str
    ) -> None:
        """--output-file at a state-derived journal would eat resume evidence (MX2)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        victim = tmp_path / journal
        victim.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(victim),
                "--state-file",
                str(state_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, f"test_stub_mx2_{journal.split('.')[2]}.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        # Rich wraps the long path: compare against the unwrapped text.
        assert journal in result.output.replace("\n", "")
        assert victim.read_text(encoding="utf-8") == "sentinel"

    def test_output_file_at_state_file_is_refused_junit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """JUnit-mode --output-file at the state file would destroy resume state (NX2).

        The MX2 refusal covered JSON runs only, but the JUnit writer
        uses --output-file too: requesting the XML report AT the
        state file exits 0 with XML where the resume state belonged,
        and the next resume dies parsing it. Refuse at entry with
        the prior bytes untouched.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        state_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "junit",
                "--output-file",
                str(state_file),
                "--state-file",
                str(state_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_nx2_jstate.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "state" in result.output
        assert state_file.read_text(encoding="utf-8") == "sentinel"

    @pytest.mark.parametrize(
        "journal",
        [
            "state.json.collection.jsonl",
            "state.json.recovery.jsonl",
            "state.json.preflight-counters.jsonl",
        ],
    )
    def test_output_file_at_state_derived_journal_is_refused_junit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, journal: str
    ) -> None:
        """JUnit-mode --output-file at a state-derived journal is refused (NX2)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        victim = tmp_path / journal
        victim.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "junit",
                "--output-file",
                str(victim),
                "--state-file",
                str(state_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, f"test_stub_nx2_jj_{journal.split('.')[2]}.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        # Rich wraps the long path: compare against the unwrapped text.
        assert journal in result.output.replace("\n", "")
        assert victim.read_text(encoding="utf-8") == "sentinel"

    def test_output_file_at_state_file_is_refused_junit_isolated(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The JUnit/state refusal gates the isolated writer too (NX2).

        R12-F2 shape: an isolated JUnit run with --output-file and
        --state-file naming the same file replaced live resume state
        with XML on a successful command. Admission precedes every
        isolation, so the isolated leg refuses identically (the
        runner is mocked only so a regressed refusal fails fast
        instead of running real isolation).
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        state_file = tmp_path / "state.json"
        state_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.setattr(
            test_cmd,
            "run_isolated_pytest_units",
            lambda units, pytest_args, *args, **kwargs: 0,  # type: ignore[arg-type]
        )
        monkeypatch.setattr(
            test_cmd,
            "discover_pytest_units",
            lambda targets, default_root, *, granularity, pytest_args: [  # type: ignore[arg-type]
                str(default_root / "test_alpha.py")
            ],
        )

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "junit",
                "--output-file",
                str(state_file),
                "--state-file",
                str(state_file),
                "--isolation",
                "file",
                "--ignore-disabled-tests",
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "state" in result.output
        assert state_file.read_text(encoding="utf-8") == "sentinel"

    def test_output_file_at_policy_file_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--output-file at the policy file would destroy adaptive state (NX2).

        Same silent-loss class as the state file: the summary write
        lands where the learned promotions lived, and the next run
        reads the summary as ``backends = {}`` (the learned state is
        silently gone). Refuse at entry with the prior bytes
        untouched.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        policy_file = tmp_path / "policy.json"
        policy_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(policy_file),
                "--policy-file",
                str(policy_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_nx2_polj.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "policy" in result.output
        assert policy_file.read_text(encoding="utf-8") == "sentinel"

    def test_output_file_at_policy_file_is_refused_junit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """JUnit-mode --output-file at the policy file is refused (NX2)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        policy_file = tmp_path / "policy.json"
        policy_file.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "junit",
                "--output-file",
                str(policy_file),
                "--policy-file",
                str(policy_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_nx2_poljj.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "policy" in result.output
        assert policy_file.read_text(encoding="utf-8") == "sentinel"

    def test_state_file_at_derived_quality_path_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--state-file at the derived quality.json would lose resume state (OX2).

        The quality audit renders AFTER the summary beside it, so a
        state file sitting AT the derived quality path exits 0 with
        the audit where the saved units belonged (the next resume
        then dies on the foreign bytes). Refuse at entry with the
        prior bytes untouched.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        victim = tmp_path / "quality.json"
        victim.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--state-file",
                str(victim),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_ox2_qstate.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "state" in result.output
        assert victim.read_text(encoding="utf-8") == "sentinel"

    def test_policy_file_at_derived_quality_path_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--policy-file at the derived quality.json would lose learned policy (OX2).

        Same silent-loss class as the state file: the quality writer
        lands where the learned promotions lived, and the next run
        reads the audit as ``backends = {}``. Refuse at entry with
        the prior bytes untouched.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        victim = tmp_path / "quality.json"
        victim.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--policy-file",
                str(victim),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_ox2_qpol.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "policy" in result.output
        assert victim.read_text(encoding="utf-8") == "sentinel"

    @pytest.mark.parametrize("sibling", ["coverage.json", "provisioning.json"])
    def test_state_file_at_derived_sibling_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sibling: str
    ) -> None:
        """--state-file at a derived coverage/provisioning path is refused (OX3).

        Same hole as the derived quality path (OX2): the run's own
        sibling writer lands beside the summary (and unlinks the
        sibling when its data is absent), so a state file sitting AT
        that derived path is destroyed on success. Refuse at entry
        with the prior bytes untouched.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        victim = tmp_path / sibling
        victim.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--state-file",
                str(victim),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, f"test_stub_ox3_s_{sibling.split('.')[0]}.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "state" in result.output
        assert victim.read_text(encoding="utf-8") == "sentinel"

    @pytest.mark.parametrize("sibling", ["coverage.json", "provisioning.json"])
    def test_policy_file_at_derived_sibling_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sibling: str
    ) -> None:
        """--policy-file at a derived coverage/provisioning path is refused (OX3)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        victim = tmp_path / sibling
        victim.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--policy-file",
                str(victim),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, f"test_stub_ox3_p_{sibling.split('.')[0]}.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "policy" in result.output
        assert victim.read_text(encoding="utf-8") == "sentinel"

    @pytest.mark.parametrize("sibling", ["selection.json", "report.jsonl"])
    def test_state_file_at_derived_selection_or_stream_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sibling: str
    ) -> None:
        """--state-file at the derived selection/stream path is refused (OX4).

        Same hole as the other derived siblings (OX2/OX3), through
        different arms: a state file sitting AT selection.json is
        unlinked by the none+JSON post-assembly drop and the isolated
        pre-reset unlink on manifest-less runs, and replaced by the
        atomic stage on selection runs; a state file AT report.jsonl
        is unlinked by the isolated fresh reset and overwritten by
        the stream writers on none runs. Refuse at entry with the
        prior bytes untouched.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        victim = tmp_path / sibling
        victim.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--state-file",
                str(victim),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, f"test_stub_ox4_s_{sibling.split('.')[0]}.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "state" in result.output
        assert victim.read_text(encoding="utf-8") == "sentinel"

    @pytest.mark.parametrize("sibling", ["selection.json", "report.jsonl"])
    def test_policy_file_at_derived_selection_or_stream_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sibling: str
    ) -> None:
        """--policy-file at the derived selection/stream path is refused (OX4)."""
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        victim = tmp_path / sibling
        victim.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--policy-file",
                str(victim),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, f"test_stub_ox4_p_{sibling.split('.')[0]}.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "policy" in result.output
        assert victim.read_text(encoding="utf-8") == "sentinel"

    @pytest.mark.parametrize(
        "sibling",
        ["quality.json", "coverage.json", "provisioning.json", "selection.json", "report.jsonl"],
    )
    def test_junit_state_at_derived_sibling_is_kept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sibling: str
    ) -> None:
        """A JUnit run with --state-file at a derived sibling still runs (OX2/OX3/OX4).

        No quality/coverage/provisioning/selection/stream writer
        exists in JUnit mode, so the derived-sibling refusal is
        JSON-only: these layouts must run the suite (the stub
        fails, hence exit 1), not false-reject.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        requested = tmp_path / "results.xml"
        victim = tmp_path / sibling
        victim.write_text("sentinel", encoding="utf-8")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "junit",
                "--output-file",
                str(requested),
                "--state-file",
                str(victim),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, f"test_stub_ox3_k_{sibling.split('.')[0]}.py")),
            ],
        )

        assert result.exit_code == 1, result.output
        assert "must not overwrite" not in result.output
        root = ET.parse(str(requested)).getroot()
        assert root.tag == "testsuites"
        assert root.find("testsuite") is not None
        assert victim.read_text(encoding="utf-8") == "sentinel"

    @pytest.mark.parametrize("sibling", ["quality.json", "coverage.json", "provisioning.json"])
    def test_junit_output_at_sibling_path_is_kept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sibling: str
    ) -> None:
        """A JUnit report requested AT a JSON sibling path still runs (NX2).

        No quality/coverage/provisioning writer exists in JUnit mode,
        so the JUnit arm refuses only the state side: requesting the
        XML report at a sibling path must run the suite (the stub
        fails, hence exit 1 -- the same argv under --output json
        refuses with exit 2), not false-reject.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        requested = tmp_path / sibling
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "junit",
                "--output-file",
                str(requested),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, f"test_stub_nx2_keep_{sibling.split('.')[0]}.py")),
            ],
        )

        assert result.exit_code == 1, result.output
        assert "must not overwrite" not in result.output
        # Real pytest's --junit-xml wraps the suite (unlike the
        # sidecar renderer): the report landed where requested.
        root = ET.parse(str(requested)).getroot()
        assert root.tag == "testsuites"
        assert root.find("testsuite") is not None

    def test_policy_file_behind_selection_symlink_is_kept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A stale selection.json link to the policy file must not refuse (PX2).

        The OX4 reverse arm follows the derived path, so a stale
        selection.json symlink pointing at a separately named
        --policy-file exited 2 -- but a fresh manifest-less none run
        only unlinks the selection.json ENTRY after committing its
        report (and every other selection writer only swaps the
        entry too), so the policy target bytes are never touched.
        The run proceeds, the stale link entry is dropped, and the
        policy bytes stay intact.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        policy_file = tmp_path / "policy.json"
        policy_file.write_text("sentinel", encoding="utf-8")
        stale = tmp_path / "selection.json"
        try:
            stale.symlink_to("policy.json")
        except OSError:
            pytest.skip("symlinks unavailable")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--policy-file",
                str(policy_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_px2_selkeep.py")),
            ],
        )

        assert result.exit_code == 1, result.output
        assert "must not overwrite" not in result.output
        assert policy_file.read_text(encoding="utf-8") == "sentinel"
        assert (tmp_path / "results.json").exists()
        assert not os.path.lexists(stale)

    @pytest.mark.parametrize("sibling", ["quality.json", "report.jsonl"])
    def test_policy_file_behind_sibling_symlink_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sibling: str
    ) -> None:
        """Through-link sibling writers still refuse a linked alias (PX2).

        Unlike selection.json (entry-swap-only writers), quality.json
        is written THROUGH the link (write_text) and the report.jsonl
        stream has through-link writers too (rb+ appends, the preflight
        splice, the fresh retain): a symlink at either derived path
        aliasing the policy file would clobber its target bytes, so
        the refusal stays. Green before and after -- characterization
        pins for the PX2 audit.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        policy_file = tmp_path / "policy.json"
        policy_file.write_text("sentinel", encoding="utf-8")
        link = tmp_path / sibling
        try:
            link.symlink_to("policy.json")
        except OSError:
            pytest.skip("symlinks unavailable")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--policy-file",
                str(policy_file),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, f"test_stub_px2_keep_{sibling.split('.')[0]}.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "policy" in result.output
        # Rich wraps the long path: compare against the unwrapped text.
        assert f"derived {sibling}" in result.output.replace("\n", "")
        assert policy_file.read_text(encoding="utf-8") == "sentinel"

    def test_policy_file_at_selection_symlink_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A configured policy path naming the selection link itself refuses (QX2).

        selection.json -> policy.json with --policy-file selection.json:
        the PX2 exemption applies only BEHIND the link (its target),
        never to the derived entry itself. Same-entry, the fresh
        manifest-less none run would unlink the operator's configured
        entry after committing its report (the target bytes survive,
        but the configured path is gone) and later runs would load an
        empty policy -- so this layout refuses up front with both the
        link and the target intact.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        policy_file = tmp_path / "policy.json"
        policy_file.write_text("sentinel", encoding="utf-8")
        configured = tmp_path / "selection.json"
        try:
            configured.symlink_to("policy.json")
        except OSError:
            pytest.skip("symlinks unavailable")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--policy-file",
                str(configured),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_qx2_selentry.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "policy" in result.output
        # Rich wraps the long path: compare against the unwrapped text.
        assert "derived selection.json" in result.output.replace("\n", "")
        assert configured.is_symlink()
        assert os.readlink(configured) == "policy.json"
        assert policy_file.read_text(encoding="utf-8") == "sentinel"

    def test_policy_file_at_selection_symlink_relative_spelling_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Same-entry detection is entry-identity, not spelling (QX2/SX2).

        Same layout as the absolute-spelling pin, but the configured
        path is passed bare-relative (selection.json) from the output
        directory: the spelling differs from the derived absolute
        path, yet both name the same link entry, so the run still
        refuses with the configured path intact.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        policy_file = tmp_path / "policy.json"
        policy_file.write_text("sentinel", encoding="utf-8")
        configured = tmp_path / "selection.json"
        try:
            configured.symlink_to("policy.json")
        except OSError:
            pytest.skip("symlinks unavailable")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
        monkeypatch.chdir(tmp_path)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--policy-file",
                "selection.json",
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_qx2_selrel.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "derived selection.json" in result.output.replace("\n", "")
        assert configured.is_symlink()
        assert os.readlink(configured) == "policy.json"
        assert policy_file.read_text(encoding="utf-8") == "sentinel"

    def test_policy_file_through_selection_link_chain_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A configured policy path chained through the selection entry refuses (RX2).

        policy-alias.json -> selection.json -> policy.json with
        --policy-file policy-alias.json: the alias's link chain
        CONTAINS the derived entry, so the exemption (behind-the-link
        only) does not apply -- the fresh manifest-less none run would
        unlink selection.json and leave the configured alias dangling,
        and later runs would load an empty policy. Same lost-configured
        path outcome as QX2, one hop further out.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        policy_file = tmp_path / "policy.json"
        policy_file.write_text("sentinel", encoding="utf-8")
        derived = tmp_path / "selection.json"
        configured = tmp_path / "policy-alias.json"
        try:
            derived.symlink_to("policy.json")
            configured.symlink_to("selection.json")
        except OSError:
            pytest.skip("symlinks unavailable")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--policy-file",
                str(configured),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_rx2_chain.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "derived selection.json" in result.output.replace("\n", "")
        assert configured.is_symlink()
        assert os.readlink(configured) == "selection.json"
        assert derived.is_symlink()
        assert os.readlink(derived) == "policy.json"
        assert policy_file.read_text(encoding="utf-8") == "sentinel"

    def test_policy_link_in_front_of_selection_entry_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A configured policy link in front of the derived entry refuses (RX2).

        policy.json -> selection.json -> real.json with --policy-file
        policy.json: the configured path's own link resolves THROUGH
        the derived entry, so same-entry is not the direct spelling
        but the chain still depends on it -- the run's entry unlink
        would dangle it. Refuses with the whole chain intact.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        target = tmp_path / "real.json"
        target.write_text("sentinel", encoding="utf-8")
        derived = tmp_path / "selection.json"
        configured = tmp_path / "policy.json"
        try:
            derived.symlink_to("real.json")
            configured.symlink_to("selection.json")
        except OSError:
            pytest.skip("symlinks unavailable")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--policy-file",
                str(configured),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_rx2_front.py")),
            ],
        )

        assert result.exit_code == 2, result.output
        assert "must not overwrite" in result.output
        assert "derived selection.json" in result.output.replace("\n", "")
        assert configured.is_symlink()
        assert os.readlink(configured) == "selection.json"
        assert derived.is_symlink()
        assert os.readlink(derived) == "real.json"
        assert target.read_text(encoding="utf-8") == "sentinel"

    def test_policy_file_through_hardlinked_selection_alias_is_kept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A configured path through a hardlinked selection alias proceeds (SX2).

        sel-alias.json is a HARD LINK to the selection.json symlink
        inode (same st_ino, different directory entry), and via.json
        -> sel-alias.json is the configured --policy-file: the chain
        never passes through the derived ENTRY itself, so the run's
        entry unlink leaves the configured path usable (the alias
        entry survives beside the dropped selection entry). Bare
        samestat conflated the two entries and refused (pre-fix);
        the resolved-parent + final-name comparison distinguishes
        them. The true chain-through-selection refusal stays pinned
        by the two RX2 tests above.
        """
        module = tmp_path / "dummy.so"
        module.write_text("", encoding="utf-8")
        policy_file = tmp_path / "policy.json"
        policy_file.write_text("sentinel", encoding="utf-8")
        derived = tmp_path / "selection.json"
        alias = tmp_path / "sel-alias.json"
        configured = tmp_path / "via.json"
        try:
            derived.symlink_to("policy.json")
            os.link(derived, alias)
            configured.symlink_to("sel-alias.json")
        except OSError:
            pytest.skip("symlinks or hardlinks unavailable")
        if not alias.is_symlink() or os.lstat(alias).st_ino != os.lstat(derived).st_ino:
            pytest.skip("hardlink to symlink unsupported")
        monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _ok_preflight)
        monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

        result = runner.invoke(
            app,
            [
                "test",
                "--module",
                str(module),
                "--output",
                "json",
                "--output-file",
                str(tmp_path / "results.json"),
                "--policy-file",
                str(configured),
                "--isolation",
                "none",
                "--ignore-disabled-tests",
                str(_write_stub(tmp_path, "test_stub_sx2_alias.py")),
            ],
        )

        assert result.exit_code == 1, result.output
        assert "must not overwrite" not in result.output
        assert policy_file.read_text(encoding="utf-8") == "sentinel"
        assert (tmp_path / "results.json").exists()
        assert not os.path.lexists(derived)
        assert alias.is_symlink()
        assert os.readlink(alias) == "policy.json"

    def test_chain_entry_case_variant_same_inode_is_contained(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Case-variant spellings of ONE entry compare alike (TX1).

        On case-insensitive volumes (macOS APFS, ext4 casefold)
        SELECTION.json and selection.json name ONE directory entry,
        so a hop whose name differs from the derived name ONLY by
        case must count as the same entry when samestat agrees --
        or the derived entry slips past the walk and the PX2
        exemption wrongly applies (the run then unlinks the
        operator's configured file). The volume is simulated by
        folding os.lstat: every case-variant spelling of the
        derived name lstates the one entry's inode, exactly what
        the kernel does on such a volume (on a truly
        case-insensitive volume the fold is natural and the
        wrapper is a no-op). Pre-fix the helper keys parent +
        exact name (POSIX normcase is identity) and reports
        not-contained.
        """
        configured = tmp_path / "SELECTION.json"
        derived = tmp_path / "selection.json"
        configured.write_text("configured", encoding="utf-8")
        derived.write_text("derived", encoding="utf-8")
        real_lstat = os.lstat

        def _folding_lstat(path: object, *args: Any, **kwargs: Any) -> os.stat_result:
            if isinstance(path, (str, os.PathLike)):
                spelling = os.fspath(path)
                if (
                    isinstance(spelling, str)
                    and Path(spelling).name.lower() == derived.name.lower()
                ):
                    return real_lstat(derived, *args, **kwargs)
            return real_lstat(path, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(os, "lstat", _folding_lstat)
        assert os.path.samestat(os.lstat(configured), os.lstat(derived))
        assert test_cmd._chain_contains_entry(configured, derived) is True

    def test_chain_entry_case_variant_distinct_inodes_are_exempt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Independent case-variant symlinks still exempt (TX1).

        In a case-sensitive directory (case-sensitive NTFS on
        Windows) selection.json and SELECTION.json can be SEPARATE
        symlinks: replacing the derived entry leaves the configured
        path usable, so the PX2 exemption must apply. Folding the
        names (the F2 normcase rule) conflates them and refuses
        with exit 2 -- pre-fix under Windows-style folding,
        simulated by patching normcase (the helper no longer
        consults it; the patch proves the exemption does not rely
        on the platform fold). The TX1 rule consults inode
        identity for case-variant-only pairs, so distinct inodes
        exempt on every platform. Skipped where symlinks are
        unavailable or the volume folds the spellings itself.
        """
        first = tmp_path / "first.json"
        second = tmp_path / "second.json"
        first.write_text("first", encoding="utf-8")
        second.write_text("second", encoding="utf-8")
        derived = tmp_path / "selection.json"
        configured = tmp_path / "SELECTION.json"
        try:
            derived.symlink_to("first.json")
            configured.symlink_to("second.json")
        except OSError:
            pytest.skip("symlinks unavailable")
        if os.path.samestat(os.lstat(derived), os.lstat(configured)):
            pytest.skip("volume folds case-variant spellings")
        monkeypatch.setattr(os.path, "normcase", lambda spelling: spelling.lower())
        assert test_cmd._chain_contains_entry(configured, derived) is False

    def test_chain_entry_case_variant_long_s_same_inode_is_contained(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Long-s spellings of ONE entry compare alike (UX1).

        U+017F (long s) case-folds to `s` but lower()s to itself, so
        `<U+017F>election.json` and `selection.json` name ONE
        directory entry on a folding volume (ext4 casefold, APFS)
        while the TX1 `.lower()` predicate reports them distinct --
        the arm misses, the PX2 exemption wrongly applies, and the
        run unlinks the operator's configured file. The fix
        compares with `.casefold()`; the samestat conjunct keeps
        the wider predicate safe (no refusal without a shared
        inode). The volume is simulated by mapping os.lstat of the
        long-s spelling to the one entry's inode (the configured
        spelling is never created on disk, so the pin is
        encoding-proof: no non-ASCII byte ever reaches a syscall
        and the test runs identically under a true-ASCII locale;
        the U+017F spelling below is a backslash-u escape for the
        same reason). Pre-fix the arm misses -- the hop lstates a
        regular file, not a symlink -- and the helper reports
        not-contained.
        """
        long_s_name = "\u017felection.json"
        configured = tmp_path / long_s_name
        derived = tmp_path / "selection.json"
        derived.write_text("derived", encoding="utf-8")
        real_lstat = os.lstat

        def _folding_lstat(path: object, *args: Any, **kwargs: Any) -> os.stat_result:
            if isinstance(path, (str, os.PathLike)):
                spelling = os.fspath(path)
                if isinstance(spelling, str) and Path(spelling).name == long_s_name:
                    return real_lstat(derived, *args, **kwargs)
            return real_lstat(path, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(os, "lstat", _folding_lstat)
        assert os.path.samestat(os.lstat(configured), os.lstat(derived))
        assert test_cmd._chain_contains_entry(configured, derived) is True

    def test_chain_entry_case_variant_long_s_distinct_inodes_are_exempt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Long-s spellings of DISTINCT entries still exempt (UX1).

        The wider `.casefold()` predicate must not over-refuse:
        `<U+017F>election.json` (backslash-u escape, never created
        on disk -- see the same-inode pin) resolving to a DIFFERENT
        inode than `selection.json` is a separate entry, so the
        PX2 exemption must apply. The samestat conjunct gates the
        arm; only a shared inode refuses. Passes before and after
        the fix (pre-fix the `.lower()` arm misses entirely) --
        its teeth are against a future change that widens the
        predicate while dropping the conjunct.
        """
        other = tmp_path / "other.json"
        other.write_text("other", encoding="utf-8")
        derived = tmp_path / "selection.json"
        derived.write_text("derived", encoding="utf-8")
        long_s_name = "\u017felection.json"
        configured = tmp_path / long_s_name
        real_lstat = os.lstat

        def _split_lstat(path: object, *args: Any, **kwargs: Any) -> os.stat_result:
            if isinstance(path, (str, os.PathLike)):
                spelling = os.fspath(path)
                if isinstance(spelling, str) and Path(spelling).name == long_s_name:
                    return real_lstat(other, *args, **kwargs)
            return real_lstat(path, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(os, "lstat", _split_lstat)
        assert not os.path.samestat(os.lstat(configured), os.lstat(derived))
        assert test_cmd._chain_contains_entry(configured, derived) is False

    def test_chain_entry_case_variant_zero_ino_is_contained(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Zero-ino case-variant pairs refuse (WX1, fail closed).

        SSHFS without use_ino (and some FUSE mounts) report st_ino == 0
        for EVERY file, so `selection.json` and `SELECTION.json` both
        lstat (st_dev, 0): the `.casefold()` predicate matches and
        `samestat` agrees. That shape is INDISTINGUISHABLE and reads
        two ways: one entry on a case-insensitive zero-ino volume
        (the run's entry unlink would destroy the operator's
        configured --policy-file path, and the next run would
        silently load empty policy) or two independent symlinks on a
        case-sensitive zero-ino volume (distinct entries, same
        `policy.json` target -- Codex's probe shape -- where refusal
        is a false positive). No lexical, stat, fd, or realpath test
        separates the readings, so unprovable refuses: a false
        refusal is loud exit 2 with a clear message (workaround:
        rename or `use_ino`), while a missed same-entry silently
        loses operator state. VX1's nonzero-inode guard exempted both
        readings and is reverted. The zero-ino mount is simulated by
        wrapping os.lstat to zero st_ino for the two entries only
        (parent stat uses os.stat, untouched). The pre-wrapper
        assertion is the keep-pin: with real (nonzero) inodes the
        same layout exempts, so WX1 changes nothing for identifiable
        pairs. Skipped where symlinks are unavailable or the volume
        folds the spellings itself. Pure ASCII: runs identically
        under a true-ASCII locale.
        """
        policy = tmp_path / "policy.json"
        policy.write_text("sentinel", encoding="utf-8")
        derived = tmp_path / "selection.json"
        configured = tmp_path / "SELECTION.json"
        try:
            derived.symlink_to("policy.json")
            configured.symlink_to("policy.json")
        except OSError:
            pytest.skip("symlinks unavailable")
        if os.path.samestat(os.lstat(derived), os.lstat(configured)):
            pytest.skip("volume folds case-variant spellings")
        # Keep-pin: with real (nonzero) inodes the same layout
        # exempts -- independent symlinks carry distinct inodes.
        assert test_cmd._chain_contains_entry(configured, derived) is False
        real_lstat = os.lstat
        parent = os.fspath(tmp_path)
        zero_names = frozenset({"selection.json", "SELECTION.json"})

        def _zero_ino_lstat(path: object, *args: Any, **kwargs: Any) -> os.stat_result:
            result = real_lstat(path, *args, **kwargs)  # type: ignore[arg-type]
            if isinstance(path, (str, os.PathLike)):
                spelling = os.fspath(path)
                if (
                    isinstance(spelling, str)
                    and os.path.dirname(spelling) == parent
                    and os.path.basename(spelling) in zero_names
                ):
                    return os.stat_result(
                        (
                            result.st_mode,
                            0,
                            result.st_dev,
                            result.st_nlink,
                            result.st_uid,
                            result.st_gid,
                            result.st_size,
                            result.st_atime,
                            result.st_mtime,
                            result.st_ctime,
                        )
                    )
            return result

        monkeypatch.setattr(os, "lstat", _zero_ino_lstat)
        assert os.path.samestat(os.lstat(configured), os.lstat(derived))
        assert test_cmd._chain_contains_entry(configured, derived) is True


class TestJunitFromPayloadRenderer:
    def test_empty_head_nodeids_render_with_fallback_classname(self, tmp_path: Path) -> None:
        """Cross-drive nodeids ("::test") render instead of raising (W4 pin).

        On Windows CI the none path collects %TEMP% targets from a
        checkout on another drive, so pytest emits empty-head nodeids;
        Path("").with_suffix("") raises ValueError, which killed the
        JUnit secondary (report.xml missing) while results.json stayed
        valid. Such cases render under the fallback classname.
        """
        from pkcs11_check.core._report_writers import _junit_case_identity

        assert _junit_case_identity("::test_bad") == ("pkcs11-check", "test_bad")
        assert _junit_case_identity("") == ("pkcs11-check", "")
        out = tmp_path / "report.xml"
        payload = {
            "summary": {"passed": 1, "failed": 1, "total": 2},
            "units": [
                {
                    "target": "",
                    "status": "failed",
                    "returncode": 1,
                    "duration_s": 0.0,
                    "counts": {"passed": 1, "failed": 1},
                    "tests": [
                        {"nodeid": "::test_ok", "outcome": "passed"},
                        {"nodeid": "::test_bad", "outcome": "failed", "longrepr": "boom"},
                    ],
                }
            ],
        }
        _renderer()(out, payload)
        suite = ET.parse(str(out)).getroot()
        assert int(suite.get("tests", "-1")) == 2
        assert int(suite.get("failures", "-1")) == 1
        by_name = {case.get("name"): case for case in suite.findall("testcase")}
        assert by_name["test_bad"].get("classname") == "pkcs11-check"
        assert by_name["test_bad"].find("failure") is not None

    def test_empty_head_records_group_with_their_counts(self, tmp_path: Path) -> None:
        """Empty-head rows must not split counts from records (R3 pin).

        On Windows CI the none path collects %TEMP% targets from a checkout
        on another drive, so every report-log row carries an empty-head
        nodeid (``::test``). The counts hook groups those under
        ``<collection>`` but the test-record grouping used the raw empty
        file part, spawning a phantom ``""`` unit whose record rendered
        WITHOUT counts while ``<collection>`` gained bleeding synthetics:
        JUnit 4 cases against a JSON total of 3. Both groupings now share
        the ``or "<collection>"`` rule, so the sidecar agrees with the
        summary on every platform.
        """
        from pkcs11_check.core.file_runner import postprocess_jsonl_to_unified

        def _row(nodeid: str, when: str, outcome: str, **extra: Any) -> str:
            return json.dumps(
                {
                    "$report_type": "TestReport",
                    "nodeid": nodeid,
                    "when": when,
                    "outcome": outcome,
                    "duration": 0.01,
                    **extra,
                }
            )

        lines = [json.dumps({"$report_type": "SessionStart"})]
        for nodeid, outcome, extra in [
            ("::test_ok", "passed", {}),
            ("::test_bad", "failed", {"longrepr": "AssertionError: boom"}),
            ("::test_skip", "skipped", {"longrepr": "Skipped: not today"}),
        ]:
            lines.append(_row(nodeid, "setup", "passed"))
            lines.append(_row(nodeid, "call", outcome, **extra))
            lines.append(_row(nodeid, "teardown", "passed"))
        lines.append(json.dumps({"$report_type": "SessionFinish", "exitstatus": 1}))
        jsonl = tmp_path / "input.jsonl"
        jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")
        results_path = tmp_path / "results.json"
        junit_path = tmp_path / "report.xml"

        payload = postprocess_jsonl_to_unified(jsonl, results_path)
        _renderer()(junit_path, payload)

        assert payload["summary"]["total"] == 3
        assert [unit["target"] for unit in payload["units"]] == ["<collection>"]
        suite = ET.parse(str(junit_path)).getroot()
        assert int(suite.get("tests", "-1")) == payload["summary"]["total"]
        assert int(suite.get("failures", "-1")) == payload["summary"]["failed"]
        assert int(suite.get("skipped", "-1")) == payload["summary"]["skipped"]
        assert len(suite.findall("testcase")) == payload["summary"]["total"]

    def test_counts_match_json_summary(self, tmp_path: Path) -> None:
        """Every JSON outcome lands in exactly one JUnit bucket."""
        out = tmp_path / "report.xml"
        payload = {
            "summary": {
                "passed": 1,
                "failed": 1,
                "skipped": 1,
                "xfailed": 1,
                "xpassed": 1,
                "error": 1,
                "crashed": 0,
                "timeout": 0,
                "crash_limited": 0,
                "total": 6,
            },
            "units": [
                {
                    "target": "tests/test_all.py",
                    "status": "failed",
                    "returncode": 1,
                    "duration_s": 1.5,
                    "counts": {
                        "passed": 1,
                        "failed": 1,
                        "skipped": 1,
                        "xfailed": 1,
                        "xpassed": 1,
                        "error": 1,
                    },
                    "tests": [
                        {"nodeid": "tests/test_all.py::test_pass", "outcome": "passed"},
                        {
                            "nodeid": "tests/test_all.py::test_fail",
                            "outcome": "failed",
                            "longrepr": "assert False",
                        },
                        {
                            "nodeid": "tests/test_all.py::test_skip",
                            "outcome": "skipped",
                            "longrepr": "Skipped: reason",
                        },
                        {
                            "nodeid": "tests/test_all.py::test_xfail",
                            "outcome": "xfailed",
                            "wasxfail": "known bug",
                        },
                        {
                            "nodeid": "tests/test_all.py::test_xpass",
                            "outcome": "xpassed",
                        },
                        {
                            "nodeid": "tests/test_all.py::test_setup",
                            "outcome": "error",
                            "longrepr": "fixture exploded",
                        },
                    ],
                }
            ],
        }
        _renderer()(out, payload)
        suite = ET.parse(str(out)).getroot()
        assert int(suite.get("tests", "-1")) == 6
        assert int(suite.get("failures", "-1")) == 1
        assert int(suite.get("errors", "-1")) == 1
        assert int(suite.get("skipped", "-1")) == 2
        assert suite.get("time") == "1.500000"
        by_name = {case.get("name"): case for case in suite.findall("testcase")}
        assert by_name["test_fail"].get("classname") == "tests.test_all"
        assert by_name["test_fail"].find("failure") is not None
        assert by_name["test_setup"].find("error") is not None
        assert by_name["test_skip"].find("skipped") is not None
        assert by_name["test_xfail"].find("skipped") is not None
        assert by_name["test_pass"].find("failure") is None
        assert by_name["test_pass"].find("error") is None
        assert by_name["test_xpass"].find("failure") is None
        assert by_name["test_xpass"].find("skipped") is None

    def test_crash_and_timeout_outcomes_are_errors(self, tmp_path: Path) -> None:
        """crashed/timeout/crash_limited records render as JUnit errors."""
        out = tmp_path / "report.xml"
        payload = {
            "summary": {
                "passed": 0,
                "failed": 0,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
                "crashed": 1,
                "timeout": 1,
                "crash_limited": 1,
                "total": 3,
            },
            "units": [
                {
                    "target": "tests/test_unstable.py",
                    "status": "crashed",
                    "returncode": -11,
                    "duration_s": 0.5,
                    "counts": {"crashed": 1, "timeout": 1, "crash_limited": 1},
                    "tests": [
                        {
                            "nodeid": "tests/test_unstable.py::test_die",
                            "outcome": "crashed",
                            "longrepr": "SIGSEGV",
                        },
                        {
                            "nodeid": "tests/test_unstable.py::test_hang",
                            "outcome": "timeout",
                        },
                        {
                            "nodeid": "tests/test_unstable.py::test_abandoned",
                            "outcome": "crash_limited",
                        },
                    ],
                }
            ],
        }
        _renderer()(out, payload)
        suite = ET.parse(str(out)).getroot()
        assert int(suite.get("tests", "-1")) == 3
        assert int(suite.get("failures", "-1")) == 0
        assert int(suite.get("errors", "-1")) == 3
        assert int(suite.get("skipped", "-1")) == 0

    def test_control_chars_are_escaped(self, tmp_path: Path) -> None:
        """\\x00/\\x1b in diagnostics or names must not break XML well-formedness."""
        out = tmp_path / "report.xml"
        nodeid = "tests/test_ansi.py::test_\x1b[31mred\x1b[0m"
        payload = {
            "summary": {
                "passed": 0,
                "failed": 1,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
                "crashed": 0,
                "timeout": 0,
                "crash_limited": 0,
                "total": 1,
            },
            "units": [
                {
                    "target": "tests/test_ansi.py",
                    "status": "failed",
                    "returncode": 1,
                    "duration_s": 0.0,
                    "counts": {"failed": 1},
                    "tests": [
                        {
                            "nodeid": nodeid,
                            "outcome": "failed",
                            "longrepr": "E assert \x1b[31mred\x1b[0m \x00 nul",
                        }
                    ],
                }
            ],
        }
        _renderer()(out, payload)
        suite = ET.parse(str(out)).getroot()
        (case,) = suite.findall("testcase")
        assert "\x1b" not in str(case.get("name"))
        failure = case.find("failure")
        assert failure is not None
        assert "\x00" not in (failure.text or "")
        assert "\x1b" not in (failure.text or "")
        assert "red" in (failure.text or "")

    def test_sanitization_keeps_distinct_identities_distinct(self, tmp_path: Path) -> None:
        """Invalid chars are escaped, not stripped: test[AB] and test[A\\x1bB]
        must render as distinct cases so the failure cannot dedup away (DX6)."""
        out = tmp_path / "report.xml"
        payload = {
            "summary": {
                "passed": 1,
                "failed": 1,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
                "crashed": 0,
                "timeout": 0,
                "crash_limited": 0,
                "total": 2,
            },
            "units": [
                {
                    "target": "tests/test_probe.py",
                    "status": "failed",
                    "returncode": 1,
                    "duration_s": 0.0,
                    "counts": {"passed": 1, "failed": 1},
                    "tests": [
                        {"nodeid": "tests/test_probe.py::test_variant[AB]", "outcome": "passed"},
                        {
                            "nodeid": "tests/test_probe.py::test_variant[A\x1bB]",
                            "outcome": "failed",
                            "longrepr": "E boom",
                        },
                    ],
                }
            ],
        }
        _renderer()(out, payload)
        suite = ET.parse(str(out)).getroot()
        cases = suite.findall("testcase")
        assert len(cases) == 2
        names = [str(case.get("name")) for case in cases]
        assert len(set(names)) == 2
        failures = [case for case in cases if case.find("failure") is not None]
        assert len(failures) == 1
        assert failures[0].get("name") != "test_variant[AB]"
        # No dedup suffix without a collision: normal runs keep clean names (EX5).
        assert all("#" not in name for name in names)

    def test_literal_escape_collision_gets_hash_suffix(self, tmp_path: Path) -> None:
        """A literal backslash-x1b and a real ESC sanitize identically; the
        renderer must still emit two identities so a first-wins consumer
        cannot discard the failure (EX5)."""
        out = tmp_path / "report.xml"
        payload = {
            "summary": {
                "passed": 1,
                "failed": 1,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
                "crashed": 0,
                "timeout": 0,
                "crash_limited": 0,
                "total": 2,
            },
            "units": [
                {
                    "target": "tests/test_probe.py",
                    "status": "failed",
                    "returncode": 1,
                    "duration_s": 0.0,
                    "counts": {"passed": 1, "failed": 1},
                    "tests": [
                        {
                            "nodeid": "tests/test_probe.py::test_variant[A\\x1bB]",
                            "outcome": "passed",
                        },
                        {
                            "nodeid": "tests/test_probe.py::test_variant[A\x1bB]",
                            "outcome": "failed",
                            "longrepr": "E boom",
                        },
                    ],
                }
            ],
        }
        _renderer()(out, payload)
        suite = ET.parse(str(out)).getroot()
        cases = suite.findall("testcase")
        assert len(cases) == 2
        identities = [(str(case.get("classname")), str(case.get("name"))) for case in cases]
        assert len(set(identities)) == 2
        # First occurrence keeps the clean name; the collision carries the suffix.
        assert identities[0][1] == "test_variant[A\\x1bB]"
        assert "#" in identities[1][1]
        failures = [case for case in cases if case.find("failure") is not None]
        assert len(failures) == 1
        assert failures[0] is cases[1]

    def test_identical_records_render_distinct_and_deterministic(self, tmp_path: Path) -> None:
        """Fully identical records still render distinct identities (the
        re-check loop terminates), and the suffixes are deterministic (EX5)."""
        records = [
            {"nodeid": "tests/test_dup.py::test_same", "outcome": "passed"} for _ in range(5)
        ]
        payload = {
            "summary": {
                "passed": 5,
                "failed": 0,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
                "crashed": 0,
                "timeout": 0,
                "crash_limited": 0,
                "total": 5,
            },
            "units": [
                {
                    "target": "tests/test_dup.py",
                    "status": "passed",
                    "returncode": 0,
                    "duration_s": 0.0,
                    "counts": {"passed": 5},
                    "tests": records,
                }
            ],
        }
        first = tmp_path / "first.xml"
        second = tmp_path / "second.xml"
        _renderer()(first, payload)
        _renderer()(second, payload)
        assert first.read_bytes() == second.read_bytes()
        suite = ET.parse(str(first)).getroot()
        cases = suite.findall("testcase")
        assert len(cases) == 5
        identities = [(case.get("classname"), case.get("name")) for case in cases]
        assert len(set(identities)) == 5

    def test_synthetic_cases_have_unique_identities(self, tmp_path: Path) -> None:
        """Count-only deficits render distinct cases CI cannot dedup."""
        out = tmp_path / "report.xml"
        payload = {
            "summary": {
                "passed": 0,
                "failed": 0,
                "skipped": 3,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
                "crashed": 0,
                "timeout": 0,
                "crash_limited": 0,
                "total": 3,
            },
            "units": [
                {
                    "target": "tests/test_gone.py",
                    "status": "skipped",
                    "returncode": 0,
                    "duration_s": 0.0,
                    "counts": {"skipped": 3},
                    "tests": [],
                }
            ],
        }
        _renderer()(out, payload)
        suite = ET.parse(str(out)).getroot()
        cases = suite.findall("testcase")
        assert len(cases) == 3
        assert len({(case.get("classname"), case.get("name")) for case in cases}) == 3

    def test_count_only_unit_gets_synthetic_case(self, tmp_path: Path) -> None:
        """A crashed unit with no test records still counts (JSON bumps counts)."""
        out = tmp_path / "report.xml"
        payload = {
            "summary": {
                "passed": 0,
                "failed": 0,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
                "crashed": 1,
                "timeout": 0,
                "crash_limited": 0,
                "total": 1,
            },
            "units": [
                {
                    "target": "tests/test_gone.py",
                    "status": "crashed",
                    "returncode": -11,
                    "duration_s": 0.0,
                    "counts": {"crashed": 1},
                    "tests": [],
                }
            ],
        }
        _renderer()(out, payload)
        suite = ET.parse(str(out)).getroot()
        assert int(suite.get("tests", "-1")) == 1
        assert int(suite.get("errors", "-1")) == 1
        (case,) = suite.findall("testcase")
        assert case.find("error") is not None
        assert "crashed" in str(case.get("name"))

    def test_recovery_unit_gets_synthetic_case(self, tmp_path: Path) -> None:
        """Daemon-recovery pseudo-units (counts only) render as error cases."""
        out = tmp_path / "report.xml"
        payload = {
            "summary": {
                "passed": 1,
                "failed": 0,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
                "crashed": 1,
                "timeout": 0,
                "crash_limited": 0,
                "total": 2,
            },
            "units": [
                {
                    "target": "tests/test_ok.py",
                    "status": "passed",
                    "returncode": 0,
                    "duration_s": 0.1,
                    "counts": {"passed": 1},
                    "tests": [{"nodeid": "tests/test_ok.py::test_ok", "outcome": "passed"}],
                },
                {
                    "target": "tests/test_ok.py::daemon-recovery-1",
                    "status": "crashed",
                    "returncode": 1,
                    "duration_s": 0.0,
                    "counts": {"crashed": 1},
                    "recovery_event": {"event_id": 1},
                },
            ],
        }
        _renderer()(out, payload)
        suite = ET.parse(str(out)).getroot()
        assert int(suite.get("tests", "-1")) == 2
        assert int(suite.get("errors", "-1")) == 1

    def test_xml_special_chars_round_trip(self, tmp_path: Path) -> None:
        """Names, paths, and failure text with <>&'\" stay valid XML."""
        out = tmp_path / "report.xml"
        nodeid = "tests/te<st>&'\"x.py::test_a<b>&'\"c"
        payload = {
            "summary": {
                "passed": 0,
                "failed": 1,
                "skipped": 0,
                "xfailed": 0,
                "xpassed": 0,
                "error": 0,
                "crashed": 0,
                "timeout": 0,
                "crash_limited": 0,
                "total": 1,
            },
            "units": [
                {
                    "target": "tests/te<st>&'\"x.py",
                    "status": "failed",
                    "returncode": 1,
                    "duration_s": 0.0,
                    "counts": {"failed": 1},
                    "tests": [
                        {
                            "nodeid": nodeid,
                            "outcome": "failed",
                            "longrepr": "x < y && 'quoted' \"done\"",
                        }
                    ],
                }
            ],
        }
        _renderer()(out, payload)
        raw = out.read_text(encoding="utf-8")
        assert "<st>" not in raw
        suite = ET.fromstring(raw)
        (case,) = suite.findall("testcase")
        assert case.get("classname") == "tests.te<st>&'\"x"
        assert case.get("name") == "test_a<b>&'\"c"
        failure = case.find("failure")
        assert failure is not None
        assert failure.text == "x < y && 'quoted' \"done\""


class TestJunitSidecarPlumbing:
    def test_final_reports_write_sidecar(self, tmp_path: Path) -> None:
        """Isolated finalize renders the JUnit sidecar from the JSON payload."""
        results_path = tmp_path / "results.json"
        junit_path = tmp_path / "report.xml"
        state = FileRunState(
            units=["tests/test_demo.py"],
            fingerprint="",
            results=[
                FileRunResult(
                    target="tests/test_demo.py",
                    status="failed",
                    returncode=1,
                    duration_s=0.25,
                    completion_verified=True,
                )
            ],
        )
        # Supplemental details merge special entries only (failed/crashed/
        # timeout/...); ordinary passes arrive via record sources instead.
        details = {
            "tests/test_demo.py": {
                "counts": {"failed": 1, "crashed": 1},
                "tests": [
                    {
                        "nodeid": "tests/test_demo.py::test_bad",
                        "outcome": "failed",
                        "longrepr": "assert False",
                    },
                    {
                        "nodeid": "tests/test_demo.py::test_die",
                        "outcome": "crashed",
                        "longrepr": "SIGSEGV",
                    },
                ],
            }
        }
        _write_final_reports(
            per_unit_details=details,
            report_config=IsolatedReportConfig(
                "json",
                results_path,
                jsonl_path=None,
                junit_path=junit_path,
            ),
            state=state,
            state_file=tmp_path / "state.json",
            collected_items=None,
            resume=False,
            executed_units=set(),
            provenance=None,
            parent_provenance_record={},
            console=Console(file=StringIO(), force_terminal=False),
        )
        payload = json.loads(results_path.read_text(encoding="utf-8"))
        assert payload["summary"]["total"] == 2
        suite = ET.parse(str(junit_path)).getroot()
        assert int(suite.get("tests", "-1")) == payload["summary"]["total"]
        assert int(suite.get("failures", "-1")) == payload["summary"]["failed"]
        assert int(suite.get("errors", "-1")) == payload["summary"]["crashed"]

    def test_early_failure_results_write_sidecar(self, tmp_path: Path) -> None:
        """Dead-on-arrival JSON runs carry the sidecar too (same evidence)."""
        out = tmp_path / "results.json"
        junit_path = tmp_path / "report.xml"
        test_cmd._write_early_failure_results(
            output="json",
            output_file=str(out),
            module=tmp_path / "m.so",
            status="crashed",
            legacy_returncode=1,
            observation=None,
            case_selection=None,
            preflight_evidence_path=None,
            state_file=tmp_path / "state.json",
            prior_state=None,
            provenance=None,
            retain=(True, b""),
            refused_tail=None,
            resume=False,
            console=test_cmd.console,
            junit_file=str(junit_path),
        )
        payload = json.loads(out.read_text(encoding="utf-8"))
        suite = ET.parse(str(junit_path)).getroot()
        assert int(suite.get("tests", "-1")) == payload["summary"]["total"]
        assert int(suite.get("errors", "-1")) == 1

    def test_refused_results_mirror_sidecar(self, tmp_path: Path) -> None:
        """A refused run mirrors the sidecar beside the summary (never over it)."""
        out = tmp_path / "results.json"
        junit_path = tmp_path / "report.xml"
        test_cmd._write_early_failure_results(
            output="json",
            output_file=str(out),
            module=tmp_path / "m.so",
            status="crashed",
            legacy_returncode=1,
            observation=None,
            case_selection=None,
            preflight_evidence_path=None,
            state_file=tmp_path / "state.json",
            prior_state=None,
            provenance=None,
            retain=(True, b""),
            refused_tail=b"quarantined",
            resume=True,
            console=test_cmd.console,
            junit_file=str(junit_path),
        )
        assert (tmp_path / "results.refused.json").is_file()
        assert (tmp_path / "report.refused.xml").is_file()
        assert not junit_path.exists()
        suite = ET.parse(str(tmp_path / "report.refused.xml")).getroot()
        assert int(suite.get("tests", "-1")) == 1

    def test_guard_paths_cover_sidecar(self, tmp_path: Path) -> None:
        """Two runs sharing the JUnit path must not overlap (artifact guard)."""
        junit_path = tmp_path / "report.xml"
        paths = _run_artifact_guard_paths(
            tmp_path / "state.json",
            IsolatedReportConfig(
                "json",
                tmp_path / "results.json",
                jsonl_path=tmp_path / "report.jsonl",
                junit_path=junit_path,
            ),
        )
        assert junit_path in paths


# --- 0.3.8 Task 1: sidecar hash-input hardening (A#5) + byte-identity ---


def test_sidecar_surrogate_in_duplicate_longrepr_renders_with_suffix(
    tmp_path: Path,
) -> None:
    """A#5: a lone surrogate in the 2nd record's longrepr must not raise.

    The first of two identical clean node IDs returns before hashing; the
    second hashes a disambiguator spanning nodeid- AND longrepr-derived
    material (a literal record ``detail`` field never enters it). Strict
    UTF-8 encoding of that input raises UnicodeEncodeError from the hash
    site on base; post-fix the record renders with a deterministic suffix
    while the first occurrence keeps the clean name.
    """
    render = _renderer()
    payload: dict[str, Any] = {
        "units": [
            {
                "target": "a.py",
                "counts": {"failed": 2},
                "tests": [
                    {
                        "nodeid": "a.py::test_x",
                        "outcome": "failed",
                        "longrepr": "boom",
                    },
                    {
                        "nodeid": "a.py::test_x",
                        "outcome": "failed",
                        "longrepr": "bo\ud800m",
                    },
                ],
            }
        ]
    }
    out = tmp_path / "sidecar.xml"
    render(out, payload)
    root = ET.parse(out).getroot()
    cases = root.findall("testcase")
    assert [case.get("name") for case in cases][0] == "test_x"
    second = cases[1].get("name") or ""
    assert second != "test_x" and "#" in second
    out2 = tmp_path / "sidecar2.xml"
    render(out2, payload)
    assert out.read_bytes() == out2.read_bytes()


_SIDECAR_CLEAN_DUPLICATE_GOLDEN = (
    "<?xml version='1.0' encoding='utf-8'?>\n"
    '<testsuite name="pkcs11-check" tests="2" failures="2" errors="0" '
    'skipped="0" time="0.000000">\n'
    '  <testcase classname="d" name="test_y" time="0.000000">\n'
    '    <failure message="boom1" type="failed">boom1</failure>\n'
    "  </testcase>\n"
    '  <testcase classname="d" name="test_y#35938b4e" time="0.000000">\n'
    '    <failure message="boom2" type="failed">boom2</failure>\n'
    "  </testcase>\n"
    "</testsuite>"
)


def test_sidecar_clean_duplicate_identities_keep_hash_suffixes(
    tmp_path: Path,
) -> None:
    """Clean input stays byte-identical: NUL-separator hash inputs unchanged."""
    render = _renderer()
    payload: dict[str, Any] = {
        "units": [
            {
                "target": "d.py",
                "counts": {"failed": 2},
                "tests": [
                    {
                        "nodeid": "d.py::test_y",
                        "outcome": "failed",
                        "longrepr": "boom1",
                    },
                    {
                        "nodeid": "d.py::test_y",
                        "outcome": "failed",
                        "longrepr": "boom2",
                    },
                ],
            }
        ]
    }
    out = tmp_path / "sidecar.xml"
    render(out, payload)
    assert out.read_text(encoding="utf-8") == _SIDECAR_CLEAN_DUPLICATE_GOLDEN


def test_sidecar_five_identical_clean_records_render_distinctly(
    tmp_path: Path,
) -> None:
    """First occurrence keeps the clean name; later ones suffix distinctly."""
    render = _renderer()
    payload: dict[str, Any] = {
        "units": [
            {
                "target": "e.py",
                "counts": {"failed": 5},
                "tests": [
                    {
                        "nodeid": "e.py::test_z",
                        "outcome": "failed",
                        "longrepr": f"boom{i}",
                    }
                    for i in range(5)
                ],
            }
        ]
    }
    out = tmp_path / "sidecar.xml"
    render(out, payload)
    names = [case.get("name") for case in ET.parse(out).getroot().findall("testcase")]
    assert names[0] == "test_z"
    assert len(set(names)) == 5


def _sidecar_payload_for(unit: dict[str, Any], summary: dict[str, int]) -> dict[str, Any]:
    return {
        "summary": summary,
        "units": [unit],
    }


def test_sidecar_unknown_count_matches_json_error_total(tmp_path: Path) -> None:
    """Sidecar: the refusal row renders one <error>, errors=JSON total."""
    from pkcs11_check.core._report_records import unprovable_count_detail

    detail = unprovable_count_detail(
        "test_example.py",
        "unprovable-AES_CCM not supported by module: collection count unprovable",
    )
    payload = _sidecar_payload_for(
        {
            "target": "test_example.py",
            "status": "failed",
            "counts": dict(detail["counts"]),
            "tests": detail["tests"],
            "file_skip": True,
            "incomplete": True,
            "harness_error": True,
        },
        {"total": 1, "error": 1},
    )
    out = tmp_path / "sidecar.xml"
    _renderer()(out, payload)
    root = ET.parse(out).getroot()
    assert root.attrib["errors"] == "1"
    assert root.attrib["tests"] == "1"
    (case,) = list(root.findall("testcase"))
    assert case.find("error") is not None


def test_sidecar_proved_zero_is_empty_suite(tmp_path: Path) -> None:
    """Sidecar: proved-zero renders zero cases, totals match JSON zeros."""
    payload = _sidecar_payload_for(
        {
            "target": "test_example.py",
            "status": "passed",
            "skip_reasons": {"AES_CCM not supported by module": 0},
            "file_skip": True,
        },
        {"total": 0, "skipped": 0},
    )
    out = tmp_path / "sidecar.xml"
    _renderer()(out, payload)
    root = ET.parse(out).getroot()
    assert root.attrib["tests"] == "0"
    assert root.findall("testcase") == []


def test_sidecar_d1_evidence_renders_green_suite(tmp_path: Path) -> None:
    """Sidecar: a D1-only payload renders green (documented XML exception).

    JUnit carries test outcomes; run incompleteness rides the exit status
    plus JSON. The D1 unit (no tests, no counts) contributes no cases and
    the suite totals match the JSON totals exactly.
    """
    payload = {
        "summary": {"total": 1, "passed": 1, "incomplete": True},
        "units": [
            {
                "target": "x.py",
                "status": "passed",
                "returncode": 0,
                "duration_s": 0.1,
                "counts": {"passed": 1},
                "tests": [{"nodeid": "x.py::test_ok", "outcome": "passed"}],
            },
            {
                "target": "<collection>",
                "status": "passed",
                "returncode": 0,
                "duration_s": 0.0,
                "executions": [
                    {
                        "target": "probe",
                        "role": "probe",
                        "attempt": 0,
                        "termination": {"kind": "signal", "raw_code": -11},
                        "parent_nodeid": "::test_y",
                        "occurrence_id": "unknown",
                    }
                ],
                "incomplete": True,
            },
        ],
    }
    out = tmp_path / "sidecar.xml"
    _renderer()(out, payload)
    root = ET.parse(out).getroot()
    assert root.attrib["tests"] == "1"
    assert root.attrib["failures"] == "0"
    assert root.attrib["errors"] == "0"
    assert len(root.findall("testcase")) == 1


def test_primary_junit_ignores_d1_evidence_rows(tmp_path: Path) -> None:
    """Primary JUnit renders test outcomes; D1 rows add no cases (exception)."""
    from pkcs11_check.core._report_writers import write_isolated_junit_report

    state = FileRunState(
        units=["x.py"],
        fingerprint="",
        results=[FileRunResult("x.py", "passed", 0, 0.1)],
    )
    details = {
        "x.py": {
            "counts": {"passed": 1},
            "tests": [{"nodeid": "x.py::test_ok", "outcome": "passed"}],
            "executions": [
                {
                    "target": "probe",
                    "role": "probe",
                    "attempt": 0,
                    "termination": {"kind": "signal", "raw_code": -11},
                    "parent_nodeid": "::test_x",
                }
            ],
        }
    }
    out = tmp_path / "junit.xml"
    write_isolated_junit_report(out, state, per_unit_details=details)
    root = ET.parse(out).getroot()
    assert root.attrib["failures"] == "0"
    assert root.attrib["errors"] == "0"
    assert "::test_x" not in ET.tostring(root, encoding="unicode")


@pytest.mark.parametrize("counts", [{"error": 1}, {"error": 1, "xfailed": 1}], ids=["one", "two"])
def test_sidecar_has_one_case_for_a_test_that_counts_once(
    tmp_path: Path, counts: dict[str, int]
) -> None:
    """An xfailed test with a failed teardown is one error. Two counted results stay two."""
    records = [
        {"nodeid": "d.py::test_y", "outcome": "xfailed", "wasxfail": "refused"},
        {"nodeid": "d.py::test_y", "outcome": "error", "when": "teardown", "longrepr": "left open"},
    ]
    unit = {"target": "d.py", "counts": counts, "tests": records}
    out = tmp_path / "sidecar.xml"
    _renderer()(out, _sidecar_payload_for(unit, {"total": len(counts), **counts}))
    suite = ET.parse(out).getroot()
    cases = suite.findall("testcase")
    assert int(suite.attrib["tests"]) == len(cases) == len(counts)
    assert suite.attrib["errors"] == "1"
    assert suite.attrib["skipped"] == str(counts.get("xfailed", 0))
    if len(counts) == 1:
        (case,) = cases
        assert case.attrib["name"] == "test_y"
        assert case.findtext("error") == "left open"
        assert case.findtext("system-out") == "also xfailed: refused"


def test_a_skipped_test_has_its_name_and_reason(tmp_path: Path) -> None:
    unit = {
        "target": "d.py",
        "counts": {"passed": 1, "skipped": 3, "failed": 1},
        "tests": [{"nodeid": "d.py::test_bad", "outcome": "failed", "longrepr": "boom"}],
        "_logical_skip_reasons": {
            "d.py::TestKem::test_a[768]": "CKM_ML_KEM is not listed",
            "d.py::test_b": "no second token",
        },
    }
    counts = {"total": 5, "passed": 1, "skipped": 3, "failed": 1}
    out = tmp_path / "sidecar.xml"
    _renderer()(out, _sidecar_payload_for(unit, counts))
    suite = ET.parse(out).getroot()
    assert (suite.attrib["tests"], suite.attrib["skipped"]) == ("5", "3")
    found = {
        case.attrib["name"]: skip.attrib["message"]
        for case in suite.findall("testcase")
        if (skip := case.find("skipped")) is not None
    }
    # The run knows two of the three; the last one is only a number.
    assert found == {
        "TestKem::test_a[768]": "CKM_ML_KEM is not listed",
        "test_b": "no second token",
        "d.py::skipped#1": "skipped",
    }


def test_more_names_than_counted_skips_do_not_change_the_number(tmp_path: Path) -> None:
    unit = {
        "target": "d.py",
        "counts": {"skipped": 1},
        "tests": [{"nodeid": "d.py::test_a", "outcome": "skipped", "longrepr": "known"}],
        "_logical_skip_reasons": {"d.py::test_a": "known", "d.py::test_b": "again"},
    }
    out = tmp_path / "sidecar.xml"
    _renderer()(out, _sidecar_payload_for(unit, {"total": 1, "skipped": 1}))
    suite = ET.parse(out).getroot()
    assert [case.attrib["name"] for case in suite.findall("testcase")] == ["test_a"]
    assert suite.attrib["skipped"] == "1"
