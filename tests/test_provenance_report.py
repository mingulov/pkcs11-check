"""Tests for the ProvenanceReport JSONL record (framework issue #19b)."""

from __future__ import annotations

import json
from pathlib import Path

from pkcs11_check.core.file_runner import extract_provenance_from_jsonl
from pkcs11_check.provenance import build_provenance_record


def _write_jsonl(path: Path, records: list[dict]) -> None:  # type: ignore[type-arg]
    with path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")


def test_builder_prefers_env_override() -> None:
    record = build_provenance_record(
        env={"PKCS11_CHECK_FRAMEWORK_VERSION": "9.9.9-test"}, repo_root=None
    )
    assert record["framework"]["version"] == "9.9.9-test"
    assert record["framework"]["source"] == "env"


def test_builder_falls_back_to_package_version() -> None:
    record = build_provenance_record(env={}, repo_root=None)
    assert record["framework"]["version"]
    assert record["framework"]["source"] == "package"


def test_extract_first_provenance_record_wins(tmp_path: Path) -> None:
    jsonl = tmp_path / "report.jsonl"
    _write_jsonl(
        jsonl,
        [
            {"nodeid": "some_test::foo", "outcome": "passed"},
            {
                "$report_type": "ProvenanceReport",
                "framework": {"version": "1.2.3", "dirty": False, "source": "git-describe"},
            },
            {
                "$report_type": "ProvenanceReport",
                "framework": {"version": "9.9.9", "dirty": False, "source": "env"},
            },
        ],
    )
    result = extract_provenance_from_jsonl(jsonl)
    assert result is not None
    assert result["version"] == "1.2.3"


def test_extract_returns_none_when_absent(tmp_path: Path) -> None:
    jsonl = tmp_path / "report.jsonl"
    _write_jsonl(jsonl, [{"nodeid": "x", "outcome": "passed"}])
    assert extract_provenance_from_jsonl(jsonl) is None


def test_extract_survives_corrupt_byte_before_provenance(tmp_path: Path) -> None:
    jsonl = tmp_path / "report.jsonl"
    with jsonl.open("wb") as fh:
        fh.write(b'{"nodeid": "x", "outcome": "passed"}\n')
        fh.write(b'{"truncated": "\xff\xfe broken mid-line"\n')
        fh.write(
            json.dumps(
                {
                    "$report_type": "ProvenanceReport",
                    "framework": {"version": "9.9.9", "source": "env"},
                }
            ).encode("utf-8")
            + b"\n"
        )
    result = extract_provenance_from_jsonl(jsonl)
    assert result is not None
    assert result["version"] == "9.9.9"


def test_sessionfinish_emits_provenance_report(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import pytest

    import pkcs11_check.plugin as plugin
    from pkcs11_check.plugin import pytest_sessionfinish

    monkeypatch.setenv("PKCS11_CHECK_FRAMEWORK_VERSION", "9.9.9-test")
    monkeypatch.setattr(plugin, "_finalize_on_teardown", lambda config, raw: "ok")

    written: list[dict] = []  # type: ignore[type-arg]

    class _ReportLog:
        def _write_json_data(self, record):  # type: ignore[no-untyped-def]
            written.append(record)

    class _Raw:
        def available_function_names(self):  # type: ignore[no-untyped-def]
            return set()

    class _Config:
        stash = {
            plugin._CUMULATIVE_FUNCTIONS: set(),
            plugin._RAW_INSTANCE: _Raw(),
        }
        _report_log_plugin = _ReportLog()

        def getoption(self, name, default=None):  # type: ignore[no-untyped-def]
            if name == "p11_module":
                return "/tmp/fake-module.so"
            return default

    class _Session:
        config = _Config()
        exitstatus = pytest.ExitCode.OK

    pytest_sessionfinish(_Session(), int(pytest.ExitCode.OK))  # type: ignore[arg-type]

    provenance = [r for r in written if r.get("$report_type") == "ProvenanceReport"]
    assert len(provenance) == 1
    assert provenance[0]["framework"]["version"] == "9.9.9-test"
    assert provenance[0]["framework"]["source"] == "env"


def test_sessionfinish_skips_provenance_report_in_unit_child(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """A parent-managed child emits no ProvenanceReport; the parent owns one (F4)."""
    import pytest

    import pkcs11_check.plugin as plugin
    from pkcs11_check.plugin import pytest_sessionfinish

    monkeypatch.setenv("PKCS11_CHECK_FRAMEWORK_VERSION", "9.9.9-test")
    monkeypatch.setenv("PKCS11_CHECK_UNIT_CHILD", "1")
    monkeypatch.setattr(plugin, "_finalize_on_teardown", lambda config, raw: "ok")

    written: list[dict] = []  # type: ignore[type-arg]

    class _ReportLog:
        def _write_json_data(self, record):  # type: ignore[no-untyped-def]
            written.append(record)

    class _Raw:
        def available_function_names(self):  # type: ignore[no-untyped-def]
            return set()

    class _Config:
        stash = {
            plugin._CUMULATIVE_FUNCTIONS: set(),
            plugin._RAW_INSTANCE: _Raw(),
        }
        _report_log_plugin = _ReportLog()

        def getoption(self, name, default=None):  # type: ignore[no-untyped-def]
            if name == "p11_module":
                return "/tmp/fake-module.so"
            return default

    class _Session:
        config = _Config()
        exitstatus = pytest.ExitCode.OK

    pytest_sessionfinish(_Session(), int(pytest.ExitCode.OK))  # type: ignore[arg-type]

    assert [r for r in written if r.get("$report_type") == "ProvenanceReport"] == []


def test_parent_provenance_record_shells_git_once(
    monkeypatch,
    tmp_path: Path,  # type: ignore[no-untyped-def]
) -> None:
    """Parent version resolution asks git for it exactly once (F4)."""
    import pkcs11_check.core.file_runner as file_runner_mod
    import pkcs11_check.provenance as provenance_mod

    calls: list[list[str]] = []

    def _counting_git(args: list[str], cwd: Path) -> str | None:
        calls.append(args)
        return "v9.9.9-1-gdeadbee"

    real_framework_version = provenance_mod.framework_version

    def _counting_version(**kwargs):  # type: ignore[no-untyped-def]
        return real_framework_version(**kwargs, run_git=_counting_git)

    (tmp_path / ".git").mkdir()
    monkeypatch.delenv("PKCS11_CHECK_FRAMEWORK_VERSION", raising=False)
    monkeypatch.setattr(provenance_mod, "framework_version", _counting_version)
    monkeypatch.setattr(provenance_mod, "framework_repo_root", lambda: tmp_path)

    record = file_runner_mod._parent_provenance_record()

    assert [args[-1] for args in calls] == ["--always", "-uno"]  # the version, then the changes
    assert record["$report_type"] == "ProvenanceReport"
    assert record["framework"]["version"] == "v9.9.9-1-gdeadbee"
    assert record["framework"]["source"] == "git-describe"


def test_parent_provenance_record_prefers_env_without_git(
    monkeypatch,  # type: ignore[no-untyped-def]
) -> None:
    """A pinned parent env needs no git call at all (F4)."""
    import pkcs11_check.core.file_runner as file_runner_mod
    import pkcs11_check.provenance as provenance_mod

    def _failing_git(args: list[str], cwd: Path) -> str | None:
        raise AssertionError("git must not run when the version is pinned")

    real_framework_version = provenance_mod.framework_version

    def _guarded_version(**kwargs):  # type: ignore[no-untyped-def]
        return real_framework_version(**kwargs, run_git=_failing_git)

    monkeypatch.setenv("PKCS11_CHECK_FRAMEWORK_VERSION", "9.9.9-test")
    monkeypatch.setattr(provenance_mod, "framework_version", _guarded_version)

    record = file_runner_mod._parent_provenance_record()

    assert record["framework"]["version"] == "9.9.9-test"
    assert record["framework"]["source"] == "env"


def test_subprocess_plugin_env_preserves_version_pin() -> None:
    """The child env inherits the parent's version pin (F4)."""
    import pkcs11_check.core.file_runner as file_runner_mod

    env = file_runner_mod._subprocess_plugin_env(
        {"PKCS11_CHECK_FRAMEWORK_VERSION": "9.9.9-test"}, "a.py"
    )

    assert env["PKCS11_CHECK_FRAMEWORK_VERSION"] == "9.9.9-test"
    assert env["PKCS11_CHECK_UNIT_CHILD"] == "1"


def test_report_output_surfaces_jsonl_harness_provenance(tmp_path: Path) -> None:
    from pkcs11_check.report.__main__ import main

    report = tmp_path / "report.jsonl"
    _write_jsonl(
        report,
        [
            {
                "$report_type": "ProvenanceReport",
                "framework": {"version": "9.9.9-test", "source": "env"},
            },
            {
                "$report_type": "TestReport",
                "when": "call",
                "nodeid": "t/test_x.py::a",
                "outcome": "passed",
                "user_properties": [],
            },
        ],
    )
    results = tmp_path / "results.json"
    results.write_text(json.dumps({"summary": {}}), encoding="utf-8")
    out = tmp_path / "out"

    rc = main(
        [
            "--report-log",
            str(report),
            "--results-json",
            str(results),
            "--provider",
            "demo",
            "--out",
            str(out),
        ]
    )
    assert rc == 0
    assert "by pkcs11-check 9.9.9-test" in (out / "demo.md").read_text(encoding="utf-8")
