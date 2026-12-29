"""Saved evidence, the current probe and unavailable input are not equivalent."""

from __future__ import annotations

import errno
import hashlib
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import compliance_cmd
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PIPED


def _saved(path: Path, module: Path, slot: int = 0) -> None:
    data = module.read_bytes()
    target = "src/pkcs11_check/testcases/test_digest.py"
    payload = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "provenance": {
            "module": {
                "file": {
                    "basename": module.name,
                    "size_bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            }
        },
        "run": {"mode": "fresh", "isolation": "file", "selection": {"slot_index": slot}},
        "summary": {"total": 2, "failed": 1, "xfailed": 1, "incomplete": False},
        "units": [
            {
                "target": target,
                "status": "failed",
                "returncode": 1,
                "duration_s": 1.0,
                "counts": {"failed": 1, "xfailed": 1},
            }
        ],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.fixture
def module(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "offline.so"
    path.write_bytes(b"fixture-A")
    monkeypatch.setattr(
        compliance_cmd,
        "_run_isolated",
        lambda *a, **k: {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}},
    )
    return path


def _run(module: Path, results: Path | None, slot: int = 0) -> Any:
    args = ["compliance-report", "-m", str(module), "--slot", str(slot)]
    if results is not None:
        args.extend(["--results", str(results)])
    return PIPED.invoke(app, args)


def _visible(result: Any) -> tuple[int, dict[str, Any]]:
    # No exact schema required: a distinct JSON report or a clear rejection.
    if result.exit_code:
        assert result.exit_code in {2, 3} and result.output.strip()
        return result.exit_code, {}
    body = json.loads(result.stdout)
    body.pop("timestamp", None)
    return 0, body


def test_replaced_module_bytes_are_distinguishable(module: Path, tmp_path: Path) -> None:
    path = tmp_path / "results.json"
    _saved(path, module)
    current = _visible(_run(module, path))
    assert current[0] == 0
    module.write_bytes(b"fixture-B")
    changed = current != _visible(_run(module, path))
    assert changed


def test_different_probe_slot_is_distinguishable(module: Path, tmp_path: Path) -> None:
    path = tmp_path / "results.json"
    _saved(path, module)
    current = _visible(_run(module, path, 0))
    assert current[0] == 0
    changed = current != _visible(_run(module, path, 1))
    assert changed


def test_missing_explicit_results_differs_from_inventory_only(module: Path, tmp_path: Path) -> None:
    inventory = _visible(_run(module, None))
    assert inventory[0] == 0
    changed = inventory != _visible(_run(module, tmp_path / "missing.json"))
    assert changed


@pytest.mark.parametrize("data", ["{", "[]"], ids=["interrupted", "not-an-object"])
def test_unreadable_results_get_a_handled_diagnostic(
    module: Path, tmp_path: Path, data: str
) -> None:
    path = tmp_path / "broken.json"
    path.write_text(data, encoding="utf-8")
    result = _run(module, path)
    assert result.exit_code != 0
    handled = isinstance(result.exception, SystemExit) and bool(result.output.strip())
    assert handled


def test_legacy_pytest_input_keeps_both_findings(module: Path, tmp_path: Path) -> None:
    path = tmp_path / "legacy.json"
    tests = [
        {"nodeid": "test_digest.py::test_a", "outcome": "failed"},
        {
            "nodeid": "test_digest.py::test_b",
            "outcome": "skipped",
            "wasxfail": "expected deviation",
        },
    ]
    path.write_text(json.dumps({"tests": tests}), encoding="utf-8")
    code, body = _visible(_run(module, path))
    assert code == 0
    row = body["functions"]["C_Digest"]
    assert row["failed"] == row["xfailed"] == 1


def test_omitted_results_still_allows_inventory(module: Path) -> None:
    code, body = _visible(_run(module, None))
    assert code == 0
    assert body["mechanisms"]["SHA256"] == "SUPPORTED"
    assert body["aggregate"]["functions_called"] is None
    assert body["aggregate"]["functions_tested"] is None


def _versioned_run(*, slot: int, target: str, outcome: str) -> dict[str, Any]:
    return {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "run": {"mode": "fresh", "isolation": "file", "selection": {"slot_index": slot}},
        "summary": {outcome: 1, "total": 1, "incomplete": False},
        "units": [
            {
                "target": target,
                "status": outcome,
                "returncode": int(outcome == "failed"),
                "duration_s": 0.1,
                "counts": {outcome: 1},
            }
        ],
    }


_DIGEST_TARGET = "src/pkcs11_check/testcases/test_digest.py"
_SIGN_TARGET = "src/pkcs11_check/testcases/test_sign.py"


def _assert_validated_version(body: dict[str, Any]) -> None:
    # The whole report reflects the validated payload: digest failure,
    # saved totals, and the recorded slot -- nothing from the planted
    # replacement.
    assert body["functions"]["C_Digest"]["failed"] == 1
    assert body["functions"]["C_Digest"]["status"] == "FAIL"
    assert body["functions"]["C_Sign"]["tests"] == 0
    assert body["run_summary"]["failed"] == 1
    assert body["run_summary"]["total"] == 1
    assert "passed" not in body["run_summary"]
    assert body["sources"]["results"]["slot_index"] == 0


def test_replacement_between_validation_and_generation_is_not_used(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S25/S34 round 1 (F5): the CLI validates the explicit
    # --results payload, then the file is atomically replaced before
    # report generation. The report must reflect the validated version
    # only, never the replacement.
    path = tmp_path / "results.json"
    path.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    replacement = json.dumps(_versioned_run(slot=2, target=_SIGN_TARGET, outcome="passed"))

    def _probe_and_swap(*args: Any, **kwargs: Any) -> dict[str, Any]:
        path.write_text(replacement, encoding="utf-8")
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_swap)
    code, body = _visible(_run(module, path))
    assert code == 0
    _assert_validated_version(body)


def test_replacement_mid_report_does_not_mix_versions(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S25/S34 round 1 (F5): the exact mix shape -- the first reads
    # see version A (digest failure, slot 0) and later reads see version
    # B (signing pass, slot 2). Reading the selected summary once keeps
    # every section on the validated version.
    path = tmp_path / "results.json"
    path.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    text_b = json.dumps(_versioned_run(slot=2, target=_SIGN_TARGET, outcome="passed"))
    real_read_text = Path.read_text
    reads = 0

    def _flipping(self: Path, *args: Any, **kwargs: Any) -> str:
        nonlocal reads
        if self == path:
            reads += 1
            if reads > 2:
                return text_b
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _flipping)
    code, body = _visible(_run(module, path))
    assert code == 0
    _assert_validated_version(body)


def test_deletion_between_validation_and_generation_keeps_validated_version(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S77 round 2 (F5): the file is deleted after CLI validation
    # but before report generation. Every section must still use the
    # validated snapshot, not an erased inventory-only report.
    path = tmp_path / "results.json"
    path.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )

    def _probe_and_delete(*args: Any, **kwargs: Any) -> dict[str, Any]:
        path.unlink()
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_delete)
    code, body = _visible(_run(module, path))
    assert code == 0
    _assert_validated_version(body)


def test_coverage_json_named_summary_does_not_borrow_replacement(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex S77 round 2 (F5): the selected summary itself is named
    # coverage.json. A replacement planted before generation must not be
    # re-read as the sibling coverage sidecar (no count 77 borrowing),
    # and the selected path is read exactly once (validation only).
    path = tmp_path / "coverage.json"
    path.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    replacement = json.dumps(
        {
            "function_coverage": {
                "available": 1,
                "called": 1,
                "called_names": ["C_GetInfo"],
                "called_counts": {"C_GetInfo": 77},
                "uncalled_names": [],
            }
        }
    )
    real_read_text = Path.read_text
    reads = 0

    def _counting(self: Path, *args: Any, **kwargs: Any) -> str:
        nonlocal reads
        if self == path:
            reads += 1
        return real_read_text(self, *args, **kwargs)

    def _probe_and_swap(*args: Any, **kwargs: Any) -> dict[str, Any]:
        path.write_text(replacement, encoding="utf-8")
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(Path, "read_text", _counting)
    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_swap)
    code, body = _visible(_run(module, path))
    assert code == 0
    assert reads == 1
    _assert_validated_version(body)
    assert body["functions"]["C_GetInfo"]["tests"] == 0


def _link_or_skip(target: Path, link: Path) -> None:
    # A real filesystem symlink; environments without symlink support
    # skip with a reason instead of simulating the alias.
    try:
        link.symlink_to(target.name)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable: {exc}")
    assert link.is_symlink()
    assert link.resolve() == target.resolve()


def _passing_digest_trace() -> str:
    # Version B for a report.jsonl target: a passing C_Digest trace for a
    # node under the validated summary's own digest file, so membership
    # cannot refuse it -- only self-exclusion keeps it out.
    node = _DIGEST_TARGET + "::test_digests"
    rows = [
        {"$report_type": "SessionStart"},
        {
            "$report_type": "TestReport",
            "nodeid": node,
            "when": "call",
            "outcome": "passed",
            "user_properties": [["pkcs11_rv_trace", [{"fn": "C_Digest", "rv": 0}]]],
        },
    ]
    return "".join(json.dumps(row) + "\n" for row in rows)


def _coverage_replacement() -> str:
    return json.dumps(
        {
            "function_coverage": {
                "available": 1,
                "called": 1,
                "called_names": ["C_GetInfo"],
                "called_counts": {"C_GetInfo": 77},
                "uncalled_names": [],
            }
        }
    )


def _count_target_read_opens(monkeypatch: pytest.MonkeyPatch, target: Path) -> Any:
    # Count read-mode opens of one underlying file whatever the spelling:
    # read_text/read_bytes/open all funnel through Path.open, and the
    # comparison is on the resolved path so an alias counts too. Writes
    # (the planted replacement) are excluded.
    real_open = Path.open
    target_real = target.resolve()
    reads = 0

    def _counting(self: Path, *args: Any, **kwargs: Any) -> Any:
        nonlocal reads
        raw_mode = args[0] if args else kwargs.get("mode", "r")
        if "r" in str(raw_mode) or "+" in str(raw_mode):
            try:
                same = self.resolve() == target_real
            except OSError:
                same = False
            if same:
                reads += 1
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _counting)
    return lambda: reads


def test_symlink_to_report_jsonl_does_not_remix_replacement_cli(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R3 (F5): the selected summary is reached through a symlink
    # whose target is the reserved report.jsonl name. Literal-name
    # self-exclusion misses the alias and re-reads the replaced target
    # as a sidecar (digest PASS beside the saved failure). Identity
    # comparison must skip it: the target is read exactly once.
    target = tmp_path / "report.jsonl"
    target.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    link = tmp_path / "linked-summary.json"
    _link_or_skip(target, link)
    version_b = _passing_digest_trace()
    read_opens = _count_target_read_opens(monkeypatch, target)

    def _probe_and_swap(*args: Any, **kwargs: Any) -> dict[str, Any]:
        target.write_text(version_b, encoding="utf-8")
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_swap)
    code, body = _visible(_run(module, link))
    assert code == 0
    assert read_opens() == 1
    _assert_validated_version(body)


def test_symlink_to_coverage_json_does_not_borrow_replacement_cli(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R3 (F5): same alias shape against the coverage.json target:
    # without identity self-exclusion the replacement's 77 calls are
    # borrowed as this run's evidence.
    target = tmp_path / "coverage.json"
    target.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    link = tmp_path / "linked-summary.json"
    _link_or_skip(target, link)
    version_b = _coverage_replacement()
    read_opens = _count_target_read_opens(monkeypatch, target)

    def _probe_and_swap(*args: Any, **kwargs: Any) -> dict[str, Any]:
        target.write_text(version_b, encoding="utf-8")
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_swap)
    code, body = _visible(_run(module, link))
    assert code == 0
    assert read_opens() == 1
    _assert_validated_version(body)
    assert body["functions"]["C_GetInfo"]["tests"] == 0


def test_symlink_to_report_jsonl_does_not_remix_replacement_direct(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R3 (F5): direct generate_report() reads the selected summary
    # once, then the aliased target is replaced before sidecar loading.
    # The report must reflect the snapshot only, with one target read.
    import pkcs11_check.compliance_report as report_mod

    target = tmp_path / "report.jsonl"
    target.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    link = tmp_path / "linked-summary.json"
    _link_or_skip(target, link)
    version_b = _passing_digest_trace()
    read_opens = _count_target_read_opens(monkeypatch, target)
    real_resolve = report_mod._resolve_artifact_association

    def _swap_then_resolve(
        results_path: Path, payload: Any = None, *args: Any, **kwargs: Any
    ) -> Any:
        target.write_text(version_b, encoding="utf-8")
        if args or kwargs:
            return real_resolve(results_path, payload, *args, **kwargs)
        return real_resolve(results_path, payload)

    monkeypatch.setattr(report_mod, "_resolve_artifact_association", _swap_then_resolve)
    report = report_mod.generate_report(
        module_path=str(module),
        module_probe={"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}},
        test_results_path=link,
    )
    assert read_opens() == 1
    _assert_validated_version(report)


def test_symlink_to_coverage_json_does_not_borrow_replacement_direct(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R3 (F5): direct coverage.json alias -- the replacement's 77
    # calls must not be borrowed after the snapshot read.
    import pkcs11_check.compliance_report as report_mod

    target = tmp_path / "coverage.json"
    target.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    link = tmp_path / "linked-summary.json"
    _link_or_skip(target, link)
    version_b = _coverage_replacement()
    read_opens = _count_target_read_opens(monkeypatch, target)
    real_resolve = report_mod._resolve_artifact_association

    def _swap_then_resolve(
        results_path: Path, payload: Any = None, *args: Any, **kwargs: Any
    ) -> Any:
        target.write_text(version_b, encoding="utf-8")
        if args or kwargs:
            return real_resolve(results_path, payload, *args, **kwargs)
        return real_resolve(results_path, payload)

    monkeypatch.setattr(report_mod, "_resolve_artifact_association", _swap_then_resolve)
    report = report_mod.generate_report(
        module_path=str(module),
        module_probe={"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}},
        test_results_path=link,
    )
    assert read_opens() == 1
    _assert_validated_version(report)
    assert report["functions"]["C_GetInfo"]["tests"] == 0


def _retarget_or_skip(link: Path, target_name: str) -> None:
    # Re-point an existing symlink at another name in the same directory.
    link.unlink()
    try:
        link.symlink_to(target_name)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable: {exc}")


def _hardlink_or_skip(target: Path, link: Path) -> None:
    try:
        os.link(target, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"hardlinks unavailable: {exc}")


def _replace_atomically(path: Path, text: str) -> None:
    staging = path.with_name(path.name + ".staging")
    staging.write_text(text, encoding="utf-8")
    os.replace(staging, path)


def test_symlink_retarget_after_read_cli_does_not_remix_replacement(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R4 (F5): the selected summary is read through a symlink to
    # report.jsonl, then the symlink is retargeted elsewhere and the
    # report.jsonl name is replaced with a passing digest trace. Live
    # path/inode comparison no longer sees the candidate as the
    # selected file and re-reads the replacement as a sidecar; the
    # read-time identity snapshot must keep the exclusion.
    target = tmp_path / "report.jsonl"
    target.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text(
        json.dumps(_versioned_run(slot=2, target=_SIGN_TARGET, outcome="passed")),
        encoding="utf-8",
    )
    link = tmp_path / "linked-summary.json"
    _link_or_skip(target, link)
    version_b = _passing_digest_trace()
    read_opens = _count_target_read_opens(monkeypatch, target)

    def _probe_and_retarget(*args: Any, **kwargs: Any) -> dict[str, Any]:
        _retarget_or_skip(link, elsewhere.name)
        target.write_text(version_b, encoding="utf-8")
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_retarget)
    code, body = _visible(_run(module, link))
    assert code == 0
    assert read_opens() == 1
    _assert_validated_version(body)


def test_symlink_retarget_after_read_direct_does_not_remix_replacement(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R4 (F5): direct generate_report() reads the selected
    # summary through the symlink, then the symlink is retargeted and
    # the target replaced before sidecar loading.
    import pkcs11_check.compliance_report as report_mod

    target = tmp_path / "report.jsonl"
    target.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text(
        json.dumps(_versioned_run(slot=2, target=_SIGN_TARGET, outcome="passed")),
        encoding="utf-8",
    )
    link = tmp_path / "linked-summary.json"
    _link_or_skip(target, link)
    version_b = _passing_digest_trace()
    read_opens = _count_target_read_opens(monkeypatch, target)
    real_resolve = report_mod._resolve_artifact_association

    def _swap_then_resolve(
        results_path: Path, payload: Any = None, *args: Any, **kwargs: Any
    ) -> Any:
        _retarget_or_skip(link, elsewhere.name)
        target.write_text(version_b, encoding="utf-8")
        if args or kwargs:
            return real_resolve(results_path, payload, *args, **kwargs)
        return real_resolve(results_path, payload)

    monkeypatch.setattr(report_mod, "_resolve_artifact_association", _swap_then_resolve)
    report = report_mod.generate_report(
        module_path=str(module),
        module_probe={"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}},
        test_results_path=link,
    )
    assert read_opens() == 1
    _assert_validated_version(report)


def test_hardlinked_sidecar_replaced_after_read_cli_does_not_remix(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R4 (F5): results.json and report.jsonl start as hardlinks
    # to one file holding the summary. After the read, report.jsonl is
    # atomically replaced (new inode) with a passing digest trace.
    # Live inode comparison misses the alias; the read-time snapshot
    # must keep report.jsonl excluded as the selected file itself.
    summary = tmp_path / "results.json"
    summary.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    sidecar = tmp_path / "report.jsonl"
    _hardlink_or_skip(summary, sidecar)
    version_b = _passing_digest_trace()
    sidecar_opens = _count_target_read_opens(monkeypatch, sidecar)

    def _probe_and_replace(*args: Any, **kwargs: Any) -> dict[str, Any]:
        _replace_atomically(sidecar, version_b)
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_replace)
    code, body = _visible(_run(module, summary))
    assert code == 0
    _assert_validated_version(body)
    assert sidecar_opens() == 0


def test_hardlinked_sidecar_replaced_after_read_direct_does_not_remix(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R4 (F5): same hardlink-replacement shape through direct
    # generate_report(), swapped after the snapshot read.
    import pkcs11_check.compliance_report as report_mod

    summary = tmp_path / "results.json"
    summary.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    sidecar = tmp_path / "report.jsonl"
    _hardlink_or_skip(summary, sidecar)
    version_b = _passing_digest_trace()
    sidecar_opens = _count_target_read_opens(monkeypatch, sidecar)
    real_resolve = report_mod._resolve_artifact_association

    def _swap_then_resolve(
        results_path: Path, payload: Any = None, *args: Any, **kwargs: Any
    ) -> Any:
        _replace_atomically(sidecar, version_b)
        if args or kwargs:
            return real_resolve(results_path, payload, *args, **kwargs)
        return real_resolve(results_path, payload)

    monkeypatch.setattr(report_mod, "_resolve_artifact_association", _swap_then_resolve)
    report = report_mod.generate_report(
        module_path=str(module),
        module_probe={"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}},
        test_results_path=summary,
    )
    _assert_validated_version(report)
    assert sidecar_opens() == 0


def _loop_or_skip(link: Path) -> None:
    # A real self-referential symlink loop; environments without
    # symlink support skip with a reason instead of simulating it.
    # Never resolve the link here: a loop raises instead of returning.
    try:
        link.symlink_to(link.name)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable: {exc}")
    assert link.is_symlink()


def _two_link_loop_or_skip(first: Path, second: Path) -> None:
    # A real two-link symlink loop (first <-> second); skip where
    # symlinks are unsupported. Never resolve either link here.
    try:
        first.symlink_to(second.name)
        try:
            second.symlink_to(first.name)
        except (OSError, NotImplementedError):
            first.unlink()
            raise
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable: {exc}")
    assert first.is_symlink() and second.is_symlink()


def _dangling_or_skip(link: Path, target_name: str) -> None:
    # A real dangling symlink (target absent); skip where symlinks
    # are unsupported.
    try:
        link.symlink_to(target_name)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable: {exc}")
    assert link.is_symlink()


def _zero_unit_run() -> dict[str, Any]:
    return {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "run": {"mode": "fresh", "isolation": "file", "selection": {"slot_index": 0}},
        "summary": {"total": 0, "incomplete": False},
        "units": [],
    }


def _direct(module: Path, results: Path) -> dict[str, Any]:
    import pkcs11_check.compliance_report as report_mod

    report = report_mod.generate_report(
        module_path=str(module),
        module_probe={"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}},
        test_results_path=results,
    )
    report.pop("timestamp", None)
    return report


def _loop_pair(tmp_path: Path, payload: str) -> tuple[Path, Path]:
    looped = tmp_path / "looped"
    plain = tmp_path / "plain"
    looped.mkdir()
    plain.mkdir()
    (looped / "results.json").write_text(payload, encoding="utf-8")
    (plain / "results.json").write_text(payload, encoding="utf-8")
    return looped / "results.json", plain / "results.json"


def test_symlink_loop_beside_zero_unit_summary_cli_matches_absent(
    module: Path, tmp_path: Path
) -> None:
    # Codex R5 (F5): a self-referential coverage.json loop beside a
    # zero-unit summary must not abort generation; the CLI report
    # matches the loop-absent report exactly.
    looped, plain = _loop_pair(tmp_path, json.dumps(_zero_unit_run()))
    _loop_or_skip(looped.parent / "coverage.json")
    code, body = _visible(_run(module, looped))
    assert code == 0
    assert body == _visible(_run(module, plain))[1]


def test_symlink_loop_beside_zero_unit_summary_direct_matches_absent(
    module: Path, tmp_path: Path
) -> None:
    # Codex R5 (F5): direct generate_report() over the same
    # zero-unit-plus-loop shape matches the loop-absent report.
    looped, plain = _loop_pair(tmp_path, json.dumps(_zero_unit_run()))
    _loop_or_skip(looped.parent / "coverage.json")
    assert _direct(module, looped) == _direct(module, plain)


def test_two_link_loop_on_report_jsonl_cli_contributes_nothing(
    module: Path, tmp_path: Path
) -> None:
    # Codex R5 (F5): an evidence-bearing summary beside a two-link
    # loop (report.jsonl <-> blob.json): no crash, and the looping
    # sidecar contributes nothing -- the CLI report matches both the
    # loop-absent report and the dangling (unreadable today) sidecar
    # report.
    payload = json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed"))
    looped, plain = _loop_pair(tmp_path, payload)
    _two_link_loop_or_skip(looped.parent / "report.jsonl", looped.parent / "blob.json")
    dangling = tmp_path / "dangling"
    dangling.mkdir()
    (dangling / "results.json").write_text(payload, encoding="utf-8")
    _dangling_or_skip(dangling / "report.jsonl", "missing-target.json")
    code, body = _visible(_run(module, looped))
    assert code == 0
    _assert_validated_version(body)
    assert body == _visible(_run(module, plain))[1]
    assert body == _visible(_run(module, dangling / "results.json"))[1]


def test_two_link_loop_on_report_jsonl_direct_contributes_nothing(
    module: Path, tmp_path: Path
) -> None:
    # Codex R5 (F5): direct generate_report() over the two-link loop
    # shape matches the loop-absent report; the validated failure
    # version is intact.
    payload = json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed"))
    looped, plain = _loop_pair(tmp_path, payload)
    _two_link_loop_or_skip(looped.parent / "report.jsonl", looped.parent / "blob.json")
    report = _direct(module, looped)
    _assert_validated_version(report)
    assert report == _direct(module, plain)


def test_dangling_selected_symlink_keeps_prior_behavior(module: Path, tmp_path: Path) -> None:
    # Codex R5 (F5): the selected file itself reached through a
    # dangling symlink keeps its prior behavior -- a handled CLI
    # diagnostic exactly like a missing file, and an inventory-only
    # direct report exactly like a missing file.
    link = tmp_path / "dangling-summary.json"
    _dangling_or_skip(link, "missing-target.json")
    missing = tmp_path / "missing.json"
    code, _ = _visible(_run(module, link))
    assert code != 0
    assert code == _visible(_run(module, missing))[0]
    assert _direct(module, link) == _direct(module, missing)


def _resolve_312_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    # Force the Python 3.12 Path.resolve() shape on any interpreter:
    # 3.12 raises RuntimeError on symlink loops while 3.13+ non-strict
    # resolve returns, so a real loop alone cannot pin the crash path
    # where it no longer raises. The wrapper re-raises the 3.12
    # RuntimeError exactly when the path stats as a loop (ELOOP);
    # every other path keeps the real behavior.
    real_resolve = Path.resolve

    def _raising(self: Path, *args: Any, **kwargs: Any) -> Path:
        resolved = real_resolve(self, *args, **kwargs)
        try:
            self.stat()
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise RuntimeError(f"Symlink loop from '{self}'") from exc
        return resolved

    monkeypatch.setattr(Path, "resolve", _raising)


def test_symlink_loop_with_312_resolve_shape_cli_matches_absent(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R5 (F5): the 3.12 RuntimeError-from-resolve shape must not
    # abort the CLI either; the report matches the loop-absent one.
    _resolve_312_shape(monkeypatch)
    looped, plain = _loop_pair(tmp_path, json.dumps(_zero_unit_run()))
    _loop_or_skip(looped.parent / "coverage.json")
    code, body = _visible(_run(module, looped))
    assert code == 0
    assert body == _visible(_run(module, plain))[1]


def test_symlink_loop_with_312_resolve_shape_direct_matches_absent(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R5 (F5): direct generate_report() under the 3.12 resolve
    # shape matches the loop-absent report.
    _resolve_312_shape(monkeypatch)
    looped, plain = _loop_pair(tmp_path, json.dumps(_zero_unit_run()))
    _loop_or_skip(looped.parent / "coverage.json")
    assert _direct(module, looped) == _direct(module, plain)


def _r6_layout(tmp_path: Path, *, looped_coverage: bool) -> tuple[Path, Path, Path]:
    # Summary A lives in original.json; selected.json links to it and
    # coverage.json is either a symlink loop or absent at capture.
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    original = run_dir / "original.json"
    original.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    selected = run_dir / "selected.json"
    _link_or_skip(original, selected)
    coverage = run_dir / "coverage.json"
    if looped_coverage:
        _loop_or_skip(coverage)
    return original, selected, coverage


def _repair_coverage(coverage: Path) -> None:
    coverage.unlink()
    coverage.write_text(_coverage_replacement(), encoding="utf-8")


def test_looped_coverage_repaired_and_selected_retargeted_cli(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R6 (F5): coverage.json is a loop at capture, so its
    # snapshot entry is degraded (spelling only, no stat). After the
    # read the loop is repaired into a real sidecar and selected.json
    # is retargeted to coverage.json. The degraded candidate must
    # stay spelling-only and never fall back to live resolution, so
    # the repaired sidecar is NOT excluded: its 77 calls are present
    # beside summary A's validated sections.
    _resolve_312_shape(monkeypatch)
    _original, selected, coverage = _r6_layout(tmp_path, looped_coverage=True)

    def _probe_and_repair(*args: Any, **kwargs: Any) -> dict[str, Any]:
        _repair_coverage(coverage)
        _retarget_or_skip(selected, coverage.name)
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_repair)
    code, body = _visible(_run(module, selected))
    assert code == 0
    assert body["run_summary"]["failed"] == 1
    assert body["run_summary"]["total"] == 1
    assert body["sources"]["results"]["slot_index"] == 0
    assert body["functions"]["C_GetInfo"]["calls"] == 77


def test_looped_coverage_repaired_and_selected_retargeted_direct(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R6 (F5): direct generate_report() over the same looped
    # capture, repaired and retargeted after the snapshot read. The
    # repaired sidecar's calls stay present.
    import pkcs11_check.compliance_report as report_mod

    _resolve_312_shape(monkeypatch)
    _original, selected, coverage = _r6_layout(tmp_path, looped_coverage=True)
    real_resolve = report_mod._resolve_artifact_association

    def _repair_then_resolve(
        results_path: Path, payload: Any = None, *args: Any, **kwargs: Any
    ) -> Any:
        _repair_coverage(coverage)
        _retarget_or_skip(selected, coverage.name)
        if args or kwargs:
            return real_resolve(results_path, payload, *args, **kwargs)
        return real_resolve(results_path, payload)

    monkeypatch.setattr(report_mod, "_resolve_artifact_association", _repair_then_resolve)
    report = report_mod.generate_report(
        module_path=str(module),
        module_probe={"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}},
        test_results_path=selected,
    )
    assert report["run_summary"]["failed"] == 1
    assert report["run_summary"]["total"] == 1
    assert report["sources"]["results"]["slot_index"] == 0
    assert report["functions"]["C_GetInfo"]["calls"] == 77


def test_looped_coverage_repaired_only_cli_keeps_sidecar_present(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R6 (F5) control: loop at capture, repaired after the read,
    # but selected.json is NOT retargeted. The repaired sidecar's
    # calls are present, exactly as before the degraded-spelling fix.
    _resolve_312_shape(monkeypatch)
    _original, selected, coverage = _r6_layout(tmp_path, looped_coverage=True)

    def _probe_and_repair(*args: Any, **kwargs: Any) -> dict[str, Any]:
        _repair_coverage(coverage)
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_repair)
    code, body = _visible(_run(module, selected))
    assert code == 0
    assert body["run_summary"]["failed"] == 1
    assert body["run_summary"]["total"] == 1
    assert body["sources"]["results"]["slot_index"] == 0
    assert body["functions"]["C_GetInfo"]["calls"] == 77


def test_missing_coverage_created_and_selected_retargeted_keeps_live_fallback(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R6 (F5) boundary: a sidecar merely missing at capture
    # (resolve succeeded, stat failed) is NOT degraded and keeps the
    # existing live fallback exactly. Created later and matched by a
    # retargeted selected.json, it is excluded as the selected file.
    _original, selected, coverage = _r6_layout(tmp_path, looped_coverage=False)
    assert not coverage.exists()

    def _probe_and_create(*args: Any, **kwargs: Any) -> dict[str, Any]:
        coverage.write_text(_coverage_replacement(), encoding="utf-8")
        _retarget_or_skip(selected, coverage.name)
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_create)
    code, body = _visible(_run(module, selected))
    assert code == 0
    _assert_validated_version(body)
    assert body["functions"]["C_GetInfo"]["tests"] == 0


def test_degraded_candidate_spelling_match_keeps_exclusion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R6 (F5): a degraded candidate whose captured spelling
    # equals the selected snapshot's captured path still matches and
    # stays excluded, even when live resolution later diverges.
    import dataclasses

    import pkcs11_check.compliance_report as report_mod

    _resolve_312_shape(monkeypatch)
    coverage = tmp_path / "coverage.json"
    _loop_or_skip(coverage)
    snapshot = report_mod._snapshot_selected_file(coverage)
    snapshot = dataclasses.replace(snapshot, selected_resolved=coverage.absolute())
    _repair_coverage(coverage)
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text("{}", encoding="utf-8")
    assert report_mod._is_same_selected_file(coverage, elsewhere, snapshot)


def test_degraded_selected_snapshot_stays_spelling_based(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R6 (F5) symmetric care: when the selected snapshot itself
    # is degraded, comparison stays spelling-based and never falls
    # back to live resolution after a repair. The candidate captured
    # under a different spelling does not match the selected spelling,
    # even though live resolution later converges on one file.
    import pkcs11_check.compliance_report as report_mod

    _resolve_312_shape(monkeypatch)
    coverage = tmp_path / "coverage.json"
    _loop_or_skip(coverage)
    snapshot = report_mod._snapshot_selected_file(coverage)
    coverage.unlink()
    coverage.write_text("{}", encoding="utf-8")
    report_log = tmp_path / "report.jsonl"
    try:
        report_log.symlink_to(coverage.name)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable: {exc}")
    assert not report_mod._is_same_selected_file(report_log, coverage, snapshot)


def _stat_eacces_at_capture(monkeypatch: pytest.MonkeyPatch, target: Path) -> list[bool]:
    # OS-boundary style like _resolve_312_shape: while the flag is
    # set, stat() of exactly the target raises EACCES (an
    # inaccessible intermediate lets resolve() succeed with a
    # partially resolved path while identity stays undetermined).
    # Clearing the flag restores the real stat. Returns the flag cell.
    real_stat = Path.stat
    live = [True]

    def _raising(self: Path, *args: Any, **kwargs: Any) -> Any:
        if live[0] and self == target:
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", _raising)
    return live


def _r7_eacces_layout(tmp_path: Path) -> tuple[Path, Path, Path]:
    # Summary A lives in original.json; selected.json links to it and
    # coverage.json is a real sidecar file (77 calls) that is only
    # made unstatable (EACCES) during capture.
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    original = run_dir / "original.json"
    original.write_text(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")),
        encoding="utf-8",
    )
    selected = run_dir / "selected.json"
    _link_or_skip(original, selected)
    coverage = run_dir / "coverage.json"
    coverage.write_text(_coverage_replacement(), encoding="utf-8")
    return original, selected, coverage


def _shared_loop_layout(run_dir: Path) -> tuple[Path, Path]:
    # selected.json and coverage.json are DIFFERENT links into one
    # shared loop hub: on 3.13+ non-strict resolve() returns the same
    # hub endpoint for both while stat() raises ELOOP on each.
    hub = run_dir / "loop"
    _loop_or_skip(hub)
    selected = run_dir / "selected.json"
    coverage = run_dir / "coverage.json"
    for link in (selected, coverage):
        try:
            link.symlink_to(hub.name)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"symlinks unavailable: {exc}")
        assert link.is_symlink()
    return selected, coverage


def test_eacces_coverage_restored_and_selected_retargeted_cli(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R7 (F5.1): coverage.json stats as EACCES at capture
    # (resolve succeeds, identity undetermined) but access is
    # restored and selected.json is retargeted to the sidecar after
    # the read. The EACCES capture is degraded, so the sidecar must
    # NOT be excluded via live resolution: its 77 calls stay present
    # beside summary A's validated sections.
    _original, selected, coverage = _r7_eacces_layout(tmp_path)
    live = _stat_eacces_at_capture(monkeypatch, coverage)

    def _probe_and_restore(*args: Any, **kwargs: Any) -> dict[str, Any]:
        live[0] = False
        _retarget_or_skip(selected, coverage.name)
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_restore)
    code, body = _visible(_run(module, selected))
    assert code == 0
    assert body["run_summary"]["failed"] == 1
    assert body["run_summary"]["total"] == 1
    assert body["sources"]["results"]["slot_index"] == 0
    assert body["functions"]["C_GetInfo"]["calls"] == 77


def test_eacces_coverage_restored_and_selected_retargeted_direct(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R7 (F5.1): direct generate_report() over the same EACCES
    # capture, restored and retargeted after the snapshot read. The
    # repaired sidecar's calls stay present.
    import pkcs11_check.compliance_report as report_mod

    _original, selected, coverage = _r7_eacces_layout(tmp_path)
    live = _stat_eacces_at_capture(monkeypatch, coverage)
    real_resolve = report_mod._resolve_artifact_association

    def _restore_then_resolve(
        results_path: Path, payload: Any = None, *args: Any, **kwargs: Any
    ) -> Any:
        live[0] = False
        _retarget_or_skip(selected, coverage.name)
        if args or kwargs:
            return real_resolve(results_path, payload, *args, **kwargs)
        return real_resolve(results_path, payload)

    monkeypatch.setattr(report_mod, "_resolve_artifact_association", _restore_then_resolve)
    report = report_mod.generate_report(
        module_path=str(module),
        module_probe={"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}},
        test_results_path=selected,
    )
    assert report["run_summary"]["failed"] == 1
    assert report["run_summary"]["total"] == 1
    assert report["sources"]["results"]["slot_index"] == 0
    assert report["functions"]["C_GetInfo"]["calls"] == 77


def test_eacces_coverage_restored_only_cli_keeps_sidecar_present(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R7 (F5.1) control: EACCES at capture, restored after the
    # read, but selected.json is NOT retargeted. The sidecar's 77
    # calls are present on any tree.
    _original, selected, coverage = _r7_eacces_layout(tmp_path)
    live = _stat_eacces_at_capture(monkeypatch, coverage)

    def _probe_and_restore(*args: Any, **kwargs: Any) -> dict[str, Any]:
        live[0] = False
        return {"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}}

    monkeypatch.setattr(compliance_cmd, "_run_isolated", _probe_and_restore)
    code, body = _visible(_run(module, selected))
    assert code == 0
    assert body["run_summary"]["failed"] == 1
    assert body["run_summary"]["total"] == 1
    assert body["sources"]["results"]["slot_index"] == 0
    assert body["functions"]["C_GetInfo"]["calls"] == 77


def test_two_links_into_shared_loop_repaired_to_different_files_direct(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R7 (F5.2): selected.json and coverage.json are DIFFERENT
    # links into one shared loop on the direct caller-payload path.
    # Storing the resolve() loop endpoint as the degraded "spelling"
    # falsely matches them; degraded spelling is each candidate's own
    # lexical absolute spelling, so after repair to different files
    # the sidecar is NOT excluded. On 3.12 resolve() raises and the
    # spellings already differ, so there this is a pin.
    import pkcs11_check.compliance_report as report_mod

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    selected, coverage = _shared_loop_layout(run_dir)
    payload = json.loads(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed"))
    )
    real_snapshot = report_mod._snapshot_selected_file

    def _snap_then_repair(path: Path) -> Any:
        snapshot = real_snapshot(path)
        selected.unlink()
        selected.write_text(json.dumps(payload), encoding="utf-8")
        coverage.unlink()
        coverage.write_text(_coverage_replacement(), encoding="utf-8")
        return snapshot

    monkeypatch.setattr(report_mod, "_snapshot_selected_file", _snap_then_repair)
    report = report_mod.generate_report(
        module_path=str(module),
        module_probe={"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}},
        test_results_path=selected,
        test_results_payload=payload,
    )
    assert report["run_summary"]["failed"] == 1
    assert report["run_summary"]["total"] == 1
    assert report["sources"]["results"]["slot_index"] == 0
    assert report["functions"]["C_GetInfo"]["calls"] == 77


def test_looped_coverage_named_selected_repaired_keeps_exclusion(
    module: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Codex R7 control: the selected summary itself is named
    # coverage.json and is looped at capture, so its degraded lexical
    # spelling is exactly the candidate's spelling. After repair the
    # file is still the selected file itself and stays excluded (0
    # calls), with the validated version intact.
    import pkcs11_check.compliance_report as report_mod

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    coverage = run_dir / "coverage.json"
    _loop_or_skip(coverage)
    payload = json.loads(
        json.dumps(_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed"))
    )
    real_snapshot = report_mod._snapshot_selected_file

    def _snap_then_repair(path: Path) -> Any:
        snapshot = real_snapshot(path)
        coverage.unlink()
        coverage.write_text(_coverage_replacement(), encoding="utf-8")
        return snapshot

    monkeypatch.setattr(report_mod, "_snapshot_selected_file", _snap_then_repair)
    report = report_mod.generate_report(
        module_path=str(module),
        module_probe={"interface_version": "3.2", "mechanisms": {"SHA256": "SUPPORTED"}},
        test_results_path=coverage,
        test_results_payload=payload,
    )
    _assert_validated_version(report)
    assert report["functions"]["C_GetInfo"]["tests"] == 0


# --- Wide-sweep lane W1: compliance input hardening ---
# Selected-file shape errors are a handled ValueError family on the
# direct path and a handled exit 2 on the CLI, never AttributeError,
# TypeError, or RecursionError tracebacks.


def _direct_generate(path: Path, module_path: str = "stub.so") -> dict[str, Any]:
    from pkcs11_check.compliance_report import generate_report

    return generate_report(
        module_path=module_path,
        module_probe={"interface_version": "3.2", "mechanisms": {}},
        test_results_path=path,
    )


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("[]", "JSON object"),
        ('"x"', "JSON object"),
        ("null", "JSON object"),
        ("5", "JSON object"),
        ('{"tests": 5}', "must be a list"),
        ('{"tests": "abc"}', "must be a list"),
        ('{"tests": {}}', "must be a list"),
        ('{"tests": [1]}', "rows must be objects"),
        ('{"results": 5}', "must be a list"),
        ('{"results": [1]}', "rows must be objects"),
        ('{"units": 5}', "must be a list"),
        ('{"kind": "partial-run", "units": 5}', "must be a list"),
        ('{"units": null}', "must be a list"),
        ('{"kind": "test-run", "units": 5}', "units must be a list"),
    ],
)
def test_direct_bad_shapes_raise_value_error(tmp_path: Path, text: str, match: str) -> None:
    summary = tmp_path / "results.json"
    summary.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=match):
        _direct_generate(summary)


@pytest.mark.parametrize(
    "text",
    ['{"tests": [1]}', '{"results": [1]}', '{"units": 5}', '{"tests": {}}'],
)
def test_cli_bad_shapes_are_handled_exit_2(module: Path, tmp_path: Path, text: str) -> None:
    summary = tmp_path / "results.json"
    summary.write_text(text, encoding="utf-8")
    result = _run(module, summary)
    assert result.exit_code == 2
    assert isinstance(result.exception, SystemExit)
    assert result.output.strip()


def test_deep_nesting_selected_file_is_value_error_not_recursion(tmp_path: Path) -> None:
    from pkcs11_check.compliance_report import validate_results_input

    summary = tmp_path / "results.json"
    summary.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        validate_results_input(summary)
    with pytest.raises(ValueError, match="not valid JSON"):
        _direct_generate(summary)


def test_cli_deep_nesting_selected_file_is_handled_exit_2(module: Path, tmp_path: Path) -> None:
    summary = tmp_path / "results.json"
    summary.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    result = _run(module, summary)
    assert result.exit_code == 2
    assert isinstance(result.exception, SystemExit)
    assert result.output.strip()


def test_payload_without_path_is_never_silently_ignored(tmp_path: Path) -> None:
    from pkcs11_check.compliance_report import generate_report

    with pytest.raises(ValueError, match="test_results_payload requires test_results_path"):
        generate_report(
            module_path="stub.so",
            module_probe={"interface_version": "3.2", "mechanisms": {}},
            test_results_payload=_versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed"),
        )


def _write_run(tmp_path: Path, payload: dict[str, Any]) -> Path:
    summary = tmp_path / "results.json"
    summary.write_text(json.dumps(payload), encoding="utf-8")
    return summary


def test_coverage_invalid_utf8_is_treated_as_absent(tmp_path: Path) -> None:
    summary = _write_run(tmp_path, _versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed"))
    (tmp_path / "coverage.json").write_bytes(b"\xff\xfe{}")
    report = _direct_generate(summary)
    assert report["functions"]["C_Digest"]["status"] == "FAIL"
    assert report["functions"]["C_GetInfo"]["tests"] == 0


def test_coverage_deep_nesting_is_treated_as_absent(tmp_path: Path) -> None:
    summary = _write_run(tmp_path, _versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed"))
    (tmp_path / "coverage.json").write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    report = _direct_generate(summary)
    assert report["functions"]["C_Digest"]["status"] == "FAIL"
    assert report["functions"]["C_GetInfo"]["tests"] == 0


def _note_line(description: str) -> str:
    nodeid = _DIGEST_TARGET + "::test_d"
    return json.dumps(
        {
            "$report_type": "TestReport",
            "nodeid": nodeid,
            "when": "call",
            "outcome": "failed",
            "user_properties": [
                [
                    "pkcs11_compliance_notes",
                    [{"level": "vendor", "description": description, "nodeid": nodeid}],
                ]
            ],
        }
    )


def test_report_jsonl_invalid_utf8_line_skipped_neighbors_kept(tmp_path: Path) -> None:
    summary = _write_run(tmp_path, _versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed"))
    (tmp_path / "report.jsonl").write_bytes(
        _note_line("n1").encode("utf-8")
        + b"\n\xff\xfe\n"
        + _note_line("n2").encode("utf-8")
        + b"\n"
    )
    report = _direct_generate(summary)
    descriptions = [
        note["description"]
        for note in report["compliance_notes"]
        if note.get("description") in {"n1", "n2"}
    ]
    assert descriptions == ["n1", "n2"]


@pytest.mark.parametrize(
    ("run_of_the_log", "used"), [("a" * 32, True), ("b" * 32, False), (None, True)]
)
def test_a_log_of_another_run_beside_the_results_is_not_used(
    tmp_path: Path, run_of_the_log: str | None, used: bool
) -> None:
    """The tests have the same names in every run, so only the run IDs tell them apart."""
    payload = _versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")
    summary = _write_run(tmp_path, {**payload, "run_ids": ["a" * 32]})
    lines = [_note_line("only in the log")]
    if run_of_the_log is not None:
        provenance = {"$report_type": "ProvenanceReport", "run_ids": [run_of_the_log]}
        lines.insert(0, json.dumps(provenance))
    (tmp_path / "report.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = _direct_generate(summary)
    shown = [note.get("description") for note in report["compliance_notes"]]
    assert ("only in the log" in shown) is used
    kinds = [entry["kind"] for entry in report["artifact_mismatches"]]
    assert kinds == ([] if used else ["sidecar_of_another_run"])


def test_incomplete_one_reads_incomplete_for_sidecar_ownership(tmp_path: Path) -> None:
    from pkcs11_check.compliance_report import _summary_owns_no_sidecars

    payload: dict[str, Any] = {
        "kind": "test-run",
        "summary": {"total": 1, "error": 1, "incomplete": 1},
        "units": [{"target": "<collection>", "status": "error", "counts": {"error": 1}}],
    }
    assert _summary_owns_no_sidecars(payload) is True
    summary = _write_run(tmp_path, payload)
    (tmp_path / "coverage.json").write_text(
        json.dumps(
            {
                "function_coverage": {
                    "called_names": ["C_GetInfo"],
                    "called_counts": {"C_GetInfo": 77},
                }
            }
        ),
        encoding="utf-8",
    )
    report = _direct_generate(summary)
    assert report["run_summary"]["incomplete"] is True
    assert report["functions"]["C_GetInfo"]["tests"] == 0
    assert "refused_summary_sidecar" in {entry["kind"] for entry in report["artifact_mismatches"]}


def _payload_with_module_sha(sha256: str, module_name: str = "offline.so") -> dict[str, Any]:
    payload = _versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed")
    payload["provenance"] = {
        "module": {"file": {"basename": module_name, "size_bytes": 9, "sha256": sha256}}
    }
    return payload


def test_sources_recorded_sha_with_missing_current_module_is_unknown(
    module: Path, tmp_path: Path
) -> None:
    sha = hashlib.sha256(b"fixture-A").hexdigest()
    summary = _write_run(tmp_path, _payload_with_module_sha(sha, module.name))
    report = _direct_generate(summary, module_path=str(tmp_path / "missing.so"))
    assert report["sources"]["differences"] == ["module_file_unknown"]


def test_sources_uppercase_recorded_sha_of_same_module_is_verified_same(
    module: Path, tmp_path: Path
) -> None:
    sha = hashlib.sha256(b"fixture-A").hexdigest().upper()
    summary = _write_run(tmp_path, _payload_with_module_sha(sha, module.name))
    report = _direct_generate(summary, module_path=str(module))
    assert report["sources"]["differences"] == []


def test_sources_same_sha_verified_and_different_sha_differs(module: Path, tmp_path: Path) -> None:
    same = hashlib.sha256(b"fixture-A").hexdigest()
    summary = _write_run(tmp_path, _payload_with_module_sha(same, module.name))
    assert _direct_generate(summary, module_path=str(module))["sources"]["differences"] == []
    other = hashlib.sha256(b"fixture-B").hexdigest()
    summary = _write_run(tmp_path, _payload_with_module_sha(other, module.name))
    report = _direct_generate(summary, module_path=str(module))
    assert report["sources"]["differences"] == ["module_file"]


# --- W1 follow-up: durable pins for reviewer-handled behaviors ---
# Production code is unchanged: an undecodable SELECTED file stays a
# handled ValueError/exit 2 (never a UnicodeDecodeError traceback),
# and one over-deep report.jsonl line stays a skipped line (never a
# RecursionError or whole-file loss).


def test_selected_file_invalid_utf8_direct_raises_value_error(tmp_path: Path) -> None:
    summary = tmp_path / "results.json"
    summary.write_bytes(b"\xff\xfe{}")
    with pytest.raises(ValueError, match="cannot read"):
        _direct_generate(summary)


def test_selected_file_invalid_utf8_cli_is_handled_exit_2(module: Path, tmp_path: Path) -> None:
    summary = tmp_path / "results.json"
    summary.write_bytes(b"\xff\xfe{}")
    result = _run(module, summary)
    assert result.exit_code == 2
    assert isinstance(result.exception, SystemExit)
    assert result.output.strip()
    with pytest.raises(json.JSONDecodeError):
        json.loads(result.stdout)


def _note_sidecar_with_deep_line(path: Path, depth: int = 100_000) -> None:
    deep = ("[" * depth + "]" * depth).encode("utf-8")
    path.write_bytes(
        _note_line("n1").encode("utf-8")
        + b"\n"
        + deep
        + b"\n"
        + _note_line("n2").encode("utf-8")
        + b"\n"
    )


def _kept_note_descriptions(report: Mapping[str, Any]) -> list[str]:
    return [
        note["description"]
        for note in report["compliance_notes"]
        if note.get("description") in {"n1", "n2"}
    ]


def test_report_jsonl_deep_line_skipped_neighbors_kept_direct(tmp_path: Path) -> None:
    summary = _write_run(tmp_path, _versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed"))
    _note_sidecar_with_deep_line(tmp_path / "report.jsonl")
    report = _direct_generate(summary)
    assert _kept_note_descriptions(report) == ["n1", "n2"]


def test_report_jsonl_deep_line_skipped_neighbors_kept_cli(module: Path, tmp_path: Path) -> None:
    summary = _write_run(tmp_path, _versioned_run(slot=0, target=_DIGEST_TARGET, outcome="failed"))
    _note_sidecar_with_deep_line(tmp_path / "report.jsonl")
    code, body = _visible(_run(module, summary))
    assert code == 0
    assert _kept_note_descriptions(body) == ["n1", "n2"]
