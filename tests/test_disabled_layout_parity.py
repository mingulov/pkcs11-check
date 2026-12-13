"""A source baseline still describes the same item after installation (S44)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import Result

from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.preflight import CapabilityManifest
from tests._plain_cli_runner import PlainCliRunner

_HEAD = "pkcs11_check/testcases/test_review_layout.py"
_WHEEL = "wheel/site-packages/" + _HEAD
_SOURCE = "src/" + _HEAD
_DROP = "::test_drop"
_KEEP = "::test_keep"


def _sample(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PKCS11_CHECK_NO_COLLECTION_CACHE", "1")
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
    monkeypatch.setenv(
        "PYTEST_ADDOPTS",
        "-p pkcs11_check.plugin -p pytest_timeout -p pytest_reportlog.plugin "
        "--import-mode=importlib",
    )
    monkeypatch.delenv("PKCS11_CHECK_SELECTION_MANIFEST", raising=False)
    monkeypatch.delenv("PKCS11_CHECK_DESELECT_FILE", raising=False)
    (tmp_path / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    target = tmp_path / _WHEEL
    target.parent.mkdir(parents=True)
    target.write_text(
        "from pathlib import Path\n"
        "def test_drop():\n    Path('drop.entered').touch()\n"
        "def test_keep():\n    Path('keep.entered').touch()\n",
        encoding="utf-8",
    )
    disabled = {
        "cross": _SOURCE + _DROP,
        "same": _WHEEL + _DROP,
        "absolute": target.as_posix() + _DROP,
        "stale": _SOURCE + "::test_retired",
    }[profile]
    baseline = tmp_path / "disabled-tests.txt"
    baseline.write_text(disabled + "\n", encoding="utf-8")
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(baseline))


@pytest.mark.parametrize("profile", ["cross", "absolute", "same", "stale"])
def test_listing_matches_selected_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str
) -> None:
    """list-tests excludes exactly the baseline-disabled item in any spelling."""
    _sample(tmp_path, monkeypatch, profile)
    result = PlainCliRunner().invoke(app, ["list-tests", _WHEEL])
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines() == ([_WHEEL + _DROP] if profile == "stale" else []) + [
        _WHEEL + _KEEP
    ]


def test_listing_opt_in_preserves_both(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _sample(tmp_path, monkeypatch, "cross")
    result = PlainCliRunner().invoke(app, ["list-tests", "--include-disabled", _WHEEL])
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines() == [_WHEEL + _DROP, _WHEEL + _KEEP]


def _preflight(module: Path, **kw: Any) -> CapabilityManifest:
    kw["output_path"].write_text("{}", encoding="utf-8")
    return CapabilityManifest(
        status="ok",
        module_path=str(module),
        requested_interface=kw["interface"],
        interface_version="3.2",
        slot_index=kw["slot"],
        slot_count=1,
        mechanisms=[],
    )


def _run_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str) -> Result:
    _sample(tmp_path, monkeypatch, "cross" if profile == "ignore" else profile)
    placeholder = tmp_path / "inert.placeholder"
    placeholder.write_text("not a module", encoding="utf-8")
    monkeypatch.setattr(test_cmd, "_collect_module_reported_info", lambda *a, **k: None)
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", _preflight)
    args = [
        "test",
        "--module",
        str(placeholder),
        "--isolation",
        "none",
        "--output",
        "json",
        "--output-file",
        "results.json",
        "--state-file",
        "state.json",
    ]
    if profile == "ignore":
        args.append("--ignore-disabled-tests")
    result = PlainCliRunner().invoke(app, [*args, _WHEEL])
    assert result.exit_code == 0, result.output
    return result


@pytest.mark.parametrize("profile", ["same", "absolute", "stale", "ignore"])
def test_none_executes_only_the_requested_items(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str
) -> None:
    _run_none(tmp_path, monkeypatch, profile)
    both = profile in {"ignore", "stale"}
    assert (tmp_path / "keep.entered").is_file()
    assert (tmp_path / "drop.entered").is_file() is both
    summary = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))["summary"]
    assert summary["total"] == summary["passed"] == 1 + int(both)


@pytest.mark.xfail(
    reason="none mode has no cross-layout fallback (documented limit, S44)",
    strict=True,
)
def test_none_cross_layout_executes_only_the_requested_items(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cross-layout exclusion in non-isolated runs is a proposed enhancement.

    The isolated planners resolve a source-layout baseline against an
    installed tree, but the embedded plugin only matches literal and
    physical-identity spellings. Until that fallback is adopted at
    whole-collection scope (see docs/configuration.md), the cross-layout
    item still enters in --isolation none while the banner truthfully
    reports zero removals.
    """
    _run_none(tmp_path, monkeypatch, "cross")
    assert (tmp_path / "keep.entered").is_file()
    assert not (tmp_path / "drop.entered").is_file()


@pytest.mark.parametrize(
    ("profile", "removed"),
    [("cross", 0), ("same", 1), ("absolute", 1), ("stale", 0)],
)
def test_none_banner_reports_actual_removals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str, removed: int
) -> None:
    """The non-isolated banner counts removals the hook made, not input size."""
    result = _run_none(tmp_path, monkeypatch, profile)
    text = " ".join(result.output.split())
    assert f"0 unit(s) fully excluded, {removed} deselected in scheduled units" in text


def test_none_ignore_reports_no_baseline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _run_none(tmp_path, monkeypatch, "ignore")
    assert "Disabled baseline" not in result.output
