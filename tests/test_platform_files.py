"""The rule that picks the meta tests of the Windows ARM64 and 32-bit jobs."""

from __future__ import annotations

from pathlib import Path

from tests._platform_files import SOURCE_SCANS, platform_files

_ROOT = Path(__file__).resolve().parents[1]


def test_the_selections_hold_what_differs_between_platforms() -> None:
    layout, platform = platform_files("layout"), platform_files("platform")
    assert set(layout) < set(platform)
    assert {
        "tests/test_ckr_ctypes_abi.py",
        "tests/test_native_contract_fixture.py",
        "tests/test_windows_abi.py",
    } <= set(layout)
    assert {"tests/test_shard_worker.py", "tests/test_windows_subprocess_paths.py"} <= set(platform)
    for files in (layout, platform):
        assert len(files) == len(set(files))
        assert all((_ROOT / name).is_file() for name in files)


def test_only_the_32_bit_job_leaves_out_the_rules_over_the_source_text() -> None:
    assert SOURCE_SCANS.isdisjoint(platform_files("layout"))
    assert set(platform_files("platform")) >= SOURCE_SCANS
    windows = (_ROOT / "tests" / "_windows_contract_files.txt").read_text(encoding="utf-8")
    assert set(windows.split()) >= SOURCE_SCANS
    # A file is only left out because it reads the tree; anything else belongs into the job.
    for name in SOURCE_SCANS:
        assert 'rglob("*.py")' in (_ROOT / name).read_text(encoding="utf-8")
