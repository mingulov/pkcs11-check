"""The rule that picks the meta tests of the Windows ARM64 and 32-bit jobs."""

from __future__ import annotations

from pathlib import Path

from tests._platform_files import platform_files

_ROOT = Path(__file__).resolve().parents[1]


def test_the_selections_hold_what_differs_between_platforms() -> None:
    layout, platform = platform_files("layout"), platform_files("platform")
    assert set(layout) < set(platform)
    assert {
        "tests/test_ckr_ctypes_abi.py",
        "tests/test_native_contract_fixture.py",
        "tests/test_platform_width_guard.py",
        "tests/test_windows_abi.py",
    } <= set(layout)
    assert {"tests/test_shard_worker.py", "tests/test_windows_subprocess_paths.py"} <= set(platform)
    for files in (layout, platform):
        assert len(files) == len(set(files))
        assert all((_ROOT / name).is_file() for name in files)
