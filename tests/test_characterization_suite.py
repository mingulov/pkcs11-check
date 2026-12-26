"""The active characterization group is explicit in both directions."""

from pathlib import Path

import pytest

from pkcs11_check.core._unit_discovery import discover_pytest_units
from pkcs11_check.core.test_selection import get_testcases_root
from pkcs11_check.testcases.characterization import probe_files


def test_native_planner_keeps_suites_separate() -> None:
    root = get_testcases_root()
    probes = probe_files(root)
    assert {p.relative_to(root).as_posix() for p in probes} == {
        "characterization/probe_inventory.py",
        "characterization/probe_digest_families.py",
        "characterization/probe_public_digest.py",
        "characterization/probe_public_session.py",
        "characterization/probe_public_platform.py",
        "characterization/probe_public_random.py",
        "characterization/probe_mechanism_metadata.py",
        "characterization/probe_sha2.py",
        "characterization/probe_sha3.py",
        "characterization/probe_validation.py",
    }
    ordinary = discover_pytest_units([str(root)], root)
    assert ordinary and set(ordinary).isdisjoint(map(str, probes))
    assert discover_pytest_units([str(p) for p in probes], root) == list(map(str, probes))


def test_absent_or_empty_group_never_selects_normal_tests(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="No packaged characterization probes"):
        probe_files(tmp_path)
    (tmp_path / "characterization").mkdir()
    (tmp_path / "test_ordinary.py").touch()
    with pytest.raises(ValueError, match="No packaged characterization probes"):
        probe_files(tmp_path)


def test_pytest_default_collection_does_not_import_opt_in_files(tmp_path: Path) -> None:
    # Use inert mirror files only: never collect the real ordinary corpus here.
    ordinary = tmp_path / "test_existing.py"
    ordinary.write_text(
        "def test_existing(): raise AssertionError('collection only')\n", encoding="utf-8"
    )
    group = tmp_path / "characterization"
    group.mkdir()
    (group / "probe_public_digest.py").write_text(
        "raise AssertionError('opt-in file imported!')\n", encoding="utf-8"
    )
    ini = tmp_path / "pytest.ini"
    ini.write_text("[pytest]\n", encoding="utf-8")
    seen: list[str] = []

    class Observe:
        @staticmethod
        def pytest_collection_finish(session) -> None:
            seen.extend(item.nodeid for item in session.items)

    code = pytest.main(
        [
            "--collect-only",
            "-m",
            "not security",
            "-q",
            "-c",
            str(ini),
            "--confcutdir",
            str(tmp_path),
            "-p",
            "no:cacheprovider",
            str(tmp_path),
        ],
        plugins=[Observe()],
    )
    assert code == 0
    assert seen == ["test_existing.py::test_existing"]
