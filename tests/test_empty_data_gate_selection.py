"""The empty-data gate is complete even within a focused outer run."""

from __future__ import annotations

import importlib.util
import os
import shutil
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    "addopts",
    ["", '-k "test_no_data_skip_guard or test_focus"', "-p fixture_invoice"],
    ids=["control", "focused", "explicit-plugin"],
)
def test_empty_data_guard_detects_unselected_sibling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, addopts: str
) -> None:
    """A discovered file has a green smoke test and a failing sibling."""
    suite = tmp_path / "tests"
    suite.mkdir()
    checkout = Path(__file__).resolve().parents[1]
    # tests/ is not an import package. Do not bind a dependency's tests package.
    spec = importlib.util.spec_from_file_location(
        "_fixed_data_guard", checkout / "tests/test_no_data_skip_guard.py"
    )
    assert spec is not None and spec.loader is not None
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    shutil.copyfile(checkout / "tests/conftest.py", suite / "conftest.py")
    target = suite / "test_arithmetic.py"
    (tmp_path / "fixture_invoice.py").write_text(
        "import pytest\n@pytest.fixture\ndef invoice():\n    return 2 + 3\n",
        encoding="utf-8",
    )
    target.write_text(
        "def test_focus(invoice):\n"
        "    assert invoice == 5\n"
        "def test_sibling(invoice):\n"
        "    assert invoice == 6, 'uncovered arithmetic sibling'\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(gate, "_vector_referencing_files", lambda: [target.name])
    monkeypatch.setattr(gate, "_REPO_ROOT", tmp_path)
    monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(map(str, (checkout, checkout / "src"))))
    monkeypatch.setenv("PYTEST_PLUGINS", "" if addopts.startswith("-p") else "fixture_invoice")
    monkeypatch.setenv("PYTEST_ADDOPTS", addopts)
    with pytest.raises(AssertionError, match="uncovered arithmetic sibling"):
        gate.test_vector_dependent_meta_tests_skip_without_fetch_data(tmp_path)
