"""The actual stock collector privately collects one inert arithmetic module."""

import sys
from pathlib import Path

import pytest

from pkcs11_check.core.file_runner import IndependentFileWorker
from pkcs11_check.core.independent_ordinary import confirm_independent_file_collection
from pkcs11_check.core.local_workers import PreparedTarget


@pytest.mark.skipif(sys.platform != "linux", reason="Linux independent worker pilot")
def test_actual_authoritative_collection_keeps_root_and_uses_owned_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    caller, root, private = (tmp_path / name for name in ("caller", "suite", "owned"))
    for directory in (caller, root, private):
        directory.mkdir(mode=0o700)
    (caller / "pkcs11_check.toml").write_text("slot = 99\n", encoding="utf-8")
    ini = private / "pytest.ini"
    ini.write_text("[pytest]\n", encoding="utf-8")
    source = root / "test_arithmetic.py"
    source.write_text(
        "from pathlib import Path\n"
        'assert Path.cwd().name == "owned"\n'
        'assert not Path("pkcs11_check.toml").exists()\n\n'
        "def test_square():\n    assert 8 * 8 == 64\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(caller)
    workers = (
        IndependentFileWorker(
            PreparedTarget("arithmetic", "arithmetic-reservation", "arithmetic-generation"),
            "arithmetic",
            {
                "PYTHONSAFEPATH": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            },
            ("-c", str(ini), "-p", "no:cacheprovider", f"--confcutdir={root}"),
        ),
    )
    (unit,) = confirm_independent_file_collection(
        root, (source,), workers, collection_timeout=15, collection_cwd=private
    )
    assert unit.source == source
    assert unit.portable_ids == unit.display_ids == ("test_arithmetic.py::test_square",)
