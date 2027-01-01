"""A test process and a helper process load only what they use: a run starts hundreds of them."""

from __future__ import annotations

import subprocess
import sys

import pytest

HEAVY = ("_pytest", "pydantic", "pydantic_settings", "rich")


def _loaded(code: str) -> set[str]:
    done = subprocess.run(
        [sys.executable, "-c", f"{code}\nimport sys\nprint(*sys.modules)"],
        capture_output=True,
        encoding="utf-8",
        check=True,
    )
    return set(done.stdout.split())


@pytest.mark.parametrize(
    "probe",
    [
        "_process_worker",
        "api_boundary",
        "arithmetic_overflow",
        "ckr_raw_buffer",
        "digest_length",
        "ffi_length",
        "pqc_import",
        "random_length",
        "several_processes",
    ],
)
def test_a_helper_process_loads_no_test_framework(probe: str) -> None:
    loaded = _loaded(f"import pkcs11_check.testcases._probes.{probe}")

    assert loaded.isdisjoint(HEAVY)


def test_the_plugin_loads_no_library_for_the_settings() -> None:
    loaded = _loaded("import pytest, pkcs11_check.plugin")

    assert loaded.isdisjoint({"pydantic", "pydantic_settings", "rich"})


def test_pytest_is_there_when_a_helper_uses_it() -> None:
    code = (
        "import pkcs11_check.testcases._probes\n"
        "import pytest\n"
        "assert '_pytest' not in sys.modules\n"
        "@pytest.fixture(scope='session')\n"
        "def given(): return 5\n"
        "assert given() == 5\n"
        "assert '_pytest' not in sys.modules\n"
        "try:\n"
        "    pytest.skip('why')\n"
        "except BaseException as exc:\n"
        "    assert type(exc).__name__ == 'Skipped'\n"
        "import pytest as real\n"
        "assert real.skip is pytest.skip and real.__version__\n"
    )
    assert "_pytest" in _loaded(f"import sys\n{code}")
