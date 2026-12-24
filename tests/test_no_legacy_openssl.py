"""Our process must not change what the module under test offers.

When first imported, ``cryptography`` loads OpenSSL's legacy provider into the default context
of the libcrypto it links. Where that is the system one (a source or distribution build), a
module in the same process then offers legacy algorithms that it does not offer on its own.
The package switches that off before anything can import ``cryptography``.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

_VARIABLE = "CRYPTOGRAPHY_OPENSSL_NO_LEGACY"
_SOURCES = Path(__file__).resolve().parents[1] / "src/pkcs11_check"

# Records the variable as it is when cryptography is first imported.
_RECORDER = f"""
import os, sys

class _Recorder:
    def find_spec(self, name, path=None, target=None):
        if name == "cryptography":
            sys.meta_path.remove(self)
            with open(os.environ["SEEN_FILE"], "a", encoding="utf-8") as stream:
                stream.write(repr(os.environ.get("{_VARIABLE}")) + "\\n")
        return None

sys.meta_path.insert(0, _Recorder())
"""


def _run(tmp_path: Path, args: list[str], value: str | None = None) -> str:
    """Run a fresh interpreter and return the recorded values."""
    (tmp_path / "sitecustomize.py").write_text(_RECORDER, encoding="utf-8")
    seen = tmp_path / "seen.txt"
    env = {key: item for key, item in os.environ.items() if key != _VARIABLE}
    env["SEEN_FILE"] = str(seen)
    env["PYTHONPATH"] = str(tmp_path)
    if value is not None:
        env[_VARIABLE] = value
    result = subprocess.run(
        [sys.executable, *args],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        encoding="utf-8",
        timeout=120,
    )
    assert seen.exists(), f"cryptography was not imported:\n{result.stdout}\n{result.stderr}"
    return seen.read_text(encoding="utf-8")


def _spawn_script(tmp_path: Path) -> list[str]:
    """A multiprocessing child that gets our function and then imports cryptography."""
    script = tmp_path / "spawn.py"
    script.write_text(
        "import multiprocessing\n"
        "from pkcs11_check.cli.info_cmd import info_command as _ours\n"
        "def child(ours):\n"
        "    import cryptography\n"
        "if __name__ == '__main__':\n"
        "    process = multiprocessing.get_context('spawn').Process(target=child, args=(_ours,))\n"
        "    process.start()\n"
        "    process.join()\n",
        encoding="utf-8",
    )
    return [str(script)]


@pytest.mark.parametrize(
    "kind",
    ["library", "cli", "pytest", "probe", "preflight", "spawn"],
)
def test_every_kind_of_process_sets_the_variable_first(tmp_path: Path, kind: str) -> None:
    test_file = tmp_path / "test_one.py"
    test_file.write_text("import cryptography\ndef test_one():\n    pass\n", encoding="utf-8")
    then_import = "; import cryptography"
    args = {
        "library": ["-c", "import pkcs11_check" + then_import],
        "cli": ["-c", "import pkcs11_check.cli.app" + then_import],
        "pytest": ["-m", "pytest", "-q", "-o", "addopts=", str(test_file)],
        "probe": ["-c", "import pkcs11_check.testcases._probes.output_length" + then_import],
        "preflight": ["-c", "import pkcs11_check.core.preflight" + then_import],
        "spawn": _spawn_script(tmp_path),
    }[kind]
    assert set(_run(tmp_path, args).splitlines()) == {"'1'"}


@pytest.mark.parametrize("value", ["0", "", "1"])
def test_a_value_set_by_the_user_stays(tmp_path: Path, value: str) -> None:
    seen = _run(tmp_path, ["-c", "import pkcs11_check; import cryptography"], value)
    assert seen.splitlines() == [repr(value)]


def test_the_reference_calculations_work_without_the_legacy_provider(tmp_path: Path) -> None:
    """They must not quietly turn into skips; single DES is TripleDES with an 8-byte key."""
    script = (
        "import warnings; warnings.simplefilter('ignore')\n"
        "import pkcs11_check\n"
        "from cryptography.hazmat.primitives.ciphers import Cipher, modes\n"
        "from cryptography.hazmat.decrepit.ciphers import algorithms as old\n"
        "for cipher in (old.TripleDES, old.Camellia):\n"
        "    for size in ((8, 16, 24) if cipher is old.TripleDES else (16, 24, 32)):\n"
        "        Cipher(cipher(bytes(range(size))), modes.ECB()).encryptor().update(bytes(16))\n"
        "from cryptography.exceptions import UnsupportedAlgorithm\n"
        "try:\n"
        "    Cipher(old.ARC4(bytes(16)), None).encryptor()\n"
        "except UnsupportedAlgorithm:\n"
        "    print('legacy off')\n"
    )
    env = {key: item for key, item in os.environ.items() if key != _VARIABLE}
    result = subprocess.run(
        [sys.executable, "-c", script], env=env, capture_output=True, encoding="utf-8", timeout=120
    )
    assert result.stdout == "legacy off\n", result.stderr


def test_no_reference_calculation_needs_the_legacy_provider() -> None:
    """Any other cipher of ``decrepit`` needs the legacy provider, which we do not load."""
    used: set[str] = set()
    for path in _SOURCES.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and "decrepit" in (node.module or ""):
                for alias in node.names:
                    if alias.name == "algorithms":
                        modules.add(alias.asname or alias.name)
                    else:
                        used.add(alias.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                if node.value.id in modules:
                    used.add(node.attr)
    assert used == {"TripleDES", "Camellia"}
