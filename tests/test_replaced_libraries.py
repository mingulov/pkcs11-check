"""A module that gets another library in our processes than it has alone is not tested as it is."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core import module_facts, replaced_libraries
from tests._native_cc import native_compiler

SYSTEM_PYTHON = "/usr/bin/python3"
_LOADED = (
    "import hashlib, sys; "
    "sys.exit(not any('/libcrypto.so.3' in line for line in open('/proc/self/maps')))"
)


def _system_python_shares_openssl() -> bool:
    if sys.platform != "linux" or not Path(SYSTEM_PYTHON).exists():
        return False
    return subprocess.run([SYSTEM_PYTHON, "-c", _LOADED], check=False).returncode == 0


@pytest.fixture
def module(tmp_path: Path) -> Path:
    """A module with its own ``libcrypto.so.3``, which its ``RPATH`` names."""
    compiler = native_compiler()
    if compiler is None or sys.platform != "linux":
        pytest.skip("needs a C compiler on Linux")
    own, library = tmp_path / "own", tmp_path / "libmodule.so"
    own.mkdir()
    (tmp_path / "own.c").write_text("int own(void) { return 1; }\n", encoding="utf-8")
    (tmp_path / "module.c").write_text(
        "int own(void);\nint module(void) { return own(); }\n", encoding="utf-8"
    )
    build = [compiler, "-shared", "-fPIC", "-o"]
    name = own / "libcrypto.so.3"
    subprocess.run(
        [*build, name, "-Wl,-soname,libcrypto.so.3", tmp_path / "own.c"], check=True, timeout=60
    )
    subprocess.run(
        [*build, library, tmp_path / "module.c", name, f"-Wl,-rpath,{own}"], check=True, timeout=60
    )
    return library


@pytest.mark.skipif(not _system_python_shares_openssl(), reason="no Python with a shared OpenSSL")
def test_the_openssl_of_python_takes_the_place_of_the_own_one(
    module: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "executable", SYSTEM_PYTHON)
    told: list[str] = []
    facts = replaced_libraries.told(module, told.append)
    (one,) = facts["replaced_libraries"]
    assert one["own"].endswith("/own/libcrypto.so.3")
    assert one["used"].endswith("/libcrypto.so.3") and one["used"] != one["own"]
    assert one["own"] in told[0] and one["used"] in told[0] and "--managed-python" in told[0]
    assert module_facts.decoded(facts) == facts


def test_nothing_is_said_when_nothing_is_wrong(tmp_path: Path) -> None:
    told: list[str] = []
    for name in ("/lib/x86_64-linux-gnu/libz.so.1", str(tmp_path / "missing.so")):
        assert replaced_libraries.told(Path(name), told.append) == {}
    assert not told


@pytest.mark.parametrize(
    ("alone", "ours", "found"),
    [
        # Fedora has the whole version in the name of the file.
        (["/own/libcrypto.so.3"], ["/usr/lib64/libcrypto.so.3.2.1"], True),
        (["/own/libcrypto.so.1.1"], ["/usr/lib/libcrypto.so.3"], False),
        (["/own/libcrypto.so.3"], ["/own/libcrypto.so.3", "/usr/lib/libcrypto.so.3"], False),
        (["/own/libbotan-3.so.5"], ["/usr/lib/libcrypto.so.3"], False),
    ],
)
def test_only_another_file_for_the_same_name_counts(
    alone: list[str], ours: list[str], found: bool
) -> None:
    expected: list[Any] = [{"own": alone[0], "used": ours[0]}] if found else []
    assert replaced_libraries._replaced(alone, ours) == expected


def test_a_copy_of_the_same_library_is_no_other_one(tmp_path: Path) -> None:
    paths = [tmp_path / name / "libcrypto.so.3" for name in ("own", "system")]
    for path in paths:
        path.parent.mkdir()
        path.write_bytes(b"the same")
    assert not replaced_libraries._replaced([str(paths[0])], [str(paths[1])])


def test_the_name_of_a_person_stays_out(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HOME", "USERPROFILE"):  # the second one on Windows
        monkeypatch.setenv(name, "/home/someone")
    assert replaced_libraries._replaced(
        ["/home/someone/own/libcrypto.so.3"], ["/usr/lib/libcrypto.so.3"]
    ) == [{"own": "~/own/libcrypto.so.3", "used": "/usr/lib/libcrypto.so.3"}]
