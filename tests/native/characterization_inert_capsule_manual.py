"""Explicit host namespace qualification; execute with pytest on this file."""

from pathlib import Path

import pytest


def test_bare_linux_root_mounts_only_sealed_inert_inputs(tmp_path: Path) -> None:
    import os
    import subprocess
    import sys

    if sys.platform != "linux" or os.uname().machine != "x86_64":
        pytest.fail("Explicit qualification requires Linux x86-64 with namespaces")
    if not all(Path(f"/usr/bin/{name}").is_file() for name in ("unshare", "bwrap", "cc")):
        pytest.fail("Explicit qualification requires /usr/bin/unshare, bwrap and cc")
    if subprocess.run(
        ["/usr/bin/unshare", "--user", "--map-root-user", "--net", "/usr/bin/true"],
        check=False,
        capture_output=True,
    ).returncode:
        pytest.fail("Host cannot create user/network namespaces; launcher not qualified")

    from pkcs11_check.core.characterization.disposable_sandbox import _rehearse

    marker = Path(__file__).with_name("characterization_inert_capsule.c")
    stub = tmp_path / "inert-program"
    build = subprocess.run(
        ["/usr/bin/cc", "-static", "-O2", str(marker), "-o", str(stub)],
        check=False,
        capture_output=True,
    )
    assert build.returncode == 0, build.stderr.decode(errors="replace")
    assert _rehearse(stub.read_bytes()) == b"isolated inert capsule confirmed\n"
