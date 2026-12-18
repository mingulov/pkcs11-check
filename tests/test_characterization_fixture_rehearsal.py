"""Provider-free functional probes for the disposable fixture launcher."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from rich.text import Text
from typer.testing import CliRunner

from pkcs11_check.cli.app import app

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="requires Linux descriptors")


def test_cli_runs_only_packaged_inert_node_and_does_not_open_ambient_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bait = tmp_path / "existing-token-store"
    bait.mkdir()
    foreign = bait / "belongs-to-another-run"
    foreign.write_bytes(b"do not read or change")
    monkeypatch.setenv("SOFTHSM2_CONF", str(bait))
    monkeypatch.setenv("PKCS11_MODULE", str(foreign))
    monkeypatch.setenv("PYTEST_ADDOPTS", "--not-a-valid-argument-in-the-child")
    monkeypatch.setenv("P11_PIN", "not-for-the-child")
    result = CliRunner().invoke(app, ["characterize", "--disposable", "--rehearse-fixture"])
    assert result.exit_code == 0, result.output
    assert "one synthetic fixture case executed; real disposable cases remain held" in result.output
    assert list(bait.iterdir()) == [foreign]
    assert foreign.read_bytes() == b"do not read or change"
    assert str(bait) not in result.output
    assert "not-for-the-child" not in result.output


@pytest.mark.parametrize(
    "extra",
    [["--module", "should-not-load.so"], ["--list"], ["--check-transport"]],
)
def test_rehearsal_does_not_accept_existing_provider_or_other_modes(extra: list[str]) -> None:
    result = CliRunner().invoke(app, ["characterize", "--disposable", "--rehearse-fixture", *extra])
    assert result.exit_code == 2
    plain = Text.from_ansi(result.output).plain.replace("│", " ")
    assert "Fixture rehearsal accepts only" in " ".join(plain.split())


def test_fixture_bootstrap_does_not_reuse_directory(tmp_path: Path) -> None:
    from pkcs11_check.core.characterization import disposable_rehearsal as rehearsal
    from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError

    root = tmp_path / "capsule"
    root.mkdir(mode=0o700)
    foreign = root / "foreign"
    foreign.write_bytes(b"untouched")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(CapsuleTransportError, match="not fresh"):
            rehearsal._issue(fd)
    finally:
        os.close(fd)
    assert list(root.iterdir()) == [foreign]
    assert foreign.read_bytes() == b"untouched"


def test_readback_rejects_forged_config_and_store_symlink(tmp_path: Path) -> None:
    from pkcs11_check.core.characterization import disposable_rehearsal as rehearsal
    from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError

    root = tmp_path / "capsule"
    root.mkdir(mode=0o700)
    foreign = tmp_path / "foreign"
    foreign.mkdir(mode=0o700)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        proof = rehearsal._issue(fd)
        try:
            config = root / "softhsm2.conf"
            expected = config.read_bytes()
            config.write_bytes(b"directories.tokendir = ../../outside\n")
            with pytest.raises(CapsuleTransportError, match="configuration"):
                rehearsal._consume(proof, fd)
            config.write_bytes(expected)
            (root / "tokens").rmdir()
            (root / "tokens").symlink_to(foreign, target_is_directory=True)
            with pytest.raises(CapsuleTransportError, match="prepared directory"):
                rehearsal._consume(proof, fd)
        finally:
            os.close(proof)
    finally:
        os.close(fd)
    assert not list(foreign.iterdir())


def test_worker_refuses_wrong_cwd_and_refuses_to_reuse_its_prepared_store(tmp_path: Path) -> None:
    import subprocess

    from pkcs11_check.core.characterization import disposable_rehearsal as rehearsal

    root = tmp_path / "capsule"
    root.mkdir(mode=0o700)
    wrong = tmp_path / "wrong"
    wrong.mkdir(mode=0o700)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        proof = rehearsal._issue(fd)
        try:

            def child(phase: str, cwd: Path) -> int:
                return subprocess.run(
                    rehearsal._worker_command(phase, proof, fd),
                    cwd=cwd,
                    env={"LC_ALL": "C", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"},
                    pass_fds=(proof, fd),
                    capture_output=True,
                    timeout=15,
                    check=False,
                ).returncode

            assert child("bootstrap", wrong) == 2
            assert not list(wrong.iterdir())
            assert not list((root / "tokens").iterdir())
            assert child("bootstrap", root) == 0
            assert child("bootstrap", root) == 2
            assert child("case", root) == 0
            assert child("case", root) != 0
            assert sorted(p.name for p in (root / "tokens").iterdir()) == [
                "inert-bootstrap",
                "inert-case-effect",
            ]
        finally:
            os.close(proof)
    finally:
        os.close(fd)


def test_rehearsal_cleans_private_store_after_case_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    from pkcs11_check.core import file_runner
    from pkcs11_check.core.characterization import disposable_rehearsal as rehearsal
    from pkcs11_check.core.characterization.disposable_transport import CapsuleTransportError

    observed: list[Path] = []

    def failed_case(
        cmd: list[str], *, cwd: Path, env: dict[str, str], pass_fds: tuple[int, ...], timeout: int
    ) -> tuple[int, str, str, dict[str, object]]:
        assert (cwd / "tokens" / "inert-bootstrap").is_file()
        assert cwd.stat().st_mode & 0o777 == 0o700
        assert len(pass_fds) == 2
        observed.append(cwd)
        return 1, "", "", {}

    monkeypatch.setattr(file_runner, "_run_subprocess_tee", failed_case)
    with pytest.raises(CapsuleTransportError, match="not admitted and executed"):
        rehearsal.rehearse()
    assert len(observed) == 1
    assert not observed[0].exists()
