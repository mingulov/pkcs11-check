"""Provider-free native checks of the inert capsule parent-to-worker channel."""

from __future__ import annotations

import errno
import json
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from rich.text import Text
from typer.testing import CliRunner

from pkcs11_check.cli.app import app
from pkcs11_check.core.characterization import disposable_transport as transport

_fcntl = pytest.importorskip("fcntl")
pytestmark = pytest.mark.skipif(
    sys.platform != "linux",
    reason="Linux sealed memfd rehearsal",
)


def _plain_message(output: str) -> str:
    # Rich styles option flags and can wrap a phrase inside its error panel.
    plain = Text.from_ansi(output).plain.replace("│", " ")
    return " ".join(plain.split())


@contextmanager
def _directory(path: Path) -> Iterator[int]:
    path.mkdir(mode=0o700)
    handle = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield handle
    finally:
        os.close(handle)


def test_native_capsule_transport_uses_no_provider() -> None:
    runner = CliRunner()
    result = runner.invoke(app, ["characterize", "--disposable", "--check-transport"])
    assert result.exit_code == 0, result.output
    assert "same-instance synthetic transport verified" in result.output
    assert "execution remains held" in result.output


def test_real_file_seals_do_not_depend_on_python_exporting_constants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for symbol in (
        "F_ADD_SEALS",
        "F_GET_SEALS",
        "F_SEAL_GROW",
        "F_SEAL_SHRINK",
        "F_SEAL_WRITE",
        "F_SEAL_SEAL",
    ):
        monkeypatch.delattr(_fcntl, symbol, raising=False)
    result = CliRunner().invoke(app, ["characterize", "--disposable", "--check-transport"])
    assert result.exit_code == 0, result.output
    assert "execution remains held" in result.output


@pytest.mark.parametrize(
    "args",
    [
        ["--check-transport"],
        ["--disposable", "--check-transport", "--module", "never-created.so"],
        ["--disposable", "--check-transport", "--list"],
        ["--disposable", "--check-transport", "--slot", "1"],
    ],
)
def test_native_checks_never_mix_synthetic_and_provider_modes(args: list[str]) -> None:
    result = CliRunner().invoke(app, ["characterize", *args])
    assert result.exit_code == 2, result.output
    assert "Transport check accepts only --disposable" in _plain_message(result.output)
    assert "verified" not in result.output


def test_swapped_directory_and_reused_state_are_refused(tmp_path: Path) -> None:
    source, target = tmp_path / "origin", tmp_path / "replacement"
    with _directory(source) as first, _directory(target) as other:
        proof, nonce = transport._issue(first)
        try:
            with pytest.raises(transport.CapsuleTransportError, match="capsule identity"):
                transport._worker(proof, other)
            assert not list(target.iterdir())
            transport._worker(proof, first)
            assert (source / transport._MARKER).read_text() == nonce
            with pytest.raises(transport.CapsuleTransportError, match="reused or changed"):
                transport._worker(proof, first)
        finally:
            os.close(proof)


def test_unsealed_and_wrong_namespace_proof_both_refused(tmp_path: Path) -> None:
    with _directory(tmp_path / "state") as state:
        proof = os.memfd_create("unsealed", os.MFD_ALLOW_SEALING)
        try:
            with pytest.raises(transport.CapsuleTransportError, match="not sealed"):
                transport._worker(proof, state)
        finally:
            os.close(proof)
        reported = transport._identity(state)
        reported["namespaces"]["mnt"] = "mnt:[0]"
        proof = transport._sealed(
            json.dumps(
                {"scope": transport._SCOPE, "nonce": "0" * 64, "identity": reported}
            ).encode()
        )
        try:
            with pytest.raises(transport.CapsuleTransportError, match="capsule identity"):
                transport._worker(proof, state)
        finally:
            os.close(proof)
        assert not os.listdir(state)


def test_kernel_seals_prevent_writing_growing_and_shrinking() -> None:
    payload = b"inert proof"
    fd = transport._sealed(payload)
    try:
        # Independent of the production constants: Linux's F_GET_SEALS;
        # immutable seal set, plus no shrinking, growing, or writes.
        assert _fcntl.fcntl(fd, 1034) & 0xF == 0xF
        with pytest.raises(OSError) as write:
            os.pwrite(fd, b"x", 0)
        with pytest.raises(OSError) as grow:
            os.ftruncate(fd, len(payload) + 1)
        with pytest.raises(OSError) as shrink:
            os.ftruncate(fd, len(payload) - 1)
        assert {write.value.errno, grow.value.errno, shrink.value.errno} == {errno.EPERM}
        assert os.pread(fd, len(payload), 0) == payload
    finally:
        os.close(fd)


def test_kernel_refusal_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def unsupported_add(fd: int, cmd: int, arg: int = 0) -> int:
        assert cmd == 1033  # Linux's F_ADD_SEALS.
        raise OSError(errno.EINVAL, "synthetic unsupported kernel error")

    monkeypatch.setattr(_fcntl, "fcntl", unsupported_add)
    result = CliRunner().invoke(app, ["characterize", "--disposable", "--check-transport"])
    assert result.exit_code == 2, result.output
    assert "unavailable on this host" in _plain_message(result.output)
    assert "verified" not in result.output
