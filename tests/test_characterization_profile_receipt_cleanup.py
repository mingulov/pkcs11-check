"""Regression for partial private owner receipt output; no module execution."""

from pathlib import Path

import pytest


def test_receipt_write_failure_removes_only_the_file_we_created(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.core.characterization import disposable_admission as admission

    module = tmp_path / "inert-module"
    module.write_bytes(b"synthetic bytes, not executable")
    target = tmp_path / "receipt.json"
    existing = tmp_path / "other.json"
    existing.write_bytes(b"keep this exact predecessor")
    fdopen = admission.os.fdopen

    class InterruptedWrite:
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.handle.close()

        def write(self, value: bytes) -> None:
            self.handle.write(value[:12])
            self.handle.flush()
            raise OSError("synthetic disk write failure")

    def interrupted(fd, mode):
        handle = fdopen(fd, mode)
        return InterruptedWrite(handle) if mode == "wb" else handle

    monkeypatch.setattr(admission.os, "fdopen", interrupted)
    with pytest.raises(admission.AdmissionError, match="new private"):
        admission.create_disposable_receipt(target, module=module, slot=0, interface="auto")
    assert not target.exists()
    with pytest.raises(admission.AdmissionError, match="new private"):
        admission.create_disposable_receipt(existing, module=module, slot=0, interface="auto")
    assert existing.read_bytes() == b"keep this exact predecessor"
