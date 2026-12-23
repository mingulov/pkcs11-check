"""The same-session probes notice a C_SetOperationState that restores nothing."""

from __future__ import annotations

import ctypes
import hashlib
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases._probes import operation_state


class _Module:
    """A digest and a chaining cipher whose running state is one byte string."""

    def __init__(self, restores: bool) -> None:
        self.restores = restores
        self.data = b""

    def _start(self, *_args: Any) -> int:
        self.data = b""
        return ck.CKR_OK

    C_DigestInit = C_EncryptInit = _start

    def C_GenerateKey(self, *_args: Any) -> int:  # noqa: N802
        return ck.CKR_OK

    def C_DigestUpdate(self, _sh: int, part: Any, length: Any) -> int:  # noqa: N802
        self.data += bytes(part[: length.value])
        return ck.CKR_OK

    def C_DigestFinal(self, _sh: int, out: Any, _length: Any) -> int:  # noqa: N802
        ctypes.memmove(out, hashlib.sha256(self.data).digest(), 32)
        return ck.CKR_OK

    def C_EncryptUpdate(  # noqa: N802
        self, _sh: int, part: Any, length: Any, out: Any, out_len: Any
    ) -> int:
        self.data += bytes(part[: length.value])
        ctypes.memmove(out, hashlib.sha256(self.data).digest()[:16], 16)
        out_len._obj.value = 16
        return ck.CKR_OK

    def C_EncryptFinal(self, _sh: int, _out: Any, out_len: Any) -> int:  # noqa: N802
        out_len._obj.value = 0
        return ck.CKR_OK

    def C_GetOperationState(self, _sh: int, out: Any, length: Any) -> int:  # noqa: N802
        if out is None:
            length._obj.value = len(self.data)
        else:
            ctypes.memmove(out, self.data, len(self.data))
        return ck.CKR_OK

    def C_SetOperationState(  # noqa: N802
        self, _sh: int, state: Any, length: Any, *_keys: Any
    ) -> int:
        if self.restores:
            self.data = bytes(state[: length.value])
        return ck.CKR_OK


@pytest.mark.parametrize("restores", [True, False], ids=["restores", "does-nothing"])
@pytest.mark.parametrize("probe", ["_run_digest_same_session", "_run_encrypt_same_session"])
def test_a_restore_that_does_nothing_changes_the_result(
    capsys: pytest.CaptureFixture[str], probe: str, restores: bool
) -> None:
    getattr(operation_state, probe)(SimpleNamespace(raw=_Module(restores), sh=1), {})
    lines = capsys.readouterr().out.splitlines()
    fields = dict(line.split(":", 1) for line in lines if ":" in line)
    assert "STATE_RESTORED" in lines
    assert (fields["RESTORED"] == fields["REFERENCE"]) is restores
