"""PKCS#11 v3.2 section 5.2: a length query may name somewhat more than the output needs.

It must not name less, and once a buffer is given the reported length is exact.
"""

from __future__ import annotations

import ctypes
import hashlib
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.types_std import CK_ULONG, CKR_BUFFER_TOO_SMALL, CKR_OK
from pkcs11_check.testcases import test_buffers as buffers
from pkcs11_check.testcases._probes import ckr_raw_buffer as probe
from pkcs11_check.testcases.ckr import test_ckr_raw_buffer as raw_buffer


@pytest.mark.parametrize(
    ("query", "too_small", "final", "verdict"),
    [
        (24, 24, 24, None),
        (40, 24, 24, None),
        (24, 40, 40, pytest.fail.Exception),  # the query named too little
        (40, 40, 24, pytest.fail.Exception),  # with a buffer the length is exact
        (40, 24, 40, pytest.fail.Exception),
        (24, 1, 24, pytest.fail.Exception),
        (24 + 100_000, 24, 24, pytest.xfail.Exception),
    ],
)
@pytest.mark.parametrize(
    ("name", "test"),
    [
        ("wrap", "test_wrap_key_buffer_too_small_preserves_guard"),
        ("state", "test_get_operation_state_buffer_too_small_preserves_guard"),
    ],
)
def test_probe_and_verdict(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
    test: str,
    query: int,
    too_small: int,
    final: int,
    verdict: Any,
) -> None:
    answers = iter([(query, CKR_OK), (too_small, CKR_BUFFER_TOO_SMALL), (final, CKR_OK)])

    def output(*args: Any) -> int:
        args[-1]._obj.value, rv = next(answers)
        return int(rv)

    def generate(*args: Any) -> int:
        args[-1]._obj.value = 1
        return 0

    raw = SimpleNamespace(
        C_GenerateKey=generate,
        C_WrapKey=output,
        C_GetOperationState=output,
        C_DigestInit=lambda *_a: 0,
        C_DigestUpdate=lambda *_a: 0,
        C_DestroyObject=lambda *_a: 0,
    )
    handler = f"_{'wrap_key' if name == 'wrap' else 'get_operation_state'}_buffer_too_small"
    getattr(probe, handler)(SimpleNamespace(raw=raw, sh=1))
    printed = capsys.readouterr().out
    monkeypatch.setattr(raw_buffer, "_run_probe", lambda *_a, **_k: (0, printed, ""))
    run = getattr(raw_buffer.TestByteOutputBufferTooSmallGuards(), test)
    if verdict is None:
        run(None)
    else:
        with pytest.raises(verdict):
            run(None)


def test_a_consistent_but_wrong_length_of_the_wrapped_key_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """RFC 3394 wraps a 16-byte key to 24 bytes."""
    with pytest.raises(pytest.fail.Exception, match="RETRY_OUTPUT_CORRECT"):
        test_probe_and_verdict(
            monkeypatch,
            capsys,
            "wrap",
            "test_wrap_key_buffer_too_small_preserves_guard",
            32,
            32,
            32,
            None,
        )


@pytest.mark.parametrize(
    ("query", "final", "verdict"),
    [
        (32, 32, None),
        (48, 32, None),
        (31, 32, AssertionError),
        (0, 32, AssertionError),
        (48, 48, (AssertionError, pytest.fail.Exception)),
        (1_000_000, 32, pytest.xfail.Exception),
    ],
)
def test_digest_final(
    monkeypatch: pytest.MonkeyPatch, query: int, final: int, verdict: Any
) -> None:
    message = b"probe-null-buffer"

    def digest_final(_sh: int, out: Any, length: Any) -> int:
        length._obj.value = final if out else query
        if out:
            ctypes.memmove(out, hashlib.sha256(message).digest(), 32)
        return 0

    raw = SimpleNamespace(
        C_DigestInit=lambda *_a: 0, C_DigestUpdate=lambda *_a: 0, C_DigestFinal=digest_final
    )
    monkeypatch.setattr(buffers, "skip_unless_mechanism_flag", lambda *_a: None)
    session = SimpleNamespace(raw=raw, sh=CK_ULONG(1), has_mechanism=lambda _n: True)
    run = buffers.TestOutputBufferEdgeCases().test_digest_final_probe_null_buffer_returns_size
    if verdict is None:
        run(session)
    else:
        with pytest.raises(verdict):
            run(session)
    # A length is no return code, so it must not be shown as one.
    shown = [(r.actual_ckr, r.expected_ckr) for r in get_records() if r.reason != "crash"]
    assert shown == ([("1000000 bytes", ["32 bytes"])] if query == 1_000_000 else [])
