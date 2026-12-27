"""PKCS#11 v3.2 section 5.2: a module may name somewhat more than the output needs.

That holds for a length query and for ``CKR_BUFFER_TOO_SMALL``, which comes with "at least the
number of bytes needed". Neither may name less, and ``CKR_OK`` for a buffer is exact.
"""

from __future__ import annotations

import ctypes
import hashlib
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.compliance import get_notes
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
        (40, 40, 24, None),
        (24, 40, 24, None),
        (40, 24, 40, pytest.fail.Exception),
        (24, 1, 24, pytest.fail.Exception),
        (24 + 100_000, 24, 24, pytest.xfail.Exception),
        (24, 24 + 100_000, 24, pytest.xfail.Exception),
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
    with pytest.raises(pytest.fail.Exception, match="retry .* gave a wrong output"):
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
        (31, 32, pytest.fail.Exception),
        (0, 32, pytest.fail.Exception),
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
    wrong = {31: "at least 32 bytes", 0: "at least 32 bytes", 1_000_000: "32 bytes"}.get(query)
    assert shown == ([(f"{query} bytes", [wrong])] if wrong else [])


_NAMED = [
    (32, None),
    (48, None),  # some tokens know the exact length only at the end
    (31, pytest.fail.Exception),
    (1, pytest.fail.Exception),
    (1_000_000, pytest.xfail.Exception),
]


@pytest.mark.parametrize(("named", "verdict"), _NAMED)
@pytest.mark.parametrize(
    ("test", "message"),
    [
        (
            "test_digest_final_buffer_too_small_then_correct",
            b"buffer-edge-case-test-vector",
        ),
        (
            "test_digest_final_preserves_state_across_multiple_retries",
            b"retry-state-preservation",
        ),
    ],
)
def test_digest_final_with_a_small_buffer(
    monkeypatch: pytest.MonkeyPatch, test: str, message: bytes, named: int, verdict: Any
) -> None:
    def digest_final(_sh: int, out: Any, length: Any) -> int:
        if length._obj.value < 32:
            length._obj.value = named
            return int(CKR_BUFFER_TOO_SMALL)
        length._obj.value = 32
        ctypes.memmove(out, hashlib.sha256(message).digest(), 32)
        return int(CKR_OK)

    raw = SimpleNamespace(
        C_DigestInit=lambda *_a: 0, C_DigestUpdate=lambda *_a: 0, C_DigestFinal=digest_final
    )
    monkeypatch.setattr(buffers, "skip_unless_mechanism_flag", lambda *_a: None)
    session = SimpleNamespace(raw=raw, sh=CK_ULONG(1), has_mechanism=lambda _n: True)
    run = getattr(buffers.TestOutputBufferEdgeCases(), test)
    if verdict is None:
        run(session)
    else:
        with pytest.raises(verdict):
            run(session)


@pytest.mark.parametrize(
    ("probe", "test", "needed", "retried"),
    [
        ("digest", "TestBufferTooSmall.test_digest_buffer_too_small", 32, 32),
        ("encrypt", "TestBufferTooSmall.test_encrypt_buffer_too_small", 16, None),
        ("sign", "TestBufferTooSmall.test_sign_buffer_too_small", 256, 256),
        (
            "decrypt",
            "TestDecryptBufferTooSmallGuards."
            "test_aes_cbc_pad_decrypt_buffer_too_small_preserves_guard_and_retries",
            14,
            14,
        ),
    ],
)
@pytest.mark.parametrize(
    ("above", "verdict"),
    [
        (0, None),
        (16, None),
        (-1, pytest.fail.Exception),
        (100_000, pytest.xfail.Exception),
    ],
)
def test_the_raw_probes(
    monkeypatch: pytest.MonkeyPatch,
    probe: str,
    test: str,
    needed: int,
    retried: int | None,
    above: int,
    verdict: Any,
) -> None:
    """The count that comes with CKR_BUFFER_TOO_SMALL; the retry gives the exact length."""
    printed = [
        f"CKR:{int(CKR_BUFFER_TOO_SMALL):#010x}",
        f"INITIAL_COUNT:{needed}",
        f"RETURNED_COUNT:{needed + above}",
        "GUARD_OVERWRITTEN:0",
    ]
    if retried is not None:
        printed += ["RETRY_CKR:0x00000000", f"RETRY_LENGTH:{retried}", "RETRY_OUTPUT_CORRECT:1"]
    output = "\n".join([*printed, "OK", ""])
    monkeypatch.setattr(raw_buffer, "_run_probe", lambda *_a, **_k: (0, output, ""))
    name, method = test.split(".")
    run = getattr(getattr(raw_buffer, name)(), method)
    if verdict is None:
        run(None)
    else:
        with pytest.raises(verdict):
            run(None)


@pytest.mark.parametrize(
    ("named", "retried", "verdict"),
    [
        (16, 16, None),
        (48, 16, None),
        (16, 32, pytest.fail.Exception),
        (100_000, 16, pytest.xfail.Exception),
    ],
)
@pytest.mark.parametrize("step", ["encrypt_final", "decrypt_final"])
def test_the_end_of_an_operation(
    monkeypatch: pytest.MonkeyPatch, step: str, named: int, retried: int, verdict: Any
) -> None:
    output = (
        f"CKR:{int(CKR_BUFFER_TOO_SMALL):#010x}\nRETURNED_COUNT:{named}\nGUARD_OVERWRITTEN:0\n"
        f"NEEDED:{named}\nRETRY_USABLE:1\nRETRY_CKR:0x00000000\nRETRY_LENGTH:{retried}\n"
        "RETRY_OUTPUT_CORRECT:1\nOK\n"
    )
    monkeypatch.setattr(raw_buffer, "_run_probe", lambda *_a, **_k: (0, output, ""))
    test = f"test_aes_cbc_pad_{step}_buffer_too_small_preserves_guard_and_retries"
    run = getattr(raw_buffer.TestDecryptBufferTooSmallGuards(), test)
    if verdict is None:
        run(None)
    else:
        with pytest.raises(verdict):
            run(None)


@pytest.mark.parametrize(
    ("version", "named", "noted"),
    [
        ("2.40", 48, True),
        ("3.0", 48, True),
        # The newer text allows it, and an unknown edition proves nothing.
        ("3.1", 48, False),
        ("3.2", 48, False),
        (None, 48, False),
        ("unknown", 48, False),
        ("2.40", 32, False),
    ],
)
def test_a_longer_length_is_a_note_for_an_older_edition(
    version: str | None, named: int, noted: bool
) -> None:
    rs = SimpleNamespace(raw=SimpleNamespace(interface_version=version))
    before = len(get_notes())
    buffers._judge_length_after_a_small_buffer(rs, named, 32, "C_DigestFinal", "CKM_SHA256")
    added = [note.description for note in get_notes()[before:]]
    assert len(added) == noted
    if noted:
        assert f"the length {named} for 32 bytes. PKCS#11 {version} asks for the exact" in added[0]
