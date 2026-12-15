"""F8 pin: crash/hang dispositions precede capability markers.

The threaded-digest child prints ``SKIP_NO_SHA256`` and exits 0 when
SHA-256 is unadvertised. A child that prints the marker and then
crashes during shutdown must classify as crash, never as skipped --
crash precedence over capability markers.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases import test_threading as threading_mod


class _CrashSentinelError(Exception):
    def __init__(self, label: str) -> None:
        super().__init__(label)
        self.label = label


class _HangSentinelError(Exception):
    pass


class _UnexpectedSkipError(Exception):
    """A capability skip escaped where the pin expected a verdict.

    Deliberately NOT an AssertionError: the substring regression pin
    expects the production completion assert (AssertionError), so a
    restored substring match -- which skips -- must fail that pin
    with this distinct type instead of satisfying it.
    """


def _run(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    rc: int | None,
    stdout: str,
    expect_skip: bool = False,
) -> None:
    def _fake_classify(*args: Any, **kwargs: Any) -> None:
        raise _CrashSentinelError(str(kwargs.get("label", args[0] if args else "?")))

    def _fake_fail_as(*args: Any, **kwargs: Any) -> None:
        raise _HangSentinelError(str(kwargs.get("label", args[0] if args else "?")))

    monkeypatch.setattr(threading_mod, "_mint_throwaway_token", lambda *_a, **_k: None)
    monkeypatch.setattr(
        threading_mod,
        "_run_threaded_workload",
        lambda *_a, **_k: (rc, stdout, ""),
    )
    monkeypatch.setattr(threading_mod, "classify", _fake_classify)
    monkeypatch.setattr(threading_mod, "fail_as", _fake_fail_as)
    try:
        threading_mod.TestConcurrentUnderOSLocking().test_concurrent_workload_os_locking(
            object(), "digest", tmp_path
        )
    except BaseException as exc:
        # Unless the pin explicitly expects the clean-exit skip, an
        # escaping skip fails loudly -- never record the regression
        # test itself as skipped.
        if not expect_skip and type(exc).__name__ == "Skipped":
            raise _UnexpectedSkipError(f"capability marker escaped as skip: {exc}") from exc
        raise


def test_marker_then_crash_is_crash_not_skip(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with pytest.raises(_CrashSentinelError) as excinfo:
        _run(monkeypatch, tmp_path, rc=-11, stdout="SKIP_NO_SHA256")
    assert excinfo.value.label.startswith("threading:digest")


def test_marker_then_hang_is_hang_not_skip(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    with pytest.raises(_HangSentinelError):
        _run(monkeypatch, tmp_path, rc=None, stdout="SKIP_NO_SHA256")


def test_marker_on_clean_exit_still_skips(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    with pytest.raises(BaseException) as excinfo:
        _run(monkeypatch, tmp_path, rc=0, stdout="SKIP_NO_SHA256", expect_skip=True)
    assert type(excinfo.value).__name__ == "Skipped"


def test_nonzero_exit_with_ok_text_fails(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """R3-F7: ``OK`` text on a nonzero exit is not a pass."""
    with pytest.raises(AssertionError):
        _run(monkeypatch, tmp_path, rc=1, stdout="OK")


def test_marker_substring_extra_is_not_a_skip(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """R3-F7: markers match whole protocol lines only. The expected
    outcome is the production completion assert -- a restored
    substring match would skip instead (converted by _run to
    _UnexpectedSkipError, which fails this pin)."""
    with pytest.raises(AssertionError, match="OK"):
        _run(monkeypatch, tmp_path, rc=0, stdout="SKIP_NO_SHA256_extra")


def test_not_ok_line_is_not_a_pass(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """R3-F7/R5: whole-line OK matching -- ``NOT_OK`` must not pass."""
    with pytest.raises(AssertionError, match="OK"):
        _run(monkeypatch, tmp_path, rc=0, stdout="NOT_OK")
