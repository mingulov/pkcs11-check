"""An ARM64 Python on Windows must not be given an x64 compiler."""

from __future__ import annotations

import pytest

from tests import _native_cc


@pytest.mark.parametrize(
    ("platform", "expected"),
    [("win-arm64", "/path/clang"), ("win-amd64", "/path/gcc"), ("linux-i686", "/path/gcc")],
)
def test_the_compiler_matches_the_interpreter(
    monkeypatch: pytest.MonkeyPatch, platform: str, expected: str
) -> None:
    targets = {"/path/gcc": "x86_64-w64-mingw32", "/path/clang": "aarch64-w64-windows-gnu"}
    monkeypatch.setattr(_native_cc.sysconfig, "get_platform", lambda: platform)
    monkeypatch.setattr(
        _native_cc.shutil, "which", lambda name: None if name == "cc" else f"/path/{name}"
    )
    monkeypatch.setattr(_native_cc, "_target", targets.__getitem__)
    assert _native_cc.native_compiler() == expected


def test_no_usable_compiler_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_native_cc.sysconfig, "get_platform", lambda: "win-arm64")
    monkeypatch.setattr(_native_cc.shutil, "which", lambda name: "/path/gcc")
    monkeypatch.setattr(_native_cc, "_target", lambda compiler: "x86_64-w64-mingw32")
    assert _native_cc.native_compiler() is None
