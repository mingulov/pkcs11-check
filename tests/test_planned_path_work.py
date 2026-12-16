"""Path-work budget: keep one live owner lookup per row, not per selector group."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.core.nodeids import _needs_fan_out_or_refusal
from pkcs11_check.core.test_selection import portable_nodeid


def test_repair_gate_checks_one_live_owner_per_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = [(f"test_math.py::test_pair[{i}]", str(tmp_path / "test_math.py")) for i in range(32)]
    real = Path.resolve
    observed: list[str] = []

    def track(path: Path, strict: bool = False) -> Path:
        observed.append(str(path))
        return real(path, strict=strict)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "resolve", track)
        assert not _needs_fan_out_or_refusal(rows)
    assert observed == [owner for _, owner in rows]


def test_gate_does_not_skip_late_owner_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = [
        ("test_math.py::test_pair", str(tmp_path / name))
        for name in ("left.py", "right.py", "last.py")
    ]
    real = Path.resolve

    def track(path: Path, strict: bool = False) -> Path:
        if path.name == "last.py":
            raise OSError("last row")
        return real(path, strict=strict)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "resolve", track)
        with pytest.raises(OSError, match="last row"):
            _needs_fan_out_or_refusal(rows)


def test_portable_literal_reuses_only_this_rows_validated_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path.resolve()
    target = root / "test_math.py"
    target.touch()
    real = Path.resolve
    visits = []

    def track(path: Path, strict: bool = False) -> Path:
        if path == target:
            visits.append(path)
        return real(path, strict=strict)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "resolve", track)
        for i in range(8):
            node = rf"test_math.py::test_pair[{i}::a\b]"
            assert portable_nodeid(target.name, node, testcases_root=root) == node
    assert len(visits) == 8
    target.unlink()
    with pytest.raises(ValueError, match="regular file"):
        portable_nodeid(target.name, "test_math.py::test_pair[9]", testcases_root=root)
