"""S054: doctor observes each corpus source separately."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from pkcs11_check.cli import doctor_cmd
from pkcs11_check.cli.doctor_cmd import _corpus_state
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest

needs_posix = pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")


def test_missing_dir(tmp_path: Path) -> None:
    assert _corpus_state(tmp_path / "absent") == "missing"


def test_empty_dir_is_not_fetched(tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    assert _corpus_state(tmp_path / "empty") == "empty"


def test_nested_local_file_found(tmp_path: Path) -> None:
    sub = tmp_path / "corpus" / "sub"
    sub.mkdir(parents=True)
    (sub / "v.json").write_text("{}", encoding="utf-8")
    assert _corpus_state(tmp_path / "corpus") == "local files found"


def test_regular_file_path_is_unknown(tmp_path: Path) -> None:
    f = tmp_path / "file"
    f.write_text("x", encoding="utf-8")
    assert _corpus_state(f) == "unknown"


def test_unreadable_root_is_unknown_not_missing() -> None:
    """Tier-2 R1 F9: a stat refusal is unreadable, never missing/crash."""

    class _Unstatable:
        def stat(self, **kwargs: object) -> object:
            raise PermissionError("denied")

    assert _corpus_state(_Unstatable()) == "unknown"  # type: ignore[arg-type]


def test_unreadable_child_dir_is_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tier-2 R1 F9: a scan gap the scan cannot close is never empty."""
    root = tmp_path / "corpus"
    sub = root / "sub"
    sub.mkdir(parents=True)
    real_iterdir = Path.iterdir

    def _guarded(self: Path) -> object:
        if self == sub:
            raise PermissionError("denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", _guarded)
    assert _corpus_state(root) == "unknown"


@needs_posix
def test_dangling_link_does_not_block_empty(tmp_path: Path) -> None:
    """Proven-absent entries (dangling links) are ignored, not unreadable."""
    root = tmp_path / "corpus"
    root.mkdir()
    (root / "gone").symlink_to(root / "absent-target")
    assert _corpus_state(root) == "empty"


def test_path_through_a_file_is_missing(tmp_path: Path) -> None:
    """ENOTDIR addresses nothing: missing, same as absent."""
    f = tmp_path / "file"
    f.write_text("x", encoding="utf-8")
    assert _corpus_state(f / "sub") == "missing"


def _ok_manifest() -> CapabilityManifest:
    return CapabilityManifest(
        status="ok",
        module_path="m.so",
        requested_interface="auto",
        interface_version="3.0",
        slot_index=0,
        slot_count=2,
        mechanisms=["CKM_AES_CBC"],
        token_flags=0,
        error=None,
    )


def test_doctor_reports_each_corpus_separately(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # CLI-level wire-up: wycheproof present, acvp missing, KAT dir present.
    # One missing source must never claim another suite's state, and the
    # old blanket "vector data" verdict must be gone (revert-detecting).
    mod = tmp_path / "m.so"
    mod.write_bytes(b"\x7fELF")
    wych = tmp_path / "wych"
    (wych / "sub").mkdir(parents=True)
    (wych / "sub" / "v.json").write_text("{}", encoding="utf-8")
    kat = tmp_path / "kat"
    kat.mkdir()
    monkeypatch.setattr(doctor_cmd, "run_preflight_subprocess", lambda *a, **k: _ok_manifest())
    monkeypatch.setattr(doctor_cmd, "run_login_probe_subprocess", lambda *a, **k: LoginProbe("ok"))
    import pkcs11_check.testcases.data as data

    monkeypatch.setattr(data, "WYCHEPROOF_DIR", wych)
    monkeypatch.setattr(data, "ACVP_DIR", tmp_path / "absent-acvp")
    monkeypatch.setattr(data, "KAT_DIR", kat)
    doctor_cmd.doctor_command(module=mod, interface="auto", slot=0, pin="1234", timeout=10)
    out = capsys.readouterr().out
    assert "vector data (bundled KAT)" in out
    assert "wycheproof corpus" in out and "local files found" in out
    assert "acvp corpus" in out and "not fetched" in out
    assert "fetched (Wycheproof + ACVP present)" not in out
    assert "KAT/Wycheproof/ACVP suites will be skipped" not in out


def test_doctor_marks_empty_corpus_as_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # An empty directory is not a successful fetch: skipped mark, own suite.
    mod = tmp_path / "m.so"
    mod.write_bytes(b"\x7fELF")
    empty = tmp_path / "empty-acvp"
    empty.mkdir()
    monkeypatch.setattr(doctor_cmd, "run_preflight_subprocess", lambda *a, **k: _ok_manifest())
    monkeypatch.setattr(doctor_cmd, "run_login_probe_subprocess", lambda *a, **k: LoginProbe("ok"))
    import pkcs11_check.testcases.data as data

    monkeypatch.setattr(data, "WYCHEPROOF_DIR", tmp_path / "absent-wych")
    monkeypatch.setattr(data, "ACVP_DIR", empty)
    monkeypatch.setattr(data, "KAT_DIR", tmp_path / "absent-kat")
    doctor_cmd.doctor_command(module=mod, interface="auto", slot=0, pin="1234", timeout=10)
    out = capsys.readouterr().out
    assert "empty directory — its suite will be skipped" in out
    assert "bundled KAT directory missing" in out
