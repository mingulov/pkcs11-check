"""L0 PR-A provenance: platform/run/receipts/build-file (issue #138).

Authority: docs/superpowers/plans/2026-12-03-issue138-results-provenance.md
(PR-A sections). No provider calls anywhere in this file except the two
SoftHSM smokes at the end (shape assertions only).
"""

from __future__ import annotations

import ctypes
import hashlib
import io
import json
import os
import platform as std_platform
import re
import stat
import struct
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import provenance as provenance_mod
from pkcs11_check.cli.app import app
from pkcs11_check.core._run_state import load_run_state, save_run_state
from pkcs11_check.core._run_units import FileRunState
from pkcs11_check.core.file_runner import (
    _build_isolated_json_payload,
    postprocess_jsonl_to_unified,
)
from pkcs11_check.core.merge import merge_results_payloads
from tests._plain_cli_runner import PlainCliRunner


def _empty_state() -> FileRunState:
    return FileRunState(units=[], fingerprint="test", results=[])


# ---------------------------------------------------------------------------
# contract_version stamping + merge gate
# ---------------------------------------------------------------------------


def test_results_contract_version_is_major_only_string() -> None:
    assert provenance_mod.RESULTS_CONTRACT_VERSION == "1"


def test_isolated_payload_stamps_contract_version() -> None:
    payload = _build_isolated_json_payload(_empty_state())
    assert payload["contract_version"] == "1"


def test_postprocess_stamps_contract_version(tmp_path: Path) -> None:
    jsonl = tmp_path / "report.jsonl"
    jsonl.write_text("", encoding="utf-8")
    out = tmp_path / "results.json"
    payload = postprocess_jsonl_to_unified(jsonl, out)
    assert payload["contract_version"] == "1"
    assert json.loads(out.read_text(encoding="utf-8"))["contract_version"] == "1"


def test_check_contract_versions_all_legacy_returns_none() -> None:
    assert provenance_mod.check_contract_versions([{}, {"summary": {}}]) is None


def test_check_contract_versions_unanimous() -> None:
    assert (
        provenance_mod.check_contract_versions(
            [{"contract_version": "1"}, {"contract_version": "1"}]
        )
        == "1"
    )


def test_check_contract_versions_mixed_refuses() -> None:
    with pytest.raises(ValueError, match="contract_version"):
        provenance_mod.check_contract_versions([{"contract_version": "1"}, {}])
    with pytest.raises(ValueError, match="contract_version"):
        provenance_mod.check_contract_versions(
            [{"contract_version": "1"}, {"contract_version": "2"}]
        )


@pytest.mark.parametrize("version", ["2", "", None, 1, "legacy", ["1"]])
def test_an_unknown_contract_version_is_not_merged(tmp_path: Path, version: object) -> None:
    """Also if all shards have the same one: nobody here knows what their fields mean."""
    shards = []
    for name in ("a", "b"):
        shards.append(tmp_path / name)
        shards[-1].mkdir()
        payload = {"summary": {"passed": 0}, "units": [], "contract_version": version}
        (shards[-1] / "results.json").write_text(json.dumps(payload), encoding="utf-8")
        (shards[-1] / "report.jsonl").write_text("", encoding="utf-8")
    merged = tmp_path / "merged"
    result = PlainCliRunner().invoke(
        app, ["merge-shards", *map(str, shards), "--output", str(merged)]
    )
    assert result.exit_code == 2, result.output
    assert f"contract_version {version!r}" in " ".join(result.output.split())
    assert not merged.exists()


def test_merge_stamps_agreed_contract_version() -> None:
    p1 = {"summary": {"passed": 1}, "units": [], "contract_version": "1"}
    p2 = {"summary": {"passed": 2}, "units": [], "contract_version": "1"}
    merged = merge_results_payloads([p1, p2], coverage=None)
    assert merged["contract_version"] == "1"


def test_merge_all_legacy_omits_contract_version() -> None:
    """A legacy+legacy merge stays legacy: the merger must not mislabel it "1"."""
    p1 = {"summary": {"passed": 1}, "units": []}
    p2 = {"summary": {"passed": 2}, "units": []}
    merged = merge_results_payloads([p1, p2], coverage=None)
    assert "contract_version" not in merged


def test_merge_refuses_contract_mismatch() -> None:
    p1 = {"summary": {"passed": 1}, "units": [], "contract_version": "1"}
    p2 = {"summary": {"passed": 2}, "units": []}
    with pytest.raises(ValueError, match="contract_version"):
        merge_results_payloads([p1, p2], coverage=None)


def test_merge_synthetic_shard_does_not_vote_in_contract_gate() -> None:
    """An evidence-less synthetic shard neither refuses nor claims a contract."""
    real_legacy = {"summary": {"passed": 1}, "units": []}
    synthetic = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "synthetic": True,
        "summary": {"incomplete": True, "total": 0},
        "units": [],
    }
    merged = merge_results_payloads([real_legacy, synthetic], coverage=None)
    assert "contract_version" not in merged
    real_new = {"summary": {"passed": 1}, "units": [], "contract_version": "1"}
    merged = merge_results_payloads([real_new, dict(synthetic)], coverage=None)
    assert merged["contract_version"] == "1"
    reconstructed = {
        "contract_version": "1",
        "synthetic": True,
        "summary": {"passed": 3, "incomplete": True},
        "units": [{"target": "t.py", "status": "passed"}],
    }
    merged = merge_results_payloads([real_legacy, reconstructed], coverage=None)
    assert "contract_version" not in merged
    assert merged["summary"]["passed"] == 4


def test_merge_all_synthetic_stays_unstamped() -> None:
    synthetic = {
        "tool": "pkcs11-check",
        "kind": "test-run",
        "contract_version": "1",
        "synthetic": True,
        "summary": {"incomplete": True, "total": 0},
        "units": [],
    }
    merged = merge_results_payloads([dict(synthetic)], coverage=None)
    assert "contract_version" not in merged


# ---------------------------------------------------------------------------
# run block: merge-compat (omit aggregate, retain per-shard verbatim)
# ---------------------------------------------------------------------------


def _run(started: str = "2026-12-04T10:00:00Z", wall: float = 12.5) -> dict[str, Any]:
    return {
        "started_at": started,
        "finished_at": "2026-12-04T10:00:13Z",
        "wall_seconds": wall,
        "mode": "fresh",
        "isolation": "file",
        "selection": {"slot_index": 0},
    }


def test_merge_omits_run_even_when_unanimous() -> None:
    run = _run()
    p1 = {"summary": {"passed": 1}, "units": [], "run": dict(run)}
    p2 = {"summary": {"passed": 2}, "units": [], "run": dict(run)}
    merged = merge_results_payloads([p1, p2], coverage=None, shard_meta={"count": 2})
    assert "run" not in merged
    assert merged["shards"]["runs"] == [run, run]


def test_merge_run_retained_verbatim_under_shards() -> None:
    """Per-shard runs keep their exact bytes under shards (volatile: never gated)."""
    r1 = _run(started="2026-12-04T10:00:00Z", wall=1.5)
    r2 = _run(started="2026-12-04T11:00:00Z", wall=99.25)
    r2["mode"] = "resume"
    p1 = {"summary": {"passed": 1}, "units": [], "run": r1}
    p2 = {"summary": {"passed": 2}, "units": [], "run": r2}
    merged = merge_results_payloads([p1, p2], coverage=None, shard_meta={"count": 2})
    assert "run" not in merged
    assert merged["shards"]["runs"] == [r1, r2]


def test_merge_runs_created_without_shard_meta() -> None:
    p1 = {"summary": {"passed": 1}, "units": [], "run": _run()}
    merged = merge_results_payloads([p1], coverage=None)
    assert merged["shards"] == {"runs": [_run()]}


def test_merge_without_runs_leaves_shards_untouched() -> None:
    meta = {"count": 2, "dirs": ["a", "b"]}
    p1 = {"summary": {"passed": 1}, "units": []}
    p2 = {"summary": {"passed": 2}, "units": []}
    merged = merge_results_payloads([p1, p2], coverage=None, shard_meta=meta)
    assert "runs" not in merged["shards"]
    assert merged["shards"] == meta


def test_merge_non_dict_run_ignored() -> None:
    p1 = {"summary": {"passed": 1}, "units": [], "run": "not-a-run"}
    merged = merge_results_payloads([p1], coverage=None)
    assert "run" not in merged
    assert "shards" not in merged


def test_merge_missing_run_is_unknown() -> None:
    """One shard with a run, one without: no aggregate, one retained entry."""
    p1 = {"summary": {"passed": 1}, "units": [], "run": _run()}
    p2 = {"summary": {"passed": 2}, "units": []}
    merged = merge_results_payloads([p1, p2], coverage=None, shard_meta={"count": 2})
    assert "run" not in merged
    assert merged["shards"]["runs"] == [_run()]


# ---------------------------------------------------------------------------
# platform collection (client facts)
# ---------------------------------------------------------------------------


def test_normalize_machine_aliases() -> None:
    assert provenance_mod.normalize_machine("AMD64") == "x86_64"
    assert provenance_mod.normalize_machine("x64") == "x86_64"
    assert provenance_mod.normalize_machine("X86_64") == "x86_64"
    assert provenance_mod.normalize_machine("arm64") == "aarch64"
    assert provenance_mod.normalize_machine("AARCH64") == "aarch64"
    assert provenance_mod.normalize_machine("mips64") == "mips64"
    assert provenance_mod.normalize_machine("s390x") == "s390x"


def test_parse_os_release_strips_quotes() -> None:
    text = 'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"\n'
    assert provenance_mod.parse_os_release(text) == {
        "name": "Ubuntu",
        "id": "ubuntu",
        "version_id": "24.04",
    }
    assert provenance_mod.parse_os_release("ID=\n") == {}
    assert provenance_mod.parse_os_release("") == {}


def test_collect_platform_live_shape() -> None:
    plat = provenance_mod.collect_platform()
    assert plat["system"] == std_platform.system()
    assert plat["machine"] == provenance_mod.normalize_machine(std_platform.machine())
    assert plat["python"]["implementation"] == std_platform.python_implementation()
    assert plat["python"]["version"] == std_platform.python_version()
    assert plat["byteorder"] in {"little", "big"}
    assert plat["pointer_bits"] == struct.calcsize("P") * 8
    from pkcs11_check.raw.types_std import CK_ULONG

    assert plat["ck_ulong_bits"] == ctypes.sizeof(CK_ULONG) * 8


def test_collect_platform_omits_os_when_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(provenance_mod, "_OS_RELEASE_PATH", tmp_path / "no-such-release")
    plat = provenance_mod.collect_platform()
    assert "os" not in plat


def test_collect_platform_reads_os_release(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    release = tmp_path / "os-release"
    release.write_text('ID=debian\nVERSION_ID="13"\n', encoding="utf-8")
    monkeypatch.setattr(provenance_mod, "_OS_RELEASE_PATH", release)
    plat = provenance_mod.collect_platform()
    assert plat["os"] == {"id": "debian", "version_id": "13"}


def test_detect_libc_glibc(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provenance_mod, "_gnu_libc_version", lambda: "2.39")
    assert provenance_mod.detect_libc() == {"name": "glibc", "version": "2.39", "source": "confstr"}


def test_detect_libc_musl_via_ldd(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provenance_mod, "_gnu_libc_version", lambda: None)
    monkeypatch.setattr(
        provenance_mod, "_run_ldd_version", lambda: "musl libc (x86_64)\nVersion 1.2.4"
    )
    assert provenance_mod.detect_libc() == {"name": "musl", "version": "1.2.4", "source": "ldd"}


@pytest.mark.skipif(os.name != "posix", reason="a shell script stands in for ldd")
def test_the_ldd_of_musl_answers_with_an_error_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It knows no options: it prints its name and version to stderr, and ends with 1."""
    ldd = tmp_path / "ldd"
    ldd.write_text(
        "#!/bin/sh\n"
        "printf 'musl libc (x86_64)\\nVersion 1.2.6\\nUsage: ldd [options]\\n' >&2\n"
        "exit 1\n",
        encoding="utf-8",
    )
    ldd.chmod(0o755)
    monkeypatch.setattr(provenance_mod, "_gnu_libc_version", lambda: None)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}/bin{os.pathsep}/usr/bin")
    assert provenance_mod.detect_libc() == {"name": "musl", "version": "1.2.6", "source": "ldd"}
    ldd.write_text("#!/bin/sh\necho 'ldd: no such option' >&2\nexit 1\n", encoding="utf-8")
    assert provenance_mod.detect_libc() is None


def test_detect_libc_musl_unparseable_version_omits_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(provenance_mod, "_gnu_libc_version", lambda: None)
    monkeypatch.setattr(provenance_mod, "_run_ldd_version", lambda: "musl libc (x86_64)")
    assert provenance_mod.detect_libc() == {"name": "musl", "source": "ldd"}


def test_detect_libc_unknown_omits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provenance_mod, "_gnu_libc_version", lambda: None)
    monkeypatch.setattr(provenance_mod, "_run_ldd_version", lambda: None)
    assert provenance_mod.detect_libc() is None


def test_collect_platform_libc_omitted_when_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provenance_mod, "detect_libc", lambda: None)
    assert "libc" not in provenance_mod.collect_platform()


# ---------------------------------------------------------------------------
# module file identity (no provider calls: basename + size + sha256)
# ---------------------------------------------------------------------------


def test_module_file_identity_known_digest(tmp_path: Path) -> None:
    mod = tmp_path / "libsofthsm2.so"
    mod.write_bytes(b"abc")
    assert provenance_mod.module_file_identity(mod) == {
        "basename": "libsofthsm2.so",
        "size_bytes": 3,
        "sha256": hashlib.sha256(b"abc").hexdigest(),
    }


def test_module_file_identity_accepts_str_path(tmp_path: Path) -> None:
    mod = tmp_path / "m.so"
    mod.write_bytes(b"x")
    got = provenance_mod.module_file_identity(str(mod))
    assert got is not None and got["basename"] == "m.so"


def test_module_file_identity_omits_on_missing_or_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert provenance_mod.module_file_identity(tmp_path / "nope.so") is None
    assert provenance_mod.module_file_identity(tmp_path) is None
    assert provenance_mod.module_file_identity(None) is None  # type: ignore[arg-type]


def test_module_file_identity_omits_over_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = tmp_path / "big.so"
    mod.write_bytes(b"0123456789abcdef")
    monkeypatch.setattr(provenance_mod, "MODULE_DIGEST_BUDGET_BYTES", 4)
    assert provenance_mod.module_file_identity(mod) is None


def test_module_file_identity_omits_on_mid_read_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = tmp_path / "race.so"
    mod.write_bytes(b"stable-bytes")
    calls = {"n": 0}

    real_stat = provenance_mod._stat_identity

    def _flapping(path: Path) -> tuple[str, int, int, int] | None:
        calls["n"] += 1
        base = real_stat(path)
        assert base is not None
        if calls["n"] == 1:
            return base
        return (base[0], base[1] + 1, base[2], base[3])

    monkeypatch.setattr(provenance_mod, "_stat_identity", _flapping)
    assert provenance_mod.module_file_identity(mod) is None


def test_module_file_identity_enforces_budget_during_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file swapped mid-read for over-budget bytes omits (not hashes)."""
    mod = tmp_path / "grow.so"
    mod.write_bytes(b"tiny")
    target = mod.resolve()
    monkeypatch.setattr(provenance_mod, "MODULE_DIGEST_BUDGET_BYTES", 8)
    real_open = Path.open

    def _growing(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == target:
            return io.BytesIO(b"x" * 9)
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _growing)
    assert provenance_mod.module_file_identity(mod) is None


def test_module_file_identity_omits_on_short_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stream yielding fewer bytes than stat reports omits (never stamps a
    short hash as the file's identity) (DX3)."""
    mod = tmp_path / "short.so"
    mod.write_bytes(b"0123456789abcdef")
    target = mod.resolve()
    real_open = Path.open

    def _short(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == target:
            return io.BytesIO(b"01234")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _short)
    assert provenance_mod.module_file_identity(mod) is None


# ---------------------------------------------------------------------------
# build-file contract (operator-asserted; shape-checked, never truth-checked)
# ---------------------------------------------------------------------------


def _warnings() -> tuple[list[str], Any]:
    seen: list[str] = []
    return seen, seen.append


def test_resolve_build_file_default_and_explicit(tmp_path: Path) -> None:
    path, explicit = provenance_mod.resolve_build_file({})
    assert path == Path(provenance_mod.DEFAULT_BUILD_PROVENANCE_PATH)
    assert explicit is False
    custom = tmp_path / "build.json"
    path, explicit = provenance_mod.resolve_build_file(
        {provenance_mod.BUILD_PROVENANCE_ENV_VAR: str(custom)}
    )
    assert path == custom
    assert explicit is True
    path, explicit = provenance_mod.resolve_build_file(
        {provenance_mod.BUILD_PROVENANCE_ENV_VAR: ""}
    )
    assert explicit is False


def test_read_build_provenance_valid_schema_passes_through(tmp_path: Path) -> None:
    build = tmp_path / "build.json"
    build.write_text(
        json.dumps(
            {
                "provider": {
                    "name": "softhsm2",
                    "install": "git",
                    "repo": "https://github.com/softhsm/SoftHSMv2.git",
                    "ref": "2.7.0",
                    "commit": "abc123",
                    "manifest_key": "softhsm2_release",
                    "matches_manifest_pin": True,
                },
                "crypto_backend": {"name": "openssl", "version": "3.6.3", "source": "apt"},
                "extra": {"note": "custom"},
            }
        ),
        encoding="utf-8",
    )
    seen, on_warning = _warnings()
    got = provenance_mod.read_build_provenance(build, on_warning=on_warning)
    assert got["provider"]["manifest_key"] == "softhsm2_release"
    assert got["provider"]["matches_manifest_pin"] is True
    assert got["crypto_backend"] == {"name": "openssl", "version": "3.6.3", "source": "apt"}
    assert got["extra"] == {"note": "custom"}
    assert seen == []


def test_read_build_provenance_invalid_json_warns_loudly(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    seen, on_warning = _warnings()
    assert provenance_mod.read_build_provenance(bad, on_warning=on_warning) == {}
    assert len(seen) == 1
    assert str(bad) in seen[0]
    assert "build" in seen[0].lower() and "provenance" in seen[0].lower()


def test_read_build_provenance_unreadable_warns_loudly(tmp_path: Path) -> None:
    seen, on_warning = _warnings()
    assert provenance_mod.read_build_provenance(tmp_path, on_warning=on_warning) == {}
    assert len(seen) == 1


def test_read_build_provenance_non_dict_warns_loudly(tmp_path: Path) -> None:
    bad = tmp_path / "list.json"
    bad.write_text("[1, 2]", encoding="utf-8")
    seen, on_warning = _warnings()
    assert provenance_mod.read_build_provenance(bad, on_warning=on_warning) == {}
    assert len(seen) == 1


def test_read_build_provenance_default_missing_is_silent(tmp_path: Path) -> None:
    """No build file at the default path is the normal direct-run case: silent."""
    seen, on_warning = _warnings()
    assert (
        provenance_mod.read_build_provenance(tmp_path / "absent.json", on_warning=on_warning) == {}
    )
    assert seen == []


def test_read_build_provenance_explicit_missing_warns_loudly(tmp_path: Path) -> None:
    """An operator-pointed path that is missing is almost certainly a mistake."""
    missing = tmp_path / "absent.json"
    seen, on_warning = _warnings()
    assert provenance_mod.read_build_provenance(missing, explicit=True, on_warning=on_warning) == {}
    assert len(seen) == 1
    assert str(missing) in seen[0]


def test_build_file_wrong_typed_field_dropped_with_warn(tmp_path: Path) -> None:
    build = tmp_path / "build.json"
    build.write_text(
        json.dumps({"provider": {"name": "x", "matches_manifest_pin": "yes"}}),
        encoding="utf-8",
    )
    seen, on_warning = _warnings()
    got = provenance_mod.read_build_provenance(build, on_warning=on_warning)
    assert got == {"provider": {"name": "x"}}
    assert len(seen) == 1


def test_build_file_non_dict_block_dropped_sibling_kept(tmp_path: Path) -> None:
    build = tmp_path / "build.json"
    build.write_text(
        json.dumps({"provider": ["not", "a", "dict"], "crypto_backend": {"name": "openssl"}}),
        encoding="utf-8",
    )
    seen, on_warning = _warnings()
    got = provenance_mod.read_build_provenance(build, on_warning=on_warning)
    assert got == {"crypto_backend": {"name": "openssl"}}
    assert len(seen) == 1


def test_build_file_userinfo_url_rejected_loudly(tmp_path: Path) -> None:
    build = tmp_path / "build.json"
    build.write_text(
        json.dumps({"provider": {"name": "x", "repo": "https://user:s3cret@github.com/x/y.git"}}),
        encoding="utf-8",
    )
    seen, on_warning = _warnings()
    got = provenance_mod.read_build_provenance(build, on_warning=on_warning)
    assert got == {"provider": {"name": "x"}}
    assert len(seen) == 1
    assert "s3cret" not in seen[0]
    assert "user:" not in seen[0] and "user@" not in seen[0]
    assert "github.com" in seen[0]


def test_build_file_userinfo_url_in_extra_rejected(tmp_path: Path) -> None:
    build = tmp_path / "build.json"
    build.write_text(
        json.dumps(
            {"extra": {"label": "fleet-a", "hook": "https://a:b@example.com/hook"}},
        ),
        encoding="utf-8",
    )
    seen, on_warning = _warnings()
    got = provenance_mod.read_build_provenance(build, on_warning=on_warning)
    assert got == {"extra": {"label": "fleet-a"}}
    assert len(seen) == 1
    assert "a:b@" not in seen[0]


def test_build_file_non_url_at_string_kept(tmp_path: Path) -> None:
    build = tmp_path / "build.json"
    build.write_text(
        json.dumps({"extra": {"owner": "ops@example.com", "repo": "org/name"}}),
        encoding="utf-8",
    )
    seen, on_warning = _warnings()
    got = provenance_mod.read_build_provenance(build, on_warning=on_warning)
    assert got == {"extra": {"owner": "ops@example.com", "repo": "org/name"}}
    assert seen == []


def test_build_file_unknown_tops_ignored_silently(tmp_path: Path) -> None:
    """Forward-compat: a newer file's unknown top-level keys never warn old readers."""
    build = tmp_path / "build.json"
    build.write_text(
        json.dumps({"provider": {"name": "x"}, "future_block": {"a": 1}}),
        encoding="utf-8",
    )
    seen, on_warning = _warnings()
    got = provenance_mod.read_build_provenance(build, on_warning=on_warning)
    assert got == {"provider": {"name": "x"}}
    assert seen == []


# ---------------------------------------------------------------------------
# test_data fetch receipts (pin vs receipt => stale detectable)
# ---------------------------------------------------------------------------


def test_data_provenance_adds_fetched_receipt(tmp_path: Path) -> None:
    manifest = {
        "wycheproof": {"repo": "C2SP/wycheproof", "commit": "ee7b4f", "archive_sha256": "abc"}
    }
    fetched = {
        "wycheproof": {
            "repo": "C2SP/wycheproof",
            "commit": "ee7b4f",
            "archive_sha256": "abc",
            "fetched_at": "2026-12-01T00:00:00+00:00",
        }
    }
    (got,) = provenance_mod.test_data_provenance(manifest, tmp_path, fetched_versions=fetched)
    assert got["fetched"] == fetched["wycheproof"]
    assert got["present"] is False


def test_data_provenance_omits_partial_fetched(tmp_path: Path) -> None:
    """A receipt without all four identity keys is not a receipt: omit it."""
    manifest = {
        "wycheproof": {"repo": "C2SP/wycheproof", "commit": "ee7b4f", "archive_sha256": "abc"}
    }
    fetched = {"wycheproof": {"repo": "C2SP/wycheproof", "commit": "ee7b4f"}}
    (got,) = provenance_mod.test_data_provenance(manifest, tmp_path, fetched_versions=fetched)
    assert "fetched" not in got


def test_data_provenance_without_versions_keeps_old_shape(tmp_path: Path) -> None:
    manifest = {
        "wycheproof": {"repo": "C2SP/wycheproof", "commit": "ee7b4f", "archive_sha256": "abc"}
    }
    (got,) = provenance_mod.test_data_provenance(manifest, tmp_path, fetched_versions={})
    assert got == {
        "name": "wycheproof",
        "repo": "C2SP/wycheproof",
        "commit": "ee7b4f",
        "archive_sha256": "abc",
        "include_sha256": "",
        "present": False,
    }


def test_data_provenance_carries_selection_identity(tmp_path: Path) -> None:
    """Same archive, different extraction selections => distinct provenance:
    the record carries the expected (manifest) identity and the receipt
    carries the recorded one (EX4, completing DX7)."""
    from pkcs11_check.testcases.data import include_selection_hash

    manifest = {
        "wycheproof": {
            "repo": "C2SP/wycheproof",
            "commit": "ee7b4f",
            "archive_sha256": "abc",
            "include": ["a.json", "b.json"],
        }
    }
    expected = include_selection_hash(manifest["wycheproof"])
    assert expected != ""

    def _receipt(selection: str) -> dict[str, dict[str, str]]:
        return {
            "wycheproof": {
                "repo": "C2SP/wycheproof",
                "commit": "ee7b4f",
                "archive_sha256": "abc",
                "include_sha256": selection,
                "fetched_at": "2026-12-01T00:00:00+00:00",
            }
        }

    (narrow,) = provenance_mod.test_data_provenance(
        manifest, tmp_path, fetched_versions=_receipt("narrow")
    )
    (wide,) = provenance_mod.test_data_provenance(
        manifest, tmp_path, fetched_versions=_receipt("wide")
    )
    assert narrow["include_sha256"] == expected
    assert narrow["fetched"]["include_sha256"] == "narrow"
    assert wide["fetched"]["include_sha256"] == "wide"
    assert narrow != wide


def test_data_provenance_omits_unrecorded_selection(tmp_path: Path) -> None:
    """A pre-key receipt (no include_sha256) stays a receipt but carries no
    selection identity: unknown, not a conflict (EX4)."""
    manifest = {
        "wycheproof": {
            "repo": "C2SP/wycheproof",
            "commit": "ee7b4f",
            "archive_sha256": "abc",
            "include": ["a.json"],
        }
    }
    fetched = {
        "wycheproof": {
            "repo": "C2SP/wycheproof",
            "commit": "ee7b4f",
            "archive_sha256": "abc",
            "fetched_at": "2026-12-01T00:00:00+00:00",
        }
    }
    (got,) = provenance_mod.test_data_provenance(manifest, tmp_path, fetched_versions=fetched)
    assert got["fetched"] == fetched["wycheproof"]
    assert "include_sha256" not in got["fetched"]
    assert got["include_sha256"] != ""


def test_merge_provenance_ignores_fetched_at(tmp_path: Path) -> None:
    """Same fetch identity, different fetch clocks: merges; merged drops fetched_at."""

    def _prov(fetched_at: str) -> dict[str, Any]:
        return {
            "framework": {"version": "v1"},
            "test_data": [
                {
                    "name": "w",
                    "repo": "R",
                    "commit": "c",
                    "archive_sha256": "s",
                    "present": True,
                    "fetched": {
                        "repo": "R",
                        "commit": "c",
                        "archive_sha256": "s",
                        "fetched_at": fetched_at,
                    },
                }
            ],
        }

    merged = merge_results_payloads(
        [
            {"summary": {"passed": 1}, "units": [], "provenance": _prov("2026-12-01T00:00:00Z")},
            {"summary": {"passed": 2}, "units": [], "provenance": _prov("2026-12-02T00:00:00Z")},
        ],
        coverage=None,
    )
    fetched = merged["provenance"]["test_data"][0]["fetched"]
    assert fetched == {"repo": "R", "commit": "c", "archive_sha256": "s"}
    assert merged["summary"]["incomplete"] is False


def test_merge_provenance_unanimous_fetched_at_kept() -> None:
    def _prov() -> dict[str, Any]:
        return {
            "framework": {"version": "v1"},
            "test_data": [
                {
                    "name": "w",
                    "repo": "R",
                    "commit": "c",
                    "archive_sha256": "s",
                    "present": True,
                    "fetched": {
                        "repo": "R",
                        "commit": "c",
                        "archive_sha256": "s",
                        "fetched_at": "2026-12-01T00:00:00Z",
                    },
                }
            ],
        }

    merged = merge_results_payloads(
        [
            {"summary": {"passed": 1}, "units": [], "provenance": _prov()},
            {"summary": {"passed": 2}, "units": [], "provenance": _prov()},
        ],
        coverage=None,
    )
    assert merged["provenance"]["test_data"][0]["fetched"]["fetched_at"] == "2026-12-01T00:00:00Z"


def test_merge_provenance_fetch_identity_conflict_refuses() -> None:
    """Different fetched commits = different test inputs: refuse like any identity fact."""

    def _prov(commit: str) -> dict[str, Any]:
        return {
            "framework": {"version": "v1"},
            "test_data": [
                {
                    "name": "w",
                    "repo": "R",
                    "commit": "c",
                    "archive_sha256": "s",
                    "present": True,
                    "fetched": {
                        "repo": "R",
                        "commit": commit,
                        "archive_sha256": "s",
                        "fetched_at": "2026-12-01T00:00:00Z",
                    },
                }
            ],
        }

    with pytest.raises(ValueError, match="provenance differs"):
        merge_results_payloads(
            [
                {"summary": {"passed": 1}, "units": [], "provenance": _prov("c1")},
                {"summary": {"passed": 2}, "units": [], "provenance": _prov("c2")},
            ],
            coverage=None,
        )


def _selection_prov(
    *, expected: str | None = "sel", recorded: str | None = "sel"
) -> dict[str, Any]:
    """One-package provenance with a controlled selection identity (EX4).

    None omits the key (unknown); "" is a KNOWN empty selection.
    """
    record: dict[str, Any] = {
        "name": "w",
        "repo": "R",
        "commit": "c",
        "archive_sha256": "s",
        "present": True,
        "fetched": {
            "repo": "R",
            "commit": "c",
            "archive_sha256": "s",
            "fetched_at": "2026-12-01T00:00:00Z",
        },
    }
    if expected is not None:
        record["include_sha256"] = expected
    if recorded is not None:
        record["fetched"]["include_sha256"] = recorded
    return {"framework": {"version": "v1"}, "test_data": [record]}


def test_merge_provenance_recorded_selection_conflict_refuses() -> None:
    """Same archive, different RECORDED selections = different inputs: refuse (EX4)."""
    with pytest.raises(ValueError, match="provenance differs"):
        merge_results_payloads(
            [
                {
                    "summary": {"passed": 1},
                    "units": [],
                    "provenance": _selection_prov(recorded="narrow"),
                },
                {
                    "summary": {"passed": 2},
                    "units": [],
                    "provenance": _selection_prov(recorded="wide"),
                },
            ],
            coverage=None,
        )


def test_merge_provenance_expected_selection_conflict_refuses() -> None:
    """Same archive, different EXPECTED (manifest) selections: refuse (EX4)."""
    with pytest.raises(ValueError, match="provenance differs"):
        merge_results_payloads(
            [
                {
                    "summary": {"passed": 1},
                    "units": [],
                    "provenance": _selection_prov(expected="sel-a"),
                },
                {
                    "summary": {"passed": 2},
                    "units": [],
                    "provenance": _selection_prov(expected="sel-b"),
                },
            ],
            coverage=None,
        )


def test_merge_provenance_unknown_selection_merges_and_claims() -> None:
    """Unknown-vs-known selection merges (as with the module keys): a stale
    shard that never recorded its selection joins a fresh one, and the
    merged block claims the known identity (EX4)."""
    merged = merge_results_payloads(
        [
            {
                "summary": {"passed": 1},
                "units": [],
                "provenance": _selection_prov(recorded=None),
            },
            {
                "summary": {"passed": 2},
                "units": [],
                "provenance": _selection_prov(recorded="wide"),
            },
        ],
        coverage=None,
    )
    assert merged["summary"]["incomplete"] is False
    (record,) = merged["provenance"]["test_data"]
    assert record["fetched"]["include_sha256"] == "wide"


def test_merge_provenance_empty_selection_agrees() -> None:
    """Two KNOWN-empty selections ("") agree: no false conflict (EX4)."""
    merged = merge_results_payloads(
        [
            {
                "summary": {"passed": 1},
                "units": [],
                "provenance": _selection_prov(expected="", recorded=""),
            },
            {
                "summary": {"passed": 2},
                "units": [],
                "provenance": _selection_prov(expected="", recorded=""),
            },
        ],
        coverage=None,
    )
    assert merged["summary"]["incomplete"] is False


# ---------------------------------------------------------------------------
# run block builder
# ---------------------------------------------------------------------------


def test_utc_now_z_format() -> None:
    now = provenance_mod.utc_now_z()
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", now), now


def test_finalize_run_block_fresh() -> None:
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="file",
        selection={"marker": "not slow", "slot_index": 0},
    )
    assert provenance_mod.finalize_run_block(
        clock, finished_at="2026-12-04T10:02:03Z", mono_end=223.456
    ) == {
        "started_at": "2026-12-04T10:00:00Z",
        "finished_at": "2026-12-04T10:02:03Z",
        "wall_seconds": 123.456,
        "mode": "fresh",
        "isolation": "file",
        "selection": {"marker": "not slow", "slot_index": 0},
    }


def test_finalize_run_block_resume_keeps_first_start_and_segments() -> None:
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T11:00:00Z",
        mono_start=500.0,
        mode="resume",
        isolation="file",
        selection={"slot_index": 1},
        prior_started_at="2026-12-04T10:00:00Z",
        prior_segments=(
            {
                "started_at": "2026-12-04T10:00:00Z",
                "finished_at": "2026-12-04T10:05:00Z",
                "wall_seconds": 300.0,
            },
        ),
    )
    got = provenance_mod.finalize_run_block(
        clock, finished_at="2026-12-04T11:01:00Z", mono_end=560.0
    )
    assert got["started_at"] == "2026-12-04T10:00:00Z"
    assert got["wall_seconds"] == 360.0
    assert got["segments"] == [
        {
            "started_at": "2026-12-04T10:00:00Z",
            "finished_at": "2026-12-04T10:05:00Z",
            "wall_seconds": 300.0,
        },
        {
            "started_at": "2026-12-04T11:00:00Z",
            "finished_at": "2026-12-04T11:01:00Z",
            "wall_seconds": 60.0,
        },
    ]


def test_finalize_run_block_rejects_bad_inputs() -> None:
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="file",
        selection={},
    )
    bad_mode = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="stale",
        isolation="file",
        selection={},
    )
    with pytest.raises(ValueError, match="mode"):
        provenance_mod.finalize_run_block(
            bad_mode, finished_at="2026-12-04T10:00:01Z", mono_end=101.0
        )
    with pytest.raises(ValueError, match="finished_at"):
        provenance_mod.finalize_run_block(clock, finished_at="", mono_end=101.0)
    with pytest.raises(ValueError, match="mono_end"):
        provenance_mod.finalize_run_block(clock, finished_at="2026-12-04T10:00:01Z", mono_end=99.0)


def test_finalize_run_block_omits_empty_selection() -> None:
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="none",
        selection={},
    )
    got = provenance_mod.finalize_run_block(
        clock, finished_at="2026-12-04T10:00:01Z", mono_end=101.0
    )
    assert "selection" not in got
    assert "segments" not in got


def test_effective_run_selection() -> None:
    from pkcs11_check.cli.test_cmd import _effective_run_selection

    assert _effective_run_selection(
        marker=None,
        skip_slow=True,
        only_slow=False,
        match=None,
        category=None,
        targets=None,
        slot=0,
    ) == {"marker": "not slow", "slot_index": 0}
    assert _effective_run_selection(
        marker="smoke",
        skip_slow=False,
        only_slow=True,
        match="aes",
        category="cat",
        targets=["a.py"],
        slot=1,
    ) == {"marker": "(smoke) and (slow)", "keyword": "aes", "targets": ["a.py"], "slot_index": 1}
    assert _effective_run_selection(
        marker=None,
        skip_slow=False,
        only_slow=False,
        match=None,
        category="cat",
        targets=[],
        slot=2,
    ) == {"keyword": "cat", "slot_index": 2}


def test_run_state_timing_roundtrip(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    state = _empty_state()
    state.run_started_at = "2026-12-04T10:00:00Z"
    state.run_segments = [
        {
            "started_at": "2026-12-04T10:00:00Z",
            "finished_at": "2026-12-04T10:05:00Z",
            "wall_seconds": 300.0,
        }
    ]
    save_run_state(state_file, state)
    loaded = load_run_state(state_file)
    assert loaded is not None
    assert loaded.run_started_at == "2026-12-04T10:00:00Z"
    assert loaded.run_segments == state.run_segments


def test_run_state_timing_absent_in_legacy_states(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps({"fingerprint": "fp", "units": [], "results": []}), encoding="utf-8"
    )
    loaded = load_run_state(state_file)
    assert loaded is not None
    assert loaded.run_started_at is None
    assert loaded.run_segments == []


def test_run_state_timing_drops_malformed_segments(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    good = {
        "started_at": "2026-12-04T10:00:00Z",
        "finished_at": "2026-12-04T10:05:00Z",
        "wall_seconds": 300.0,
    }
    state_file.write_text(
        json.dumps(
            {
                "fingerprint": "fp",
                "units": [],
                "results": [],
                "run_started_at": 42,
                "run_segments": [good, {"started_at": "x"}, "nope", {"wall_seconds": True}],
            }
        ),
        encoding="utf-8",
    )
    loaded = load_run_state(state_file)
    assert loaded is not None
    assert loaded.run_started_at is None
    assert loaded.run_segments == [good]


# ---------------------------------------------------------------------------
# assemble() integration + volatility / missing-value rules
# ---------------------------------------------------------------------------


def test_assemble_reads_live_versions_and_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = tmp_path / "libm.so"
    mod.write_bytes(b"module-bytes")
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "w").mkdir()
    (data_dir / "versions.json").write_text(
        json.dumps(
            {
                "w": {
                    "repo": "R",
                    "commit": "c",
                    "archive_sha256": "s",
                    "fetched_at": "2026-12-01T00:00:00Z",
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        provenance_mod, "collect_platform", lambda: {"system": "Linux", "machine": "x86_64"}
    )
    got = provenance_mod.assemble(
        env={"PKCS11_CHECK_FRAMEWORK_VERSION": "v1"},
        repo_root=None,
        build_file=tmp_path / "absent.json",
        data_manifest={"w": {"repo": "R", "commit": "c", "archive_sha256": "s"}},
        data_dir=data_dir,
        environment=None,
        module_path=mod,
    )
    assert got["module"] == {
        "file": {
            "basename": "libm.so",
            "size_bytes": len(b"module-bytes"),
            "sha256": hashlib.sha256(b"module-bytes").hexdigest(),
        }
    }
    assert got["platform"] == {"system": "Linux", "machine": "x86_64"}
    assert got["test_data"][0]["fetched"]["fetched_at"] == "2026-12-01T00:00:00Z"
    assert "provider" not in got


def test_assemble_uses_supplied_module_identity_without_reading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A hoisted identity skips the second hash (unreadable path still works)."""
    monkeypatch.setattr(
        provenance_mod, "collect_platform", lambda: {"system": "Linux", "machine": "x86_64"}
    )
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    identity = {"basename": "m.so", "size_bytes": 1, "sha256": "x" * 64}
    got = provenance_mod.assemble(
        env={"PKCS11_CHECK_FRAMEWORK_VERSION": "v1"},
        repo_root=None,
        build_file=tmp_path / "absent.json",
        data_manifest={},
        data_dir=data_dir,
        environment=None,
        module_path=tmp_path / "nope.so",
        module_identity=identity,
    )
    assert got["module"] == {"file": identity}


def test_assemble_omits_platform_when_collector_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _boom() -> dict[str, Any]:
        raise RuntimeError("no platform here")

    monkeypatch.setattr(provenance_mod, "collect_platform", _boom)
    seen, on_warning = _warnings()
    got = provenance_mod.assemble(
        env={"PKCS11_CHECK_FRAMEWORK_VERSION": "v1"},
        repo_root=None,
        build_file=tmp_path / "absent.json",
        data_manifest={},
        data_dir=tmp_path,
        environment=None,
        on_warning=on_warning,
    )
    assert "platform" not in got
    assert got["framework"]["version"] == "v1"
    assert len(seen) == 1


def test_assemble_emits_no_reserved_slot_token_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """C4: slot/token detail is 0.4.0 scope; 0.3.6 emits no reserved keys."""

    def _walk(value: Any, keys: list[str]) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                keys.append(str(key))
                _walk(item, keys)
        elif isinstance(value, list):
            for item in value:
                _walk(item, keys)

    monkeypatch.setattr(provenance_mod, "collect_platform", lambda: {"system": "Linux"})
    got = provenance_mod.assemble(
        env={"PKCS11_CHECK_FRAMEWORK_VERSION": "v1"},
        repo_root=None,
        build_file=tmp_path / "absent.json",
        data_manifest={"w": {"repo": "R", "commit": "c", "archive_sha256": "s"}},
        data_dir=tmp_path,
        environment={"interface": "3.0", "slots": 1, "mechanisms": 2},
    )
    keys: list[str] = []
    _walk(got, keys)
    for reserved in ("slot", "token", "serial", "serial_hmac", "label", "executor"):
        assert reserved not in keys


def test_volatile_run_differences_never_gate_merge() -> None:
    """Clock/mode/wall differences across shards merge cleanly (volatile facts)."""
    r1 = _run(started="2026-12-04T10:00:00Z", wall=1.0)
    r2 = _run(started="2026-12-05T10:00:00Z", wall=9999.0)
    r2["mode"] = "resume"
    r2["isolation"] = "test"
    prov = {"framework": {"version": "v1"}}
    merged = merge_results_payloads(
        [
            {"summary": {"passed": 1}, "units": [], "provenance": dict(prov), "run": r1},
            {"summary": {"passed": 2}, "units": [], "provenance": dict(prov), "run": r2},
        ],
        coverage=None,
    )
    assert merged["provenance"] == prov
    assert merged["summary"]["incomplete"] is False


# ---------------------------------------------------------------------------
# CLI wiring: provenance block + run stamping
# ---------------------------------------------------------------------------


def test_build_run_provenance_includes_module_and_platform(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from pkcs11_check.cli import test_cmd

    mod = tmp_path / "libx.so"
    mod.write_bytes(b"0123456789")
    manifest = SimpleNamespace(
        interface_version=None, slot_count=1, mechanisms=["a"], module_path=str(mod)
    )
    seen, on_warning = _warnings()
    got = test_cmd._build_run_provenance(
        manifest, tmp_path, build_file=tmp_path / "absent.json", on_warning=on_warning
    )
    assert got["module"]["file"]["sha256"] == hashlib.sha256(b"0123456789").hexdigest()
    assert got["platform"]["system"] == std_platform.system()
    assert seen == []


def test_build_run_provenance_bad_build_file_warns(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from pkcs11_check.cli import test_cmd

    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    manifest = SimpleNamespace(
        interface_version=None, slot_count=None, mechanisms=[], module_path=None
    )
    seen, on_warning = _warnings()
    got = test_cmd._build_run_provenance(manifest, tmp_path, build_file=bad, on_warning=on_warning)
    assert "provider" not in got
    assert len(seen) == 1


def test_stamp_completed_run_happy_path(tmp_path: Path) -> None:
    from pkcs11_check.cli import test_cmd

    results = tmp_path / "results.json"
    results.write_text(
        json.dumps({"tool": "pkcs11-check", "summary": {}, "units": []}), encoding="utf-8"
    )
    state_file = tmp_path / "state.json"
    save_run_state(state_file, _empty_state())
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="file",
        selection={"slot_index": 0},
    )
    seen, on_warning = _warnings()
    block = test_cmd._stamp_completed_run(
        results_path=results,
        state_file=state_file,
        clock=clock,
        finished_at="2026-12-04T10:00:05Z",
        mono_end=105.0,
        on_warning=on_warning,
    )
    assert block is not None and block["wall_seconds"] == 5.0
    assert json.loads(results.read_text(encoding="utf-8"))["run"] == block
    reloaded = load_run_state(state_file)
    assert reloaded is not None
    assert reloaded.run_started_at == "2026-12-04T10:00:00Z"
    assert len(reloaded.run_segments) == 1
    assert seen == []


def test_stamp_completed_run_missing_file_skips_silently(tmp_path: Path) -> None:
    """Nothing to stamp (runner wrote no report): skip, never warn, never raise."""
    from pkcs11_check.cli import test_cmd

    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="file",
        selection={},
    )
    seen, on_warning = _warnings()
    assert (
        test_cmd._stamp_completed_run(
            results_path=tmp_path / "results.json",
            state_file=tmp_path / "state.json",
            clock=clock,
            finished_at="2026-12-04T10:00:05Z",
            mono_end=105.0,
            on_warning=on_warning,
        )
        is None
    )
    assert seen == []


def test_stamp_completed_run_never_breaks_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pkcs11_check.cli import test_cmd

    results = tmp_path / "results.json"
    results.write_text("{}", encoding="utf-8")
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="file",
        selection={},
    )

    def _boom(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("finalize exploded")

    monkeypatch.setattr(provenance_mod, "finalize_run_block", _boom)
    seen, on_warning = _warnings()
    assert (
        test_cmd._stamp_completed_run(
            results_path=results,
            state_file=tmp_path / "state.json",
            clock=clock,
            finished_at="2026-12-04T10:00:05Z",
            mono_end=105.0,
            on_warning=on_warning,
        )
        is None
    )
    assert len(seen) == 1


def test_stamp_completed_run_failed_write_preserves_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed stamp never truncates results.json (temp-file + rename)."""
    from pkcs11_check.cli import test_cmd

    results = tmp_path / "results.json"
    original = json.dumps({"tool": "pkcs11-check", "summary": {}, "units": []})
    results.write_text(original, encoding="utf-8")
    state_file = tmp_path / "state.json"
    save_run_state(state_file, _empty_state())
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="file",
        selection={"slot_index": 0},
    )

    def _boom(src: Any, dst: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(test_cmd.os, "replace", _boom)
    seen, on_warning = _warnings()
    assert (
        test_cmd._stamp_completed_run(
            results_path=results,
            state_file=state_file,
            clock=clock,
            finished_at="2026-12-04T10:00:05Z",
            mono_end=105.0,
            on_warning=on_warning,
        )
        is None
    )
    assert results.read_text(encoding="utf-8") == original
    assert list(tmp_path.glob("results.json.tmp-*")) == []
    assert len(seen) == 1


def test_stamp_completed_run_state_failure_says_results_were_stamped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """os.replace succeeded but save_run_state failed: the warning must say
    the results WERE stamped (DX9), not that they lack run timing."""
    from pkcs11_check.cli import test_cmd

    results = tmp_path / "results.json"
    results.write_text(
        json.dumps({"tool": "pkcs11-check", "summary": {}, "units": []}), encoding="utf-8"
    )
    state_file = tmp_path / "state.json"
    save_run_state(state_file, _empty_state())
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="file",
        selection={"slot_index": 0},
    )

    def _boom(path: Path, state: FileRunState) -> None:
        raise OSError("state disk full")

    monkeypatch.setattr(test_cmd, "save_run_state", _boom)
    seen, on_warning = _warnings()
    assert (
        test_cmd._stamp_completed_run(
            results_path=results,
            state_file=state_file,
            clock=clock,
            finished_at="2026-12-04T10:00:05Z",
            mono_end=105.0,
            on_warning=on_warning,
        )
        is None
    )
    assert "run" in json.loads(results.read_text(encoding="utf-8"))
    assert len(seen) == 1
    assert "were stamped" in seen[0]
    assert "lack run timing" not in seen[0]


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_stamp_completed_run_preserves_report_mode(tmp_path: Path) -> None:
    """Atomic stamping keeps the existing report's mode (0600 stays 0600, DX4)."""
    from pkcs11_check.cli import test_cmd

    results = tmp_path / "results.json"
    results.write_text(
        json.dumps({"tool": "pkcs11-check", "summary": {}, "units": []}), encoding="utf-8"
    )
    os.chmod(results, 0o600)
    state_file = tmp_path / "state.json"
    save_run_state(state_file, _empty_state())
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="file",
        selection={"slot_index": 0},
    )
    seen, on_warning = _warnings()
    block = test_cmd._stamp_completed_run(
        results_path=results,
        state_file=state_file,
        clock=clock,
        finished_at="2026-12-04T10:00:05Z",
        mono_end=105.0,
        on_warning=on_warning,
    )
    assert block is not None
    assert stat.S_IMODE(os.stat(results).st_mode) == 0o600
    assert seen == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_stamp_completed_run_staging_never_exceeds_report_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The staging file holds report bytes at a restrictive mode from
    creation: with umask 022 and a 0600 report, a chmod spy must observe
    the temp at 0600 (never 0644) with content already staged (EX3)."""
    from pkcs11_check.cli import test_cmd

    results = tmp_path / "results.json"
    results.write_text(
        json.dumps({"tool": "pkcs11-check", "summary": {}, "units": []}), encoding="utf-8"
    )
    os.chmod(results, 0o600)
    state_file = tmp_path / "state.json"
    save_run_state(state_file, _empty_state())
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="file",
        selection={"slot_index": 0},
    )
    real_chmod = os.chmod
    observed: list[tuple[str, int, int]] = []

    def _spy(path: Any, mode: int, *args: Any, **kwargs: Any) -> None:
        staged = Path(os.fspath(path))
        if ".tmp-" in staged.name:
            observed.append(
                (staged.name, stat.S_IMODE(os.stat(staged).st_mode), staged.stat().st_size)
            )
        return real_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr(test_cmd.os, "chmod", _spy)
    old_umask = os.umask(0o022)
    try:
        seen, on_warning = _warnings()
        block = test_cmd._stamp_completed_run(
            results_path=results,
            state_file=state_file,
            clock=clock,
            finished_at="2026-12-04T10:00:05Z",
            mono_end=105.0,
            on_warning=on_warning,
        )
    finally:
        os.umask(old_umask)
    assert block is not None
    assert seen == []
    assert len(observed) == 1
    _, staged_mode, staged_size = observed[0]
    assert staged_size > 0
    assert staged_mode == 0o600
    assert stat.S_IMODE(os.stat(results).st_mode) == 0o600


def test_stamp_completed_run_chmod_failure_keeps_original(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A chmod failure aborts the stamp: the original report is preserved
    byte-identical (never published at the wider mode), the staging file
    is cleaned up, and exactly one warning fires (EX3)."""
    from pkcs11_check.cli import test_cmd

    before = json.dumps({"tool": "pkcs11-check", "summary": {}, "units": []})
    results = tmp_path / "results.json"
    results.write_text(before, encoding="utf-8")
    state_file = tmp_path / "state.json"
    save_run_state(state_file, _empty_state())
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="file",
        selection={"slot_index": 0},
    )
    real_chmod = os.chmod

    def _boom(path: Any, mode: int, *args: Any, **kwargs: Any) -> None:
        if ".tmp-" in Path(os.fspath(path)).name:
            raise OSError("chmod denied")
        return real_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr(test_cmd.os, "chmod", _boom)
    seen, on_warning = _warnings()
    assert (
        test_cmd._stamp_completed_run(
            results_path=results,
            state_file=state_file,
            clock=clock,
            finished_at="2026-12-04T10:00:05Z",
            mono_end=105.0,
            on_warning=on_warning,
        )
        is None
    )
    assert results.read_text(encoding="utf-8") == before
    assert "run" not in json.loads(results.read_text(encoding="utf-8"))
    assert list(tmp_path.glob("results.json.tmp-*")) == []
    assert len(seen) == 1
    assert "lack run timing" in seen[0]


def test_early_failure_results_carry_run_block(tmp_path: Path) -> None:
    from pkcs11_check.cli import test_cmd

    out = tmp_path / "results.json"
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="file",
        selection={"slot_index": 0},
    )
    test_cmd._write_early_failure_results(
        output="json",
        output_file=str(out),
        module=tmp_path / "m.so",
        status="crashed",
        legacy_returncode=1,
        observation=None,
        case_selection=None,
        preflight_evidence_path=None,
        state_file=tmp_path / "state.json",
        prior_state=None,
        provenance={"framework": {"version": "v1"}},
        retain=(True, b""),
        refused_tail=None,
        resume=False,
        console=test_cmd.console,
        run_clock=clock,
        run_finished_at="2026-12-04T10:00:05Z",
        run_mono_end=105.0,
    )
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["run"]["mode"] == "fresh"
    assert payload["run"]["wall_seconds"] == 5.0
    assert payload["contract_version"] == "1"


def test_none_path_artifacts_carry_run_block(tmp_path: Path) -> None:
    from pkcs11_check.cli.test_cmd import _assemble_json_artifacts_from_jsonl

    raw = tmp_path / "raw.jsonl"
    raw.write_text("", encoding="utf-8")
    clock = provenance_mod.RunClock(
        started_at="2026-12-04T10:00:00Z",
        mono_start=100.0,
        mode="fresh",
        isolation="none",
        selection={"slot_index": 0},
    )
    payload = _assemble_json_artifacts_from_jsonl(
        raw,
        str(tmp_path / "results.json"),
        {"framework": {"version": "v1"}},
        run_clock=clock,
        run_finished_at="2026-12-04T10:00:05Z",
        run_mono_end=105.0,
    )
    assert payload["run"]["isolation"] == "none"
    assert payload["run"]["wall_seconds"] == 5.0
    assert payload["contract_version"] == "1"


# ---------------------------------------------------------------------------
# SoftHSM smokes: build file absent vs present (shape assertions only)
# ---------------------------------------------------------------------------


def _find_softhsm() -> Path | None:
    for candidate in (
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/softhsm/libsofthsm2.so",
        "/lib/softhsm/libsofthsm2.so",
    ):
        if Path(candidate).exists():
            return Path(candidate)
    return None


def _init_softhsm_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    tokens = tmp_path / "tokens"
    tokens.mkdir()
    conf = tmp_path / "softhsm2.conf"
    conf.write_text(
        f"directories.tokendir = {tokens}\nobjectstore.backend = file\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SOFTHSM2_CONF", str(conf))
    init = subprocess.run(
        [
            "softhsm2-util",
            "--init-token",
            "--free",
            "--label",
            "prov-smoke",
            "--so-pin",
            "12345678",
            "--pin",
            "1234",
        ],
        capture_output=True,
        timeout=60,
    )
    if init.returncode != 0:
        pytest.skip(f"cannot init SoftHSM token: {init.stderr.decode()[:200]}")


def _small_testcases_target() -> str:
    from pkcs11_check.core.test_selection import get_testcases_root

    root = get_testcases_root()
    candidate = root / "test_slot.py"
    if candidate.exists():
        return str(candidate)
    raise AssertionError("smoke target testcases/test_slot.py missing")


def _run_smoke(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    module: Path,
    extra_args: list[str],
) -> dict[str, Any]:
    import shutil

    if shutil.which("softhsm2-util") is None:
        pytest.skip("SoftHSM not installed")
    _init_softhsm_token(tmp_path, monkeypatch)
    from pkcs11_check.cli.app import app
    from tests._plain_cli_runner import PlainCliRunner

    out = tmp_path / "results.json"
    state = tmp_path / "state.json"
    runner = PlainCliRunner()
    result = runner.invoke(
        app,
        [
            "test",
            "--module",
            str(module),
            "--slot",
            "0",
            "--pin",
            "1234",
            "--isolation",
            "file",
            "--output",
            "json",
            "--output-file",
            str(out),
            "--state-file",
            str(state),
            "--timeout",
            "60",
            _small_testcases_target(),
            *extra_args,
        ],
    )
    assert out.exists(), result.output
    return json.loads(out.read_text(encoding="utf-8"))


def test_smoke_softhsm_without_build_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PR-A gate (ubuntu): absent build file => silent, shapes present."""
    module = _find_softhsm()
    if module is None:
        pytest.skip("SoftHSM not installed")
    monkeypatch.delenv(provenance_mod.BUILD_PROVENANCE_ENV_VAR, raising=False)
    monkeypatch.setattr(
        provenance_mod, "DEFAULT_BUILD_PROVENANCE_PATH", str(tmp_path / "absent.json")
    )
    payload = _run_smoke(tmp_path, monkeypatch, module, [])
    assert payload["contract_version"] == "1"
    run = payload["run"]
    assert run["mode"] == "fresh"
    facts = payload["provenance"]["module"]
    assert facts["token"]["manufacturer"] == "SoftHSM project"
    assert facts["token"]["model"] == "SoftHSM v2"
    assert facts["token"]["flags"] & 0x400  # initialized
    assert facts["slot"]["flags"] & 1  # with a token
    assert facts["mechanism_info"]["CKM_AES_CBC"]["max_key_size"] == 32
    assert "prov-smoke" not in json.dumps(payload["provenance"])  # the label
    assert run["isolation"] == "file"
    assert run["selection"]["slot_index"] == 0
    assert run["selection"]["targets"] == [_small_testcases_target()]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", run["started_at"])
    prov = payload["provenance"]
    assert prov["platform"]["system"] == std_platform.system()
    assert prov["module"]["file"]["basename"] == module.name
    assert prov["module"]["file"]["sha256"] == hashlib.sha256(module.read_bytes()).hexdigest()
    assert prov["module"]["manufacturer_id"] == "SoftHSM"
    assert prov["module"]["library_description"] == "Implementation of PKCS11"
    assert re.fullmatch(r"\d+\.\d+", prov["module"]["cryptoki_version"])
    assert re.fullmatch(r"\d+\.\d+", prov["module"]["library_version"])
    assert set(prov["module"]) <= {
        "file",
        "manufacturer_id",
        "library_description",
        "library_version",
        "cryptoki_version",
        "slot",
        "token",
        "crypto_libraries",
        "mechanism_info",
    }
    assert "provider" not in prov


def test_smoke_softhsm_with_build_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PR-A gate (ubuntu): present build file => asserted blocks ride through."""
    module = _find_softhsm()
    if module is None:
        pytest.skip("SoftHSM not installed")
    build = tmp_path / "build.json"
    build.write_text(
        json.dumps(
            {
                "provider": {
                    "name": "softhsm2",
                    "ref": "2.7.0",
                    "commit": "smoke-commit",
                    "manifest_key": "softhsm2_release",
                    "matches_manifest_pin": False,
                },
                "crypto_backend": {"name": "openssl", "version": "3.x"},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(provenance_mod.BUILD_PROVENANCE_ENV_VAR, str(build))
    payload = _run_smoke(tmp_path, monkeypatch, module, [])
    assert payload["contract_version"] == "1"
    prov = payload["provenance"]
    assert prov["provider"]["manifest_key"] == "softhsm2_release"
    assert prov["provider"]["matches_manifest_pin"] is False
    assert prov["crypto_backend"] == {"name": "openssl", "version": "3.x"}
    assert prov["module"]["file"]["basename"] == module.name
    assert payload["run"]["mode"] == "fresh"
