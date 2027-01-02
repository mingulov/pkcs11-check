"""Synthetic, explicitly local prepare/restore tests. No network or provider."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from pkcs11_check.cli import fetch_cmd, shard_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.provenance import corpus_receipt_v1
from tests._plain_cli_runner import PIPED, PlainCliRunner
from tests.test_shard_planner import STUBS, _plan_args
from tests.test_shard_planner import _planner_env as _planner_env

CLI = PlainCliRunner()
PAYLOAD = {
    "public/case/answer.json": b'{"sum":5}\n',
    "public/case/input.json": b'{"a":2,"b":3}\n',
    "public/case/.index": b"1\n",
    "NOTICE": b"generated arithmetic controls\n",
}
PREFIX = "stub-main/"
COMMIT = "a" * 40
type Pins = dict[str, dict[str, object]]


def sha(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def stamp(data: dict[str, bytes]) -> str:
    records = b"pkcs11-check-extracted-v1\n" + b"".join(
        name.encode() + b"\0" + str(len(blob)).encode() + b"\0" + sha(blob).encode() + b"\n"
        for name, blob in sorted(data.items())
    )
    return sha(records)


@pytest.fixture()
def sources(monkeypatch: pytest.MonkeyPatch) -> Pins:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, mode="w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, blob in {**PAYLOAD, "unselected/note.txt": b"not selected\n"}.items():
            z.writestr(PREFIX + name, blob)
    archive = stream.getvalue()
    entry = dict(
        repo="example/arithmetic",
        commit=COMMIT,
        commit_date="2026-01-01T00:00:00Z",
        archive_sha256=sha(archive),
        include=["public/", "NOTICE"],
    )
    pins: Pins = {"stub": entry}

    def download(url: str, dest: Path, label: str) -> None:
        assert url == f"https://github.com/example/arithmetic/archive/{COMMIT}.zip"
        assert label in ("Downloading stub", "Downloading side") and dest.name == "archive.zip"
        dest.write_bytes(archive)

    def deny(*args: object, **kw: object) -> None:
        raise AssertionError("offline control")

    monkeypatch.setattr(fetch_cmd, "_load_manifest", lambda: pins)
    monkeypatch.setattr(fetch_cmd, "_download_with_progress", download)
    monkeypatch.setattr(fetch_cmd, "urlopen", deny)
    return pins


def prepare(root: Path, seconds: int = 0) -> None:
    assert not root.exists()
    with patch.object(fetch_cmd, "datetime") as clock:
        clock.now.return_value = datetime.fromisoformat(f"2026-02-01T00:00:0{seconds}+00:00")
        result = CLI.invoke(app, ["fetch-data", "all", "--data-dir", str(root)])
    assert result.exit_code == 0, (result.exception, result.output)
    assert blobs(root / "stub") == PAYLOAD


def blobs(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def request(root: Path, *args: str, code: int = 0) -> dict[str, Any]:
    before = blobs(root)
    with patch.object(fetch_cmd, "_download_with_progress", side_effect=AssertionError("no fetch")):
        result = PIPED.invoke(app, ["fetch-data", "--data-dir", str(root), *args])
    assert result.exit_code == code, (result.exception, result.output)
    assert blobs(root) == before
    obj: dict[str, Any] = json.loads(result.output)
    assert obj["schema"] == 1 and str(root) not in result.output
    assert obj["status"] == {0: "verified", 1: "miss", 2: "invalid"}[code]
    return obj


def key_of(root: Path, *names: str) -> str:
    """The key as a shell gets it: the only line of the output."""
    before = blobs(root)
    with patch.object(fetch_cmd, "_download_with_progress", side_effect=AssertionError("no fetch")):
        result = PIPED.invoke(
            app, ["fetch-data", *names, "--data-dir", str(root), "--snapshot-key"]
        )
    assert result.exit_code == 0 and blobs(root) == before, result.output
    assert re.fullmatch(r"pkcs11-check-data-v1-[a-f0-9]{64}\n", result.stdout)
    return result.stdout.strip()


def test_cold_missing_lookup_and_verified_fanout(tmp_path: Path, sources: Pins) -> None:
    root = tmp_path / "fresh"
    key = key_of(root)
    request(root, "--verify-snapshot", code=1)
    assert not root.exists()
    prepare(root)
    large = request(root, "--verify-snapshot")
    assert large["trust"] == "local-consistency"
    assert large["cache_key"] == key and large["source_count"] == 1
    assert large["payload_files"] == len(PAYLOAD)
    assert large["payload_bytes"] == sum(map(len, PAYLOAD.values()))
    exact = corpus_receipt_v1(root).sha256
    assert isinstance(exact, str) and large["corpus_receipt_sha256"] == exact
    versions = json.loads((root / "versions.json").read_bytes())
    assert versions["stub"]["payload_sha256_v1"] == stamp(PAYLOAD)
    copy = shutil.copytree(root, tmp_path / "received")
    assert request(copy, "--verify-snapshot", "--expect-receipt", exact) == {
        **large,
        "trust": "expected-receipt",
    }
    # A separately prepared source can hit the lookup key but cannot join this plan.
    later = tmp_path / "later"
    prepare(later, 1)
    other = request(later, "--verify-snapshot")
    assert other["cache_key"] == large["cache_key"]
    assert other["payload_set_sha256"] == large["payload_set_sha256"]
    assert other["corpus_receipt_sha256"] != exact
    request(later, "--verify-snapshot", "--expect-receipt", exact, code=1)


@pytest.mark.parametrize(
    "change",
    [
        "repo",
        "commit",
        "commit_date",
        "include",
        "archive_sha256",
        "missing_source",
        "extra_source",
    ],
)
def test_lookup_key_tracks_all_pins_and_extraction(
    tmp_path: Path, sources: Pins, change: str
) -> None:
    root = tmp_path / "data"
    prepare(root)
    key = key_of(root)
    sources["stub"]["include"] = ["NOTICE", "public/"]
    sources["stub"]["description"] = "cosmetic"
    assert key_of(root) == key
    request(root, "--verify-snapshot")
    if change in ("missing_source", "extra_source"):
        sources["second"] = dict(sources["stub"])
        if change == "missing_source":
            del sources["stub"]
    else:
        sources["stub"][change] = {
            "repo": "example/another",
            "commit": "b" * 40,
            "commit_date": "2026-01-02T00:00:00Z",
            "include": ["public/"],
            "archive_sha256": "0" * 64,
        }[change]
    assert key_of(root) != key
    request(root, "--verify-snapshot", code=1)


def rewrite(root: Path, change: str) -> None:
    data = root / "stub/public/case"
    path = root / "versions.json"
    old = json.loads(path.read_bytes())
    if change == "same-size":
        p = data / "answer.json"
        st = p.stat()
        p.write_bytes(b'{"sum":6}\n')
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
    elif change == "missing-pair":
        (data / "answer.json").unlink()
    elif change == "missing-hidden":
        (data / ".index").unlink()
    elif change == "different-name":
        (data / "answer.json").rename(data / "renamed.json")
    elif change == "unselected":
        (root / "stub/extra.txt").write_bytes(b"extra")
    elif change == "extra-root":
        (root / "extra.txt").write_bytes(b"extra")
    elif change == "empty-dir":
        (data / "empty").mkdir()
    elif change == "missing-lock":
        (root / "versions.json.lock").unlink()
    elif change == "other-lock":
        (root / "versions.json.lock").write_bytes(b"another lock\n")
    elif change == "duplicate":
        raw = path.read_bytes()
        path.write_bytes(b'{"stub":{},' + raw[1:])
    elif change == "duplicate-key":
        raw = path.read_bytes()
        path.write_bytes(raw.replace(b'"repo":', b'"repo":"example/arithmetic","repo":'))
    else:
        rec = old["stub"]
        if change == "legacy":
            rec.pop("payload_sha256_v1", None)
        elif change == "null":
            rec["payload_sha256_v1"] = None
        elif change == "wrong-stamp":
            rec["payload_sha256_v1"] = "0" * 64
        elif change == "other-source":
            rec["repo"] = "example/other"
        elif change == "foreign-field":
            rec["extension"] = "not part of the transfer contract"
        elif change == "bad-clock":
            rec["fetched_at"] = "not a time"
        elif change == "no-include":
            rec.pop("include_sha256")
        else:
            raise AssertionError(change)
        path.write_text(json.dumps(old, sort_keys=True, indent=2) + "\n", encoding="utf-8")


@pytest.mark.parametrize(
    "change",
    [
        "same-size",
        "missing-pair",
        "missing-hidden",
        "different-name",
        "unselected",
        "extra-root",
        "empty-dir",
        "missing-lock",
        "other-lock",
        "duplicate",
        "duplicate-key",
        "legacy",
        "null",
        "wrong-stamp",
        "other-source",
        "foreign-field",
        "bad-clock",
        "no-include",
    ],
)
def test_no_share_on_unverified_or_incomplete_restore(
    tmp_path: Path, sources: Pins, change: str
) -> None:
    root = tmp_path / "data"
    prepare(root)
    rewrite(root, change)
    assert request(root, "--verify-snapshot", code=1)["reason"]


@pytest.mark.parametrize(
    "args",
    [
        ("--snapshot-key", "--verify-snapshot"),
        ("--expect-receipt", "0" * 64),
        ("--expect-receipt", "abc", "--verify-snapshot"),
        ("--verify-snapshot", "--checksums"),
        ("--status", "--verify-snapshot"),
        ("nonsense", "--verify-snapshot"),
        ("", "--verify-snapshot"),
    ],
)
def test_bad_flags_are_read_only(tmp_path: Path, sources: Pins, args: tuple[str, ...]) -> None:
    root = tmp_path / "data"
    request(root, *args, code=2)
    assert not root.exists()


@pytest.mark.parametrize(
    "change",
    [
        "current",
        "legacy",
        "same-size",
        "missing-pair",
        "wrong-stamp",
        "null",
        "duplicate",
        "duplicate-key",
        "other-source",
    ],
)
def test_planner_refuses_extracted_drift_before_preflight(
    _planner_env: dict[str, Path], sources: Pins, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    env = _planner_env
    assert env["module"].read_bytes() == b""
    assert {p.name: p.read_text(encoding="utf-8") for p in env["tree"].glob("*.py")} == STUBS
    root = env["root"] / "dedicated"
    prepare(root)
    if change != "current":
        rewrite(root, change)
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(root))
    monkeypatch.setattr(shard_cmd, "_pin_manifest", lambda: sources)
    expected = 0 if change in ("current", "legacy") else 2
    if expected:

        def no_preflight(*args: object, **kwargs: object) -> None:
            raise AssertionError("must fail before preflight")

        monkeypatch.setattr(shard_cmd, "run_preflight_subprocess", no_preflight)
    out = env["root"] / "plan"
    result = CLI.invoke(app, _plan_args(env, out))
    assert result.exit_code == expected, (result.exception, result.output)
    if expected:
        assert "mismatch" in result.output and not out.exists()
    else:
        obj = json.loads((out / "plan.json").read_bytes())
        assert obj["corpus"]["receipt_sha256"] == corpus_receipt_v1(root).sha256


def test_payload_single_read_and_v1_identity_unchanged(
    tmp_path: Path, sources: Pins, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "data"
    prepare(root)
    original = Path.open
    reads = []

    def count(path: Path, *args: Any, **kw: Any) -> Any:
        if path.is_relative_to(root / "stub"):
            reads.append(path.relative_to(root / "stub").as_posix())
        return original(path, *args, **kw)

    expected = hashlib.sha256()
    for rel, blob in sorted(blobs(root).items()):
        expected.update(
            rel.encode() + b"\0" + str(len(blob)).encode() + b"\0" + sha(blob).encode() + b"\n"
        )
    with monkeypatch.context() as mp:
        mp.setattr(Path, "open", count)
        result = PIPED.invoke(app, ["fetch-data", "--data-dir", str(root), "--verify-snapshot"])
    assert result.exit_code == 0, result.output
    assert sorted(reads) == sorted(PAYLOAD)
    assert json.loads(result.output)["corpus_receipt_sha256"] == expected.hexdigest()


def test_unpinned_inputs_never_gain_a_digest_stamp(tmp_path: Path, sources: Pins) -> None:
    root = tmp_path / "placeholder"
    sources["stub"]["archive_sha256"] = "PLACEHOLDER"
    prepare(root)
    assert "payload_sha256_v1" not in json.loads((root / "versions.json").read_bytes())["stub"]
    refused = PIPED.invoke(app, ["fetch-data", "--snapshot-key"])
    assert refused.exit_code == 2 and refused.stdout == "", "the output is a key or nothing"
    request(root, "--verify-snapshot", code=2)


def test_product_lookup_without_network_or_prior_data(tmp_path: Path) -> None:
    root = tmp_path / "fresh"
    with patch.object(fetch_cmd, "urlopen", side_effect=AssertionError("read-only")):
        keys = {key_of(root, *names) for names in ([], ["all"], ["cctv wycheproof"], ["cctv"])}
    assert len(keys) == 3
    assert not root.exists()


def test_changed_payload_plus_changed_local_stamp_still_needs_trusted_digest(
    tmp_path: Path, sources: Pins
) -> None:
    root = tmp_path / "data"
    prepare(root)
    original = request(root, "--verify-snapshot")
    rewrite(root, "same-size")
    # Simulate another local export with self-consistent metadata. The
    # comparison is to the trusted prepare result, not a local label.
    path = root / "versions.json"
    rec = json.loads(path.read_bytes())
    rec["stub"]["payload_sha256_v1"] = stamp(blobs(root / "stub"))
    path.write_text(json.dumps(rec, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    local = request(root, "--verify-snapshot")
    assert local["trust"] == "local-consistency"
    assert original["cache_key"] == local["cache_key"]
    assert original["payload_set_sha256"] != local["payload_set_sha256"]
    request(
        root, "--verify-snapshot", "--expect-receipt", original["corpus_receipt_sha256"], code=1
    )


def test_native_manifest_newlines_affect_exact_receipt_not_payload(
    tmp_path: Path, sources: Pins
) -> None:
    root = tmp_path / "data"
    prepare(root)
    original = request(root, "--verify-snapshot")
    manifest = root / "versions.json"
    raw = manifest.read_bytes()
    manifest.write_bytes(
        raw.replace(b"\r\n", b"\n") if b"\r\n" in raw else raw.replace(b"\n", b"\r\n")
    )
    other = request(root, "--verify-snapshot")
    assert original["payload_set_sha256"] == other["payload_set_sha256"]
    assert original["corpus_receipt_sha256"] != other["corpus_receipt_sha256"]


def test_snapshot_must_be_explicit_and_never_uses_ambient_dir(
    tmp_path: Path, sources: Pins, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "own"
    prepare(root)
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(root))
    result = PIPED.invoke(app, ["fetch-data", "--verify-snapshot"])
    assert result.exit_code == 2 and json.loads(result.output)["status"] == "invalid"


def test_invalid_receipt_cannot_leave_cached_facts(tmp_path: Path, sources: Pins) -> None:
    root = tmp_path / "data"
    prepare(root)
    facts: dict[str, tuple[int, str]] = {}
    assert corpus_receipt_v1(root, file_facts=facts).state == "present"
    assert len(facts) == len(PAYLOAD) + 2
    (root / "versions.json").write_text("{}", encoding="utf-8")
    assert corpus_receipt_v1(root, file_facts=facts).state == "error"
    assert not facts


@pytest.mark.parametrize(
    "s",
    [
        "2026-02-01T10:20:30",
        "2026-02-29T00:00:00Z",
        "2026-02-01T00:00:00+01:00",
        "2026-02-01T00:00:00.1Z",
        "",
    ],
)
def test_validate_fetched_at_before_dropping_from_payload_key(
    tmp_path: Path, sources: Pins, s: str
) -> None:
    root = tmp_path / "data"
    prepare(root)
    path = root / "versions.json"
    metadata = json.loads(path.read_bytes())
    metadata["stub"]["fetched_at"] = s
    path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    request(root, "--verify-snapshot", code=1)


@pytest.mark.parametrize(
    "change",
    ["other-source", "commit_date", "null", "no-include", "legacy", "same-size", "bad-clock"],
)
def test_fetch_status_agrees_on_pin_metadata_not_payload(
    tmp_path: Path, sources: Pins, change: str
) -> None:
    root = tmp_path / "data"
    prepare(root)
    if change == "commit_date":
        sources["stub"]["commit_date"] = "2026-01-03T00:00:00Z"
    else:
        rewrite(root, change)
    state = fetch_cmd._status_payload(root)["sources"]
    assert isinstance(state, dict)
    # "current" is a quick pin check. It cannot certify bytes or transferability.
    expected = "current" if change in ("legacy", "same-size", "bad-clock") else "stale"
    assert state["stub"]["state"] == expected
    request(root, "--verify-snapshot", code=1)
    if expected == "stale":
        result = CLI.invoke(app, ["fetch-data", "all", "--data-dir", str(root)])
        assert result.exit_code == 0, (result.exception, result.output)
        request(root, "--verify-snapshot")


def test_two_sources_including_unfiltered_tree(tmp_path: Path, sources: Pins) -> None:
    root = tmp_path / "data"
    sources["side"] = dict(sources["stub"])
    del sources["side"]["include"]
    prepare(root)
    other = blobs(root / "side")
    assert other == {**PAYLOAD, "unselected/note.txt": b"not selected\n"}
    found = request(root, "--verify-snapshot")
    assert found["source_count"] == 2
    assert found["payload_files"] == len(PAYLOAD) + len(other)
    assert found["payload_bytes"] == sum(map(len, PAYLOAD.values())) + sum(map(len, other.values()))
    versions = json.loads((root / "versions.json").read_bytes())
    assert versions["side"]["include_sha256"] == ""
    assert versions["side"]["payload_sha256_v1"] == stamp(other)
    (root / "side/unselected/note.txt").unlink()
    request(root, "--verify-snapshot", code=1)


def test_a_choice_of_sources_has_a_snapshot_of_its_own(tmp_path: Path, sources: Pins) -> None:
    sources |= {"side": dict(sources["stub"]), "other": dict(sources["stub"])}
    root = tmp_path / "data"
    for name in ("stub", "side"):
        assert CLI.invoke(app, ["fetch-data", name, "--data-dir", str(root)]).exit_code == 0
    for names in ("stub side", "side, stub", "side,stub side"):
        assert request(root, names, "--verify-snapshot")["source_count"] == 2
        assert key_of(root, names) == key_of(root, "stub side")
    assert key_of(root, "stub") != key_of(root, "stub side") != key_of(root)
    for names in ("stub", "all", "stub other"):
        request(root, names, "--verify-snapshot", code=1)


@pytest.mark.parametrize("args", [["--force"], ["nonsense"], ["--output", "json"]])
def test_a_key_that_cannot_be_made_leaves_the_output_empty(sources: Pins, args: list[str]) -> None:
    result = PIPED.invoke(app, ["fetch-data", "--snapshot-key", *args])
    assert (result.exit_code, result.stdout) == (2, "")
    assert "--snapshot-key" in result.stderr


def test_archive_mismatch_prevents_stamping(tmp_path: Path, sources: Pins) -> None:
    root = tmp_path / "data"
    sources["stub"]["archive_sha256"] = "0" * 64
    result = CLI.invoke(app, ["fetch-data", "all", "--data-dir", str(root)])
    assert result.exit_code == 1
    assert not (root / "versions.json").exists() and not (root / "stub").exists()
    request(root, "--verify-snapshot", code=1)
