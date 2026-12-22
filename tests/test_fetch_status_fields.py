"""Receipt metadata, not payload verification, explains a fetch decision."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import fetch_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.corpus_snapshot import DIGEST_FIELD, matches_source_pin
from tests._plain_cli_runner import PIPED, PlainCliRunner

runner = PlainCliRunner()
PIN = {
    "repo": "example/vectors",
    "commit": "b" * 40,
    "commit_date": "2026-01-01",
    "archive_sha256": "a" * 64,
    "include": ["vectors/"],
}


def _seed(root: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(fetch_cmd, "_load_manifest", lambda: {"demo": PIN})

    def no_network(*a: object, **kw: object) -> None:
        pytest.fail("status must not fetch")

    monkeypatch.setattr(fetch_cmd, "urlopen", no_network)
    (root / "demo").mkdir()
    fetch_cmd._record_fetched_version("demo", PIN, root, payload_sha256_v1="d" * 64)
    return json.loads((root / "versions.json").read_bytes())["demo"]


def _status(root: Path, receipt: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    path = root / "versions.json"
    raw = json.dumps({"demo": receipt}).encode()
    path.write_bytes(raw)
    before = {p.relative_to(root) for p in root.rglob("*")}
    args = ["fetch-data", "--data-dir", str(root), "--status"]
    rich = runner.invoke(app, args)
    assert rich.exit_code == 0, (rich.exception, rich.output)
    machine = PIPED.invoke(app, [*args, "--output", "json"])
    assert machine.exit_code == 0, machine.output
    assert path.read_bytes() == raw and {p.relative_to(root) for p in root.rglob("*")} == before
    row = json.loads(machine.stdout)["sources"]["demo"]
    assert row["state"] == fetch_cmd._source_state("demo", PIN, {"demo": receipt}, root)
    return "".join(rich.output.split()), row


@pytest.mark.parametrize(
    "field", ["repo", "commit", "archive_sha256", "include_sha256", "commit_date", DIGEST_FIELD]
)
def test_stale_metadata_names_the_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    receipt = _seed(tmp_path, monkeypatch)
    receipt[field] = "0" * 40 if field == "commit" else "stale-value"
    assert not matches_source_pin(PIN, receipt)
    rich, row = _status(tmp_path, receipt)
    assert row["state"] == "stale" and row["mismatches"] == [field]
    assert row["fetched"] == receipt["commit"]
    assert (row["fetched"] == row["pinned"]) == (field != "commit")
    assert "stale" in rich and field in rich
    assert "stale-value" not in rich


def test_all_stale_reasons_in_stable_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    receipt = _seed(tmp_path, monkeypatch)
    receipt.update(repo="other", archive_sha256="old", commit_date="old")
    del receipt["include_sha256"]
    _, row = _status(tmp_path, receipt)
    assert row["mismatches"] == ["repo", "archive_sha256", "include_sha256", "commit_date"]
    assert row["pinned"] == row["fetched"]


@pytest.mark.parametrize("bad", [42, True, ["abc"], {"unexpected": 1}, "", "   ", None])
def test_unusable_commit_is_unrecorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad: Any
) -> None:
    receipt = _seed(tmp_path, monkeypatch)
    receipt["commit"] = bad
    rich, row = _status(tmp_path, receipt)
    assert "unrecorded" in rich
    assert row["state"] == "unrecorded" and row["fetched"] is None
    assert row["mismatches"] == []


def test_current_is_not_a_payload_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    receipt = _seed(tmp_path, monkeypatch)
    # Even an empty directory with a well-shaped stamp is metadata-current.
    receipt[DIGEST_FIELD] = "e" * 64
    _, row = _status(tmp_path, receipt)
    assert row["state"] == "current" and row["mismatches"] == []
    (tmp_path / "demo").rmdir()
    receipt["repo"] = "other"
    _, row = _status(tmp_path, receipt)
    assert row["state"] == "missing" and row["mismatches"] == []
    assert row["fetched"] == PIN["commit"]


def test_selection_omission_is_legacy_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    receipt = _seed(tmp_path, monkeypatch)
    del receipt["include_sha256"]
    pin = dict(PIN)
    del pin["include"]
    assert not matches_source_pin(pin, receipt)
    del receipt[DIGEST_FIELD]
    assert matches_source_pin(pin, receipt)
    assert not matches_source_pin({**pin, "include": []}, receipt)


@pytest.mark.parametrize("where", ["source", "commit", "include_sha256", "identical"])
def test_ambiguous_receipt_cannot_choose_the_last_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    from pkcs11_check.provenance import test_data_provenance

    receipt = _seed(tmp_path, monkeypatch)
    pins = {"demo": PIN, "other": PIN}
    monkeypatch.setattr(fetch_cmd, "_load_manifest", lambda: pins)
    (tmp_path / "other").mkdir()
    encoded = json.dumps(receipt)
    if where == "source":
        item = '"demo":{"commit":"old"},"demo":' + encoded
    else:
        key = "commit" if where == "identical" else where
        value = receipt[key] if where == "identical" else "old"
        item = '"demo":{' + json.dumps(key) + ":" + json.dumps(value) + "," + encoded[1:]
    raw = ("{" + item + ',"other":' + encoded + "}").encode()
    path = tmp_path / "versions.json"
    path.write_bytes(raw)
    args = ["fetch-data", "--data-dir", str(tmp_path), "--status", "-o", "json"]
    result = PIPED.invoke(app, args)
    assert result.exit_code == 0
    rows = json.loads(result.stdout)["sources"]
    assert rows["demo"]["state"] == "unrecorded" and rows["demo"]["fetched"] is None
    assert rows["other"]["state"] == "current"
    assert path.read_bytes() == raw
    fetched = fetch_cmd._read_fetched_versions(tmp_path)
    assert fetched == {"other": receipt}
    provenance = {
        r["name"]: r for r in test_data_provenance(pins, tmp_path, fetched_versions=fetched)
    }
    assert "fetched" not in provenance["demo"]
    assert provenance["other"]["fetched"]["commit"] == PIN["commit"]
    # A normal recording after replacement must not discard a valid sibling.
    fetch_cmd._record_fetched_version("demo", PIN, tmp_path)
    refreshed = json.loads(path.read_bytes())
    assert refreshed["other"] == receipt
    assert refreshed["demo"]["commit"] == PIN["commit"]


def test_normal_fetch_repairs_only_the_ambiguous_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    from tests.test_fetch_freshness_retry_status import _stub_download, _zip_bytes

    payload = _zip_bytes({"vectors/case.json": b"{}"})
    pin = {**PIN, "archive_sha256": hashlib.sha256(payload).hexdigest()}
    monkeypatch.setattr(fetch_cmd, "_load_manifest", lambda: {"demo": pin, "other": pin})
    calls: dict[str, Any] = {}
    monkeypatch.setattr(fetch_cmd, "_download_with_progress", _stub_download(payload, calls))
    for name in ("demo", "other"):
        (tmp_path / name).mkdir()
        fetch_cmd._record_fetched_version(name, pin, tmp_path)
    path = tmp_path / "versions.json"
    before = json.loads(path.read_bytes())
    path.write_text('{"demo":{},' + json.dumps(before)[1:], encoding="utf-8")
    (tmp_path / "other" / "untouched").write_bytes(b"intact")

    args = ["fetch-data", "all", "--data-dir", str(tmp_path)]
    for _ in range(2):
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output
        assert calls.get("count") == 1
        assert (tmp_path / "demo/vectors/case.json").read_bytes() == b"{}"
        assert (tmp_path / "other/untouched").read_bytes() == b"intact"
        after = json.loads(path.read_bytes())
        assert after["other"] == before["other"]
        assert matches_source_pin(pin, after["demo"])
