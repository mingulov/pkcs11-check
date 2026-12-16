from __future__ import annotations

import json
import shutil
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from pkcs11_check.cli import fetch_cmd
from pkcs11_check.provenance import corpus_receipt_v1


def test_transfer_prepared_bytes_not_a_second_cold_fetch(tmp_path: Path) -> None:
    """The existing v1 plan digest includes fetch metadata and extra files."""
    entry: dict[str, object] = dict(
        repo="example/stub", commit="0" * 40, archive_sha256="a" * 64, include=["stub/"]
    )

    def prepare(root: Path, second: int) -> str:
        leaf = root / "stub/vectors.json"
        leaf.parent.mkdir(parents=True)
        leaf.write_bytes(b'{"n":7}\n')
        with patch.object(fetch_cmd, "datetime") as clock:
            clock.now.return_value = datetime.fromisoformat(f"2026-01-01T00:00:0{second}+00:00")
            fetch_cmd._record_fetched_version("stub", entry, root)
        receipt = corpus_receipt_v1(root)
        assert receipt.state == "present" and receipt.file_count == 2
        assert receipt.sha256 is not None
        return receipt.sha256

    source = tmp_path / "source"
    later = tmp_path / "later"
    planned = prepare(source, 0)
    assert prepare(later, 1) != planned
    assert prepare(tmp_path / "same", 0) == planned
    docs = [json.loads((root / "versions.json").read_bytes()) for root in (source, later)]
    assert docs[0]["stub"].pop("fetched_at") != docs[1]["stub"].pop("fetched_at")
    assert docs[0] == docs[1]

    # The normal fetch path also has a lock. Preserve even metadata,
    # independent of location; do not make real payload drift match.
    (source / "versions.json.lock").write_bytes(b"lock\n")
    with_lock = corpus_receipt_v1(source)
    assert with_lock.sha256 and with_lock.sha256 != planned
    copy = shutil.copytree(source, tmp_path / "worker")
    assert corpus_receipt_v1(copy) == with_lock
    (copy / "stub/vectors.json").write_bytes(b'{"n":6}\n')
    assert corpus_receipt_v1(copy).sha256 != with_lock.sha256
