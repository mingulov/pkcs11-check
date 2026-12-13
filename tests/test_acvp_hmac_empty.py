"""Empty positive ACVP messages are distinct from absent or inconsistent data."""

from __future__ import annotations

import hmac
import json
import runpy
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases.acvp import acvp_loader


@pytest.mark.parametrize(
    ("case", "family", "digest", "message", "bits"),
    [
        ("empty-sha2", "SHA2-256", "sha256", "", 0),
        ("empty-sha3", "SHA3-256", "sha3_256", "", 0),
        ("nonempty", "SHA2-256", "sha256", "61", 8),
        ("missing", "SHA2-256", "sha256", None, 0),
        ("length-disagrees", "SHA2-256", "sha256", "", 8),
    ],
    ids=["empty-sha2", "empty-sha3", "nonempty", "missing", "length-disagrees"],
)
def test_acvp_hmac_message_selection(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    case: str,
    family: str,
    digest: str,
    message: str | None,
    bits: int,
) -> None:
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    alg = f"HMAC-{family}-2.0"
    root = tmp_path / alg
    root.mkdir()
    key = bytes(range(32))
    data = bytes.fromhex(message or "")
    mac = hmac.digest(key, data, digest)[:16]
    prompt: dict[str, Any] = {
        "tcId": 1,
        "key": key.hex(),
        "keyLen": 256,
        "msgLen": bits,
        "macLen": 128,
    }
    if message is not None:
        prompt["msg"] = message
    for name, row in [("prompt", prompt), ("expectedResults", {"tcId": 1, "mac": mac.hex()})]:
        group: dict[str, Any] = {"tgId": 1, "tests": [row]}
        if name == "prompt":
            group["testType"] = "AFT"
        doc = {"vsId": 0, "algorithm": f"HMAC-{family}", "revision": "2.0", "testGroups": [group]}
        (root / f"{name}.json").write_text(json.dumps(doc), encoding="utf-8")

    invalid = case in {"missing", "length-disagrees"}
    try:
        # Run the real module in an isolated namespace, observing exactly its pytest inputs.
        leaf = Path(acvp_loader.__file__).with_name("test_acvp_hmac.py")
        fn = runpy.run_path(str(leaf))["test_acvp_hmac"]
    except ValueError:
        if invalid:
            return
        raise
    rows = [pair for mark in fn.pytestmark if mark.name == "parametrize" for pair in mark.args[1]]
    if invalid:
        assert rows == [], "invalid local data was treated as a valid empty vector"
        return
    assert len(rows) == 1, "positive ACVP HMAC input disappeared before collection"
    vector_id, vector = rows[0]
    assert vector_id == f"{alg}-tc1"
    assert (vector["msg"], vector["mac_expected"]) == (data, mac)
