"""Empty positive ACVP messages are distinct from absent or inconsistent data."""

from __future__ import annotations

import hmac
import json
import runpy
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases.acvp import acvp_loader
from tests._pinned_vectors import skip_unless_pinned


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


@pytest.mark.parametrize(
    ("case", "key", "mac", "absent"),
    [
        ("missing-key", "00" * 32, "aa" * 16, "key"),
        ("empty-key", "", "aa" * 16, None),
        ("non-string-key", 5, "aa" * 16, None),
        ("missing-mac", "00" * 32, "aa" * 16, "mac"),
        ("empty-mac", "00" * 32, "", None),
        ("non-string-mac", "00" * 32, 5, None),
    ],
    ids=[
        "missing-key",
        "empty-key",
        "non-string-key",
        "missing-mac",
        "empty-mac",
        "non-string-mac",
    ],
)
def test_acvp_hmac_malformed_key_or_mac_is_loud(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    case: str,
    key: Any,
    mac: Any,
    absent: str | None,
) -> None:
    """A missing, empty, or non-string HMAC key/mac raises like msg does (W4-L3).

    Unlike msg (where an explicit empty value with msgLen=0 is a restored
    positive vector), an empty key or mac is malformed for HMAC vectors, so
    every row here must fail loud with the group and tcId named, never drop
    silently and never escape as a bare TypeError from bytes.fromhex.
    """
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    alg = "HMAC-SHA2-256-2.0"
    root = tmp_path / alg
    root.mkdir()
    prompt: dict[str, Any] = {
        "tcId": 7,
        "key": key,
        "keyLen": 256,
        "msg": "61",
        "msgLen": 8,
        "macLen": 128,
    }
    expected: dict[str, Any] = {"tcId": 7, "mac": mac}
    if absent == "key":
        del prompt["key"]
    elif absent == "mac":
        del expected["mac"]
    for name, row in [("prompt", prompt), ("expectedResults", expected)]:
        group: dict[str, Any] = {"tgId": 1, "tests": [row]}
        if name == "prompt":
            group["testType"] = "AFT"
        doc = {
            "vsId": 0,
            "algorithm": "HMAC-SHA2-256",
            "revision": "2.0",
            "testGroups": [group],
        }
        (root / f"{name}.json").write_text(json.dumps(doc), encoding="utf-8")

    leaf = Path(acvp_loader.__file__).with_name("test_acvp_hmac.py")
    with pytest.raises(ValueError, match=f"{alg}.*tcId=7"):
        runpy.run_path(str(leaf))


@pytest.mark.parametrize(
    ("case", "prompt_over", "expected_over"),
    [
        ("whitespace-key", {"key": " "}, {}),
        ("whitespace-mac", {}, {"mac": "  "}),
        ("msglen-contradicts-msg", {"msgLen": 0}, {}),
        ("msglen-string", {"msgLen": "8"}, {}),
        ("msglen-bool", {"msgLen": True}, {}),
        ("maclen-contradicts-mac", {"macLen": 256}, {}),
        ("maclen-string", {"macLen": "128"}, {}),
        ("keylen-contradicts-key", {"keyLen": 8}, {}),
        ("keylen-string", {"keyLen": "512"}, {}),
        ("keylen-bool", {"keyLen": True}, {}),
        ("nonhex-key", {"key": "zz"}, {}),
        ("oddlength-msg", {"msg": "abc"}, {}),
        ("nonhex-mac", {}, {"mac": "zz"}),
    ],
    ids=[
        "whitespace-key",
        "whitespace-mac",
        "msglen-contradicts-msg",
        "msglen-string",
        "msglen-bool",
        "maclen-contradicts-mac",
        "maclen-string",
        "keylen-contradicts-key",
        "keylen-string",
        "keylen-bool",
        "nonhex-key",
        "oddlength-msg",
        "nonhex-mac",
    ],
)
def test_acvp_hmac_decoded_and_length_contract_is_loud(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    case: str,
    prompt_over: dict[str, Any],
    expected_over: dict[str, Any],
) -> None:
    """Whitespace-only hex decodes empty; stated lengths must match in bits.

    ``bytes.fromhex`` ignores whitespace, so a whitespace-only key/mac is an
    empty decoded value, never a positive vector. ``keyLen``/``msgLen``/
    ``macLen`` are bit lengths (the pinned corpus convention), must be true
    ints, and must agree with the decoded byte widths. The empty-msg
    ``msgLen=0`` positive control stays accepted (message-selection test).
    """
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    alg = "HMAC-SHA2-256-2.0"
    root = tmp_path / alg
    root.mkdir()
    prompt: dict[str, Any] = {
        "tcId": 7,
        "key": "aa" * 64,
        "keyLen": 512,
        "msg": "61",
        "msgLen": 8,
        "macLen": 128,
    }
    prompt.update(prompt_over)
    expected: dict[str, Any] = {"tcId": 7, "mac": "bb" * 16}
    expected.update(expected_over)
    for name, row in [("prompt", prompt), ("expectedResults", expected)]:
        group: dict[str, Any] = {"tgId": 1, "tests": [row]}
        if name == "prompt":
            group["testType"] = "AFT"
        doc = {
            "vsId": 0,
            "algorithm": "HMAC-SHA2-256",
            "revision": "2.0",
            "testGroups": [group],
        }
        (root / f"{name}.json").write_text(json.dumps(doc), encoding="utf-8")

    leaf = Path(acvp_loader.__file__).with_name("test_acvp_hmac.py")
    with pytest.raises(ValueError, match=f"{alg}.*tcId=7"):
        runpy.run_path(str(leaf))


@pytest.mark.parametrize("missing", ["keyLen", "msgLen", "macLen"])
def test_acvp_hmac_missing_length_is_loud(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    missing: str,
) -> None:
    """An HMAC vector carrying data without its stated bit length raises (Y2-3).

    ``keyLen``/``msgLen``/``macLen`` are REQUIRED whenever the vector carries
    the corresponding key/msg/mac. An omitted ``macLen`` used to default a
    1-byte expected MAC to 256 bits, manufacturing a false provider failure
    out of a malformed fixture; an omitted ``keyLen``/``msgLen`` was silently
    skipped by the agreement check. Every omission fails loud naming alg+tcId.
    """
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    alg = "HMAC-SHA2-256-2.0"
    root = tmp_path / alg
    root.mkdir()
    prompt: dict[str, Any] = {
        "tcId": 7,
        "key": "aa" * 32,
        "keyLen": 256,
        "msg": "61",
        "msgLen": 8,
        "macLen": 128,
    }
    del prompt[missing]
    expected: dict[str, Any] = {"tcId": 7, "mac": "bb" * 16}
    for name, row in [("prompt", prompt), ("expectedResults", expected)]:
        group: dict[str, Any] = {"tgId": 1, "tests": [row]}
        if name == "prompt":
            group["testType"] = "AFT"
        doc = {
            "vsId": 0,
            "algorithm": "HMAC-SHA2-256",
            "revision": "2.0",
            "testGroups": [group],
        }
        (root / f"{name}.json").write_text(json.dumps(doc), encoding="utf-8")

    leaf = Path(acvp_loader.__file__).with_name("test_acvp_hmac.py")
    with pytest.raises(ValueError, match=f"{alg}.*tcId=7"):
        runpy.run_path(str(leaf))


def test_acvp_hmac_pinned_corpus_counts() -> None:
    """Requiring HMAC lengths moves no pinned row: 10 algs x 150 rows (Y2-3).

    Every pinned HMAC vector carries keyLen/msgLen/macLen, so the Y2-3
    requirement accepts the whole pinned corpus unchanged.
    """
    if not acvp_loader.ACVP_DIR.exists():
        pytest.skip("ACVP vectors not cloned")
    leaf = Path(acvp_loader.__file__).with_name("test_acvp_hmac.py")
    rows = runpy.run_path(str(leaf))["_ALL_HMAC_VECTORS"]
    assert len(rows) == 1500, f"pinned HMAC corpus moved: {len(rows)} rows"
    per_alg: dict[str, int] = {}
    for vec_id, _vec in rows:
        alg_name = vec_id.rsplit("-tc", 1)[0]
        per_alg[alg_name] = per_alg.get(alg_name, 0) + 1
    assert len(per_alg) == 10, f"pinned HMAC algs moved: {sorted(per_alg)}"
    assert set(per_alg.values()) == {150}, f"pinned HMAC per-alg counts moved: {per_alg}"


def test_acvp_pinned_corpus_totals() -> None:
    """The pinned corpus is 182 algorithms and 151857 rows (Y2-3)."""
    skip_unless_pinned("acvp")
    algs = acvp_loader.list_acvp_algorithms()
    assert len(algs) == 182, f"pinned algorithm count moved: {len(algs)}"
    algs.remove("safePrimes-keyGen-1.0")  # NIST has no prompt file for it, and no test uses it
    total = sum(len(acvp_loader.load_acvp_vectors(alg)) for alg in algs)
    assert total == 151857, f"pinned row count moved: {total}"
