"""Offline digest projection from ACVP fixtures. No provider or import gate override."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases.acvp import acvp_loader
from pkcs11_check.testcases.acvp._digest_cases import digest_cases

_SHAKE = "SHAKE-128-1.0"


@pytest.mark.parametrize(
    ("name", "digest_size", "oracle"),
    [
        ("SHA2-256-1.0", 32, hashlib.sha256),
        ("SHA3-512-2.0", 64, hashlib.sha3_512),
        (_SHAKE, None, hashlib.shake_128),
        ("SHAKE-256-1.0", None, hashlib.shake_256),
    ],
)
def test_zero_bits_not_a_zero_octet(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    name: str,
    digest_size: int | None,
    oracle: Any,
) -> None:
    # Paired on disk, with answers reversed. ACVP permits the "00"
    # placeholder at zero bits; the same bytes at eight bits are data.
    folder = tmp_path / name
    folder.mkdir()
    prompt, answer = [], []
    for case, (bits, text, msg) in enumerate(((0, "", b""), (0, "00", b""), (8, "00", b"\0"))):
        row = {"tcId": case, "len": bits, "msg": text}
        if digest_size is None:
            row["outLen"] = 136
            md = oracle(msg).hexdigest(17)
        else:
            md = oracle(msg).hexdigest()
        prompt.append(row)
        answer.append({"tcId": case, "md": md})
    common = {"vsId": 3, "algorithm": name.rsplit("-", 1)[0]}
    for stem, rows in (("prompt", prompt), ("expectedResults", answer[::-1])):
        document = {**common, "testGroups": [{"tgId": 1, "testType": "AFT", "tests": rows}]}
        (folder / f"{stem}.json").write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)

    rows = acvp_loader.load_acvp_vectors(name)
    selected = digest_cases(name, rows, digest_bytes=digest_size, limit=15)
    assert [key for key, _ in selected] == [f"{name}-tc{i}" for i in range(3)]
    assert [r["msg"] for _, r in selected] == [b"", b"", b"\0"]
    for i, (_, r) in enumerate(selected):
        assert r["expected_md"].hex() == answer[i]["md"]
        assert r["msg_len"] == len(r["msg"]) * 8
        assert r["_source"] == f"acvp:{name}"
        assert r["_vector_id"] == f"tcId={i}"
        if digest_size is None:
            assert r["out_len_bytes"] == 17


def _case(case_id: int = 42, **fields: Any) -> dict[str, Any]:
    return {
        "input": {"tcId": case_id, **fields},
        "expected": {"tcId": case_id, "md": hashlib.shake_128(b"A").hexdigest(16)},
        "group": {"testType": "AFT"},
    }


def _project(rows: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    return digest_cases(_SHAKE, rows, digest_bytes=None, limit=15)


def test_partial_bits_and_non_direct_groups_leave_old_cap() -> None:
    ldt = _case(largeMsg={"fullLength": 128})
    ldt["group"]["testType"] = "LDT"
    mct = _case(msg="41", len=8)
    mct["group"]["testType"] = "MCT"
    mct["expected"] = {"tcId": 42, "resultsArray": [{"md": "12" * 16}]}
    rows = [ldt, mct, _case(msg="01", len=1, outLen=128), _case(msg="41", len=8, outLen=127)]
    rows.extend(_case(i, msg="41", len=8, outLen=128) for i in range(100, 117))
    chosen = _project(rows)
    assert [key for key, _ in chosen] == [f"{_SHAKE}-tc{i}" for i in range(100, 115)]
    assert all(
        c["msg"] == b"A" and len(c["expected_md"]) == c["out_len_bytes"] == 16 for _, c in chosen
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("msg", None),
        ("msg", ""),
        ("msg", "XX"),
        ("msg", "1122"),
        ("len", False),
        ("len", 8.0),
        ("len", -8),
        ("len", 16),
        ("outLen", False),
        ("outLen", 128.0),
        ("outLen", 120),
        ("outLen", 136),
        ("md", "00"),
        ("md", "00" * 17),
        ("md", ""),
        ("md", None),
    ],
)
def test_inconsistent_direct_row_is_not_an_operation(field: str, value: Any) -> None:
    row = _case(msg="41", len=8, outLen=128)
    row["expected" if field == "md" else "input"][field] = value
    with pytest.raises(ValueError, match=r"SHAKE-128-1.0.*tcId=42"):
        _project([row])


@pytest.mark.parametrize("field", ["len", "outLen", "msg"])
def test_missing_field_is_not_synthesized(field: str) -> None:
    row = _case(msg="00", len=0, outLen=128)
    del row["input"][field]
    with pytest.raises(ValueError, match=r"SHAKE-128-1.0.*tcId=42"):
        _project([row])


@pytest.mark.parametrize("text", ["ff", "0000", " "])
def test_only_empty_and_zero_placeholder_are_empty(text: str) -> None:
    with pytest.raises(ValueError, match=r"SHAKE-128-1.0.*tcId=42"):
        _project([_case(msg=text, len=0, outLen=128)])


@pytest.mark.parametrize(("name", "size"), [("SHA2-256-1.0", 32), ("SHA3-256-2.0", 32)])
def test_fixed_answer_has_algorithm_width(name: str, size: int) -> None:
    with pytest.raises(ValueError, match="tcId=42"):
        digest_cases(name, [_case(msg="41", len=8)], digest_bytes=size, limit=20)
