"""Active journals share offline capture guarantees; unfinished is distinct from changing."""

from pathlib import Path

import pytest

from pkcs11_check.active.recovery import recover
from pkcs11_check.core.characterization import codec


def example():
    return (
        Path(__file__).resolve().parents[2] / "examples/active/synthetic.journal.jsonl"
    ).read_bytes()


def test_duplicate_header_never_takes_last_value(tmp_path):
    p = tmp_path / "header"
    raw = example().replace(
        b'"evidence_origin":"synthetic-example"',
        b'"evidence_origin":"software-fixture","evidence_origin":"synthetic-example"',
        1,
    )
    assert raw != example()
    p.write_bytes(raw)
    with pytest.raises(ValueError, match="Duplicate"):
        recover(p)


def test_refuse_changing_file_capture_without_rewriting_source(tmp_path, monkeypatch):
    p = tmp_path / "changing"
    p.write_bytes(example())
    original = codec.open_regular
    from contextlib import contextmanager

    @contextmanager
    def changed(path):
        with original(path) as f:
            yield f
            with path.open("ab") as out:
                out.write(b" ")

    monkeypatch.setattr(codec, "open_regular", changed)
    with pytest.raises(ValueError, match="changed"):
        recover(p)
    assert p.read_bytes() == example() + b" "


def test_stable_incomplete_original_recovers_and_strict_values_keep_types(tmp_path):
    p = tmp_path / "partial"
    rows = example().splitlines(keepends=True)
    p.write_bytes(b"".join(rows[:5]))
    r = recover(p)
    assert r["status"] == "partial" and r["stop_reason"] == "journal-interrupted"
    assert r["recovery"]["verified_prefix_bytes"] == p.stat().st_size
    assert codec.decode_value(b'["r",0,null]') == ["r", 0, None]
    with pytest.raises(ValueError):
        codec.decode(b'["r",0,null]')
    for bad in [b'["r",NaN]', b'["r", {"f":1,"f":2}]', b'["r",1e888]']:
        with pytest.raises(ValueError):
            codec.decode_value(bad)
