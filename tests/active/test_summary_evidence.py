"""Default text makes positive, absent and missing metadata telemetry visible."""

import json
from pathlib import Path

from pkcs11_check.active.recovery import recover
from pkcs11_check.active.run import summary
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

JOURNAL = Path(__file__).resolve().parents[2] / "examples/active/synthetic.journal.jsonl"


def test_default_summary_names_real_rows_not_just_counts():
    cli = PlainCliRunner()
    r = cli.invoke(app, ["characterize", "--recover-journal", str(JOURNAL)])
    assert r.exit_code == 0
    assert "Advertised examples (listing only):" in r.output and "CKM_AES_CTS" in r.output
    assert "Mechanism-info reads: 2 returned OK, 0 returned non-OK, 0 missing a return." in r.output
    assert "CKM_SHA256: CKF_DIGEST" in r.output
    assert "CKM_AES_CTS: CKF_ENCRYPT, CKF_DECRYPT" in r.output
    assert "1 digest workflow started" in r.output
    blob = cli.invoke(app, ["characterize", "--recover-journal", str(JOURNAL), "--output", "json"])
    assert json.loads(blob.output) == recover(JOURNAL)


def test_partial_row_is_not_reported_as_refusal_or_success(tmp_path):
    p = tmp_path / "interrupted"
    p.write_bytes(JOURNAL.read_bytes().split(b'["event",["info-return",4233', 1)[0])
    rows = "\n".join(summary(recover(p)))
    assert "1 returned OK, 0 returned non-OK, 1 missing a return" in rows
    assert "CKM_AES_CTS: return not observed" in rows
    assert "elapsed time not recorded" in rows and "None ms" not in rows


def test_adverse_evidence_is_visible_even_outside_sample_limit():
    d = recover(JOURNAL)
    d["mechanism_info"] = [{"mechanism": i, "rv": 0, "fields": [0, 0, 0]} for i in [3, 4, 5, 6]]
    d["mechanism_info"].append({"mechanism": 0x80000042, "rv": 48, "fields": None})
    rows = "\n".join(summary(d))
    assert "4 returned OK, 1 returned non-OK, 0 missing a return" in rows
    assert "0x80000042: returned non-OK (0x30)" in rows
    assert "2 more" in rows


def test_metadata_requested_prefix_without_any_start_is_not_reported_as_refusal():
    d = recover(JOURNAL)
    d["mechanism_info"] = []
    d["budget"]["mechanism_info_limit"] = 2
    rows = "\n".join(summary(d))
    assert "Metadata budget: up to 2; no read start was recorded." in rows
    d.pop("mechanism_info")
    rows = "\n".join(summary(d))
    assert "Metadata budget: up to 2; no read start was recorded." not in rows


def test_adverse_passive_summary_does_not_recommend_another_live_run():
    d = recover(JOURNAL)
    d["mode"] = "passive"
    d["stop_reason"] = "metadata-query-refused"
    rows = "\n".join(summary(d))
    assert "Review the incomplete or adverse observation" in rows
    assert "add --active" not in rows


def test_explicit_view_does_not_repeat_all_the_summary_examples():
    cli = PlainCliRunner()
    r = cli.invoke(
        app, ["characterize", "--recover-journal", str(JOURNAL), "--mechanism", "CKM_SHA256"]
    )
    assert r.exit_code == 0 and "CKM_SHA256" in r.output
    assert "Advertised examples (listing only):" not in r.output
    assert "CKM_AES_CTS: CKF_ENCRYPT" not in r.output


def test_empty_and_unknown_show_no_fabricated_examples_or_timing():
    for value in (None, []):
        d = recover(JOURNAL)
        d["advertised"] = value
        d.pop("mechanism_info")
        d["elapsed_ms"] = None
        rows = "\n".join(summary(d))
        assert "Advertised examples" not in rows and "Mechanism-info reads" not in rows
        assert "elapsed time not recorded" in rows
