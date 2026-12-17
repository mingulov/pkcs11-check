"""Exercise true command routing on an artificial interrupted receipt; no module can start."""

import json
from pathlib import Path

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner


def test_uncertain_resume_refused_before_any_native_backend(tmp_path, monkeypatch):
    from pkcs11_check.active import run

    def forbidden(*args, **kwargs):
        raise AssertionError("an ambiguous tail must be rejected before starting a backend")

    monkeypatch.setattr(run, "command", forbidden)
    source = Path(__file__).resolve().parents[2] / "examples/active/synthetic.journal.jsonl"
    rows = [json.loads(line) for line in source.read_bytes().splitlines()]
    # Synthetic stand-in for an older producer: no provider is used.
    rows[0][1].pop("evidence_origin")
    cut = next(i for i, row in enumerate(rows) if row == ["event", ["enter", 2, "C_Digest"]])
    journal = tmp_path / "synthetic-interrupted"
    journal.write_text("".join(json.dumps(r) + "\n" for r in rows[: cut + 1]))
    cli = PlainCliRunner()
    args = [
        "characterize",
        "--module",
        "missing-do-not-open.so",
        "--active",
        "--resume-journal",
        str(journal),
    ]
    res = cli.invoke(app, args)
    assert (
        res.exit_code == 2 and "uncertain" in res.output and "--accept-uncertain-tail" in res.output
    )
    res = cli.invoke(app, ["characterize", "--recover-journal", str(journal), "--output", "json"])
    assert res.exit_code == 1
    data = json.loads(res.output)
    assert data["attempts"][0]["calls"][-1]["rv"] is None
