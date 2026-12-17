"""Synthetic-only exact disclosed-ID selector and versioned journal interoperability."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check.active.info import choose, extract
from pkcs11_check.active.recovery import recover
from pkcs11_check.active.views import describe
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

CTS, GCM, SHA, UNKNOWN = 0x1089, 0x1087, 0x250, 0x80000042


def header():
    return [
        "header",
        {
            "schema": "pkcs11-check/active-journal/2",
            "producer": {"name": "pkcs11-check", "version": "0.4.0-test"},
            "run_id": "3f384a5c-04de-4e8d-a4eb-2888797bc0d1",
            "active": False,
            "seconds": 2,
            "ceiling": 0,
            "slot": 0,
            "strategy": "breadth",
            "evidence_origin": "synthetic-example",
            "info_limit": 3,
            "info_targets": [GCM, UNKNOWN, SHA],
        },
    ]


def live_prefix():
    return [
        ["ready"],
        ["identity", "0" * 64],
        ["fixture", "standard"],
        ["interface", "2.40"],
        ["init", 0],
        ["slots", 1, [0, 0]],
        ["inventory", [CTS, SHA, SHA, GCM], [0, 0]],
    ]


def save(path, h, ev, stop=False):
    rows = [h, *[["event", e] for e in ev]]
    if stop:
        rows.append(["stop", "worker-finished", 33])
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return path


def test_select_only_listed_in_user_order_without_filler_or_repeats():
    from pkcs11_check.active.metadata_schedule import decode, encode

    req = (GCM, UNKNOWN, SHA)
    assert choose([CTS, SHA, SHA, GCM], 3, targets=req) == [GCM, SHA]
    assert choose(None, 3, targets=req) == [] and choose([CTS], 3, targets=req) == []
    assert choose([CTS, SHA, GCM], 2) == [CTS, SHA]  # legacy prefix
    assert decode(encode(3, req)) == (3, req)
    assert decode(encode(0, None)) == (0, None)
    for targets in [[], [GCM, GCM], [True], [1 << 64], list(range(13))]:
        with pytest.raises(ValueError):
            choose([CTS], len(targets), targets=targets)
    with pytest.raises(ValueError):
        choose([GCM], 1, targets=req)
    for text in ["", "-2", "17", "01", "ids:0,0", "ids:xyz", "ids:" + "F" * 17, "ids:0,"]:
        with pytest.raises(ValueError):
            decode(text)


def test_positive_fake_callable_sees_only_exact_listed_ids_and_stops_on_non_ok():
    seen, ev = [], []

    def read(slot, mid, out):
        seen.append((slot, mid))
        return 48 if mid == GCM else 0

    assert not extract(read, 19, [CTS, SHA, GCM], 3, ev.append, targets=(GCM, UNKNOWN, SHA))
    assert seen == [(19, GCM)] and ev == [["info-enter", GCM], ["info-return", GCM, 48, None]]


def test_v2_roundtrip_and_unlisted_remaining_are_distinct(tmp_path):
    p = tmp_path / "captured"
    h = header()
    d = recover(
        save(
            p,
            h,
            live_prefix()
            + [
                ["info-enter", GCM],
                ["info-return", GCM, 0, [16, 32, 256]],
                ["info-enter", SHA],
                ["info-return", SHA, 0, [0, 0, 1024]],
                ["finalize", 0],
                ["done"],
            ],
            True,
        )
    )
    assert d["status"] == "finished" and d["schema"] == "pkcs11-check/active-receipts/2"
    assert d["recovery"]["journal_format"] == "pkcs11-check/active-journal/2"
    assert d["budget"]["mechanism_info_ids"] == [GCM, UNKNOWN, SHA]
    assert [r["mechanism"] for r in d["mechanism_info"]] == [GCM, SHA]
    rows = {r["id"]: r["mechanism_info"]["status"] for r in describe(d)["mechanisms"]}
    assert rows[UNKNOWN] == "not-submitted-unlisted" and rows[CTS] == "not-requested"
    assert rows[GCM] == rows[SHA] == "reported"
    d = recover(save(p, h, live_prefix() + [["info-enter", GCM]]))
    rows = {r["id"]: r["mechanism_info"]["status"] for r in describe(d)["mechanisms"]}
    assert rows[GCM] == "return-not-observed" and rows[SHA] == "not-started"
    assert rows[UNKNOWN] == "not-submitted-unlisted"
    d = recover(save(p, h, []))
    assert describe(d, [GCM])["mechanisms"][0]["mechanism_info"]["status"] == "inventory-unknown"


def test_unscheduled_order_refusal_and_header_downgrade_do_not_become_success(tmp_path):
    p = tmp_path / "captured"
    for mid in [CTS, UNKNOWN, SHA]:
        d = recover(save(p, header(), live_prefix() + [["info-enter", mid]]))
        assert d["stop_reason"] == "journal-invalid-event" and not d["mechanism_info"]
    h = header()
    for change in [
        {"schema": "pkcs11-check/active-journal/1"},
        {"info_limit": 2},
        {"active": True},
        {"info_targets": []},
        {"info_targets": [GCM, True, SHA]},
    ]:
        with pytest.raises(ValueError):
            recover(save(p, ["header", h[1] | change], []))
    h[1].pop("info_targets")
    with pytest.raises(ValueError):
        recover(save(p, h, []))
    h = header()
    d = recover(
        save(
            p,
            h,
            live_prefix()
            + [["info-enter", GCM], ["info-return", GCM, 48, None], ["finalize", 0], ["done"]],
            True,
        )
    )
    assert d["stop_reason"] == "metadata-query-refused"
    rows = {r["id"]: r["mechanism_info"]["status"] for r in describe(d)["mechanisms"]}
    assert rows[GCM] == "non-ok-return" and rows[SHA] == "not-started"


def test_cli_declarations_are_exclusive_and_fail_before_target_access(tmp_path, monkeypatch):
    from pkcs11_check.active import run

    def forbidden(*args, **kwargs):
        raise AssertionError("must fail without backend")

    monkeypatch.setattr(run, "command", forbidden)
    cli = PlainCliRunner()
    opt = ["--read-info", "CKM_AES_GCM"]
    for rest in [["--active"], ["--mechanism-info-limit", "0"], ["--read-info", "0x1087"]]:
        r = cli.invoke(app, ["characterize", "--module", "/nonexistent/module.so", *opt, *rest])
        assert r.exit_code == 2
    p = tmp_path / "header"
    r = cli.invoke(
        app,
        [
            "characterize",
            "--module",
            str(tmp_path / "absent.so"),
            *opt,
            "--journal",
            str(p),
            "--output",
            "json",
        ],
    )
    assert r.exit_code == 1
    d = json.loads(r.output)
    assert d["budget"]["mechanism_info_ids"] == [GCM] and d["mechanism_info"] == []
    assert recover(p)["budget"] == d["budget"]
    r = cli.invoke(app, ["characterize", "--recover-journal", str(p), *opt])
    assert r.exit_code == 2


def test_cli_fake_worker_and_real_collector_never_submit_other_ids(tmp_path, monkeypatch):
    from pkcs11_check.active import run
    from pkcs11_check.active.metadata_schedule import decode, encode
    from pkcs11_check.active.probes import collect

    calls = []

    class Backend:
        def initialize(self, args):
            calls.append("init")
            return 0

        def finalize(self, args):
            calls.append("finalize")
            return 0

        def slots(self, present, out, n):
            n._obj.value = 1
            if out is not None:
                out[0] = 29
            return 0

        def inventory(self, slot, out, n):
            assert slot == 29
            inventory = [CTS, SHA, SHA, GCM]
            n._obj.value = len(inventory)
            if out is not None:
                for i, mid in enumerate(inventory):
                    out[i] = mid
            return 0

        def info(self, slot, mid, out):
            assert slot == 29
            calls.append(mid)
            out._obj.flags = 256 if mid == GCM else 1024
            return 0

        # No session, crypto, object, login or other API exists on this fake.

    def command(path, mode, *args, info_limit, info_targets):
        assert mode == "passive"
        return [encode(info_limit, info_targets)]

    def stream(args, deadline, dispatch, pass_fds):
        assert pass_fds == ()
        limit, targets = decode(args[0])
        for e in live_prefix()[:4]:
            dispatch(e)
        b = Backend()
        api = SimpleNamespace(
            C_Initialize=b.initialize,
            C_Finalize=b.finalize,
            C_GetSlotList=b.slots,
            C_GetMechanismList=b.inventory,
            C_GetMechanismInfo=b.info,
        )
        collect(
            api,
            slot_index=0,
            active=False,
            ceiling=0,
            fixture="standard",
            strategy="breadth",
            emit=dispatch,
            info_limit=limit,
            info_targets=targets,
        )
        dispatch(["done"])
        return "worker-finished"

    monkeypatch.setattr(run, "command", command)
    monkeypatch.setattr(run, "stream", stream)
    mod = tmp_path / "inert-not-a-library"
    mod.write_text("not a shared library")
    journal = tmp_path / "journal"
    cli = PlainCliRunner()
    r = cli.invoke(
        app,
        [
            "characterize",
            "--module",
            str(mod),
            "--journal",
            str(journal),
            "--read-info",
            "CKM_AES_GCM",
            "--read-info",
            "0x80000042",
            "--read-info",
            "CKM_SHA256",
            "--output",
            "json",
        ],
    )
    assert r.exit_code == 0 and calls == ["init", GCM, SHA, "finalize"]
    live = json.loads(r.output)
    p = recover(journal)
    del p["recovery"]
    assert live == p and not p["attempts"]
    text = cli.invoke(app, ["characterize", "--recover-journal", str(journal)])
    assert text.exit_code == 0
    assert "Named metadata: 3 requested, 2 listed, 2 read starts recorded." in text.output
    assert "Not submitted (not listed here): 0x80000042." in text.output
    assert "add --active" not in text.output


def test_example_is_labeled_synthetic_and_committed_without_test_identity_collision():
    p = Path(__file__).resolve().parents[2] / "examples/active/named-metadata.journal.jsonl"
    d = recover(p)
    assert d["evidence_origin"] == "synthetic-example" and d["run_id"] != header()[1]["run_id"]
    assert d["status"] == "finished" and len(d["mechanism_info"]) == 2 and not d["attempts"]
    text = PlainCliRunner().invoke(app, ["characterize", "--recover-journal", str(p)])
    assert text.exit_code == 0 and "Synthetic example" in text.output


def test_cli_unknown_wire_format_returns_clear_no_load_error(tmp_path):
    p = save(
        tmp_path / "unknown",
        ["header", header()[1] | {"schema": "pkcs11-check/active-journal/99"}],
        [],
    )
    r = PlainCliRunner().invoke(app, ["characterize", "--recover-journal", str(p)])
    assert r.exit_code == 2 and "Unsupported active journal version" in r.output
