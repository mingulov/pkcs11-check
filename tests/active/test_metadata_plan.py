"""Exact-target estimates on one replayed inventory; no provider/network required."""

import json
from pathlib import Path

import pytest

from pkcs11_check.active.recovery import recover
from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PlainCliRunner

JOURNAL = Path(__file__).resolve().parents[2] / "examples/active/synthetic.journal.jsonl"


def test_no_repeat_when_observations_exist_and_unlisted_is_not_unsupported():
    from pkcs11_check.active.metadata_plan import plan

    d = recover(JOURNAL)
    p = plan(d, [592, 0x1089, 0x80000007])
    assert [r["state"] for r in p["requests"]] == [
        "metadata-recorded",
        "metadata-recorded",
        "not-listed",
    ]
    assert p["requests"][0]["observation"]["known_flag_names"] == ["CKF_DIGEST"]
    assert p["remaining_listed_ids"] == []
    assert p["prefix_cost"]["reads_for_reachable"] == 0 and p["prefix_cost"]["outside_cap"] == []
    assert p["source"]["journal_sha256"] == d["recovery"]["journal_sha256"]


def test_cost_bound_is_exact_for_same_deduplicated_order_but_not_for_future_token():
    from pkcs11_check.active.metadata_plan import plan

    d = recover(JOURNAL)
    d["advertised"] = [592, 592, 0x1089, *range(0x80000000, 0x80000020)]
    p = plan(d, [0x80000000, 0x80000004, 0x80000015])
    assert p["remaining_listed_ids"] == [0x80000000, 0x80000004, 0x80000015]
    c = p["prefix_cost"]
    assert c["same_inventory_required_for_all"] == 24
    assert c["reads_for_reachable"] == 7 and c["outside_cap"] == [0x80000015]
    assert c["already_recorded_repeated"] == 2 and c["other_unasked"] == 3


def test_missing_return_and_refusal_survive_held_capture_without_another_plan():
    from pkcs11_check.active.metadata_plan import plan

    d = recover(JOURNAL)
    d["status"] = "partial"
    for rv, state in [(None, "return-not-observed"), (48, "non-ok-return")]:
        d["mechanism_info"][1].update(rv=rv, fields=None)
        p = plan(d, [592, 0x1089])
        assert p["state"] == "review-capture" and p["prefix_cost"] is None
        assert p["requests"][0]["state"] == "metadata-recorded"
        assert p["requests"][1]["state"] == state and p["requests"][1]["observation"]["rv"] == rv


def test_old_unknown_and_explicit_empty_do_not_turn_into_failed_reads():
    from pkcs11_check.active.metadata_plan import plan

    d = recover(JOURNAL)
    d.pop("mechanism_info")
    p = plan(d, [592])
    assert p["state"] == "missing-telemetry" and p["prefix_cost"] is None
    assert p["requests"][0]["state"] == "telemetry-not-recorded"
    d["advertised"] = None
    assert plan(d, [592])["requests"][0]["state"] == "inventory-unknown"
    d["advertised"] = []
    assert plan(d, [592])["requests"][0]["state"] == "not-listed"


def test_prefix_estimate_matches_brute_force_over_all_orderings_of_four_ids():
    from itertools import combinations, permutations

    from pkcs11_check.active.info import choose
    from pkcs11_check.active.metadata_plan import plan

    d = recover(JOURNAL)
    choices = (10, 20, 30, 40)
    for inventory in permutations(choices):
        d["advertised"] = [inventory[0], *inventory]  # repeated advertisement
        for n in range(5):
            prior = set(inventory[:n])
            d["mechanism_info"] = [{"mechanism": i, "rv": 0, "fields": [0, 0, 0]} for i in prior]
            for wanted in combinations(choices, 2):
                todo = set(wanted) - prior
                cost = next(j for j in range(5) if todo <= set(choose(d["advertised"], j)))
                p = plan(d, wanted)["prefix_cost"]
                assert p["reads_for_reachable"] == p["same_inventory_required_for_all"] == cost
                assert len(todo) + p["already_recorded_repeated"] + p["other_unasked"] == cost
                assert p["outside_cap"] == []


def test_cost_cap_matches_real_selector_boundary():
    from pkcs11_check.active.info import choose
    from pkcs11_check.active.metadata_plan import CAP

    assert len(choose(list(range(CAP + 1)), CAP)) == CAP
    with pytest.raises(ValueError):
        choose(list(range(CAP + 1)), CAP + 1)


def test_selected_ids_are_bounded_distinct_unsigned_numbers():
    from pkcs11_check.active.metadata_plan import plan

    for bad in [[], [1, 1], [True], [-1], [1 << 64], list(range(13))]:
        with pytest.raises(ValueError):
            plan(recover(JOURNAL), bad)


def test_cli_plan_is_read_only_explicit_and_opt_in():
    cli = PlainCliRunner()
    args = [
        "characterize",
        "--recover-journal",
        str(JOURNAL),
        "--mechanism",
        "CKM_SHA256",
        "--plan-info",
    ]
    r = cli.invoke(app, [*args, "--output", "json"])
    assert r.exit_code == 0
    p = json.loads(r.output)
    assert p["schema"] == "pkcs11-check/active-metadata-plan/1"
    assert p["source"]["evidence_origin"] == "synthetic-example"
    assert "observed" in cli.invoke(app, args).output.lower()
    assert (
        cli.invoke(
            app, ["characterize", "--recover-journal", str(JOURNAL), "--plan-info"]
        ).exit_code
        == 2
    )
    assert (
        cli.invoke(
            app,
            [
                "characterize",
                "--module",
                "/nonexistent/fixture.so",
                "--mechanism",
                "CKM_SHA256",
                "--plan-info",
            ],
        ).exit_code
        == 2
    )
    assert cli.invoke(app, ["characterize", "--demo", "--plan-info"]).exit_code == 2
