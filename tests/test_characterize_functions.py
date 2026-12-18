"""Function counters have their own scope; opt-in portable views preserve v1."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tests.test_characterize import document
from tests.test_characterize_verification import cli, reseal


def source(path: Path, block: object) -> Path:
    d = document("CKM_AES_GCM")
    d["coverage"]["function_coverage"] = block
    path.write_text(json.dumps(d))
    return path


def coverage() -> dict[str, Any]:
    return {
        "called_names": ["C_Encrypt", "C_Initialize"],
        "uncalled_names": ["C_Sign"],
        "called_counts": {"C_Encrypt": 2, "C_SessionCancel": 3},
        "ok_counts": {"C_Encrypt": 2},
        "ok_counts_measured": True,
        "ok_counts_measured_names": ["C_Initialize", "C_Encrypt"],
        "bootstrap_counts": {"C_Initialize": 1},
        "vendor_note": "hidden-local-note",
    }


def test_realms_and_absences_persist_without_mutating_a_v1_profile(tmp_path: Path) -> None:
    raw = source(tmp_path / "report", coverage())
    one, two = tmp_path / "v1", tmp_path / "with-fns"
    cli(raw, "--save", one)
    v1 = one.read_bytes()
    options = [
        "--function",
        "C_Encrypt",
        "--function",
        "C_Initialize",
        "--function",
        "C_EncapsulateKey",
        "--function",
        "C_Sign",
        "--function",
        "C_SessionCancel",
    ]
    old = cli(one, *options)
    assert len(old["unretained_sources"]) == 1 and not old["sources"]
    result = cli(one, raw, *options, "--save", two)
    body = json.loads(two.read_bytes())
    assert body["schema"] == "pkcs11-check/characterization/2" and one.read_bytes() == v1
    assert b"hidden-local-note" not in two.read_bytes()
    assert result == cli(two, *options) == cli(raw, one, *options)
    facets = result["sources"][0]["functions"]
    assert facets["C_Encrypt"]["called_count"] == 2 and facets["C_Encrypt"]["ok_count"] == 2
    assert (
        facets["C_Initialize"]["bootstrap_count"] == 1
        and facets["C_Initialize"]["ok_count"] is None
    )
    assert facets["C_Sign"]["named_uncalled"] is True and facets["C_Sign"]["called_count"] is None
    assert facets["C_EncapsulateKey"]["named_uncalled"] is False
    assert (
        facets["C_SessionCancel"]["called_count"] == 3
        and facets["C_SessionCancel"]["named_called"] is False
    )
    assert result["compatibility_verdict"] is None
    assert cli(two, "--verify-report", raw)["all_verified"]
    # Reopen/update without the option must preserve an already captured layer.
    third = tmp_path / "again"
    cli(two, one, "--save", third)
    assert two.read_bytes() == third.read_bytes()


def test_mixed_and_held_counter_rows_remain_visible_without_pooling_sources(tmp_path: Path) -> None:
    a = source(tmp_path / "A", coverage())
    b = source(
        tmp_path / "B",
        {
            "called_names": ["C_Encrypt"],
            "uncalled_names": ["C_Encrypt"],
            "called_counts": {"C_Encrypt": 6},
            "ok_counts": {"C_Encrypt": 0},
            "ok_counts_measured": False,
            "bootstrap_counts": {"C_Encrypt": 1},
        },
    )
    original = tmp_path / "prior"
    cli(a, "--function", "C_Encrypt", "--save", original)
    result = cli(b, "--against", original, "--function", "C_Encrypt")
    old = result["previous"]["sources"][0]["functions"]["C_Encrypt"]
    new = result["sources"][0]["functions"]["C_Encrypt"]
    assert (
        old["ok_count"] == 2
        and new["ok_count"] == 0
        and new["named_called"] is new["named_uncalled"] is True
    )
    assert result["sources"][0]["ok_counts_measured"] is False
    assert result["previous"]["sources"][0]["ok_counts_measured"] is True
    assert "pooled_ok_rate" not in result
    bad = source(
        tmp_path / "bad",
        {
            "called_names": None,
            "ok_counts": {"C_Encrypt": True, "private-note": 1},
            "ok_counts_measured_names": ["C_Encrypt", "C_Encrypt"],
        },
    )
    r = cli(bad, "--function", "C_Encrypt")["sources"][0]
    assert r["malformed_fields"] == ["called_names"]
    assert r["omitted"]["ok_counts"] == 2 and r["omitted"]["ok_counts_measured_names"] == 1
    assert r["functions"]["C_Encrypt"]["named_called"] is None
    assert r["functions"]["C_Encrypt"]["ok_count"] is None


def test_audit_and_union_fail_closed_on_a_conflicting_optional_projection(tmp_path: Path) -> None:
    raw = source(tmp_path / "raw", coverage())
    p = tmp_path / "genuine"
    cli(raw, "--function", "C_Encrypt", "--save", p)
    altered = json.loads(p.read_bytes())
    k = next(iter(altered["function_evidence"]))
    altered["function_evidence"][k]["fields"]["ok_counts"]["C_Encrypt"] = 0
    fake = tmp_path / "modified"
    reseal(fake, altered)
    r = cli(fake, "--verify-report", raw, code=1)
    assert r["inputs"][0]["different_fields"] == ["function_evidence"]
    assert not r["all_verified"]
    assert cli(fake, p, code=2)["status"] == "error"
    # Even an ordinary (non-function) update must not carry a conflicting v2 layer
    # past original bytes supplied in the same operation, in either order.
    assert cli(fake, raw, code=2)["status"] == "error"
    assert cli(raw, fake, code=2)["status"] == "error"
    assert cli(fake, raw, "--function", "C_Encrypt", code=2)["status"] == "error"


def test_original_without_counters_differs_from_an_unexamined_source(tmp_path: Path) -> None:
    raw = tmp_path / "raw"
    raw.write_text(json.dumps(document()))
    result = cli(raw, "--function", "C_Sign")
    assert result["sources"][0]["block"] == "absent" and result["unretained_sources"] == []
    assert result["sources"][0]["functions"]["C_Sign"]["named_called"] is None
    assert cli(raw, "--function", "C_Sign", "--need", "CKM_AES_GCM", code=2)["status"] == "error"


def test_v2_requires_a_complete_layer_for_a_known_summary(tmp_path: Path) -> None:
    raw = source(tmp_path / "report", coverage())
    p = tmp_path / "v2"
    cli(raw, "--function", "C_Encrypt", "--save", p)
    body = json.loads(p.read_bytes())
    token = next(iter(body["function_evidence"]))
    for label, layers in (
        ("unbound", {"f" * 64: body["function_evidence"][token]}),
        ("empty", {}),
        (
            "unknown-filter",
            {
                token: {
                    "block": "absent",
                    "fields": {},
                    "omitted": {},
                    "malformed_fields": ["private"],
                }
            },
        ),
    ):
        changed = {**body, "function_evidence": layers}
        dest = tmp_path / label
        reseal(dest, changed)
        assert cli(dest, code=2)["status"] == "error"


def test_duplicate_opaque_or_out_of_scope_function_queries_are_refused(tmp_path: Path) -> None:
    raw = source(tmp_path / "report", coverage())
    for opts in (
        ("--function", "CKM_AES_GCM"),
        ("--function", "C_Sign", "--function", "C_Sign"),
        ("--function", "C_Sign", "--verify-report", raw),
        ("--function", "C_Sign", "--demo"),
    ):
        assert cli(raw, *opts, code=2)["status"] == "error"


def test_attempts_and_ok_return_counts_can_change_pairing_without_marginal_change(
    tmp_path: Path,
) -> None:
    def make(tag: str, attempts: int, ok: int) -> Path:
        return source(
            tmp_path / tag,
            {
                "called_names": ["C_Encrypt"],
                "called_counts": {"C_Encrypt": attempts},
                "ok_counts": {"C_Encrypt": ok},
                "ok_counts_measured": True,
            },
        )

    a, b, c, d = (make("A", 2, 1), make("B", 3, 2), make("C", 2, 2), make("D", 3, 1))
    prior = tmp_path / "prior"
    cli(a, b, "--function", "C_Encrypt", "--save", prior)
    result = cli(c, d, "--against", prior, "--function", "C_Encrypt")
    change = result["comparison"]["functions"]["C_Encrypt"]
    assert change["changed_axes"] == [] and change["only_the_combinations_changed"] is True
    assert len(change["previous_only_shapes"]) == len(change["current_only_shapes"]) == 2
    assert change["retained_shape_count"] == 0 and not change["current_other_sources"]

    def pairs(side: str) -> set[tuple[int, int]]:
        return {(r["facts"]["called_count"], r["facts"]["ok_count"]) for r in change[side]}

    assert pairs("previous_only_shapes") == {(2, 1), (3, 2)}
    assert pairs("current_only_shapes") == {(2, 2), (3, 1)}
    old = tmp_path / "v1"
    cli(a, "--save", old)
    partial = cli(old, "--against", prior, "--function", "C_Encrypt")["comparison"]["functions"][
        "C_Encrypt"
    ]
    assert (
        not partial["only_the_combinations_changed"] and len(partial["current_other_sources"]) == 1
    )
    assert not partial["both_sides_examined"] and partial["current_compared_sources"] == 0
