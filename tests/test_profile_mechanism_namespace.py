"""Draft CKM IDs are local evidence, even when their numeric spellings agree."""

import hashlib
import json
from pathlib import Path

import pytest

from pkcs11_check.core.characterization.coverage import comparison_index, mechanism_matrix
from pkcs11_check.core.characterization.mechanisms import local_id, mechanism_id, standard_names
from pkcs11_check.core.characterization.native_profile import compare_profiles
from pkcs11_check.raw import types_std as ck
from pkcs11_check.report.profile import main
from tests.test_profile_coverage import _profile, _receipt
from tests.test_profile_inventory import SHA, VENDOR

_DRAFTS = (
    (0x403B, "CKM_ML_DSA_EXTERNAL_MU_GEN", "C_Digest"),
    (0x403C, "CKM_ML_DSA_EXTERNAL_MU", "C_Verify"),
)


@pytest.mark.parametrize(("mid", "name", "operation"), _DRAFTS)
def test_draft_binding_retains_its_name_without_pairing_reports(tmp_path, mid, name, operation):
    namespace = {"kind": "draft", "revision": "3.3", "names": [name]}
    published = _receipt(SHA, "CKM_SHA256")
    draft_a = _receipt(mid, name, operation=operation)
    draft_b = _receipt(mid, hex(mid), operation=operation)
    profiles = {
        "A": _profile(tmp_path / "a", [SHA, mid], published, draft_a),
        "B": _profile(tmp_path / "b", [SHA, mid, VENDOR], published, draft_b),
    }
    assert mechanism_id(name) == mid and mechanism_id(hex(mid)) == mid
    assert local_id(mid) and not standard_names(mid)
    assert standard_names(SHA) == ["CKM_SHA256"] and not local_id(SHA)
    assert local_id(VENDOR) and not standard_names(VENDOR)
    rows = mechanism_matrix(profiles)
    [shared] = [row for row in rows if row["id"] == SHA]
    assert shared["local_to"] is None and all(shared["profiles"].values())
    assert "namespace" not in shared
    [vendor] = [row for row in rows if row["id"] == VENDOR]
    assert vendor["local_to"] == "B" and vendor["vendor_defined"] and "namespace" not in vendor
    drafts = [row for row in rows if row["id"] == mid]
    assert len(drafts) == 2
    for draft in drafts:
        owner = draft["local_to"]
        assert draft["hex"] == f"0x{mid:08x}" and draft["names"] == []
        assert draft["namespace"] == namespace and not draft["vendor_defined"]
        assert draft["profiles"][owner]["advertisement"] == "listed"
        assert draft["profiles"]["B" if owner == "A" else "A"] is None
    comparison = compare_profiles(profiles)
    scoped = [row for row in comparison if row["scope"]["mechanism"] == hex(mid)]
    assert len(scoped) == 2
    assert {row["scope"]["local_to"] for row in scoped} == {"A", "B"}
    assert all(row["scope"]["namespace"] == namespace for row in scoped)
    assert len(comparison_index(comparison)["same"]) == 1
    assert len(comparison_index(comparison)["insufficient"]) == 2
    # Do not rewrite the saved native observation or its spelling.
    for label, receipt in (("A", draft_a), ("B", draft_b)):
        preserved = [
            value
            for attempt in profiles[label]["attempts"]
            for value in attempt["observations"]
            if value["context"].get("mechanism_id") == mid
        ]
        assert preserved == [receipt]


def test_draft_name_scope_is_visible_in_text_and_json(tmp_path: Path, capsys):
    mid, name, _ = _DRAFTS[1]
    report = tmp_path / "inventory.jsonl"
    _profile(report, [mid])
    args = ["--report", f"sample={report}"]
    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    [row] = data["mechanism_matrix"]
    assert row["namespace"]["names"] == [name] and row["names"] == []
    assert all(item["scope"]["mechanism"] is None for item in data["matrix"])
    for options in ([], ["--summary"]):
        assert main([*args, *options]) == 0
        text = capsys.readouterr().out
        assert f"0x{mid:08x} {name} (PKCS #11 3.3 draft) (local to sample)" in text


def test_published_comparison_ids_are_pinned_to_oasis_32():
    # Audit pin: sorted concrete CKM IDs (8 lowercase hex digits plus newline)
    # from official 3.2 pkcs11t.h blob 99192485737f643ee89e9b728cdfb735c7b4ff82.
    published = sorted(
        {
            int(value)
            for value in vars(ck).values()
            if isinstance(value, ck.CKM) and not local_id(int(value))
        }
    )
    assert len(published) == 463
    assert hashlib.sha256("".join(f"{mid:08x}\n" for mid in published).encode()).hexdigest() == (
        "2c53a5d872401e57b30a6286f3f84a04ecfb754de78b8dc593c91984a2a403e4"
    )
