"""Offline test-plan dimensions can never manufacture provider acceptance or parameter coverage."""

import copy
import json
from pathlib import Path

from pkcs11_check.active.questions import card, counts
from pkcs11_check.active.recovery import recover
from pkcs11_check.active.views import describe, mechanism_ids


def sample():
    return recover(Path(__file__).resolve().parents[2] / "examples/active/synthetic.journal.jsonl")


def test_reader_recipe_labels_defaults_as_candidates_not_observations():
    c = card(0x1087)
    assert c["basis"] == "current-reader-test-recipe" and c["parameter_style"] == "gcm"
    assert c["example_parameters"] == {"iv_len": 12, "tag_bits": 128}
    assert c["example_key_sizes_bits"] == [128, 192, 256]
    assert len(c["recipe_projection_sha256"]) == 64
    assert "observed" not in c and "supported" not in c
    assert card(0x80001011) is None


def test_advertised_enum_and_catalogue_have_separate_denominators():
    d = sample()
    d["advertised"] = [0x1087, 0x1087, 0x80001011, 0x250]
    c = counts(d["advertised"])
    assert c["declared_ids_with_reader_recipe"] == 2
    assert c["declared_ids_without_reader_recipe"] == 1
    assert c["styles"] == {"gcm": 1, "none": 1}
    assert counts(None) is None
    assert counts([])["styles"] == {}


def test_incomplete_receipt_does_not_inherit_parameter_defaults_as_observed():
    d = sample()
    d["advertised"].append(0x1087)
    prior = copy.deepcopy(d)
    row = describe(d, mechanism_ids(["CKM_AES_GCM"]))["mechanisms"][0]
    assert row["reader_recipe"]["parameter_style"] == "gcm"
    assert row["advertisement"] == "listed" and row["workflows"] == []
    assert d == prior


def test_identical_key_interval_does_not_imply_all_sizes_and_unknown_units_stay_unknown():
    from pkcs11_check.active.questions import range_note

    assert range_note(0x1082, 16, 32) == {
        "scope": "reference-only",
        "unit": "bytes",
        "standard_aes_sizes_within_reported_bounds": [16, 24, 32],
        "range_state": "ordered",
    }
    assert range_note(0x1085, 32, 16)["range_state"] == "reversed"
    assert range_note(0x1085, 17, 23)["standard_aes_sizes_within_reported_bounds"] == []
    assert range_note(0x1105, 0, 0) is None and range_note(0x80001111, 16, 32) is None


def test_reading_does_not_materialize_or_mutate_provider_evidence():
    d = sample()
    original = json.dumps(d, sort_keys=True)
    view = describe(d, mechanism_ids(["CKM_AES_CTS", "CKM_SHA256", "0x80001011"]))
    assert all("reader_recipe" in row for row in view["mechanisms"])
    assert view["mechanisms"][2]["reader_recipe"] is None
    assert json.dumps(d, sort_keys=True) == original
