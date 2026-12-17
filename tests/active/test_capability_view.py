"""Offline accounting probes; no provider import, setup or execution in these tests."""

import json
import unittest

from pkcs11_check.active.receipt import Receipt
from pkcs11_check.active.views import describe, mechanism_ids, table_result


def partial(adv=None):
    r = Receipt(digest=None, active=True, seconds=5, ceiling=6, strategy="breadth", slot=0)
    for row in [["ready"], ["interface", "2.40"], ["init", 0], ["slots", 1, [0, 0]]]:
        r.read(row)
    if adv is not None:
        r.read(["inventory", adv, [0, 0]])
    return r


class ViewTests(unittest.TestCase):
    def test_inventory_means_only_advertisement(self):
        r = partial([0x1089, 0x1089, 0x80001111])
        p = describe(r.data, mechanism_ids(["CKM_AES_CTS", "0x80001111", "CKM_SHA256"]))
        self.assertEqual(p["totals"]["advertised_distinct"], 2)
        self.assertEqual(p["totals"]["inventory_entries"], 3)
        self.assertEqual(p["totals"]["advertised_without_attempt"], 2)
        cts, vendor, sha = p["mechanisms"]
        self.assertEqual(cts["advertisement"], "listed")
        self.assertEqual(cts["semantics"][0]["candidates"], ["CBC-CS1", "CBC-CS2", "CBC-CS3"])
        self.assertEqual(cts["semantics"][0]["status"], "not-measured")
        self.assertEqual(cts["workflows"], [])
        self.assertIsNone(vendor["standard_name"])
        self.assertEqual(sha["advertisement"], "not-listed")
        self.assertEqual([x["reason"] for x in sha["workflows"]], ["not-advertised"] * 2)

    def test_inventory_unknown_is_not_empty(self):
        p = describe(partial().data, mechanism_ids(["CKM_AES_CTS"]))
        self.assertIsNone(p["totals"]["advertised_distinct"])
        self.assertIsNone(p["totals"]["advertised_without_attempt"])
        self.assertEqual(p["mechanisms"][0]["advertisement"], "unknown")

    def test_table_is_optional_and_not_operation_success(self):
        r = partial()
        self.assertNotIn("selected_table", r.data)
        args = table_result({"C_Initialize", "C_Finalize"}, {"C_Finalize"})
        new = Receipt(digest=None, active=False, seconds=5, ceiling=1, strategy="breadth", slot=0)
        new.read(["ready"])
        new.read(["interface", "2.40"])
        new.read(["function-table", *args])
        self.assertEqual(
            new.data["selected_table"],
            {"inspected": ["C_Initialize", "C_Finalize"], "null": ["C_Finalize"]},
        )
        self.assertEqual(new.data["attempts"], [])
        with self.assertRaises(ValueError):
            new.read(["function-table", *args])
        for bad in [
            ({"C_Bad"}, set()),
            ({"C_Initialize"}, {"C_Finalize"}),
            (["C_Initialize"] * 2, []),
        ]:
            with self.assertRaises(ValueError):
                table_result(*bad)

    def test_distinct_id_filters_and_limits(self):
        for bad in [
            ["CKM_SHA526"],
            ["0x00000250", "CKM_SHA256"],
            ["0x10000000000000000"],
            ["CKM_SHA256"] * 13,
        ]:
            with self.assertRaises(ValueError):
                mechanism_ids(bad)

    def test_real_shape_of_scoped_synthetic_receipt_is_not_cross_joined(self):
        from pathlib import Path

        examples = Path(__file__).resolve().parents[2] / "examples"
        f = examples / "active" / "receipt.example.json"
        d = json.loads(f.read_bytes())
        row = describe(d, mechanism_ids(["CKM_SHA256"]))["mechanisms"][0]
        self.assertEqual(row["workflows"][0]["status"], "demonstrated")
        self.assertEqual(row["workflows"][0]["ordinal"], 1)
        self.assertEqual(row["workflows"][1]["status"], "not-attempted")
