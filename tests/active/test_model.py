import unittest

from pkcs11_check.active.catalog import CASES, plan
from pkcs11_check.active.model import evaluate


class ReceiptTests(unittest.TestCase):
    def test_unadvertised_is_not_a_refusal(self):
        chosen, held = plan([], active=True, strategy="breadth", ceiling=10)
        self.assertEqual(chosen, [])
        self.assertEqual({x["reason"] for x in held}, {"not-advertised"})

    def test_budget_not_negative_support(self):
        chosen, held = plan(
            [c.mechanism for c in CASES], active=True, strategy="breadth", ceiling=1
        )
        self.assertEqual(len(chosen), 1)
        self.assertTrue(all(x["reason"] == "case-limit" for x in held))

    def test_static_vs_breadth(self):
        all_mechs = [c.mechanism for c in CASES]

        def diversity(name):
            chosen, _ = plan(all_mechs, active=True, strategy=name, ceiling=3)
            return len({c.mechanism for c in chosen})

        self.assertGreater(diversity("breadth"), diversity("static"))

    def test_distinct_phase_failures(self):
        case = CASES[0]
        calls = [[fn, 0] for fn in case.workflow]
        self.assertEqual(evaluate(case, calls, True, 0), "demonstrated")
        self.assertEqual(evaluate(case, calls, False, 0), "mismatch")
        self.assertEqual(
            evaluate(case, [["C_OpenSession", 0], ["C_DigestInit", 112]], None, 0), "refused"
        )
        self.assertEqual(evaluate(case, [["C_OpenSession", 48]], None, None), "inconclusive")
        self.assertEqual(evaluate(case, calls, True, 48), "inconclusive")
        self.assertEqual(evaluate(case, [["C_Digest", 0]], True, 0), "inconclusive")
        self.assertEqual(evaluate(case, calls[:-1], True, 0), "inconclusive")

    def test_inventory_and_unknown(self):
        for inventory, active, reason in [
            ([], False, "passive-mode"),
            (None, True, "inventory-unavailable"),
        ]:
            chosen, held = plan(inventory, active=active, strategy="breadth", ceiling=10)
            self.assertFalse(chosen)
            self.assertEqual({x["reason"] for x in held}, {reason})
