import unittest

import test_recovery as traces
from test_recovery import render, successful

from pkcs11_check.active.catalog import CASES, plan
from pkcs11_check.active.continuation import from_previous


class ContinuationTests(unittest.TestCase):
    def previous(self, small=False):
        rows = successful()
        if small:
            idx = next(
                i for i, row in enumerate(rows) if row == ["event", ["enter", 2, "C_Digest"]]
            )
            rows = rows[: idx + 1]
        return traces.RecoveryTests().parse(render(rows))

    def test_fill_budget_not_repeat(self):
        p = self.previous()
        digest, ref = from_previous(p, slot=0, fixture="standard", expected="")
        q, held = plan(
            [c.mechanism for c in CASES],
            active=True,
            strategy="breadth",
            ceiling=1,
            prior=ref["not_repeated"],
        )
        self.assertEqual(digest, "0" * 64)
        self.assertEqual(len(q), 1)
        self.assertEqual(q[0].alg, "sha384")
        self.assertTrue(any(x["reason"] == "previous-attempt-not-repeated" for x in held))

    def test_incomplete_is_not_replayed(self):
        prior = self.previous(True)
        with self.assertRaisesRegex(ValueError, "uncertain"):
            from_previous(prior, slot=0, fixture="standard", expected="")
        _, ref = from_previous(
            prior, slot=0, fixture="standard", expected="", accept_uncertain=True
        )
        self.assertEqual(ref["uncertain_tail"], "journal-interrupted")
        self.assertEqual(list(ref["not_repeated"].values()), ["previous-incomplete-not-retried"])

    def test_no_override_for_crash_corruption_or_foreign_catalog(self):
        for reason in ("worker-failed", "journal-invalid-event", "adverse-observation"):
            p = self.previous()
            p["stop_reason"] = reason
            with self.assertRaises(ValueError):
                from_previous(p, slot=0, fixture="standard", expected="", accept_uncertain=True)
        p = self.previous(True)
        p["catalog"] = "future-stateful-experiments"
        with self.assertRaises(ValueError):
            from_previous(p, slot=0, fixture="standard", expected="", accept_uncertain=True)
        p = self.previous()
        p["evidence_origin"] = "synthetic-example"
        with self.assertRaises(ValueError):
            from_previous(p, slot=0, fixture="standard", expected="")

    def test_adverse_evidence_in_incomplete_stream_is_held_even_if_override_requested(self):
        p = self.previous(True)
        p["attempts"][0]["calls"][-1]["rv"] = 5
        with self.assertRaisesRegex(ValueError, "non-OK"):
            from_previous(p, slot=0, fixture="standard", expected="", accept_uncertain=True)

    def test_scope_and_conflict(self):
        p = self.previous()
        for opts in (
            dict(slot=1, fixture="standard", expected=""),
            dict(slot=0, fixture="nss-nodb", expected=""),
            dict(slot=0, fixture="standard", expected="1" * 64),
        ):
            with self.assertRaises(ValueError):
                from_previous(p, **opts)
        p["stop_reason"] = "journal-invalid-event"
        with self.assertRaises(ValueError):
            from_previous(p, slot=0, fixture="standard", expected="")
