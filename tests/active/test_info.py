"""Metadata-only adapter and strict journal tests; only fake Python callables are used."""

import unittest
from ctypes import POINTER, cast

from pkcs11_check.active.info import choose, extract, flagged
from pkcs11_check.active.receipt import Receipt
from pkcs11_check.active.views import describe
from pkcs11_check.raw.types_std import CK_MECHANISM_INFO


class InfoTests(unittest.TestCase):
    def test_limit_no_duplicates_and_original_order(self):
        self.assertEqual(choose(None, 3), [])
        self.assertEqual(choose([23, 10, 23, 82], 2), [23, 10])
        self.assertEqual(choose([1], 0), [])
        for bad in [True, -1, 17]:
            with self.assertRaises(ValueError):
                choose([1], bad)

    def test_positive_then_refusal_stops_before_third(self):
        seen, events = [], []

        def read(slot, mid, out):
            seen.append((slot, mid))
            values = cast(out, POINTER(CK_MECHANISM_INFO)).contents
            values.ulMinKeySize = 9
            values.ulMaxKeySize = 2  # retain raw limits even when unexpected
            values.flags = 0x508
            return 0 if mid == 0x250 else 5

        ok = extract(read, 17, [0x250, 0x1089, 0x3], 3, events.append)
        self.assertFalse(ok)
        self.assertEqual(seen, [(17, 0x250), (17, 0x1089)])
        self.assertEqual(
            events,
            [
                ["info-enter", 0x250],
                ["info-return", 0x250, 0, [9, 2, 0x508]],
                ["info-enter", 0x1089],
                ["info-return", 0x1089, 5, None],
            ],
        )

    def make(self):
        r = Receipt(
            digest=None,
            active=False,
            seconds=2,
            ceiling=0,
            slot=0,
            strategy="breadth",
            info_limit=2,
        )
        for e in [
            ["ready"],
            ["interface", "2.40"],
            ["init", 0],
            ["slots", 1, [0, 0]],
            ["inventory", [592, 0x1089, 0x11], [0, 0]],
        ]:
            r.read(e)
        return r

    def test_missing_return_not_refused_and_zero_not_unknown(self):
        r = self.make()
        r.read(["info-enter", 592])
        row = describe(r.data, [592])["mechanisms"][0]["mechanism_info"]
        self.assertEqual(row["status"], "return-not-observed")
        self.assertIsNone(row["rv"])
        r.read(["info-return", 592, 0, [0, 0, 0]])
        row = describe(r.data, [592])["mechanisms"][0]["mechanism_info"]
        self.assertEqual(row["flags"], 0)
        self.assertEqual(row["known_flag_names"], [])
        self.assertEqual(row["unmapped_flag_bits"], 0)
        self.assertEqual(row["min_key_size_raw"], 0)
        self.assertEqual(r.data["attempts"], [])  # public metadata not an operation

    def test_not_queried_flag_residual_and_error_bytes(self):
        r = self.make()
        for e in [
            ["info-enter", 592],
            ["info-return", 592, 0, [8, 7, 0x8000000000000400]],
            ["info-enter", 0x1089],
            ["info-return", 0x1089, 5, None],
        ]:
            r.read(e)
        rows = describe(r.data, [592, 0x1089, 0x11])["mechanisms"]
        self.assertEqual(rows[0]["mechanism_info"]["known_flag_names"], ["CKF_DIGEST"])
        self.assertEqual(rows[0]["mechanism_info"]["unmapped_flag_bits"], 1 << 63)
        self.assertEqual(rows[1]["mechanism_info"]["status"], "non-ok-return")
        self.assertNotIn("flags", rows[1]["mechanism_info"])
        self.assertEqual(rows[2]["mechanism_info"]["status"], "not-requested")
        self.assertEqual(flagged(0x100)[0], ["CKF_ENCRYPT"])

    def test_protocol_rejects_unadvertised_unplanned_and_error_output(self):
        for bad in [
            ["info-enter", 0x1089],
            ["info-return", 592, 0, [0, 0, 0]],
            ["info-enter", 0x999],
        ]:
            with self.assertRaises(ValueError):
                self.make().read(bad)
        r = self.make()
        r.read(["info-enter", 592])
        for bad in [
            ["info-enter", 592],
            ["info-return", 592, 5, [0, 0, 1]],
            ["info-return", 592, 0, [0, True, 0]],
        ]:
            with self.assertRaises(ValueError):
                r.read(bad)

    def test_metadata_refusal_preserved_as_partial(self):
        r = self.make()
        for e in [["info-enter", 592], ["info-return", 592, 5, None], ["finalize", 0], ["done"]]:
            r.read(e)
        d = r.end("worker-finished")
        self.assertEqual(d["status"], "partial")
        self.assertEqual(d["stop_reason"], "metadata-query-refused")
        self.assertEqual(d["not_attempted"][0]["reason"], "passive-mode")
