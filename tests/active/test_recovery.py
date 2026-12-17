import json
import tempfile
import unittest
from pathlib import Path

from pkcs11_check.active.catalog import CASES
from pkcs11_check.active.recovery import recover

HEADER = [
    "header",
    {
        "schema": "pkcs11-check/active-journal/1",
        "producer": {"name": "pkcs11-check", "version": "0.4.0-test"},
        "run_id": "64652079-09a3-4f94-9fbe-a580981249e6",
        "active": True,
        "seconds": 10,
        "ceiling": 1,
        "slot": 0,
        "strategy": "breadth",
    },
]


def successful():
    case = CASES[0]
    ev = [
        ["ready"],
        ["identity", "0" * 64],
        ["fixture", "standard"],
        ["interface", "2.40"],
        ["init", 0],
        ["slots", 1, [0, 0]],
        ["inventory", [0x250], [0, 0]],
        ["begin", 1, case.case_id],
    ]
    for i, fn in enumerate(case.workflow):
        ev.extend([["enter", i, fn], ["return", i, 0]])
    ev.extend(
        [
            ["oracle", True],
            ["enter", len(case.workflow), "C_CloseSession"],
            ["return", len(case.workflow), 0],
            ["finish", 1],
            ["finalize", 0],
            ["done"],
        ]
    )
    return [HEADER, *[["event", e] for e in ev], ["stop", "worker-finished", 27]]


def render(lines):
    return b"".join((json.dumps(x) + "\n").encode() for x in lines)


class RecoveryTests(unittest.TestCase):
    def parse(self, data):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "input"
            f.write_bytes(data)
            return recover(f)

    def test_exact_typed_offline(self):
        p = self.parse(render(successful()))
        self.assertEqual(p["attempts"][0]["status"], "demonstrated")
        self.assertEqual(p["status"], "finished")
        self.assertEqual(len(p["not_attempted"]), 5)
        self.assertEqual(p["lifecycle"]["finalize"], 0)

    def test_truncation(self):
        lines = successful()
        cut = next(i for i, row in enumerate(lines) if row == ["event", ["enter", 2, "C_Digest"]])
        p = self.parse(render(lines[: cut + 1]) + b'["event",')
        self.assertEqual(p["stop_reason"], "journal-truncated")
        self.assertEqual(p["attempts"][0]["calls"][-1]["rv"], None)
        self.assertEqual(p["attempts"][0]["status"], "inconclusive")

    def test_conflict_not_last_write_wins(self):
        lines = successful()
        target = lines.index(["event", ["return", 0, 0]])
        p = self.parse(
            render(lines[: target + 1] + [["event", ["return", 0, 48]]] + lines[target + 1 :])
        )
        self.assertEqual(p["stop_reason"], "journal-invalid-event")
        self.assertEqual(p["attempts"][0]["calls"][0]["rv"], 0)
        self.assertLess(p["recovery"]["verified_prefix_bytes"], p["recovery"]["total_bytes"])

    def test_failed_cleanup(self):
        lines = successful()
        i = lines.index(["event", ["enter", 3, "C_CloseSession"]])
        lines[i + 1] = ["event", ["return", 3, 48]]
        p = self.parse(render(lines))
        a = p["attempts"][0]
        self.assertEqual(a["status"], "inconclusive")
        self.assertTrue(a["oracle"]["matched"])
        self.assertEqual(a["calls"][-1]["rv"], 48)

    def test_refusal_and_unknown_never_accepted(self):
        lines = successful()
        i = lines.index(["event", ["enter", 1, "C_DigestInit"]])
        p = self.parse(
            render(
                lines[: i + 1]
                + [
                    ["event", ["return", 1, 112]],
                    ["event", ["enter", 2, "C_CloseSession"]],
                    ["event", ["return", 2, 0]],
                    ["event", ["finish", 1]],
                ]
            )
        )
        self.assertEqual(p["attempts"][0]["status"], "refused")
        self.assertEqual(p["status"], "partial")
