"""Synthetic scheduling only: no pytest plugins, native modules or fixture stores."""

import threading
import unittest
from dataclasses import replace

from pkcs11_check.core import local_workers


class LocalWorkerTests(unittest.TestCase):
    def run_queue(
        self, units, targets, execute, *, requested=4, host_limit=4, stop=None, verify=None
    ):
        issued = []
        staged = []
        canonical = []
        owner = threading.get_ident()

        def book(issue):
            self.assertEqual(threading.get_ident(), owner)
            issued.append(issue)

        def stage(outcome):
            self.assertEqual(threading.get_ident(), owner)
            staged.append(outcome)

        def commit(outcome):
            self.assertEqual(threading.get_ident(), owner)
            canonical.append(outcome)

        result = local_workers.schedule_units(
            tuple(units),
            tuple(targets),
            requested=requested,
            host_limit=host_limit,
            record_issue=book,
            execute=execute,
            stage=stage,
            commit=commit,
            stop=stop,
            verify=verify,
        )
        return result, issued, staged, canonical

    @staticmethod
    def value(issue, *, cleanup=True, raw=0):
        return local_workers.Handback(issue, raw, cleanup, f"stage-{issue.issue_order}")

    def test_one_target_is_always_serial_even_when_four_requested(self):
        units = [local_workers.WorkUnit("first"), local_workers.WorkUnit("second")]
        one = [local_workers.PreparedTarget("A", "reservation-A", "generation-A")]
        result, issued, staged, canonical = self.run_queue(
            units,
            one,
            lambda issue, stop: self.value(issue),
        )
        self.assertEqual((result.requested, result.admitted, result.peak), (4, 1, 1))
        self.assertEqual([x.target.alias for x in issued], ["A", "A"])
        self.assertEqual([x.assignment.unit.key for x in canonical], ["first", "second"])
        self.assertTrue(all(x.accepted for x in staged))

    def test_free_compatible_target_continues_while_canonical_order_waits(self):
        release = threading.Event()
        units = [
            local_workers.WorkUnit("long", ("A",)),
            local_workers.WorkUnit("short1", ("B",)),
            local_workers.WorkUnit("short2", ("B",)),
        ]
        both = [
            local_workers.PreparedTarget("A", "r-A", "g-A"),
            local_workers.PreparedTarget("B", "r-B", "g-B"),
        ]
        started = threading.Event()

        def execute(issue, stop):
            if issue.unit.key == "long":
                started.set()
                if not release.wait(2):
                    raise RuntimeError("free target did not process both short units")
            elif issue.unit.key == "short2":
                if not started.wait(2):
                    raise RuntimeError("first target did not execute")
                release.set()
            return self.value(issue)

        result, issued, staged, canonical = self.run_queue(units, both, execute, requested=2)
        self.assertEqual(result.peak, 2)
        self.assertEqual([x.target.alias for x in issued], ["A", "B", "B"])
        self.assertEqual(staged[0].assignment.unit.key, "short1")
        self.assertEqual([x.assignment.unit.key for x in canonical], ["long", "short1", "short2"])
        self.assertTrue(all(x.accepted for x in canonical))

    def test_bad_handback_quarantines_only_owner_and_does_not_retry(self):
        units = [
            local_workers.WorkUnit("wrong", ("A",)),
            local_workers.WorkUnit("pinned", ("A",)),
            local_workers.WorkUnit("free", ("B",)),
        ]
        both = [
            local_workers.PreparedTarget("A", "r-A", "g-A"),
            local_workers.PreparedTarget("B", "r-B", "g-B"),
        ]

        def execute(issue, stop):
            if issue.unit.key == "wrong":
                return self.value(replace(issue, issue_order=False))
            return self.value(issue, raw=1)

        result, issued, staged, canonical = self.run_queue(units, both, execute, requested=2)
        self.assertEqual(result.quarantined, ("A",))
        self.assertEqual(result.unissued, ("pinned",))
        self.assertEqual([x.unit.key for x in issued], ["wrong", "free"])
        self.assertEqual([x.accepted for x in canonical], [False, True])
        self.assertEqual(canonical[1].handback.raw_code, 1)

    def test_late_result_remains_private_and_further_issues_stop(self):
        gate = local_workers.WorkerStop()
        units = [local_workers.WorkUnit("first"), local_workers.WorkUnit("never")]
        one = [local_workers.PreparedTarget("A", "r-A", "g-A")]

        def execute(issue, stop):
            stop.request()
            return self.value(issue)

        result, issued, staged, canonical = self.run_queue(units, one, execute, stop=gate)
        self.assertTrue(result.stopped)
        self.assertEqual(result.unissued, ("never",))
        self.assertEqual([x.unit.key for x in issued], ["first"])
        self.assertFalse(canonical[0].accepted)
        self.assertEqual(staged[0].handback.raw_code, 0)

    def test_unknown_limit_serial_and_zero_no_issue(self):
        units = [local_workers.WorkUnit("first"), local_workers.WorkUnit("second")]
        both = [
            local_workers.PreparedTarget("A", "r-A", "g-A"),
            local_workers.PreparedTarget("B", "r-B", "g-B"),
        ]

        def execute(issue, stop):
            return self.value(issue)

        result, *_ = self.run_queue(units, both, execute, host_limit=None)
        self.assertEqual((result.admitted, result.peak), (1, 1))
        result, issued, *_ = self.run_queue(units, both, execute, host_limit=0)
        self.assertEqual((result.admitted, result.peak), (0, 0))
        self.assertEqual(issued, [])
        self.assertEqual(result.unissued, ("first", "second"))

    def test_signal_is_not_a_usable_handback_even_with_a_cleanup_claim(self):
        units = [local_workers.WorkUnit("first"), local_workers.WorkUnit("never")]
        one = [local_workers.PreparedTarget("A", "r-A", "g-A")]
        result, _, staged, canonical = self.run_queue(
            units,
            one,
            lambda issue, stop: self.value(issue, raw=-9),
        )
        self.assertEqual(result.quarantined, ("A",))
        self.assertEqual(result.unissued, ("never",))
        self.assertEqual(staged[0].handback.raw_code, -9)
        self.assertEqual(canonical[0].rejection, "signaled-child")

    def test_parent_verifier_refusal_preserves_private_observation(self):
        owner = threading.get_ident()
        units = [local_workers.WorkUnit("first"), local_workers.WorkUnit("never")]
        one = [local_workers.PreparedTarget("A", "r-A", "g-A")]

        def verify(issue, handback):
            self.assertEqual(threading.get_ident(), owner)
            self.assertEqual(handback.assignment, issue)
            return False

        result, _, staged, _ = self.run_queue(
            units,
            one,
            lambda issue, stop: self.value(issue),
            verify=verify,
        )
        self.assertEqual(staged[0].rejection, "unverified-evidence")
        self.assertEqual(staged[0].handback.payload, "stage-0")
        self.assertEqual(result.unissued, ("never",))
