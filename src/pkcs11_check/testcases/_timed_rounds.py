"""Loops that a slow token may leave before the last round."""

from __future__ import annotations

from collections.abc import Iterator

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.testcases._probes.runner import half_of_the_time_is_gone


def timed_rounds(count: int, what: str) -> Iterator[int]:
    """Count to ``count``, but start no round after half of the time limit of the test.

    A correct token with slow calls would run into the limit, which looks like a hang. A call
    that hangs still does. The note says how many rounds the verdict rests on.
    """
    for done in range(count):
        if done and half_of_the_time_is_gone():
            note(
                f"{what}: {done} of {count} rounds, then half of the time limit was gone",
                ComplianceLevel.EXTENDED,
                test_id=what,
            )
            return
        yield done
