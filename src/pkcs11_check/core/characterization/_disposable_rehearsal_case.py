"""Fixed internal inert pytest node; outside both product test rosters."""

from collections.abc import Callable


def test_inert_fixture(p11_fixture_rehearsal: Callable[[], None]) -> None:
    p11_fixture_rehearsal()
