"""A meta-test that ends as "xfailed" checked nothing, unless its marker says that it may."""

from __future__ import annotations

import pytest

pytest_plugins = ["pytester"]

_TESTS = """
import pytest

def test_unmarked():
    pytest.xfail("by mistake")

@pytest.mark.xfail(False, reason="does not apply")
def test_marker_that_does_not_apply():
    pytest.xfail("by mistake")

@pytest.mark.xfail(raises=ValueError)
def test_marker_for_another_error():
    pytest.xfail("by mistake")

@pytest.mark.xfail(raises=ValueError)
def test_marker_for_this_error():
    raise ValueError

@pytest.mark.xfail(reason="known")
def test_marked():
    pytest.xfail("known")

@pytest.mark.xfail(reason="known")
def test_marked_failure():
    assert False
"""


def test_only_a_marker_that_applies_allows_an_xfail(pytester: pytest.Pytester) -> None:
    pytester.makeconftest("from tests.conftest import pytest_runtest_makereport")
    pytester.makepyfile(_TESTS)

    result = pytester.runpytest_inprocess("-p", "no:cacheprovider", "-rf")

    result.assert_outcomes(failed=3, xfailed=3)
    result.stdout.fnmatch_lines(["*unexpected xfail, catch and compare it*"])
