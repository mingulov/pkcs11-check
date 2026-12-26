"""Tests for needs_mechanism decorator and skip_unless_mechanism helper."""

from __future__ import annotations

import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from pkcs11_check.raw.types_std import CKF_SIGN, CKM_AES_ECB
from pkcs11_check.testcases._mechanism_requirements import skip_unless_mechanism_flag
from pkcs11_check.testcases.conftest import needs_mechanism, skip_unless_mechanism
from tests._skip_assert import assert_skips


def _mock_session(has: bool) -> MagicMock:
    rs = MagicMock()
    rs.has_mechanism.return_value = has
    return rs


class TestNeedsMechanismDecorator:
    def test_skips_when_mechanism_missing(self) -> None:
        @needs_mechanism("FAKE_MECH")
        def test_func(p11_raw_session):
            raise AssertionError("should not reach here")

        assert_skips(
            test_func, p11_raw_session=_mock_session(False), match="FAKE_MECH not supported"
        )

    def test_passes_when_mechanism_present(self) -> None:
        @needs_mechanism("FAKE_MECH")
        def test_func(p11_raw_session):
            return "ok"

        assert test_func(p11_raw_session=_mock_session(True)) == "ok"

    def test_works_with_class_method_missing(self) -> None:
        class T:
            @needs_mechanism("FAKE_MECH")
            def test_m(self, p11_raw_session):
                raise AssertionError("should not reach here")

        assert_skips(
            T().test_m, p11_raw_session=_mock_session(False), match="FAKE_MECH not supported"
        )

    def test_works_with_class_method_present(self) -> None:
        class T:
            @needs_mechanism("FAKE_MECH")
            def test_m(self, p11_raw_session):
                return "ok"

        assert T().test_m(p11_raw_session=_mock_session(True)) == "ok"

    def test_passes_through_without_fixture(self) -> None:
        @needs_mechanism("FAKE_MECH")
        def test_func():
            return "ok"

        assert test_func() == "ok"

    def test_preserves_function_name(self) -> None:
        @needs_mechanism("FAKE_MECH")
        def my_test_func(p11_raw_session):
            pass

        assert my_test_func.__name__ == "my_test_func"


class TestSkipUnlessMechanism:
    def test_skips_when_mechanism_missing(self) -> None:
        rs = _mock_session(False)
        assert_skips(skip_unless_mechanism, rs, "AES_GCM", match="AES_GCM not supported")

    def test_passes_when_mechanism_present(self) -> None:
        rs = _mock_session(True)
        skip_unless_mechanism(rs, "AES_GCM")


@pytest.mark.parametrize(
    ("mechanism", "shown", "calls"),
    [
        (int(CKM_AES_ECB), "CKM_AES_ECB", [("CKM_AES_ECB", int(CKM_AES_ECB), int(CKF_SIGN))]),
        (0x80001234, str(0x80001234), [(str(0x80001234), 0x80001234, int(CKF_SIGN))]),
        ("AES_ECB", "AES_ECB", []),
    ],
    ids=["number", "unknown-vendor-number", "name"],
)
def test_a_missing_flag_is_told_before_the_skip(mechanism, shown, calls) -> None:
    told: list[tuple[str, int, int]] = []
    assert_skips(
        skip_unless_mechanism_flag,
        SimpleNamespace(has_mechanism_flag=lambda _mechanism, _flag: False),
        mechanism,
        int(CKF_SIGN),
        on_missing_flag=lambda *found: told.append(found),
        match=f"^Mechanism {shown} lacks required capability CKF_SIGN$",
    )
    assert told == calls


def test_an_offered_flag_is_not_told() -> None:
    session = SimpleNamespace(has_mechanism_flag=lambda _mechanism, _flag: True)
    skip_unless_mechanism_flag(session, 1, 2, on_missing_flag=lambda *_found: pytest.fail("told"))


_NAMES = ("needs_mechanism", "skip_unless_mechanism", "skip_unless_mechanism_flag")
_BOTH = f"""
from pkcs11_check.testcases import {{}}
from pkcs11_check.testcases import {{}}
for name in {_NAMES!r}:
    assert getattr(conftest, name) is getattr(_mechanism_requirements, name), name
"""


@pytest.mark.parametrize(
    "code",
    [
        _BOTH.format("_mechanism_requirements", "conftest"),
        _BOTH.format("conftest", "_mechanism_requirements"),
        "import sys, pkcs11_check.testcases._mechanism_requirements\n"
        "assert 'pkcs11_check.testcases.conftest' not in sys.modules\n",
    ],
    ids=["helpers-first", "conftest-first", "helpers-alone"],
)
def test_the_helpers_load_in_any_order_and_without_conftest(code: str) -> None:
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, encoding="utf-8", timeout=50
    )
    assert result.returncode == 0, result.stderr
