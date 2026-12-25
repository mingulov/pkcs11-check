"""An older version of the standard is one finding, whichever test reads it."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKR_OK
from pkcs11_check.testcases._interface_version import check_interface_version
from pkcs11_check.testcases.test_token_flags import TestLibraryInfo as _LibraryInfo


@pytest.mark.parametrize("version", ["2.11", "2.20", "2.40", "3.0", "3.2"])
def test_a_version_of_the_standard_is_accepted(version: str) -> None:
    check_interface_version(version)


@pytest.mark.parametrize("version", ["", "0.0", "2.41", "2.255", "9.9", "auto"])
def test_any_other_version_fails(version: str) -> None:
    with pytest.raises(AssertionError, match="Unexpected version"):
        check_interface_version(version)


def _judge_versions(library: tuple[int, int], table: str) -> None:
    def get_info(pointer: Any) -> int:
        version = pointer._obj.cryptokiVersion
        version.major, version.minor = library
        return int(CKR_OK)

    raw = SimpleNamespace(C_GetInfo=get_info, interface_version=table)
    _LibraryInfo().test_cryptoki_version_at_least_240(SimpleNamespace(raw=raw))


def test_an_old_version_is_a_finding_wherever_it_stands() -> None:
    _judge_versions((2, 40), "2.40")
    _judge_versions((3, 1), "3.2")
    with pytest.raises(AssertionError, match=r"cryptoki version 2\.20 is below"):
        _judge_versions((2, 20), "2.20")
    with pytest.raises(AssertionError, match=r"function table version 2\.20 is below"):
        _judge_versions((2, 40), "2.20")
