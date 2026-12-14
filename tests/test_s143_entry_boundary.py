"""S143: invocation counts project from entry, not from request."""

from __future__ import annotations

from collections import Counter, defaultdict
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.api import RawPKCS11


def _make_raw_double(stub_map: dict[str, Any]) -> Any:
    raw = object.__new__(RawPKCS11)
    raw._funcs = dict(stub_map)
    raw._call_log = defaultdict(int)
    raw._call_log_ok = defaultdict(int)
    raw._used_mechanisms = set()
    raw._mechanism_counts = Counter()
    raw._mechanism_rv_counts = defaultdict(Counter)
    raw._journal = None
    raw._rv_trace = None
    raw._rv_trace_total = 0
    return raw


def test_missing_function_records_no_invocation() -> None:
    raw = _make_raw_double({})
    session = SimpleNamespace(_obj=SimpleNamespace(mechanism=0x1087))
    with pytest.raises(AttributeError):
        raw._call("C_EncryptInit", None, session)
    assert dict(raw._call_log) == {}
    assert dict(raw._mechanism_counts) == {}
    assert raw._used_mechanisms == set()


def test_entered_refusal_still_counts() -> None:
    def _encrypt_init(*args: Any) -> int:
        return 0x54  # CKR_FUNCTION_NOT_SUPPORTED

    raw = _make_raw_double({"C_EncryptInit": _encrypt_init})
    session = SimpleNamespace(_obj=SimpleNamespace(mechanism=0x1087))
    raw._call("C_EncryptInit", None, session)
    assert raw._call_log["C_EncryptInit"] == 1
    assert raw._mechanism_counts[0x1087] == 1
    assert raw._used_mechanisms == {0x1087}
