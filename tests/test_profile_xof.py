"""Exercise the six optional XOF exports with an inert symbol source."""

import json
from collections import Counter, defaultdict
from ctypes import CDLL
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.report.profile import main
from tests.test_characterization_digest_admission import listing
from tests.test_characterization_native_profile import capture
from tests.test_profile_inventory import Module, collect

_EXPORTS = (
    "C_DigestXofInit",
    "C_DigestXof",
    "C_DigestXofUpdate",
    "C_DigestXofExtract",
    "C_DigestXofFinal",
    "C_DigestXofKeyValue",
)


@pytest.mark.parametrize("resolved", (None, *_EXPORTS))
def test_optional_xof_availability_is_reported_per_export(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], resolved: str | None
) -> None:
    symbol = Mock(side_effect=AssertionError("The inventory must never call an XOF export"))
    raw = object.__new__(RawPKCS11)
    raw._funcs = {}
    raw._lib = cast(CDLL, SimpleNamespace(**({resolved: symbol} if resolved else {})))
    raw._load_optional_exported_functions()

    class ExportModule(Module):
        def available_function_names(self) -> set[str]:
            return {"C_GetMechanismList", "C_GetMechanismInfo"} | raw.available_function_names()

    # Even when SHAKE derivation is listed, XOF resolution comes only from symbols.
    events: list[dict[str, Any]] = []
    collect(ExportModule(*listing(int(ck.CKM_SHAKE_128_KEY_DERIVATION))), events)
    report = capture(tmp_path / "native.jsonl", events)
    args = ["--report", f"fixture={report}"]
    assert main([*args, "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    [snapshot] = doc["coverage"]["fixture"]["inventories"]
    assert snapshot["optional_xof_exports"] == {name: name == resolved for name in _EXPORTS}
    assert snapshot["function_table_entries"] == 3
    assert doc["coverage"]["fixture"]["observed_ids"] == 0
    for form in ([], ["--summary"]):
        assert main([*args, *form]) == 0
        rendered = capsys.readouterr().out
        assert "Optional XOF export availability" in rendered
        if form:
            assert f" in this snapshot: {resolved or 'none'}\n" in rendered
            continue
        for name in _EXPORTS:
            state = "resolved" if name == resolved else "unavailable"
            assert f"{name}={state}" in rendered
    symbol.assert_not_called()


def test_xof_init_trace_keeps_selector_and_refusal_without_output_length() -> None:
    # SHA-256 supplies a real mechanism selector to the trace double.
    selector = ck.CKM_SHA256
    rv = int(ck.CKR_MECHANISM_INVALID)
    raw = object.__new__(RawPKCS11)
    raw._funcs = {"C_DigestXofInit": lambda *_: rv}
    raw._call_log = defaultdict(int)
    raw._call_log_ok = defaultdict(int)
    raw._used_mechanisms = set()
    raw._mechanism_counts = Counter()
    raw._mechanism_rv_counts = defaultdict(Counter)
    raw._journal = None
    raw.enable_rv_trace()

    packed = mech_simple(selector)
    assert raw.C_DigestXofInit(1, packed.byref()) == rv
    assert raw.mechanism_rv_counts == {selector: {rv: 1}}
    assert raw.rv_trace == [
        {
            "i": 0,
            "fn": "C_DigestXofInit",
            "mech": selector,
            "rv": rv,
            "rv_name": "CKR_MECHANISM_INVALID",
        }
    ]
