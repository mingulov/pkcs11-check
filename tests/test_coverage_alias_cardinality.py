"""One advertised mechanism ID keeps a single invocation counter under aliases."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import fixtures, plugin
from pkcs11_check.core._jsonl_extract import extract_coverage_from_jsonl
from pkcs11_check.raw import recipes, types_std

EC_GEN = int(types_std.CKM_EC_KEY_PAIR_GEN)
EC_ALIAS = int(types_std.CKM_ECDSA_KEY_PAIR_GEN)
EC_NAMES = {"CKM_EC_KEY_PAIR_GEN", "CKM_ECDSA_KEY_PAIR_GEN"}


def _coverage_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, advertised: set[int], counted: dict[int, int]
) -> dict[str, Any]:
    """Drive the real name projection and JSONL merge over fabricated metadata.

    No provider runs: the roster, call counts and return-code observations are
    synthetic inputs; no operation is invoked.
    """
    assert EC_GEN == EC_ALIAS == 0x1040
    monkeypatch.setattr(fixtures, "_MECHANISM_CACHE", None)
    monkeypatch.setattr(fixtures, "_MECHANISM_ID_CACHE", None)
    seen: list[list[int]] = []

    def _roster(*_args: Any) -> list[int]:
        seen.append(sorted(advertised))
        return list(seen[-1])

    monkeypatch.setattr(recipes, "get_mechanism_list", _roster)
    monkeypatch.setattr(plugin, "_finalize_on_teardown", lambda *_args: None)
    raw: Any = SimpleNamespace(
        available_function_names=lambda: set(),
        call_log={},
        used_mechanisms=set(counted),
        mechanism_counts=dict(counted),
        mechanism_rv_counts={key: {0: value} for key, value in counted.items()},
    )
    session = fixtures.RawSession(raw=raw, sh=0, slot_id=0)
    names = session.mechanisms
    assert seen == [sorted(advertised)]
    events: list[dict[str, Any]] = []
    config = SimpleNamespace(
        stash={
            plugin._RAW_INSTANCE: raw,
            plugin._CUMULATIVE_FUNCTIONS: set(),
            plugin._CUMULATIVE_FUNCTION_COUNTS: {},
            plugin._CUMULATIVE_MECHANISMS: set(names),
            plugin._CUMULATIVE_USED_MECHANISMS: set(counted),
            plugin._CUMULATIVE_MECHANISM_COUNTS: dict(counted),
            plugin._CUMULATIVE_MECHANISM_DETAILS: set(),
            plugin._CUMULATIVE_DETAIL_COUNTS: {},
            plugin._BOOTSTRAP_FUNCTION_COUNTS: {},
        },
        getoption=lambda name, default=None: "synthetic" if name == "p11_module" else default,
        _report_log_plugin=SimpleNamespace(_write_json_data=events.append),
    )
    finished: Any = SimpleNamespace(config=config)
    plugin.pytest_sessionfinish(finished, 0)
    (report,) = [row for row in events if row.get("$report_type") == "CoverageReport"]
    source = tmp_path / "coverage-input.jsonl"
    source.write_text(json.dumps(report) + "\n", encoding="utf-8")
    merged = extract_coverage_from_jsonl(source)
    assert merged
    return merged


@pytest.mark.parametrize("count", [0, 1, 7])
def test_alias_pair_keeps_single_counter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int
) -> None:
    merged = _coverage_for(tmp_path, monkeypatch, {EC_GEN}, {EC_GEN: count} if count else {})
    view = merged["mechanism_coverage"]
    assert set(view["advertised_names"]) == EC_NAMES
    assert view["available"] == len(EC_NAMES)
    assert view["invoked"] == (len(EC_NAMES) if count else 0)
    assert set(view["not_invoked_names"]) == (set() if count else EC_NAMES)
    assert set(view["invoked_names"]) == (EC_NAMES if count else set())
    assert set(view["attempted_names"]) == (EC_NAMES if count else set())
    assert set(view["accepted_names"]) == (EC_NAMES if count else set())
    assert set(view["invoked_counts"]) <= EC_NAMES
    assert len(view["invoked_counts"]) == int(bool(count))
    assert sum(view["invoked_counts"].values()) == count


def test_unattempted_alias_pair_leaves_other_id_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = int(types_std.CKM_AES_KEY_GEN)
    merged = _coverage_for(tmp_path, monkeypatch, {EC_GEN, other}, {other: 2})
    view = merged["mechanism_coverage"]
    assert set(view["advertised_names"]) == EC_NAMES | {"CKM_AES_KEY_GEN"}
    assert set(view["not_invoked_names"]) == EC_NAMES
    assert view["invoked_counts"] == {"CKM_AES_KEY_GEN": 2}
