"""Input equivalence is independent of selection and of any comparison result."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from pkcs11_check import plugin
from pkcs11_check.core import test_selection as selection
from pkcs11_check.testcases.acvp._duplicates import (
    mark_duplicate_pkcs11_inputs,
    skip_duplicate_pkcs11_input,
)
from tests._skip_assert import assert_skips

_SOURCE = "test_arithmetic.py"
_FIRST = f"{_SOURCE}::test_sum[original]"
_ALIAS = f"{_SOURCE}::test_sum[alias]"


def _selection(tmp_path: Path, assigned: tuple[str, ...], *, disabled: bool) -> str:
    available = [_ALIAS] if disabled else [_FIRST, _ALIAS]
    digest = selection.compute_collection_sha256(available)
    batch = selection.compute_batch_id(
        source=_SOURCE,
        source_collection_count=len(available),
        source_collection_sha256=digest,
        nodeids=assigned,
    )
    manifest = selection.CaseSelection(
        1, "a" * 64, batch, _SOURCE, len(available), digest, assigned
    )
    path = tmp_path / "manifest.json"
    path.write_text(manifest.canonical_json(), encoding="utf-8")
    return str(path)


@pytest.mark.parametrize(
    ("batches", "disabled", "skip_original"),
    [
        pytest.param([(_ALIAS,)], False, False, id="alias-only"),
        pytest.param([(_FIRST, _ALIAS)], False, False, id="both"),
        pytest.param([(_ALIAS,)], True, False, id="original-disabled"),
        pytest.param([(_FIRST, _ALIAS)], False, True, id="original-skipped"),
        pytest.param([(_ALIAS,), (_FIRST,)], False, False, id="original-in-later-batch"),
    ],
)
def test_duplicate_skip_identifies_input_not_coverage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    batches: list[tuple[str, ...]],
    disabled: bool,
    skip_original: bool,
) -> None:
    # Freeze input equivalence before projection, exactly as loaders do.
    original, alias = mark_duplicate_pkcs11_inputs(
        [("original", {"x": 4}), ("alias", {"x": 4})], lambda vec: vec["x"]
    )
    path = tmp_path / _SOURCE
    path.touch()
    monkeypatch.setattr(selection, "get_testcases_root", lambda: tmp_path)
    monkeypatch.setattr(plugin, "get_testcases_root", lambda: tmp_path)
    monkeypatch.setattr(plugin, "_BASELINE_DESELECTED_COUNT", None)
    baseline = tmp_path / "disabled.txt"
    baseline.write_text(_FIRST + "\n" if disabled else "", encoding="utf-8")
    monkeypatch.setenv("PKCS11_CHECK_DESELECT_FILE", str(baseline))
    config = Mock(spec=pytest.Config)
    config.hook = Mock()
    config.getoption.return_value = None

    compared: list[str] = []

    def compare(vector: tuple[str, dict[str, Any]]) -> None:
        name, fields = vector
        skip_duplicate_pkcs11_input(fields, "arithmetic")
        if name == "original" and skip_original:
            pytest.skip("prerequisite absent")
        assert fields["x"] + 1 == 5
        compared.append(name)

    for batch in batches:
        monkeypatch.setenv(
            "PKCS11_CHECK_SELECTION_MANIFEST", _selection(tmp_path, batch, disabled=disabled)
        )
        items = [Mock(spec=pytest.Item, path=path, nodeid=key) for key in (_FIRST, _ALIAS)]
        plugin.pytest_collection_modifyitems(config, items)
        assert tuple(item.nodeid for item in items) == batch
        assert plugin.baseline_deselected_count() == int(disabled)
        for item in items:
            if item.nodeid == _FIRST:
                if skip_original:
                    assert_skips(compare, original, match="prerequisite absent")
                else:
                    try:
                        compare(original)
                    except (pytest.skip.Exception, pytest.xfail.Exception) as exc:
                        pytest.fail(f"representative did not compare: {exc}")
            else:
                reason = assert_skips(compare, alias)
                assert str(reason) == "Duplicate ACVP arithmetic input; representative: original"

    assert alias[1]["_pkcs11_duplicate_of"] == "original"
    assert compared == (
        ["original"] if any(_FIRST in b for b in batches) and not skip_original else []
    )
