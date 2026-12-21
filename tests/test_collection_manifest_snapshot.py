"""A fresh arithmetic collection uses one ordinary helper output snapshot."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.core.collection import (
    CollectionCompletion,
    collect_pytest_items_authoritative,
)


def test_one_fresh_manifest_read_preserves_collected_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "test_arithmetic.py"
    target.write_text(
        "import pytest\n"
        "@pytest.mark.parametrize(('value', 'expected'), [(1, 2), (2, 3)], "
        "ids=['one=1', 'two=2'])\n"
        "def test_successor(value, expected):\n"
        "    assert value + 1 == expected\n",
        encoding="utf-8",
    )
    config = tmp_path / "pytest.ini"
    config.write_text("[pytest]\n", encoding="utf-8")
    read_text = Path.read_text
    reads: list[Path] = []

    def observe_read(path: Path, *args: Any, **kwargs: Any) -> str:
        if path.name.startswith("pkcs11-check-collect-output-"):
            reads.append(path)
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", observe_read)
    env = {**os.environ, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    items, skips, completion = collect_pytest_items_authoritative(
        [str(target)], ["-c", str(config), "-p", "no:cacheprovider"], env=env, cwd=tmp_path
    )

    assert [row.nodeid for row in items] == [
        "test_arithmetic.py::test_successor[one=1]",
        "test_arithmetic.py::test_successor[two=2]",
    ]
    assert [Path(row.file_path) for row in items] == [target, target]
    assert [row.markers for row in items] == [["parametrize"], ["parametrize"]]
    assert not skips
    assert completion == CollectionCompletion(True, 2, 0, 2, 2, 2, 0, False)
    assert len(reads) == 1
