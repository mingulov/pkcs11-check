"""Recorded collection contracts; no child or provider is invoked."""

import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from pkcs11_check.core.collection import CollectedPytestItem, CollectionCompletion
from pkcs11_check.core.file_runner import IndependentFileWorker
from pkcs11_check.core.independent_ordinary import confirm_independent_file_collection
from pkcs11_check.core.local_workers import PreparedTarget


def _recorded_workers() -> tuple[IndependentFileWorker[str], ...]:
    return tuple(
        IndependentFileWorker(
            PreparedTarget(alias, f"resource-{alias}", "epoch"),
            alias,
            {"P11TEST_PIN": f"surrogate-{alias}", "FIXTURE_CONTEXT": alias},
            (f"--p11-slot={index}",),
        )
        for index, alias in enumerate(("a", "b"))
    )


def _completion(count: int, *, complete: bool = True) -> CollectionCompletion:
    return CollectionCompletion(complete, count, 0, count, count, count, 0, not complete)


def test_confirm_exact_scope_without_resending_worker_credentials(tmp_path: Path) -> None:
    a = tmp_path / "test_arithmetic.py"
    a.write_text("def test_square():\n    assert 8 * 8 == 64\n", encoding="utf-8")
    row = CollectedPytestItem("test_arithmetic.py::test_square", str(a), [])
    collect = Mock(return_value=([row], [], _completion(1)))
    data = confirm_independent_file_collection(
        tmp_path, (a,), _recorded_workers(), collection=collect
    )
    assert [(unit.source, unit.portable_ids) for unit in data] == [(a, (row.nodeid,))]
    assert collect.call_count == 2
    for alias, call, index in zip("ab", collect.call_args_list, range(2), strict=True):
        assert call.args == ([str(a)], [f"--p11-slot={index}", f"--rootdir={tmp_path}"])
        assert call.kwargs == {"env": {"FIXTURE_CONTEXT": alias}}
    assert "P11TEST_PIN" in _recorded_workers()[0].environment


@pytest.mark.parametrize("difference", ["case", "markers", "completion", "deselected", "failed"])
def test_worker_collection_refuses_drift_or_unproved_extent(
    tmp_path: Path, difference: str
) -> None:
    a = tmp_path / "test_arithmetic.py"
    a.write_text("def test_square():\n    assert 8 * 8 == 64\n", encoding="utf-8")
    row = CollectedPytestItem("test_arithmetic.py::test_square", str(a), [])
    first = ([row], [], _completion(1))
    other = first
    if difference == "case":
        other = ([CollectedPytestItem(row.nodeid + "[x]", row.file_path, [])], [], _completion(1))
    elif difference == "markers":
        other = (
            [CollectedPytestItem(row.nodeid, row.file_path, ["destructive"])],
            [],
            _completion(1),
        )
    elif difference == "completion":
        other = ([row], [], _completion(1, complete=False))
    elif difference == "deselected":
        other = ([row], [], CollectionCompletion(True, 1, 0, 2, 2, 1, 1, False))
    else:

        def collect(*_args: object, **_kwargs: object) -> object:
            raise OSError("private path and exact fixture context should not be echoed")

        with pytest.raises(ValueError, match="Worker 1 collection was not confirmed") as result:
            confirm_independent_file_collection(
                tmp_path, (a,), _recorded_workers(), collection=Mock(side_effect=collect)
            )
        assert "private path" not in str(result.value)
        return
    with pytest.raises(ValueError, match="Worker 2"):
        confirm_independent_file_collection(
            tmp_path, (a,), _recorded_workers(), collection=Mock(side_effect=[first, other])
        )


def test_confirm_rejects_repeated_worker_and_unpinned_inputs_before_collection(
    tmp_path: Path,
) -> None:
    collect = Mock()
    first, _ = _recorded_workers()
    with pytest.raises(ValueError, match="distinct"):
        confirm_independent_file_collection(
            tmp_path, (tmp_path / "not_called.py",), (first, first), collection=collect
        )
    collect.assert_not_called()


def test_independent_collection_timeout_refusal_never_retargets_or_exposes_command(tmp_path: Path):
    source = tmp_path / "test_arithmetic.py"
    source.write_text("def test_square():\n    assert 8 * 8 == 64\n", encoding="utf-8")
    collect = Mock(side_effect=subprocess.TimeoutExpired(["private-recording"], 7))
    with pytest.raises(ValueError, match="Worker 1 collection was not confirmed") as result:
        confirm_independent_file_collection(
            tmp_path, (source,), _recorded_workers(), collection=collect, collection_timeout=7
        )
    collect.assert_called_once()
    assert collect.call_args.kwargs["timeout"] == 7
    assert "private-recording" not in str(result.value)
