"""Exercise both deployed dispatch spellings on every host."""

from __future__ import annotations

import json
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath

import pytest

from pkcs11_check.core import file_runner
from pkcs11_check.core.shard_execution import ALLOWED_NODEIDS_ENV, ShardAdmissionError
from pkcs11_check.core.vector_dispatch import SUFFIX, select_items
from tests.test_shard_execution import _binding


@pytest.mark.parametrize(
    "root",
    [
        PureWindowsPath(r"C:\work\stubs"),
        PureWindowsPath(r"\\server\share\stubs"),
        PurePosixPath("/work/stubs"),
    ],
)
@pytest.mark.parametrize("per_test", [True, False])
def test_vector_scope_keeps_native_file_and_canonical_test_on_one_parent(
    tmp_path: Path, root: PurePath, per_test: bool
) -> None:
    file = root / "nested" / "test_sum.py"
    suffix = "::test_sum[a//b]"
    target = file.as_posix() + suffix if per_test else str(file)
    wanted = file.as_posix() + suffix
    sibling = file.as_posix() + "::test_sum[v1]"
    parent = (wanted, sibling)
    other = str(root / "other" / "test_sum.py")
    binding = _binding(
        tmp_path,
        attempt_dir=tmp_path,
        raw_nodeids_by_file=((target, (wanted,)), (other, ("ordinary",))),
        vector_parents=((str(file), parent),),
    )
    env: dict[str, str] = {}
    file_runner._apply_shard_allowlist_env(env, binding, target)
    path = Path(env[ALLOWED_NODEIDS_ENV])
    assert path.name.endswith(SUFFIX)
    assert json.loads(path.read_bytes()) == {
        "schema": 1,
        "parent": [wanted] if per_test else list(parent),
        "assigned": [wanted],
    }
    # An unassigned selector, including one differing only inside a
    # parameter, cannot inherit the assigned ID or the full parent.
    for unknown in (sibling, wanted.replace("a//b", "a/b")):
        file_runner._apply_shard_allowlist_env(env, binding, unknown)
        path = Path(env[ALLOWED_NODEIDS_ENV])
        assert path.name.endswith(SUFFIX)
        with pytest.raises(ValueError, match="empty or malformed vector scope"):
            select_items(path, [], final=False)
    # Same basename, different parent: leave the ordinary protocol alone.
    file_runner._apply_shard_allowlist_env(env, binding, other)
    assert Path(env[ALLOWED_NODEIDS_ENV]).read_text(encoding="utf-8") == "ordinary\n"


def test_vector_parent_binding_rejects_normalized_aliases(tmp_path: Path) -> None:
    file = PureWindowsPath(r"D:\case\test_sum.py")
    with pytest.raises(ShardAdmissionError, match="duplicate vector parent"):
        _binding(
            tmp_path,
            vector_parents=((str(file), ("one",)), (file.as_posix(), ("two",))),
        )
