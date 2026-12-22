"""Pure binding from an explicit arithmetic collection to worker file units."""

from pathlib import Path

import pytest

from pkcs11_check.core.collection import CollectedPytestItem
from pkcs11_check.core.independent_ordinary import freeze_independent_file_scope


def _case(root: Path, name: str, param: str = "literal+0"):
    file = root / f"test_{name}.py"
    file.write_text("def test_square():\n    assert 8 * 8 == 64\n", encoding="utf-8")
    return file, CollectedPytestItem(f"{file.name}::test_square[{param}]", str(file), [])


def test_parent_freezes_whole_file_order_and_exact_current_parameter_tail(tmp_path: Path) -> None:
    display_root = tmp_path / "testcases"
    display_root.mkdir()
    a, first = _case(display_root, "one")
    b, second = _case(display_root, "two")
    portable = {row.nodeid: "testcases/" + row.nodeid for row in (first, second)}
    declared = freeze_independent_file_scope(
        display_root, (a, b), (second, first), portable=portable, portable_root=tmp_path
    )
    assert [row.source for row in declared] == [a, b]
    assert declared[0].display_ids == (first.nodeid,)
    assert declared[0].portable_ids == (portable[first.nodeid],)
    assert declared[0].portable_ids[0].endswith("[literal+0]")


@pytest.mark.parametrize(
    "problem", ["duplicate", "not-admitted", "mismatched", "missing", "same-tail-other-file"]
)
def test_worker_scope_never_falls_back_to_empty_or_changed_roster(
    tmp_path: Path, problem: str
) -> None:
    a, first = _case(tmp_path, "one")
    b, second = _case(tmp_path, "two")
    rows = (first, second)
    portable = {row.nodeid: row.nodeid for row in rows}
    if problem == "duplicate":
        rows += (first,)
    elif problem == "not-admitted":
        portable.pop(second.nodeid)
    elif problem == "mismatched":
        portable[second.nodeid] = portable[second.nodeid].replace("literal+0", "literal+1")
    elif problem == "same-tail-other-file":
        portable[second.nodeid] = second.nodeid.replace("test_two.py", "other.py")
    else:
        rows = (second,)
        portable.pop(first.nodeid)
    with pytest.raises(ValueError, match="scope|admitted|roster"):
        freeze_independent_file_scope(tmp_path, (a, b), rows, portable=portable)


def test_prepared_worker_args_bind_private_credentials_without_an_override(tmp_path: Path) -> None:
    from pkcs11_check.core.independent_ordinary import bind_independent_file_workers
    from pkcs11_check.core.preflight import CapabilityManifest
    from pkcs11_check.core.target_runtime import (
        bind_request_module,
        private_target_request,
        seal_target,
    )
    from pkcs11_check.core.target_selection import (
        SlotObservation,
        TargetSelector,
        TokenInventory,
        resolve_target,
    )
    from pkcs11_check.core.worker_config import bind_worker_environments, parse_worker_config
    from pkcs11_check.core.worker_preparation import PreparedWorker

    path = tmp_path / "inert-library"
    path.write_bytes(b"not a provider")
    manifest_path = tmp_path / "target.json"
    manifest_path.write_bytes(b"not used by this test")
    config = bind_worker_environments(
        parse_worker_config('[[worker]]\nid="lab"\nslot=1\npin_env="PIN_LAB"'),
        baseline={"P11TEST_PIN": "ambient"},
        source_env={"PIN_LAB": "fake-secret"},
    )[0]
    selector = TargetSelector(slot=1)
    request = bind_request_module(private_target_request(selector), path, "auto")
    actual = resolve_target(
        selector,
        TokenInventory(
            (
                None,
                SlotObservation(0, token="Bound"),
            )
        ),
    )
    proof = seal_target(request, actual)
    manifest = CapabilityManifest(
        "ok", str(path), "auto", "2.40", 1, 2, [], selected_slot_id=0, target_proof=proof
    )
    prepared = PreparedWorker("lab", (request, proof), manifest_path, manifest, config)
    (pair,) = bind_independent_file_workers(
        (prepared,), path, "auto", ("-m", "arithmetic"), generation="test-run"
    )
    assert pair.environment["P11TEST_PIN"] == "fake-secret"
    assert pair.pytest_args[pair.pytest_args.index("--p11-slot") + 1] == "1"
    assert pair.binding[1].raw_id == 0 and "fake-secret" not in repr(pair)
    with pytest.raises(ValueError, match="overrides"):
        bind_independent_file_workers(
            (prepared,), path, "auto", ("--p11-slot=0",), generation="test-run"
        )
    path.write_bytes(b"a different file")
    with pytest.raises(ValueError, match="module or interface changed"):
        bind_independent_file_workers((prepared,), path, "auto", (), generation="test-run")
