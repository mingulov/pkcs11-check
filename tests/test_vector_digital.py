"""Interleave independent cases without inferring cost or applicability."""

from __future__ import annotations

import itertools
from pathlib import Path

import pytest

from pkcs11_check.core import shard_plan as sp
from pkcs11_check.core.vector_partition import ALGORITHM, partition_cases
from tests.test_shard_plan import _reseal_plan_and_transport
from tests.test_vector_costs import attempt, project
from tests.test_vector_shard_cli import _planner_env as _planner_env
from tests.test_vector_shard_cli import arithmetic as arithmetic
from tests.test_vector_shard_cli import make_plan, run_panel
from tests.test_vector_shard_plan import CHAIN, FILE, cases, vector_plan

DIGITAL = "digit-sum-v1"


def digit_sum(number: int, base: int) -> int:
    total = 0
    while number:
        number, digit = divmod(number, base)
        total += digit
    return total % base


@pytest.mark.parametrize("k", [1, 2, 3, 4, 6, 8, 12, 16, 31])
def test_constant_residue_and_every_power_of_k(k: int) -> None:
    n = 64 * k + 5
    roster = sorted(cases(FILE, n))
    groups = {FILE: tuple(reversed(roster))}
    slots = partition_cases(groups, (FILE,), k, algorithm=DIGITAL)
    owner = {node: i for i, slot in enumerate(slots) for node in slot}
    assert sorted(owner) == roster
    assert sum(map(len, slots)) == n
    assert [len(s) for s in slots] == [n // k + (i < n % k) for i in range(k)]
    if k == 1:
        return
    actual = [owner[node] for node in roster]
    assert [(j - actual[0]) % k for j in actual] == [digit_sum(i, k) for i in range(n)]
    stride = 1
    while stride < n:
        for residue in range(stride):
            column = actual[residue::stride]
            for block in range(0, len(column), k):
                part = column[block : block + k]
                assert len(set(part)) == len(part)
        stride *= k


def test_all_legal_capacities_keep_nonempty_slots_and_group_affinity() -> None:
    second = "a.py"
    for sizes in itertools.product((1, 2, 5, 12), repeat=3):
        groups = {f: cases(f, n) for f, n in zip((FILE, second, CHAIN), sizes, strict=True)}
        for workers in range(1, 2 + sizes[0] + sizes[1]):
            stripe = partition_cases(groups, (second, FILE), workers, algorithm=ALGORITHM)
            digital = partition_cases(groups, (second, FILE), workers, algorithm=DIGITAL)
            assert all(digital)
            assert list(map(len, stripe)) == list(map(len, digital))
            assert sorted(itertools.chain(*digital)) == sorted(itertools.chain(*groups.values()))
            assert sum(bool(set(row).intersection(groups[CHAIN])) for row in digital) == 1


@pytest.mark.parametrize("n,k", [(1, 1), (24, 3), (127, 6)])
def test_policy_is_explicit_and_plan_bound(tmp_path: Path, n: int, k: int) -> None:
    source = vector_plan(tmp_path / "a", k, n)
    alternative = vector_plan(tmp_path / "b", k, n, vector_algorithm=DIGITAL)
    assert source.vector_algorithm == ALGORITHM
    assert alternative.vector_algorithm == DIGITAL
    assert alternative == sp.load_shard_plan(tmp_path / "b")
    assert source.admitted == alternative.admitted
    assert source.plan_id != alternative.plan_id and source.transport_id != alternative.transport_id
    if n == 1:
        assert source.shards == alternative.shards
    else:
        _reseal_plan_and_transport(
            tmp_path / "b", lambda x: x["assignment"]["partition"].update(algorithm=ALGORITHM)
        )
        with pytest.raises(sp.ShardPlanError, match="deterministic vector"):
            sp.load_shard_plan(tmp_path / "b")


@pytest.mark.parametrize("value", ["", "unknown", "digital", True, 2, ["digit-sum-v1"]])
def test_bad_partition_writes_nothing(tmp_path: Path, value: object) -> None:
    with pytest.raises(sp.ShardPlanError):
        vector_plan(tmp_path / "plan", 2, 4, vector_algorithm=value)
    assert not (tmp_path / "plan").exists()


def test_no_layout_without_vectors(tmp_path: Path) -> None:
    with pytest.raises(sp.ShardPlanError):
        vector_plan(tmp_path / "plan", 1, 4, vector_files=(), vector_algorithm=DIGITAL)
    assert not (tmp_path / "plan").exists()


@pytest.mark.parametrize(
    "args",
    [
        ("--vector-layout", "typo"),
        ("--whole-files", "--vector-layout", "digital"),
        ("--whole-files", "--vector-layout", "stripe"),
    ],
)
def test_layout_misuse(arithmetic: dict[str, Path], args: tuple[str, ...]) -> None:
    result = make_plan(arithmetic, *args, k=1)
    assert result.exit_code == 2 and not (arithmetic["root"] / "plan").exists()


def test_native_worker_reads_exact_digital_assignment(
    arithmetic: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = run_panel(arithmetic, monkeypatch, k=3, plan_options=("--vector-layout", "digital"))
    assert [r["shard_id"] for r in sorted(rows, key=lambda x: x["id"])] == [1, 2, 0, 2, 0, 1, 0]


def test_projection_allows_placement_change_without_weaker_plan_checks(tmp_path: Path) -> None:
    source = vector_plan(tmp_path / "plan", 1, 6)
    target = vector_plan(tmp_path / "next", 3, 6, vector_algorithm=DIGITAL)
    assert target.shards[0].nodeids == (source.admitted[0], source.admitted[5])
    obj = project(tmp_path, attempt(tmp_path, source, 0, unsupported=(2,)))
    assert obj["status"] == "projected"
    assert [s["projected_vector_call_us"] for s in obj["shards"]] == [700, 600, 800]


@pytest.mark.parametrize("layout", ["stripe", "digital"])
def test_acvp_witness_iteration_never_selects_the_layout(
    arithmetic: dict[str, Path], layout: str
) -> None:
    from tests.test_shard_planner import _add_acvp_stub

    _add_acvp_stub(
        arithmetic["tree"],
        "def _load_vectors(name):\n    return []\n\n"
        "def test_loader():\n    assert _load_vectors('ACVP-AES-CCM-1.0')==[]\n",
    )
    root = arithmetic["corpus"] / "acvp/gen-val/json-files/ACVP-AES-CCM-1.0"
    root.mkdir(parents=True)
    (root / "prompt.json").write_bytes(b'{"testGroups":[{"tests":[{"tcId":1}]}]}')
    (root / "expectedResults.json").write_bytes(b'[{"tcId":1}]')
    result = make_plan(arithmetic, "--vector-layout", layout)
    assert result.exit_code == 0, result.output
    verified = sp.load_shard_plan(arithmetic["root"] / "plan")
    assert verified.vector_algorithm == (DIGITAL if layout == "digital" else ALGORITHM)
    assert len(verified.admitted) == 8 and verified.vector_files == ("test_sum.py",)
