"""Positive RNG measurements must skip clean absence, never pass on host bytes."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.recipes import generate_random
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKF_RNG,
    CKF_SEED_RANDOM_REQUIRED,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_RANDOM_NO_RNG,
    CKR_SEED_RANDOM_REQUIRED,
)
from pkcs11_check.testcases import test_token_flags as token_flags
from pkcs11_check.testcases.conftest import skip_unless_generate_random_supported
from pkcs11_check.testcases.test_buffers import TestRandomBufferSizes
from pkcs11_check.testcases.test_slot import TestSessionManagement
from pkcs11_check.testcases.test_stateful import test_stateful_session_random as _stateful_random
from tests._hermetic_env import hermetic_subprocess_env
from tests.test_input_random_bytes import _ScriptedRaw

GENERATORS = (
    "test_benchmark.py::test_bench_rng",
    "test_buffers.py::TestRandomBufferSizes::test_1_byte",
    "test_buffers.py::TestRandomBufferSizes::test_16_bytes",
    "test_buffers.py::TestRandomBufferSizes::test_256_bytes",
    "test_buffers.py::TestRandomBufferSizes::test_4096_bytes",
    "test_errors.py::TestSessionEdgeCases::test_large_random_generation",
    "test_errors.py::TestSessionEdgeCases::test_small_random_generation",
    "test_large_objects.py::TestLargeRandomGeneration::test_generate_100kb_random",
    "test_large_objects.py::TestLargeRandomGeneration::test_generate_1kb_random_is_unique",
    "test_stress.py::TestRapidOperations::test_rapid_random_1000",
)
QUALITY = "test_rng.py::TestRNGBasic::test_nonzero_small"
FLAGS = "test_token_flags.py::TestTokenFlags::test_rng_flag_matches_capability"

STUBS = """
from types import SimpleNamespace

import pytest

from pkcs11_check.raw.types_std import CKR_RANDOM_NO_RNG
from tests.test_input_random_bytes import _ScriptedRaw


@pytest.fixture
def p11_raw_session():
    raw = _ScriptedRaw(flags=0, rng_rv=int(CKR_RANDOM_NO_RNG))
    return SimpleNamespace(raw=raw, sh=1, slot_id=7)


@pytest.fixture
def p11_session(p11_raw_session):
    return p11_raw_session


@pytest.fixture
def benchmark():
    return lambda fn: fn()
"""


@pytest.fixture(scope="module")
def clean_absence(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    """Collect the real test nodes including their autouse fixtures, no provider plugin."""
    base = tmp_path_factory.mktemp("rng-clean-absence")
    (base / "_offline_rng.py").write_text(STUBS, encoding="utf-8")
    log = base / "report.jsonl"
    root = Path(__file__).resolve().parents[1]
    nodes = (*GENERATORS, QUALITY, FLAGS)
    prefix = "src/pkcs11_check/testcases/"
    env = hermetic_subprocess_env(
        base,
        {
            "PYTHONPATH": os.pathsep.join(map(str, (base, root, root / "src"))),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        },
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-p",
            "pytest_timeout",
            "-p",
            "pytest_reportlog.plugin",
            "-p",
            "_offline_rng",
            "--report-log",
            str(log),
            *[prefix + n for n in nodes],
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    assert proc.returncode in (0, 1), proc.stdout + proc.stderr
    reports = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    results: dict[str, str] = {}
    for row in reports:
        if row.get("$report_type") != "TestReport":
            continue
        name = row["nodeid"].removeprefix(prefix)
        if row["when"] != "call" and row["outcome"] == "passed":
            continue
        assert name not in results, (name, row)
        outcome = row["outcome"]
        if "wasxfail" in row:
            outcome = "xfail-or-xpass"
        if outcome == "failed" and "CKR_RANDOM_NO_RNG" not in str(row.get("longrepr", "")):
            outcome = "other-failure"
        if outcome == "skipped":
            reason = row.get("longrepr", "")
            reason = str(reason[-1] if isinstance(reason, list) and reason else reason).lower()
            if "rng" not in reason and "generaterandom" not in reason:
                outcome = "unrelated-skip"
        results[name] = outcome
    assert set(results) == set(nodes), proc.stdout + proc.stderr
    return results


@pytest.mark.parametrize("node", GENERATORS)
def test_direct_rng_measurements_skip_clean_absence(
    node: str, clean_absence: dict[str, str]
) -> None:
    assert clean_absence[node] == "skipped"


def test_rng_quality_skips_clean_absence(clean_absence: dict[str, str]) -> None:
    assert clean_absence[QUALITY] == "skipped"


def test_metadata_agrees_even_when_rng_absent(clean_absence: dict[str, str]) -> None:
    assert clean_absence[FLAGS] == "passed"


def test_raw_generation_remains_strict() -> None:
    raw = _ScriptedRaw(flags=0, rng_rv=int(CKR_RANDOM_NO_RNG))
    with pytest.raises(CkrAssertionError, match="CKR_RANDOM_NO_RNG"):
        generate_random(raw, 1, 16)


@pytest.mark.parametrize(
    ("flags", "refusal"),
    [
        (CKF_RNG, CKR_RANDOM_NO_RNG),
        (CKF_RNG, CKR_FUNCTION_NOT_SUPPORTED),
        (CKF_RNG | CKF_SEED_RANDOM_REQUIRED, CKR_SEED_RANDOM_REQUIRED),
    ],
)
def test_advertised_refusal_not_erased_as_absent(flags: int, refusal: int) -> None:
    raw = _ScriptedRaw(flags=int(flags), rng_rv=int(refusal))
    with pytest.raises(pytest.xfail.Exception):
        skip_unless_generate_random_supported(SimpleNamespace(raw=raw, sh=1, slot_id=7))
    (record,) = get_records()
    assert record.reason == "not_operational"
    assert record.operation == "C_GenerateRandom"


def test_clean_availability_permits_measurement() -> None:
    raw = _ScriptedRaw(flags=int(CKF_RNG), rng_rv=int(CKR_OK))
    skip_unless_generate_random_supported(SimpleNamespace(raw=raw, sh=1, slot_id=7))
    assert get_records() == []


def test_missing_flag_but_success_still_a_finding() -> None:
    raw = _ScriptedRaw(flags=0, rng_rv=int(CKR_OK))
    with pytest.raises(pytest.fail.Exception):
        skip_unless_generate_random_supported(SimpleNamespace(raw=raw, sh=1, slot_id=7))
    (record,) = get_records()
    assert record.reason == "self_contradiction"


@pytest.mark.parametrize("refusal", [CKR_RANDOM_NO_RNG, CKR_FUNCTION_NOT_SUPPORTED])
def test_unwritten_rng_flag_cannot_justify_an_absence_skip(refusal: int) -> None:
    raw = _ScriptedRaw(flags=None, rng_rv=int(refusal))
    try:
        with pytest.raises(pytest.xfail.Exception, match="CKF_RNG could not be established"):
            skip_unless_generate_random_supported(SimpleNamespace(raw=raw, sh=1, slot_id=7))
    except (pytest.skip.Exception, pytest.fail.Exception, CkrAssertionError) as exc:
        pytest.fail(f"Unproved RNG availability got a conclusive verdict: {exc}")
    assert raw.token_info_calls == 2
    assert raw.generate_calls == 1
    (record,) = get_records()
    assert record.reason == "honest_deviation" and record.label == "CKF_RNG"
    assert record.actual_ckr == ckr_name(refusal)


def test_unwritten_rng_flag_cannot_invalidate_real_output() -> None:
    raw = _ScriptedRaw(flags=None, rng_rv=int(CKR_OK), fill=b"\xab")
    data = skip_unless_generate_random_supported(SimpleNamespace(raw=raw, sh=1, slot_id=7), 8)
    assert data == b"\xab" * 8
    assert raw.token_info_calls == 2
    assert raw.generate_calls == 1
    assert get_records() == []


def test_stateful_optional_draw_does_not_skip_on_unproved_absence() -> None:
    raw = _ScriptedRaw(flags=None, rng_rv=int(CKR_RANDOM_NO_RNG))
    try:
        with pytest.raises(pytest.xfail.Exception, match="CKF_RNG could not be established"):
            _stateful_random(SimpleNamespace(raw=raw, sh=1, slot_id=7))
    except (pytest.skip.Exception, pytest.fail.Exception, CkrAssertionError) as exc:
        pytest.fail(f"Unproved RNG availability got a conclusive verdict: {exc}")
    (record,) = get_records()
    assert record.reason == "honest_deviation" and record.label == "CKF_RNG"
    assert record.actual_ckr == "CKR_RANDOM_NO_RNG"


@pytest.mark.parametrize("rv", [CKR_OK, CKR_RANDOM_NO_RNG])
def test_metadata_consistency_requires_a_proven_advertisement(rv: int) -> None:
    raw = _ScriptedRaw(flags=None, rng_rv=int(rv))
    case = token_flags.TestTokenFlags()
    try:
        with pytest.raises(pytest.xfail.Exception, match="CKF_RNG could not be established"):
            case.test_rng_flag_matches_capability(SimpleNamespace(raw=raw, sh=1, slot_id=7))
    except pytest.fail.Exception as exc:
        pytest.fail(f"Unproved RNG availability caused a contradiction verdict: {exc}")
    (record,) = get_records()
    assert record.reason == "honest_deviation" and record.label == "CKF_RNG"
    assert record.actual_ckr == ckr_name(rv)


def test_device_error_is_not_clean_absence() -> None:
    raw = _ScriptedRaw(flags=0, rng_rv=int(CKR_DEVICE_ERROR))
    with pytest.raises(CkrAssertionError, match="CKR_DEVICE_ERROR"):
        skip_unless_generate_random_supported(SimpleNamespace(raw=raw, sh=1, slot_id=7))


class _ClaimedSizeRaw:
    """Advertised RNG that works only at one requested length."""

    def __init__(self, ok_length: int) -> None:
        self.ok_length = ok_length
        self.lengths: list[int] = []

    def C_GetTokenInfo(self, _slot_id: int, info: object) -> int:  # noqa: N802
        info._obj.flags = int(CKF_RNG)  # type: ignore[attr-defined]
        return int(CKR_OK)

    def C_GenerateRandom(self, _sh: int, buf: object, length: int) -> int:  # noqa: N802
        self.lengths.append(length)
        if length != self.ok_length:
            return int(CKR_DEVICE_ERROR)
        for i in range(length):
            buf[i] = (i * 7 + 1) % 256  # type: ignore[index]
        return int(CKR_OK)


def _buffer_size_session(raw: object) -> SimpleNamespace:
    return SimpleNamespace(raw=raw, sh=1, slot_id=7)


def test_1_byte_node_passes_when_only_1_byte_works() -> None:
    raw = _ClaimedSizeRaw(ok_length=1)
    try:
        TestRandomBufferSizes().test_1_byte(_buffer_size_session(raw))
    except pytest.xfail.Exception as exc:
        raise AssertionError("1-byte node must not xfail when 1-byte generation works") from exc
    assert raw.lengths == [1, 1], "applicability probe and measurement use the claimed size"


def test_16_byte_node_xfails_when_16_bytes_refused() -> None:
    raw = _ClaimedSizeRaw(ok_length=1)
    with pytest.raises(pytest.xfail.Exception):
        TestRandomBufferSizes().test_16_bytes(_buffer_size_session(raw))
    (record,) = get_records()
    assert record.reason == "not_operational"
    assert raw.lengths == [16], "refusal must describe the claimed size, not a probe size"


def test_1_byte_node_skips_clean_absence() -> None:
    raw = _ScriptedRaw(flags=0, rng_rv=int(CKR_RANDOM_NO_RNG))
    with pytest.raises(pytest.skip.Exception):
        TestRandomBufferSizes().test_1_byte(_buffer_size_session(raw))


class _SequenceRngRaw:
    """Advertised RNG returning a scripted fill per C_GenerateRandom call."""

    def __init__(self, fills: list[bytes]) -> None:
        self.fills = list(fills)
        self.lengths: list[int] = []

    def C_GetTokenInfo(self, _slot_id: int, info: object) -> int:  # noqa: N802
        info._obj.flags = int(CKF_RNG)  # type: ignore[attr-defined]
        return int(CKR_OK)

    def C_GenerateRandom(self, _sh: int, buf: object, length: int) -> int:  # noqa: N802
        self.lengths.append(length)
        fill = self.fills.pop(0)
        assert len(fill) == length
        for i in range(length):
            buf[i] = fill[i]  # type: ignore[index]
        return int(CKR_OK)


def test_slot_nonzero_measures_first_draw_zeros() -> None:
    # The capability probe at the claimed 32-byte size is the first draw; a
    # token returning zeros there must fail the nonzero check even when a
    # later draw is nonzero. Discarding the probe made this pass.
    raw = _SequenceRngRaw([bytes(32), b"\x01" * 32])
    with pytest.raises(AssertionError):
        TestSessionManagement().test_generate_random(_buffer_size_session(raw))


def test_slot_uniqueness_measures_first_two_draws() -> None:
    # Identical first and second draws must fail uniqueness even when a third
    # draw differs. Discarding the probe compared draws two and three.
    raw = _SequenceRngRaw([b"\xaa" * 32, b"\xaa" * 32, b"\xbb" * 32])
    with pytest.raises(AssertionError):
        TestSessionManagement().test_generate_random_different_each_time(_buffer_size_session(raw))


def test_slot_rng_nodes_pass_on_sound_sequence() -> None:
    raw = _SequenceRngRaw([b"\x01" * 32, b"\x02" * 32, b"\x03" * 32])
    session = _buffer_size_session(raw)
    TestSessionManagement().test_generate_random(session)
    TestSessionManagement().test_generate_random_different_each_time(session)
    assert raw.lengths == [32, 32, 32]  # probe-as-sample, then one draw per node
