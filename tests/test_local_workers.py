"""Provider-free placement controls for optional isolated local workers."""

from __future__ import annotations

import pytest

from pkcs11_check.core.local_workers import Demand, Limits, place, spare_sessions


def _widths(*sessions: int | None, limits: Limits) -> list[int]:
    return [
        p.width
        for p in place([None if count is None else Demand(count) for count in sessions], limits)
    ]


def test_empty_and_serial_placement_keep_roster() -> None:
    assert place([], Limits(requested=3, cpu=3, memory=3, sessions=3)) == ()
    plan = place([Demand(1), None, Demand(1)], Limits(requested=1, cpu=3, memory=3, sessions=3))
    assert [(p.index, p.lane, p.width) for p in plan] == [(0, 0, 1), (1, 0, 1), (2, 0, 1)]
    assert plan[0].reason == "requested serial"


def test_unit_count_is_distinct_from_session_demand() -> None:
    assert _widths(1, 2, limits=Limits(requested=2, cpu=2, memory=2, sessions=3)) == [2, 2]
    assert _widths(1, 2, limits=Limits(requested=2, cpu=2, memory=2, sessions=2)) == [1, 1]
    assert _widths(3, limits=Limits(requested=3, cpu=3, memory=3, sessions=1)) == [1]
    assert _widths(2, 1, 2, limits=Limits(requested=3, cpu=3, memory=3, sessions=3)) == [1, 1, 1]


def test_zero_demand_does_not_need_known_spare_and_unknown_is_an_exclusive_barrier() -> None:
    limits = Limits(requested=2, cpu=3, memory=3, sessions=None)
    plan = place([Demand(0), Demand(0), None, Demand(0), Demand(1)], limits)
    assert [(p.index, p.interval, p.lane, p.width) for p in plan] == [
        (0, 0, 0, 2),
        (1, 0, 1, 2),
        (2, 1, 0, 1),
        (3, 2, 0, 1),
        (4, 2, 0, 1),
    ]
    assert plan[2].reason == "exclusive unit"
    assert plan[3].reason == "session headroom unknown"


def test_known_host_limits_apply_before_fixed_round_robin() -> None:
    demands = [Demand(0)] * 5
    plan = place(demands, Limits(requested=4, cpu=3, memory=2, sessions=None))
    assert [p.index for p in plan] == list(range(5))
    assert [p.lane for p in plan] == [0, 1, 0, 1, 0]
    assert [p.width for p in plan] == [2] * 5
    assert {p.reason for p in plan} == {"memory bound"}
    assert _widths(0, 0, limits=Limits(requested=3, cpu=3, memory=None)) == [1, 1]
    assert _widths(0, 0, limits=Limits(requested=3, cpu=None, memory=3)) == [1, 1]


def test_separate_read_write_capacity_can_be_stricter() -> None:
    demands = [Demand(1, 1), Demand(1, 1)]
    for rw, width in ((0, 1), (None, 1), (1, 1), (2, 2)):
        plan = place(demands, Limits(requested=2, cpu=2, memory=2, sessions=3, rw_sessions=rw))
        assert [p.width for p in plan] == [width, width]


def test_confirmed_zero_unavailable_and_unlimited_do_not_get_conflated() -> None:
    assert spare_sessions(maximum=6, used=2, reserved=1, attested=7) == 3
    assert spare_sessions(maximum=3, used=2, reserved=1, attested=7) == 0
    assert spare_sessions(maximum=6, used=None, reserved=1, attested=None) is None
    assert spare_sessions(maximum=6, used=None, reserved=1, attested=8) == 5
    assert spare_sessions(maximum=0, used=None, reserved=0, attested=8) == 0
    assert spare_sessions(maximum=None, used=0, reserved=1, attested=2) == 2
    assert spare_sessions(maximum=None, used=0, reserved=1, attested=None) is None
    assert spare_sessions(maximum=6, used=9, reserved=0, attested=7) == 0


@pytest.mark.parametrize("requested", [0, -1, True])
def test_bad_positive_integer_is_not_an_authority(requested: int) -> None:
    with pytest.raises(ValueError):
        Limits(requested=requested)


@pytest.mark.parametrize("command", ["test", "profile"])
def test_worker_help_names_the_isolated_unit_limit(command: str) -> None:
    from typer.main import get_command

    from pkcs11_check.cli.app import app

    root = get_command(app)
    option = next(
        parameter for parameter in root.commands[command].params if "--workers" in parameter.opts
    )
    assert option.default == 1
    assert option.help and "isolated test units" in option.help


@pytest.mark.parametrize("command", ["test", "profile"])
@pytest.mark.parametrize("bad", ["0", "-1", "two"])
def test_bad_width_refuses_before_module_is_required(command: str, bad: str) -> None:
    from typer.testing import CliRunner

    from pkcs11_check.cli.app import app

    result = CliRunner().invoke(app, [command, "--workers", bad], color=False)
    assert result.exit_code == 2
    assert "Invalid value" in result.output and "--workers" in result.output


def test_only_exact_audited_digest_cases_can_use_public_worker_lane(tmp_path) -> None:
    from pathlib import Path

    import pkcs11_check
    from pkcs11_check.core.local_workers import audited_public_cases

    probes = Path(pkcs11_check.__file__).resolve().parent / "testcases" / "characterization"
    public = audited_public_cases(probes / "probe_public_digest.py")
    families = audited_public_cases(probes / "probe_digest_families.py")
    sha2 = audited_public_cases(probes / "probe_sha2.py")
    assert len(public) == 2 and len(families) == len(sha2) == 18
    assert "test_sha256_abc_single" in public
    assert "test_sha2_common_abc[single-sha384]" in sha2
    assert "test_sha2_block_boundaries[above-sha512]" in sha2
    assert "test_sha2_common_abc[single-sha999]" not in sha2
    assert not audited_public_cases(probes / "probe_public_session.py")
    assert not audited_public_cases(tmp_path / "probe_sha2.py")


def test_audited_fixture_single_open_preserves_original_failure(monkeypatch) -> None:
    from types import SimpleNamespace

    from pkcs11_check import fixtures

    failure = OSError("ordinary fixture failure, no provider loaded")
    actions = []

    def refuse(module, config, *, public_only):
        actions.append(("open", module, config, public_only))
        raise failure

    def reconnect(*args, **kwargs):
        pytest.fail("the audited parallel lane may not use the stock reconnect loop")

    monkeypatch.setattr(fixtures, "_open_raw_session", refuse)
    monkeypatch.setattr(fixtures, "_open_or_reinit", reconnect)
    module, config = SimpleNamespace(), SimpleNamespace()
    life = fixtures._raw_session_lifetime(module, config, public_only=True, single_attempt=True)
    with pytest.raises(OSError) as exc:
        next(life)
    assert exc.value is failure
    assert actions == [("open", module, config, True)]


def test_operator_bounds_are_parent_only_and_stricter_known_facts_win(monkeypatch) -> None:
    import os

    from pkcs11_check.core.local_workers import (
        CPU_SLOTS_ENV,
        LOCAL_WORKER_ENV,
        MEMORY_SLOTS_ENV,
        PUBLIC_WORKER_UNIT_ENV,
        SESSION_HEADROOM_ENV,
        local_limits,
        parent_worker_environment,
        worker_bounds,
    )

    for key, value in {
        CPU_SLOTS_ENV: "8",
        MEMORY_SLOTS_ENV: "3",
        SESSION_HEADROOM_ENV: "7",
        PUBLIC_WORKER_UNIT_ENV: "ambient marker must not propagate",
    }.items():
        monkeypatch.setenv(key, value)

    @parent_worker_environment
    def inner():
        assert not LOCAL_WORKER_ENV & os.environ.keys()
        return local_limits(5, worker_bounds(), observed_cpu=2, observed_sessions=0)

    @parent_worker_environment
    def outer():
        assert not LOCAL_WORKER_ENV & os.environ.keys()
        return inner()

    assert outer() == Limits(requested=5, cpu=2, memory=3, sessions=0)
    assert os.environ[CPU_SLOTS_ENV] == "8"
    assert os.environ[PUBLIC_WORKER_UNIT_ENV] == "ambient marker must not propagate"
    assert local_limits(
        3, {MEMORY_SLOTS_ENV: "bad"}, observed_cpu=3, observed_sessions=1
    ) == Limits(requested=3)


def test_unknown_local_pytest_configuration_keeps_audited_source_serial(tmp_path) -> None:
    from pathlib import Path

    import pkcs11_check
    from pkcs11_check.core.local_workers import has_unreviewed_pytest_configuration

    source = (
        Path(pkcs11_check.__file__).resolve().parent
        / "testcases/characterization/probe_public_digest.py"
    )
    assert not has_unreviewed_pytest_configuration(source, tmp_path)
    (tmp_path / "conftest.py").write_text("# Ordinary custom fixture scope\n", encoding="utf-8")
    assert has_unreviewed_pytest_configuration(source, tmp_path)
