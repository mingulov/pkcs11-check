"""One wait for a device that is gone, not one for each test; and the run says it once."""

from __future__ import annotations

import io
import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from pkcs11_check import fixtures
from pkcs11_check.cli import test_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core import device_gone, file_runner
from pkcs11_check.core.provider_workers import RunWorker
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_DEVICE_ERROR, CKR_PIN_INCORRECT
from tests._plain_cli_runner import PlainCliRunner
from tests.test_resume_same_run import ready


class _Token:
    """A token whose sessions open, or fail with ``rv``."""

    def __init__(self) -> None:
        self.rv: int | None = int(CKR_DEVICE_ERROR)
        self.opens = 0
        self.reinit_count = 0
        self.waits: list[float] = []

    def reinitialize(self, **_options: object) -> None:
        self.reinit_count += 1

    def open(self, *_args: Any, **_options: Any) -> tuple[str, int, int, bool]:
        self.opens += 1
        if self.rv is not None:
            raise CkrAssertionError("no session", self.rv)
        return ("raw", 7, 0, True)

    def use(self) -> tuple[bool, int, int]:
        """One test: whether it got a session, how often it tried and how often it waited."""
        self.opens, self.waits[:] = 0, []
        try:
            fixtures._open_or_reinit(self, None)  # type: ignore[arg-type]
        except CkrAssertionError as exc:
            assert exc.rv == self.rv
            return False, self.opens, len(self.waits)
        return True, self.opens, len(self.waits)


@pytest.fixture
def token(monkeypatch: pytest.MonkeyPatch) -> _Token:
    token = _Token()
    monkeypatch.setattr(fixtures, "_open_raw_session", token.open)
    monkeypatch.setattr(fixtures, "_RECONNECT_MAX_ATTEMPTS", 4)
    monkeypatch.setattr(fixtures.time, "sleep", token.waits.append)
    return token


@pytest.fixture
def file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """The file of a run; each ``begin`` stands for a new test process."""
    monkeypatch.setattr(device_gone, "_device", device_gone._Device())
    path = tmp_path / "gone"
    _new_process(path, monkeypatch)
    yield path


def _new_process(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(device_gone.DEVICE_GONE_ENV, str(path))
    device_gone.begin()


WHOLE_WAIT = (False, 5, 3)
ONE_TRY = (False, 2, 0)


def test_after_one_wait_in_vain_each_test_tries_once(token: _Token, file: Path) -> None:
    assert [token.use() for _ in range(3)] == [WHOLE_WAIT, ONE_TRY, ONE_TRY]


def test_a_new_process_knows_it(token: _Token, file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert token.use() == WHOLE_WAIT
    _new_process(file, monkeypatch)
    assert token.use() == ONE_TRY


def test_a_device_that_came_back_gets_the_whole_wait_again(
    token: _Token, file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gone, token.rv = token.rv, None
    assert token.use() == (True, 1, 0)
    assert not file.exists(), "nothing is written while the device answers"
    token.rv = gone
    assert token.use() == WHOLE_WAIT
    token.rv = None
    assert token.use() == (True, 1, 0)
    _new_process(file, monkeypatch)
    token.rv = gone
    assert token.use() == WHOLE_WAIT


@pytest.mark.parametrize(("limit", "wait"), [(180.0, 20.0), (10.0, 5.0), (-1.0, 0.0), (None, 20.0)])
def test_the_wait_is_a_part_of_the_time_limit(file: Path, limit: float | None, wait: float) -> None:
    device_gone.note_time_limit(limit)
    assert device_gone.longest_wait(20.0) == pytest.approx(wait, abs=0.5)


def test_one_try_still_reconnects(token: _Token, file: Path) -> None:
    token.use()
    token.rv = None
    good = token.open

    def fails_first(*args: Any, **options: Any) -> Any:
        token.rv = None if token.opens else int(CKR_DEVICE_ERROR)
        return good(*args, **options)

    with pytest.MonkeyPatch.context() as patch, pytest.warns(UserWarning, match="reconnected"):
        patch.setattr(fixtures, "_open_raw_session", fails_first)
        assert token.use() == (True, 2, 0)
    assert not device_gone.is_gone()


def test_another_error_is_no_loss_of_the_device(token: _Token, file: Path) -> None:
    token.rv = int(CKR_PIN_INCORRECT)
    assert token.use() == (False, 1, 0)
    assert not file.exists()


def test_a_run_in_one_process_needs_no_file(token: _Token, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(device_gone, "_device", device_gone._Device())
    monkeypatch.setenv(device_gone.DEVICE_GONE_ENV, device_gone.ONE_PROCESS)
    device_gone.begin()
    assert [token.use(), token.use()] == [WHOLE_WAIT, ONE_TRY]
    assert len(device_gone.describe([("", device_gone.end())])) == 1
    # What this process does after the run waits again, each time.
    assert [token.use(), token.use()] == [WHOLE_WAIT, WHOLE_WAIT]


@pytest.mark.parametrize("how", ["ends", "raises"])
def test_the_command_forgets_the_device_after_a_run_in_one_process(
    token: _Token, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    def main(*args: Any, **options: Any) -> int:
        device_gone.begin()
        token.use()
        assert device_gone.is_gone()
        if how == "raises":
            raise RuntimeError("broken")
        return 1

    monkeypatch.setattr(device_gone, "_device", device_gone._Device())
    monkeypatch.setattr(test_cmd, "run_preflight_subprocess", ready)
    monkeypatch.setattr(pytest, "main", main)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "test_it.py").write_text("def test_it(): pass\n", encoding="utf-8")
    module = tmp_path / "module.so"
    module.touch()
    said = PlainCliRunner().invoke(
        app, ["test", "-m", str(module), "--isolation", "none", "test_it.py"]
    )
    assert said.exit_code != 0
    assert ("DEVICE GONE" in said.output) == (how == "ends"), said.output
    assert device_gone.DEVICE_GONE_ENV not in os.environ
    assert [token.use(), token.use()] == [WHOLE_WAIT, WHOLE_WAIT]


def test_without_a_run_each_test_waits(token: _Token, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(device_gone.DEVICE_GONE_ENV, raising=False)
    monkeypatch.setattr(device_gone, "_device", device_gone._Device())
    device_gone.begin()
    assert [token.use(), token.use()] == [WHOLE_WAIT, WHOLE_WAIT]


def _events(path: Path, *events: dict[str, Any]) -> Path:
    path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    return path


def test_the_text_names_the_time_the_first_test_and_the_number(tmp_path: Path) -> None:
    lost = [{"test": name, "time": 1e9 + n} for n, name in enumerate(["a", "b", "b"])]
    first = _events(tmp_path / "1", *lost)
    (text,) = device_gone.describe([("", device_gone.read_events(first))])
    assert device_gone._clock(lost[0]) in text and ", in a. 2 tests could not open" in text
    assert text.endswith("It did not answer again until the end of the run.")
    back = _events(tmp_path / "2", lost[0], {"back": True, "time": 1e9 + 60})
    (text,) = device_gone.describe(
        [
            (name, device_gone.read_events(path))
            for name, path in [("b", back), ("c", tmp_path / "3")]
        ]
    )
    assert text.startswith("worker b: ") and "1 test could not open" in text
    assert text.endswith(f"It answered again at {device_gone._clock({'time': 1e9 + 60})}.")


def test_a_line_that_was_cut_off_does_no_harm(tmp_path: Path) -> None:
    path = _events(tmp_path / "1", {"test": "a", "time": 1.0})
    path.write_text(path.read_text(encoding="utf-8") + '{"test": "b", "ti', encoding="utf-8")
    assert "1 test could not" in device_gone.describe([("", device_gone.read_events(path))])[0]


_SUITE = """
import os
from pathlib import Path
import pytest
from pkcs11_check import fixtures
from pkcs11_check.raw.rv import CkrAssertionError

class Module:
    reinit_count = 0
    def reinitialize(self, **_options): pass

def no_session(*_args, **_options):
    if os.environ.get("DEAD", "yes") == "yes":
        raise CkrAssertionError("no session", 0x30)
    return ("raw", 7, 0, True)

@pytest.fixture(scope="SCOPE")
def session():
    waits, session = [], None
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(fixtures, "_RECONNECT_MAX_ATTEMPTS", 3)
        patch.setattr(fixtures, "_open_raw_session", no_session)
        patch.setattr(fixtures.time, "sleep", waits.append)
        try:
            session = fixtures._open_or_reinit(Module(), None)
            return session
        finally:
            with Path(__file__).with_suffix(".waits").open("a") as file:
                file.write(f"{len(waits)}{'ok' if session else 'lost'} ")

@pytest.mark.parametrize("n", range(3))
def test_it(session, n): pass
"""


@pytest.mark.timeout(300)
@pytest.mark.parametrize("workers", [0, 2])
def test_a_whole_run_waits_once_for_each_token(tmp_path: Path, workers: int) -> None:
    units = [str(tmp_path / f"test_{name}.py") for name in "abcd"]
    for unit in units:
        # pytest opens a session for a whole file only for the first test.
        scope = "module" if unit.endswith(("c.py", "d.py")) else "function"
        Path(unit).write_text(_SUITE.replace("SCOPE", scope), encoding="utf-8")
    args = ["--tb=short", "-p", "no:cacheprovider"]
    shown = io.StringIO()
    code = file_runner.run_isolated_pytest_units(
        units,
        args,
        timeout=60,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=Console(file=shown, width=1000),
        workers=[
            RunWorker(id=f"w{n}", pytest_args=tuple(args), env={"DEAD": "no" if n else "yes"})
            for n in range(workers)
        ],
    )
    text = shown.getvalue()
    assert code == 1
    tries = [
        (file.stem[-1], wait)
        for file in tmp_path.glob("*.waits")
        for wait in file.read_text(encoding="utf-8").split()
    ]
    assert len(tries) == 8
    waits = [wait for _name, wait in tries]
    assert waits.count("2lost") == 1, "one test had the whole wait"
    assert waits.count("0lost") + waits.count("0ok") == 7
    assert ("0ok" in waits) is bool(workers)
    failed = sum(3 if name in "cd" else 1 for name, wait in tries if wait.endswith("lost"))
    assert text.count("DEVICE GONE") == 1
    assert f"{failed} tests could not open a session" in text
    assert ("worker w0: the device" in text) is bool(workers)
    assert "did not answer again" in text


@pytest.mark.timeout(300)
def test_a_short_time_limit_does_not_make_a_lost_device_look_like_a_hang(tmp_path: Path) -> None:
    """With the real wait, in the command: its limit is shorter than the usual wait."""
    text = _SUITE.replace("SCOPE", "function")
    for usual in ("sleep", "_RECONNECT_MAX_ATTEMPTS"):
        text = "\n".join(line for line in text.splitlines() if f'"{usual}"' not in line)
    (tmp_path / "test_a.py").write_text(text, encoding="utf-8")
    shown = io.StringIO()
    code = file_runner.run_isolated_pytest_units(
        [str(tmp_path / "test_a.py")],
        ["--tb=short", "-p", "no:cacheprovider", "--timeout=8"],
        timeout=60,
        state_file=tmp_path / "state.json",
        policy_file=None,
        report_config=None,
        resume=False,
        stop_on_failure=False,
        console=Console(file=shown, width=1000),
    )
    assert code == 1
    assert "3 tests could not open a session" in shown.getvalue()
    assert "TIMEOUT" not in shown.getvalue().upper().replace("--TIMEOUT", "")
