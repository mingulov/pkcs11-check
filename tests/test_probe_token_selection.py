"""Code that logs in, opens a session or decides a skip uses the selected token only."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import fixtures
from pkcs11_check.core.target_binding import encode_binding, select_by_uri
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV
from pkcs11_check.testcases import test_init, test_interface, test_sign_recover, test_threading
from pkcs11_check.testcases._probes import runner, subprocess_safety
from tests._token_double import TokenDouble, token

#: Position 0 carries the label one probe used to search for; position 1 is selected.
OTHER, SELECTED = 11, 22


def _tokens() -> dict[int, dict[str, str]]:
    return {OTHER: token("pkcs11-check", "001"), SELECTED: token("Lab A", "002")}


class _Module(TokenDouble):
    def __init__(self) -> None:
        super().__init__(_tokens())

    def C_Initialize(self, args: Any) -> int:  # noqa: N802
        return 0

    def C_Finalize(self, reserved: Any) -> int:  # noqa: N802
        return 0

    def C_CloseSession(self, session: int) -> int:  # noqa: N802
        return 0


@pytest.fixture(autouse=True)
def _no_inherited_selection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(TARGET_BINDING_ENV, raising=False)
    monkeypatch.setattr(runner, "_selected_slot", None, raising=False)


def _bind(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    module = tmp_path / "module.so"
    module.write_bytes(b"x")
    uri = "pkcs11:token=Lab%20A;serial=002"
    _index, identity = select_by_uri(_Module(), [OTHER, SELECTED], uri)
    monkeypatch.setenv(TARGET_BINDING_ENV, encode_binding(uri, module, 1, SELECTED, identity))


@pytest.mark.parametrize("by_uri", [False, True], ids=["slot", "uri"])
def test_the_reload_probe_touches_only_the_selected_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, by_uri: bool
) -> None:
    if by_uri:
        _bind(monkeypatch, tmp_path)
    opened: list[int] = []
    monkeypatch.setattr(
        subprocess_safety, "RawPKCS11", SimpleNamespace(from_lib=lambda *_a, **_k: _Module())
    )
    monkeypatch.setattr(
        subprocess_safety, "open_session", lambda _raw, slot_id, _flags: opened.append(slot_id) or 1
    )
    monkeypatch.setattr(subprocess_safety, "login_user", lambda *_a: None)
    monkeypatch.setattr(subprocess_safety, "gen_aes_key", lambda *_a: 2)
    monkeypatch.setattr(subprocess_safety, "destroy_quietly", lambda *_a: None)
    monkeypatch.setenv("_P11CHECK_PIN", "1234")

    ctx = SimpleNamespace(module_path="module.so", interface="auto", slot_id=1)
    subprocess_safety._reload_cycle_5x(ctx, {})  # type: ignore[arg-type]

    assert opened == [SELECTED] * 5


class _CapturedError(Exception):
    pass


def _launched_params(monkeypatch: pytest.MonkeyPatch, params: dict[str, Any]) -> dict[str, Any]:
    seen: list[dict[str, Any]] = []

    def dump(serialized: dict[str, Any]) -> str:
        seen.append(dict(serialized))
        raise _CapturedError

    monkeypatch.setattr(runner.ProbeParams, "dump", staticmethod(dump))
    with pytest.raises(_CapturedError):
        runner.run_probe("session", params, pin="1234")
    return seen[0]


def _configure(monkeypatch: pytest.MonkeyPatch, slot: int | None) -> None:
    options: dict[str, Any] = {"p11_module": Path("module.so"), "p11_slot": slot}
    request = SimpleNamespace(
        config=SimpleNamespace(getoption=lambda name, default=None: options.get(name, default))
    )
    monkeypatch.delenv("P11TEST_SLOT", raising=False)
    fixtures.p11_config.__wrapped__(request)  # type: ignore[attr-defined]


def test_every_probe_gets_the_configured_slot(monkeypatch: pytest.MonkeyPatch) -> None:
    _configure(monkeypatch, 1)

    assert _launched_params(monkeypatch, {"module_path": "m"})["slot_id"] == 1
    # A caller that names a position keeps it.
    assert _launched_params(monkeypatch, {"module_path": "m", "slot_id": 3})["slot_id"] == 3


@pytest.mark.parametrize("slot", [None, 0])
def test_the_first_slot_adds_nothing_to_a_probe_launch(
    monkeypatch: pytest.MonkeyPatch, slot: int | None
) -> None:
    _configure(monkeypatch, slot)

    assert "slot_id" not in _launched_params(monkeypatch, {"module_path": "m"})


class _Slot:
    def __init__(self, slot_id: int, mechanisms: list[str], asked: list[int]) -> None:
        self.slot_id = slot_id
        self._mechanisms = mechanisms
        self._asked = asked

    def get_mechanisms(self) -> list[str]:
        self._asked.append(self.slot_id)
        return self._mechanisms

    def get_token(self) -> Any:
        self._asked.append(self.slot_id)
        return SimpleNamespace(label="Lab A")


def _library(asked: list[int]) -> Any:
    slots = [_Slot(OTHER, ["RSA_X_509"], asked), _Slot(SELECTED, ["SHA256"], asked)]
    return SimpleNamespace(get_slots=lambda token_present=False: slots)


_SECOND = SimpleNamespace(slot=1)


def test_the_sign_recover_skip_reads_the_selected_token() -> None:
    asked: list[int] = []

    assert test_sign_recover._has_rsa_x509(_library(asked), 1) is False
    assert asked == [SELECTED]


def test_the_repeated_mechanism_check_reads_the_selected_token() -> None:
    asked: list[int] = []

    test_init.TestRepeatedInit().test_repeated_mechanism_queries(_library(asked), _SECOND)

    assert set(asked) == {SELECTED}


def test_the_token_label_check_reads_the_selected_token() -> None:
    asked: list[int] = []

    test_init.TestLibraryInit().test_library_description_available(_library(asked), _SECOND)

    assert asked == [SELECTED]


def test_the_token_info_check_reads_the_selected_token() -> None:
    asked: list[int] = []
    library = _library(asked)
    library.raw = SimpleNamespace(C_GetTokenInfo=lambda slot_id, _out: asked.append(slot_id) or 0)

    test_interface.TestSlotEnumeration().test_slot_has_token_info(library, _SECOND)

    assert asked[0] == SELECTED and OTHER not in asked


def _workload(monkeypatch: pytest.MonkeyPatch, slot: str) -> list[int]:
    opened: list[int] = []

    class Threaded(_Module):
        def C_OpenSession(self, raw_id: int, *args: Any) -> int:  # noqa: N802
            opened.append(raw_id)
            return super().C_OpenSession(raw_id, *args)

        def C_Login(self, *args: Any) -> int:  # noqa: N802
            return 0

        def C_GenerateRandom(self, *args: Any) -> int:  # noqa: N802
            return 0

    monkeypatch.setattr(RawPKCS11, "from_lib", classmethod(lambda *_a, **_k: Threaded()))
    for key, value in {
        "P11_THREAD_MODULE": "module.so",
        "P11_THREAD_SLOT": slot,
        "P11_THREAD_THREADS": "1",
        "P11_THREAD_ITERS": "1",
        "P11_THREAD_WORKLOAD": "random",
        "P11_THREAD_PIN": "1234",
    }.items():
        monkeypatch.setenv(key, value)
    try:
        exec(compile(test_threading._WORKLOAD_SCRIPT, "workload", "exec"), {"__name__": "w"})  # noqa: S102
    except (IndexError, SystemExit):
        pass
    return opened


def test_the_thread_workload_uses_the_selected_position(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _workload(monkeypatch, "1") == [SELECTED]


def test_the_thread_workload_never_falls_back_to_the_first_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _workload(monkeypatch, "2") == []


def test_a_throwaway_workload_uses_its_only_token(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, str] = {}

    def run(*_args: Any, env: dict[str, str], **_kwargs: Any) -> Any:
        captured.update(env)
        return SimpleNamespace(returncode=0, stdout="OK", stderr="")

    monkeypatch.setenv("PKCS11_CHECK_TOKEN_CONF_ENV", "FIXTURE_CONF")
    monkeypatch.setattr(test_threading.subprocess, "run", run)
    config = SimpleNamespace(module="module.so", interface="auto", slot=1, pin=None)

    test_threading._run_threaded_workload(
        config, workload="random", threads=1, iters=1, throwaway_conf="disposable"
    )
    assert captured["P11_THREAD_SLOT"] == "0"
    test_threading._run_threaded_workload(config, workload="random", threads=1, iters=1)
    assert captured["P11_THREAD_SLOT"] == "1"
