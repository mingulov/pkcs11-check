"""Recheck metadata used for skip decisions when discovery context changes."""

from __future__ import annotations

import gc
import threading
import weakref
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import fixtures, raw_fixtures
from pkcs11_check.core.loader import P11Module
from pkcs11_check.raw import recipes
from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKF_DERIVE,
    CKF_ENCRYPT,
    CKM_AES_CBC,
    CKM_HKDF_DATA,
    CKM_SHA256,
    CKR_OK,
)
from pkcs11_check.testcases import _capability, _eddsa_public_key
from pkcs11_check.testcases.conftest import skip_unless_mechanism, skip_unless_mechanism_flag


@pytest.fixture(autouse=True)
def _cold_start(monkeypatch: pytest.MonkeyPatch) -> None:
    # Initial isolation only. No reset in the action under test.
    monkeypatch.setattr(fixtures, "_MECHANISM_CACHE", None, raising=False)
    monkeypatch.setattr(fixtures, "_MECHANISM_ID_CACHE", None, raising=False)
    monkeypatch.setattr(fixtures, "_MECH_INFO_CACHE", {}, raising=False)


def _eligible(module: P11Module, slot: int, check: str) -> bool:
    session = fixtures.RawSession(raw=module.raw, sh=17, slot_id=slot)
    try:
        if check == "name":
            skip_unless_mechanism(session, "HKDF_DATA")
        elif check == "id":
            skip_unless_mechanism_flag(session, int(CKM_HKDF_DATA), int(CKF_DERIVE))
        elif check == "flag":
            skip_unless_mechanism_flag(session, "AES_CBC", int(CKF_ENCRYPT))
        else:
            raise AssertionError(check)
    except pytest.skip.Exception:
        return False
    return True


@pytest.mark.parametrize(
    ("check", "transition", "before", "after"),
    [
        pytest.param("name", "reload", False, True, id="added"),
        pytest.param("name", "reload", True, False, id="removed"),
        pytest.param("id", "reload", False, True, id="id-added"),
        pytest.param("flag", "reload", False, True, id="flag-on"),
        pytest.param("flag", "reload", True, False, id="flag-off"),
        pytest.param("name", "slot", False, True, id="new-slot"),
        pytest.param("flag", "slot", True, False, id="slot-info-control"),
        pytest.param("name", "reload", True, True, id="stable-list"),
        pytest.param("flag", "reload", False, False, id="stable-info"),
    ],
)
def test_current_advertisement_controls_selection(
    monkeypatch: pytest.MonkeyPatch, check: str, transition: str, before: bool, after: bool
) -> None:
    raw = SimpleNamespace(C_Finalize=lambda _x: CKR_OK, C_Initialize=lambda _x: CKR_OK)
    module = P11Module(Path("synthetic"), raw)

    def supports(slot: int) -> bool:
        return after if module.reinit_count or slot == 4 else before

    def mechanisms(_raw: Any, slot: int) -> list[int]:
        if check == "flag":
            return [int(CKM_AES_CBC)]
        return [int(CKM_AES_CBC)] + ([int(CKM_HKDF_DATA)] if supports(slot) else [])

    def info(_raw: Any, slot: int, mechanism: int) -> dict[str, int]:
        if mechanism == CKM_HKDF_DATA:
            assert supports(slot)
            return {"flags": int(CKF_DERIVE)}
        assert mechanism == CKM_AES_CBC
        return {"flags": int(CKF_DECRYPT) | (int(CKF_ENCRYPT) if supports(slot) else 0)}

    monkeypatch.setattr(recipes, "get_mechanism_list", mechanisms)
    monkeypatch.setattr(recipes, "get_mechanism_info", info)
    assert _eligible(module, 3, check) is before
    if transition == "reload":
        module.reinitialize()
        assert module.reinit_count == 1
    slot = 4 if transition == "slot" else 3
    assert _eligible(module, slot, check) is after, "selection reused stale metadata"


def test_stable_context_reuses_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    module = P11Module(Path("synthetic"), SimpleNamespace())
    observed: list[str] = []

    def mechanisms(_raw: Any, slot: int) -> list[int]:
        observed.append("list")
        return [int(CKM_AES_CBC)]

    def info(_raw: Any, slot: int, mechanism: int) -> dict[str, int]:
        observed.append("info")
        return {"flags": int(CKF_ENCRYPT)}

    monkeypatch.setattr(recipes, "get_mechanism_list", mechanisms)
    monkeypatch.setattr(recipes, "get_mechanism_info", info)
    for _ in range(3):
        assert _eligible(module, 3, "flag")
    assert observed == ["list", "info"]


def test_paused_mechanism_fetch_does_not_publish_under_other_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_a = SimpleNamespace()
    raw_b = SimpleNamespace()
    session_a = fixtures.RawSession(raw=raw_a, sh=1, slot_id=3)
    session_b = fixtures.RawSession(raw=raw_b, sh=1, slot_id=4)
    paused = {"done": False}

    def mechanisms(_raw: Any, slot: int) -> list[int]:
        if slot == 3 and not paused["done"]:
            paused["done"] = True
            _ = session_b.mechanisms  # B switches the shared context mid-fetch
            return [int(CKM_AES_CBC)]
        return [int(CKM_SHA256)]

    monkeypatch.setattr(recipes, "get_mechanism_list", mechanisms)
    assert "AES_CBC" in session_a.mechanisms
    assert "SHA256" not in session_a.mechanisms
    fresh_b = fixtures.RawSession(raw=raw_b, sh=2, slot_id=4)
    assert "SHA256" in fresh_b.mechanisms
    assert "AES_CBC" not in fresh_b.mechanisms


def test_paused_info_fetch_does_not_publish_under_other_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_a = SimpleNamespace()
    raw_b = SimpleNamespace()
    session_a = fixtures.RawSession(raw=raw_a, sh=1, slot_id=3)
    session_b = fixtures.RawSession(raw=raw_b, sh=1, slot_id=3)
    paused = {"done": False}
    seen_b: dict[str, bool] = {}

    def mechanisms(_raw: Any, _slot: int) -> list[int]:
        return [int(CKM_AES_CBC)]

    def info(raw: Any, _slot: int, mechanism: int) -> dict[str, int]:
        assert mechanism == CKM_AES_CBC
        if raw is raw_a and not paused["done"]:
            paused["done"] = True
            seen_b["value"] = session_b.has_mechanism_flag(int(CKM_AES_CBC), int(CKF_ENCRYPT))
            return {"flags": int(CKF_ENCRYPT)}
        assert raw is raw_b
        return {"flags": 0}

    monkeypatch.setattr(recipes, "get_mechanism_list", mechanisms)
    monkeypatch.setattr(recipes, "get_mechanism_info", info)
    assert session_a.has_mechanism_flag(int(CKM_AES_CBC), int(CKF_ENCRYPT)) is True
    assert seen_b["value"] is False
    fresh_b = fixtures.RawSession(raw=raw_b, sh=2, slot_id=3)
    assert fresh_b.has_mechanism_flag(int(CKM_AES_CBC), int(CKF_ENCRYPT)) is False


class _PausingToken(int):
    """Epoch token for session A that pauses its holder at the publish compare.

    The publish path compares the shared context token to the token captured
    before the fetch (``_DISCOVERY_CONTEXT_TOKEN == token``). When armed, the
    first such comparison signals ``paused`` and waits for ``release`` -- the
    exact interleaving where B switches context and publishes its own cache
    entry before A publishes. The wait is bounded: once publication is atomic
    under a lock, B cannot run until A finishes, so the wait simply expires and
    B proceeds afterwards. Either way the final cache must be B's, never A's.
    """

    def __new__(
        cls,
        value: int,
        *,
        armed: threading.Event,
        paused: threading.Event,
        release: threading.Event,
    ) -> _PausingToken:
        obj = super().__new__(cls, value)
        obj._armed = armed
        obj._paused = paused
        obj._release = release
        return obj

    paused: threading.Event
    _armed: threading.Event
    _release: threading.Event

    def __eq__(self, other: object) -> bool:
        if self._armed.is_set() and not self._paused.is_set():
            self._paused.set()
            self._release.wait(timeout=0.75)
        return isinstance(other, int) and int(self) == int(other)

    __hash__ = int.__hash__  # type: ignore[assignment]


def _pausing_setup(
    monkeypatch: pytest.MonkeyPatch, raw_a: Any, slot_a: int
) -> tuple[threading.Event, threading.Event, threading.Event]:
    armed = threading.Event()
    paused = threading.Event()
    release = threading.Event()
    token = _PausingToken(10**9, armed=armed, paused=paused, release=release)
    key = (id(raw_a), fixtures._DISCOVERY_GENERATION, slot_a)
    monkeypatch.setattr(fixtures, "_EPOCH_TOKENS", {**fixtures._EPOCH_TOKENS, key: (raw_a, token)})
    monkeypatch.setattr(fixtures, "_DISCOVERY_CONTEXT_TOKEN", None)
    return armed, paused, release


def _run_paused_a(fn: Any, paused: threading.Event, release: threading.Event) -> dict[str, Any]:
    """Run ``fn`` on a thread, pause it at publish, run B, then release it."""
    outcome: dict[str, Any] = {}

    def target() -> None:
        try:
            outcome["value"] = fn()
        except BaseException as exc:  # surfaced to the asserting thread below
            outcome["error"] = exc

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    assert paused.wait(timeout=10), "session A never reached the publish comparison"
    return {"thread": thread, "outcome": outcome, "_release": release}


def _finish_paused_a(handle: dict[str, Any], release: threading.Event) -> Any:
    release.set()
    handle["thread"].join(timeout=10)
    assert not handle["thread"].is_alive()
    assert "error" not in handle["outcome"], handle["outcome"].get("error")
    return handle["outcome"]["value"]


def test_paused_at_publish_compare_mechanisms_do_not_overwrite_other_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_a = SimpleNamespace()
    raw_b = SimpleNamespace()
    session_a = fixtures.RawSession(raw=raw_a, sh=1, slot_id=3)
    session_b = fixtures.RawSession(raw=raw_b, sh=1, slot_id=4)
    armed, paused, release = _pausing_setup(monkeypatch, raw_a, 3)

    def mechanisms(_raw: Any, slot: int) -> list[int]:
        if slot == 3:
            armed.set()  # A's fetch is done; its next token comparison pauses
            return [int(CKM_AES_CBC)]
        return [int(CKM_SHA256)]

    monkeypatch.setattr(recipes, "get_mechanism_list", mechanisms)
    handle = _run_paused_a(lambda: session_a.mechanisms, paused, release)
    # B switches the shared context and publishes SHA-256 while A is paused.
    assert "SHA256" in session_b.mechanisms
    a_value = _finish_paused_a(handle, release)
    # A's own view is its fetched inventory either way.
    assert "AES_CBC" in a_value
    assert "SHA256" not in a_value
    fresh_b = fixtures.RawSession(raw=raw_b, sh=2, slot_id=4)
    assert "SHA256" in fresh_b.mechanisms
    assert "AES_CBC" not in fresh_b.mechanisms, "A overwrote B's published cache after the compare"


def test_paused_at_publish_compare_mech_info_does_not_overwrite_other_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_a = SimpleNamespace()
    raw_b = SimpleNamespace()
    session_a = fixtures.RawSession(raw=raw_a, sh=1, slot_id=3)
    session_b = fixtures.RawSession(raw=raw_b, sh=1, slot_id=3)
    armed, paused, release = _pausing_setup(monkeypatch, raw_a, 3)

    def mechanisms(_raw: Any, _slot: int) -> list[int]:
        return [int(CKM_AES_CBC)]

    def info(raw: Any, _slot: int, mechanism: int) -> dict[str, int]:
        assert mechanism == CKM_AES_CBC
        if raw is raw_a:
            armed.set()
            return {"flags": int(CKF_ENCRYPT)}
        assert raw is raw_b
        return {"flags": 0}

    monkeypatch.setattr(recipes, "get_mechanism_list", mechanisms)
    monkeypatch.setattr(recipes, "get_mechanism_info", info)
    handle = _run_paused_a(
        lambda: session_a.has_mechanism_flag(int(CKM_AES_CBC), int(CKF_ENCRYPT)), paused, release
    )
    assert session_b.has_mechanism_flag(int(CKM_AES_CBC), int(CKF_ENCRYPT)) is False
    a_value = _finish_paused_a(handle, release)
    assert a_value is True
    fresh_b = fixtures.RawSession(raw=raw_b, sh=2, slot_id=3)
    assert fresh_b.has_mechanism_flag(int(CKM_AES_CBC), int(CKF_ENCRYPT)) is False, (
        "A overwrote B's published mech-info after the compare"
    )


def _install_sync_pause(
    monkeypatch: pytest.MonkeyPatch,
    raw_a: Any,
    paused: threading.Event,
    release: threading.Event,
) -> None:
    """Pause session A right after its discovery-context sync returns.

    This is the seam between ``_sync_discovery_context`` and the cache read
    that follows it in ``RawSession.mechanisms`` /
    ``has_mechanism_flag``: the sync has released the discovery lock, the
    cache snapshot has not been taken yet, so another context can switch
    and publish its own entry into the gap. The first sync for ``raw_a``
    pauses until ``release`` (bounded, so a broken interleaving fails the
    assertions instead of hanging).
    """
    real_sync = fixtures._sync_discovery_context
    state = {"done": False}

    def pausing_sync(raw: Any, slot_id: int) -> int:
        token = real_sync(raw, slot_id)
        if raw is raw_a and not state["done"]:
            state["done"] = True
            paused.set()
            release.wait(timeout=10)
        return token

    monkeypatch.setattr(fixtures, "_sync_discovery_context", pausing_sync)


def _drive_sync_read_race(
    fn: Callable[[], Any],
    paused: threading.Event,
    release: threading.Event,
    run_b: Callable[[], None],
) -> Any:
    """Run ``fn`` on a thread paused at the sync/read seam, run B, release A.

    When sync+read are atomic there is no seam to pause at: ``fn`` simply
    finishes, ``paused`` never sets, and B runs afterwards on the main
    thread instead. Either way B's run is ordered against A's read, and
    the caller asserts A consumed its own context's data.
    """
    outcome: dict[str, Any] = {}

    def target() -> None:
        try:
            outcome["value"] = fn()
        except BaseException as exc:  # surfaced to the asserting thread below
            outcome["error"] = exc

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    while thread.is_alive() and not paused.is_set():
        thread.join(timeout=0.02)
    was_paused = paused.is_set()
    if was_paused:
        run_b()
        release.set()
    thread.join(timeout=10)
    assert not thread.is_alive()
    assert "error" not in outcome, outcome.get("error")
    if not was_paused:
        run_b()
    return outcome["value"]


def test_paused_after_sync_mechanisms_read_does_not_consume_other_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_a = SimpleNamespace()
    raw_b = SimpleNamespace()
    session_a = fixtures.RawSession(raw=raw_a, sh=1, slot_id=3)
    session_b = fixtures.RawSession(raw=raw_b, sh=1, slot_id=4)
    paused = threading.Event()
    release = threading.Event()
    _install_sync_pause(monkeypatch, raw_a, paused, release)

    def mechanisms(raw: Any, _slot: int) -> list[int]:
        return [int(CKM_AES_CBC)] if raw is raw_a else [int(CKM_SHA256)]

    monkeypatch.setattr(recipes, "get_mechanism_list", mechanisms)

    def run_b() -> None:
        assert "SHA256" in session_b.mechanisms
        assert "AES_CBC" not in session_b.mechanisms

    a_value = _drive_sync_read_race(lambda: session_a.mechanisms, paused, release, run_b)
    assert "AES_CBC" in a_value
    assert "SHA256" not in a_value, "A consumed B's inventory cached after A's sync"
    fresh_b = fixtures.RawSession(raw=raw_b, sh=2, slot_id=4)
    assert "SHA256" in fresh_b.mechanisms
    assert "AES_CBC" not in fresh_b.mechanisms


def test_paused_after_sync_mech_info_read_does_not_consume_other_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_a = SimpleNamespace()
    raw_b = SimpleNamespace()
    session_a = fixtures.RawSession(raw=raw_a, sh=1, slot_id=3)
    session_b = fixtures.RawSession(raw=raw_b, sh=1, slot_id=3)
    # Pre-populated advertisements keep this test on the flag-read seam only.
    for session in (session_a, session_b):
        session._mechanisms = frozenset({"CKM_AES_CBC", "AES_CBC"})
        session._mechanism_ids = frozenset({int(CKM_AES_CBC)})
    paused = threading.Event()
    release = threading.Event()
    _install_sync_pause(monkeypatch, raw_a, paused, release)

    def info(raw: Any, _slot: int, mechanism: int) -> dict[str, int]:
        assert mechanism == CKM_AES_CBC
        return {"flags": int(CKF_ENCRYPT)} if raw is raw_a else {"flags": 0}

    monkeypatch.setattr(recipes, "get_mechanism_info", info)

    def run_b() -> None:
        assert session_b.has_mechanism_flag(int(CKM_AES_CBC), int(CKF_ENCRYPT)) is False

    a_value = _drive_sync_read_race(
        lambda: session_a.has_mechanism_flag(int(CKM_AES_CBC), int(CKF_ENCRYPT)),
        paused,
        release,
        run_b,
    )
    assert a_value is True, "A consumed B's mech-info cached after A's sync"
    fresh_b = fixtures.RawSession(raw=raw_b, sh=2, slot_id=3)
    fresh_b._mechanisms = frozenset({"CKM_AES_CBC", "AES_CBC"})
    fresh_b._mechanism_ids = frozenset({int(CKM_AES_CBC)})
    assert fresh_b.has_mechanism_flag(int(CKM_AES_CBC), int(CKF_ENCRYPT)) is False


class _Slot3:
    """A module that lists one mechanism, which may change."""

    listed = int(CKM_AES_CBC)

    def C_GetMechanismList(self, _slot: int, mechanisms: Any, count: Any) -> int:  # noqa: N802
        if mechanisms is not None:
            mechanisms[0] = self.listed
        count._obj.value = 1
        return int(CKR_OK)


def _cached_answer(monkeypatch: pytest.MonkeyPatch, cache: str, raw: _Slot3) -> bool:
    """Whether the module works with AES-CBC, as one of the caches of a module says."""
    if cache == "mechanism list":
        return raw_fixtures.raw_has_mechanism(raw, 3, "AES_CBC")  # type: ignore[arg-type]
    if cache == "mechanism info":
        info = {"flags": int(raw.listed == CKM_AES_CBC)}
        monkeypatch.setattr(_capability, "get_mechanism_info", lambda *_args: info)
        rs = SimpleNamespace(raw=raw, slot_id=3)
        return bool(_capability._cached_info(rs, int(CKM_AES_CBC))["flags"])
    works = "raw" if raw.listed == CKM_AES_CBC else "der"
    monkeypatch.setattr(
        _eddsa_public_key,
        "_try_verify_with_profile",
        lambda *_args, profile, **_kwargs: profile.point_encoding == works,
    )
    vector = dict.fromkeys(("ec_params", "public_key", "message", "signature"), b"")
    return _eddsa_public_key.select_eddsa_public_key_encoding(raw, 1, **vector) == "raw"


_CACHES = pytest.mark.parametrize("cache", ["mechanism list", "mechanism info", "eddsa encoding"])


@_CACHES
def test_a_cache_is_read_again_after_a_reinitialization(
    monkeypatch: pytest.MonkeyPatch, cache: str
) -> None:
    raw = _Slot3()
    assert _cached_answer(monkeypatch, cache, raw)
    raw.listed = int(CKM_SHA256)
    assert _cached_answer(monkeypatch, cache, raw), "nothing was cached"
    fixtures.invalidate_discovery_caches()
    assert not _cached_answer(monkeypatch, cache, raw)


@_CACHES
def test_a_cache_keeps_its_module(monkeypatch: pytest.MonkeyPatch, cache: str) -> None:
    """Otherwise a later module can get the same address, and with it the old answers."""
    raw = _Slot3()
    _cached_answer(monkeypatch, cache, raw)
    module = weakref.ref(raw)
    del raw
    gc.collect()
    assert module() is not None
