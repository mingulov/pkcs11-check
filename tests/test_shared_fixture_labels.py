"""Synthetic handle bookkeeping only: no provider, real token, keys or credentials."""

from __future__ import annotations

import re
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core.call_counters import RUN_ID_ENV
from pkcs11_check.markers import MARKER_DEFINITIONS
from pkcs11_check.raw.types_std import CKA_COPYABLE, CKA_LABEL, CKA_PRIVATE, CKA_TOKEN
from pkcs11_check.testcases import test_access_control as access
from pkcs11_check.testcases import test_access_levels as levels
from pkcs11_check.testcases import test_token_objects as tokens

_LABEL = re.compile(r"p11chk-([a-z2-7]{10})-[a-z2-7]{14}")


def _tag(label: str) -> str:
    match = _LABEL.fullmatch(label)
    assert match and len(label.encode("ascii")) == 32
    return match[1]


def test_hardware_marker_is_not_an_authorization_for_shared_use() -> None:
    markers = {m.name: m.description for m in MARKER_DEFINITIONS}
    assert "shared" in markers["hardware"].lower()
    assert "not" in markers["hardware"].lower()
    assert "--destructive" in markers["destructive"]


def test_label_scope_follows_invocation_not_import_or_object_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pkcs11_check.testcases import _object_labels as labels

    # Deliberately identical object randomness across callers isolates the run component.
    monkeypatch.setattr(labels, "token_bytes", lambda n: b"Z" * n)
    monkeypatch.setenv(RUN_ID_ENV, "worker/A")
    a = labels.new_object_label()
    monkeypatch.setenv(RUN_ID_ENV, "worker/B")
    b = labels.new_object_label()
    monkeypatch.setenv(RUN_ID_ENV, "worker/A")
    assert a == labels.new_object_label()
    assert _tag(a) != _tag(b)
    assert "worker" not in a + b


@pytest.mark.parametrize("run", ["arithmetic-only", "", None])
def test_fresh_per_object_component_even_inside_one_invocation(
    monkeypatch: pytest.MonkeyPatch, run: str | None
) -> None:
    from pkcs11_check.testcases import _object_labels as labels

    if run is None:
        monkeypatch.delenv(RUN_ID_ENV, raising=False)
    else:
        monkeypatch.setenv(RUN_ID_ENV, run)
    seq = iter(range(1, 80))
    monkeypatch.setattr(labels, "token_bytes", lambda n: bytes([next(seq)]) * n)
    labels._local_tag.cache_clear()
    try:
        observed = [labels.new_object_label() for _ in range(64)]
        assert len({_tag(x) for x in observed}) == 1
        assert len(set(observed)) == 64
    finally:
        labels._local_tag.cache_clear()


def test_token_copy_does_not_reuse_fixture_literals(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[str] = []
    released: list[int] = []
    rs = SimpleNamespace(raw=object(), sh=7, slot_id=0)

    def make(session: object, *, attrs: dict[int, Any]) -> int:
        assert session is rs and attrs[CKA_TOKEN] is True
        created.append(attrs[CKA_LABEL])
        return 91

    def copy(raw: object, sh: int, handle: int, attrs: dict[int, Any]) -> int:
        assert (raw, sh, handle) == (rs.raw, 7, 91)
        assert set(attrs) == {CKA_LABEL}
        created.append(attrs[CKA_LABEL])
        return 92

    monkeypatch.setenv(RUN_ID_ENV, "ordinary")
    monkeypatch.setattr(access, "skip_if_token_write_protected", lambda *a: None)
    monkeypatch.setattr(access, "_gen_access_control_aes_key", make)
    monkeypatch.setattr(access, "copy_object", copy)
    monkeypatch.setattr(access, "read_attributes", lambda *a: {CKA_COPYABLE: True, CKA_TOKEN: True})
    monkeypatch.setattr(access, "destroy_quietly", lambda raw, sh, h: released.append(h))
    case = access.TestCopyObject()
    for _ in range(2):
        case.test_copy_token_object_stays_token(rs)
    assert released == [92, 91, 92, 91]
    assert len(set(created)) == 4
    assert len({_tag(x) for x in created}) == 1


@pytest.mark.parametrize("fault", ["second", "read", "teardown", "none"])
def test_partial_setup_and_cleanup_use_returned_handles_only(
    monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    rs = SimpleNamespace(raw=object(), sh=7)
    created: list[str] = []
    released: list[int] = []

    def make(raw: object, sh: int, size: int, *, attrs: dict[int, Any]) -> int:
        assert (raw, sh, size) == (rs.raw, 7, 256)
        created.append(attrs[CKA_LABEL])
        if len(created) == 2 and fault == "second":
            raise RuntimeError(fault)
        return 100 + len(created)

    def read(raw: object, sh: int, h: int, fields: list[int]) -> dict[int, bool]:
        assert fields == [CKA_TOKEN]
        if fault == "read":
            raise RuntimeError(fault)
        return {CKA_TOKEN: h == 101}

    def release(raw: object, sh: int, h: int) -> None:
        assert (raw, sh) == (rs.raw, 7)
        released.append(h)
        if fault == "teardown" and len(released) == 1:
            raise RuntimeError(fault)

    monkeypatch.setattr(tokens, "gen_aes_key", make)
    monkeypatch.setattr(tokens, "read_attributes", read)
    monkeypatch.setattr(tokens, "destroy_quietly", release)
    case = tokens.TestTokenObjectAttributes()
    if fault == "none":
        case.test_token_flag_readable(rs)
    else:
        with pytest.raises(RuntimeError, match=fault):
            case.test_token_flag_readable(rs)
    assert sorted(released) == ([101] if fault == "second" else [101, 102])
    assert len(set(created)) == 2 and _tag(created[0]) == _tag(created[1])


@pytest.mark.parametrize("fault", ["partial", "read", "cleanup", "none"])
def test_matrix_keeps_all_observations_but_cleanup_uses_exact_creation_returns(
    monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    ledger: dict[str, int] = {}
    roles: list[tuple[bool, bool]] = []
    searched: list[str] = []
    closed: list[str | int] = []
    rs = SimpleNamespace(raw=object(), slot_id=1)

    def create(session: object, sh: int, attrs: dict[int, Any]) -> int:
        assert (session, sh) == (rs, 7)
        if fault == "partial" and len(ledger) == 2:
            raise RuntimeError(fault)
        roles.append((attrs[CKA_TOKEN], attrs[CKA_PRIVATE]))
        label = attrs[CKA_LABEL]
        assert label not in ledger
        ledger[label] = 10 + len(ledger)
        return ledger[label]

    def search(raw: object, sh: int, template: dict[int, Any]) -> list[int]:
        label = template[CKA_LABEL]
        searched.append(label)
        if fault == "read":
            raise RuntimeError(fault)
        return [99, ledger[label]]  # the lookup is a test predicate, never a cleanup list

    def release(raw: object, sh: int, h: int) -> None:
        assert (raw, sh) == (rs.raw, 7)
        closed.append(h)
        if fault == "cleanup" and len(closed) == 1:
            raise RuntimeError(fault)

    monkeypatch.setattr(levels, "get_pin_bytes", lambda c: object())
    monkeypatch.setattr(levels, "raw_open_session", lambda *a: 7)
    monkeypatch.setattr(levels, "_login_user_raw", lambda *a: None)
    monkeypatch.setattr(levels, "_logout_safe", lambda *a: closed.append("end"))
    monkeypatch.setattr(levels, "close_session_quietly", lambda *a: closed.append("close"))
    monkeypatch.setattr(levels, "_create_access_data_object", create)
    monkeypatch.setattr(levels, "template_from_dict", lambda attrs: attrs)
    monkeypatch.setattr(levels, "find_objects", search)
    monkeypatch.setattr(levels, "destroy_quietly", release)
    case = levels.TestAccessLevelMatrix()
    if fault == "none":
        case.test_user_session_visibility_matrix(rs, object())
    else:
        with pytest.raises(RuntimeError, match=fault):
            case.test_user_session_visibility_matrix(rs, object())
    assert closed[-2:] == ["end", "close"]
    assert len(closed) == len(ledger) + 2 and set(closed[:-2]) == set(ledger.values())
    expected = [(False, False), (False, True), (True, False), (True, True)]
    assert roles == (expected[:2] if fault == "partial" else expected)
    assert len({_tag(x) for x in ledger}) == 1
    count = {"partial": 0, "read": 1}.get(fault, 4)
    assert searched == list(ledger)[:count]


@pytest.mark.parametrize("which", ["survive", "roundtrip", "session"])
@pytest.mark.parametrize("stop", ["first", "second"])
def test_extra_session_closes_when_preparation_stops(
    monkeypatch: pytest.MonkeyPatch, which: str, stop: str
) -> None:
    """Every successfully opened synthetic session must get a teardown attempt."""
    opened: list[int] = []
    closed: list[int] = []

    def close(session: int) -> int:
        closed.append(session)
        return 0

    rs = SimpleNamespace(raw=SimpleNamespace(C_CloseSession=close), slot_id=1)

    def begin(*args: Any) -> int:
        opened.append(10 + len(opened))
        return opened[-1]

    def setup(raw: object, sh: int, *unused: Any) -> None:
        assert raw is rs.raw and sh == opened[-1]
        if len(opened) == (1 if stop == "first" else 2):
            raise RuntimeError("fixture interrupted")

    monkeypatch.setattr(tokens, "get_pin_bytes", lambda c: object())
    monkeypatch.setattr(tokens, "raw_open_session", begin)
    monkeypatch.setattr(tokens, "login_user", setup)
    monkeypatch.setattr(tokens, "close_session_quietly", lambda raw, h: closed.append(h))
    monkeypatch.setattr(tokens, "gen_aes_key", lambda *a, **kw: 21)
    monkeypatch.setattr(tokens, "gen_aes_key_or_xfail", lambda *a, **kw: 21)
    monkeypatch.setattr(tokens, "encrypt_single", lambda *a: b"arithmetic")
    monkeypatch.setattr(tokens, "template_from_dict", lambda attrs: attrs)
    monkeypatch.setattr(tokens, "find_objects", lambda *a: [21])
    case = tokens.TestTokenObjectLifecycle()
    fn = {
        "session": case.test_session_object_not_visible_after_close,
        "survive": case.test_token_object_survives_session,
        "roundtrip": case.test_token_key_usable_across_sessions,
    }[which]
    with pytest.raises(RuntimeError, match="fixture interrupted"):
        fn(rs, object())
    assert opened == ([10] if stop == "first" else [10, 11])
    assert closed == opened


def test_label_generation_failure_precedes_fixture_setup(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable() -> str:
        raise OSError("label unavailable")

    def unexpected(*args: Any) -> None:
        pytest.fail("fixture started before label generation")

    monkeypatch.setattr(levels, "new_object_label", unavailable)
    monkeypatch.setattr(levels, "skip_unless_create_object_supported", lambda rs: None)
    monkeypatch.setattr(levels, "open_in_place", unexpected)
    case = levels.TestPublicSessionRestrictions()
    with pytest.raises(OSError, match="label unavailable"):
        case.test_public_can_create_non_private_data(object(), object())


def test_the_label_of_an_imported_key_is_new_in_each_process() -> None:
    """A key that a crashed process left must not be the "same" key of the next process."""
    from pkcs11_check.testcases._import_negotiation import next_label

    labels = {next_label().decode() for _ in range(20)}
    assert len(labels) == 20 and all(_LABEL.fullmatch(label) for label in labels)
