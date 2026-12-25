"""A visibility test that cannot open its second session leaves no token object behind."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.testcases import test_object_visibility as visibility


@pytest.mark.parametrize(
    "test",
    [
        visibility.TestCrossSessionDestruction().test_destroy_in_a_gone_in_b,
        visibility.TestTokenObjectImmediateVisibility().test_destroyed_token_object_gone_immediately,
    ],
    ids=["cross-session", "immediate"],
)
def test_the_object_goes_when_the_second_session_is_refused(
    monkeypatch: pytest.MonkeyPatch, test: Any
) -> None:
    events: list[Any] = []

    def open_session(*_args: Any) -> int:
        if "open" in events:
            pytest.skip("CKR_SESSION_COUNT")
        events.append("open")
        return 5

    monkeypatch.setattr(visibility, "skip_if_token_write_protected", lambda *_a: None)
    monkeypatch.setattr(visibility, "get_pin_bytes", lambda _config: None)
    monkeypatch.setattr(visibility, "_open_rw_session", open_session)
    monkeypatch.setattr(visibility, "_create_data_obj", lambda *_a, **_k: 9)
    monkeypatch.setattr(
        visibility, "destroy_quietly", lambda _raw, session, key: events.append((session, key))
    )
    monkeypatch.setattr(visibility, "close_session_quietly", lambda *_a: events.append("close"))
    with pytest.raises(pytest.skip.Exception, match="CKR_SESSION_COUNT"):
        test(SimpleNamespace(raw=None, slot_id=0), None)
    assert events == ["open", (5, 9), "close"]
