"""Explicit independent-owner check of an authenticated RO serial session."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pkcs11_check.core.characterization.profile_auth import require_profile_ro_state
from pkcs11_check.testcases.characterization._independent_user import _owned_user_session

if TYPE_CHECKING:
    import pytest


def test_owned_read_only_user_session(request: pytest.FixtureRequest) -> None:
    with _owned_user_session(request) as session:
        require_profile_ro_state(session.raw, session.sh, session.slot_id, authenticated=True)
