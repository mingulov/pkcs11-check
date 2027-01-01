"""Public session-object probes require explicit owner-profile admission."""

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

import pytest

from pkcs11_check._plugin_state import Running
from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization.disposable_admission import AdmissionError, config_admission
from pkcs11_check.core.characterization.profile_auth import profile_user_fixture_enabled
from pkcs11_check.core.loader import P11Module
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.testcases.characterization._profile_session import profile_ro_session
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard
from pkcs11_check.testcases.conftest import set_vector_context_from_node

_HOLD = "disposable characterization has not been admitted for this target"
_FIXTURE = "p11_characterization_disposable_session"


@dataclass
class _DisposableRawSession(RawSession):
    # Session stats use the same raw counters; only the existing native
    # end-of-run hook receives the underlying module for ordinary Finalize.
    profile_native_module: P11Module | None = field(default=None, repr=False)


def _accepted(config: pytest.Config) -> bool:
    try:
        return config_admission(config) is not None
    except AdmissionError as exc:
        raise pytest.UsageError(str(exc)) from exc


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """A held case is marked before fixture setup, including direct pytest."""
    if _accepted(config):
        return
    root = Path(__file__).parent.resolve()
    held: dict[Path, bool] = {}  # for each file: a whole suite has a hundred thousand tests
    for item in items:
        if item.path not in held:
            held[item.path] = item.path.resolve().is_relative_to(root)
        if held[item.path]:
            item.add_marker(pytest.mark.skip(reason=_HOLD))


@pytest.fixture(autouse=True)
def _keys_as_strong_as_asked_for() -> None:
    """Without the check of generated keys: a profile measures, and it counts the calls."""
    set_vector_context_from_node(Running.test)


@pytest.fixture
def p11_characterization_disposable_session(request: pytest.FixtureRequest) -> Iterator[RawSession]:
    """Fresh RO session, optionally with this case's own USER authentication."""
    if not _accepted(request.config):
        pytest.skip(_HOLD)
    # Do not resolve the provider fixture until after the explicit guard.
    cfg: P11TestConfig = request.getfixturevalue("p11_config")
    authenticated = profile_user_fixture_enabled(request.config)
    if (
        cfg.destructive
        or cfg.allow_external_provision
        or cfg.external_provision_cmd
        or cfg.key_inject != "off"
        or cfg.wrap_key_value is not None
        or (not authenticated and cfg.pin is not None and cfg.pin.get_secret_value())
        or (cfg.so_pin is not None and cfg.so_pin.get_secret_value())
    ):
        raise AdmissionError(
            "Disposable profile refuses unbound credentials, provisioning, or destructive options."
        )
    module: P11Module = request.getfixturevalue("p11_module")
    # RO restricts token objects, not case-owned public session objects.
    with profile_ro_session(
        module,
        cfg,
        authenticated=authenticated,
        disposable=True,
        fixture_name=_FIXTURE,
        request=request,
    ) as session:
        guarded = cast(
            RawPKCS11, SessionObjectGuard(session.raw, session=session.sh, slot=session.slot_id)
        )
        yield _DisposableRawSession(
            guarded,
            session.sh,
            session.slot_id,
            bootstrap_call_counts=session.bootstrap_call_counts,
            profile_native_module=module,
        )
