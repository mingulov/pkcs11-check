"""Public session-object probes require explicit owner-profile admission."""

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

import pytest

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.characterization.disposable_admission import AdmissionError, config_admission
from pkcs11_check.core.loader import P11Module
from pkcs11_check.fixtures import RawSession, _open_raw_session, _record_fixture_cleanup
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import close_session_quietly
from pkcs11_check.raw.recipes import consume_session_reopen_request, get_session_info
from pkcs11_check.raw.types_std import (
    CKF_RW_SESSION,
    CKF_SERIAL_SESSION,
    CKR_OK,
    CKS_RO_PUBLIC_SESSION,
)
from pkcs11_check.testcases.characterization_disposable._session_guard import SessionObjectGuard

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
    for item in items:
        if Path(item.path).resolve().is_relative_to(root):
            item.add_marker(pytest.mark.skip(reason=_HOLD))


@pytest.fixture
def p11_characterization_disposable_session(request: pytest.FixtureRequest) -> Iterator[RawSession]:
    """Fresh no-login RO session; never reuse or escalate a provider session."""
    if not _accepted(request.config):
        pytest.skip(_HOLD)
    # Do not resolve the provider fixture until after the explicit guard.
    cfg: P11TestConfig = request.getfixturevalue("p11_config")
    if (
        cfg.destructive
        or cfg.allow_external_provision
        or cfg.external_provision_cmd
        or cfg.key_inject != "off"
        or cfg.wrap_key_value is not None
        or (cfg.pin is not None and cfg.pin.get_secret_value())
        or (cfg.so_pin is not None and cfg.so_pin.get_secret_value())
    ):
        raise AdmissionError(
            "Disposable profile cannot use credentials, provisioning, or destructive options."
        )
    module: P11Module = request.getfixturevalue("p11_module")
    # §2.6.1: RO restricts token objects, not public session objects. Avoid
    # generic reinit/recovery and do not call Login or Logout.
    raw, sh, slot_id, logged_in = _open_raw_session(module, cfg, public_only=True)
    try:
        info = get_session_info(raw, sh)
        if (
            logged_in
            or info["slot_id"] != slot_id
            or info["state"] != CKS_RO_PUBLIC_SESSION
            or bool(info["flags"] & CKF_RW_SESSION)
            or not info["flags"] & CKF_SERIAL_SESSION
        ):
            raise AdmissionError(
                "The disposable profile did not get the selected public RO serial session."
            )
        bootstrap = dict(raw.call_log)
        raw.reset_call_log()
        raw.reset_used_mechanisms()
        guarded = cast(RawPKCS11, SessionObjectGuard(raw, session=sh, slot=slot_id))
        yield _DisposableRawSession(
            guarded,
            sh,
            slot_id,
            bootstrap_call_counts=bootstrap,
            profile_native_module=module,
        )
    finally:
        # Recipes may request a reopen after a dangling operation. This
        # function-scoped session always closes; never carry such a request.
        consume_session_reopen_request()
        try:
            rv = close_session_quietly(raw, sh)
        except Exception:
            _record_fixture_cleanup("close_session", None, fixture_name=_FIXTURE)
            raise
        _record_fixture_cleanup("close_session", rv, fixture_name=_FIXTURE)
        if rv != CKR_OK:
            raise RuntimeError("Could not confirm closure of the disposable case session.")
