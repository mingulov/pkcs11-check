"""Skip a test when the module does not offer the mechanism it is about.

The decision reads only what the module states: its mechanism list and the flags of
C_GetMechanismInfo. How a refused call is judged belongs to the classification helpers.
The marker ``needs_mechanism`` is something else: the plugin reads it before the setup.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Any

import pytest

from pkcs11_check.raw.api import mechanism_flag_name


def needs_mechanism(name: str) -> Callable[[Any], Any]:
    """Decorator that skips the test if the mechanism is not supported."""

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            rs = kwargs.get("p11_raw_session")
            if rs is not None and not rs.has_mechanism(name):
                pytest.skip(f"{name} not supported")
            return func(*args, **kwargs)

        return wrapper

    return decorator


def skip_unless_mechanism(rs: Any, name: str) -> None:
    if not rs.has_mechanism(name):
        pytest.skip(f"{name} not supported")


def skip_unless_mechanism_flag(
    rs: Any,
    mechanism: str | int,
    flag: int,
    *,
    on_missing_flag: Callable[[str, int, int], None] | None = None,
) -> None:
    """Skip the test unless *mechanism* advertises *flag* in C_GetMechanismInfo.

    A missing operation flag is the module declaring it does not expose that
    operation for that mechanism -- a genuine capability absence, the one
    sanctioned skip category. The metadata deviation itself is recorded once by
    test_mech_flags.py::test_expected_flags_present.
    """
    if rs.has_mechanism_flag(mechanism, flag):
        return
    from pkcs11_check.raw.metadata_std import MECHANISM_NAMES

    name = (
        MECHANISM_NAMES.get(int(mechanism), str(mechanism))
        if isinstance(mechanism, int)
        else mechanism
    )
    if on_missing_flag is not None and isinstance(mechanism, int):
        on_missing_flag(name, int(mechanism), flag)
    pytest.skip(f"Mechanism {name} lacks required capability {mechanism_flag_name(flag)}")
