"""Fail closed outside the fixed reviewed disposable-software worker."""

from collections.abc import Iterator
from pathlib import Path

import pytest

from pkcs11_check.core.characterization.disposable_owner_worker import (
    current_admission,
    owner_session,
)
from pkcs11_check.fixtures import RawSession

_HOLD = "disposable characterization has not been admitted for this target"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Block before setup, even when this subtree was explicitly selected."""
    if current_admission() is not None:
        return
    root = Path(__file__).parent.resolve()
    for item in items:
        if Path(item.path).resolve().is_relative_to(root):
            item.add_marker(pytest.mark.skip(reason=_HOLD))


@pytest.fixture
def p11_characterization_disposable_session() -> Iterator[RawSession]:
    """Never infer disposable authorization from an environment variable or module name."""
    if current_admission() is None:
        pytest.skip(_HOLD)
    with owner_session() as session:
        yield session
