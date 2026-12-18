"""Fail closed until a reviewed disposable-software admission path is available."""

from pathlib import Path

import pytest

_HOLD = "disposable characterization has not been admitted for this target"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Block before setup, even when this subtree was explicitly selected."""
    root = Path(__file__).parent.resolve()
    for item in items:
        if Path(item.path).resolve().is_relative_to(root):
            item.add_marker(pytest.mark.skip(reason=_HOLD))


@pytest.fixture
def p11_characterization_disposable_session() -> None:
    """Never infer disposable authorization from an environment variable or module name."""
    pytest.skip(_HOLD)
