"""A ``pytest`` that is loaded only when something uses it.

A helper process runs one probe and no tests. Many of the modules that it shares with the tests
import pytest for ``pytest.skip`` and the like, which a probe does not call. Loading pytest with
all its parts takes longer than the whole probe.
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
from collections.abc import Callable
from types import ModuleType
from typing import Any

_NAME = "pytest"


def _plain_fixture(function: Callable[..., Any] | None = None, **_: Any) -> Any:
    """``pytest.fixture`` where no test will ever ask for the fixture."""
    return function if function is not None else lambda given: given


class _LazyPytest(ModuleType):
    fixture = staticmethod(_plain_fixture)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):  # the import statement asks for some of these
            raise AttributeError(name)
        if sys.modules.get(_NAME) is self:
            del sys.modules[_NAME]
        return getattr(importlib.import_module(_NAME), name)


def load_pytest_on_first_use() -> None:
    """Put a stand-in for pytest in its place, unless this process has pytest already."""
    if _NAME in sys.modules:
        return
    spec = importlib.util.find_spec(_NAME)
    if spec is None:
        return
    module = _LazyPytest(_NAME)
    module.__spec__ = spec
    sys.modules[_NAME] = module
