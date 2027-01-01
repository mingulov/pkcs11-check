"""Which test a process runs now. Without pytest, because helper processes import this too."""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    import pytest


class Running:
    """What this process does now."""

    #: The test. A fixture that every test uses looks here and not at ``request.node``: for each
    #: ``request`` pytest makes a fixture of its own, which costs more than most fixtures do.
    test: ClassVar[pytest.Item | None] = None
