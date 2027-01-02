"""The pytest settings of the shipped tests: their own ones, never those of a project around.

Left alone, pytest looks for settings above every path in its command line, so also above the
module and the folder for the results. A ``pytest.ini`` or ``pyproject.toml`` there becomes its
root. If this package lies in another tree, a test is then named ``::test_x``, without its file.
If it lies in the same tree, ``addopts`` and the like apply to it, and tests can drop out.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from pkcs11_check.core.test_selection import get_testcases_root


def settings_for(targets: Iterable[str]) -> list[str]:
    """The options of pytest for a selection, the same for its collection and each test process.

    With a test file of the user among the ``targets``, the settings of their project apply.
    """
    shipped = get_testcases_root()
    files = (Path(target.partition("::")[0]).resolve() for target in targets)
    if not all(file.is_relative_to(shipped) for file in files):
        return []
    package = shipped.parent
    return [
        f"--config-file={Path(__file__).resolve().with_name('shipped_tests.ini')}",
        f"--rootdir={package}",
        f"--confcutdir={package}",
    ]
