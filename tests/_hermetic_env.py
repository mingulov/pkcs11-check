"""Shared hermetic subprocess environment for probe tests.

Several meta-tests spawn a child interpreter (or pytest) to observe
collection/import behavior in isolation. Each child needs a minimal
environment: only ``PATH``/``SYSTEMROOT``/``LANG`` inherited, home
pointed at a caller-owned scratch dir, and caller-specific additions
(``PYTHONPATH``, data dir, bytecode flags) layered on top.

The home mapping is the subtle part: Windows ignores ``HOME`` for
home-dir resolution (``USERPROFILE``, else ``HOMEDRIVE``+``HOMEPATH``),
so pointing only ``HOME`` at the scratch dir still lets
``Path.home()`` raise — or escape the sandbox — at import of
``pkcs11_check.testcases.data``. Both variables always point at the
scratch dir here, on every platform (``USERPROFILE`` is inert on
POSIX).
"""

from __future__ import annotations

import os
from collections.abc import Mapping

#: Host variables a probe child is allowed to inherit. Everything else —
#: credentials, CI flags, outer ``PKCS11_CHECK_*`` settings — stays out.
_BASE_INHERIT = ("PATH", "SYSTEMROOT", "LANG")


def hermetic_subprocess_env(
    home: str | os.PathLike[str],
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build the child environment for a probe subprocess.

    ``home`` becomes both ``HOME`` and ``USERPROFILE``; ``extra`` adds
    (or overrides) caller-specific keys such as ``PYTHONPATH``.
    """
    env = {key: os.environ[key] for key in _BASE_INHERIT if key in os.environ}
    home_str = os.fspath(home)
    env["HOME"] = home_str
    env["USERPROFILE"] = home_str
    if extra:
        env.update(extra)
    return env
