"""Import a test module that skips itself as a whole when its vector files are not there."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

import pkcs11_check.testcases
from pkcs11_check.testcases.acvp import acvp_loader

_TESTCASES = Path(pkcs11_check.testcases.__file__).parent


def load_vector_module(name: str) -> ModuleType:
    """The module *name* below ``testcases``, with no vectors in it, also when they are there.

    It gets a name of its own, so a later normal import still sees the real files, or skips.
    """
    own = "without_vectors_" + name.replace(".", "_")
    path = _TESTCASES.joinpath(*name.split(".")).with_suffix(".py")
    spec = importlib.util.spec_from_file_location(own, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    nothing: Any = lambda *_args, **_kwargs: []  # noqa: E731 -- one value for the three patches
    with (
        mock.patch.object(acvp_loader, "ACVP_AVAILABLE", True),
        mock.patch.object(acvp_loader, "load_acvp_vectors", nothing),
        mock.patch.dict(sys.modules, {own: module}),
    ):
        spec.loader.exec_module(module)
    return module
