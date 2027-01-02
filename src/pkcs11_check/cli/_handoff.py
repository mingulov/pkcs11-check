"""What `test` tells `ci` about its checks before the first test: which token, or why none ran.

`ci` gives the same file to its phases with the hidden option ``--handoff``. The first run
writes the token that it confirmed. A later one, that of the profile, has to find the same token
before it sends a PIN. The file has no PIN and no name of a token, only a digest.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pkcs11_check.core.preflight import CapabilityManifest

#: The class of an error at the begin of `CapabilityManifest.error` -> what was wrong.
_ERRORS = {
    "IndexError": "slot",
    "TargetSelectionError": "slot",
    "OSError": "library",
    "FileNotFoundError": "library",
    "AttributeError": "symbols",
    "RuntimeError": "start",
}


NO_IDENTITY = "cannot be recognized again: its label and serial number are no valid text"


@dataclass(frozen=True)
class Problem:
    """Why no test ran. ``kind`` chooses the advice, ``message`` is for the user."""

    kind: str
    message: str


class Handoff:
    """The file of ``--handoff``. Without the option nothing is read or written."""

    def __init__(self, path: Path | None) -> None:
        self._path = path

    def __bool__(self) -> bool:
        return self._path is not None

    def option(self) -> list[str]:
        return [f"--handoff={self._path}"] if self._path is not None else []

    def confirm(self, module: Path, manifest: CapabilityManifest) -> None:
        """Note the token, or raise `ValueError` if an earlier run noted another one."""
        if self._path is None:
            return
        if manifest.selected_slot_id is None or manifest.target_identity is None:
            raise ValueError(f"the token in slot {manifest.slot_index} {NO_IDENTITY}")
        target = {
            "module": str(module.resolve()),
            "slot": manifest.slot_index,
            "slot_id": manifest.selected_slot_id,
            "identity": manifest.target_identity,
        }
        if self._path.exists() and self.target() != target:
            raise ValueError("this is not the token that the tests ran on; no PIN was sent")
        self._write(target=target)

    def refuse(self, kind: str, message: str, worker: object = None) -> None:
        """Note why the run ends here. ``worker`` is the one whose token is the reason."""
        if self._path is not None:
            named = message if worker is None else f"worker {worker}: {message}"
            self._write(problem={"kind": kind, "message": named})

    def refuse_manifest(self, manifest: CapabilityManifest, worker: object = None) -> None:
        """The same for a look at the module that failed."""
        name, _, text = str(manifest.error).partition(": ")
        if manifest.status == "error" and name.isidentifier() and text:
            self.refuse(_ERRORS.get(name, "call"), text, worker)
        else:
            self.refuse(manifest.status, str(manifest.error), worker)

    def target(self) -> dict[str, Any] | None:
        found = self._read().get("target")
        return found if isinstance(found, dict) else None

    def problem(self) -> Problem | None:
        found = self._read().get("problem")
        return Problem(str(found["kind"]), str(found["message"])) if found else None

    def _read(self) -> dict[str, Any]:
        try:
            content = json.loads(self._path.read_text(encoding="utf-8")) if self._path else {}
        except (OSError, ValueError):
            return {}
        return content if isinstance(content, dict) else {}

    def _write(self, **changes: Any) -> None:
        assert self._path is not None
        content = json.dumps({**self._read(), **changes}, sort_keys=True)
        self._path.write_text(content + "\n", encoding="utf-8")
