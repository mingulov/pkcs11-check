"""Token objects of worker processes: the test removes what they leave.

A worker that is ended in a call that hangs, or at the time limit, cannot clean up. So the
labels of its objects begin with a tag that no other run has, and the test starts one more
process that removes the objects with this tag, and nothing else.
"""

from __future__ import annotations

import math
from types import TracebackType
from typing import Any, Self

from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.testcases._object_labels import new_tag
from pkcs11_check.testcases._probes.runner import run_probe, time_for_probes
from pkcs11_check.testcases._subprocess_preamble import pin_from_config

_SECONDS = stretched(60)


class TaggedObjects:
    """``with`` the workers inside. They tell by ``all_removed`` that nothing is left."""

    def __init__(self, p11_config: Any) -> None:
        self._config = p11_config
        self.tag = new_tag()
        self.all_removed = False

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        if not self.all_removed and not self._remove():
            note(
                f"token objects of this test may be left: their labels begin with {self.tag}, "
                "or are lost",
                ComplianceLevel.STANDARD,
            )

    def _remove(self) -> bool:
        """Whether the token has none of them any more."""
        p11_config, left = self._config, time_for_probes()
        child = run_probe(
            "remove_tagged_objects",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "tag": self.tag,
            },
            pin=pin_from_config(p11_config),
            timeout=_SECONDS if left is None else max(stretched(5), min(_SECONDS, math.ceil(left))),
            interface=getattr(p11_config, "interface", "auto"),
        )
        return child.returncode == 0 and "\nLEFT:0\n" in f"\n{child.stdout}"
