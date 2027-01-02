"""The keys that a file keeps for all its tests, and gives back when the token needs the room.

A small token has room for a few objects only. The refusal of one more says nothing about the
key that a test wants, as long as this file holds others that the test does not use.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Self

from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._signature_schemes import Signer, SigningKey


def _handles(kept: Any) -> set[int]:
    """The keys among what a `Signer` keeps: a `SigningKey`, or a tuple of handles and values."""
    parts = (kept.sign, kept.verify) if isinstance(kept, SigningKey) else kept
    return {each for each in parts if isinstance(each, int) and not isinstance(each, bool)}


class KeptKeys(Signer):
    """A `Signer` that destroys the keys of earlier tests if there is no room for a new one."""

    def __init__(self) -> None:
        super().__init__()
        #: What the test that runs now has asked for.
        self._in_use: set[object] = set()

    def use(self, rs: Any, session: Callable[[], object]) -> Self:
        self._in_use.clear()
        return super().use(rs, session)

    def _once(self, kind: object, make: Callable[[], Any]) -> Any:
        self._in_use.add(kind)
        try:
            return super()._once(kind, make)
        except CkrAssertionError as exc:
            if exc.rv not in NO_ROOM_RVS or not self.give_back():
                raise
        del self._made[kind]
        return super()._once(kind, make)

    def give_back(self) -> bool:
        """Destroy the keys that this test does not use. False if there are none."""
        if self._session() != self._kept_for:
            return False  # they went with their session, and others may have their handles
        idle = [kind for kind, kept in self._made.items() if kept and kind not in self._in_use]
        for kind in idle:
            for handle in _handles(self._made.pop(kind)):
                destroy_quietly(self.rs.raw, self.rs.sh, handle)
        self._signatures.clear()  # some were made with these keys
        return bool(idle)
