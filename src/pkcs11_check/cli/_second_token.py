"""``--other-slot``: a second token of the module for the tests that use two slots at once.

It is looked up and tried like the tested one, once before the run. Its PINs are its own: no
PIN of the tested token is ever sent to it. In a run with several workers each worker has a
second token of its own, because no two test processes may use one token at the same time.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from pkcs11_check.core.preflight import CapabilityManifest
from pkcs11_check.core.second_token import (
    ENVIRONMENT,
    OTHER_PIN_ENV,
    OTHER_SLOT_ENV,
    OTHER_SO_PIN_ENV,
    SECOND_TOKEN_ENV,
    encode,
    split_selector,
)
from pkcs11_check.core.worker_config import WorkerConfigError, WorkerTarget

OPTION = "--other-slot"
HELP = (
    "A second token of the module for the tests that use two: a slot index or a PKCS#11 URI "
    "(its PIN: P11TEST_OTHER_PIN env)"
)
#: A test process of a run without a second token must not hear of one.
NONE: Mapping[str, str | None] = dict.fromkeys(ENVIRONMENT)


class SecondToken:
    """The second token of one target, from the settings to the test processes."""

    def __init__(self, target: WorkerTarget, pin: str | None, so_pin: str | None) -> None:
        #: Names it in messages, selects it, and has the environment of the tested one.
        self.target = target
        self.pin, self.so_pin = pin or None, so_pin or None
        self.manifest: CapabilityManifest | None = None

    @classmethod
    def beside(
        cls, tested: WorkerTarget | None, selector: str, pin: str | None, so_pin: str | None
    ) -> SecondToken:
        slot, uri = split_selector(selector)
        name = f"second token ({OPTION})" if tested is None else f"{tested.id} (second token)"
        target = WorkerTarget(
            name,
            slot=slot,
            uri=uri,
            env={} if tested is None else tested.env,
            independent=tested is not None and tested.independent,
        )
        return cls(target, pin, so_pin)

    @property
    def slot(self) -> int:
        assert self.manifest is not None
        return self.manifest.slot_index

    def require_another_than(self, tested: CapabilityManifest) -> None:
        """The run stops if this may be the tested token: every verdict would be wrong."""
        assert self.manifest is not None
        if self.manifest.selected_slot_id == tested.selected_slot_id:
            raise WorkerConfigError(
                f"{self.target.id}: this is the slot that the run tests; give another one"
            )
        own = self.manifest.target_identity
        if not own or (own == tested.target_identity and not self.target.independent):
            raise WorkerConfigError(
                f"{self.target.id}: it cannot be told apart from the tested token by its label, "
                "serial number, manufacturer and model; give the second token a label of its own"
            )

    @property
    def selector(self) -> str:
        return self.target.uri if self.target.uri is not None else str(self.target.slot)

    def given(self) -> dict[str, str | None]:
        """What the user gave, for the environment of the test processes."""
        return {
            OTHER_SLOT_ENV: self.selector,
            OTHER_PIN_ENV: self.pin,
            OTHER_SO_PIN_ENV: self.so_pin,
            SECOND_TOKEN_ENV: None,
        }

    def changes(self, module: Path) -> dict[str, str | None]:
        """The same with the token that the checks before the run found."""
        assert self.manifest is not None
        raw_id, identity = self.manifest.selected_slot_id, self.manifest.target_identity
        assert raw_id is not None and identity is not None
        binding = encode(module, self.selector, self.slot, raw_id, identity)
        return {**self.given(), SECOND_TOKEN_ENV: binding}

    def description(self) -> dict[str, Any]:
        """For ``results.json``; like that of the tested token it has no label or serial number."""
        by = "slot" if self.target.uri is None else "uri"
        return {"slot_index": self.slot, "selected_by": by}

    def summary(self) -> str:
        pin = "with its own PIN" if self.pin else "without a PIN, so nobody logs in there"
        return f"Second token: slot {self.slot}, {pin}"


def refusal_text(text: str) -> str:
    """The text about a refused PIN, with the names of the settings for the second token."""
    for of_tested, of_second in (
        ("--so-pin or P11TEST_SO_PIN", OTHER_SO_PIN_ENV),
        ("run `pkcs11-check doctor`", f"check {OTHER_PIN_ENV}"),
    ):
        text = text.replace(of_tested, of_second)
    return text


def put(values: Mapping[str, str | None]) -> None:
    """Set these variables of this process; None removes one."""
    for name, value in values.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value


@contextmanager
def only_its_pins(second: SecondToken) -> Iterator[None]:
    """The PINs of the second token in the place of those of the tested one."""
    pins = {"P11TEST_PIN": second.pin, "P11TEST_SO_PIN": second.so_pin}
    before = {name: os.environ.get(name) for name in pins}
    try:
        put(pins)
        yield
    finally:
        put(before)
