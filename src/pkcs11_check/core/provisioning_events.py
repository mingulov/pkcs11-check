"""How the tests of a run got their keys and objects, counted for the coverage report.

This module needs nothing else. The plugin reads it after each test of each pytest run in the
environment, also in projects that have nothing to do with PKCS#11, so it must not load the
helpers that provide the keys, nor ``cryptography``.
"""

from __future__ import annotations

from dataclasses import dataclass

#: In the place of the class of an object: the command of the user loaded no key. The method is
#: then the reason, such as "ended with exit code 1".
EXTERNAL_FAILED = "external_failed"

#: Likewise: the module refused the usual template of a key and took another form of it. The
#: method says which call, what was changed and what the usual template was refused with.
OTHER_FORM = "other_form"


@dataclass(frozen=True)
class ProvisioningEvent:
    obj_class: str  # "secret" | "private" | "public" | "cert" | "data" | "import"
    method: str  # "ran_via_create" | "ran_via_unwrap" | "ran_via_external" | "skipped_no_path"
    # | "refused_import"


_events: list[ProvisioningEvent] = []


def record_provisioning_event(obj_class: str, method: str) -> None:
    """Note one event of the current test."""
    _events.append(ProvisioningEvent(obj_class, method))


def get_provisioning_events() -> list[ProvisioningEvent]:
    """Return a copy of the current event list."""
    return list(_events)


def clear_provisioning_events() -> None:
    """Clear all accumulated provisioning events."""
    _events.clear()
