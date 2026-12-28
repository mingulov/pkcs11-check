"""C_CreateObject availability conformance test (Phase 3 — provisioning).

Records, once per object class, whether the module takes any object of that
class with ``C_CreateObject``.  On a module where ``C_CreateObject`` is absent or explicitly
prohibited, this single ``honest_deviation`` xfail replaces the thousands of
silent skips that would otherwise accumulate across the key-injection suite.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import xfail_as
from pkcs11_check.testcases._announced_sizes import outside
from pkcs11_check.testcases._provisioning import profile_for

pytestmark = pytest.mark.provisioning


@pytest.mark.parametrize("obj_class", ["secret", "private", "public", "cert", "data"])
def test_create_object_available(p11_raw_session: Any, obj_class: str) -> None:
    """Record C_CreateObject availability for *obj_class* as a single finding.

    Sends the usual objects of the class (``secret``, ``private``, ``public``,
    ``cert``, or ``data``) until the module takes one, which is a clean pass: a
    token need not have every type of key.  If it takes none, a single
    ``honest_deviation`` xfail names each type and its code, making the
    provisioning-skip reason visible instead of leaving it implicit across many
    downstream skips.
    """
    profile = profile_for(p11_raw_session)
    verdict = profile.create_verdict(obj_class)
    if verdict in ("create_absent", "create_prohibited"):
        refusals = profile.refusals(obj_class)
        never = [outside(p11_raw_session, each.exc) for each in refusals]
        if refusals and all(never):
            pytest.skip(f"no usual {obj_class} object fits the token: {'; '.join(map(str, never))}")
        answers = ", ".join(map(str, refusals))
        xfail_as(
            "honest_deviation",
            kind="policy",
            label=f"C_CreateObject:{obj_class}",
            operation="C_CreateObject",
            summary=f"C_CreateObject not available for {obj_class} objects ({verdict}: {answers})",
        )
