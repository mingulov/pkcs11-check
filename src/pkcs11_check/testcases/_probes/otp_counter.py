"""Child probe: another application makes one-time passwords with the HOTP key of a test.

The test gives the label of the key, how many passwords to make and, for work at the same time,
a folder. Then this process writes ``ready`` there and begins when it finds ``go``.
It prints one line, ``RESULT:{...}``, with the passwords in their order.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.pack import attr_bytes, template
from pkcs11_check.raw.recipes import find_objects
from pkcs11_check.raw.types_std import CKA_LABEL, CKR_OK
from pkcs11_check.testcases._hotp import sign
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main


def passwords(raw: Any, session: int, key: int, count: int) -> dict[str, Any]:
    """Ask for ``count`` of them, a few seconds at most, and keep the first refusal too.

    A token may be busy with another process, so a refusal is not the end.
    """
    done: dict[str, Any] = {"values": [], "refused": None}
    until = time.monotonic() + stretched(3.0)
    for _ in range(count):
        if time.monotonic() > until:
            break
        function, rv, value = sign(raw, session, key)
        if rv == CKR_OK:
            done["values"].append((value or b"").decode("ascii", "replace"))
        elif done["refused"] is None:
            done["refused"] = [function, rv]
    return done


def _run_case(ctx: ProbeContext, extra: dict[str, Any]) -> None:
    assert ctx.sh is not None, "probe requires a session (Level.LOGIN)"
    label = template(attr_bytes(CKA_LABEL, str(extra["label"]).encode()))
    found = find_objects(ctx.raw, ctx.sh, label)
    result: dict[str, Any] = {"found": len(found)}
    if folder := extra.get("meet_in"):
        (Path(folder) / "ready").touch()
        until = time.monotonic() + stretched(10.0)
        while not (Path(folder) / "go").exists() and time.monotonic() < until:
            time.sleep(0.0001)
    if len(found) == 1:
        result |= passwords(ctx.raw, ctx.sh, found[0], int(extra["count"]))
    print("RESULT:" + json.dumps(result), flush=True)


if __name__ == "__main__":
    probe_main(_run_case, level=Level.LOGIN, bad_arguments=False)
