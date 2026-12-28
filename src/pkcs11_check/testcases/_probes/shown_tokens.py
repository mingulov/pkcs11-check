"""Child probe: which tokens does the module show with this configuration?

Only questions are asked: ``C_GetSlotList`` and ``C_GetTokenInfo``. The child prints a line
``TOKEN:<digest>`` for each token, with an empty digest if it has neither a label nor a serial
number, and ``END`` if every question had an answer.
"""

from __future__ import annotations

import hashlib
from typing import Any

from pkcs11_check.core.target_binding import read_token
from pkcs11_check.raw.bootstrap import UnconfirmedSlotListError, get_slot_ids
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import CKR_TOKEN_NOT_PRESENT, CKR_TOKEN_NOT_RECOGNIZED
from pkcs11_check.testcases._probes.session import Level, ProbeContext, probe_main

_MEMBERS = ("label", "serialNumber", "manufacturerID", "model")
_NO_TOKEN = {int(CKR_TOKEN_NOT_PRESENT), int(CKR_TOKEN_NOT_RECOGNIZED)}


def show(ctx: ProbeContext, _extra: dict[str, Any]) -> None:
    try:
        slots = get_slot_ids(ctx.raw)
    except (CkrAssertionError, UnconfirmedSlotListError):
        return
    for slot in slots:
        token = read_token(ctx.raw, slot, with_slot_info=False)
        if set(token.token_ckrs) <= _NO_TOKEN:
            continue
        if token.changed or any(token.token_ckrs):
            return
        # Not token.identity: it does without a text that is not filled up with blanks.
        texts = [token.first.get(member, b"") for member in _MEMBERS]
        named = any(text.strip(b" \0") for text in texts[:2])
        print(f"TOKEN:{hashlib.sha256(b'|'.join(texts)).hexdigest() if named else ''}")
    print("END", flush=True)


def read_answer(returncode: int, out: str) -> list[str] | None:
    """The digests in the order of the slots; ``None`` if the module did not say."""
    lines = out.splitlines()
    if returncode == 0 and any(line.startswith("SETUP_XFAIL:C_Initialize") for line in lines):
        return []  # it does not start with this configuration
    if returncode != 0 or "END" not in lines:
        return None
    return [line.removeprefix("TOKEN:") for line in lines if line.startswith("TOKEN:")]


def main() -> None:
    probe_main(show, level=Level.INIT, bad_arguments=False)


if __name__ == "__main__":
    main()
