"""What a user reads if a token refuses the login before the first test."""

from __future__ import annotations

from collections.abc import Sequence

from pkcs11_check.cli import _second_token
from pkcs11_check.cli._worker_targets import WorkerSet
from pkcs11_check.core.doctor_probe import TOKEN_NOT_INITIALIZED, LoginProbe


def login_refusal(probe: LoginProbe, slot: int) -> str | None:
    """Why no test could log in, so that none of them has to try the PIN again."""
    of_so = probe.status.startswith("so_")
    what, status = "SO PIN" if of_so else "PIN", probe.status.removeprefix("so_")
    said = f" ({probe.detail})" if probe.detail else ""
    if status == "pin_incorrect":
        next_step = "check --so-pin or P11TEST_SO_PIN" if of_so else "run `pkcs11-check doctor`"
        return f"{what} incorrect for slot {slot}{said} — {next_step}"
    if status == "pin_locked":
        next_step = "unlock the token first"
        if of_so:
            next_step += ", or remove --so-pin or P11TEST_SO_PIN to run the tests without it"
        why = said or " (too many wrong tries)"
        return f"{what} locked for slot {slot}{why} — {next_step}"
    if status == "pin_unusable":
        return f"{what} for slot {slot}: {probe.detail}"
    if probe.status == "token_not_recognized":
        return f"token in slot {slot}: {TOKEN_NOT_INITIALIZED}"
    return None


def refusals_of_workers(workers: WorkerSet | None) -> list[str]:
    """One text for each worker that was refused, so that all can be corrected at once."""
    texts = []
    for name, probe in workers.refused if workers is not None else ():
        assert workers is not None
        slot = workers.slot_of(name)
        why = login_refusal(probe, slot)
        if why is None:
            why = f"login probe {probe.status} for slot {slot} ({probe.detail})"
        elif not workers.is_tested(name):
            why = _second_token.refusal_text(why)
        texts.append(f"worker {name}: {why}")
    return texts


def in_short(texts: Sequence[str]) -> str:
    """The reasons in one line, without the advice."""
    return "; ".join(text.partition(" — ")[0] for text in texts)
