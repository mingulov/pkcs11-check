"""A PIN of the token that a test has changed and has not set back yet.

A test process can end between the two (crash, time limit, Ctrl-C), and a token can refuse its
old PIN. Every later login would then be a wrong try, and a few of them lock a real token. So a
test process writes down what the PIN is before it changes it, and removes that when the old PIN
is back. If the text is still there when the process has ended, the run starts no other process
and ends with this text.

The same holds if the token refuses the PIN of the common login after it had accepted it
(``refused``): something else has changed the PIN or locked it.

The command chooses the name of a private folder for its run. The first text makes the folder,
so most runs have none. Only the user of the run can read it. The text may name the PIN that this
program made. It never contains one that the user gave.

A test process can also leave a ``remark`` there, which the end of the run says and which changes
nothing else.
"""

from __future__ import annotations

import os
import tempfile
import uuid
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path

from pkcs11_check.core.provider_workers import WORKER_ENV

FOLDER_ENV = "PKCS11_CHECK_PIN_FOLDER"
#: Set by the command if its own login before the tests was good.
ACCEPTED_ENV = "PKCS11_CHECK_PIN_ACCEPTED"

_STOP = "stop"  # no worker name: those are the names of the texts, with a suffix
_REMARKS = "remarks"
_stopped: str | None = None
_accepted = False


def _file(env: Mapping[str, str]) -> Path | None:
    folder = env.get(FOLDER_ENV)
    return Path(folder, f"{env.get(WORKER_ENV, 'run')}.txt") if folder else None


# --- in a test process ---


def note(text: str) -> None:
    """Say what the PIN is if this process ends now. An error here comes before the change."""
    if (path := _file(os.environ)) is not None:
        path.parent.mkdir(mode=0o700, exist_ok=True)
        new = path.with_suffix(".new")
        new.write_text(text, encoding="utf-8")
        new.replace(path)


def clear() -> None:
    """The PIN is the configured one."""
    if (path := _file(os.environ)) is not None:
        path.unlink(missing_ok=True)


def give_up(text: str) -> None:
    """The PIN stays another one: no test after the running one may log in."""
    global _stopped
    note(text)
    _stopped = text


def accepted() -> None:
    """The common login was good with the configured PIN."""
    global _accepted
    _accepted = True


def refused(answer: str, test: str | None) -> None:
    """The token said ``answer`` about the PIN of the common login.

    Before a good login the PIN may just be a wrong one of the user. The command has looked at
    that, so nothing is decided here.
    """
    if _stopped is None and (_accepted or os.environ.get(ACCEPTED_ENV) == "1"):
        give_up(
            f"The token refuses the configured PIN now: C_Login returned {answer}"
            f"{f' before {test}' if test else ''}. It had accepted this PIN before in this run. "
            "The run stops, because each further login could be a wrong try, and a few of them "
            "lock a token. Look at the token before the next run"
        )


def why_stopped() -> str | None:
    """The reason for pytest. The command says the whole text at the end, and only there."""
    if _stopped is None or _file(os.environ) is None:
        return _stopped
    return "the token does not take the configured PIN; the end of the run says more"


def remark(text: str) -> bool:
    """Something that the end of the run has to say. False if there is no command that does it."""
    if (path := _file(os.environ)) is None:
        return False
    with suppress(OSError):
        path.parent.mkdir(mode=0o700, exist_ok=True)
        with path.with_name(_REMARKS).open("a", encoding="utf-8") as file:
            file.write(f"{' '.join(text.split())}\n")
        return True
    return False


# --- in the process that starts the test processes ---


def new_folder() -> Path:
    """A name that nobody can guess; the folder itself comes with the first text."""
    return Path(tempfile.gettempdir(), f"pkcs11-check-pins-{uuid.uuid4().hex}").absolute()


def process_ended(env: Mapping[str, str]) -> None:
    """Call it after each test process. ``env`` is the environment of that process."""
    if (path := _file(env)) is not None and path.exists():
        path.with_name(_STOP).touch()


def run_is_over(env: Mapping[str, str]) -> bool:
    """Whether no further test process may start, in any worker."""
    path = _file(env)
    return path is not None and path.with_name(_STOP).exists()


def left(folder: Path) -> list[str]:
    """What is to be told to the user, by worker."""
    return [
        path.read_text(encoding="utf-8")
        if path.stem == "run"
        else f"worker {path.stem}: {path.read_text(encoding='utf-8')}"
        for path in sorted(folder.glob("*.txt"))
    ]


def remarks(folder: Path) -> list[str]:
    """Each only once, whoever said it."""
    try:
        text = (folder / _REMARKS).read_text(encoding="utf-8")
    except OSError:
        return []
    return list(dict.fromkeys(text.splitlines()))


__all__ = [
    "ACCEPTED_ENV",
    "FOLDER_ENV",
    "accepted",
    "clear",
    "give_up",
    "left",
    "new_folder",
    "note",
    "process_ended",
    "refused",
    "remark",
    "remarks",
    "run_is_over",
    "why_stopped",
]
