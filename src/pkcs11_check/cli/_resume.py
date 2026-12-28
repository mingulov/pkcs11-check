"""Whether ``--resume`` asks for the run that the state file holds."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from pkcs11_check.core._run_state import moved_units_hint
from pkcs11_check.core._run_units import FileRunState
from pkcs11_check.core.nodeids import normalize_nodeid

_OPTIONS = ("isolation", "match", "category", "marker")
_FLAGS = ("skip_slow", "only_slow")
_MOST = 5


def choice_of_run(
    *, isolation: str, targets: Sequence[str] | None, **chosen: Any
) -> dict[str, Any]:
    """What decides which tests a run has, for its state file."""
    return {
        "isolation": isolation,
        "files": sorted(_absolute(targets or ())),
        **{name: chosen.get(name) or None for name in _OPTIONS[1:]},
        **{name: bool(chosen.get(name)) for name in _FLAGS},
    }


def _absolute(targets: Sequence[str]) -> set[str]:
    """The names of ``targets`` in any folder: the same command can come from another one."""
    split = (target.partition("::") for target in targets)
    return {normalize_nodeid(os.path.abspath(path)) + mark + test for path, mark, test in split}


def why_not_the_saved_run(
    state: FileRunState, now: Mapping[str, Any], *, tests: Path | None = None
) -> str | None:
    """Say how the command differs from the saved run, or return None.

    A command without files continues the saved run, whatever files that had. ``tests`` is the
    folder of the tests of this installation.
    """
    if tests is not None and (elsewhere := _of_another_installation(state, now, tests)):
        return (
            f"is of another installation of pkcs11-check, which ran {elsewhere}; "
            "start again without --resume"
        )
    differs = _other_files(state, now["files"]) if now["files"] else []
    if (saved := state.choice) is not None:  # else the fingerprint notices other options
        for name in _OPTIONS:
            if saved.get(name) != now[name]:
                before, after = (
                    f"--{name} {each[name]}" if each.get(name) else f"no --{name}"
                    for each in (saved, now)
                )
                differs.append(f"used {before} (now {after})")
        for name in _FLAGS:
            if bool(saved.get(name)) != now[name]:
                option = "--" + name.replace("_", "-")
                differs.append(f"used no {option}" if now[name] else f"used {option} (now without)")
    if not differs:
        return None
    return (
        f"is of another run, which {' and '.join(differs)}; {moved_units_hint(state.units)}"
        "repeat the saved command, or start again without --resume"
    )


def as_saved(units: Sequence[str], saved: Sequence[str]) -> list[str]:
    """``units`` in the order and with the spelling of the saved run.

    The state file names each unit as the first command did, for example with a relative path.
    """
    spelling = {name: unit for unit in saved for name in _absolute([unit])}
    place = {unit: number for number, unit in enumerate(saved)}
    named = [spelling.get(name, unit) for unit in units for name in _absolute([unit])]
    return sorted(named, key=lambda unit: place.get(unit, len(place)))


def _of_another_installation(
    state: FileRunState, now: Mapping[str, Any], tests: Path
) -> str | None:
    """A test file that belongs to pkcs11-check, but not to this one. The user named none."""
    if now["files"] or (state.choice is not None and state.choice.get("files")):
        return None
    here = normalize_nodeid(str(tests.absolute())) + "/"
    for unit in sorted(_absolute(state.units)):
        file = unit.partition("::")[0]
        if "/pkcs11_check/testcases/" in file and not file.startswith(here):
            return file
    return None


def _other_files(state: FileRunState, given: Sequence[str]) -> list[str]:
    if state.choice is not None:
        saved = set(state.choice.get("files") or ())
        if not saved:
            return ["ran all test files (now only some)"]
        only_saved, only_given = saved - set(given), set(given) - saved
    else:  # A state from an earlier release has only its units.
        saved = {unit.partition("::")[0] for unit in _absolute(state.units)}
        files = {target.partition("::")[0] for target in given}
        only_saved = {file for file in saved if not any(_is_in(file, each) for each in files)}
        only_given = {each for each in files if not any(_is_in(file, each) for file in saved)}
    return [
        f"{which} {', '.join(sorted(names)[:_MOST])}"
        + (f" and {len(names) - _MOST} more" if len(names) > _MOST else "")
        for which, names in (("also ran", only_saved), ("did not run", only_given))
        if names
    ]


def _is_in(file: str, target: str) -> bool:
    return PurePosixPath(file).is_relative_to(target)
