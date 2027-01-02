"""Prepare the independent targets of ``--worker-config`` for one isolated run.

The first target takes the place of ``--slot`` or ``--uri``: preflight, login check and
collection run on it exactly as in a run without workers. This module does the same
checks for the other targets and refuses a list whose targets are not separate or do
not offer the same capabilities. The result of a run must not depend on which worker
happened to run a file.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple

import typer

from pkcs11_check.cli import _second_token
from pkcs11_check.cli._handoff import NO_IDENTITY
from pkcs11_check.cli._second_token import SecondToken
from pkcs11_check.cli._selection import _opt_arg
from pkcs11_check.cli._target_options import _slot_is_explicit
from pkcs11_check.config import NOT_PIN_TEXT, is_pin_text
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.nodeids import testcases_tail
from pkcs11_check.core.preflight import CapabilityManifest, capability_identity_v1
from pkcs11_check.core.process_check import Begun, answers_of
from pkcs11_check.core.provider_workers import RunWorker
from pkcs11_check.core.second_token import ENVIRONMENT
from pkcs11_check.core.target_binding import encode_binding
from pkcs11_check.core.test_selection import duration_by_unit_from_results
from pkcs11_check.core.worker_config import WorkerConfigError, WorkerTarget, read_worker_config
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV

_PIN = "P11TEST_PIN"
_SO_PIN = "P11TEST_SO_PIN"
_HINT = "--worker-config"
#: The option for the report that has the times of the files.
PRIOR_RESULTS = typer.Option(
    "--prior-results",
    help="results.json of an earlier run: with several workers the files that were long in it "
    "start first. Without it, that of --output-file",
    rich_help_panel="Advanced",
)
#: Results of the login check after which no test may run. Any other result must at
#: least be the same for every target.
LOGIN_REFUSALS = frozenset(
    {
        "pin_incorrect",
        "pin_locked",
        "pin_unusable",
        "so_pin_incorrect",
        "so_pin_locked",
        "so_pin_unusable",
        "token_not_recognized",
        "crashed",
        "timeout",
        "target_unconfirmed",
    }
)

#: (target, its manifest file, its position in the list) -> the process that looks at it
Preflight = Callable[[WorkerTarget, Path, int], Begun[CapabilityManifest]]
#: (prepared target, changes to the environment, manifest file, who gets the process)
#: -> manifest
Recheck = Callable[
    ["PreparedTarget", Mapping[str, "str | None"], Path, Callable[[Any], None]],
    CapabilityManifest,
]
#: (prepared target, its PIN or "", its position in the list) -> the process that tries it
Login = Callable[["PreparedTarget", str, int], Begun[LoginProbe]]


@dataclass(frozen=True)
class PreparedTarget:
    """A target whose preflight succeeded."""

    target: WorkerTarget
    manifest: CapabilityManifest
    manifest_path: Path
    slot: int
    binding: str | None


class _Attempt(NamedTuple):
    """One login, on the token of ``name`` and in the environment of ``target``."""

    name: str
    target: WorkerTarget
    #: What the token says about itself, or None.
    token: str | None
    with_pin: bool
    begin: Callable[[], Begun[LoginProbe]]


def _rounds(attempts: Iterable[_Attempt], *, one_first: bool) -> list[list[_Attempt]]:
    """The attempts that may go at the same time, in the order of the list.

    Two that may be for one token never do: two wrong tries at once could lock it. A list can
    call the same token ``independent`` twice.
    """
    rounds: list[list[_Attempt]] = []
    for attempt in attempts:
        now = {each.token for each in rounds[-1]} if rounds else set()
        alone = not rounds or (one_first and len(rounds) == 1)
        if alone or attempt.token is None or now & {None, attempt.token}:
            rounds.append([])
        rounds[-1].append(attempt)
    return rounds


def _bind(target: WorkerTarget, module: Path, manifest: CapabilityManifest) -> str:
    if manifest.selected_slot_id is None or manifest.target_identity is None:
        if target.uri is None:
            raise WorkerConfigError(f"worker {target.id}: its token {NO_IDENTITY}")
        raise WorkerConfigError(f"worker {target.id}: uri did not resolve to a token")
    selector = target.uri or f"pkcs11:slot-id={manifest.selected_slot_id}"
    return encode_binding(
        selector, module, manifest.slot_index, manifest.selected_slot_id, manifest.target_identity
    )


def _difference(first: CapabilityManifest, other: CapabilityManifest) -> str | None:
    """Say what differs in anything that decides which tests run, or None."""
    if capability_identity_v1(first) == capability_identity_v1(other):
        return None
    if first.interface_version != other.interface_version:
        return "interface version"
    for what, ours, theirs in (
        ("mechanisms", first.mechanisms, other.mechanisms),
        ("functions", first.functions, other.functions),
    ):
        if names := sorted(set(ours) ^ set(theirs)):
            return f"{what}: {', '.join(names[:3])}{' and more' if len(names) > 3 else ''}"
    changed = sorted(
        name
        for name, info in first.mechanism_info.items()
        if other.mechanism_info.get(name) != info
    )
    return f"mechanism information: {', '.join(changed[:3]) or 'unknown'}"


class WorkerSet:
    """The targets one run uses, the first of them in the role of the only target."""

    def __init__(
        self,
        targets: Sequence[WorkerTarget],
        unused: Sequence[WorkerTarget] = (),
        *,
        bind_slots: bool = False,
    ) -> None:
        self.targets = tuple(targets)
        self.unused = tuple(unused)
        #: Whether each process confirms the token again also for a target that has a slot.
        self._bind_slots = bind_slots
        self.failed: str | None = None
        self._endings: dict[str, str] = {}
        self._told: set[str] = set()
        #: Each target whose login was refused, with the answer. No login follows after these.
        self.refused: list[tuple[str, LoginProbe]] = []
        self._accepted: list[bool] = []
        self._prepared: list[PreparedTarget] = []
        self._folder: Path | None = None
        self._saved: dict[str, str | None] = {}
        self._pins: dict[str, tuple[str | None, str | None]] = {}
        #: The second token of each target that has one, for the tests that use two slots.
        self.seconds: dict[str, SecondToken] = {}
        #: How long each test file took in an earlier run.
        self.prior_seconds: dict[str, float] = {}

    @property
    def first(self) -> WorkerTarget:
        return self.targets[0]

    @property
    def parallel(self) -> bool:
        return len(self.targets) > 1

    def summary(self) -> str:
        names = ", ".join(target.id for target in self.targets)
        unused = len(self.unused)
        more = f"; {unused} more listed, raise --workers to use them" if unused else ""
        return f"Workers: {len(self.targets)} ({names}){more}"

    def slots(self) -> str:
        """Where each worker looks; a URI can name a token, so it is not shown."""
        places = (
            f"{target.id} {'by its uri' if target.slot is None else target.slot}"
            for target in self.targets
        )
        return f"Slots: {', '.join(places)}"

    def describe_selection(self, selection: dict[str, object]) -> None:
        """Name the workers in the run block; one slot position does not describe them."""
        if self.parallel:
            selection.pop("slot_index", None)
            selection["workers"] = [target.id for target in self.targets]

    # -- environment ---------------------------------------------------------------

    def enter_environment(
        self,
        pin: str | None,
        so_pin: str | None,
        other: tuple[str | None, str | None] = (None, None),
    ) -> tuple[str | None, ...]:
        """Configure this process for the first target; return its PIN and SO PIN.

        ``other`` has the PINs for a second token without a variable of its own.
        A variable named by ``pin_env`` is taken out of the environment: a test process
        gets the PIN of its own target only.
        """
        shared = (
            pin if pin is not None else os.environ.get(_PIN),
            so_pin if so_pin is not None else os.environ.get(_SO_PIN),
        )
        for target in self.targets:
            own = []
            for name, common in zip((target.pin_env, target.so_pin_env), shared, strict=True):
                value = os.environ.get(name) if name else common
                if name and not value:
                    raise WorkerConfigError(f"worker {target.id}: {name} is not set")
                if name and not is_pin_text(value or ""):
                    raise WorkerConfigError(f"worker {target.id}: {name}: {NOT_PIN_TEXT}")
                own.append(value)
            self._pins[target.id] = (own[0], own[1])
            if target.other_slot is not None:
                self.seconds[target.id] = SecondToken.beside(
                    target, target.other_slot, *self._pins_of_second(target, other)
                )
        for which, what in enumerate(("a PIN", "an SO PIN")):
            having = [target.id for target in self.targets if self._pins[target.id][which]]
            if having and len(having) != len(self.targets):
                without = next(t.id for t in self.targets if t.id not in having)
                raise WorkerConfigError(
                    f"worker {having[0]} has {what} and worker {without} has none; the tests "
                    "that run would depend on the worker"
                )
        self._require_equal_seconds()
        for name in ENVIRONMENT:
            self._set(name, None)
        for target in (*self.targets, *self.unused):
            for name in target.pin_variables:
                if name not in (_PIN, _SO_PIN, *ENVIRONMENT):
                    self._set(name, None)
        for name in {name for target in self.targets for name in target.env}:
            self._saved.setdefault(name, os.environ.get(name))
        for name, value in self.first.env.items():
            self._set(name, value)
        return self._pins[self.first.id]

    @staticmethod
    def _pins_of_second(
        target: WorkerTarget, common: tuple[str | None, str | None]
    ) -> tuple[str | None, str | None]:
        own = []
        names = (target.other_pin_env, target.other_so_pin_env)
        for name, shared in zip(names, common, strict=True):
            value = os.environ.get(name) if name else shared
            if name and not value:
                raise WorkerConfigError(f"worker {target.id}: {name} is not set")
            if name and not is_pin_text(value or ""):
                raise WorkerConfigError(f"worker {target.id}: {name}: {NOT_PIN_TEXT}")
            own.append(value)
        return own[0], own[1]

    def _require_equal_seconds(self) -> None:
        """One worker runs the tests for two tokens; which one must not matter."""
        for what, having in (
            ("a second token", set(self.seconds)),
            ("a PIN for its second token", {n for n, s in self.seconds.items() if s.pin}),
            ("an SO PIN for its second token", {n for n, s in self.seconds.items() if s.so_pin}),
        ):
            if having and len(having) != len(self.targets):
                names = [target.id for target in self.targets]
                one = next(name for name in names if name in having)
                without = next(name for name in names if name not in having)
                raise WorkerConfigError(
                    f"worker {one} has {what} and worker {without} has none; the tests that run "
                    "would depend on the worker"
                )

    def restore_environment(self) -> None:
        for name, value in self._saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        self._saved.clear()

    def _set(self, name: str, value: str | None) -> None:
        self._saved.setdefault(name, os.environ.get(name))
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value

    def changes_for(self, target: WorkerTarget) -> dict[str, str | None]:
        """What to change in this process's environment for another target."""
        names = {name for each in self.targets for name in each.env}
        changes = {name: target.env.get(name, self._saved.get(name)) for name in names}
        # Always set or removed: this process holds the PIN of the first target, and a
        # wrong PIN can lock a token.
        changes[_PIN], changes[_SO_PIN] = self._pins[target.id]
        # The same for a second token: its place is known only after the checks.
        return {**changes, **_second_token.NONE}

    @contextmanager
    def _as(self, target: WorkerTarget) -> Iterator[None]:
        changes = self.changes_for(target)
        before = {name: os.environ.get(name) for name in changes}
        try:
            _second_token.put(changes)
            yield
        finally:
            _second_token.put(before)

    def endings(self) -> list[tuple[str, str]]:
        """The targets whose module died after its answer, each of them once."""
        new = [(name, died) for name, died in self._endings.items() if name not in self._told]
        self._told.update(self._endings)
        return new

    def _note_ending(self, name: str, answer: CapabilityManifest | LoginProbe) -> None:
        if answer.died_at_end is not None:
            self._endings.setdefault(name, answer.died_at_end)

    @property
    def pins_accepted(self) -> bool:
        """Whether every token that was tried took its PIN."""
        return bool(self._accepted) and all(self._accepted)

    # -- checks before the run -----------------------------------------------------

    def _ask[T](self, asked: Iterable[tuple[WorkerTarget, Callable[[], Begun[T]]]]) -> list[T]:
        """Ask several targets at the same time, each in its own environment."""

        def begun() -> Iterator[Begun[T]]:
            for target, begin in asked:
                with self._as(target):
                    check = begin()
                yield check

        return answers_of(begun())

    def preflight_others(
        self, module: Path, manifest: CapabilityManifest, path: Path, probe: Preflight
    ) -> CapabilityManifest:
        """Check every other target; return the first manifest that failed, else the given."""
        self._prepared = [self._ready(self.first, module, manifest, path)]
        self._folder = Path(tempfile.mkdtemp(prefix="pkcs11-check-workers-"))
        others = [
            (target, self._folder / f"{position}.json", position)
            for position, target in enumerate(self.targets[1:], start=1)
        ]
        answers = self._ask((each[0], partial(probe, *each)) for each in others)
        for (target, own_path, _), own in zip(others, answers, strict=True):
            self._note_ending(target.id, own)
            if own.status != "ok":
                self.failed = target.id
                return own
            ready = self._ready(target, module, own, own_path)
            for other in self._prepared:
                self._require_separate(other, ready)
            if difference := _difference(manifest, own):
                raise WorkerConfigError(
                    f"workers {self.first.id} and {target.id} do not offer the same "
                    f"capabilities ({difference}); the tests that run would depend on the worker"
                )
            self._prepared.append(ready)
        return self._look_up_seconds(module, manifest, probe)

    def _look_up_seconds(
        self, module: Path, manifest: CapabilityManifest, probe: Preflight
    ) -> CapabilityManifest:
        """Check the second tokens. No other worker may use one of them at the same time."""
        assert self._folder is not None
        used = list(self._prepared)
        first: SecondToken | None = None
        having = [
            (ready, second, (second.target, self._folder / f"{position}.json", position))
            for position, ready in enumerate(self._prepared, start=len(self.targets))
            if (second := self.seconds.get(ready.target.id)) is not None
        ]
        answers = self._ask((ready.target, partial(probe, *each)) for ready, _, each in having)
        for (ready, second, (_, path, _)), own in zip(having, answers, strict=True):
            self._note_ending(second.target.id, own)
            if own.status != "ok":
                self.failed = second.target.id
                return own
            second.manifest = own
            second.require_another_than(ready.manifest)
            other = PreparedTarget(second.target, own, path, own.slot_index, None)
            for each in used:
                self._require_separate(each, other)
            used.append(other)
            if first is None:
                first = second
            elif first.manifest and (difference := _difference(first.manifest, own)):
                raise WorkerConfigError(
                    f"{first.target.id} and {second.target.id} do not offer the same "
                    f"capabilities ({difference}); the results would depend on the worker"
                )
        return manifest

    def _ready(
        self, target: WorkerTarget, module: Path, manifest: CapabilityManifest, path: Path
    ) -> PreparedTarget:
        confirmed = target.uri is not None or self._bind_slots
        binding = _bind(target, module, manifest) if confirmed else None
        return PreparedTarget(target, manifest, path, manifest.slot_index, binding)

    @staticmethod
    def _require_separate(one: PreparedTarget, two: PreparedTarget) -> None:
        names = f"workers {one.target.id} and {two.target.id}"
        if (
            dict(one.target.env) == dict(two.target.env)
            and one.manifest.selected_slot_id == two.manifest.selected_slot_id
        ):
            raise WorkerConfigError(f"{names} use the same token; each worker needs its own")
        if one.target.independent or two.target.independent:
            return
        first, second = one.manifest.target_identity, two.manifest.target_identity
        if first is None or second is None or first == second:
            raise WorkerConfigError(
                f"{names} cannot be told apart by their token information; "
                "set independent = true if they really are separate tokens"
            )

    def check_logins(
        self, login: Login, first: LoginProbe | None = None, *, so_pin: bool = False
    ) -> LoginProbe | None:
        """Try each PIN once; return the first refusal and name its target in ``failed``.

        ``so_pin``: ``login`` also tries the SO PIN, which is in the environment then.

        ``first`` is the result of the first target when it was tried already. A result
        that does not stop an ordinary run (a login that every target answers with the
        same error) does not stop this one, but a difference does.

        One target is tried before all others, so that a PIN which is wrong for every token
        counts on one of them only.
        """
        attempts = []
        for position, ready in enumerate(self._prepared):
            pin, own_so_pin = self._pins[ready.target.id]
            tried = position == 0 and first is not None
            if not tried and (pin or (so_pin and own_so_pin)):
                begin = partial(login, ready, pin or "", position)
                token = ready.manifest.target_identity
                attempts.append(_Attempt(ready.target.id, ready.target, token, bool(pin), begin))
        for name, result in self._try(attempts, one_first=first is None):
            if first is None:
                first = result
            elif (first.status, first.detail) != (result.status, result.detail):
                answers = [f"{r.status} {r.detail}".strip() for r in (first, result)]
                raise WorkerConfigError(
                    f"workers {self.first.id} and {name} answer a login differently "
                    f"({answers[0]}; {answers[1]})"
                )
        if not self.refused:
            # Nobody compares these answers.
            list(self._try(self._attempts_of_seconds(login, so_pin=so_pin), one_first=True))
        return self.refused[0][1] if self.refused else None

    def _attempts_of_seconds(self, login: Login, *, so_pin: bool) -> list[_Attempt]:
        def start(second: SecondToken, own: PreparedTarget, position: int) -> Begun[LoginProbe]:
            with _second_token.only_its_pins(second):
                return login(own, second.pin or "", position)

        attempts = []
        for position, ready in enumerate(self._prepared, start=len(self.targets)):
            second = self.seconds.get(ready.target.id)
            if second is None or not (second.pin or (so_pin and second.so_pin)):
                continue
            assert second.manifest is not None
            own = PreparedTarget(second.target, second.manifest, Path(), second.slot, None)
            begin = partial(start, second, own, position)
            token = second.manifest.target_identity
            attempts.append(
                _Attempt(second.target.id, ready.target, token, bool(second.pin), begin)
            )
        return attempts

    def _try(
        self, attempts: Iterable[_Attempt], *, one_first: bool
    ) -> Iterator[tuple[str, LoginProbe]]:
        """The answers of the targets that did not refuse. The first refusals end it."""
        for together in _rounds(attempts, one_first=one_first):
            answers = self._ask((each.target, each.begin) for each in together)
            named = [(each.name, answer) for each, answer in zip(together, answers, strict=True)]
            for each, (name, answer) in zip(together, named, strict=True):
                self._note_ending(name, answer)
                self._accepted.append(each.with_pin and answer.status == "ok")
            self.refused = [(name, each) for name, each in named if each.status in LOGIN_REFUSALS]
            if self.refused:
                self.failed = self.refused[0][0]
                return
            yield from named

    def summary_of_seconds(self) -> str:
        places = ", ".join(f"{name} slot {each.slot}" for name, each in self.seconds.items())
        return f"Second tokens: {places}"

    def is_tested(self, name: str | None) -> bool:
        """Whether this is the name of a target, and not the one of its second token."""
        return any(target.id == name for target in self.targets)

    def slot_of(self, name: str) -> int:
        for second in self.seconds.values():
            if second.target.id == name:
                return second.slot
        return next(ready.slot for ready in self._prepared if ready.target.id == name)

    # -- the run -------------------------------------------------------------------

    def run_workers(self, pytest_args: Sequence[str], recheck: Recheck) -> list[RunWorker]:
        """Describe the targets to the runner, given the arguments of the first one."""
        if not self.parallel:
            return []
        first = self._prepared[0]
        workers = []
        for ready in self._prepared:
            args = list(pytest_args)
            for option, ours, own in (
                ("--p11-slot", first.slot, ready.slot),
                ("--p11-manifest", first.manifest_path, ready.manifest_path),
            ):
                args = _replaced(args, _opt_arg(option, str(ours)), _opt_arg(option, str(own)))
            changes = self.changes_for(ready.target)
            changes[TARGET_BINDING_ENV] = ready.binding
            second = self.seconds.get(ready.target.id)
            if second is not None:
                changes.update(second.changes(Path(ready.manifest.module_path)))
            workers.append(
                RunWorker(
                    id=ready.target.id,
                    pytest_args=tuple(args),
                    env=changes,
                    description={
                        "slot_index": ready.slot,
                        "selected_by": "slot" if ready.target.uri is None else "uri",
                        **({} if second is None else {"second_token": second.description()}),
                    },
                    check=partial(self._confirm, recheck, ready),
                )
            )
        return workers

    def _confirm(
        self, recheck: Recheck, ready: PreparedTarget, on_start: Callable[[Any], None]
    ) -> str | None:
        """Say why ``ready`` is no longer the token the run started with, or None.

        Runs in a worker thread: the environment of this process must not change.
        """
        assert self._folder is not None
        path = self._folder / f"check-{self._prepared.index(ready)}.json"
        path.unlink(missing_ok=True)
        # No login here: a wrong PIN can lock a token.
        environment = {**self.changes_for(ready.target), _PIN: None, _SO_PIN: None}
        now = recheck(ready, environment, path, on_start)
        if now.status == "timeout":
            # The other workers are busy; one slow start does not mean a lost token.
            path.unlink(missing_ok=True)
            now = recheck(ready, environment, path, on_start)
        if now.status != "ok":
            return f"{now.status}: {now.error or now.reason or 'no details'}"
        before = ready.manifest
        if (now.selected_slot_id, now.target_identity) != (
            before.selected_slot_id,
            before.target_identity,
        ):
            return "another token is in its place"
        return None

    def close(self) -> None:
        self.restore_environment()
        if self._folder is not None:
            shutil.rmtree(self._folder, ignore_errors=True)


def _replaced(args: list[str], old: list[str], new: list[str]) -> list[str]:
    at = [n for n in range(len(args)) if args[n : n + len(old)] == old]
    if len(at) != 1:
        raise RuntimeError(f"{old[0]} must be given to pytest exactly once")
    return [*args[: at[0]], *new, *args[at[0] + len(old) :]]


def open_worker_set(
    ctx: typer.Context | None,
    path: Path | None,
    count: int,
    other_slot: str | None = None,
    *,
    bind_slots: bool = False,
) -> WorkerSet | None:
    """Read the list for ``--workers``; None without a list."""
    if path is None:
        return None
    if _slot_is_explicit(ctx) or (ctx is not None and ctx.params.get("uri") is not None):
        raise typer.BadParameter(
            "the list selects every token; remove --slot, --uri, P11TEST_SLOT and a slot in "
            "pkcs11_check.toml",
            param_hint=_HINT,
        )
    if other_slot is not None:
        raise typer.BadParameter(
            "the list selects every token; give a second one as other_slot of its [[worker]] and "
            "remove --other-slot, P11TEST_OTHER_SLOT and other_slot in pkcs11_check.toml",
            param_hint=_HINT,
        )
    try:
        targets = read_worker_config(path)
    except WorkerConfigError as exc:
        raise typer.BadParameter(str(exc), param_hint=_HINT) from None
    workers = WorkerSet(targets[:count], unused=targets[count:], bind_slots=bind_slots)
    if workers.parallel and ctx is not None:
        workers.prior_seconds = _prior_seconds(ctx)
    return workers


def _prior_seconds(ctx: typer.Context) -> dict[str, float]:
    """Say how long each test file took in an earlier run, as its report has it.

    That is the report of ``--prior-results``, or the one that this run replaces. The times only
    choose which file starts first, so a run without them is no fault.
    """
    named, output = ctx.params.get("prior_results"), ctx.params.get("output")
    if named is None and output != "json":
        return {}
    report = named or ctx.params.get("output_file") or "pkcs11-check-results.json"
    seconds: dict[str, float] = {}
    try:
        for file, took in duration_by_unit_from_results(Path(report)).items():
            # No time at all means that Ctrl-C stopped the file, or that one process ran them all.
            if took > 0:
                name = testcases_tail(file)
                seconds[name] = seconds.get(name, 0.0) + took
    except ValueError as exc:
        if named is not None:
            typer.echo(f"Warning: no times of an earlier run: {exc}", err=True)
    return seconds
