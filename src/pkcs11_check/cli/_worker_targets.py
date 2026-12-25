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
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

import typer

from pkcs11_check.cli._selection import _opt_arg
from pkcs11_check.cli._target_options import _slot_is_explicit
from pkcs11_check.config import NOT_PIN_TEXT, is_pin_text
from pkcs11_check.core.doctor_probe import LoginProbe
from pkcs11_check.core.preflight import CapabilityManifest, capability_identity_v1
from pkcs11_check.core.provider_workers import RunWorker
from pkcs11_check.core.target_binding import encode_binding
from pkcs11_check.core.worker_config import WorkerConfigError, WorkerTarget, read_worker_config
from pkcs11_check.raw.bootstrap import TARGET_BINDING_ENV

_PIN = "P11TEST_PIN"
_SO_PIN = "P11TEST_SO_PIN"
_HINT = "--worker-config"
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

#: (target, its manifest file, its position in the list) -> manifest
Preflight = Callable[[WorkerTarget, Path, int], CapabilityManifest]
#: (prepared target, changes to the environment, manifest file, who gets the process)
#: -> manifest
Recheck = Callable[
    ["PreparedTarget", Mapping[str, "str | None"], Path, Callable[[Any], None]],
    CapabilityManifest,
]
#: (prepared target, its PIN or "", its position in the list) -> result
Login = Callable[["PreparedTarget", str, int], LoginProbe]


@dataclass(frozen=True)
class PreparedTarget:
    """A target whose preflight succeeded."""

    target: WorkerTarget
    manifest: CapabilityManifest
    manifest_path: Path
    slot: int
    binding: str | None


def _bind(target: WorkerTarget, module: Path, manifest: CapabilityManifest) -> str | None:
    if target.uri is None:
        return None
    if manifest.selected_slot_id is None or manifest.target_identity is None:
        raise WorkerConfigError(f"worker {target.id}: uri did not resolve to a token")
    return encode_binding(
        target.uri, module, manifest.slot_index, manifest.selected_slot_id, manifest.target_identity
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
        self, targets: Sequence[WorkerTarget], unused: Sequence[WorkerTarget] = ()
    ) -> None:
        self.targets = tuple(targets)
        self.unused = tuple(unused)
        self.failed: str | None = None
        self._prepared: list[PreparedTarget] = []
        self._folder: Path | None = None
        self._saved: dict[str, str | None] = {}
        self._pins: dict[str, tuple[str | None, str | None]] = {}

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

    def describe_selection(self, selection: dict[str, object]) -> None:
        """Name the workers in the run block; one slot position does not describe them."""
        if self.parallel:
            selection.pop("slot_index", None)
            selection["workers"] = [target.id for target in self.targets]

    # -- environment ---------------------------------------------------------------

    def enter_environment(self, pin: str | None, so_pin: str | None) -> tuple[str | None, ...]:
        """Configure this process for the first target; return its PIN and SO PIN.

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
        for which, what in enumerate(("a PIN", "an SO PIN")):
            having = [target.id for target in self.targets if self._pins[target.id][which]]
            if having and len(having) != len(self.targets):
                without = next(t.id for t in self.targets if t.id not in having)
                raise WorkerConfigError(
                    f"worker {having[0]} has {what} and worker {without} has none; the tests "
                    "that run would depend on the worker"
                )
        for target in (*self.targets, *self.unused):
            for name in (target.pin_env, target.so_pin_env):
                if name and name not in (_PIN, _SO_PIN):
                    self._set(name, None)
        for name in {name for target in self.targets for name in target.env}:
            self._saved.setdefault(name, os.environ.get(name))
        for name, value in self.first.env.items():
            self._set(name, value)
        return self._pins[self.first.id]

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
        return changes

    @contextmanager
    def _as(self, target: WorkerTarget) -> Iterator[None]:
        changes = self.changes_for(target)
        before = {name: os.environ.get(name) for name in changes}
        try:
            self._put(changes)
            yield
        finally:
            self._put(before)

    @staticmethod
    def _put(values: dict[str, str | None]) -> None:
        for name, value in values.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    # -- checks before the run -----------------------------------------------------

    def preflight_others(
        self, module: Path, manifest: CapabilityManifest, path: Path, probe: Preflight
    ) -> CapabilityManifest:
        """Check every other target; return the first manifest that failed, else the given."""
        self._prepared = [self._ready(self.first, module, manifest, path)]
        self._folder = Path(tempfile.mkdtemp(prefix="pkcs11-check-workers-"))
        for position, target in enumerate(self.targets[1:], start=1):
            own_path = self._folder / f"{position}.json"
            with self._as(target):
                own = probe(target, own_path, position)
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
        return manifest

    @staticmethod
    def _ready(
        target: WorkerTarget, module: Path, manifest: CapabilityManifest, path: Path
    ) -> PreparedTarget:
        binding = _bind(target, module, manifest)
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
        """
        for position, ready in enumerate(self._prepared):
            if position == 0 and first is not None:
                continue
            pin, own_so_pin = self._pins[ready.target.id]
            if not pin and not (so_pin and own_so_pin):
                continue
            with self._as(ready.target):
                result = login(ready, pin or "", position)
            if result.status in LOGIN_REFUSALS:
                self.failed = ready.target.id
                return result
            if first is None:
                first = result
            elif (first.status, first.detail) != (result.status, result.detail):
                answers = [f"{r.status} {r.detail}".strip() for r in (first, result)]
                raise WorkerConfigError(
                    f"workers {self.first.id} and {ready.target.id} answer a login differently "
                    f"({answers[0]}; {answers[1]})"
                )
        return None

    def slot_of(self, name: str) -> int:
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
            workers.append(
                RunWorker(
                    id=ready.target.id,
                    pytest_args=tuple(args),
                    env=changes,
                    description={
                        "slot_index": ready.slot,
                        "selected_by": "slot" if ready.target.uri is None else "uri",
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


def open_worker_set(ctx: typer.Context | None, path: Path | None, count: int) -> WorkerSet | None:
    """Read the list for ``--workers``; None without a list."""
    if path is None:
        return None
    if _slot_is_explicit(ctx) or (ctx is not None and ctx.params.get("uri") is not None):
        raise typer.BadParameter(
            "the list selects every token; remove --slot, --uri, P11TEST_SLOT and a slot in "
            "pkcs11_check.toml",
            param_hint=_HINT,
        )
    try:
        targets = read_worker_config(path)
    except WorkerConfigError as exc:
        raise typer.BadParameter(str(exc), param_hint=_HINT) from None
    return WorkerSet(targets[:count], unused=targets[count:])
