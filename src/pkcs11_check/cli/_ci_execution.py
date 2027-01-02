"""The phases of `ci`: what is checked before the first process, and what each process gets."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import sys
import tempfile
import time
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from textwrap import shorten
from typing import BinaryIO, Literal

from pkcs11_check.cli._ci_process import Processes
from pkcs11_check.cli._handoff import Handoff
from pkcs11_check.config import TOML_FILENAME
from pkcs11_check.config_layers import read_toml_settings
from pkcs11_check.core._secrets import SECRET_SETTINGS, Secret, hide_pins, secret_values
from pkcs11_check.core.crash_codes import death_text, is_crash_returncode
from pkcs11_check.core.expected_failures import load_policy
from pkcs11_check.core.pkcs11_uri import URIError, parse_pkcs11_uri
from pkcs11_check.core.time_factor import ENV as TIME_FACTOR_ENV
from pkcs11_check.core.worker_config import WorkerConfigError, WorkerTarget, read_worker_config
from pkcs11_check.report.ci_request import LOG_FILE, Phase

_PINS = tuple(f"P11TEST_{name.upper()}" for name in SECRET_SETTINGS)
#: How the system finds the module and its libraries, and how the module finds its token.
_LOADER = (
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "OPENSSL_CONF",
    "OPENSSL_MODULES",
    "OPENSSL_ENGINES",
    "SOFTHSM2_CONF",
    "HASKOKI_CONFIG",
)
#: Settings of the tests that `profile` refuses.
_NOT_IN_A_PROFILE = (
    "other_slot",
    "wrap_key_value",
    "allow_external_provision",
    "external_provision_cmd",
    "resume",
    "stop_on_failure",
)
_ONLY_FOR_TESTS = (
    "PYTEST_ADDOPTS",
    "PKCS11_CHECK_SHARD_ALLOWED_NODEIDS",
    "P11TEST_RECOVER_CMD",
    *(f"P11TEST_{name.upper()}" for name in _NOT_IN_A_PROFILE),
)
_CONFIGURATION = (
    "Check the configuration of the module, such as its file and the variable that names it. "
    "A relative path starts in the folder where `ci` runs."
)
_TOKEN = "List the tokens with `pkcs11-check info`, and prepare the token before this step."
#: What to do, by the kind of a problem in the handoff.
_HINTS = {
    "slot": f"Check --slot or --uri. {_TOKEN}",
    "library": "Check that --module names the built library for this computer, and that the "
    "libraries it needs are found. `pkcs11-check doctor` says more.",
    "symbols": "Check that --module names the PKCS #11 module and not another library.",
    "start": _CONFIGURATION,
    "call": _CONFIGURATION,
    "crashed": "`pkcs11-check doctor` repeats the first steps one by one.",
    "timeout": "If the module is only slow, use --time-factor.",
    "pin_incorrect": "Check P11TEST_PIN, or pin_env of the worker. There was no second try, "
    "because a token can lock its PIN.",
    "so_pin_incorrect": "Check P11TEST_SO_PIN, or so_pin_env of the worker. There was no second "
    "try, because a token can lock its PIN.",
    "pin_locked": "Unlock the token or make a new one.",
    "pin_unusable": "Check P11TEST_PIN, or pin_env of the worker.",
    "so_pin_locked": "Unlock the token or make a new one, or run without the SO PIN.",
    "so_pin_unusable": "Check P11TEST_SO_PIN, or so_pin_env of the worker.",
    "token_not_recognized": _TOKEN,
    "identity": "C_GetTokenInfo has to fill both fields, padded with blanks. `pkcs11-check test` "
    "runs without them and shows the fault.",
    "target": "Nothing else may change the token while `ci` runs.",
    "target_unconfirmed": "Nothing else may change the token while `ci` runs.",
    "workers": "Correct the list of --worker-config. Each worker needs a token of its own.",
    "selection": "Check --marker and --match. `pkcs11-check list-tests` shows what they choose.",
}
_SEE_LOG = f"{LOG_FILE} has the output of this phase."


class _RefusedError(ValueError):
    """Options that cannot work. Nothing was started."""

    def __init__(self, message: str, hint: str) -> None:
        super().__init__(message)
        self.hint = hint


@dataclass(frozen=True)
class RunOptions:
    """Inputs of one run. PINs stay in the environment or in the settings file."""

    module: Path
    output_dir: Path
    slot: int | None = None
    uri: str | None = None
    worker_config: Path | None = None
    workers: int = 1
    marker: str | None = None
    match: str | None = None
    interface: str | None = None
    profile: Literal["off", "full"] = "off"
    fetch_data: str | None = None
    data_dir: Path | None = None
    timeout: int | None = None
    time_factor: float | None = None
    destructive: bool = False
    skip_slow: bool = False
    known_failures: Path | None = None
    #: Folders with a report of an earlier run.
    older_reports: tuple[Path, ...] = ()

    @property
    def sources(self) -> list[str]:
        """The names of --fetch-data, separated by spaces or commas."""
        from pkcs11_check.cli.fetch_cmd import split_sources

        return split_sources(self.fetch_data or "")


def open_log(output: Path) -> BinaryIO:
    """Make the folder for the report and take it. One that has files already is refused."""
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError(f"the output folder {output} is not empty; choose a new one")
    return (output / LOG_FILE).open("xb")


def read_targets(options: RunOptions) -> tuple[WorkerTarget, ...]:
    """The workers of the list. None if it cannot be read: the phase `options` says why."""
    if options.worker_config is not None:
        with contextlib.suppress(WorkerConfigError):
            return read_worker_config(options.worker_config)
    return ()


def secrets_of(environment: Mapping[str, str], targets: Collection[WorkerTarget]) -> set[Secret]:
    """Every PIN that a process of this run can print."""
    found = secret_values(environment, read_toml_settings())
    for target in targets:
        for name in target.pin_variables:
            found |= secret_values({"P11TEST_PIN": environment.get(name, "")})
    return found


@contextlib.contextmanager
def without_provider_settings(targets: Collection[WorkerTarget]) -> Iterator[dict[str, str]]:
    """Give the environment of the tests, and keep its PINs and loader settings from the rest.

    The download of the vectors and the analysis of the report need neither.
    """
    before = dict(os.environ)
    of_workers = [name for each in targets for name in (*each.env, *each.pin_variables)]
    names = {name for name in (*_PINS, *_LOADER, *of_workers) if name in os.environ}
    hidden = {name: os.environ.pop(name) for name in names}
    try:
        yield before
    finally:
        os.environ.update(hidden)


def _check(options: RunOptions, targets: tuple[WorkerTarget, ...]) -> None:
    """Refuse what cannot work, before a download or a login."""
    if not options.module.is_file():
        what = "is not a file" if options.module.exists() else "does not exist"
        name = options.module
        with contextlib.suppress(ValueError):  # the report may be public, so as short as it was
            name = name.relative_to(Path.cwd())
        raise _RefusedError(
            f"the module {name} {what}",
            "Check --module, and that the build made it. A relative path starts in the folder "
            "where `ci` runs.",
        )
    _check_target(options, targets)
    _check_vectors(options)
    if options.known_failures is not None:
        try:
            load_policy(options.known_failures)
        except OSError as exc:
            raise _RefusedError(
                f"cannot read {options.known_failures}: {exc.strerror}", "Check --known-failures."
            ) from None
        except ValueError as exc:
            raise _RefusedError(
                f"{options.known_failures}: {exc}", "Correct the file of --known-failures."
            ) from None


def _check_target(options: RunOptions, targets: tuple[WorkerTarget, ...]) -> None:
    if options.worker_config is None:
        if options.workers > 1:
            raise _RefusedError(
                f"--workers {options.workers} needs --worker-config",
                "Write a list with a token of its own for each worker, or leave out --workers.",
            )
        if options.slot is not None and options.uri is not None:
            raise _RefusedError("--slot and --uri are both given", "Use one of them.")
        try:
            if options.uri is not None:
                parse_pkcs11_uri(options.uri)
        except URIError as exc:
            raise _RefusedError(f"--uri: {exc}", "The PIN belongs into P11TEST_PIN.") from None
        by_uri = "--uri" if options.uri is not None else ""
    else:
        if options.slot is not None or options.uri is not None:
            raise _RefusedError(
                "--worker-config is given together with --slot or --uri",
                "The list names the token of each worker. Leave out the other option.",
            )
        try:
            read_worker_config(options.worker_config)
        except WorkerConfigError as exc:
            raise _RefusedError(str(exc), _HINTS["workers"]) from None
        if options.workers > len(targets):
            raise _RefusedError(
                f"--workers {options.workers} is more than the {len(targets)} of --worker-config",
                "Add a token for each worker to the list, or use fewer workers.",
            )
        by_uri = f"uri of worker {targets[0].id}" if targets[0].uri is not None else ""
    if options.profile == "off":
        return
    if by_uri:
        raise _RefusedError(
            f"--profile full needs a token that is given by its slot, not by {by_uri}",
            "Give the slot, or leave out --profile.",
        )
    settings = read_toml_settings()
    if refused := [name for name in _NOT_IN_A_PROFILE if settings.get(name)]:
        raise _RefusedError(
            f"--profile full does not work with {', '.join(refused)} in {TOML_FILENAME}",
            f"Remove it there. As the variable P11TEST_{refused[0].upper()} only the tests get it.",
        )


def _check_vectors(options: RunOptions) -> None:
    from pkcs11_check.cli.fetch_cmd import known_sources
    from pkcs11_check.testcases.data import has_files

    known = known_sources()
    if unknown := [name for name in options.sources if name not in known]:
        raise _RefusedError(
            f"--fetch-data: unknown test vectors {', '.join(unknown)}",
            f"Use some of: {', '.join(known)}.",
        )
    folder = options.data_dir
    if folder is not None and not options.sources:
        if not any(has_files(folder / name) for name in known):
            raise _RefusedError(
                f"there are no test vectors in {folder}",
                "Add --fetch-data, or leave out --data-dir to run without vectors.",
            )


class Execution:
    """One run: its phases in their order, and what each of their processes gets."""

    def __init__(
        self,
        options: RunOptions,
        targets: tuple[WorkerTarget, ...],
        processes: Processes,
        environment: Mapping[str, str],
    ) -> None:
        self._options = options
        self._targets = targets
        self._processes = processes
        self._secrets = secrets_of(environment, targets)
        self._environment = dict(environment)
        if options.data_dir is not None:
            self._environment["PKCS11_CHECK_DATA_DIR"] = str(options.data_dir.absolute())
        if options.time_factor is not None:
            self._environment[TIME_FACTOR_ENV] = str(options.time_factor)

    @property
    def has_pin(self) -> bool:
        """Whether the tests could log in as the user."""
        return bool(
            self._profile_environment().get("P11TEST_PIN") or read_toml_settings().get("pin")
        )

    def run(self) -> tuple[Phase, ...]:
        """Do the phases that were asked for. Each needs the one before it."""
        try:
            _check(self._options, self._targets)
        except _RefusedError as exc:
            refused = Phase("options", "failed", message=str(exc), hint=exc.hint)
            skipped = self._skipped("the options cannot be used")
            return tuple(self._tell(phase) for phase in (refused, *skipped))
        # Beside the report, because the tests keep much data there and move it at the end.
        private = Path(tempfile.mkdtemp(prefix=".run-", dir=self._options.output_dir))
        try:
            return (Phase("options", "passed"), *map(self._tell, self._phases(private)))
        finally:
            shutil.rmtree(private, ignore_errors=True)

    def _phases(self, private: Path) -> Iterator[Phase]:
        if self._options.sources:
            phase = self._fetch()
            yield phase
            if phase.status != "passed":
                yield from self._skipped("the test vectors are missing", "test", "profile")
                return
        handoff = Handoff(private / "handoff.json")
        results = self._options.output_dir / "results.json"
        phase = self._measure("test", self._test_arguments(private), handoff, results)
        yield phase
        if self._options.profile == "off":
            return
        if phase.status != "passed" or _is_incomplete(results):
            yield from self._skipped("the tests have no complete result", "profile")
            return
        results = self._options.output_dir / "profile" / "results.json"
        phase = self._measure("profile", self._profile_arguments(handoff), handoff, results)
        if phase.status == "passed" and _is_incomplete(results):
            phase = replace(phase, status="failed", message="it was cut off", hint=_SEE_LOG)
        yield phase

    def _skipped(self, why: str, *names: str) -> tuple[Phase, ...]:
        asked = {
            "fetch-data": bool(self._options.sources),
            "test": True,
            "profile": self._options.profile == "full",
        }
        return tuple(
            Phase(name, "skipped", message=f"not run, because {why}")
            for name in names or asked
            if asked[name]
        )

    def _tell(self, phase: Phase) -> Phase:
        """Show how a phase ended. Its message can have words of the module, so also a PIN."""
        if phase.status == "passed":
            self._processes.say(f"== {phase.name}: done in {phase.seconds:.1f} s")
            return phase
        message = shorten(hide_pins(phase.message, self._secrets), 500, placeholder=" ...")
        self._processes.say(f"== {phase.name}: {phase.status}, {message}. {phase.hint}".rstrip())
        return replace(phase, message=message)

    def _start(
        self, name: str, arguments: list[str], environment: Mapping[str, str]
    ) -> tuple[int | None, Phase]:
        """Run one process. An exit code other than 0 is a failure here; 1 can be more than that."""
        if stopped := self._processes.stopped_by:
            return None, Phase(name, "interrupted", message=f"{stopped} came before it started")
        self._processes.say(f"== {name}")
        begin = time.monotonic()
        try:
            code = self._processes.run(arguments, environment)
        except OSError as exc:
            return None, Phase(name, "failed", message=f"cannot start Python: {exc.strerror}")
        phase = Phase(name, "passed", round(time.monotonic() - begin, 1))
        if code == 0:
            return code, phase
        if stopped := self._processes.stopped_by:
            return code, replace(phase, status="interrupted", message=f"stopped by {stopped}")
        if is_crash_returncode(code):
            message = f"its process {death_text(code)}"
        else:
            message = self._processes.last_error() or f"it ended with exit code {code}"
        return code, replace(phase, status="failed", message=message, hint=_SEE_LOG)

    def _fetch(self) -> Phase:
        seconds = 0.0
        for source in self._options.sources:
            arguments = ["fetch-data", source]
            if self._options.data_dir is not None:
                arguments += ["--data-dir", str(self._options.data_dir)]
            # This process has lost its own PINs and loader settings by now.
            _, phase = self._start("fetch-data", arguments, os.environ)
            seconds += phase.seconds
            if phase.status != "passed":
                hint = "Try again, or keep the folder of --data-dir between the runs."
                return replace(phase, seconds=seconds, hint=hint)
        return Phase("fetch-data", "passed", round(seconds, 1))

    def _measure(self, name: str, arguments: list[str], handoff: Handoff, results: Path) -> Phase:
        """Run tests. With a result, exit code 1 says that some failed, not the phase."""
        environment = self._environment if name == "test" else self._profile_environment()
        code, phase = self._start(name, [*arguments, *handoff.option()], environment)
        problem = handoff.problem()
        if problem is not None:
            hint = _HINTS.get(problem.kind, _SEE_LOG)
            return replace(phase, status="failed", message=problem.message, hint=hint)
        if not results.is_file():
            if phase.status == "passed":
                phase = replace(phase, status="failed", message="it left no results", hint=_SEE_LOG)
            return phase
        if code == 1 and phase.status == "failed":
            return replace(phase, status="passed", message="", hint="")
        return phase

    def _test_arguments(self, private: Path) -> list[str]:
        options = self._options
        given = {
            "--slot": options.slot,
            "--uri": options.uri,
            "--worker-config": options.worker_config,
            "--interface": options.interface,
            "--timeout": options.timeout,
            "--marker": options.marker,
            "--match": options.match,
            "--prior-results": self._prior_results(),
        }
        return [
            "test",
            f"--module={options.module}",
            f"--workers={options.workers}",
            "--output=json",
            f"--output-file={options.output_dir / 'results.json'}",
            f"--state-file={private / 'state.json'}",
            f"--policy-file={private / 'policy.json'}",
            *(f"{name}={value}" for name, value in given.items() if value is not None),
            *(["--destructive"] if options.destructive else []),
            *(["--skip-slow"] if options.skip_slow else []),
        ]

    def _prior_results(self) -> Path | None:
        """The report that says how long each test file takes, if several workers share them."""
        reports = (
            one if one.name == "results.json" else one / "results.json"
            for one in self._options.older_reports
        )
        return next(filter(Path.is_file, reports), None) if self._options.workers > 1 else None

    def _profile_arguments(self, handoff: Handoff) -> list[str]:
        """The profile of the token that the tests confirmed, which is that of the first worker."""
        options = self._options
        given = {"--interface": options.interface, "--timeout": options.timeout}
        return [
            "profile",
            "--full",
            "--disposable",
            f"--module={options.module}",
            f"--slot={(handoff.target() or {}).get('slot')}",
            f"--run-dir={options.output_dir / 'profile'}",
            *(f"{name}={value}" for name, value in given.items() if value is not None),
        ]

    def _profile_environment(self) -> dict[str, str]:
        """What the first worker had in the tests, without the PINs that a profile never uses."""
        environment = dict(self._environment)
        first = self._targets[0] if self._targets else None
        pin = environment.get("P11TEST_PIN")
        if first is not None:
            environment.update({_spelled(name): value for name, value in first.env.items()})
            if first.pin_env is not None:
                pin = environment.get(_spelled(first.pin_env))
        of_workers = [name for target in self._targets for name in target.pin_variables]
        for name in (*_PINS, *_ONLY_FOR_TESTS, *of_workers):
            environment.pop(_spelled(name), None)
        if pin is not None:
            environment["P11TEST_PIN"] = pin
        return environment


def _spelled(name: str) -> str:
    """A variable as the copy of the environment has it: Windows knows only capital letters."""
    return name.upper() if sys.platform == "win32" else name


def _is_incomplete(results: Path) -> bool:
    try:
        summary = json.loads(results.read_text(encoding="utf-8"))["summary"]
        return summary["incomplete"] is not False
    except (OSError, ValueError, TypeError, KeyError):
        return True
