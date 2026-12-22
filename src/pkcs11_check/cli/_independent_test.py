"""Opt-in ordinary-file pilot for independently reserved targets."""

from __future__ import annotations

import importlib.metadata
import json
import logging
import os
import site
import sys
import uuid
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import unquote, urlsplit

from pydantic import SecretStr, TypeAdapter

from pkcs11_check.cli._target_options import reject_independent_target
from pkcs11_check.config import P11TestConfig
from pkcs11_check.core._run_units import IsolatedReportConfig
from pkcs11_check.core.characterization.profile_auth import PROFILE_USER_PYTEST_OPTION
from pkcs11_check.core.cleanup_evidence import (
    KIND_INDEPENDENT_SESSION_DATA_DESTROY,
    KIND_INDEPENDENT_USER_LOGOUT,
)
from pkcs11_check.core.disabled_baseline import resolve_disabled_nodeids
from pkcs11_check.core.file_runner import IndependentRunAccounting, run_independent_file_units
from pkcs11_check.core.independent_ordinary import (
    bind_independent_file_workers,
    confirm_independent_file_collection,
)
from pkcs11_check.core.local_workers import ScheduleResult
from pkcs11_check.core.private_target_attestation import (
    prepare_target_attestation,
    verify_target_attestation,
)
from pkcs11_check.core.target_runtime import child_target_environment
from pkcs11_check.core.test_selection import get_testcases_root
from pkcs11_check.core.worker_config import (
    WorkerEnvironment,
    WorkerSpec,
    bind_worker_environments,
    read_worker_config,
)
from pkcs11_check.core.worker_preparation import prepare_local_workers, verify_worker_capabilities

if TYPE_CHECKING:
    import typer
    from rich.console import Console


# Reviewed ordinary public-session files only. Each uses the existing public
# read-only fixture and its positive cleanup contract. Do not select by a broad
# package, name substring, or path supplied by a provider/configuration.
_FILES = frozenset(
    {
        "characterization/probe_public_digest.py",
        "characterization/probe_sha2.py",
        "characterization/probe_digest_families.py",
        "characterization/probe_sha3.py",
        "characterization/probe_public_session.py",
        "characterization/probe_public_random.py",
    }
)
_DISPOSABLE_CASES = {
    "characterization/worker_user_session.py": (
        "test_owned_read_only_user_session",
        (KIND_INDEPENDENT_USER_LOGOUT,),
    ),
    "characterization/worker_session_data.py": (
        "test_owned_session_data_roundtrip",
        (KIND_INDEPENDENT_USER_LOGOUT, KIND_INDEPENDENT_SESSION_DATA_DESTROY),
    ),
}
_OPTIONS = frozenset(
    {
        "worker_config",
        "worker_disposable",
        "targets",
        "module",
        "interface",
        "workers",
        "isolation",
        "timeout",
        "output",
        "output_file",
        "junit_file",
    }
)


@dataclass(frozen=True, slots=True)
class OrdinaryIndependentRequest:
    module: Path
    interface: str
    root: Path
    files: tuple[Path, ...]
    workers: tuple[WorkerSpec, ...] = field(repr=False)
    output: Path
    junit: Path | None
    requested: int
    timeout: int
    disposable_users: tuple[WorkerEnvironment, ...] | None = field(default=None, repr=False)


def require_independent_installation() -> None:
    """Bind parent and closed subprocesses to the same installed source tree."""
    try:
        if (
            sys.prefix == sys.base_prefix
            or site.ENABLE_USER_SITE is not False
            or any(os.environ.get(key) for key in ("PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE"))
        ):
            raise ValueError
        package = Path(__file__).resolve().parents[1] / "__init__.py"
        dist = importlib.metadata.distribution("pkcs11-check")
        installed = Path(str(dist.locate_file("pkcs11_check/__init__.py")))
        if installed.is_file() and installed.resolve(strict=True) == package:
            return
        raw = dist.read_text("direct_url.json")
        entry = json.loads(raw) if raw is not None and len(raw) <= 16_384 else None
        if not isinstance(entry, dict) or entry.get("dir_info") != {"editable": True}:
            raise ValueError
        url = entry.get("url")
        if not isinstance(url, str):
            raise ValueError
        source = urlsplit(url)
        if source.scheme != "file" or source.netloc or source.query or source.fragment:
            raise ValueError
        root = Path(unquote(source.path))
        if (
            not root.is_absolute()
            or (root / "src/pkcs11_check/__init__.py").resolve(strict=True) != package
        ):
            raise ValueError
    except (OSError, RuntimeError, TypeError, ValueError, importlib.metadata.PackageNotFoundError):
        raise ValueError(
            "Independent workers need a matching project installation in an isolated "
            "Python environment without package path overrides"
        ) from None


def validate_worker_config_settings(
    ctx: typer.Context,
    uri: str | None,
    *,
    module: Path,
    interface: str,
    output: str,
    timeout: int,
    planned: bool,
) -> None:
    """Allow compatible settings, but never silently add global work or credentials."""
    env, toml = reject_independent_target(ctx, uri, option="--worker-config")
    controlled = {
        "module": module.absolute(),
        "interface": interface,
        "output": output,
        "timeout_test": timeout,
        "log_level": logging.getLevelName(logging.getLogger().getEffectiveLevel()),
    }
    fields = P11TestConfig.model_fields
    for source, settings in (("environment", env), ("pkcs11_check.toml", toml)):
        for name, value in settings.items():
            field = fields.get(name)
            if field is None or field.annotation is None:
                raise ValueError(
                    f"An unrecognized {source} setting is not compatible with --worker-config"
                )
            try:
                actual = TypeAdapter[object](field.annotation).validate_python(value)
                if name == "module" and isinstance(actual, Path):
                    actual = actual.absolute()
                if name == "log_level" and isinstance(actual, str):
                    actual = actual.upper()
                if (
                    name == "pin"
                    and isinstance(actual, SecretStr)
                    and not actual.get_secret_value()
                ):
                    actual = None
            except (TypeError, ValueError):
                raise ValueError(
                    f"Invalid {name} setting from {source} for --worker-config"
                ) from None
            if actual != controlled.get(name, field.default):
                raise ValueError(
                    f"{name} from {source} is incompatible with --worker-config; "
                    "remove it or match the independent run settings."
                )
    for key, value in os.environ.items():
        if key == "PKCS11_CHECK_NO_COLLECTION_CACHE" and value in {"1", "true"}:
            continue  # Independent collection is always uncached.
        if planned and key == "PKCS11_CHECK_DATA_DIR":
            continue  # This is explicitly pinned against the plan corpus.
        upper = key.upper()
        if upper.startswith("PKCS11_CHECK_") or (
            upper in {"PYTEST_ADDOPTS", "PYTEST_PLUGINS"} and value.strip()
        ):
            label = key if key.isascii() and key.isidentifier() and len(key) <= 64 else "Control"
            raise ValueError(
                f"{label} is not compatible with --worker-config; unset it for this run."
            )


def admit_ordinary_independent_test(
    ctx: typer.Context,
    *,
    config: Path,
    module: Path,
    interface: str,
    targets: list[str] | None,
    isolation: str,
    output: str,
    output_file: str | None,
    junit_file: str | None,
    requested: int,
    timeout: int,
    disposable: bool = False,
) -> OrdinaryIndependentRequest:
    """Finish cheap refusals before opening the provider or creating output."""
    if sys.platform != "linux" or isolation not in {"auto", "file"} or output != "json":
        raise ValueError("This worker-config pilot needs Linux, file isolation, and JSON output")
    for key in ctx.params.keys() - _OPTIONS:
        source = ctx.get_parameter_source(key)
        if source is not None and source.name != "DEFAULT":
            raise ValueError(f"--{key.replace('_', '-')} is not compatible with --worker-config")
    require_independent_installation()
    disabled, _ = resolve_disabled_nodeids(disabled_tests_file=None)
    if disabled:
        raise ValueError("Independent public pilot cannot bypass an active disabled baseline")
    if type(timeout) is not int or timeout < 1:
        raise ValueError("Independent local workers need a positive timeout")
    if type(requested) is not int or requested < 1:
        raise ValueError("Independent local workers need a positive width")
    root = get_testcases_root()
    approved = _DISPOSABLE_CASES.keys() if disposable else _FILES
    scope_error = (
        "Select explicit reviewed disposable USER whole test files"
        if disposable
        else "Select explicit reviewed public whole test files"
    )
    if not targets:
        raise ValueError(scope_error)
    files: list[Path] = []
    for spelling in targets:
        raw = Path(spelling)
        file = raw if raw.is_absolute() else root / raw
        if (
            not file.is_relative_to(root)
            or file.relative_to(root).as_posix() not in approved
            or file.resolve(strict=True) != file
            or not file.is_file()
            or file in files
        ):
            raise ValueError(scope_error)
        files.append(file)
    if output_file is None:
        raise ValueError("Give an explicit results.json path in a new run directory")
    result = Path(output_file).absolute()
    parent = result.parent
    if (
        result.name != "results.json"
        or os.path.lexists(parent)
        or not parent.parent.is_dir()
        or parent.parent.resolve(strict=True) != parent.parent
    ):
        raise ValueError("Give a results.json path in a fresh direct run directory")
    junit = Path(junit_file).absolute() if junit_file is not None else None
    if junit is not None and junit != parent / "junit.xml":
        raise ValueError("The optional JUnit path is junit.xml in the new run directory")
    module = module.resolve(strict=True)
    if not module.is_file():
        raise ValueError("One external provider module file is required")
    workers = read_worker_config(config)
    disposable_users = None
    if disposable:
        if any(row.so_pin_env is not None for row in workers):
            raise ValueError("Disposable workers do not take SO PIN references")
        if any(row.pin_env is None for row in workers):
            raise ValueError("Every disposable worker needs its own USER PIN reference")
        disposable_users = bind_worker_environments(
            workers, baseline=os.environ, source_env=os.environ
        )
        if any(
            not user.environment(include_credentials=True).get("P11TEST_PIN")
            for user in disposable_users
        ):
            raise ValueError("Every disposable worker needs a nonempty USER PIN")
    elif any(row.pin_env is not None or row.so_pin_env is not None for row in workers):
        raise ValueError("The independent public pilot does not take PIN references")
    return OrdinaryIndependentRequest(
        module,
        interface,
        root,
        tuple(files),
        workers,
        result,
        junit,
        requested,
        timeout,
        disposable_users,
    )


def _host_bound() -> int:
    """Conservative available width; it is not evidence of exclusive physical cores."""
    try:
        limit = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return 1
    try:
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text(encoding="ascii").split()
        if quota != "max":
            if int(quota) <= 0 or int(period) <= 0:
                return 1
            limit = min(limit, max(1, int(quota) // int(period)))
    except FileNotFoundError:
        pass  # Some supported Linux hosts do not use cgroups v2.
    except (OSError, ValueError):
        return 1
    return max(1, limit)


def independent_width_message(schedule: ScheduleResult) -> str:
    owned = schedule.observed_child_peak
    return (
        f"Independent workers: requested {schedule.requested}, admitted {schedule.admitted}, "
        f"peak {schedule.peak} in flight (scheduler observation); "
        f"observed owned-child peak: {owned if owned is not None else 'unavailable'} "
        "(spawn return to observed reap)."
    )


def run_ordinary_independent_test(request: OrdinaryIndependentRequest, console: Console) -> int:
    from pkcs11_check.cli.test_cmd import _new_run_id

    directory = request.output.parent
    directory.mkdir(mode=0o700)
    private = directory / "private"
    private.mkdir(mode=0o700)
    discovery = private / "targets"
    discovery.mkdir(mode=0o700)
    counts = private / "counters"
    counts.mkdir(mode=0o700)
    collection_directory = private / "collection"
    collection_directory.mkdir(mode=0o700)
    pinned_ini = private / "pytest.ini"
    with pinned_ini.open("xb") as ini:
        ini.write(b"[pytest]\n")
    environment = (
        request.disposable_users
        if request.disposable_users is not None
        else bind_worker_environments(request.workers, baseline=os.environ, source_env={})
    )
    prepared = prepare_local_workers(
        request.module, request.interface, environment, discovery, timeout=request.timeout
    )
    verify_worker_capabilities(tuple(entry.manifest for entry in prepared))
    generation = uuid.uuid4().hex
    workers = bind_independent_file_workers(
        prepared,
        request.module,
        request.interface,
        (
            "--timeout",
            str(request.timeout),
            "-q",
            "--tb=short",
            "--no-header",
            *((PROFILE_USER_PYTEST_OPTION,) if request.disposable_users is not None else ()),
        ),
        generation=generation,
        pinned_ini=pinned_ini,
        collection_root=request.root,
    )
    units = confirm_independent_file_collection(
        request.root,
        request.files,
        workers,
        bind_environment=lambda env, binding: child_target_environment(env, binding=binding),
        collection_timeout=120,
        collection_cwd=collection_directory,
    )
    if request.disposable_users is not None:
        owned_units = []
        for unit in units:
            source = unit.source.relative_to(request.root).as_posix()
            label, cleanup = _DISPOSABLE_CASES[source]
            if unit.portable_ids != (f"{source}::{label}",):
                raise ValueError("Disposable USER collection did not match the reviewed case")
            owned_units.append(replace(unit, required_cleanup_once=cleanup))
        units = tuple(owned_units)
    report = IsolatedReportConfig(
        "json", request.output, jsonl_path=directory / "report.jsonl", junit_path=request.junit
    )
    code, schedule = run_independent_file_units(
        units,
        workers,
        collection_root=request.root,
        private_root=private,
        state_file=private / "state.json",
        report_config=report,
        requested=request.requested,
        host_limit=_host_bound(),
        timeout=request.timeout,
        prepare_attestation=prepare_target_attestation,
        verify_attestation=verify_target_attestation,
        bind_environment=lambda env, binding: child_target_environment(env, binding=binding),
        console=console,
        accounting=IndependentRunAccounting(_new_run_id(), counts),
        pinned_ini=pinned_ini,
    )
    console.print(independent_width_message(schedule))
    return code
