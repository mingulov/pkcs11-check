"""Provider execution phases for the CI command."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pkcs11_check.core.worker_config import WorkerConfigError, read_worker_config

PhaseStatus = Literal["passed", "failed", "skipped"]
_PROVIDER_ENVIRONMENT = (
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "OPENSSL_CONF",
    "SOFTHSM2_CONF",
    "HASKOKI_CONFIG",
    "PKCS11_CHECK_TARGET_BINDING",
)


@dataclass(frozen=True)
class RunOptions:
    """Inputs for one checker CI run. PIN values remain in the environment."""

    module: Path
    output_dir: Path
    slot: int | None = 0
    uri: str | None = None
    worker_config: Path | None = None
    workers: int | None = 1
    marker: str | None = None
    match: str | None = None
    interface: str | None = "auto"
    profile: Literal["off", "full"] = "off"
    fetch_data: str | None = None
    data_dir: Path | None = None
    timeout: int = 180
    isolation: str = "auto"


def _child_environment(options: RunOptions, *, phase: str) -> dict[str, str]:
    environment = os.environ.copy()
    environment["PKCS11_CHECK_CI_MODE"] = "1"
    if options.data_dir is not None:
        environment["PKCS11_CHECK_DATA_DIR"] = str(options.data_dir.resolve())
    if phase == "profile":
        for name in ("P11TEST_SO_PIN", "P11TEST_OTHER_PIN", "P11TEST_OTHER_SO_PIN"):
            environment.pop(name, None)
    if options.worker_config is None:
        if phase == "fetch":
            for name in (*_PROVIDER_ENVIRONMENT, "P11TEST_PIN", "P11TEST_SO_PIN"):
                environment.pop(name, None)
        return environment
    try:
        targets = read_worker_config(options.worker_config)
    except WorkerConfigError:
        return environment
    if phase == "test":
        return environment
    if phase == "fetch":
        for target in targets:
            for name in (*target.env, *target.pin_variables):
                environment.pop(name, None)
        for name in (*_PROVIDER_ENVIRONMENT, "P11TEST_PIN", "P11TEST_SO_PIN"):
            environment.pop(name, None)
        return environment
    if phase == "profile" and targets:
        first = targets[0]
        common_pin = environment.get("P11TEST_PIN")
        first_pin = environment.get(first.pin_env) if first.pin_env else common_pin
        environment.pop("P11TEST_PIN", None)
        environment.pop("P11TEST_SO_PIN", None)
        environment.update(first.env)
        for target in targets:
            for name in target.env:
                if name not in first.env:
                    environment.pop(name, None)
            for name in target.pin_variables:
                environment.pop(name, None)
        if first_pin is not None:
            environment["P11TEST_PIN"] = first_pin
    return environment


def _validate(options: RunOptions) -> bool:
    if (
        (options.slot is not None and options.slot < 0)
        or (options.workers is not None and options.workers < 1)
        or options.timeout < 1
    ):
        return False
    if options.profile not in {"off", "full"}:
        return False
    if options.isolation not in {"auto", "file", "test", "none"}:
        return False
    if options.worker_config is not None and (options.slot is not None or options.uri is not None):
        return False
    if not options.module.is_file():
        return False
    if options.worker_config is not None and not options.worker_config.is_file():
        return False
    if options.slot is not None and options.uri is not None:
        return False
    count = options.workers or 1
    if options.worker_config is None and count > 1:
        return False
    if options.worker_config is not None:
        try:
            targets = read_worker_config(options.worker_config)
        except WorkerConfigError:
            return False
        if count > len(targets):
            return False
        if options.profile == "full" and (not targets or targets[0].slot is None):
            return False
    elif options.uri is not None and options.profile == "full":
        return False
    return True


def _run(args: list[str], options: RunOptions, *, phase: str, receipt: Path | None) -> int:
    environment = _child_environment(options, phase=phase)
    if phase == "test" and receipt is not None:
        environment["PKCS11_CHECK_CI_RECEIPT_WRITE"] = str(receipt)
    if phase == "profile" and receipt is not None:
        environment["PKCS11_CHECK_CI_RECEIPT"] = str(receipt)
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "pkcs11_check", *args],
            cwd=options.output_dir,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError:
        return 127
    return completed.returncode


def _test_args(options: RunOptions) -> list[str]:
    results = options.output_dir / "results.json"
    args = [
        "test",
        "--module",
        str(options.module.resolve()),
        "--interface",
        options.interface or "auto",
        "--isolation",
        options.isolation,
        "--timeout",
        str(options.timeout),
        "--output",
        "json",
        "--output-file",
        str(results),
        "--state-file",
        str(options.output_dir / "state.json"),
        "--policy-file",
        str(options.output_dir / "policy.json"),
    ]
    if options.worker_config is None:
        args.extend(["--slot", str(options.slot if options.slot is not None else 0)])
        if options.uri is not None:
            index = args.index("--slot")
            args[index : index + 2] = ["--uri", options.uri]
    if options.workers is not None:
        args.extend(["--workers", str(options.workers)])
    if options.worker_config is not None:
        args.extend(["--worker-config", str(options.worker_config.resolve())])
    if options.marker is not None:
        args.extend(["--marker", options.marker])
    if options.match is not None:
        args.extend(["--match", options.match])
    return args


def _profile_args(options: RunOptions) -> list[str]:
    slot = options.slot if options.slot is not None else 0
    if options.worker_config is not None:
        targets = read_worker_config(options.worker_config)
        slot = targets[0].slot if targets[0].slot is not None else 0
    return [
        "profile",
        "--full",
        "--disposable",
        "--module",
        str(options.module.resolve()),
        "--slot",
        str(slot),
        "--interface",
        options.interface or "auto",
        "--run-dir",
        str(options.output_dir / "profile"),
    ]


def _test_was_incomplete(options: RunOptions) -> bool:
    path = options.output_dir / "results.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return True
    if not isinstance(payload, dict):
        return True
    summary = payload.get("summary")
    run = payload.get("run")
    return bool(
        payload.get("incomplete") is True
        or (isinstance(summary, dict) and summary.get("incomplete") is True)
        or (isinstance(run, dict) and run.get("incomplete") is True)
    )


def _receipt_is_valid(options: RunOptions, path: Path) -> bool:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return False
    return (
        isinstance(payload, dict)
        and payload.get("module") == str(options.module.resolve())
        and isinstance(payload.get("slot"), int)
        and payload.get("selected_slot_id") is not None
        and isinstance(payload.get("target_identity"), str)
        and bool(payload["target_identity"])
    )


def execute(options: RunOptions) -> dict[str, str]:
    """Execute fetch, test and optional profile phases."""

    phases: dict[str, str] = {
        "validate": "failed",
        "fetch-data": "skipped",
        "test": "skipped",
        "profile": "skipped",
    }
    if not _validate(options):
        return phases
    try:
        options.output_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return phases
    phases["validate"] = "passed"

    receipt_dir = Path(tempfile.mkdtemp(prefix="pkcs11-check-ci-"))
    receipt = receipt_dir / "target.json" if options.profile == "full" else None
    try:
        if options.fetch_data is not None:
            fetch_args = ["fetch-data", options.fetch_data]
            if options.data_dir is not None:
                fetch_args.extend(["--data-dir", str(options.data_dir.resolve())])
            phases["fetch-data"] = (
                "passed"
                if (_run(fetch_args, options, phase="fetch", receipt=None) == 0)
                else "failed"
            )
            if phases["fetch-data"] == "failed":
                return phases

        test_code = _run(_test_args(options), options, phase="test", receipt=receipt)
        results_exists = (options.output_dir / "results.json").is_file()
        phases["test"] = (
            "passed" if test_code == 0 or (test_code == 1 and results_exists) else "failed"
        )
        if not (options.profile == "full" and results_exists):
            return phases
        if (
            receipt is None
            or _test_was_incomplete(options)
            or not _receipt_is_valid(options, receipt)
        ):
            return phases
        profile_code = _run(_profile_args(options), options, phase="profile", receipt=receipt)
        phases["profile"] = "passed" if profile_code == 0 else "failed"
        return phases
    finally:
        shutil.rmtree(receipt_dir, ignore_errors=True)
