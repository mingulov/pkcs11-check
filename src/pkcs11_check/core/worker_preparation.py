"""Private per-target preparation. Never reset, initialize, or provision a token."""

from __future__ import annotations

import os
import re
import secrets
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from pkcs11_check.core.preflight import (
    CapabilityIdentityV1,
    CapabilityManifest,
    capability_identity_v1,
    observed_mechanism_flags,
    run_preflight_subprocess,
)
from pkcs11_check.core.target_runtime import (
    ChildTarget,
    PrivateTargetRequest,
    bind_request_module,
    private_target_request,
    require_request_module,
)
from pkcs11_check.core.worker_config import WorkerEnvironment

_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)


class _Preflight(Protocol):
    def __call__(
        self,
        module: Path,
        *,
        interface: str,
        slot: int,
        timeout: int,
        output_path: Path,
        target_request: PrivateTargetRequest,
        provider_environment: dict[str, str],
        alias_key: bytes,
    ) -> CapabilityManifest: ...


@dataclass(frozen=True, slots=True)
class PreparedWorker:
    alias: str
    binding: ChildTarget = field(repr=False)
    manifest_path: Path = field(repr=False)
    manifest: CapabilityManifest = field(repr=False)
    _configuration: WorkerEnvironment = field(repr=False)

    def environment(self, *, include_credentials: bool = False) -> dict[str, str]:
        return self._configuration.environment(include_credentials=include_credentials)


def prepare_local_workers(
    module: Path,
    interface: str,
    workers: tuple[WorkerEnvironment, ...],
    directory: Path,
    *,
    timeout: int,
    preflight: _Preflight = run_preflight_subprocess,
) -> tuple[PreparedWorker, ...]:
    """Accept prepared operator reservations only after separate guarded censuses.

    Equal local paths/configurations or observed aliases can rule out independence.
    Different observations cannot certify physical isolation or operator exclusivity.
    """
    if not workers or len({w.spec.id.lower() for w in workers}) != len(workers):
        raise ValueError("Worker preparation requires a nonempty unique configuration")
    if type(timeout) is not int or timeout < 1:
        raise ValueError("Worker discovery timeout must be a positive integer")
    try:
        if (
            os.name != "posix"
            or not directory.is_absolute()
            or directory.resolve(strict=True) != directory
            or not directory.is_dir()
            or directory.stat().st_uid != os.getuid()
            or directory.stat().st_mode & 0o077
        ):
            raise ValueError
    except (OSError, RuntimeError, ValueError):
        raise ValueError("Private directory required for worker discovery") from None
    alias_key = secrets.token_bytes(32)
    accepted: list[PreparedWorker] = []
    provider_contexts: list[dict[str, str]] = []
    for index, config in enumerate(workers, start=1):
        try:
            intent = bind_request_module(
                private_target_request(config.spec.selector), module, interface
            )
            private = Path(tempfile.mkdtemp(prefix="target-", dir=directory))
            path = private / "capabilities.json"
            environment = config.environment()
            environment.update(PYTHONDONTWRITEBYTECODE="1", PYTHONSAFEPATH="1")
            result = preflight(
                module,
                interface=interface,
                slot=0 if config.spec.selector.slot is None else config.spec.selector.slot,
                timeout=timeout,
                output_path=path,
                target_request=intent,
                provider_environment=environment,
                alias_key=alias_key,
            )
            require_request_module(intent, module, interface)
            proof = result.target_proof
            if (
                result.status != "ok"
                or type(result.local_target_cleanup_rv) is not int
                or result.local_target_cleanup_rv != 0
                or result.module_path != str(module)
                or result.requested_interface != interface
                or proof is None
                or type(result.selected_slot_id) is not int
                or result.selected_slot_id != proof.raw_id
                or type(result.slot_index) is not int
                or result.slot_index != proof.slot_index
                or (
                    config.spec.selector.slot is not None
                    and proof.slot_index != config.spec.selector.slot
                )
                or (
                    result.local_alias_hint is not None
                    and not _SHA256.fullmatch(result.local_alias_hint)
                )
            ):
                raise ValueError
        except (OSError, RuntimeError, TypeError, ValueError):
            raise ValueError(
                f"Worker {index} target or discovery cleanup was not confirmed"
            ) from None
        hint = result.local_alias_hint
        for other_env, other in zip(provider_contexts, accepted, strict=True):
            same_slot = proof.raw_id == other.binding[1].raw_id
            other_hint = other.manifest.local_alias_hint
            if (same_slot and other_env == environment) or (
                hint is not None and hint == other_hint
            ):
                raise ValueError("Worker selectors identify the same target")
            if same_slot and (hint is None or other_hint is None):
                raise ValueError("Worker target independence is unconfirmed")
        provider_contexts.append(environment)
        accepted.append(PreparedWorker(config.spec.id, (intent, proof), path, result, config))
    return tuple(accepted)


@dataclass(frozen=True, slots=True)
class WorkerCapabilityContract:
    capability: CapabilityIdentityV1
    observed_flags: tuple[tuple[int, int], ...]


def verify_worker_capabilities(
    manifests: tuple[CapabilityManifest, ...], *, expected: WorkerCapabilityContract | None = None
) -> WorkerCapabilityContract:
    """Check comparable collection facts without equating client hashes or backends."""
    if not manifests:
        raise ValueError("No worker capabilities were observed")
    comparable = expected
    for index, manifest in enumerate(manifests, start=1):
        try:
            if (
                manifest.status != "ok"
                or manifest.error
                or not isinstance(manifest.mechanism_info, dict)
                or any(
                    not isinstance(info, dict) or "error" in info
                    for info in manifest.mechanism_info.values()
                )
            ):
                raise ValueError
            identity = capability_identity_v1(manifest)
            actual = WorkerCapabilityContract(
                identity, observed_mechanism_flags(identity, manifest.mechanism_info)
            )
        except (ValueError, TypeError):
            raise ValueError(f"Worker {index} capability observation was not confirmed") from None
        if comparable is None:
            comparable = actual
        elif actual != comparable:
            context = "the plan" if expected is not None else "the prepared worker pool"
            raise ValueError(f"Worker {index} capability observation does not match {context}")
    assert comparable is not None
    return comparable
