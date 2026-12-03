"""Shared fakes and builders for the durability test family.

Fakes, builders, fixtures, and constants shared across durability
test themes live here, moved verbatim from the original durability
test module. Imported by the durability test files.

Patching durability in tests goes only through the ``patch_durability``
pair (guard-enforced): the plain ``patch_durability(monkeypatch, ...)``
form when the test has a ``monkeypatch`` fixture and the patch lives
until teardown, or the ``patch_durability_object(mod, ...)`` twin for
scoped (fault-then-clean-retry), callback, and fixture-less tests. Both
share the facade/leaf discovery core; they differ only in lifetime.
"""

from __future__ import annotations

import ast
import builtins
import contextlib
import importlib
import json
import subprocess
import sys
import types
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from pkcs11_check.core import _counters_durability as durability
from pkcs11_check.core import call_counters

_UUID_A = "a" * 32
_UUID_B = "b" * 32
_RUN = "R1"


def _counts_block(
    n: int, *, fn: str = "C_Login", module: str = "m", bucket: str = "test"
) -> dict[str, Any]:
    """A minimal valid module-first block with ``n`` identical calls."""
    if n == 0:
        return {"total_calls": 0, "by_module": {}}
    return {
        "total_calls": n,
        "by_module": {
            module: {
                "calls": n,
                "buckets": {
                    bucket: {
                        "calls": n,
                        "by_fn": {fn: {"calls": n, "by_rv": {"0": {"name": "CKR_OK", "count": n}}}},
                    }
                },
            }
        },
    }


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> Path:
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
    return path


def _marker(target: str, attempt: int) -> dict[str, Any]:
    return {"$report_type": "IsolatedUnitReport", "target": target, "attempt": attempt}


def _test_report(nodeid: str, when: str, entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "$report_type": "TestReport",
        "nodeid": nodeid,
        "when": when,
        "outcome": "passed",
        "user_properties": [["pkcs11_call_counters", entry]],
    }


def _test_entry(
    pid: int, block: dict[str, Any], *, extra: dict[str, Any] | None = None
) -> dict[str, Any]:
    entry: dict[str, Any] = {"pid": pid}
    entry.update(block)
    if extra:
        entry.update(extra)
    return entry


def _partial_record(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "$report_type": "CallCountersPartial",
        "worker_uuid": _UUID_A,
        "truncated": True,
        "run_id": _RUN,
        "unit": "a.py",
        "attempt": 0,
        "pid": 100,
    }
    record.update(_counts_block(5))
    record.update(overrides)
    return record


def _lost_record(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "$report_type": "CallCountersLost",
        "end_state": "crashed",
        "scope_index": 1,
        "worker_uuid": _UUID_A,
        "pid": 100,
        "run_id": _RUN,
        "unit": "a.py",
        "attempt": 0,
    }
    record.update(overrides)
    return record


@pytest.fixture
def engaged(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Engage durability: counters dir + identity env, clean counter state."""
    call_counters.reset_for_tests()
    root = tmp_path / "counters"
    monkeypatch.setenv(durability.COUNTERS_DIR_ENV, str(root))
    monkeypatch.setenv(durability.COUNTERS_UNIT_ENV, "a.py")
    monkeypatch.setenv(durability.COUNTERS_ATTEMPT_ENV, "0")
    monkeypatch.setenv(durability.COUNTERS_ROLE_ENV, "unit")
    monkeypatch.setenv(call_counters.RUN_ID_ENV, _RUN)
    yield root
    call_counters.reset_for_tests()
    monkeypatch.undo()


@pytest.fixture
def disengaged(monkeypatch: pytest.MonkeyPatch) -> None:
    call_counters.reset_for_tests()
    monkeypatch.delenv(durability.COUNTERS_DIR_ENV, raising=False)
    yield
    call_counters.reset_for_tests()


def _record_calls(n: int, *, fn: str = "C_Login") -> None:
    for _ in range(n):
        call_counters.record_call(fn)
        call_counters.record_return(fn, 0)


def _fake_popen_factory(
    *,
    on_spawn: Any = None,
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
    pid: int = 424242,
) -> Any:
    """Build a subprocess.Popen double honoring the runner's call shape.

    Runs ``on_spawn(*args, **kwargs)`` at construction (may raise to
    fail the spawn, like the old ``subprocess.run`` doubles did),
    then serves ``communicate``/``kill``/``wait``/``poll`` with canned
    output. Context-manager protocol included (the runner uses ``with``).
    """

    class _FakePopen:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.args = args
            self.kwargs = kwargs
            self.pid = pid
            self.returncode: int | None = None
            if on_spawn is not None:
                on_spawn(*args, **kwargs)

        def __enter__(self) -> _FakePopen:
            return self

        def __exit__(self, *exc: Any) -> bool:
            self.wait()
            return False

        def communicate(self, timeout: Any = None) -> tuple[str, str]:
            if self.returncode is None:
                self.returncode = returncode
            return (stdout, stderr)

        def kill(self) -> None:
            self.returncode = -9

        def wait(self, timeout: Any = None) -> int:
            if self.returncode is None:
                self.returncode = returncode
            return self.returncode

        def poll(self) -> int | None:
            return self.returncode

    return _FakePopen


def _coverage_payload(
    counters: Any, *, receipt: dict[str, Any] | None = None, receipts: Any = None
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "call_log": {},
        "mechanism_counts": {},
        "call_log_ok": {},
        "mechanism_rv_counts": {},
        "probes_lost": 0,
    }
    if counters is not None:
        payload["call_counters"] = counters
    if receipt is not None:
        payload["receipt"] = receipt
    if receipts is not None:
        payload["receipts"] = receipts
    return payload


def _plant_producer(
    root: Path,
    *,
    uuid: str,
    unit: str = "a.py",
    attempt: int = 0,
    pid: int,
    birth: int | None,
    run_id: str = _RUN,
    role: str = "unit",
    in_progress: dict[str, Any] | None = None,
    journal: list[dict[str, Any]] | None = None,
    journal_seq: int | None = -1,
    receipts: list[dict[str, Any]] | None = None,
    probes_lost: Any = None,
    isolation: str | None = "file",
    lost_keys: list[dict[str, Any]] | None = None,
) -> dict[str, Path]:
    """Plant registry + sidecar + journal files for a (possibly dead) producer.

    ``journal_seq`` defaults to ``len(journal)`` (a cleanly flushed producer);
    pass ``None`` to omit it from the sidecar (an ambiguity the collector
    reads as conflict when the journal is non-empty, folding the snapshot
    only). ``receipts`` seeds the sidecar's folded-probe receipt list (a
    parent that flushed after ingesting probes). ``probes_lost`` seeds the
    sidecar's loss scalar (omitted when None; pass garbage to plant a
    mistyped scalar). ``isolation`` seeds the registry isolation stamp
    (pass None to plant a legacy isolation-less registry). ``lost_keys``
    seeds the sidecar's keyed-loss set (omitted when None).
    """
    reg_dir = root / "registrations"
    reg_dir.mkdir(parents=True, exist_ok=True)
    sidecar = root / f"{uuid}-nonce1.partial.json"
    journal_path = root / f"{uuid}-nonce1.windows.jsonl"
    content = {
        "worker_uuid": uuid,
        "run_id": run_id,
        "unit": unit,
        "attempt": attempt,
        "pid": pid,
        "role": role,
        "timestamp": 1234.5,
        "sidecar": str(sidecar),
        # Birth 0 mirrors real registration on unverifiable platforms
        # (birth_token_for_pid() is None there): the registry stays valid.
        "birth_token": birth if birth is not None else 0,
    }
    if isolation is not None:
        content["isolation"] = isolation
    (reg_dir / f"{uuid}.json").write_text(json.dumps(content), encoding="utf-8")
    if in_progress is not None:
        sidecar_content: dict[str, Any] = {
            "worker_uuid": uuid,
            "run_id": run_id,
            "unit": unit,
            "attempt": attempt,
            "pid": pid,
            "in_progress": in_progress,
            "receipts": list(receipts) if receipts else [],
        }
        seq = len(journal or []) if journal_seq == -1 else journal_seq
        if seq is not None:
            sidecar_content["journal_seq"] = seq
        # Birth bind mirrors production (#88R31-4): omitted when None
        # (unverifiable platform), so legacy shapes stay byte-identical.
        if birth is not None:
            sidecar_content["birth_token"] = birth
        if probes_lost is not None:
            sidecar_content["probes_lost"] = probes_lost
        if lost_keys is not None:
            sidecar_content["lost_keys"] = lost_keys
        sidecar.write_text(json.dumps(sidecar_content), encoding="utf-8")
    if journal:
        journal_path.write_text(
            "".join(json.dumps(line) + "\n" for line in journal), encoding="utf-8"
        )
    return {"registry": reg_dir / f"{uuid}.json", "sidecar": sidecar, "journal": journal_path}


_AUTO_WRITER: Any = object()

_AUTO_DEAD_PID = 5000000

_auto_dead_pid_verified = False


def _plant_probe_orphan(
    root: Path,
    *,
    parent_uuid: str,
    seq: int,
    child_uuid: str = _UUID_B,
    counters: list[list[Any]] | None = None,
    nonce: str = "feedface",
    lost_keys: list[dict[str, Any]] | None = None,
    identity: dict[str, Any] | None = None,
    probes_lost: Any = None,
    pid: Any = _AUTO_WRITER,
    birth: Any = _AUTO_WRITER,
) -> Path:
    """Plant a retained probe sidecar ``probe-<parent8>-<seq>-<nonce>.json``.

    Mirrors the runner's filename (parent uuid prefix, assigned seqno) and
    the child's payload (child uuid, echoed seqno, flat counter rows, and
    the child's own keyed-loss set when given). ``identity`` seeds the F2
    self-describing block (parent_uuid/run_id/unit/attempt/role/isolation);
    omitted entirely for legacy shape (filename carries the only identity).
    ``probes_lost`` seeds the child's unkeyed-loss scalar when given
    (pass garbage to plant a mistyped scalar).
    Writer identity defaults to a proven-dead pid (#88R33-4):
    production always stamps the writer, so the default models a dead
    writer (adoptable); pass ``pid=None`` explicitly for a truly
    unstamped (legacy/hand-crafted) shape. An explicit pid without a
    birth keeps presence semantics (birth omitted). The auto pid sits
    above every platform pid ceiling, so it can never recycle; its
    dead-proof is asserted once, loudly.
    """
    global _auto_dead_pid_verified
    if pid is _AUTO_WRITER and birth is _AUTO_WRITER:
        if not _auto_dead_pid_verified:
            assert durability._pid_dead_proven(_AUTO_DEAD_PID), "auto pid must be dead"
            _auto_dead_pid_verified = True
        pid, birth = _AUTO_DEAD_PID, None
    elif pid is _AUTO_WRITER:
        pid = _AUTO_DEAD_PID
    elif birth is _AUTO_WRITER:
        birth = None
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"probe-{parent_uuid[:8]}-{seq}-{nonce}.json"
    payload: dict[str, Any] = {
        "worker_uuid": child_uuid,
        "probe_seq": seq,
        "counters": counters if counters is not None else [["m", "C_Login", 0, 4]],
    }
    if lost_keys is not None:
        payload["lost_keys"] = lost_keys
    if probes_lost is not None:
        payload["probes_lost"] = probes_lost
    if identity is not None:
        payload.update(identity)
    if pid is not None:
        payload["pid"] = pid
    if birth is not None:
        payload["birth_token"] = birth
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _probeid_identity(
    parent: str, run_id: str = _RUN, unit: str = "a.py", attempt: int = 0
) -> dict[str, Any]:
    """Full F2 self-describing block for a planted orphan."""
    return {
        "parent_uuid": parent,
        "run_id": run_id,
        "unit": unit,
        "attempt": attempt,
        "role": "unit",
        "isolation": "file",
    }


def _dead_pid_with_birth() -> tuple[int, int | None]:
    """Spawn a short-lived child; return its (pid, birth) for planting."""
    proc = subprocess.Popen(
        [sys.executable, "-c", "pass"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    pid = proc.pid
    birth = durability.birth_token_for_pid(pid)
    proc.wait(timeout=30)
    assert proc.poll() is not None
    return pid, birth


def _broken_writer(path: Any, payload: Any) -> None:
    """A sidecar writer that always fails (K-boundary rollback tests)."""
    raise durability.CounterPersistenceError("disk full")


def _read_sidecar() -> dict[str, Any]:
    info = call_counters.registration_info()
    assert info is not None
    return json.loads(Path(info["sidecar_path"]).read_text(encoding="utf-8"))


def _lost_key(parent: str, seq: int) -> dict[str, Any]:
    return {"parent_uuid": parent, "probe_seq": seq}


def _collect_crashed88(
    root: Path, child: Path, *, status: str = "crashed", returncode: int | None = -11
) -> list[dict[str, Any]]:
    _write_jsonl(child, [{"$report_type": "SessionStart"}, _marker("a.py", 0)])
    return durability.collect_unit(
        root, unit="a.py", child_jsonl=child, status=status, returncode=returncode
    )


def _plant_probe_tmp(
    orphan: Path, payload: dict[str, Any] | None, *, raw: str | None = None, pid: int = 999
) -> Path:
    """Plant an orphan probe-rewrite tmp (probe tmps carry no nonce)."""
    tmp = orphan.with_name(f"{orphan.name}.tmp-{pid}")
    if raw is not None:
        tmp.write_text(raw, encoding="utf-8")
    else:
        assert payload is not None
        tmp.write_text(json.dumps(payload), encoding="utf-8")
    return tmp


def _probe_tmp_payload(
    child_uuid: str,
    seq: int,
    counters: list[list[Any]],
    *,
    parent_uuid: str = _UUID_A,
    finalized: bool = True,
    run_id: str = _RUN,
    unit: str = "a.py",
    attempt: int = 0,
) -> dict[str, Any]:
    """A complete probe-rewrite tmp payload (mirrors write_probe_sidecar)."""
    payload: dict[str, Any] = {
        "worker_uuid": child_uuid,
        "probe_seq": seq,
        "counters": counters,
        "parent_uuid": parent_uuid,
        "run_id": run_id,
        "unit": unit,
        "attempt": attempt,
        "role": "unit",
        "isolation": "file",
    }
    if not finalized:
        payload["finalized"] = False
    return payload


_DURABILITY_FACADE = "pkcs11_check.core._counters_durability"
_DURABILITY_LEAF_PREFIX = "_durability_"


class DurabilityFamily(NamedTuple):
    """Family modules (dotted) + moved names, parsed off the facade file."""

    facade: str
    leaves: tuple[str, ...]
    moved: frozenset[str]


_FAMILY_CACHE: dict[tuple[str, int], DurabilityFamily] = {}


def discover_durability_family(facade_path: Path | None = None) -> DurabilityFamily:
    """Parse the facade file into (family modules, moved names).

    Shared by the facade guard and ``patch_durability`` (ONE discovery
    function: the guard and the helper can never disagree on what moved).
    The moved-name set is the union of the facade's explicit
    ``from ._durability_* import ...`` names (both spellings when aliased).
    Fails CLOSED (ValueError) on any other leaf re-export spelling:
    ``import *``, absolute from-imports, module-import re-exports, or a
    module-level ``__getattr__``. Results cache by (path, mtime).
    """
    path = Path(str(durability.__file__)) if facade_path is None else Path(facade_path)
    key = (str(path), path.stat().st_mtime_ns)
    cached = _FAMILY_CACHE.get(key)
    if cached is not None:
        return cached
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "__getattr__":
            raise ValueError(f"facade {path} defines module __getattr__: unhandled re-export")
    moved: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[-1].startswith(_DURABILITY_LEAF_PREFIX):
                    raise ValueError(
                        f"facade {path} module-imports leaf {alias.name}: use relative from-import"
                    )
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            last = module.split(".")[-1] if module else ""
            if any(a.name == "*" for a in node.names):
                raise ValueError(f"facade {path} star-imports {module or '.'}: unhandled re-export")
            if node.level and not module:
                for alias in node.names:
                    if alias.name.startswith(_DURABILITY_LEAF_PREFIX):
                        raise ValueError(
                            f"facade {path} module-imports leaf {alias.name}: "
                            "use relative from-import"
                        )
            elif node.level and last.startswith(_DURABILITY_LEAF_PREFIX):
                for alias in node.names:
                    if alias.name == "*":
                        raise ValueError(f"facade {path} star-imports leaf {module}")
                    moved.setdefault(module, set()).update({alias.name, alias.asname} - {None})
            elif not node.level and (
                last.startswith(_DURABILITY_LEAF_PREFIX)
                or any(a.name.startswith(_DURABILITY_LEAF_PREFIX) for a in node.names)
            ):
                raise ValueError(
                    f"facade {path} absolute-imports leaf ({module}): use relative from-import"
                )
            elif node.level and any(a.name.startswith(_DURABILITY_LEAF_PREFIX) for a in node.names):
                raise ValueError(
                    f"facade {path} module-imports leaf via .{module}: use relative from-import"
                )
    leaves = tuple(sorted(f"pkcs11_check.core.{short}" for short in moved))
    names = frozenset(name for group in moved.values() for name in group)
    family = DurabilityFamily(facade=_DURABILITY_FACADE, leaves=leaves, moved=names)
    _FAMILY_CACHE[key] = family
    return family


# Mutable module state (single-owner rule): each global keeps exactly ONE
# owner binding; the helper asserts no copy exists (k5) instead of fanning out.
_DURABILITY_STATE_GLOBALS = frozenset(
    {
        "_dir_cache",
        "_BARRIER_LOCKS",
        "_BARRIER_THREAD_META",
        "_BARRIER_THREAD_GATES",
        "_replace_fallback_warned",
        "_STAGING_SNAPSHOT_SLOT",
    }
)

_PATCH_MISSING = object()


def _resolve_patch_targets(name: str) -> list[types.ModuleType]:
    """Family modules to patch for ``name`` (helper targeting rules).

    Original = the facade binding, else the owner's when the facade does
    not bind it; patch every module whose binding ``is`` the original.
    Unknown non-builtin names raise (raising=True preserved); unbound
    builtin names shadow-inject into ALL family modules; state globals
    patch the SINGLE owner binding and assert no copy exists. A family
    module binding a DIFFERENT object under the name raises instead of
    being silently skipped (fail-closed: a skipped sibling keeps a live
    unpatched copy, which is exactly the F-D bug this helper exists to
    kill).
    """
    family = discover_durability_family()
    modules = [importlib.import_module(dotted) for dotted in (family.facade, *family.leaves)]
    if name in _DURABILITY_STATE_GLOBALS:
        binders = [module for module in modules if hasattr(module, name)]
        if len(binders) != 1:
            raise AssertionError(
                f"state global {name!r} bound in {len(binders)} family modules,"
                " want 1 (k5 copy-rebind)"
            )
        return binders
    facade_module = modules[0]
    if hasattr(facade_module, name):
        original = getattr(facade_module, name)
        targets = []
        for module in modules:
            value = getattr(module, name, _PATCH_MISSING)
            if value is _PATCH_MISSING:
                continue
            if value is not original:
                raise ValueError(
                    f"cannot patch {name!r}: {module.__name__} binds a different object"
                    " than the facade original"
                )
            targets.append(module)
        return targets
    bound: list[tuple[types.ModuleType, Any]] = []
    for module in modules[1:]:
        try:
            bound.append((module, getattr(module, name)))
        except AttributeError:
            continue
    if not bound:
        # Builtin-shadow injection applies ONLY when the name is bound
        # nowhere: a leaf that really binds a builtin name (e.g. its own
        # module-global `open`) takes the owner path above, and the helper
        # patches just the real holder(s). Rationale: (1) the contract
        # orders facade-original, then owner, and consults builtin-ness
        # only for the bound-nowhere fallback — injecting everywhere would
        # CLOBBER the leaf's real binding, and that leaf's code resolves
        # the bare name to its own global, not the builtin, so the shadow
        # would corrupt behavior the real binding defines; (2) a leaf
        # binding a builtin name at module scope is pathological (it
        # shadows the builtin for the whole module), and any shadow-intent
        # misfire stays loud via the facade rule that every
        # fault-injection site is shown firing; (3) raising on
        # builtin-plus-bound would strand a legitimately patchable real
        # binding with no helper path (the guard forbids direct patching
        # of moved names). Real binding wins; pinned by test below.
        if name in vars(builtins):
            return modules
        raise AttributeError(
            f"cannot patch {name!r}: bound nowhere in the durability family "
            f"{[family.facade, *family.leaves]}"
        )
    distinct: list[Any] = []
    for _, value in bound:
        if not any(value is seen for seen in distinct):
            distinct.append(value)
    if len(distinct) > 1:
        raise ValueError(f"cannot patch {name!r}: distinct objects across owner modules")
    return [module for module, _ in bound]


def _durability_setattr(
    monkeypatch: pytest.MonkeyPatch,
    module: types.ModuleType,
    name: str,
    value: Any,
    *,
    raising: bool,
) -> None:
    """Single choke point for plain-form helper-applied patches (audit anchor).

    Covers the ``patch_durability(monkeypatch, ...)`` form only. The
    ``patch_durability_object`` twin applies its own ``setattr`` over the
    same resolved targets: routing it through here would couple its
    teardown to monkeypatch's undo order, which appends before writing
    on older pytest and would strand the facade on rollback.
    """
    monkeypatch.setattr(module, name, value, raising=raising)


def patch_durability(monkeypatch: pytest.MonkeyPatch, name: str, value: Any) -> None:
    """Patch ``name`` to ``value`` across the durability family.

    Reproduces single-namespace patch semantics after the facade/leaf split: every
    family module whose binding ``is`` the original is patched, so no
    caller keeps a stale copy. Unknown names raise; builtin shadows
    inject everywhere; state globals assert single-ownership. Teardown
    rides monkeypatch (undo removes injections that were absent before).
    """
    for module in _resolve_patch_targets(name):
        _durability_setattr(monkeypatch, module, name, value, raising=hasattr(module, name))


@contextlib.contextmanager
def patch_durability_object(mod: types.ModuleType, name: str, new: Any) -> Iterator[Any]:
    """Narrow ``mock.patch.object(mod, name, new)`` twin across the family.

    Same 3-positional shape, same object set in every target module,
    restores (or deletes injections) on exit even under exception, and
    nests (inner exit restores the outer value). ``mod`` is a
    family-membership assertion only (facade or any leaf; anything else
    raises TypeError) -- it never narrows targets, which always follow
    :func:`_resolve_patch_targets`. Making it select would recreate the
    stale-sibling bug the helper exists to prevent.
    """
    family = discover_durability_family()
    if getattr(mod, "__name__", None) not in (family.facade, *family.leaves):
        raise TypeError(f"patch_durability_object target {mod!r} is not a durability family module")
    targets = _resolve_patch_targets(name)
    saved = [(target, getattr(target, name, _PATCH_MISSING)) for target in targets]
    applied: list[tuple[types.ModuleType, Any]] = []
    try:
        for target, old in saved:
            setattr(target, name, new)
            applied.append((target, old))
        yield new
    finally:
        # Restore only what was actually patched: a mid-loop setattr
        # failure must unwind the earlier targets, while untouched ones
        # (in particular missing-before names, whose delattr would raise)
        # are left alone and the original error propagates.
        for target, old in applied:
            if old is _PATCH_MISSING:
                delattr(target, name)
            else:
                setattr(target, name, old)


def _plant_consumed_marker_setup(
    engaged: Path,
    *,
    dead_pid_with_birth: Callable[[], tuple[int, int | None]],
    counts_block: Callable[..., dict[str, Any]],
    plant_producer: Callable[..., dict[str, Path]],
    plant_probe_orphan: Callable[..., Path],
    f2_identity: Callable[..., dict[str, Any]],
) -> tuple[int, dict[str, Path], list[list[Any]], Path]:
    """Plant the producer + consumed-marker setup for the sweep tests.

    Shared by the nine ``TestSweepAndFence`` consumed-marker tests: a
    dead-pid draw, a producer (UUID_A, hardcoded birth 424243, one
    (2, C_Digest) block), a probe orphan renamed to ``probe-consumed-``.
    Returns (pid, planted, rows, marker).

    The planters are explicit parameters — not module globals — so the
    sweep files pass their own (possibly monkeypatched) bindings and
    per-module patch transparency is preserved.
    """
    pid, _ = dead_pid_with_birth()
    planted = plant_producer(
        engaged,
        uuid=_UUID_A,
        pid=pid,
        birth=424243,
        in_progress=counts_block(2, fn="C_Digest"),
    )
    rows = [["m", "C_Digest", 0, 1]]
    marker_src = plant_probe_orphan(
        engaged,
        parent_uuid=_UUID_A,
        seq=0,
        counters=[list(row) for row in rows],
        identity=f2_identity(_UUID_A),
        pid=pid,
        birth=None,
    )
    marker = marker_src.with_name(marker_src.name.replace("probe-", "probe-consumed-", 1))
    marker_src.rename(marker)
    return pid, planted, rows, marker
