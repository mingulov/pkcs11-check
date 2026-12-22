"""Static placement for audited isolated units; it never schedules a PKCS#11 call."""

from __future__ import annotations

import os
import signal
import time
import tomllib
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
from copy import copy
from dataclasses import dataclass
from functools import wraps
from pathlib import Path
from threading import Event, Lock, current_thread, main_thread


def _count(value: int | None) -> None:
    if value is not None and (type(value) is not int or value < 0):
        raise ValueError("capacity and demand must be nonnegative integers or unknown")


@dataclass(frozen=True)
class Demand:
    """Conservative peak simultaneous handles in one existing isolated unit."""

    sessions: int
    rw_sessions: int = 0

    def __post_init__(self) -> None:
        _count(self.sessions)
        _count(self.rw_sessions)
        if self.rw_sessions > self.sessions:
            raise ValueError("read/write demand cannot exceed all sessions")


@dataclass(frozen=True)
class Limits:
    """Host slots and spare target handles are distinct limits, never skip rules."""

    requested: int
    cpu: int | None = None
    memory: int | None = None
    sessions: int | None = None
    rw_sessions: int | None = None

    def __post_init__(self) -> None:
        _count(self.requested)
        for value in (self.cpu, self.memory, self.sessions, self.rw_sessions):
            _count(value)
        if self.requested < 1:
            raise ValueError("requested workers must be a positive integer")


@dataclass(frozen=True)
class Placement:
    index: int
    interval: int
    lane: int
    width: int
    reason: str | None


def spare_sessions(
    *, maximum: int | None, used: int | None, reserved: int, attested: int | None
) -> int | None:
    """Join normalized finite observations with an attested *post-reservation* bound.

    Pass None for an unobserved, unavailable, or non-finite maximum. An
    effectively-infinite PKCS#11 maximum is not a finite maximum of zero.
    A positively observed bound of zero can never be widened by attestation.
    """
    for value in (maximum, used, reserved, attested):
        _count(value)
    observed = (
        max(0, maximum - used - reserved) if maximum is not None and used is not None else None
    )
    if observed is None:
        if maximum is not None and attested is not None:
            return min(attested, max(0, maximum - reserved))
        return attested
    return observed if attested is None else min(observed, attested)


def _compatible_width(eligible: Sequence[Demand], limits: Limits) -> tuple[int, str | None]:
    if limits.requested == 1:
        return 1, "requested serial"

    width, reason = limits.requested, None
    for bound, name in (
        (len(eligible), "eligible unit count"),
        (limits.cpu, "CPU"),
        (limits.memory, "memory"),
    ):
        if bound is None and width > 1:
            width, reason = 1, f"{name} bound unknown"
        elif bound is not None and max(1, bound) < width:
            width, reason = max(1, bound), f"{name} bound"

    # Conservatively assume any set of lanes may overlap. Order of completion
    # cannot authorize a larger width. Exclusivity never skips a selected unit.
    for values, available, name in (
        ([d.sessions for d in eligible], limits.sessions, "session"),
        ([d.rw_sessions for d in eligible], limits.rw_sessions, "read/write session"),
    ):
        largest = sorted(values, reverse=True)[:width]
        if width < 2 or not any(largest):
            continue
        if available is None:
            width, reason = 1, f"{name} headroom unknown"
        else:
            load = sum(largest)
            while width > 1 and load > available:
                load -= largest.pop()
                width -= 1
                reason = f"{name} headroom"
    return width, reason


def place(units: Sequence[Demand | None], limits: Limits) -> tuple[Placement, ...]:
    """Place consecutive proven-independent intervals; None is an exclusive barrier."""
    planned: list[Placement] = []
    cursor, interval = 0, 0
    while cursor < len(units):
        if units[cursor] is None:
            planned.append(Placement(cursor, interval, 0, 1, "exclusive unit"))
            cursor += 1
        else:
            first = cursor
            eligible = []
            while cursor < len(units) and (demand := units[cursor]) is not None:
                eligible.append(demand)
                cursor += 1
            width, reason = _compatible_width(eligible, limits)
            planned.extend(
                Placement(i, interval, (i - first) % width, width, reason)
                for i in range(first, cursor)
            )
        interval += 1
    return tuple(planned)


# This is a package-source review list, not a marker and not a provider hint.
# A late sibling or a copied file with the same basename never expands it.
PUBLIC_WORKER_UNIT_ENV = "PKCS11_CHECK_PUBLIC_WORKER_UNIT"
_CHARACTERIZATION = Path(__file__).resolve().parents[1] / "testcases" / "characterization"
_AUDITED_PUBLIC_DIGESTS = {
    "probe_public_digest.py": frozenset({"test_sha256_abc_single", "test_sha256_abc_stream_1_2"}),
    "probe_sha2.py": (
        frozenset(
            f"test_sha2_common_abc[{shape}-{algorithm}]"
            for shape in ("single", "multipart")
            for algorithm in ("sha224", "sha384", "sha512")
        )
        | frozenset(
            f"test_sha2_block_boundaries[{size}-{algorithm}]"
            for size in ("below", "at", "above")
            for algorithm in ("sha224", "sha256", "sha384", "sha512")
        )
    ),
    "probe_digest_families.py": frozenset(
        f"test_digest_public_abc[{shape}-{algorithm}]"
        for shape in ("single", "multipart")
        for algorithm in (
            "md5",
            "sha1",
            "ripemd160",
            "sha512_224",
            "sha512_256",
            "blake2b_160",
            "blake2b_256",
            "blake2b_384",
            "blake2b_512",
        )
    ),
}


def audited_public_cases(file: Path) -> frozenset[str]:
    path = file.resolve()
    if path.parent != _CHARACTERIZATION or path.name != file.name:
        return frozenset()
    return _AUDITED_PUBLIC_DIGESTS.get(path.name, frozenset())


def audited_worker_case(file: Path, name: str, issued: str) -> bool:
    """Require the scoped parent unit and this exact bundled case to agree."""
    target_file, sep, node = issued.partition("::")
    return (
        bool(target_file)
        and Path(target_file).is_absolute()
        and Path(target_file).resolve() == file.resolve()
        and name in audited_public_cases(file)
        and (not sep or node == name)
    )


CPU_SLOTS_ENV = "PKCS11_CHECK_LOCAL_WORKER_CPU_SLOTS"
MEMORY_SLOTS_ENV = "PKCS11_CHECK_LOCAL_WORKER_MEMORY_SLOTS"
SESSION_HEADROOM_ENV = "PKCS11_CHECK_LOCAL_WORKER_SESSION_HEADROOM"
LOCAL_WORKER_ENV = frozenset(
    {CPU_SLOTS_ENV, MEMORY_SLOTS_ENV, SESSION_HEADROOM_ENV, PUBLIC_WORKER_UNIT_ENV}
)


def local_limits(
    requested: int,
    env: Mapping[str, str],
    *,
    observed_cpu: int | None,
    observed_sessions: int | None,
) -> Limits:
    """Consume only explicit allocation bounds; a known stricter fact always wins."""

    def bound(key: str, observed: int | None = None) -> int | None:
        raw = env.get(key, "")
        if not raw.isascii() or not raw.isdecimal() or len(raw) > 9:
            return None
        given = int(raw)
        return given if observed is None else min(given, observed)

    return Limits(
        requested=requested,
        cpu=bound(CPU_SLOTS_ENV, observed_cpu),
        memory=bound(MEMORY_SLOTS_ENV),
        sessions=bound(SESSION_HEADROOM_ENV, observed_sessions),
    )


class WaveStop:
    """A first-stop instant shared only by the owned child waiters."""

    def __init__(self) -> None:
        self._event = Event()
        self._lock = Lock()
        self._when: float | None = None
        self._signal_when: float | None = None

    @property
    def stopped(self) -> bool:
        return self._signal_when is not None or self._event.is_set()

    @property
    def when(self) -> float | None:
        with self._lock:
            cuts = [when for when in (self._when, self._signal_when) if when is not None]
            return min(cuts, default=None)

    def signal_request(self, *_: object) -> None:
        # Main-thread Python signal callback: never take the event/worker lock.
        if self._signal_when is None:
            self._signal_when = time.monotonic()

    def request(self) -> None:
        with self._lock:
            if self._when is None:
                self._when = time.monotonic()
                self._event.set()

    def wait(self, timeout: float) -> bool:
        return self.stopped or self._event.wait(timeout) or self.stopped


@contextmanager
def _owned_interrupt_fence(stop: WaveStop) -> Iterator[None]:
    if current_thread() is not main_thread():
        yield
        return
    original = signal.signal(signal.SIGINT, stop.signal_request)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, original)


@dataclass(frozen=True)
class WaveOutcome[I, R]:
    issue: I
    value: R | None
    error: Exception | None
    started: float
    finished: float
    # True is only a temporal gate. The parent still verifies teardown and
    # all required evidence through the normal outcome writer.
    accepted: bool


type _Observed[I, R] = tuple[I, R | None, Exception | None, float, float]


def run_wave[I, R](
    issues: Sequence[I], execute: Callable[[I, WaveStop], R], stop: WaveStop
) -> tuple[WaveOutcome[I, R], ...]:
    """Run one static owned wave; retain every result in issue order after drain."""
    if not issues:
        return ()

    def observe(issue: I) -> _Observed[I, R]:
        start = time.monotonic()
        try:
            return issue, execute(issue, stop), None, start, time.monotonic()
        except Exception as exc:
            return issue, None, exc, start, time.monotonic()

    futures: list[Future[_Observed[I, R]]] = []
    with _owned_interrupt_fence(stop):
        pool = ThreadPoolExecutor(max_workers=len(issues), thread_name_prefix="p11-unit")
        try:
            try:
                for issue in issues:
                    if stop.stopped:
                        break
                    futures.append(pool.submit(observe, issue))
            except KeyboardInterrupt:
                stop.request()
            except BaseException:
                stop.request()
                raise
            # A second Ctrl-C cannot skip draining an already issued child.
            for future in futures:
                while not future.done():
                    try:
                        future.result(timeout=0.05)
                    except TimeoutError:
                        pass
                    except KeyboardInterrupt:
                        stop.request()
        finally:
            pool.shutdown()
        fence = stop.when
        return tuple(
            WaveOutcome(*observed, accepted=fence is None or observed[4] < fence)
            for observed in (future.result() for future in futures)
        )


_PARENT_BOUNDS: ContextVar[Mapping[str, str] | None] = ContextVar(
    "local_worker_parent_bounds", default=None
)


def worker_bounds() -> Mapping[str, str]:
    return _PARENT_BOUNDS.get() or {}


def parent_worker_environment[**P, R](function: Callable[P, R]) -> Callable[P, R]:
    """Local admission inputs never reach collection, provider helpers or serial units."""

    @wraps(function)
    def invoke(*args: P.args, **kwargs: P.kwargs) -> R:
        saved = {key: os.environ.pop(key) for key in LOCAL_WORKER_ENV if key in os.environ}
        local = {key: value for key, value in saved.items() if key != PUBLIC_WORKER_UNIT_ENV}
        token = _PARENT_BOUNDS.set({**worker_bounds(), **local})
        try:
            return function(*args, **kwargs)
        finally:
            _PARENT_BOUNDS.reset(token)
            os.environ.update(saved)

    return invoke


def known_cpu_slots() -> int | None:
    """Use observed affinity and readable Linux cgroup-v2 limits, not host CPU total."""
    limits = []
    try:
        limits.append(len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        pass
    cgroup = Path("/sys/fs/cgroup")
    files = [cgroup / "cpu.max"]
    try:
        for line in Path("/proc/self/cgroup").read_text(encoding="ascii").splitlines():
            if line.startswith("0::/"):
                group = cgroup / line[4:]
                if group.is_relative_to(cgroup) and ".." not in group.parts:
                    files.extend(
                        p / "cpu.max"
                        for p in (group, *group.parents)
                        if p != cgroup and p.is_relative_to(cgroup)
                    )
                break
    except (OSError, UnicodeError):
        pass
    for path in files:
        try:
            quota, period = path.read_text(encoding="ascii").split()
            if quota != "max" and int(period) > 0:
                limits.append(max(1, int(quota) // int(period)))
        except (OSError, ValueError):
            continue
    return min(limits, default=None)


def has_unreviewed_pytest_configuration(path: Path, cwd: Path) -> bool:
    """Conservative ordinary-run check for hooks that can replace an audited fixture."""
    source_project = _CHARACTERIZATION.parents[3]
    package_conftest = _CHARACTERIZATION.parent / "conftest.py"
    roots = {path.parent, *path.parents, cwd, *cwd.parents}
    for root in roots:
        conf = root / "conftest.py"
        if conf != package_conftest and conf.exists():
            return True
        if any(
            (root / name).exists() for name in ("pytest.ini", ".pytest.ini", "setup.cfg", "tox.ini")
        ):
            return True
        project = root / "pyproject.toml"
        if not project.is_file():
            continue
        try:
            with project.open("rb") as stream:
                raw = stream.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                return True
            options = (
                tomllib.loads(raw.decode()).get("tool", {}).get("pytest", {}).get("ini_options", {})
            )
        except (OSError, ValueError, AttributeError):
            return True
        if options and (
            root != source_project
            or options.get("addopts") != "-v --tb=short"
            or options.get("pythonpath") != ["."]
        ):
            return True
    return False


def exact_pytest_display(args: Sequence[str], target: str) -> str | None:
    """Project one literal case using pytest's own root selection, no collection.

    This is only an aid to issue the stock final-collection allowlist. If the
    installed pytest API or root binding changes, no worker gets issued.
    """
    try:
        from _pytest.config import get_config
        from _pytest.config.findpaths import determine_setup
        from _pytest.pathlib import bestrelpath
        from pytest import UsageError
    except ImportError:
        return None

    file, sep, node = target.partition("::")
    path = Path(file)
    if not sep or not node or not path.is_absolute() or path.resolve() != path:
        return None
    try:
        config = get_config()
        parsed = config._parser.parse_known_args(list(args), namespace=copy(config.option))
        kwargs = dict(
            inifile=parsed.inifilename,
            args=parsed.file_or_dir,
            rootdir_cmd_arg=parsed.rootdir or None,
            invocation_dir=Path.cwd(),
        )
        # Pytest 8 does not yet include override_ini in this setup helper.
        from inspect import signature

        if "override_ini" in signature(determine_setup).parameters:
            kwargs["override_ini"] = parsed.override_ini
        root = determine_setup(**kwargs)[0]
        display = bestrelpath(root, path).replace(os.sep, "/")
        if not display or (root / display).resolve() != path:
            return None
        return f"{display}::{node}"
    except (AttributeError, OSError, TypeError, ValueError, UsageError):
        return None
