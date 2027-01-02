from __future__ import annotations

import ctypes
import errno
import mmap
import os
import sys
from pathlib import Path
from typing import Any

import pytest

import pkcs11_check.testcases._probes.honeypot as honeypot
import pkcs11_check.testcases._probes.output_length as output_length
from pkcs11_check.testcases._probes import _progress
from pkcs11_check.testcases._probes.honeypot import (
    SETUP_XFAIL_PREFIX,
    HoneypotUnavailable,
    demand_zero_buffer,
)


@pytest.fixture(autouse=True)
def reset_honeypot_cache() -> object:
    old_mapping = honeypot._honeypot_mapping
    old_size = honeypot._honeypot_size
    old_ptr = honeypot._honeypot_ptr
    old_retired = list(honeypot._retired_mappings)
    honeypot._honeypot_mapping = None
    honeypot._honeypot_size = 0
    honeypot._honeypot_ptr = None
    honeypot._retired_mappings.clear()
    try:
        yield
    finally:
        honeypot._honeypot_mapping = old_mapping
        honeypot._honeypot_size = old_size
        honeypot._honeypot_ptr = old_ptr
        honeypot._retired_mappings[:] = old_retired


def test_setup_xfail_prefix_value() -> None:
    assert SETUP_XFAIL_PREFIX == "SETUP_XFAIL:"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX mmap only")
def test_demand_zero_buffer_is_readable_far_past_a_small_buffer() -> None:
    ptr = demand_zero_buffer()
    # The whole point: indices far beyond any honestly-provisioned buffer read as 0.
    assert ptr[0] == 0
    assert ptr[(1 << 30) - 1] == 0  # Last byte of the smallest candidate mapping


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX mmap only")
def test_demand_zero_buffer_is_idempotent() -> None:
    ptr1 = demand_zero_buffer()
    ptr2 = demand_zero_buffer()
    # Both calls must return pointers to the same address (same process-lifetime mapping).
    assert ctypes.cast(ptr1, ctypes.c_void_p).value == ctypes.cast(ptr2, ctypes.c_void_p).value


def test_unavailable_carries_setup_xfail_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    import mmap as _mmap

    monkeypatch.delattr(_mmap, "MAP_ANONYMOUS", raising=False)
    with pytest.raises(HoneypotUnavailable) as exc:
        demand_zero_buffer()
    assert "POSIX" in str(exc.value)


@pytest.mark.skipif(sys.platform == "win32", reason="demand-zero honeypot needs POSIX mmap")
def test_overflow_error_falls_back_and_caches_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    real_mmap = mmap.mmap
    calls: list[int] = []

    def fake_mmap(fd: int, size: int, *, flags: int) -> mmap.mmap:
        calls.append(size)
        if len(calls) <= 2:
            raise OverflowError("candidate is too large")
        return real_mmap(fd, 4096, flags=flags)

    monkeypatch.setattr(mmap, "mmap", fake_mmap)

    ptr1 = demand_zero_buffer()
    ptr2 = demand_zero_buffer()

    assert calls == [*honeypot._HONEYPOT_SIZES[:3]]
    assert ptr1 is ptr2
    assert ptr1[0] == 0
    ptr1[0] = 0xA5
    assert ptr2[0] == 0xA5


@pytest.mark.skipif(sys.platform == "win32", reason="demand-zero honeypot needs POSIX mmap")
def test_overflow_error_exhaustion_reports_last_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    def fake_mmap(fd: int, size: int, *, flags: int) -> mmap.mmap:
        calls.append(size)
        raise OverflowError("allocation exhausted")

    monkeypatch.setattr(mmap, "mmap", fake_mmap)

    with pytest.raises(HoneypotUnavailable) as exc:
        demand_zero_buffer()

    assert calls == [*honeypot._HONEYPOT_SIZES]
    assert "allocation failed" in str(exc.value)
    assert "allocation exhausted" in str(exc.value)


@pytest.mark.skipif(sys.platform == "win32", reason="demand-zero honeypot needs POSIX mmap")
def test_unrelated_mmap_error_propagates_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    error = RuntimeError("unexpected mmap failure")

    def fake_mmap(fd: int, size: int, *, flags: int) -> mmap.mmap:
        raise error

    monkeypatch.setattr(mmap, "mmap", fake_mmap)

    with pytest.raises(RuntimeError) as exc:
        demand_zero_buffer()

    assert exc.value is error


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX mmap only")
def test_demand_zero_region_carries_pointer_and_mapped_length() -> None:
    try:
        region = honeypot.demand_zero_region(0)
    except HoneypotUnavailable as exc:
        if ctypes.sizeof(ctypes.c_void_p) != 4:
            raise
        pytest.skip(f"a 32-bit process may have no free GiB of address space: {exc}")
    assert region.mapped_length in honeypot._HONEYPOT_SIZES
    assert region.honest == 1
    assert region.ptr[0] == 0
    assert region.ptr[region.mapped_length - 1] == 0
    # demand_zero_buffer is built on the region: same mapping for no minimum.
    buf = demand_zero_buffer()
    assert ctypes.cast(buf, ctypes.c_void_p).value == ctypes.cast(region.ptr, ctypes.c_void_p).value


@pytest.mark.skipif(sys.platform == "win32", reason="demand-zero honeypot needs POSIX mmap")
def test_min_size_filters_smaller_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    real_mmap = mmap.mmap
    calls: list[int] = []

    def fake_mmap(fd: int, size: int, *, flags: int) -> mmap.mmap:
        calls.append(size)
        if size > (1 << 36):
            raise OverflowError("candidate is too large")
        return real_mmap(fd, 4096, flags=flags)

    monkeypatch.setattr(mmap, "mmap", fake_mmap)

    region = honeypot.demand_zero_region(1 << 35)

    # Only candidates satisfying the minimum are attempted.
    assert calls == [1 << 40, 1 << 38, 1 << 36]
    assert region.mapped_length == 1 << 36
    assert region.honest == 1


@pytest.mark.skipif(sys.platform == "win32", reason="demand-zero honeypot needs POSIX mmap")
def test_no_candidate_meeting_minimum_raises_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[int] = []

    def fake_mmap(fd: int, size: int, *, flags: int) -> mmap.mmap:
        calls.append(size)
        raise OverflowError("allocation exhausted")

    monkeypatch.setattr(mmap, "mmap", fake_mmap)

    with pytest.raises(HoneypotUnavailable):
        honeypot.demand_zero_region(1 << 35)
    # Candidates below the minimum are never attempted.
    assert calls == [1 << 40, 1 << 38, 1 << 36]

    with pytest.raises(HoneypotUnavailable) as exc:
        demand_zero_buffer(min_size=(1 << 40) + 1)
    assert "minimum" in str(exc.value).lower()


@pytest.mark.skipif(sys.platform == "win32", reason="demand-zero honeypot needs POSIX mmap")
def test_smaller_cached_mapping_is_never_returned(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(honeypot, "_HONEYPOT_SIZES", (4096,))
    small = honeypot.demand_zero_region(0)
    assert small.mapped_length == 4096
    small.ptr[0] = 0xA5

    monkeypatch.setattr(honeypot, "_HONEYPOT_SIZES", (8192,))
    big = honeypot.demand_zero_region(5000)

    assert big.mapped_length == 8192
    assert (
        ctypes.cast(big.ptr, ctypes.c_void_p).value != ctypes.cast(small.ptr, ctypes.c_void_p).value
    )
    # The superseded mapping stays alive: outstanding pointers keep working.
    assert small.ptr[0] == 0xA5

    # A later smaller request is satisfied by the larger cached mapping.
    again = honeypot.demand_zero_region(100)
    assert (
        ctypes.cast(again.ptr, ctypes.c_void_p).value == ctypes.cast(big.ptr, ctypes.c_void_p).value
    )


def test_hostile_unbacked_region_is_marked_not_honest() -> None:
    buf = (ctypes.c_ubyte * 8)()
    ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
    region = honeypot.hostile_unbacked_region(ptr)
    assert region.honest == 0
    assert region.mapped_length == 0


def _has_large_pages() -> bool:
    """Whether this system shows zeros in pages of 2 MiB if it is asked."""
    names = ("enabled", "use_zero_page", "hpage_pmd_size")
    try:
        said = [(honeypot._LARGE_PAGES / name).read_text(encoding="ascii") for name in names]
    except OSError:
        return False
    return "[never]" not in said[0] and said[1:] == ["1\n", f"{2 << 20}\n"]


def _new_region(which: str) -> tuple[int, int, Any]:
    """Where a region with zeros for the module begins, its length, and what keeps it."""
    if which == "region":
        region = honeypot.demand_zero_region()
        return ctypes.addressof(region.ptr.contents), region.mapped_length, region
    memory, _output = output_length._demand_zero_pair()
    return ctypes.addressof(ctypes.c_char.from_buffer(memory)), len(memory), memory


_READ = 256 << 20
_REGIONS = pytest.mark.parametrize("which", ["region", "input of an output probe"])


@pytest.mark.skipif(not _has_large_pages(), reason="this system has no large pages")
@_REGIONS
def test_to_read_the_zeros_takes_few_pages_and_no_memory(which: str) -> None:
    import resource

    def pages() -> tuple[int, int]:
        """How many the system had to show to this process, and how many take memory now."""
        taken = Path("/proc/self/statm").read_text(encoding="ascii").split()[1]
        return resource.getrusage(resource.RUSAGE_SELF).ru_minflt, int(taken)

    start, _length, _kept = _new_region(which)
    library = ctypes.CDLL(None)
    library.memchr.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_size_t]
    library.memchr.restype = ctypes.c_void_p
    # In the first 2 MiB, and behind the first place where a large page can begin.
    place = -(-start // honeypot._LARGE_PAGE) * honeypot._LARGE_PAGE + 1000
    before, watched = pages(), _progress.take_sample(os.getpid())
    assert library.memchr(start, 1, _READ) is None  # it looked at each byte, and all are zero
    ctypes.memmove(place, b"a result of the module", 22)
    shown, taken = (now - then for now, then in zip(pages(), before, strict=True))
    after = _progress.take_sample(os.getpid())
    assert shown < _READ // mmap.PAGESIZE // 50
    assert taken < 256  # one large page is 512
    assert ctypes.string_at(place - 2, 26) == bytes(2) + b"a result of the module" + bytes(2)
    # Who watches a long call still sees how far it has read.
    assert watched is not None and after is not None
    assert after.reached_bytes - watched.reached_bytes > _READ * 3 // 4


@pytest.mark.skipif(not _has_large_pages(), reason="this system has no large pages")
@_REGIONS
def test_it_has_its_length_and_its_rights_as_before(which: str) -> None:
    start, length, _kept = _new_region(which)
    end = start
    for line in Path("/proc/self/maps").read_text(encoding="utf-8").splitlines():
        place, rights, *_ = line.split()
        first, last = (int(each, 16) for each in place.split("-"))
        # A line can begin earlier and end later: the system joins what lies side by side.
        if first <= end < min(last, start + length):
            assert rights == "rw-p"
            end = last
    assert end >= start + length


@pytest.mark.parametrize(
    ("one_for_all", "size", "refuses", "is_asked"),
    [
        ("1", 2 << 20, False, True),
        ("1", 2 << 20, True, True),
        ("0", 2 << 20, False, False),
        ("1", 32 << 20, False, False),
        (None, None, False, False),
    ],
    ids=["has them", "refuses", "each takes memory", "much larger ones", "has none"],
)
def test_only_pages_that_take_no_memory_are_asked_for(
    one_for_all: str | None,
    size: int | None,
    refuses: bool,
    is_asked: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked: list[tuple[int, int]] = []

    class Memory:
        def __len__(self) -> int:
            return 1 << 40

        def madvise(self, advice: int, start: int) -> None:
            asked.append((advice, start))
            if refuses:
                raise OSError(errno.EINVAL, "no large pages here")

    if one_for_all is not None:
        (tmp_path / "use_zero_page").write_text(f"{one_for_all}\n", encoding="ascii")
        (tmp_path / "hpage_pmd_size").write_text(f"{size}\n", encoding="ascii")
    monkeypatch.setattr(honeypot, "_LARGE_PAGES", tmp_path)
    monkeypatch.setattr(mmap, "MADV_HUGEPAGE", 14, raising=False)
    memory: Any = Memory()
    honeypot.in_large_pages(memory)
    assert asked == ([(14, 2 << 20)] if is_asked else [])


def test_a_python_without_this_advice_asks_for_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(mmap, "MADV_HUGEPAGE", raising=False)
    memory: Any = object()
    honeypot.in_large_pages(memory)
