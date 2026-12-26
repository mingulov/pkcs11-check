"""Memory next to pages that nobody may touch: every wrong access is found, no right one is."""

from __future__ import annotations

import ctypes
import os
import re
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.raw import forbidden_pages, types_std
from pkcs11_check.raw.forbidden_pages import PAGE, Hit, Pool, Region
from tests._native_cc import native_compiler

linux = pytest.mark.skipif(sys.platform != "linux", reason="only Linux has these regions")

_MODULE = r"""
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>
static const volatile unsigned char *kept;
static volatile unsigned char sink;
static void *reader(void *wait) { if (wait) usleep(200000); sink = *kept; return 0; }
static void a_second(void) { usleep(1000000); }
/* A thread of the module reads it, and the call waits for that thread. */
void in_own_thread(const unsigned char *p) {
    pthread_t t; kept = p; pthread_create(&t, 0, reader, 0); pthread_join(t, 0);
}
/* The same when the interpreter is gone. */
void at_the_very_end(const unsigned char *p) {
    pthread_t t; kept = p; atexit(a_second); pthread_create(&t, 0, reader, &t); pthread_detach(t);
}
void crash(void) { *(volatile int *)8 = 1; }
"""


@pytest.fixture(scope="module")
def native(tmp_path_factory: pytest.TempPathFactory) -> Path:
    compiler = native_compiler()
    if compiler is None:
        pytest.skip("no C compiler")
    folder = tmp_path_factory.mktemp("forbidden-pages")
    source, library = folder / "module.c", folder / "module.so"
    source.write_text(_MODULE, encoding="utf-8")
    command = [compiler, "-shared", "-fPIC", "-o", str(library), str(source), "-lpthread"]
    subprocess.run(command, check=True, timeout=60)
    return library


@pytest.fixture
def libc() -> Any:
    library = ctypes.CDLL(None)
    address, size = ctypes.c_void_p, ctypes.c_size_t
    library.memcpy.argtypes = library.memmove.argtypes = [address, address, size]
    library.memcmp.argtypes = [address, address, size]
    library.memchr.argtypes = library.memset.argtypes = [address, ctypes.c_int, size]
    library.memcpy.restype = library.memmove.restype = library.memset.restype = address
    library.memchr.restype = address
    library.strlen.argtypes = [address]
    library.strlen.restype = size
    library.write.argtypes = [ctypes.c_int, address, size]
    library.write.restype = ctypes.c_ssize_t
    library.mlock.argtypes = [address, size]
    return library


def _place(pool: Pool, data: bytes, tag: object = None, **where: Any) -> Region:
    region = pool.place(data, tag, **where)
    assert region is not None
    return region


def _short(hits: list[Hit]) -> list[tuple[object, str, str | None, int | None, int | None]]:
    return [(hit.region.tag, hit.where, hit.access, hit.first, hit.last) for hit in hits]


def _run(code: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", code, *args],
        capture_output=True,
        encoding="utf-8",
        errors="backslashreplace",
        timeout=60,
    )


# -- where it works -----------------------------------------------------------------------


@linux
def test_linux_has_these_regions() -> None:
    assert forbidden_pages.why_not() == ""
    assert forbidden_pages.available()


@pytest.mark.parametrize("platform", ["darwin", "win32"])
def test_nothing_is_promised_for_other_systems(
    platform: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    forbidden_pages.why_not.cache_clear()
    monkeypatch.setattr(sys, "platform", platform)
    try:
        assert not forbidden_pages.available()
        assert platform in forbidden_pages.why_not()
    finally:
        forbidden_pages.why_not.cache_clear()


@linux
@pytest.mark.parametrize("answer", [0, 1])
def test_a_kernel_that_does_not_tell_is_noticed(
    answer: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Some sandboxes say of every page that it is in memory."""

    def mincore(_start: int, _size: int, pages: Any) -> int:
        ctypes.memset(pages, answer, len(pages))
        return 0

    forbidden_pages.why_not.cache_clear()
    monkeypatch.setattr(forbidden_pages, "_mincore", lambda: mincore)
    try:
        assert "does not tell" in forbidden_pages.why_not()
    finally:
        forbidden_pages.why_not.cache_clear()


# -- right accesses -----------------------------------------------------------------------


@linux
def test_correct_functions_of_the_c_library_are_never_blamed(libc: Any) -> None:
    """They read in steps of up to 64 bytes, but never touch the next page."""
    pool = Pool(slots=4)
    data = bytes(i % 251 + 1 for i in range(PAGE - 1)) + b"\0"
    source, same = _place(pool, data), _place(pool, data)
    start, target = _place(pool, data, side="start"), _place(pool, bytes(PAGE))
    end = source.address + PAGE
    for size in range(PAGE + 1):
        assert libc.memcmp(end - size, same.address + PAGE - size, size) == 0
        assert libc.memchr(end - size, 255, size) is None
        libc.memcpy(target.address + PAGE - size, end - size, size)
        libc.memmove(target.address, start.address, size)
        if size:
            assert libc.strlen(end - size) == size - 1
    assert pool.take_hits() == []


@linux
def test_every_alignment_of_a_copy_is_right_too(libc: Any) -> None:
    pool = Pool(slots=2)
    source, target = _place(pool, bytes(PAGE)), _place(pool, bytes(PAGE))
    for shift in range(64):
        for size in range(0, PAGE + 1 - shift, 1 if shift < 2 else 7):
            libc.memcpy(target.address + shift, source.address + PAGE - size, size)
            libc.memcpy(target.address + PAGE - shift - size, source.address, size)
    assert pool.take_hits() == []


@linux
def test_structures_keep_their_alignment() -> None:
    pool = Pool(slots=1)
    kinds = [
        kind
        for kind in vars(types_std).values()
        if isinstance(kind, type) and issubclass(kind, ctypes.Structure) and ctypes.sizeof(kind)
    ]
    assert len(kinds) > 50
    for kind in [*kinds, types_std.CK_ULONG, types_std.CK_ULONG * 3, ctypes.c_void_p * 5]:
        region = _place(pool, bytes(ctypes.sizeof(kind)))
        assert region.address % ctypes.alignment(kind) == 0
        pool.give_back([region])


# -- wrong accesses -----------------------------------------------------------------------


@linux
@pytest.mark.parametrize("size", [0, 1, 7, 32, PAGE - 1, PAGE])
def test_a_read_behind_the_buffer_is_found(size: int, libc: Any) -> None:
    pool = Pool(slots=4)
    data, target = _place(pool, bytes(size), "pData"), _place(pool, bytes(16), "other")
    libc.memcpy(target.address, data.address + size, 1)
    assert _short(pool.take_hits()) == [("pData", "behind", "read", None, None)]


@linux
def test_a_read_in_front_of_the_buffer_is_found(libc: Any) -> None:
    pool = Pool(slots=4)
    data, target = _place(pool, bytes(32), "pIv", side="start"), _place(pool, bytes(64))
    libc.memcpy(target.address, data.address - 1, 33)
    assert _short(pool.take_hits()) == [("pIv", "in front of", "read", None, None)]


@linux
def test_a_write_is_found_with_its_place(libc: Any) -> None:
    pool = Pool(slots=4)
    behind, front = _place(pool, bytes(20), "out"), _place(pool, bytes(20), "tag", side="start")
    libc.memset(behind.address, 7, 20 + 5)
    libc.memset(front.address - 3, 7, 2)
    assert _short(pool.take_hits()) == [
        ("out", "behind", "write", 1, 5),
        ("tag", "in front of", "write", 2, 3),
    ]


@linux
@pytest.mark.parametrize("room", [PAGE, 3 * PAGE])
def test_a_write_into_the_rest_of_its_own_pages_is_found(room: int, libc: Any) -> None:
    """Nobody else has that memory, and it has only zeros until the region is given back."""
    pool = Pool(slots=4, room=room)
    end, start = _place(pool, bytes(20), "end"), _place(pool, bytes(20), "start", side="start")
    libc.memset(end.address - 5, 7, 2)
    libc.memset(start.address + 20, 7, 1)
    assert pool.take_hits() == []  # these pages may be in use
    assert _short(pool.give_back([end, start])) == [
        ("end", "in front of", "write", 4, 5),
        ("start", "behind", "write", 1, 1),
    ]
    again = [_place(pool, b"x") for _ in range(4)]
    assert pool.give_back(again) == [] and pool.take_hits() == []


@linux
def test_a_long_write_starts_at_the_buffer(libc: Any) -> None:
    """It fills the rest of the page and goes on in the next one."""
    pool = Pool(slots=2)
    region = _place(pool, bytes(20), "data", side="start")
    libc.memset(region.address + 20, 7, PAGE)
    assert _short(pool.give_back([region]))[0] == ("data", "behind", "write", 1, PAGE - 20)


@linux
def test_a_zero_written_behind_a_buffer_is_no_read(libc: Any) -> None:
    pool = Pool(slots=2)
    region = _place(pool, b"text", "pLabel")
    libc.memset(region.address + 4, 0, 1)
    assert _short(pool.take_hits()) == [("pLabel", "behind", "zeros", None, None)]


@linux
def test_the_page_map_is_read_in_the_byte_order_of_the_kernel(
    libc: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """QEMU runs a big-endian program on a little-endian kernel, whose file stays as it is."""
    usual, pread = forbidden_pages._kernel_order(), os.pread
    monkeypatch.setattr(os, "pread", lambda *place: pread(*place)[::-1])
    forbidden_pages._kernel_order.cache_clear()
    try:
        assert forbidden_pages._kernel_order() != usual
        test_a_zero_written_behind_a_buffer_is_no_read(libc)
    finally:
        forbidden_pages._kernel_order.cache_clear()
    monkeypatch.undo()
    assert forbidden_pages._kernel_order() == usual


@linux
def test_without_proc_nothing_is_said_about_reads(
    libc: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A correct module can lock a page in memory, and only /proc tells that from a read."""
    monkeypatch.setattr(forbidden_pages, "_PAGEMAP", "/nowhere/pagemap")
    monkeypatch.setattr(forbidden_pages, "_pagemap", None)
    pool = Pool(slots=2)
    one, other = _place(pool, b"a", "one"), _place(pool, b"b", "other")
    libc.memset(other.address + 1, 5, 1)
    assert _short(pool.take_hits()) == [("other", "behind", "write", 1, 1)]
    libc.memchr(one.address, 0, 2)
    with pytest.raises(OSError, match="pagemap"):
        pool.take_hits()
    forbidden_pages.why_not.cache_clear()
    try:
        assert "pagemap" in forbidden_pages.why_not()
    finally:
        forbidden_pages.why_not.cache_clear()


@linux
def test_regions_of_a_call_that_was_ended_are_used_again(
    libc: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    lent = forbidden_pages.take()
    pools = lent.pools
    region = pools.place(b"secret", "ended", "end")
    assert region is not None
    libc.memset(region.address + 6, 1, 1)
    del lent
    assert pools not in forbidden_pages._idle
    assert forbidden_pages.take_late_hits() == []  # not of a call that nobody can judge
    monkeypatch.setattr(forbidden_pages, "_idle", [])
    lent = forbidden_pages.take()
    assert lent.pools is pools and pools.give_back([]) == []
    assert ctypes.string_at(region.address, 6) == bytes(6)
    assert len(pools.take_hits()) == 1
    forbidden_pages.put_back(lent)
    assert forbidden_pages._idle.count(pools) == 1
    del lent
    assert forbidden_pages._idle.count(pools) == 1


@linux
def test_regions_of_a_call_that_runs_are_not_used_again(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(forbidden_pages, "_idle", [])
    first = forbidden_pages.take()
    second = forbidden_pages.take()
    assert first.pools is not second.pools
    forbidden_pages.put_back(second)
    assert forbidden_pages.take().pools is second.pools


@linux
def test_an_argument_that_is_used_after_its_call_is_found_and_named(libc: Any) -> None:
    pool = Pool(slots=4)
    iv = _place(pool, b"0123456789abcdef", "pIv of C_EncryptInit")
    assert pool.give_back([iv]) == []
    target = _place(pool, bytes(16), "pEncryptedData of C_EncryptUpdate")
    libc.memcpy(target.address, iv.address, 16)
    assert _short(pool.take_hits()) == [
        ("pIv of C_EncryptInit", "after the call", "read", None, None)
    ]
    assert pool.content(target) == bytes(16), "the old content is gone"
    libc.memset(iv.address + 4, 9, 2)
    assert _short(pool.take_hits()) == [("pIv of C_EncryptInit", "after the call", "write", 5, 6)]


@linux
def test_all_faults_of_a_call_are_found_and_each_only_once(libc: Any) -> None:
    pool = Pool(slots=6)
    late = _place(pool, bytes(8), "late")
    pool.give_back([late])
    one, two = _place(pool, bytes(8), "one"), _place(pool, bytes(8), "two", side="start")
    target = _place(pool, bytes(8), "target")
    for _again in range(2):
        libc.memcpy(target.address, late.address, 1)
        libc.memcpy(target.address, one.address + 8, 1)
        libc.memcpy(target.address, two.address - 1, 1)
        assert [hit.region.tag for hit in pool.take_hits()] == ["late", "one", "two"]
        assert pool.take_hits() == []


@linux
def test_a_long_read_is_one_fault_of_the_buffer_where_it_began(libc: Any) -> None:
    pool = Pool(slots=4, room=PAGE)
    pool.give_back([_place(pool, bytes(8), n) for n in range(4)])
    data = _place(pool, bytes(8), "data")
    target = ctypes.create_string_buffer(5 * PAGE)
    libc.memcpy(target, data.address, 4 * PAGE)
    assert _short(pool.take_hits()) == [("data", "behind", "read", None, None)]


@linux
def test_a_wild_write_into_memory_of_nobody_is_found(libc: Any) -> None:
    pool = Pool(slots=2)
    first = _place(pool, bytes(PAGE), "data")
    libc.memset(first.address + 4 * PAGE + 9, 1, 2)
    assert _short(pool.take_hits()) == [(None, "after the call", "write", 10, 11)]


@linux
def test_a_system_call_that_reads_too_far_is_found(libc: Any) -> None:
    """With a page that is closed it would fail with EFAULT, and nobody would know why."""
    pool = Pool(slots=2)
    data = _place(pool, b"abc", "data")
    reader, writer = os.pipe()
    try:
        assert libc.write(writer, data.address, 4) == 4
        assert os.read(reader, 10) == b"abc\0"
    finally:
        os.close(reader)
        os.close(writer)
    assert _short(pool.take_hits()) == [("data", "behind", "read", None, None)]


# -- the regions of a pool ----------------------------------------------------------------


@linux
def test_regions_take_turns_and_open_ones_stay() -> None:
    pool = Pool(slots=3)
    kept = _place(pool, b"kept", "kept")
    others = []
    for n in range(6):
        region = _place(pool, bytes([n]))
        others.append(region.address)
        assert pool.give_back([region]) == []
    assert others == others[:2] * 3
    assert kept.address not in others
    assert pool.content(kept) == b"kept"


@linux
def test_no_region_is_no_error() -> None:
    pool = Pool(slots=1, room=2 * PAGE)
    assert pool.place(bytes(2 * PAGE + 1)) is None
    region = _place(pool, bytes(2 * PAGE))
    assert pool.place(b"") is None
    pool.give_back([region])
    assert pool.place(b"") is not None


@linux
def test_a_region_is_given_back_once_and_then_not_read() -> None:
    pool = Pool(slots=2)
    region = _place(pool, b"secret")
    pool.give_back([region])
    with pytest.raises(ValueError, match="given back"):
        pool.content(region)
    with pytest.raises(ValueError, match="given back"):
        pool.give_back([region])
    assert pool.take_hits() == []


@linux
def test_a_fault_is_still_found_when_the_region_is_given_back(libc: Any) -> None:
    pool = Pool(slots=2)
    region = _place(pool, bytes(4), "data")
    libc.memset(region.address + 4, 1, 1)
    assert _short(pool.give_back([region])) == [("data", "behind", "write", 1, 1)]


@linux
def test_a_module_may_lock_an_argument_in_memory(libc: Any) -> None:
    """Some do that with a PIN, and it is no fault."""
    pool = Pool(slots=2)
    pin = _place(pool, b"1234", "pPin")
    assert libc.mlock(pin.address, 4) == 0
    assert pool.give_back([pin]) == []
    libc.memset(pin.address, 0, 1)
    assert [hit.where for hit in pool.take_hits()] == ["after the call"]


@linux
def test_a_page_that_was_locked_or_cleared_is_not_said_to_be_written(libc: Any) -> None:
    """The kernel does not tell these apart. A module can round a length up to whole pages."""
    pool = Pool(slots=3)
    locked, cleared, read = (_place(pool, b"1234", name) for name in ("locked", "cleared", "read"))
    assert libc.mlock(locked.address, PAGE) == 0
    libc.memset(cleared.address + 4, 0, 1)
    libc.memchr(read.address, 0, 5)
    assert _short(pool.give_back([locked, cleared, read])) == [
        ("locked", "behind", "zeros", None, None),
        ("cleared", "behind", "zeros", None, None),
        ("read", "behind", "read", None, None),
    ]


@linux
def test_a_pool_can_start_again(libc: Any) -> None:
    pool = Pool(slots=2)
    old = _place(pool, b"old", "old")
    libc.memset(old.address + 3, 1, 1)
    # As if an exception had come between two steps of `place`.
    libc.memset(old.address + 4 * PAGE, 1, 1)
    pool.start_again()
    assert pool.take_hits() == []
    with pytest.raises(ValueError, match="given back"):
        pool.content(old)
    regions = [_place(pool, b"new", name) for name in ("one", "other")]
    libc.memset(regions[1].address + 3, 1, 1)
    assert _short(pool.give_back(regions)) == [("other", "behind", "write", 1, 1)]


@linux
def test_a_module_may_lock_all_memory(libc: Any) -> None:
    """mlockall() touches every page of the process."""
    pool = Pool(slots=2)
    region = _place(pool, b"data", "data")
    first = region.address + 4 - 2 * PAGE
    assert libc.mlock(first, 8 * PAGE) == 0
    assert pool.take_hits() == []
    assert pool.content(region) == b"data"
    libc.memset(region.address + 4, 1, 1)
    assert _short(pool.give_back([region])) == [("data", "behind", "write", 1, 1)]


# -- threads, processes and crashes -------------------------------------------------------


@linux
def test_each_thread_has_its_pool(libc: Any) -> None:
    found: dict[int, list[Hit]] = {}
    both = threading.Barrier(2)

    def work(number: int) -> None:
        pool = Pool(slots=8)
        found[number] = []
        both.wait(timeout=30)
        for n in range(200):
            region = _place(pool, bytes(16), (number, n))
            libc.memcpy(region.address, region.address + 1, 16 if n % 10 == number else 15)
            found[number] += pool.give_back([region])

    threads = [threading.Thread(target=work, args=(number,)) for number in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    for number in range(2):
        assert [hit.region.tag for hit in found[number]] == [
            (number, n) for n in range(200) if n % 10 == number
        ]


@linux
@pytest.mark.parametrize("load", [ctypes.CDLL, ctypes.PyDLL])
def test_a_thread_of_the_module_is_found_and_nothing_waits_for_python(
    load: Callable[[str], Any], native: Path
) -> None:
    """With ``PyDLL`` the caller keeps the GIL: code in Python could not run in that thread."""
    module = load(str(native))
    module.in_own_thread.argtypes = [ctypes.c_void_p]
    pool = Pool(slots=2)
    region = _place(pool, bytes(4), "data")
    module.in_own_thread(region.address + 4)
    assert _short(pool.take_hits()) == [("data", "behind", "read", None, None)]


_START = """
import ctypes, faulthandler, os, sys
from pkcs11_check.raw.forbidden_pages import Pool
def caught():
    with open("/proc/self/status", encoding="utf-8") as lines:
        return [line for line in lines if line.startswith("SigCgt")]
faulthandler.enable()
before = caught()
if sys.argv[1] == "with":
    pool = Pool(slots=2)
    region = pool.place(b"data", "data")
    ctypes.string_at(region.address + 4, 1)
    assert [hit.region.tag for hit in pool.take_hits()] == ["data"]
"""


@linux
def test_a_child_process_has_its_own_regions() -> None:
    result = _run(
        _START
        + """
child = os.fork()
ctypes.string_at(region.address + 4, 1) if child == 0 else os.waitpid(child, 0)
print("child" if child == 0 else "parent", len(pool.take_hits()), flush=True)
os._exit(0)
""",
        "with",
    )
    assert (result.returncode, result.stdout) == (0, "child 1\nparent 0\n"), result.stderr


@linux
def test_a_process_that_closes_itself_is_still_watched() -> None:
    """A program with keys may do this, and then nobody but root can open /proc/self/pagemap."""
    result = _run(
        _START
        + """
libc = ctypes.CDLL(None)
from pkcs11_check.raw import forbidden_pages
assert forbidden_pages.available()
child = os.fork()
assert libc.prctl(4, 0) == 0 and libc.prctl(3) == 0
ctypes.string_at(region.address + 4, 1)
hits = pool.take_hits()
if child:
    os.waitpid(child, 0)
print("parent" if child else "child", [hit.access for hit in hits], flush=True)
os._exit(0)
""",
        "with",
    )
    assert (result.returncode, result.stdout) == (0, "child ['read']\nparent ['read']\n"), (
        result.stderr
    )


@linux
def test_no_signal_handler_is_installed_or_changed() -> None:
    result = _run(_START + "assert caught() == before != []\nprint('same')", "with")
    assert (result.returncode, result.stdout) == (0, "same\n"), result.stderr


@linux
def test_a_real_crash_ends_as_without_the_regions(native: Path) -> None:
    code = _START + "ctypes.CDLL(sys.argv[2]).crash()\n"
    with_them, without = _run(code, "with", str(native)), _run(code, "without", str(native))
    assert with_them.returncode == without.returncode < 0
    assert "Fatal Python error: Segmentation fault" in without.stderr

    def text(result: subprocess.CompletedProcess[str]) -> str:
        return re.sub(r"0x[0-9a-f]+", "ADDRESS", result.stderr)

    assert text(with_them) == text(without)


@linux
def test_a_read_when_the_interpreter_is_gone_is_no_new_crash(native: Path) -> None:
    """The memory stays until the end of the process, or we would make a crash of our own."""
    result = _run(
        _START
        + """
module = ctypes.CDLL(sys.argv[2])
module.at_the_very_end.argtypes = [ctypes.c_void_p]
module.at_the_very_end(region.address + 4)
""",
        "with",
        str(native),
    )
    assert result.returncode == 0, result.stderr


@linux
def test_the_memory_outlives_its_pool() -> None:
    def address() -> int:
        return _place(Pool(slots=1), b"data").address

    assert ctypes.string_at(address(), 4) == b"data"
