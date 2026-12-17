"""Inspect ELF dependencies as data; never invoke ldd, execute the target, or chase its paths."""

from __future__ import annotations

import mmap
import os
import re
import stat
import struct
from collections.abc import Iterable
from pathlib import Path

from .isolation import FixtureUnavailableError

ELF = struct.Struct("<16sHHIQQQIHHHHHH")
PH = struct.Struct("<IIQQQQQQ")
DYN = struct.Struct("<qQ")
SONAME = re.compile(rb"[A-Za-z0-9_+.-]{1,96}")


def needed(path: Path) -> tuple[str, ...]:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not ELF.size <= st.st_size <= 128 << 20:
            raise FixtureUnavailableError("fixture-invalid-elf")
        with mmap.mmap(fd, 0, access=mmap.ACCESS_READ) as data:
            return _needed(data)
    finally:
        os.close(fd)


def _needed(data: bytes | mmap.mmap) -> tuple[str, ...]:
    def fit(b: object) -> None:
        if not b:
            raise FixtureUnavailableError("fixture-invalid-elf")

    fit(len(data) >= ELF.size)
    fields = ELF.unpack_from(data, 0)
    ident, kind, machine = fields[:3]
    fit(ident[:7] == b"\x7fELF\x02\x01\x01" and kind in (2, 3) and machine == 62)
    pos, entry, count = fields[5], fields[9], fields[10]
    fit(entry == PH.size and 0 < count <= 256 and 0 <= pos <= len(data) - entry * count)
    loads = []
    dynamic = None
    for i in range(count):
        typ, _, off, addr, _, size, *_ = PH.unpack_from(data, pos + i * entry)
        if typ not in (1, 2):
            continue
        fit(off <= len(data) and size <= len(data) - off)
        if typ == 1:
            loads.append((addr, off, size))
        else:
            fit(dynamic is None and size <= 65536 and size % DYN.size == 0)
            dynamic = (off, size)
    if dynamic is None:
        raise FixtureUnavailableError("fixture-invalid-elf")
    off, size = dynamic
    names: list[int] = []
    table = limit = None
    terminal = False
    for j in range(off, off + size, DYN.size):
        tag, value = DYN.unpack_from(data, j)
        if tag == 0:
            terminal = True
            break
        if tag == 1:
            fit(len(names) < 128)
            names.append(value)
        elif tag == 5:
            fit(table is None)
            table = value
        elif tag == 10:
            fit(limit is None)
            limit = value
    fit(terminal)
    if not names:
        return ()
    if table is None or limit is None or not 0 < limit <= 16 << 20:
        raise FixtureUnavailableError("fixture-invalid-elf")
    tables = [p + (table - v) for v, p, n in loads if v <= table and table + limit <= v + n]
    fit(len(tables) == 1)
    start = tables[0]
    out = []
    for n in names:
        fit(n < limit)
        pos = start + n
        end = data.find(b"\0", pos, min(start + limit, pos + 97))
        fit(end >= 0)
        name = data[pos:end]
        fit(SONAME.fullmatch(name) and not name.startswith(b"."))
        out.append(name.decode("ascii"))
    return tuple(out)


def missing_dependencies(roots: Iterable[Path], mounted: dict[str, Path]) -> tuple[str, ...]:
    """Prove every direct DT_NEEDED edge has an exact already-approved file.

    This does NOT certify dlopen dependencies, package identity, or initialization.
    """
    seen: set[Path] = set()
    queue = list(roots)
    omitted = set()
    while queue:
        p = queue.pop()
        if p in seen:
            continue
        if len(seen) >= 64:
            raise FixtureUnavailableError("fixture-dependency-limit")
        seen.add(p)
        for soname in needed(p):
            dep = mounted.get(soname)
            if dep is None:
                omitted.add(soname)
            elif dep not in seen:
                queue.append(dep)
    return tuple(sorted(omitted))
