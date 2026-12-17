import unittest

from pkcs11_check.active.elf import DYN, ELF, PH, _needed
from pkcs11_check.active.isolation import FixtureUnavailableError


def fixture(names):
    names = tuple(n.encode() + b"\0" for n in names)
    s = b"".join(names)
    base = 0x10000
    dyn_off = 512
    str_off = 1024
    h = ELF.pack(b"\x7fELF\x02\x01\x01".ljust(16, b"\0"), 3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    vals = []
    pos = 0
    for name in names:
        vals.append((1, pos))
        pos += len(name)
    vals += [(5, base + str_off), (10, len(s)), (0, 0)]
    d = b"".join(DYN.pack(*v) for v in vals)
    header = (
        h
        + PH.pack(1, 4, 0, base, 0, str_off + len(s), str_off + len(s), 4096)
        + PH.pack(2, 4, dyn_off, base + dyn_off, 0, len(d), len(d), 8)
    )
    return (header.ljust(dyn_off, b"\0") + d).ljust(str_off, b"\0") + s


class ElfTests(unittest.TestCase):
    def test_exact(self):
        self.assertEqual(
            _needed(fixture(["libcrypto.so.3", "libc.so.6"])), ("libcrypto.so.3", "libc.so.6")
        )

    def test_no_path_traversal(self):
        for name in ("../lib.so", "/etc/file", "$ORIGIN/a", ".hidden"):
            with self.assertRaises(FixtureUnavailableError):
                _needed(fixture([name]))

    def test_truncation(self):
        d = fixture(["libsomething.so"])
        for n in (0, 32, 63, 100, 511, 560, len(d) - 1):
            with self.assertRaises(FixtureUnavailableError):
                _needed(d[:n])
