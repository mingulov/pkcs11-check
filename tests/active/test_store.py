import os
import tempfile
import unittest
from pathlib import Path

from pkcs11_check.active.isolation import FixtureUnavailableError
from pkcs11_check.active.store import sealed_store


class StoreTests(unittest.TestCase):
    def make(self):
        td = tempfile.TemporaryDirectory(dir="/tmp", prefix="p11-active-empty-")
        self.addCleanup(td.cleanup)
        base = Path(td.name)
        token = base / "00000000-0000-4000-8000-000000000001"
        token.mkdir(mode=0o700)
        f = token / "token.object"
        f.write_bytes(b"synthetic metadata")
        f.chmod(0o600)
        return base, token

    def test_pins_not_directory_and_excludes_other_fds(self):
        base, token = self.make()
        with sealed_store(base) as mounts:
            self.assertEqual(len(mounts), 2)
            fd, name = mounts[0]
            self.assertTrue(name.endswith("token.object"))
            old = os.fstat(fd).st_ino
            (token / "token.object").rename(token / "prior")
            (token / "token.object").write_bytes(b"replacement")
            self.assertEqual(os.fstat(fd).st_ino, old)
            self.assertNotEqual((token / "token.object").stat().st_ino, old)
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_reject_extra_public_or_private_object(self):
        base, token = self.make()
        (token / "extra.object").write_bytes(b"disallowed")
        with self.assertRaises(FixtureUnavailableError), sealed_store(base):
            pass

    def test_reject_symlink(self):
        base, token = self.make()
        (token / "generation").symlink_to(token / "token.object")
        with self.assertRaises(FixtureUnavailableError), sealed_store(base):
            pass

    def test_reject_world_readable(self):
        base, token = self.make()
        (token / "token.object").chmod(0o644)
        with self.assertRaises(FixtureUnavailableError), sealed_store(base):
            pass
