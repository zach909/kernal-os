"""kos-core seal (store/core/native/check.s, hmac.s) against hashlib/hmac and broken requests. "Could not tell"
must never come out as yes. The password check is in test_corekeys.py."""

import contextlib
import hashlib
import os
import random
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from kos import corecheck, corelaunch
from kos.corecheck import CheckError
from kos.kapp import compute_seal
from tests.test_corelaunch import Native


def python():
    return mock.patch.object(corelaunch, "available", lambda: False)


class TestSeal(Native):
    KEY = bytes(range(32))

    def test_same_answer_as_python(self):
        rng = random.Random(6)
        for i in range(60):
            name, version = "a" * rng.choice((1, 20, 64, 1024)), rng.choice(("1.0", "", "é" * 9))
            data = rng.randbytes(rng.choice((0, 1, 55, 64, 5000, 70000)))
            seal = compute_seal(self.KEY, name, version, hashlib.sha256(data).hexdigest())
            self.assertTrue(corecheck.seal_ok(self.KEY, name, version, data, seal))
            self.assertEqual(corecheck.make_seal(self.KEY, name, version, hashlib.sha256(data).hexdigest()), seal)
            for args in ((bytes(32), name, version, data, seal), (self.KEY, name + "b", version, data, seal),
                         (self.KEY, name, version + "1", data, seal), (self.KEY, name, version, data + b"\0", seal),
                         (self.KEY, name, version, data, seal[:-1] + ("0" if seal[-1] != "0" else "1"))):
                self.assertFalse(corecheck.seal_ok(*args))
                with python():
                    self.assertFalse(corecheck.seal_ok(*args))

    def test_what_cannot_be_sealed(self):
        good = "00" * 32
        for key, name, version, digest in ((self.KEY, "a" * 1025, "1", good), (self.KEY, "a", "1" * 1025, good), (self.KEY, "a", "1", good[2:]),
                                           (self.KEY, "a", "1", good + "00"), (self.KEY, "a", "1", "zz" * 32)):
            for ctx in (python(), contextlib.nullcontext()):
                with ctx, self.assertRaises((CheckError, ValueError)):
                    corecheck.make_seal(key, name, version, digest)

    def test_a_malformed_seal_file_is_a_no(self):
        good = compute_seal(self.KEY, "a", "1", hashlib.sha256(b"d").hexdigest())
        for name, version, seal in ((None, "1", good), ("a", 1, good), ("a", "1", None), ("a", "1", ""), ("a", "1", good[:-2]),
                                    ("a", "1", good + "00"), ("a", "1", good.upper()), ("a", "1", " " + good), ("a", "1", "zz" * 32),
                                    ("a" * 1025, "1", good), ("\ud800", "1", good)):
            for ctx in (python(), contextlib.nullcontext()):
                with ctx:
                    self.assertIs(corecheck.seal_ok(self.KEY, name, version, b"d", seal), False)


class TestBrokenRequests(Native):
    def ask(self, args, data, fds=()):
        return subprocess.run([str(self.exe), *args], input=data, capture_output=True, pass_fds=fds)

    def test_seal_requests_and_random_damage(self):
        fd = corelaunch._sealed(b"app")
        self.addCleanup(os.close, fd)
        want = bytes.fromhex(compute_seal(bytes(32), "n", "1", hashlib.sha256(b"app").hexdigest()))
        seal = corecheck.SEAL_HEAD.pack(b"KOSSEAL1", 90, 0, bytes(32), want, 1, 1) + b"n1"
        self.assertEqual(self.ask(["seal", str(fd)], seal, [fd]).returncode, 0)          # control
        self.assertEqual(self.ask(["seal", "99"], seal).returncode, 126)
        for name, version in ((1025, 0), (0, 1025), (30000, 30000)):
            big = corecheck.SEAL_HEAD.pack(b"KOSSEAL1", 88 + name + version, 0, bytes(32), want, name, version) + b"n" * (name + version)
            self.assertEqual(self.ask(["seal", str(fd)], big, [fd]).returncode, 126)
        rng = random.Random(8)
        for i in range(300):
            data = bytearray(seal)
            at = rng.randrange(len(data))
            data[at] ^= 1 << rng.randrange(8)
            r = self.ask(["seal", str(fd)], data, [fd])
            self.assertIn((r.returncode, r.stdout), ((1, b""), (126, b"")), (i, at))    # never a crash, never a yes
            r = self.ask(["seal", "make"], data)
            self.assertIn((r.returncode, len(r.stdout)), ((0, 64), (126, 0)), (i, at))
            self.assertNotEqual(r.stdout, want.hex().encode())
        for data in (b"", seal[:20], seal[:-1], seal + b"x"):
            r = self.ask(["seal", "make"], data)
            self.assertEqual((r.returncode, r.stdout), (126, b""))
        for args in (["seal", "mak"], ["seal", "makes"], ["seal"], ["seal", "make", "x"]):
            self.assertEqual(self.ask(args, seal).returncode, 126)

    def test_a_crash_or_a_missing_core_is_never_a_yes(self):
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d)
            with mock.patch.object(corelaunch, "COREBIN", fake):
                fake.joinpath("required").touch()
                with self.assertRaises(CheckError):
                    corecheck.seal_ok(bytes(32), "a", "1", b"", "00" * 32)
                exe = fake.joinpath("kos-core")
                for body in ("exit 126", "exit 2", "kill -9 $$", "exit 0"):
                    exe.write_text(f"#!/bin/sh\n{body}\n")
                    exe.chmod(0o755)
                    with self.assertRaises(CheckError) if body != "exit 0" else contextlib.nullcontext():
                        corecheck.seal_ok(bytes(32), "a", "1", b"", "00" * 32)
                    with self.assertRaises(CheckError):
                        corecheck.make_seal(bytes(32), "a", "1", "00" * 32)


if __name__ == "__main__":
    unittest.main()
