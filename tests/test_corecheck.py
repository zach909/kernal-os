"""kos-core password and kos-core seal (store/core/native/check.s, scrypt.s, hmac.s) against the RFC
vectors, hashlib/hmac, and broken requests. "Could not tell" must never come out as yes."""

import contextlib
import hashlib
import os
import random
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from kos import auth, corecheck, corelaunch
from kos.auth import KdfParams, PasswordStore, subkey
from kos.corecheck import CheckError
from kos.kapp import compute_seal
from kos.paths import Paths
from tests.test_corelaunch import Native


def python():
    return mock.patch.object(corelaunch, "available", lambda: False)


class TestPassword(Native):
    def test_rfc_7914_vectors(self):
        for pw, salt, n, r, p, want in (
                (b"", b"", 16, 1, 1, "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"),
                (b"password", b"NaCl", 1024, 8, 16, "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"),
                (b"pleaseletmein", b"SodiumChloride", 16384, 8, 1,
                 "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2")):
            self.assertEqual(corecheck.master_key(pw, salt, n, r, p).hex(), want)

    def test_random_inputs_give_what_python_gives(self):
        rng = random.Random(5)
        for i in range(120):
            pw = rng.randbytes(rng.choice((0, 1, 8, 55, 63, 64, 65, 200, 65536 if i % 20 == 0 else 128)))
            args = [pw, rng.randbytes(rng.choice((0, 16, 32, 55, 64, 1024))), 2 ** rng.randint(1, 9), rng.randint(1, 9),
                    rng.randint(1, 4), rng.choice((None, rng.randbytes(32)))]
            ours = corecheck.master_key(*args)
            with python():
                self.assertEqual(ours, corecheck.master_key(*args), args[2:5])
            verifier = subkey(auth.SecretBytes(ours), "verifier")
            self.assertEqual(corecheck.master_key(*args, verifier), ours)
            wrong = bytearray(verifier)
            wrong[rng.randrange(32)] ^= 1 << rng.randrange(8)
            self.assertIsNone(corecheck.master_key(*args, bytes(wrong)))
            self.assertIsNone(corecheck.master_key(pw + b"x", *args[1:], verifier))

    def test_every_byte_of_the_verifier_counts(self):
        args = (b"correct horse", b"s" * 32, 16, 1, 1, None)
        good = subkey(auth.SecretBytes(corecheck.master_key(*args)), "verifier")
        for i in range(32):
            bad = good[:i] + bytes([good[i] ^ 0x80]) + good[i + 1:]
            self.assertIsNone(corecheck.master_key(*args, bad), i)

    def test_the_real_store_and_a_drive_set_up_by_the_python_version(self):
        with tempfile.TemporaryDirectory() as d:
            for made_native in (True, False):
                paths = Paths(Path(d).joinpath(str(made_native)))
                store = PasswordStore(paths)
                with mock.patch.object(corelaunch, "available", lambda: made_native):
                    master = store.create(b"right password", KdfParams.fresh(n=2 ** 10))
                with mock.patch.object(corelaunch, "available", lambda: not made_native):
                    again = store.verify(b"right password")
                    self.assertEqual(again.raw, master.raw)
                    self.assertIsNone(store.verify(b"wrong password"))

    def test_settings_out_of_range_are_an_error_not_an_answer(self):
        for n, r, p in ((0, 8, 1), (1, 8, 1), (3, 8, 1), (1000, 8, 1), (1 << 33, 1, 1), (1 << 63, 8, 1), (1 << 32, 64, 1),
                        (1 << 24, 8, 1), (16, 0, 1), (16, 65, 1), (16, 1, 0), (16, 1, 17), (16, 1 << 31, 1), (-1, 8, 1)):
            with self.assertRaises(CheckError, msg=(n, r, p)):
                corecheck.master_key(b"x", b"s" * 16, n, r, p)
        with self.assertRaises(CheckError):
            corecheck.master_key(b"x" * 65537, b"s", 16, 1, 1)
        for size in (1025, 60000):                              # an honest length, but too much for the buffer
            with self.assertRaises(CheckError):
                corecheck.master_key(b"x", b"s" * size, 16, 1, 1)
        with self.assertRaises(CheckError):
            corecheck.master_key(b"x", b"s", 16, 1, 1, None, b"short")


class TestSeal(Native):
    KEY = bytes(range(32))

    def test_same_answer_as_python(self):
        rng = random.Random(6)
        for i in range(60):
            name, version = "a" * rng.choice((1, 20, 64, 1024)), rng.choice(("1.0", "", "é" * 9))
            data = rng.randbytes(rng.choice((0, 1, 55, 64, 5000, 70000)))
            seal = compute_seal(self.KEY, name, version, hashlib.sha256(data).hexdigest())
            self.assertTrue(corecheck.seal_ok(self.KEY, name, version, data, seal))
            for args in ((bytes(32), name, version, data, seal), (self.KEY, name + "b", version, data, seal),
                         (self.KEY, name, version + "1", data, seal), (self.KEY, name, version, data + b"\0", seal),
                         (self.KEY, name, version, data, seal[:-1] + ("0" if seal[-1] != "0" else "1"))):
                self.assertFalse(corecheck.seal_ok(*args))
                with python():
                    self.assertFalse(corecheck.seal_ok(*args))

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

    def password(self):
        return bytearray(corecheck.PASS_HEAD.pack(b"KOSPASS1", 104 + 12, 0, 16, 1, 1, 4, 8, bytes(32), bytes(32)) + b"salt" + b"password")

    def test_password_requests(self):
        good = self.password()
        self.assertEqual(self.ask(["password"], good).returncode, 0)          # control
        cases = {"empty": b"", "trailing": good + b"x", "huge": bytes(200000)}
        for why, off, fmt, v in (("magic", 0, "<Q", 0), ("length", 8, "<I", 5), ("flag", 12, "<I", 4), ("high flag", 12, "<I", 1 << 31),
                                 ("salt long", 32, "<I", 1025), ("salt wraps", 32, "<I", 0xFFFFFFFF), ("password wraps", 36, "<I", 0xFFFFFFFF),
                                 ("lengths disagree", 36, "<I", 7)):
            cases[why] = bytearray(good)
            struct.pack_into(fmt, cases[why], off, v)
        for n in range(len(good)):
            cut = good[:n]
            if n >= 12:
                struct.pack_into("<I", cut, 8, n)
            cases[f"cut {n}"] = cut
        for why, data in cases.items():
            r = self.ask(["password"], data)
            self.assertEqual((r.returncode, r.stdout), (126, b""), why)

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
            args, fds, data = ((["seal", str(fd)], [fd], bytearray(seal)) if i % 2 else (["password"], [], self.password()))
            at = rng.randrange(len(data))
            data[at] ^= 1 << rng.randrange(8)
            r = self.ask(args, data, fds)
            self.assertIn(r.returncode, (1, 126) if i % 2 else (0, 1, 126), (i, at))    # never a crash; a seal never a yes
            if r.returncode:
                self.assertEqual(r.stdout, b"", (i, at))

    def test_a_crash_or_a_missing_core_is_never_a_yes(self):
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d)
            with mock.patch.object(corelaunch, "COREBIN", fake):
                fake.joinpath("required").touch()
                with self.assertRaises(CheckError):
                    corecheck.seal_ok(bytes(32), "a", "1", b"", "00" * 32)
                exe = fake.joinpath("kos-core")
                for body in ("exit 126", "exit 2", "kill -9 $$"):
                    exe.write_text(f"#!/bin/sh\n{body}\n")
                    exe.chmod(0o755)
                    with self.assertRaises(CheckError):
                        corecheck.master_key(b"x", b"s", 16, 1, 1)
                    with self.assertRaises(CheckError):
                        corecheck.seal_ok(bytes(32), "a", "1", b"", "00" * 32)
                exe.write_text("#!/bin/sh\nexit 0\n")                 # a yes with no key is not a yes
                with self.assertRaises(CheckError):
                    corecheck.master_key(b"x", b"s", 16, 1, 1)


if __name__ == "__main__":
    unittest.main()
