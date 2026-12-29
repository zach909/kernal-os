"""kos-core keys (store/core/native/keys.s, scrypt.s): the typed password and the master key.

Against the RFC 7914 vectors, hashlib/hmac and the Python version (kos/corekeys.py PythonKeys), on a real
pseudo-terminal, and with broken requests. "Could not tell" must never come out as yes, and neither the
password nor the master key may ever be in the memory of the program that asks."""

import contextlib
import fcntl
import hashlib
import hmac
import os
import pty
import random
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import textwrap
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from kos import auth, corekeys, corelaunch
from kos.adminslot import AdminStore
from kos.auth import AuthError, Authority, KdfParams, PasswordStore, subkey
from kos.corekeys import SETTINGS, CheckError, NativeKeys, PythonKeys
from kos.paths import Paths
from kos.prompt import ScriptedPrompter, TTYPrompter
from tests.test_corelaunch import Native

ROOT = Path(__file__).resolve().parent.parent
FAST = (b"s" * 16, 16, 1, 1)


def sub(master, label):
    return hmac.new(master, b"kos:v1:" + label.encode(), hashlib.sha256).digest()


def memory(test, pid):
    """Everything the program ``pid`` can write to. Root may look, or the parent of a program that allows it."""
    out = b""
    deadline = time.monotonic() + 10
    while Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "S":    # it wipes after it answers
        test.assertLess(time.monotonic(), deadline)
    try:
        with open(f"/proc/{pid}/mem", "rb", 0) as mem:
            for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
                span, rights = line.split()[:2]
                if rights.startswith("rw"):
                    a, b = (int(x, 16) for x in span.split("-"))
                    mem.seek(a)
                    out += mem.read(b - a)
    except PermissionError:
        test.skipTest("this user may not look into the program's memory")
    return out


class Both(Native):
    def pair(self):
        for kind in (NativeKeys, PythonKeys):
            with kind() as keys:
                yield keys


class TestTheKey(Both):
    def test_rfc_7914_vectors(self):
        for pw, salt, n, r, p, want in (
                (b"", b"", 16, 1, 1, "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"),
                (b"password", b"NaCl", 1024, 8, 16, "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"),
                (b"pleaseletmein", b"SodiumChloride", 16384, 8, 1,
                 "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2")):
            for keys in self.pair():
                keys.put(pw)
                self.assertTrue(keys.derive(salt, n, r, p))
                self.assertEqual(keys.subkey("a label"), sub(bytes.fromhex(want), "a label"))

    def test_random_inputs_give_what_hashlib_gives(self):
        rng = random.Random(5)
        for i in range(100):
            pw = rng.randbytes(rng.choice((0, 1, 8, 55, 63, 64, 65, 200, 65536 if i % 20 == 0 else 128)))
            salt, n = rng.randbytes(rng.choice((0, 16, 32, 55, 64, 1024))), 2 ** rng.randint(1, 9)
            r, p, chip = rng.randint(1, 9), rng.randint(1, 4), rng.choice((None, rng.randbytes(32)))
            master = hashlib.scrypt(pw, salt=salt, n=n, r=r, p=p, dklen=32)
            if chip:
                master = hmac.new(chip, b"kos:chip:v1:" + master, hashlib.sha256).digest()
            verifier = sub(master, "verifier")
            wrong = bytearray(verifier)
            wrong[rng.randrange(32)] ^= 1 << rng.randrange(8)
            label = rng.choice(("verifier", "", "é" * 9, "x" * 1024))
            for keys in self.pair():
                keys.put(pw)
                self.assertFalse(keys.derive(salt, n, r, p, chip, bytes(wrong)))
                self.assertFalse(keys)
                self.assertTrue(keys.derive(salt, n, r, p, chip, verifier))         # the no kept the password
                self.assertTrue(keys)
                self.assertEqual(keys.subkey(label), sub(master, label))
                keys.put((b"x" + pw)[:65536])
                self.assertFalse(keys.derive(salt, n, r, p, chip, verifier))
                self.assertEqual(keys.subkey(label), sub(master, label))            # and a no keeps the key there was

    def test_every_byte_of_a_verifier_counts(self):
        master = hashlib.scrypt(b"correct horse", salt=FAST[0], n=16, r=1, p=1, dklen=32)
        for keys in self.pair():
            keys.put(b"correct horse")
            for label, ask in (("verifier", lambda v: keys.derive(*FAST, None, v)),
                               ("admin-verifier", lambda v: keys.admin_open(*FAST, v, bytes(32)))):
                good = sub(master, label)
                for i in range(32):
                    self.assertFalse(ask(good[:i] + bytes([good[i] ^ 0x80]) + good[i + 1:]), (label, i))
            self.assertTrue(ask(good))

    def test_the_administrators_slot(self):
        owner = hashlib.scrypt(b"owner password", salt=FAST[0], n=16, r=1, p=1, dklen=32)
        slot = hashlib.scrypt(b"admin password", salt=b"t" * 16, n=32, r=2, p=1, dklen=32)
        admin = (b"t" * 16, 32, 2, 1)
        want = sub(slot, "admin-verifier"), bytes(a ^ b for a, b in zip(owner, sub(slot, "admin-wrap")))
        for keys in self.pair():
            keys.put(b"owner password")
            keys.derive(*FAST)
            keys.put(b"admin password")
            self.assertEqual(keys.admin_wrap(*admin), want)
            self.assertEqual(keys.subkey("x"), sub(owner, "x"))                     # its own key did not change
        for keys in self.pair():
            keys.put(b"admin passworD")
            self.assertFalse(keys.admin_open(*admin, *want))
            keys.put(b"admin password")
            self.assertTrue(keys.admin_open(*admin, *want))
            self.assertEqual(keys.subkey("x"), sub(owner, "x"))

    def test_the_same_password_twice(self):
        for keys in self.pair():
            for a, b, want in ((b"abc", b"abc", True), (b"", b"", True), (b"abc", b"abd", False), (b"abc", b"xbc", False),
                               (b"abc", b"ab", False), (b"ab", b"abc", False), (b"", b"a", False), (b"a" * 65536, b"a" * 65536, True),
                               (b"longer first", b"x", False), (b"x", b"x", True)):
                keys.put(a, 0)
                keys.put(b, 1)
                self.assertIs(keys.same(), want, (a[:9], b[:9]))
                self.assertEqual(keys.typed, len(a))

    def test_holds_are_separate(self):
        for keys in self.pair():
            keys.put(b"correct horse")
            keys.derive(*FAST)
            master = hashlib.scrypt(b"correct horse", salt=FAST[0], n=16, r=1, p=1, dklen=32)
            second, chip = keys.share(), keys.share(b"c" * 32)
            mixed = hmac.new(b"c" * 32, b"kos:chip:v1:" + master, hashlib.sha256).digest()
            keys.wipe()
            self.assertFalse(keys)
            with self.assertRaises(CheckError):
                keys.subkey("x")
            third = second.share()
            self.assertEqual((second.subkey("x"), chip.subkey("x"), third.subkey("x")), (sub(master, "x"), sub(mixed, "x"), sub(master, "x")))
            for k in (second, chip, third):
                k.wipe()
                k.wipe()

    def test_no_key_and_no_password_are_errors(self):
        for ask in (lambda k: k.derive(*FAST), lambda k: k.subkey("x"), lambda k: k.share(), lambda k: k.same(),
                    lambda k: k.admin_open(*FAST, bytes(32), bytes(32)), lambda k: (k.put(b"x"), k.same()),
                    lambda k: (k.put(b"x"), k.admin_wrap(*FAST)), lambda k: (k.put(b"x"), k.derive(*FAST), k.derive(*FAST))):
            for keys in self.pair():
                with self.assertRaises(CheckError):
                    ask(keys)

    def test_settings_out_of_range_are_an_error_not_an_answer(self):
        for n, r, p in ((0, 8, 1), (1, 8, 1), (3, 8, 1), (1000, 8, 1), (1 << 33, 1, 1), (1 << 63, 8, 1), (1 << 32, 64, 1),
                        (1 << 24, 8, 1), (16, 0, 1), (16, 65, 1), (16, 1, 0), (16, 1, 17), (16, 1 << 31, 1), (-1, 8, 1)):
            for keys in self.pair():
                keys.put(b"x")
                with self.assertRaises(CheckError, msg=(n, r, p)):
                    keys.derive(b"s" * 16, n, r, p)
        for ask in (lambda k: k.put(b"x" * 65537), lambda k: k.derive(b"s" * 1025, 16, 1, 1), lambda k: k.derive(*FAST, None, b"short"),
                    lambda k: k.derive(*FAST, b"short"), lambda k: k.admin_open(*FAST, bytes(32), b"short"),
                    lambda k: (k.derive(*FAST), k.subkey("x" * 1025)), lambda k: (k.derive(*FAST), k.share(b"short"))):
            for keys in self.pair():
                keys.put(b"x")
                with self.assertRaises(CheckError):
                    ask(keys)

    def test_a_drive_set_up_by_one_version_opens_with_the_other(self):
        with tempfile.TemporaryDirectory() as d:
            for made_native in (True, False):
                paths = Paths(Path(d).joinpath(str(made_native)))
                store = PasswordStore(paths)
                with mock.patch.object(corelaunch, "available", lambda: made_native):
                    master = store.create(b"right password", KdfParams.fresh(n=2 ** 10))
                    AdminStore(paths).create(b"admin password", master.share(), KdfParams.fresh(n=2 ** 10))
                with mock.patch.object(corelaunch, "available", lambda: not made_native):
                    again, admin = store.verify(b"right password"), AdminStore(paths).unlock(b"admin password")
                    self.assertIsNot(type(again), type(master))
                    self.assertEqual({subkey(k, "x") for k in (again, admin, master)}, {subkey(master, "x")})
                    self.assertIsNone(store.verify(b"wrong password"))
                    self.assertIsNone(AdminStore(paths).unlock(b"right password"))


class TestTheProgram(Native):
    def keys(self):
        keys = NativeKeys()
        self.addCleanup(keys.wipe)
        keys.put(b"correct horse")
        keys.derive(*FAST)
        return keys

    def test_it_ends_with_the_last_hold(self):
        keys = self.keys()
        second, proc = keys.share(), keys._program.proc
        keys.wipe()
        self.assertIsNone(proc.poll())
        second.wipe()
        self.assertEqual(proc.returncode, 0)

    def test_a_full_house_is_an_error_and_the_others_go_on(self):
        keys, more = self.keys(), []
        with self.assertRaisesRegex(CheckError, "too many"):
            for _ in range(100):
                more.append(keys.share())
        self.assertEqual(len(more), 63)
        more.pop().wipe()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:                      # the place is free once the program has seen it
            with contextlib.suppress(CheckError):
                more.append(keys.share())
                break
        self.assertEqual({k.subkey("x") for k in more}, {keys.subkey("x")})
        for k in more:
            k.wipe()

    def test_a_dead_program_is_an_error(self):
        keys = self.keys()
        keys._program.proc.kill()
        for _ in range(2):
            with self.assertRaises(CheckError):
                keys.subkey("x")
        self.assertFalse(keys)
        with self.assertRaises(AuthError):
            subkey(keys, "x")

    def test_a_missing_core_is_never_a_yes(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(corelaunch, "COREBIN", Path(d)):
            Path(d).joinpath("required").touch()
            with self.assertRaises(CheckError):
                corekeys.hold()
            exe = Path(d).joinpath("kos-core")
            for body in ("exit 0", "exit 126", "kill -9 $$", "exec cat <&0 >&0"):
                exe.write_text(f"#!/bin/sh\n{body}\n")
                exe.chmod(0o755)
                with self.assertRaises(AuthError):
                    auth.derive_master(b"x", KdfParams(b"s" * 16, 16, 1, 1))

    def test_a_forked_child_does_not_end_it_and_can_take_a_hold_over(self):
        keys = self.keys()
        want, gift = keys.subkey("x"), keys.share()
        go_r, go_w = os.pipe()
        out_r, out_w = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                keys.wipe()                                     # only its own copy
                os.write(out_w, b"wiped")
                gift.adopt()
                os.close(go_w)
                os.read(go_r, 1)                                # until the parent has let go of everything
                os.write(out_w, gift.subkey("x"))
            finally:
                os._exit(0)
        gift.hand_over()
        self.assertEqual(os.read(out_r, 99), b"wiped")
        self.assertEqual(keys.subkey("x"), want)
        proc = keys._program.proc
        keys.wipe()
        os.close(out_w)
        os.close(go_r)
        self.assertIsNone(proc.poll())
        os.close(go_w)
        self.assertEqual(os.read(out_r, 99), want)
        os.close(out_r)
        os.waitpid(pid, 0)
        self.assertEqual(proc.wait(timeout=10), 0)              # the child is gone, and so is the last hold

    def test_threads_do_not_mix_their_answers(self):
        keys, wrong = self.keys(), []
        want = {str(i): keys.subkey(str(i)) for i in range(8)}

        def work(label):
            for _ in range(200):
                if keys.subkey(label) != want[label]:
                    wrong.append(label)
        threads = [threading.Thread(target=work, args=(label,)) for label in want]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(wrong, [])

    def test_it_can_only_read_write_wait_and_have_memory(self):
        keys = self.keys()
        status = Path(f"/proc/{keys._program.proc.pid}/status").read_text()
        self.assertIn("NoNewPrivs:\t1\n", status)
        self.assertIn("Seccomp:\t2\n", status)
        syms = subprocess.run(["nm", str(self.exe)], capture_output=True, text=True, check=True).stdout
        at = {n: int(a, 16) for a, n in re.findall(r"^(\w+) \w (keys_filter\w*)$", syms, re.M)}
        raw = self.exe.read_bytes()
        for i in range(struct.unpack_from("<H", raw, 56)[0]):
            kind, _, off, start, _, size, _, _ = struct.unpack_from("<IIQQQQQQ", raw, struct.unpack_from("<Q", raw, 32)[0] + 56 * i)
            if kind == 1 and start <= at["keys_filter"] < start + size:
                table = raw[off + at["keys_filter"] - start:off + at["keys_filter_end"] - start]
        raw = table
        program = [struct.unpack_from("<HBBI", raw, i) for i in range(0, len(raw), 8)]

        def allowed(nr, args=(0,) * 6, arch=0xC000003E):
            data, a, pc = struct.pack("<IIQ6Q", nr, arch, 0, *args), 0, 0
            while True:
                code, jt, jf, k = program[pc]
                pc += 1
                if code == 0x20:
                    a = struct.unpack_from("<I", data, k)[0]
                elif code == 0x15:
                    pc += jt if a == k else jf
                else:
                    self.assertEqual(code, 0x06)
                    self.assertIn(k, (0x80000000, 0x7FFF0000))
                    return k == 0x7FFF0000
        self.assertEqual([nr for nr in range(600) if allowed(nr)], [0, 3, 7, 11, 44, 47, 219, 231])
        self.assertTrue(allowed(9, (0, 4096, 3, 0x22, 0, 0)))
        for prot, flags in ((7, 0x22), (5, 0x22), (3, 0x21), (3, 2), (3, 0x32), (1, 0x22)):
            self.assertFalse(allowed(9, (0, 4096, prot, flags, 0, 0)))
        self.assertFalse(allowed(0x40000000))
        self.assertFalse(allowed(0, arch=0x40000003))

    def test_what_it_wipes(self):
        owner = hashlib.scrypt(b"correct horse", salt=FAST[0], n=16, r=1, p=1, dklen=32)
        slot = hashlib.scrypt(b"battery staple", salt=FAST[0], n=16, r=1, p=1, dklen=32)
        chip = b"chip secret, thirty two bytes ok"
        mixed = hmac.new(chip, b"kos:chip:v1:" + owner, hashlib.sha256).digest()
        keys = NativeKeys()
        self.addCleanup(keys.wipe)
        pid = keys._program.proc.pid
        keys.put(b"correct horse", 0)
        self.assertEqual(memory(self, pid).count(b"correct horse"), 1)               # and not in the request too
        keys.put(b"correct horse", 1)
        self.assertFalse(keys.derive(*FAST, None, bytes(32)))
        self.assertEqual((memory(self, pid).count(b"correct horse"), memory(self, pid).count(owner)), (2, 0))
        self.assertTrue(keys.derive(*FAST))
        self.assertEqual((memory(self, pid).count(b"correct horse"), memory(self, pid).count(owner)), (0, 1))
        keys.subkey("x")
        self.assertEqual(memory(self, pid).count(owner), 1)
        self.assertNotIn(sub(owner, "x"), memory(self, pid))
        pad = bytes(b ^ 0x36 for b in owner[:16]), bytes(b ^ 0x5C for b in owner[:16])
        self.assertFalse(any(x in memory(self, pid) for x in pad))
        second = keys.share(chip)
        seen = memory(self, pid)
        self.assertEqual((seen.count(owner), seen.count(mixed), seen.count(chip)), (1, 1, 0))
        keys.put(b"battery staple")
        verifier, wrapped = keys.admin_wrap(*FAST)
        seen = memory(self, pid)
        self.assertEqual([seen.count(x) for x in (b"battery staple", slot, sub(slot, "admin-wrap"), wrapped)], [0] * 4)
        second.put(b"battery staple")
        self.assertTrue(second.admin_open(*FAST, verifier, wrapped))
        seen = memory(self, pid)
        self.assertEqual([seen.count(x) for x in (b"battery staple", slot, mixed, owner)], [0, 0, 0, 2])
        second.wipe()
        keys.subkey("x")                                                            # it has seen the other one go
        self.assertEqual(memory(self, pid).count(owner), 1)

    def test_another_program_of_the_user_cannot_look(self):
        exe = shutil.copy(self.exe, self.tmp)
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with ours, theirs:
            proc = subprocess.Popen([exe, "keys"], stdin=theirs, user=65534 if os.getuid() == 0 else None)
            theirs.close()
            ours.send(TestBrokenRequests.packet(9))
            ours.recv(99)
            self.assertEqual(os.stat(f"/proc/{proc.pid}/mem").st_uid, 0)            # undumpable: root's, whoever ran it
        self.assertEqual(proc.wait(timeout=10), 0)


class TestTheTerminal(Native):
    def terminal(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        prompter = TTYPrompter(os.ttyname(slave))
        os.close(slave)
        self.addCleanup(prompter.close)
        return master, prompter

    def ask(self, kind, typed, setup=None):
        """Type ``typed`` once the echo is off. What came back, and everything the screen showed."""
        master, prompter = self.terminal()
        if setup:
            setup(prompter.fd)
        before = termios.tcgetattr(prompter.fd)

        def person():
            deadline = time.monotonic() + 10
            while termios.tcgetattr(prompter.fd)[3] & termios.ECHO and time.monotonic() < deadline:
                time.sleep(0.001)
            for part in typed:
                os.write(master, part)
                time.sleep(0.02)
        thread = threading.Thread(target=person)
        thread.start()
        with kind() as keys:
            got = auth.type_password(prompter, "Password: ", keys)
            thread.join()
            self.assertEqual(termios.tcgetattr(prompter.fd), before)
            length = keys.typed
            key = None
            if got is not None:
                keys.derive(*FAST)
                key = keys.subkey("x")
        shown = b""
        while select.select([master], [], [], 0)[0]:
            shown += os.read(master, 4096)
        return key, length, shown

    def test_the_same_as_the_python_version(self):
        def raw(fd):
            now = termios.tcgetattr(fd)
            now[0] &= ~termios.ICRNL
            now[3] &= ~termios.ICANON
            termios.tcsetattr(fd, termios.TCSANOW, now)

        def password(text):
            return sub(hashlib.scrypt(text, salt=FAST[0], n=16, r=1, p=1, dklen=32), "x")
        for typed, setup, want in (
                ([b"hunter2 horse\n"], None, b"hunter2 horse"), ([b"split", b" in", b" three\r"], None, b"split in three"),
                ([b"typo\x7f\x7fped\n"], None, b"typed"), ([b"gone\x15kept\n"], None, b"kept"), ([b"\n"], None, b""),
                ([b"\x04"], None, None), ([b"no newline\x04", b"\x04"], None, b"no newline"),
                ("é\n".encode().split(b"\0"), None, "é".encode()), ([b"one\ntwo\n"], None, b"one"),
                ([b"raw\r"], raw, b"raw"), ([b"raw\n"], raw, b"raw"), ([b"raw\x04"], raw, b"raw"), ([b"\x04"], raw, None),
                ([b"r\x7fw\n"], raw, b"r\x7fw")):
            for kind in (NativeKeys, PythonKeys):
                key, length, shown = self.ask(kind, typed, setup)
                self.assertEqual(key, None if want is None else password(want), (kind, typed))
                self.assertEqual(length, len(want or b""))
                self.assertIn(shown, (b"Password: \r\n", b"Password: \n"), (kind, typed))   # nothing typed is shown

    def test_a_terminal_that_goes_away(self):
        for kind in (NativeKeys, PythonKeys):
            master, slave = pty.openpty()
            with kind() as keys:
                os.close(master)
                try:
                    got = keys.read(slave)
                except OSError as e:
                    got = e.errno
                self.assertIn(got, (None, 5), kind)
                keys.put(b"it still works")
            os.close(slave)

    def test_too_much_for_a_password(self):
        r, w = os.pipe()
        threading.Thread(target=lambda: (os.write(w, b"x" * 65537), os.close(w))).start()
        with NativeKeys() as keys:
            with self.assertRaises(OSError):
                keys.read(r)
            with self.assertRaises(CheckError):
                keys.derive(*FAST)                              # nothing was kept
        os.close(r)
        r, w = os.pipe()
        fcntl.fcntl(w, 1031, 1 << 17)                           # F_SETPIPE_SZ
        os.write(w, b"x" * 65536 + b"\n")
        with NativeKeys() as keys:
            self.assertEqual(keys.read(r), 65536)
            keys.put(b"x" * 65536, 1)
            self.assertTrue(keys.same())
        os.close(r)
        os.close(w)

    CHILD = textwrap.dedent('''
        import os, signal, sys
        signal.signal(signal.SIGINT, signal.default_int_handler)    # ignored when the tests run in the background
        sys.path.insert(0, sys.argv[1])
        from pathlib import Path
        from kos import auth, corekeys, corelaunch
        from kos.prompt import TTYPrompter
        kind = getattr(corekeys, sys.argv[2])
        corelaunch.COREBIN = Path(sys.argv[3])
        p = TTYPrompter()
        keys = kind()
        got = auth.type_password(p, "Password: ", keys)
        p.info("cancelled" if got is None else f"typed {keys.typed}")
        if got is None:
            got = auth.type_password(p, "Again: ", keys)
            p.info(f"typed {keys.typed}")
        ''')

    def child(self, kind, more):
        pid, fd = pty.fork()
        if pid == 0:
            os.execv(sys.executable, [sys.executable, "-c", self.CHILD + textwrap.dedent(more), str(ROOT), kind, str(self.out)])
        self.addCleanup(os.close, fd)
        self.seen = b""
        return pid, fd

    def until(self, fd, text, seconds=20):
        deadline = time.monotonic() + seconds
        while text not in self.seen:
            if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
                self.fail(f"no {text!r} in {self.seen!r}")
            try:
                self.seen += os.read(fd, 4096)
            except OSError:
                self.fail(f"it ended: {self.seen!r}")
        self.seen = self.seen.split(text, 1)[1]

    def test_the_password_and_the_key_are_never_in_the_asking_program(self):
        master = hashlib.scrypt(b"hunter2 horse", salt=b"s" * 16, n=1024, r=1, p=1, dklen=32)
        for kind, here in (("NativeKeys", False), ("PythonKeys", True)):
            pid, fd = self.child(kind, """
                keys.derive(b"s" * 16, 1024, 1, 1)
                p.info(keys.subkey("x").hex())
                sys.stdin.readline()
                """)
            self.until(fd, b"Password: ")
            time.sleep(0.2)
            os.write(fd, b"hunter2 horse\n")
            self.until(fd, sub(master, "x").hex().encode())
            seen = memory(self, pid)
            self.assertIn(b"kos.corekeys", seen)                                    # control: this does find things
            self.assertNotIn(b"hunter2 horse", seen) if not here else None
            self.assertEqual(master in seen, here, kind)
            os.write(fd, b"\n")
            self.assertEqual(os.waitpid(pid, 0)[1], 0, kind)

    def test_ctrl_c_cancels_and_the_next_question_works(self):
        for kind in ("NativeKeys", "PythonKeys"):
            pid, fd = self.child(kind, "")
            self.until(fd, b"Password: ")
            time.sleep(0.3)
            os.write(fd, b"half a pass")
            time.sleep(0.1)
            os.write(fd, b"\x03")
            self.until(fd, b"cancelled")
            self.until(fd, b"Again: ")
            time.sleep(0.2)
            os.write(fd, b"whole\n")
            self.until(fd, b"typed 5")
            self.assertEqual(os.waitpid(pid, 0)[1], 0, kind)

    def test_ctrl_z_stops_both_so_nothing_typed_elsewhere_is_taken(self):
        """A little shell with job control: Ctrl-Z, a line for the shell itself, then fg."""
        shell = textwrap.dedent("""
            import os, signal, sys
            signal.signal(signal.SIGTTOU, signal.SIG_IGN)
            pid = os.fork()
            if pid == 0:
                os.setpgid(0, 0)
                os.tcsetpgrp(0, os.getpid())
                signal.signal(signal.SIGTTOU, signal.SIG_DFL)
                os.execv(sys.executable, [sys.executable, "-c", *sys.argv[1:]])
            os.waitpid(pid, os.WUNTRACED)
            os.tcsetpgrp(0, os.getpgrp())
            print("stopped", flush=True)
            print("shell got", sys.stdin.readline(), flush=True)
            os.tcsetpgrp(0, pid)
            os.killpg(pid, signal.SIGCONT)
            sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
            """)
        pid, fd = pty.fork()
        if pid == 0:
            os.execv(sys.executable, [sys.executable, "-c", shell, self.CHILD, str(ROOT), "NativeKeys", str(self.out)])
        self.addCleanup(os.close, fd)
        self.seen = b""
        self.until(fd, b"Password: ")
        time.sleep(0.3)
        os.write(fd, b"\x1a")
        self.until(fd, b"stopped")
        time.sleep(0.2)
        os.write(fd, b"for the shell\n")
        self.until(fd, b"shell got for the shell")
        time.sleep(0.3)
        os.write(fd, b"after\n")
        self.until(fd, b"typed 5")
        self.assertEqual(os.waitpid(pid, 0)[1], 0)

    def test_the_asking_program_dies_in_the_middle(self):
        pid, fd = self.child("NativeKeys", "")
        self.until(fd, b"Password: ")
        time.sleep(0.3)
        helper = int(Path(f"/proc/{pid}/task/{pid}/children").read_text().split()[0])
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and "State:\tZ" not in (self.status(helper) or "State:\tZ"):
            time.sleep(0.01)
        self.assertIn("State:\tZ", self.status(helper) or "State:\tZ")

    @staticmethod
    def status(pid):
        try:
            return Path(f"/proc/{pid}/status").read_text()
        except OSError:
            return ""


class TestBrokenRequests(Native):
    def start(self):
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        ours.settimeout(20)
        proc = subprocess.Popen([str(self.exe), "keys"], stdin=theirs, stderr=subprocess.DEVNULL)
        theirs.close()
        return ours, proc

    def talk(self, *packets, fds=()):
        """Send packets, the last with ``fds``: every answer, and how the program ended."""
        ours, proc = self.start()
        out = []
        with ours:
            for i, packet in enumerate(packets):
                try:
                    if fds and i == len(packets) - 1:
                        socket.send_fds(ours, [packet], fds)
                    else:
                        ours.send(packet)
                    out.append(ours.recv(4096))
                except (BrokenPipeError, ConnectionResetError):
                    out.append(b"")
        return out, proc.wait(timeout=20)

    @staticmethod
    def packet(what, body=b""):
        return struct.pack("<II", what, 8 + len(body)) + body

    def settings(self, what=4, flags=0, n=16, r=1, p=1, salt=b"salt", secrets=bytes(96), first=0, zero=0, length=None):
        return self.packet(what, SETTINGS.pack(first, flags, n, r, p, len(salt) if length is None else length, zero,
                                               secrets[:32], secrets[32:64], secrets[64:]) + salt)

    def test_requests_it_must_refuse(self):
        put, key, yes = self.packet(1, bytes(4) + b"password"), self.settings(), struct.pack("<II", 0, 0)
        self.assertEqual(self.talk(put, key), ([yes, yes], 0))                      # control
        bad = {
            "nothing known": self.packet(0), "after the last": self.packet(10), "high": self.packet(1 << 31),
            "short": b"abc", "length": struct.pack("<II", 4, 9), "long": struct.pack("<II", 7, 9) + b"xy",
            "slot 2": self.packet(1, struct.pack("<I", 2)), "slot -1": self.packet(1, b"\xff" * 4 + b"x"), "no slot": self.packet(1, b"abc"),
            "huge": self.packet(1, bytes(4 + 65537)), "larger than the room": self.packet(1, bytes(4 + 70000)),
            "same with more": self.packet(3, b"x"), "same with one": self.packet(3), "cancel with more": self.packet(9, b"x"),
            "no settings": self.packet(4, bytes(127)), "salt long": self.settings(salt=b"s" * 1025),
            "salt length": self.settings(length=5), "salt wraps": self.settings(length=0xFFFFFFFF), "salt shorter": self.settings(length=3),
            "first": self.settings(first=1), "zero": self.settings(zero=1), "flag": self.settings(flags=4), "high flag": self.settings(flags=1 << 31),
            "admin flag": self.settings(what=5, flags=1), "wrap without a key": self.settings(what=6), "key without a key": self.packet(7, b"x"),
            "share without a socket": self.packet(8), "read without a terminal": self.packet(2, bytes(4))}
        for n, r, p in ((0, 1, 1), (1, 1, 1), (3, 1, 1), (1000, 1, 1), (1 << 33, 1, 1), (1 << 63, 1, 1), (1 << 31, 64, 1), (1 << 24, 32, 1),
                        (16, 0, 1), (16, 65, 1), (16, 1, 0), (16, 1, 17), (16, 1 << 31, 1), (16, 1, 1 << 31)):
            bad[n, r, p] = self.settings(n=n, r=r, p=p)
        for why, packet in bad.items():
            self.assertEqual(self.talk(put, packet), ([yes, b""], 126), why)
        self.assertEqual(self.talk(put, key, self.settings()), ([yes, yes, b""], 126))      # the password is gone
        for why, packet in {"label": self.packet(7, b"x" * 1025), "chip": self.packet(8, bytes(31)), "more": self.packet(8, bytes(33))}.items():
            self.assertEqual(self.talk(put, key, packet), ([yes, yes, b""], 126), why)

    def test_descriptors_where_they_do_not_belong(self):
        put, yes = self.packet(1, bytes(4) + b"password"), struct.pack("<II", 0, 0)
        null = os.open("/dev/null", os.O_RDONLY)
        self.addCleanup(os.close, null)
        for packet in (put, self.packet(3), self.settings(), self.packet(7, b"x"), self.packet(9)):
            self.assertEqual(self.talk(put, packet, fds=[null]), ([yes, b""], 126))
        for count in (2, 3, 9):
            self.assertEqual(self.talk(put, self.packet(2, bytes(4)), fds=[null] * count), ([yes, b""], 126))
        self.assertEqual(self.talk(put, self.packet(2, bytes(4)), fds=[null]), ([yes, struct.pack("<II", 1, 0)], 0))    # control
        self.assertEqual(self.talk(put, self.packet(2, bytes(5)), fds=[null]), ([yes, b""], 126))
        self.assertEqual(self.talk(put, self.packet(8), fds=[null]), ([yes, b""], 126))     # no key to share yet

    def test_it_does_not_run_out_of_descriptors(self):
        null = os.open("/dev/null", os.O_RDONLY)
        self.addCleanup(os.close, null)
        ours, proc = self.start()
        with ours:
            for _ in range(300):
                socket.send_fds(ours, [self.packet(2, bytes(4))], [null])
                self.assertEqual(ours.recv(99), struct.pack("<II", 1, 0))
            self.assertEqual(len(os.listdir(f"/proc/{proc.pid}/fd")) if os.getuid() == 0 else 3, 3)
        self.assertEqual(proc.wait(timeout=20), 0)

    def test_a_socket_that_is_not_one(self):
        r = subprocess.run([str(self.exe), "keys"], stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        self.assertEqual((r.returncode, r.stdout), (126, b""))
        self.assertEqual(subprocess.run([str(self.exe), "keys", "x"], stdin=subprocess.DEVNULL, capture_output=True).returncode, 126)
        self.assertEqual(subprocess.run([str(self.exe), "password"], input=b"", capture_output=True).returncode, 126)

    def test_random_damage_is_never_a_crash_or_a_yes(self):
        rng = random.Random(8)
        master = hashlib.scrypt(b"password", salt=b"salt", n=16, r=1, p=1, dklen=32)
        good = self.settings(flags=2, secrets=bytes(32) + sub(master, "verifier") + bytes(32))
        put, yes = self.packet(1, bytes(4) + b"password"), struct.pack("<II", 0, 0)
        self.assertEqual(self.talk(put, good), ([yes, yes], 0))                     # control
        for i in range(400):
            data = bytearray(good)
            at = rng.randrange(len(data))
            data[at] ^= 1 << rng.randrange(8)
            (_, answer), code = self.talk(put, bytes(data))
            self.assertIn(code, (0, 126), (i, at))
            if code == 0 and answer == yes:                                         # only bytes nothing is checked against:
                self.assertTrue(at == 12 or 40 <= at < 72 or 104 <= at < 136, (i, at))  # flags off, the unused secrets


class TestTheAuthority(Native):
    def test_wrong_owner_and_admin_passwords(self):
        with tempfile.TemporaryDirectory() as d:
            paths, fast = Paths(Path(d)), KdfParams.fresh(n=2 ** 10)
            master = PasswordStore(paths).create(b"owner password", fast, throttle_base=0)
            AdminStore(paths).create(b"admin password", master.share(), fast)

            def ask(*typed):
                return Authority(paths, ScriptedPrompter(typed)).authorize("app.close", "x")
            for typed, admin in ((["owner password"], False), (["wrong", "admin password"], True), (["", "x", "owner password"], False)):
                with ask(*typed) as grant:
                    self.assertEqual((grant.via_admin, grant.key("x")), (admin, subkey(master, "x")))
                    program = grant._master._program.proc
                self.assertEqual(program.returncode, 0)                             # closed: nothing is left running
            for typed in (["a", "b", "c"], [None]):
                with self.assertRaises(auth.AuthorizationDenied):
                    ask(*typed)
            master.wipe()
            self.assertEqual(Path(f"/proc/{os.getpid()}/task/{os.getpid()}/children").read_text().split(), [])

    def test_one_password_for_a_command_is_one_key_and_goes_with_it(self):
        with tempfile.TemporaryDirectory() as d:
            paths = Paths(Path(d))
            PasswordStore(paths).create(b"owner password", KdfParams.fresh(n=2 ** 10)).wipe()
            a = Authority(paths, ScriptedPrompter(["owner password"]))
            with a.once():
                with a.authorize("app.close", "x") as one:
                    program = one._master._program.proc
                    first = one.key("x")
                with a.authorize("app.close", "y") as two:
                    self.assertEqual(two.key("x"), first)
                self.assertIsNone(program.poll())
            self.assertEqual(program.returncode, 0)


if __name__ == "__main__":
    unittest.main()
