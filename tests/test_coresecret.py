"""A password typed inside an app's screen: kept by the program that reads the keys (store/core/native/secret.s), handed
to the one that holds passwords, and never in ours. Against the Python version, on terminals and stand-in keyboards."""

import io
import os
import pty
import random
import select
import signal
import subprocess
import threading
import time
import unittest
from collections import deque
from unittest import mock

from kos import corekeys, corelaunch
from kos.admin import AdminPrompter
from kos.auth import type_password
from kos.coreinput import InputError
from kos.devices import DeviceError, EvdevDevices, ScriptedDevices, TerminalDevices
from kos.keylayout import Settings
from kos.prompt import SECRET_MAX, secret_key, typed_in_secret
from kos.session import SessionPrompter
from kos.term import CoreTerminal, RawTerminal
from tests.test_boot import KEYBOARD, WHEEL_KEYBOARD
from tests.test_coredevices import Fake, key
from tests.test_coretty import Tty

DONE, GONE = {"type": "secret", "done": True}, {"type": "secret", "done": False}
INTERRUPT = {"type": "interrupt"}


def start(n):
    return {"type": "secret", "start": n}


def length(n):
    return {"type": "secret", "length": n}


def pressed(text):
    return [{"type": "key", "key": c} for c in text]


class Session:
    """The part of kos.session.Session a prompt uses."""

    def __init__(self, devices, detach=False):
        self.devices, self.pending, self.stars = devices, deque(), []
        self.surface_dirty = self.stop_requested = self.detached = False
        self.detach_on_interrupt = detach

    def show_modal(self, modal):
        self.stars.append(modal and modal.secret_len)

    def pull_input(self, timeout, include_app):
        for fd in select.select(self.devices.fds(), [], [], 10)[0]:
            self.pending.extend(self.devices.read(fd))


class Typed:
    def collect(self, d, enough):
        got, end = [], time.monotonic() + 10
        while not enough(got):
            self.assertLess(time.monotonic(), end, got[-5:])
            for fd in select.select(d.fds(), [], [], .2)[0]:
                got += d.read(fd)
        return got

    def after(self, d, last):
        return self.collect(d, lambda got: got[-1:] == [last])

    def waiting(self, d):
        return os.read(d.secret_fd, 9999) if select.select([d.secret_fd], [], [], 0)[0] else None


class TestOnATerminal(Typed, Tty):
    def open(self, kind=CoreTerminal):
        far, near = self.pty()
        t = kind(near, near, True).__enter__()
        self.addCleanup(t.close if kind is CoreTerminal else lambda: t.__exit__(None, None, None))
        d = TerminalDevices(t, False)
        d.fds(), t.read_keys() if kind is CoreTerminal else None
        return far, d

    def test_only_how_many_there_are_is_said(self):
        far, d = self.open()
        d.secret(True)
        self.after(d, start(1))
        os.write(far, "aé漢😀".encode())
        self.assertEqual(self.after(d, length(4)), [length(n) for n in (1, 2, 3, 4)])
        os.write(far, b"\x7f\x7f\x7f\x7f\x7f\x7f")
        self.assertEqual(self.after(d, length(0)), [length(n) for n in (3, 2, 1, 0)])
        os.write(far, b"\x1b[A\x01\t\x1b[<0;5;3Mok")                            # an arrow, Ctrl-A, Tab, the mouse
        self.assertEqual([e for e in self.after(d, length(2)) if e["type"] != "button"], [length(1), length(2)])
        self.assertIsNone(self.waiting(d))
        os.write(far, b"\rx")
        self.assertEqual(self.after(d, *pressed("x")), [DONE, *pressed("x")])   # and then keys are keys
        self.assertEqual(self.waiting(d), b"ok\n")

    def test_let_be(self):
        far, d = self.open()
        for n, (sent, last) in enumerate(((b"abc\x11", INTERRUPT), (b"abc\x1b", GONE)), 1):
            self.assertEqual(d.secret(True), n)
            os.write(far, sent)
            self.assertEqual(self.after(d, last), [start(n), length(1), length(2), length(3), last])
            self.assertIsNone(self.waiting(d))
            os.write(far, b"z")
            self.assertEqual(self.after(d, *pressed("z")), pressed("z"))
        d.secret(True)
        os.write(far, b"abc")
        self.after(d, length(3))
        d.secret(False)
        time.sleep(.05)
        os.write(far, b"z")
        self.assertEqual(self.after(d, *pressed("z")), pressed("z"))
        d.secret(True)
        os.write(far, b"\r")
        self.after(d, DONE)
        self.assertEqual(self.waiting(d), b"\n")                                # nothing of the earlier one

    def test_an_earlier_one_nobody_fetched(self):
        """The time ran out just as Enter was pressed: the next prompt does not take that for its own."""
        far, d = self.open()
        d.secret(True)
        os.write(far, b"old\r")
        self.assertTrue(select.select([d.secret_fd], [], [], 10)[0])
        d.secret(False)
        threading.Timer(.2, os.write, (far, b"newer\r")).start()
        shown = []
        with corekeys.hold() as keys:
            self.assertIs(typed_in_secret(d, self.events_of(d), shown.append), True)
            self.assertEqual(shown, [1, 2, 3, 4, 5])
            keys.read(d.secret_fd)
            keys.put(b"newer", 1)
            self.assertTrue(keys.same())

    def events_of(self, d):
        while True:
            for fd in select.select(d.fds(), [], [], 10)[0]:
                yield from d.read(fd)

    def test_no_more_than_fits(self):
        far, d = self.open()
        for text, fits in (("a" * 5000, SECRET_MAX - 3), ("漢" * 1500, (SECRET_MAX - 1) // 3)):
            d.secret(True)
            for at in range(0, len(text), 300):                                 # a terminal holds 4095 bytes
                os.write(far, text[at:at + 300].encode())
                if at < fits:
                    self.after(d, length(min(at + 300, fits)))
            time.sleep(.05)
            os.write(far, b"\r")
            self.assertEqual(self.after(d, DONE), [DONE])
            self.assertEqual(self.waiting(d), text[:fits].encode() + b"\n")
            buf = bytearray()
            for c in text:
                secret_key(buf, c)
            self.assertEqual(bytes(buf), text[:fits].encode())

    def test_random_typing_like_python(self):
        rng = random.Random(20261231)
        far, d = self.open()
        for turn in range(40):
            keys = [rng.choice(("a", "Z", " ", "~", "\x7f", "\x7f", "é", "\u07ff", "\u0800", "漢", "\uffee", "\U00010000", "😀"))
                    for _ in range(rng.randrange(30))]
            buf, shown = bytearray(), []
            for k in keys:
                before = len(buf)
                n = secret_key(buf, "backspace" if k == "\x7f" else k)
                shown += [length(n)] if len(buf) != before else []
            d.secret(True)
            os.write(far, "".join(keys).encode() + b"\r")
            self.assertEqual(self.after(d, DONE), [start(turn + 1), *shown, DONE], keys)
            self.assertEqual(self.waiting(d), bytes(buf) + b"\n")

    def test_the_prompts(self):
        """Both prompts, with the password kept away and with the Python version: the same answers."""
        for kind in (CoreTerminal, RawTerminal):
            for sent, right in ((b"hunteX\x7fr2\r", True), (b"hunter\r", False), (b"hun\x1b", None), (b"hun\x11", None)):
                for which in ("session", "admin"):
                    with self.subTest(kind=kind, sent=sent, which=which):
                        far, d = self.open(kind)
                        s = Session(d, detach=True)
                        p = SessionPrompter(s) if which == "session" else AdminPrompter(d, io.StringIO())
                        self.assertEqual(p.hidden is not None, kind is CoreTerminal)
                        threading.Timer(.15, os.write, (far, sent)).start()
                        never = mock.patch.object(type(p), "password", side_effect=AssertionError) if kind is CoreTerminal else mock.MagicMock()
                        with never:
                            keys = type_password(p, "Password: ")
                        self.assertEqual(keys is None, right is None)
                        if keys is not None:
                            keys.put(b"hunter2", 1)
                            self.assertEqual(keys.same(), right)
                            keys.wipe()
                        if which == "session":
                            self.assertEqual((s.stop_requested, s.detached), (sent[-1:] == b"\x11",) * 2)
                            self.assertEqual((s.stars[0], s.stars[-1]), (0, None))
                            self.assertEqual(s.stars[1:4], [1, 2, 3])

    def test_the_program_is_gone(self):
        far, d = self.open()
        d.secret(True)
        self.after(d, start(1))
        os.kill(d.term._proc.pid, signal.SIGKILL)
        with self.assertRaises((InputError, DeviceError)):
            typed_in_secret(d, self.events_of(d), lambda n: None)
        d.term.close()
        self.assertIsNone(d.term.secret_fd)
        with self.assertRaises((InputError, DeviceError)):
            d.secret(True)

    def test_a_prompt_that_ends_early_gives_the_keys_back(self):
        far, d = self.open()
        self.assertIsNone(typed_in_secret(d, iter([start(1), length(1)]), lambda n: None))      # the time ran out
        self.after(d, start(1))
        os.write(far, b"z")
        self.assertEqual(self.after(d, *pressed("z")), pressed("z"))

    def test_wiped(self):
        if os.getuid():
            self.skipTest("only root may look")
        far, d = self.open()
        for last, end in ((b"\r", DONE), (b"\x1b", GONE), (b"\x11", INTERRUPT)):
            d.secret(True)
            os.write(far, b"hunter2secret")
            self.after(d, length(13))
            self.assertIn(b"hunter2secret", self.memory(d.term._proc.pid))          # control
            os.write(far, b"\x7f" * 6)
            self.after(d, length(7))
            time.sleep(.05)
            found = self.memory(d.term._proc.pid)
            self.assertIn(b"hunter2", found)
            self.assertNotIn(b"hunter2s", found)
            self.assertNotIn(b"ecret", found.replace(b"secret\"", b""))
            os.write(far, last)
            self.after(d, end)
            time.sleep(.05)
            found = self.memory(d.term._proc.pid)
            self.assertNotIn(b"hunter", found)
            self.assertNotIn(b"secret", found.replace(b'"secret"', b""))

    def memory(self, pid):
        found = b""
        with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as mem:
            for line in maps:
                where, how = line.split()[:2]
                lo, hi = (int(x, 16) for x in where.split("-"))
                if "w" in how:
                    mem.seek(lo)
                    found += mem.read(hi - lo)
        return found

    def test_without_a_pipe_it_ends(self):
        far, near = self.pty()
        p = subprocess.run([str(self.exe), "tty", str(near), str(near), "plain"], input=b"ks", pass_fds=(near,), capture_output=True, timeout=10)
        self.assertNotIn(b"secret", p.stdout)
        self.assertIn(b"ok", p.stdout)


class TestOnRealKeyboards(Typed, Fake):
    def open(self, keyboard=None):
        self.has(KEYBOARD, WHEEL_KEYBOARD)
        d = EvdevDevices(80, 24, keyboard)
        self.addCleanup(d.close)
        return d

    def type(self, name, *codes):
        os.write(self.pipes[name], b"".join(key(c) for c in codes))

    def test_both_keyboards_and_always_the_us_layout(self):
        d = self.open(Settings("german"))
        d.secret(True)
        self.after(d, start(1))
        got = []
        for name, code, last in (("event0", 21, length(1)), ("event3", 44, length(2)), ("event3", 14, length(1)), ("event0", 30, length(2)),
                                 ("event3", 28, DONE)):                         # 21 is z on a German keyboard, y here
            self.type(name, code)
            got += self.after(d, last)
        self.assertEqual({e["type"] for e in got}, {"secret"})
        self.assertEqual(self.waiting(d), b"ya\n")
        self.type("event0", 21)
        self.assertEqual(self.after(d, {"type": "key", "key": "z", "plain": "y"}), [{"type": "key", "key": "z", "plain": "y"}])

    def test_us_layout_exactly(self):
        d = self.open(Settings("german"))
        d.secret(True)
        self.type("event0", 21, 44, 28)
        self.after(d, DONE)
        self.assertEqual(self.waiting(d), b"yz\n")

    def test_off_and_an_earlier_one(self):
        d = self.open()
        self.assertEqual(d.secret(True), 1)
        self.type("event0", 30, 28)
        self.after(d, DONE)
        self.assertEqual(d.secret(True), 2)                                     # nobody fetched the first
        self.type("event0", 48)
        self.after(d, length(1))
        self.assertIsNone(self.waiting(d))
        d.secret(False)
        self.type("event0", 30)
        self.assertEqual(self.after(d, *pressed("a")), pressed("a"))

    def test_a_key_that_was_already_there(self):
        """Pressed after the box was shown, and seen by the program before it heard that a password is typed."""
        hold = self.tmp.joinpath("hold")
        self.addCleanup(lambda: hold.unlink(missing_ok=True))
        self.config["hold"] = str(hold)
        d = self.open()
        hold.touch()
        self.type("event0", 30, 48)
        until = time.monotonic() + 10
        while not self.asked("held"):
            self.assertLess(time.monotonic(), until)
            time.sleep(.01)
        d.secret(True)
        hold.unlink()
        self.assertEqual(self.after(d, length(2)), [start(1), length(1), length(2)])
        self.type("event3", 28)
        self.after(d, DONE)
        self.assertEqual(self.waiting(d), b"ab\n")

    def test_a_key_that_was_already_there_on_a_terminal(self):
        """The same with kos-core tty: this came out as ordinary keys once."""
        hold = self.tmp.joinpath("hold")
        self.addCleanup(lambda: hold.unlink(missing_ok=True))
        self.config.update(hold=str(hold), hold_size=4096, real_ioctl=True)
        self.save()
        far, near = pty.openpty()
        self.addCleanup(os.close, far)
        self.addCleanup(os.close, near)
        with CoreTerminal(near, near, True) as t:
            d = TerminalDevices(t, False)
            d.fds()
            hold.touch()
            os.write(far, b"ab")
            until = time.monotonic() + 10
            while not self.asked("held"):
                self.assertLess(time.monotonic(), until)
                time.sleep(.01)
            d.secret(True)
            hold.unlink()
            self.assertEqual(self.after(d, length(2)), [start(1), length(1), length(2)])
            os.write(far, b"\r")
            self.after(d, DONE)
            self.assertEqual(self.waiting(d), b"ab\n")

    def test_the_mouse_gets_no_pipe(self):
        d = self.open()
        self.assertGreaterEqual(d.secret_fd, 3)
        self.assertIsNone(getattr(ScriptedDevices(), "secret_fd", None))
        self.assertIsNone(SessionPrompter(Session(ScriptedDevices())).hidden)
        fd = d.secret_fd
        d.close()
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_no_descriptor_is_left_open(self):
        self.open().close()
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(5):
            self.open().close()
        with mock.patch.object(corelaunch, "COREBIN", self.tmp.joinpath("nothing")), self.assertRaises(Exception):
            CoreTerminal(0, 1).__enter__()
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)


if __name__ == "__main__":
    unittest.main()
