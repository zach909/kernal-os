"""kos-core tty (store/core/native/tty.s) against kos/term.py's RawTerminal, on real pseudo-terminals."""

import errno
import fcntl
import json
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import termios
import time
import unittest
from pathlib import Path
from unittest import mock

from kos import corelaunch, term
from kos.coreinput import InputError
from kos.devices import TerminalDevices
from kos.term import ENTER, LEAVE, MOUSE, CoreTerminal, RawTerminal
from tests.test_corelaunch import Native

ROOT = Path(__file__).resolve().parent.parent
A = {"type": "key", "key": "a"}


class Tty(Native):
    def pty(self, cols=100, rows=30):
        """(the far end, the terminal)"""
        far, near = pty.openpty()
        for fd in (far, near):
            self.addCleanup(self.shut, fd)
        fcntl.ioctl(near, termios.TIOCSWINSZ, struct.pack("<4H", rows, cols, 0, 0))
        mode = termios.tcgetattr(near)
        mode[0] |= termios.IXOFF | termios.INLCR | termios.IXANY         # what a raw terminal has not is there before
        mode[3] |= termios.TOSTOP | termios.NOFLSH | termios.ECHONL
        mode[6][termios.VTIME], mode[6][termios.VMIN] = 7, 5
        termios.tcsetattr(near, termios.TCSANOW, mode)
        return far, near

    @staticmethod
    def shut(fd):
        try:
            os.close(fd)
        except OSError:
            pass

    def written(self, far, wait=.1):
        out = b""
        while select.select([far], [], [], wait)[0]:
            try:
                out += os.read(far, 1 << 16)
            except OSError:
                break
        return out

    def until(self, what):
        end = time.monotonic() + 10
        while not what():
            self.assertLess(time.monotonic(), end, "it never happened")
            time.sleep(.01)

    def events(self, t):
        self.assertTrue(select.select([t], [], [], 10)[0], "no events")
        return t.events()

    kinds = (CoreTerminal, RawTerminal)


class TestSameAsPython(Tty):
    def test_taken_and_given_back(self):
        for plain in (False, True):
            seen = []
            for kind in self.kinds:
                far, near = self.pty()
                before = termios.tcgetattr(near)
                with kind(near, near, plain) as t:
                    during = termios.tcgetattr(near)
                    enter = self.written(far)
                    t.enable_mouse()
                    mouse = self.written(far)
                    size = t.size()
                self.assertEqual(termios.tcgetattr(near), before, kind)
                seen.append((during, enter, mouse, self.written(far), size))
            self.assertEqual(*seen)
            self.assertEqual(seen[0][1:], (b"", b"", b"", (100, 30)) if plain else (ENTER.encode(), MOUSE.encode(), LEAVE.encode(), (100, 30)))
            self.assertFalse(seen[0][0][3] & (termios.ECHO | termios.ICANON | termios.ISIG))

    def test_a_terminal_that_does_not_know_its_size(self):
        for kind in self.kinds:
            for cols, rows in ((0, 0), (0, 5), (5, 0)):
                far, near = self.pty(cols, rows)
                with kind(near, near) as t:
                    self.assertEqual(t.size(), (80, 24))
            far, near = self.pty()
            with open(self.tmp.joinpath("out"), "wb") as f, kind(near, f.fileno()) as t:       # written on something else
                self.assertEqual(t.size(), (80, 24))
            self.assertEqual(self.tmp.joinpath("out").read_text(), ENTER + LEAVE)
            self.assertEqual(self.written(far), b"")

    def test_keys_and_mouse(self):
        for kind in self.kinds:
            far, near = self.pty()
            with kind(near, near) as t:
                d = TerminalDevices(t, cell_to_pixels=True)
                self.assertEqual(d.fds(), [t.fileno()])
                for sent, want in ((b"a", [A]), (b"\x03\x11", [{"type": "key", "key": "ctrl-c"}, {"type": "interrupt"}]),
                                   (b"\x1b[<0;5;3M", [{"type": "button", "button": "left", "pressed": True, "x": 4, "y": 4}]),
                                   (b"\r\n", [{"type": "key", "key": "enter"}] * 2), ("é漢".encode(), [{"type": "key", "key": c} for c in "é漢"])):
                    os.write(far, sent)
                    self.assertTrue(select.select(d.fds(), [], [], 10)[0])
                    self.assertEqual(d.read(d.fds()[0]), want, kind)
                os.write(far, b"\x1b[<0;5")                                 # half of one is nothing yet
                time.sleep(.1)
                if kind is RawTerminal:
                    self.assertEqual(t.events(), [])
                self.assertFalse(select.select([t], [], [], 0)[0])
                os.write(far, b";3Ma")
                self.assertEqual([e["type"] for e in self.events(t)], ["button", "key"])
                d.close()

    def test_a_terminal_that_is_gone(self):
        for kind in self.kinds:
            far, near = self.pty()
            t = kind(near, near, True).__enter__()
            t.read_keys()
            os.close(far)
            if kind is CoreTerminal:
                self.assertEqual(self.events(t), [{"type": "interrupt"}])
                self.assertFalse(select.select([t], [], [], .1)[0])         # said once
                t.close()
            else:
                self.assertIn(self.events(t), ([{"type": "interrupt"}],))

    def test_no_terminal(self):
        with open(os.devnull, "r+b") as f:
            for kind in self.kinds:
                with self.assertRaises(termios.error), kind(f.fileno(), f.fileno()):
                    pass

    def test_which_one_is_used(self):
        self.assertIsInstance(term.take(), CoreTerminal)
        with mock.patch.object(corelaunch, "available", return_value=False):
            self.assertIsInstance(term.take(), RawTerminal)
            with mock.patch.object(corelaunch, "required", return_value=True), self.assertRaisesRegex(InputError, "missing"):
                term.take()


class TestAlwaysGivenBack(Tty):
    def test_keys_wait_until_they_are_wanted(self):
        """With a graphical app on a real screen nobody reads the terminal: its keys must not end up in the pipe."""
        far, near = self.pty()
        with CoreTerminal(near, near) as t:
            os.write(far, b"a")
            self.assertFalse(select.select([t], [], [], .2)[0])
            t.read_keys()
            self.assertEqual(self.events(t), [A])

    def test_what_was_typed_and_not_read_is_dropped(self):
        far, near = self.pty()
        os.write(far, b"early\n")
        time.sleep(.05)                                                         # until it is there
        with CoreTerminal(near, near) as t:
            t.read_keys()
            self.assertFalse(select.select([t], [], [], .1)[0])
        with CoreTerminal(near, near) as t:
            os.write(far, b"rm -rf /\n")
        self.assertFalse(select.select([near], [], [], .1)[0])

    def test_when_we_are_killed(self):
        for how in (signal.SIGKILL, signal.SIGTERM):
            far, near = self.pty()
            before = termios.tcgetattr(near)
            pid = os.fork()
            if pid == 0:
                try:
                    CoreTerminal(near, near).__enter__()
                    os.kill(os.getpid(), how)
                finally:
                    os._exit(1)
            self.assertEqual(os.WTERMSIG(os.waitpid(pid, 0)[1]), how)
            self.until(lambda: termios.tcgetattr(near) == before)
            self.assertEqual(self.written(far), (ENTER + LEAVE).encode())

    def test_when_the_helper_is_killed(self):
        for plain in (False, True):
            far, near = self.pty()
            before = termios.tcgetattr(near)
            t = CoreTerminal(near, near, plain).__enter__()
            os.kill(t._proc.pid, signal.SIGKILL)
            t._proc.wait()
            for _ in range(2):
                with self.assertRaises(InputError):
                    t.events()
            self.assertEqual(termios.tcgetattr(near), before)
            self.assertEqual(self.written(far), b"" if plain else (ENTER + LEAVE).encode())
            for what in (t.fileno, t.read_keys, t.enable_mouse):
                self.assertRaises(InputError, what)
            t.close()
            self.assertEqual(self.written(far), b"")                    # once

    def test_when_nobody_reads_the_answers(self):
        far, near = self.pty()
        before = termios.tcgetattr(near)
        t = CoreTerminal(near, near).__enter__()
        t.read_keys()
        proc = t._proc
        os.set_blocking(far, False)
        full = 0
        while full < 20:                                                # both the pipe and the terminal
            try:
                os.write(far, b"a" * 1000)
                full = 0
            except BlockingIOError:
                full += 1
                time.sleep(.01)
        t.close()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(termios.tcgetattr(near), before)

    def test_when_a_child_still_has_the_pipes(self):
        far, near = self.pty()
        before = termios.tcgetattr(near)
        t = CoreTerminal(near, near).__enter__()
        proc = t._proc
        pid = os.fork()
        if pid == 0:
            time.sleep(60)
            os._exit(0)
        try:
            started = time.monotonic()
            t.close()
            self.assertLess(time.monotonic() - started, 3)
            self.assertEqual((proc.returncode, termios.tcgetattr(near)), (0, before))
        finally:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)

    def test_a_forked_child_does_not_give_it_back(self):
        far, near = self.pty()
        with CoreTerminal(near, near) as t:
            during = termios.tcgetattr(near)
            pid = os.fork()
            if pid == 0:
                t.close()
                os._exit(0)
            os.waitpid(pid, 0)
            time.sleep(.1)
            self.assertEqual(termios.tcgetattr(near), during)
            t.read_keys()
            os.write(far, b"a")
            self.assertEqual(self.events(t), [A])

    def test_a_terminal_that_takes_nothing_more(self):
        far, near = self.pty()
        before = termios.tcgetattr(near)
        t = CoreTerminal(near, near).__enter__()
        t.WAIT = .3
        os.set_blocking(near, False)
        try:
            while os.write(near, b"x" * 4096):
                pass
        except BlockingIOError:
            pass
        os.set_blocking(near, True)
        termios.tcflow(near, termios.TCOOFF)
        t.close()
        self.assertEqual(termios.tcgetattr(near), before)

    def test_as_input_and_output_of_a_program(self):
        """Descriptors 0 and 1, and the terminal is the one that controls us."""
        far, near = self.pty()
        before = termios.tcgetattr(near)
        code = ("import json, os, select, sys\nfrom pathlib import Path\nfrom kos import corelaunch, term, termtext\n"
                "say = os.fdopen(os.dup2(2, 9), 'w')\nos.close(2)\n"               # a free one below 3 is no place for a copy
                f"corelaunch.COREBIN = Path({str(self.out)!r})\n"
                "with term.take() as t:\n    assert type(t) is term.CoreTerminal\n    t.read_keys()\n    termtext.terminal(80, 24, 1).command(False, 'ready')\n"
                "    select.select([t], [], [], 10)\n    print(json.dumps(t.events()), file=say)\n")
        p = subprocess.Popen([sys.executable, "-c", code], stdin=near, stdout=near, stderr=subprocess.PIPE, cwd=ROOT, text=True,
                             start_new_session=True, preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
        seen = b""
        while not seen.endswith(b"> ready\r\n"):
            self.assertTrue(select.select([far], [], [], 20)[0], seen)
            seen += os.read(far, 999)
        os.write(far, b"\x1b[A")
        err = p.communicate(timeout=20)[1]
        self.assertEqual((p.returncode, err), (0, '[{"type": "key", "key": "up"}]\n'))
        self.assertEqual(termios.tcgetattr(near), before)
        self.assertEqual(self.written(far), LEAVE.encode())


class TestTheHelper(Tty):
    def run_it(self, data, *args, fds=()):
        r = subprocess.run([str(self.exe), "tty", *map(str, args)], input=data, capture_output=True, pass_fds=fds, timeout=20)
        return r.returncode, r.stdout, r.stderr

    def test_what_it_answers(self):
        far, near = self.pty()
        before = termios.tcgetattr(near)
        ok = b'["ok",100,30]'
        for data in (b"", b"q", b"mq", b"kq", b"x", b"\x00", b"kkmmx"):
            code, out, _ = self.run_it(data, near, near, "full", fds=[near])
            self.assertEqual((code, out), (0, struct.pack("<I", len(ok)) + ok), data)
            self.assertEqual(termios.tcgetattr(near), before)
            self.assertEqual(self.written(far, .02), (ENTER + MOUSE * data.count(b"m") + LEAVE).encode())
        with open(os.devnull, "r+b") as f:
            code, out, _ = self.run_it(b"q", f.fileno(), near, "full", fds=[f.fileno(), near])
        self.assertEqual((code, json.loads(out[4:])), (126, ["error", errno.ENOTTY]))
        self.assertEqual(json.loads(self.run_it(b"q", 99, near, "full", fds=[near])[1][4:]), ["error", errno.EBADF])
        self.assertEqual(self.written(far), b"")

    def test_command_lines_it_does_not_know(self):
        for args in ((), (3,), (3, 3), (3, 3, "raw"), (3, 3, ""), (3, 3, "full", "x"), (3, 3, "full", 2), (3, 3, "full", 3, 3), ("x", 3, "full"), (3, -1, "full"), ("", 3, "plain")):
            code, out, err = self.run_it(b"", *args)
            self.assertEqual((code, out), (126, b""), args)
            self.assertIn(b"refused", err)

    def test_what_it_may_still_do(self):
        allowed = self.filter("tty_filter")
        TCSETSF = 0x5404
        calls = {nr for nr in range(1024) if allowed(nr)}
        self.assertEqual(calls, {0, 1, 7, 60, 219})                     # read, write, poll, exit, restart_syscall
        self.assertEqual({what for what in range(0x5400, 0x5480) if allowed(16, (3, what, 0, 0, 0, 0))}, {TCSETSF})
        self.assertFalse(allowed(0, arch=0x40000003))
        far, near = self.pty()
        with CoreTerminal(near, near) as t:
            with open(f"/proc/{t._proc.pid}/status") as f:
                status = f.read()
            self.assertIn("Seccomp:\t2\n", status)
            self.assertIn("NoNewPrivs:\t1\n", status)
            self.assertNotEqual(os.getsid(t._proc.pid), os.getsid(0))

    def test_keys_are_wiped(self):
        """In a copy of the program that can be looked into: what was typed is gone from its memory after the answer."""
        if os.getuid():
            self.skipTest("only root may look")
        far, near = self.pty()
        with CoreTerminal(near, near) as t:
            t.read_keys()
            os.write(far, b"hunter2secret")
            got = ""
            while len(got) < 13:
                got += "".join(e["key"] for e in self.events(t))
            os.write(far, b"\x1b[<4242")                                # half a sequence
            time.sleep(.1)
            found = b""
            with open(f"/proc/{t._proc.pid}/maps") as maps, open(f"/proc/{t._proc.pid}/mem", "rb") as mem:
                for line in maps:
                    where, how = line.split()[:2]
                    if "w" in how:
                        a, b = (int(x, 16) for x in where.split("-"))
                        mem.seek(a)
                        found += mem.read(b - a)
        self.assertNotIn(b"hunter", found)
        self.assertNotIn(b'"key"', found)
        self.assertEqual(found.count(b"\x1b[<4242"), 1)                 # kept for the rest of it, in one place


if __name__ == "__main__":
    unittest.main()
