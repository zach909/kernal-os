"""kos-core ask (store/core/native/ask.s, live.s) against the Python in kos/prompt.py and kos/quickai.py, on real
pseudo-terminals."""

import contextlib
import os
import random
import shutil
import signal
import struct
import subprocess
import sys
import termios
import textwrap
import threading
import time
import unittest
from unittest import mock

from kos import prompt, quickai
from kos.prompt import Ask, NoTTY, PromptError, TTYPrompter
from kos.quickai import CoreReader, LiveReader
from tests.test_coretty import ROOT, Tty


class Asking(Tty):
    def both(self):
        """Once with kos-core and once without."""
        for native in (True, False):
            with mock.patch.object(prompt, "available", lambda: native), self.subTest(native=native):
                yield native

    def typed(self, far, keys, near=None):
        """Types ``keys`` once the question is there, and nothing typed is shown if there is a ``near``."""
        def go():
            time.sleep(.1)
            while near is not None and termios.tcgetattr(near)[3] & termios.ECHO:
                time.sleep(.005)
            os.write(far, keys)
        t = threading.Thread(target=go)
        t.start()
        self.addCleanup(t.join)

    def plain_pty(self):
        far, near = self.pty()
        mode = termios.tcgetattr(near)
        mode[0] &= ~termios.INLCR
        mode[3] &= ~(termios.TOSTOP | termios.ECHONL)
        termios.tcsetattr(near, termios.TCSANOW, mode)
        return far, near

    @contextlib.contextmanager
    def prompter(self):
        far, near = self.plain_pty()
        p = TTYPrompter(os.ttyname(near))
        before = termios.tcgetattr(near)
        try:
            yield far, near, p
            self.assertEqual(termios.tcgetattr(near), before)
        finally:
            p.close()


class TestQuestions(Asking):
    def test_yes_and_no(self):
        for native in self.both():
            for keys, want in ((b"y\n", True), (b"yes\n", True), (b" \tYeS \n", True), (b"Y\r", True), (b"n\n", False),
                               (b"\n", False), (b"\x04", False), (b"yy\n", False), (b"ye\n", False), (b"yesno\n", False),
                               (b"y e s\n", False), (b"   \n", False), (b"y\x04\x04", True), (b"no\x15y\n", True),
                               (b"y\x7f\n", False), (b"yos\n", False), (b"\xe9\n", False), (b"9y\n", False)):
                for ask in ("confirm", "approve"):
                    with self.prompter() as (far, near, p):
                        self.typed(far, keys)
                        self.assertIs(getattr(p, ask)("Sure?"), want, (keys, ask))
                        self.assertTrue(self.written(far).startswith(b"Sure? [y/N] "))

    def test_what_was_typed_before_does_not_approve(self):
        for native in self.both():
            for ask, want in (("confirm", True), ("approve", False)):
                with self.prompter() as (far, near, p):
                    os.write(far, b"y\n")
                    time.sleep(.05)
                    if not want:
                        self.typed(far, b"n\n")
                    self.assertIs(getattr(p, ask)("Sure?"), want)

    def test_hidden(self):
        for native in self.both():
            for keys, want in ((b"a b\n", b"a b"), (b"\n", b""), (b"\x04", None), (b"ab\x04\x04", b"ab"), (b"\xff\x01\n", b"\xff\x01"),
                               (b"x" * 4000 + b"\n", b"x" * 4000), (b"one\ntwo\n", b"one")):
                with self.prompter() as (far, near, p):
                    self.typed(far, keys, near)
                    self.assertEqual(p.password("Key: "), want)
                    self.assertEqual(self.written(far), b"Key: \r\n")

    def test_hidden_on_a_terminal_with_other_settings(self):
        def newline(mode):
            mode[3] |= termios.ECHONL

        def raw(mode):
            mode[0] &= ~termios.ICRNL
            mode[3] &= ~termios.ICANON
        for native in self.both():
            for change, keys, want in ((newline, b"ab\n", b"ab"), (raw, b"ab\r", b"ab"), (raw, b"ab\n", b"ab"), (raw, b"ab\x04", b"ab"),
                                       (raw, b"\x04", None), (raw, b"a\x7f\r", b"a\x7f")):
                far, near = self.plain_pty()
                mode = termios.tcgetattr(near)
                change(mode)
                termios.tcsetattr(near, termios.TCSANOW, mode)
                p = TTYPrompter(os.ttyname(near))
                self.addCleanup(p.close)
                self.typed(far, keys, near)
                self.assertEqual(p.password("Key: "), want, keys)
                self.assertEqual(self.written(far), b"Key: \r\n")

    def test_more_than_a_line_holds(self):
        for more, want in ((0, True), (1, False)):
            far, near = self.plain_pty()
            mode = termios.tcgetattr(near)
            mode[3] &= ~termios.ICANON
            termios.tcsetattr(near, termios.TCSANOW, mode)
            with Ask(near, "hidden", "? ") as a:
                a.begin()
                self.until(lambda: self.written(far, .01))
                t = threading.Thread(target=os.write, args=(far, b"x" * (prompt.LINE + more) + b"\n" * want))
                t.start()
                if want:
                    self.assertEqual(a._exchange(b"", a._answer), (1, b"x" * prompt.LINE))
                else:
                    self.assertEqual(a._exchange(b"", a._answer), (2, 7))           # E2BIG
                t.join(10)

    def test_a_question_cannot_rewrite_the_terminal(self):
        for native in self.both():
            with self.prompter() as (far, near, p):
                self.typed(far, b"n\n")
                p.confirm("open \x1b[2Ja\r\u202eb\x9b\x07\ud800\nok \u6f22")
                self.assertTrue(self.written(far).startswith("open ?[2Ja??b???\r\nok \u6f22 [y/N] ".encode()))
            with self.prompter() as (far, near, p):
                self.typed(far, b"\n", near)
                p.password("\x1b]0;x\x07: ")
                self.assertEqual(self.written(far), b"?]0;x?: \r\n")

    def test_what_reads_the_password_reads_it_hidden(self):
        for native in self.both():
            with self.prompter() as (far, near, p):
                def read():
                    self.assertFalse(termios.tcgetattr(near)[3] & (termios.ECHO | termios.ECHONL))
                    self.assertEqual(self.written(far), b"Password: ")
                    os.write(far, b"secret\n")
                    return prompt.read_line(p.fd)
                self.assertEqual(p.hidden("Password: ", read), b"secret")
                self.assertEqual(self.written(far), b"\r\n")
            with self.prompter() as (far, near, p):
                with self.assertRaises(ZeroDivisionError):
                    p.hidden("Password: ", lambda: 1 // 0)
            with self.prompter() as (far, near, p):
                def stop():
                    raise KeyboardInterrupt
                self.assertIsNone(p.hidden("Password: ", stop))

    def test_a_terminal_that_is_gone(self):
        for native in self.both():
            for ask in ("confirm", "password"):
                far, near = self.plain_pty()
                p = TTYPrompter(os.ttyname(near))
                threading.Timer(.3, os.close, (far,)).start()
                try:
                    self.assertFalse(getattr(p, ask)("? "))
                except (OSError, termios.error, NoTTY):
                    pass
                p.close()

    def test_when_it_is_killed_there_is_no_answer(self):
        for ask in ("confirm", "approve", "password"):
            with self.prompter() as (far, near, p):
                made = []
                real = Ask._start

                def start(a, *args, **kw):
                    real(a, *args, **kw)
                    made.append(a._proc)
                    threading.Timer(.2, a._proc.kill).start()
                with mock.patch.object(Ask, "_start", start), self.assertRaises(PromptError):
                    getattr(p, ask)("? ")
                self.assertEqual(made[0].returncode, -signal.SIGKILL)

    def test_no_fallback_where_it_is_required(self):
        with mock.patch.object(prompt.corelaunch, "available", lambda: False), \
                mock.patch.object(prompt.corelaunch, "required", lambda: True), self.prompter() as (far, near, p):
            for ask in (p.confirm, p.approve, p.password, lambda q: p.hidden(q, lambda: b"x")):
                with self.assertRaises(PromptError):
                    ask("? ")
            self.assertEqual(self.written(far), b"")


class TestTheHelper(Asking):
    def run_it(self, request, *args, near=None, more=b""):
        far, terminal = self.plain_pty()
        near = terminal if near is None else near
        before = termios.tcgetattr(terminal)
        if more:
            os.write(far, more)
        r = subprocess.run([str(self.exe), "ask", *(a.replace("FD", str(near)) for a in args)], input=request, pass_fds=(near,),
                           capture_output=True, timeout=20)
        self.assertEqual(termios.tcgetattr(terminal), before)
        return r.returncode, r.stdout, self.written(far, .02)

    @staticmethod
    def question(text, chars=None):
        raw = text.encode("utf-32-le", "surrogatepass")
        return struct.pack("<II", 4 + len(raw), len(raw) // 4 if chars is None else chars) + raw

    def test_command_lines_it_does_not_know(self):
        for args in ((), ("FD",), ("FD", "nothing"), ("FD", "hidde"), ("FD", "hidden", "x"), ("0", "hidden"), ("1", "live"),
                     ("2", "line"), ("x", "line"), ("-3", "line"), ("FD", "")):
            code, out, shown = self.run_it(self.question("?"), *args)
            self.assertNotEqual(code, 0, args)
            self.assertEqual((out, shown), (b"", b""), args)

    def test_requests_that_are_not_one(self):
        for kind in ("hold", "hidden", "line", "live", "yesno", "fresh", "enter"):
            for bad in (b"", b"\1", struct.pack("<I", 1 << 31), self.question("abc")[:-1], self.question("abc", 2),
                        self.question("abc", 4), self.question("abc", 0xFFFFFFFF), struct.pack("<I", 0),
                        struct.pack("<III", 8, 1, 0x110000), self.question("a" * ((9 << 18) + 1))):
                code, out, shown = self.run_it(bad, "FD", kind)
                self.assertEqual((out, shown.strip()), (b"", b""), (kind, bad))
                self.assertIn(code, (0, 126))

    def test_no_answer_when_it_is_called_off(self):
        for kind, more in (("hidden", b"\r\n"), ("line", b""), ("live", b""), ("yesno", b""), ("fresh", b""), ("enter", b"")):
            for q in (b"", b"q"):
                code, out, shown = self.run_it(self.question("?") + q, "FD", kind)
                self.assertEqual((out, shown), (b"", b"?" + more), kind)
        self.assertEqual(self.run_it(self.question("?") + b"q", "FD", "hold"), (0, bytes(4), b"?\r\n"))

    def test_no_terminal(self):
        with open(os.devnull, "r+b") as f:
            for kind in ("hold", "hidden", "line", "live", "yesno", "fresh", "enter"):
                self.assertEqual(self.run_it(self.question("?"), "FD", kind, near=f.fileno())[1], struct.pack("<II", 2, 25), kind)

    def test_what_it_may_still_do(self):
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))
        self.addCleanup(signal.signal, signal.SIGQUIT, signal.signal(signal.SIGQUIT, signal.SIG_DFL))     # not from us
        for kind in ("hold", "hidden", "line", "live", "yesno", "fresh", "enter"):
            far, near = self.plain_pty()
            with Ask(near, kind, "? ") as a:
                a.begin()
                self.until(lambda: self.written(far, .01))
                with open(f"/proc/{a._proc.pid}/status") as f:
                    status = dict(l.split(":", 1) for l in f)
                self.assertEqual((status["Seccomp"].strip(), status["NoNewPrivs"].strip()), ("2", "1"), kind)
                self.assertEqual(os.getpgid(a._proc.pid), os.getpgid(0))
                a._proc.send_signal(signal.SIGINT)                      # the caller is the one that calls it off
                a._proc.send_signal(signal.SIGQUIT)
                time.sleep(.05)
                self.assertIsNone(a._proc.poll())


    def test_other_programs_of_the_same_user_cannot_look_inside(self):
        far, near = self.plain_pty()
        exe = shutil.copy(self.exe, self.tmp)
        p = subprocess.Popen([exe, "ask", str(near), "hidden"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             pass_fds=(near,), user=65534 if os.getuid() == 0 else None)
        with p.stdin, p.stdout:
            p.stdin.write(self.question("? "))
            p.stdin.flush()
            self.until(lambda: self.written(far, .01))
            self.assertEqual(os.stat(f"/proc/{p.pid}/mem").st_uid, 0)            # undumpable: root's, whoever ran it
        p.wait(10)


class TestTheLine(Asking):
    """What the shell reads from a terminal, in a program of its own: ``line`` and ``only_enter`` use descriptor 0."""

    CHILD = textwrap.dedent('''
        import os, signal, sys
        sys.path.insert(0, sys.argv[1])
        signal.signal(signal.SIGINT, signal.default_int_handler)
        from pathlib import Path
        from kos import corelaunch, prompt
        corelaunch.COREBIN = Path(sys.argv[2])
        prompt.available = lambda: sys.argv[3] == "True"
        try:
            print("got", ascii(getattr(prompt, sys.argv[4])("k> ")))
        except (EOFError, KeyboardInterrupt) as e:
            print("got", type(e).__name__)
        ''')

    def child(self, native, what, keys, setup=None, **where):
        far, near = self.plain_pty()
        if setup:
            setup(near)
        before = termios.tcgetattr(near)
        p = subprocess.Popen([sys.executable, "-c", self.CHILD, str(ROOT), str(self.exe.parent), str(native), what],
                             **{"stdin": near, "stdout": near, "stderr": near, **where}, start_new_session=True,
                             preexec_fn=lambda: __import__("fcntl").ioctl(near, termios.TIOCSCTTY, 0))
        shown = b""
        while b"k> " not in shown:
            shown += os.read(far, 4096)
        time.sleep(.05)
        os.write(far, keys)
        self.assertEqual(p.wait(20), 0)
        self.assertEqual(termios.tcgetattr(near), before)
        return (shown + self.written(far)).decode()

    def test_the_same_as_input(self):
        def q_stops(near):
            mode = termios.tcgetattr(near)
            mode[0] &= ~termios.IXON
            mode[6][termios.VINTR] = b"\x11"
            termios.tcsetattr(near, termios.TCSANOW, mode)
        for keys, setup, want in ((b"list all\n", None, "'list all'"), (b"\n", None, "''"), (b"\x04", None, "EOFError"),
                                  (b"lisst\x7f\x7ft\n", None, "'list'"), (b"x\x15y\n", None, "'y'"),
                                  ("\u6f22\n".encode(), None, r"'\u6f22'"), (b"ab\x03", None, "KeyboardInterrupt"),
                                  (b"ab\x11", q_stops, "KeyboardInterrupt")):
            shown = [self.child(native, "line", keys, setup) for native in (True, False)]
            self.assertEqual(*shown, keys)
            self.assertIn("got " + want, shown[0])
        self.assertIn("got 'ab'", self.child(True, "line", b"ab\x04\x04"))      # input() wants a third Ctrl-D

    def test_only_enter_is_a_yes(self):
        for keys, want in ((b"\n", True), (b"y\n", False), (b"\x04", False), (b" \n", False), (b"x\x7f\n", True)):
            for native in (True, False):
                self.assertIn(f"got {want}", self.child(native, "only_enter", keys), (keys, native))

    def test_text_that_is_not_typed(self):
        r = subprocess.run([sys.executable, "-c", self.CHILD, str(ROOT), str(self.exe.parent), "True", "line"],
                           input=b"list\n", capture_output=True, timeout=20)
        self.assertEqual(r.stdout, b"k> got 'list'\n")
        r = subprocess.run([sys.executable, "-c", self.CHILD, str(ROOT), str(self.exe.parent), "True", "only_enter"],
                           input=b"\n", capture_output=True, timeout=20)
        self.assertEqual(r.stdout, b"got False\n")

    LEADER = textwrap.dedent('''
        import os, signal, sys
        sys.path.insert(0, sys.argv[1])
        from pathlib import Path
        from kos import corelaunch, prompt, term
        corelaunch.COREBIN = Path(sys.argv[2])
        def tty(q):
            with term.CoreTerminal(0, 1):
                pass
        for what in (prompt.line, prompt.only_enter, tty, prompt.TTYPrompter().password, prompt.TTYPrompter().confirm):
            pid = os.fork()
            if not pid:
                os.setpgid(0, 0)                        # as a shell starts something with &
                what("? ")
                os._exit(0)
            _, status = os.waitpid(pid, os.WUNTRACED)
            print("stopped" if os.WIFSTOPPED(status) else "went on", flush=True)
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        ''')

    def test_in_the_background_of_a_shell_it_is_stopped(self):
        far, near = self.plain_pty()
        before = termios.tcgetattr(near)
        p = subprocess.Popen([sys.executable, "-c", self.LEADER, str(ROOT), str(self.exe.parent)], stdin=near, stdout=near,
                             stderr=near, start_new_session=True,
                             preexec_fn=lambda: __import__("fcntl").ioctl(near, termios.TIOCSCTTY, 0))
        self.assertEqual(p.wait(60), 0)
        shown = self.written(far)
        self.assertEqual((shown.count(b"stopped"), shown.count(b"went on")), (5, 0), shown)
        self.assertNotIn(b"\x1b", shown)                                 # an app did not take the screen
        self.assertEqual(termios.tcgetattr(near), before)

    def test_when_we_are_killed(self):
        for kind in ("hold", "hidden", "live"):
            far, near = self.plain_pty()
            before = termios.tcgetattr(near)
            pid = os.fork()
            if not pid:
                try:
                    a = Ask(near, kind, "? ")
                    a.begin()
                    time.sleep(60)
                finally:
                    os._exit(1)
            self.until(lambda: not termios.tcgetattr(near)[3] & termios.ECHO)
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            self.until(lambda: termios.tcgetattr(near) == before)


class Listener:
    """In place of quickai.Live: what it is told, and nothing else."""

    def __init__(self):
        self.heard, self.waits, self.guess = [], [], lambda typed, argv: None

    def typed(self, text):
        self.heard.append(text)

    def paused(self, text):
        self.waits.append(text)


class TestReadingAlong(Asking):
    def read(self, kind, parts, known=lambda text: None, cols=100):
        far, near = self.plain_pty()
        __import__("fcntl").ioctl(near, termios.TIOCSWINSZ, struct.pack("<4H", 30, cols, 0, 0))
        before = termios.tcgetattr(near)
        live = Listener()
        reader = kind(live, known, near, **({"out": lambda s: os.write(near, s.encode()) and None} if kind is LiveReader else {}))
        got = []

        def go():
            try:
                got.append(reader("k> "))
            except EOFError:
                got.append(None)
        t = threading.Thread(target=go)
        t.start()
        shown, done = bytearray(), threading.Event()

        def look():
            while not done.is_set():
                shown.extend(self.written(far, .02))
        screen = threading.Thread(target=look)
        screen.start()
        self.until(lambda: b"k> " in shown)
        self.until(lambda: not termios.tcgetattr(near)[3] & termios.ICANON)
        for p in parts:
            if isinstance(p, bytes):
                os.write(far, p)
                time.sleep(.03)
            elif isinstance(p, tuple):
                live.guess(*p)
                time.sleep(.03)
            else:
                time.sleep(p / 1000)
        t.join(10)
        done.set()
        screen.join()
        self.assertFalse(t.is_alive(), parts)
        reader.close()
        self.assertEqual(termios.tcgetattr(near), before)
        return got[0], live.heard, live.waits, bytes(shown) + self.written(far, .02)

    def same(self, parts, **kw):
        a, b = (self.read(kind, parts, **kw) for kind in (CoreReader, LiveReader))
        self.assertEqual(a, b, parts)
        return a

    def test_editing(self):
        for parts, want in (([b"list", b" all\r"], "list all"), ([b"\n"], ""), ([b"\x04"], None), ([b"a\x04b\n"], "ab"),
                            ([b"ab\x7f\x7f\x7f\x08c\n"], "c"), ([b"ab\x15\x15c\n"], "c"), ([b"ab\x03c\n"], "c"), ([b"\x03\x03\n"], ""),
                            ([b"ab", b"\x03", b"c", b"\n"], "c"),
                            ([b"a\x1b[Ab\x1bOPc\x1b[1;5Cd\x1bxe\n"], "abcde"), ([b"a\x1b", b"[", b"3", b"~", b"b\n"], "ab"),
                            ([b"\x01a\tb\x11\x1a\n"], "ab"), (["\u6f22\u5b57e\u0301".encode() + b"\x7f\x7f\x7f\n"], "\u6f22"),
                            (["a\u6f22\u0301b".encode(), b"\x15", b"x\n"], "x"), (["\u200b\u00ad\u202eok\n".encode()], "ok"),
                            ([b"\xe6", b"\xbc", b"\xa2\n"], "\u6f22"), ([b"\x1b\x1b[Aa\n"], "[Aa")):
            self.assertEqual(self.same(parts)[0], want, parts)

    def test_bytes_that_are_not_utf8(self):
        rng = random.Random(7)
        near_misses = [b"\xc0\x80", b"\xc1\xbf", b"\xe0\x80\x80", b"\xe0\x9f\xbf", b"\xe0\xa0\x80", b"\xed\x9f\xbf", b"\xed\xa0\x80",
                       b"\xf0\x8f\xbf\xbf", b"\xf0\x90\x80\x80", b"\xf4\x8f\xbf\xbd", b"\xf4\x90\x80\x80", b"\xf5\x80", b"\xff",
                       b"\xe6\xbcx", b"\xf0\x9f\x98", b"\xf0\x9f\x98\xe6\xbc\xa2", b"\xc3\xc3\xa9", b"\xf1\x80\x80\x80", b"\x80\xbf"]
        lines = [b"".join(m + b"." for m in near_misses)]
        lines += [bytes(rng.choice(b"\x80\x8f\x90\x9f\xa0\xbf\xc2\xc3\xe0\xe1\xed\xef\xf0\xf1\xf4\xf5ab") for _ in range(200))
                  for _ in range(8)]
        for line in lines:
            self.same([line + b"\n"])

    def test_every_width(self):
        chars = [c for c in map(chr, range(0xA0, 0x30000)) if c.isprintable()]
        random.Random(1).shuffle(chars)
        for i in range(0, 4000, 400):
            text = "".join(chars[i:i + 400])
            got = self.same([text.encode()[:1000], text.encode()[1000:], b"\x7f" * 200, b"\x15", b"\n"])
            self.assertEqual(got[0], "")

    def test_a_very_long_line(self):
        with mock.patch.object(quickai, "PAUSE_MS", 5000):
            got = self.same([b"x" * 1000] * 5 + [b"\x7fy\n"])
        self.assertEqual(got[0], "x" * 4095 + "y")

    def test_the_guess_behind_the_line(self):
        hint = b"\x1b7\x1b[2m   kos audit\x1b[0m\x1b8"
        self.assertIn(hint, self.same([b"who", ("who", ["audit"]), b"\n"])[3])
        self.assertIn(hint, self.same([b"who", 400, b"\n"], known=lambda text: ["audit"])[3])
        self.assertEqual(self.same([b"who", 400, b"\n"])[2], ["who"])
        for typed, argv in (("wh", ["audit"]), ("who", None), ("who", [])):
            self.assertNotIn(b"kos", self.same([b"who", (typed, argv), b"\n"])[3])
        self.assertIn(b"kos view a?b", self.same([b"who", ("who", ["view", "a\u202eb"]), b"\n"])[3])
        width = len("k> " + "who" + "   kos audit")
        for text, more in (("who", 0), ("w\u6f22o", 1), ("who\u0301", 0)):
            for cols, room in ((width + more, False), (width + more + 1, True)):
                shown = self.same([text.encode(), (quickai.clean(text), ["audit"]), b"\n"], cols=cols)[3]
                self.assertEqual(hint in shown, room, (text, cols))

    def test_a_guess_about_a_line_that_changed_is_not_shown(self):
        far, near = self.plain_pty()
        with Ask(near, "live", "k> ") as a:
            a.begin()
            os.write(far, b"a")
            self.assertEqual(a.event(), (3, "a"))
            os.write(far, b"b")
            self.assertEqual(a.event(), (3, "ab"))
            self.written(far)
            a.hint(1, 80, "old")
            a.hint(3, 80, "early")
            self.assertEqual(self.written(far), b"")
            a.hint(2, 80, "now")
            self.assertEqual(self.written(far), b"\x1b7\x1b[2mnow\x1b[0m\x1b8")

    def test_hints_that_are_not_one(self):
        for bad in (struct.pack("<I", 1 << 20), struct.pack("<IIII", 12, 0, 80, 1), struct.pack("<IIIII", 16, 0, 80, 0, 65),
                    struct.pack("<I", 0), struct.pack("<IIIII", 16, 0, 80, 1, 0x110000)):
            far, near = self.plain_pty()
            before = termios.tcgetattr(near)
            with Ask(near, "live", "k> ") as a:
                a.begin()
                a._exchange(bad, lambda: None)
                with self.assertRaises(PromptError):
                    a.event()
            self.assertEqual(termios.tcgetattr(near), before)

    def test_what_was_typed_before_the_question_counts(self):
        for kind in (CoreReader, LiveReader):
            far, near = self.plain_pty()
            os.write(far, b"list\n")
            time.sleep(.05)
            reader = kind(Listener(), fd=near, **({"out": lambda s: None} if kind is LiveReader else {}))
            self.assertEqual(reader("k> "), "list")
            reader.close()


if __name__ == "__main__":
    unittest.main()
