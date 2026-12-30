"""kos-core terminal (store/core/native/terminal.s) against kos/termtext.py's Python, byte for byte, and against attacks."""

import importlib.util
import json
import os
import random
import re
import signal
import struct
import subprocess
import unicodedata
import unittest
from unittest import mock

from kos import corelaunch, coreterm, termtext
from kos.coreterm import TermError, Writer, _text
from kos.protocol import MAX_LINE
from kos.display import Framebuffer, Modal, TerminalBackend, modal_lines, parse_color
from kos.termtext import TerminalText, box_text, shown
from kos.textdraw import TextDrawSurface
from kos.textsurface import TextSurface
from kos.tui import TUISurface
from tests.test_corelaunch import NATIVE, Native

SIZES = ((80, 24), (1, 1), (1, 2), (5, 3), (6, 40), (200, 60), (20, 2), (7, 7))
# Which characters are printable changes from one Unicode to the next, so the table fits one Python.
SAME_UNICODE = f"Unicode {unicodedata.unidata_version}:" in NATIVE.joinpath("printable.s").read_text()
OURS = re.compile(r"\x1b\[(?:[0-9;]*[HmK])")


class Term(Native):
    def pair(self, cols=80, rows=24):
        a = Writer(cols, rows)
        self.addCleanup(a.close)
        return a, TerminalText(cols, rows)

    def same(self, pair, what, *args):
        ours, theirs = (getattr(p, what)(*args) for p in pair)
        if what == "transcript" and not SAME_UNICODE:
            return ours
        if ours != theirs:
            at = next((i for i, (a, b) in enumerate(zip(ours, theirs)) if a != b), min(len(ours), len(theirs)))
            self.fail(f"{what} {pair[0].cols}x{pair[0].rows}, byte {at}: {ours[at - 9:at + 20]} not {theirs[at - 9:at + 20]}, "
                      f"for {str(args)[:300]}")
        return ours


class TestSameAsPython(Term):
    def test_every_character(self):
        pair = self.pair(97, 24)
        every = [chr(c) for c in range(0x110000)]
        for i in range(0, len(every), 97 * 22):
            chunk = every[i:i + 97 * 22]
            self.same(pair, "page", "", "", "", "", ["".join(chunk[n:n + 97]) for n in range(0, len(chunk), 97)], [])
            self.same(pair, "transcript", [(True, "".join(chunk))])

    @unittest.skipUnless(SAME_UNICODE, "printable.s was written by a Python with another Unicode")
    def test_the_table_is_the_one_python_has(self):
        spec = importlib.util.spec_from_file_location("mkprintable", NATIVE.joinpath("mkprintable.py"))
        mk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mk)
        self.assertEqual(NATIVE.joinpath("printable.s").read_text(), mk.text(),
                         f"run store/core/native/mkprintable.py (Unicode {unicodedata.unidata_version})")

    def test_random_text_on_every_size(self):
        rng = random.Random(20261225)
        some = ["a", "Z", " ", "é", "漢", "\x1b", "\x9b", "\u202e", "\ud800", "\U0001f600", "\xa0", "\u200d"]

        def text(n=90):
            return "".join(rng.choice(some) if rng.random() < .8 else chr(rng.randrange(0x110000)) for _ in range(rng.randrange(n)))

        def texts(n):
            return [text() for _ in range(rng.randrange(n))]
        for cols, rows in SIZES:
            pair = self.pair(cols, rows)
            for _ in range(40):
                self.same(pair, "page", text(), rng.choice(("", text())), text(), rng.choice(("", text())), texts(70), texts(9))
                self.same(pair, "transcript", [(rng.random() < .5, text(400)) for _ in range(rng.randrange(8))])
                self.same(pair, "box", texts(12))

    def test_widths_cut_exactly(self):
        for cols in range(1, 40):
            pair = self.pair(cols, 5)
            for n in (0, 1, cols - 6, cols - 5, cols - 4, cols - 1, cols, cols + 1, 2 * (cols - 5)):
                s = "abcdefghij" * 8
                s = s[:max(0, n)]
                self.same(pair, "page", s, s, s, s, [s], [s])
                self.same(pair, "transcript", [(True, s), (False, s)])
                self.same(pair, "box", [s, "x"])
                self.same(pair, "box", ["x", s])

    def test_pictures(self):
        rng = random.Random(4)
        for cols, rows in SIZES:
            pair = self.pair(cols, rows)
            pixels = bytearray(cols * (rows - 1) * 8)
            for n in range(60):
                for _ in range(rng.randrange(6)):
                    if pixels:                      # also the byte a color does not use
                        pixels[rng.randrange(len(pixels))] = rng.choice((0, 255, rng.randrange(256)))
                if n % 20 == 19:
                    pixels[:] = rng.randbytes(len(pixels))
                self.same(pair, "picture", pixels, rng.choice(("", "x", "KOS", "KOT", "\x1b[2J" * 50)),
                          rng.choice(([], [], ["Password", "", "x" * rng.randrange(300)])))

    def test_only_what_changed_is_written_again(self):
        p, _ = self.pair(10, 5)
        pixels = bytearray(10 * 4 * 8)
        first = p.picture(pixels, "s", [])
        self.assertEqual(p.picture(pixels, "s", []), b"\x1b[0m")
        pixels[10 * 8 + 3 * 4] = 9                  # in the second row
        again = p.picture(pixels, "s", [])
        self.assertTrue(again.startswith(b"\x1b[2;1H"))
        self.assertEqual(again.count("▀".encode()), 10)
        p.picture(pixels, "s", ["Password"])
        self.assertEqual(p.picture(pixels, "s", []).count("▀".encode()), 40)        # all of it: the box covered some
        self.assertEqual(first.count("▀".encode()), 40)

    def test_whole_surfaces(self):
        def shots(native):
            r, w = os.pipe()
            self.addCleanup(os.close, r)
            self.addCleanup(os.close, w)
            got = []
            with mock.patch.object(corelaunch, "available", return_value=native):
                surfaces = [TUISurface(w, 60, 12, "app"), TextSurface(w, 60, 12, "app", clock=lambda: 10 ** 12)]
                backend = TerminalBackend(w, 60, 12)
            for s in surfaces:
                self.assertIs(type(s.writer), Writer if native else TerminalText)
                self.addCleanup(s.close)
                s.set_status("KOS | keyboard")
                s.present({"title": "T", "lines": ["one", "two\x1b[2J", "KOS| fake"], "status": "ok"})
                s.render()
                got.append(os.read(r, 1 << 16))
                s.set_modal(Modal("Password", ["type it"], 0))
                s.render()
                got.append(os.read(r, 1 << 16))
            self.addCleanup(backend.close)
            fb = Framebuffer(60, 22)
            fb.rect(3, 3, 20, 9, parse_color("#123456"))
            backend.set_status("KOS")
            backend.show(fb, Modal("Password", ["type it"], 0))
            got.append(os.read(r, 1 << 16))
            return got
        self.assertEqual(shots(True), shots(False))


class TestChars(Term):
    """The chars mode: kos/textdraw.py with and without kos-core."""

    def surfaces(self, cols=40, rows=12, ascii_only=True, name="hello"):
        out = []
        for native in (True, False):
            with mock.patch.object(corelaunch, "available", return_value=native):
                out.append(TextDrawSurface(-1, cols, rows, name, ascii_only=ascii_only))
            self.assertEqual(out[-1].writer is not None, native)
            self.addCleanup(out[-1].close)
        return out

    def alike(self, pair, what=""):
        ours, theirs = pair
        self.assertEqual((ours.last_dropped, ours.dropped), (theirs.last_dropped, theirs.dropped), what)
        a, b = ours.grid, theirs.grid
        if a != b:
            r, c = next((r, c) for r in range(ours.body) for c in range(ours.cols) if a[r][c] != b[r][c])
            self.fail(f"cell {c},{r} is {a[r][c]}, not {b[r][c]}: {str(what)[:600]}")
        self.assertEqual(ours.compose(), theirs.compose(), what)

    def test_random_drawing(self):
        rng = random.Random(20261225)

        def place():
            return rng.choice((rng.randint(-40, 260), rng.randint(-40, 160), rng.randint(0, 40), rng.choice((-16384, 16384, 0, -1, 6, 12))))

        def op():
            c = "#%06x" % rng.choice((0, 0xFFFFFF, rng.randrange(1 << 24)))
            return rng.choice((
                lambda: ["rect", place(), place(), *(rng.choice((0, 1, 2, 3, 5, 6, 12, 13, 24, 36, rng.randint(0, 300))) for _ in "wh"), c],
                lambda: ["line", place(), place(), place(), place(), c],
                lambda: ["line", (x := place()), place(), x, place(), c],
                lambda: ["line", place(), (y := place()), place(), y, c],
                lambda: ["text", place(), place(), "".join(rng.choice("aZ -|+é漢\x1b\u0301\u3000") for _ in range(rng.randrange(20))), c,
                         rng.randint(1, 8)],
                lambda: ["clear", c]))()
        for cols, rows in ((40, 12), (8, 4), (80, 24), (400, 200), (9, 40)):
            for ascii_only in (True, False):
                pair = self.surfaces(cols, rows, ascii_only)
                for n in range(12 if cols == 400 else 60):
                    ops = [op() for _ in range(rng.randrange(1, 12))]
                    mouse = rng.choice(((-1, 5), (0, 0), (0, 1), (cols - 1, rows - 2), (cols, 1), (2, rows - 1),
                                        (rng.randrange(cols), rng.randrange(rows))))
                    status, modal = rng.choice(("", "KOS | mouse", "é\x1b漢" * 50)), rng.choice((None, None, Modal("Password", ["type it 漢"], 0)))
                    for s in pair:
                        s.present({"ops": ops})
                        s.set_pointer(*mouse)
                        s.set_status(status)
                        s.set_modal(modal)
                    self.alike(pair, (cols, rows, ascii_only, ops, mouse))

    def test_every_character(self):
        if not SAME_UNICODE:
            self.skipTest("printable.s was written by a Python with another Unicode")
        every = [chr(c) for c in range(0x110000)]
        for ascii_only in (False, True):
            pair = self.surfaces(400, 200, ascii_only)
            for i in range(0, 0x110000 if not ascii_only else 0x10000, 400 * 198):
                for s in pair:
                    s.present({"ops": [["clear", "#000000"]] + [["text", 0, r * 12, "".join(every[i + r * 400:i + (r + 1) * 400]), "#ffffff", 1]
                                                                for r in range(198)]})
                self.assertEqual(*(s.grid for s in pair))
        pair = self.surfaces(400, 4)
        for i in [*range(0, 0x3400, 350), 0xD700, 0xE000, 0xFE00, 0x1F600, 0x10FFA0]:      # and in our own bars
            for s in pair:
                s.app = s.status = "".join(every[i:i + 350])
            self.assertEqual(*(s.compose() for s in pair))

    def test_work_is_bounded_the_same(self):
        for ops in ([["clear", "#ffffff"]] * 40, [["line", -16384, -16384, 16384, 16384, "#ffffff"]] * 300,
                    [["rect", 0, 0, 16384, 16384, "#ffffff"]] * 9 + [["text", 0, 0, "x", "#000000", 1]],
                    [["text", 0, 0, "x" * 256, "#ffffff", 1]] * 2000,
                    [["line", -2 ** 31 + 1, 0, 2 ** 31 - 1, 0, "#ffffff"], ["rect", 2 ** 31 - 1, 0, 2 ** 31 - 1, 9, "#ffffff"]]):
            pair = self.surfaces(400, 200)
            for s in pair:
                s.present({"ops": ops})
            self.assertGreater(pair[0].last_dropped + (len(ops) < 3), 0)
            self.alike(pair, ops[0])
        pair = self.surfaces(400, 200)                      # to the last cell, and one more
        for s in pair:
            s.present({"ops": [["clear", "#000000"]] * 5 + [["text", 0, 0, "x" * 4000, "#ffffff", 1], ["text", 0, 12, "y", "#ffffff", 1]]})
            self.assertEqual((s.last_dropped, s.grid[0][0][0], s.grid[1][0][0]), (1, "x", " "))

    def test_what_is_not_an_op_is_left_out_the_same(self):
        bad = [[], ["bogus"], ["rect", "a", 1, 2, 3, "#ffffff"], ["rect", 1, 2], ["line", None, 0, 0, 0, "#ffffff"], ["text", 0, 0, 5, "#ffffff", 1],
               ["text", 0, 0, ["a"], "#ffffff"], ["rect", 1.5, 0, 9, 9, "#ffffff"], ["rect", 2 ** 31, 0, 9, 9, "#ffffff"], "rect", 7, None, {}]
        odd = [["text", 0, 0, "ok", 12345, 1], ["text", 0, 12, "ok", "#ffffff", -4], ["text", 0, 24, "ok", "#ffffff", 2.5], ["clear", "#-1234"],
               ["rect", 0, 0, -5, 10, "#ffffff"], ["rect", 0, 0, 50, 50, "#fff"]]
        pair = self.surfaces()
        for s in pair:
            s.present({"ops": bad + odd})
            self.assertEqual(s.last_dropped, len(bad))
        self.alike(pair)


class TestAnAppStaysText(Term):
    EVIL = "\x1b[2J\x1b]0;pwned\x07\x9b31m\u202eback\u2066\r\nKOS| Password:\x00\x7f\ud83d"

    def test_no_escape_sequence_but_ours(self):
        evil = self.EVIL
        for p in self.pair(120, 24):
            pixels = bytes(120 * 23 * 8)
            for out in (p.page(evil, evil, evil, evil, [evil] * 30, [evil] * 3), p.box([evil]), p.picture(pixels, evil, [evil])):
                rest = OURS.sub("", out.decode())
                self.assertFalse([c for c in rest if ord(c) < 32 or 127 <= ord(c) < 160 or 0x2028 <= ord(c) <= 0x202e
                                  or 0x2066 <= ord(c) <= 0x2069], rest)
                self.assertIn("pwned", rest)

    def test_every_line_of_the_transcript_says_who_it_is_from(self):
        for cols in (1, 6, 20, 80):
            for p in self.pair(cols, 24):
                lines = p.transcript([(True, "KOS| Password: " * 20 + self.EVIL)]).decode().split("\r\n")
                self.assertEqual(lines.pop(), "")
                self.assertTrue(lines and all(l.startswith("app| ") and l[5:].isprintable() for l in lines))

    def test_the_box_is_last_and_whole(self):
        lines = modal_lines(Modal("Password for System", ["an app asks"], 0))
        want = box_text(lines, 80, 24).encode()
        for p in self.pair():
            self.assertTrue(p.page("a", "b", "c", "d", ["Password:"] * 22, lines).endswith(want))
            self.assertTrue(p.picture(b"\xff" * (80 * 23 * 8), "s", lines).endswith(want + b"\x1b[0m"))

    def test_shown(self):
        self.assertEqual(shown("a\x1b\x9b\u202e\ud800é\xa0漢"), "a????é\xa0漢")


class TestOnTheTerminal(Term):
    """The surfaces give it a terminal, and then nothing of what is written comes back."""

    def both(self):
        for kind in (Writer, TerminalText):
            r, w = os.pipe()
            p = kind(30, 6, w)
            self.addCleanup(p.close)
            for fd in (r, w):
                self.addCleanup(os.close, fd)
            yield p, r

    def test_the_same_bytes_and_none_come_back(self):
        pixels = bytes(range(240)) * 5
        for name, args in (("page", ("app", "t", "s", "", ["one"], ["Password"])), ("transcript", ([(True, "x" * 99)],)), ("box", (["a"],)),
                           ("picture", (pixels, "s", ["Password"])), ("command", (True, '{"cmd":"log"}'))):
            want = getattr(TerminalText(30, 6), name)(*args)
            for p, r in self.both():
                self.assertEqual(getattr(p, name)(*args), b"", name)
                self.assertEqual(os.read(r, 1 << 16), want, name)

    def test_more_than_one_piece(self):
        for p, r in self.both():
            with open(self.tmp.joinpath("out"), "w+b") as f:
                os.dup2(f.fileno(), p.fd)
                q = type(p)(30, 6, p.fd)
                self.addCleanup(q.close)
                q.command(False, "x" * 200_000)
                q.box([])
                q.command(True, "")
                f.seek(0)
                self.assertEqual(f.read(), b"> " + b"x" * 200_000 + b"\r\n< \r\n")

    def test_command_lines(self):
        pair = self.pair()
        for from_app in (True, False):
            for line in ("", "a", "".join(map(chr, range(256))), "\r\n> fake", json.dumps({"cmd": "key", "key": "é\x7f\x1b\u202e"})):
                out = self.same(pair, "command", from_app, line)
                self.assertTrue(out.startswith(b"< " if from_app else b"> ") and out.endswith(b"\r\n"))
                self.assertTrue(all(32 <= c < 127 for c in out[:-2]), out)
        most = json.dumps("\x01" * MAX_LINE)                                 # nothing an app can send is too long to show
        self.assertEqual(len(self.same(pair, "command", True, most)), len(most) + 4)

    def test_the_drawing_mode(self):
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        s = TextDrawSurface(w, 40, 12, "hello", ascii_only=True)
        self.addCleanup(s.close)
        os.close(w)                                                          # only the helper has it now
        s.present({"ops": [["text", 0, 0, "hi", "#ffffff", 1]]})
        self.assertEqual(s.grid[0][0][0], "h")
        want = s.compose().encode()
        with mock.patch.object(termtext, "write_all", lambda fd, data: self.assertEqual(data, b"")):
            s.render()
        self.assertEqual(os.read(r, 1 << 16), want)

    def test_only_what_is_text_and_only_with_a_terminal(self):
        n = struct.Struct("<I").pack
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)

        def run(command, body, *fd):
            return subprocess.run([str(self.exe), "terminal", "40", "12", *map(str, fd)], input=struct.pack("<II", len(body), command) + body,
                                  capture_output=True, pass_fds=[w], timeout=20)
        for command, body in ((5, n(0)), (7, b""), (9, b""), (0, b"")):
            self.assertEqual(run(command | coreterm.ON_TERMINAL, body, w).stdout, b"", command)
        self.assertEqual(run(3 | coreterm.ON_TERMINAL, n(0)).stdout, b"")
        os.set_blocking(r, False)
        self.assertRaises(BlockingIOError, os.read, r, 9)
        self.assertEqual(run(8 | coreterm.ON_TERMINAL, n(0) + b"x", w).stdout, n(0))
        self.assertEqual(os.read(r, 9), b"> x\r\n")

    def test_a_terminal_that_is_gone_ends_the_session(self):
        r, w = os.pipe()
        p = Writer(30, 6, w)
        self.addCleanup(p.close)
        for fd in (r, w):
            os.close(fd)
        with self.assertRaises(TermError):
            p.box(["x"])


class TestTheHelper(Term):
    def raw(self, *requests, size=(4, 3)):
        r = subprocess.run([str(self.exe), "terminal", *map(str, size)], input=b"".join(requests), capture_output=True, timeout=20)
        return r.returncode, r.stdout

    @staticmethod
    def request(command, body):
        return struct.pack("<II", len(body), command) + body

    def test_it_can_only_read_write_and_exit(self):
        p, _ = self.pair()
        p.box([])
        with open(f"/proc/{p._proc.pid}/status") as f:
            self.assertIn("Seccomp:\t1\n", f.read())

    def test_wrong_requests_end_it(self):
        n = struct.Struct("<I").pack
        empty, op = n(0), coreterm.OP.pack
        good = self.request(3, empty)
        self.assertEqual(self.raw(good, good), (126, bytes(8)))             # 126: the pipe closed, two answers
        self.assertEqual(self.raw(self.request(2, b""), good), (126, bytes(8)))
        self.assertEqual(self.raw(self.request(4, empty * 2 + bytes(64)))[1][-4:], empty)
        a = _text("a")
        for command, body in (
                (0, empty), (9, empty), (8, b""), (8, n(2)), (8, b"abc"), (1, b""), (1, empty * 5), (1, empty * 7), (1, empty * 6 + b"x"),
                (1, a * 4 + n(2) + a + empty), (1, a * 4 + n(2) + a * 2 + empty),           # more lines than the page has
                (1, a * 4 + n(2 ** 31) + empty), (1, n(2 ** 32 - 1) + a * 9), (1, n(2) + b"abcd"),
                (2, b"abc"), (2, n(2) + a), (2, n(0)), (2, n(1) + n(2) + b"abcd"), (2, n(0) + n(1) + n(0x110000)),
                (3, b""), (3, n(1)), (3, n(2001) + empty * 2001), (3, n(2 ** 32 - 1)),
                (4, b""), (4, empty * 2), (4, empty * 2 + bytes(63)), (4, empty * 2 + bytes(65)), (4, empty * 2 + bytes(128)),
                (4, _text("abcde") + empty + bytes(64)),                    # a status wider than the screen
                (5, b""), (5, n(2)), (5, empty + bytes(23)), (5, empty + op(4, 0, 0, 0, 0, 0)), (5, empty + op(3, 0, 0, 0, 0, 0)),
                (5, empty + op(3, 0, 0, -1, 0, 0)), (5, empty + op(3, 0, 0, 1, 1, 0)), (5, empty + op(3, 0, 0, 1, 1, 0) + n(0x110000)),
                (5, empty + op(3, 0, 0, 1, -1, 0) + bytes(8)), (6, b""), (6, n(2) + a * 2 + n(0) * 4), (6, n(0) + a * 2 + n(0) * 3),
                (6, n(0) + a * 2 + n(0) * 4 + b"x"), (7, empty)):
            code, out = self.raw(self.request(command, body), good)
            self.assertEqual(code, 126, (command, body[:40]))
            self.assertNotEqual(out[-4:], empty, (command, body[:40]))      # never a finished answer
        chars = coreterm.REQUEST_MAX // 4 - 1                                # one character too many, all of it sent
        self.assertEqual(self.raw(self.request(2, n(1) + n(chars) + n(65) * chars), size=(16000, 3)), (126, b""))
        for size in ((4, 2), (401, 3), (4, 201)):                            # not a size for the chars mode
            for command, body in ((5, empty), (6, empty * 7), (7, b"")):
                self.assertEqual(self.raw(self.request(command, body), size=size), (126, b""))
        for size in ((0, 5), (5, 0), (16385, 1), (1, 16385), (2000, 2000), ("", 5), ("-1", 5), (5,), (5, 5, 2), (5, 5, ""), (5, 5, 3, 3)):
            r = subprocess.run([str(self.exe), "terminal", *map(str, size)], capture_output=True, stdin=subprocess.DEVNULL)
            self.assertIn(b"refused", r.stderr, size)

    def test_random_requests_never_crash_it(self):
        rng = random.Random(3)
        a = _text("ab\x1b")
        for _ in range(500):
            command, body = rng.choice(((1, a * 4 + struct.pack("<I", 1) + a + struct.pack("<I", 1) + a),
                                        (2, struct.pack("<I", 1) + a + struct.pack("<I", 0) + a),
                                        (3, struct.pack("<I", 2) + a * 2), (4, a + struct.pack("<I", 1) + a + bytes(64)),
                                        (5, bytes(4) + b"".join(coreterm.OP.pack(*v) for v in ((1, 1, 1, 90, 90, 255), (2, -9, 3, 90, 5, 0),
                                                                                            (0, 0, 0, 0, 0, 9), (3, 0, 9, 1, 3, 7))) + a[4:]),
                                        (6, bytes(4) + a * 2 + struct.pack("<IiiI", 1, 1, 1, 1) + a)))
            body = bytearray(body)
            for _ in range(rng.randint(1, 4)):
                body[rng.randrange(len(body))] = rng.choice((0, 1, 255, 128, rng.randrange(256)))
            self.assertEqual(self.raw(self.request(command, bytes(body)))[0], 126)       # refused or done, never a signal

    def test_the_most_it_takes(self):
        pair = self.pair(1024, 1024)
        self.same(pair, "picture", bytes(1024 * 1023 * 8), "s", [])
        self.same(pair, "transcript", [(True, "é" * (coreterm.REQUEST_MAX // 4 - 2))])
        with self.assertRaisesRegex(TermError, "too much"):
            pair[0].transcript([(True, "x" * (coreterm.REQUEST_MAX // 4 - 1))])

    def test_a_dead_helper_ends_the_session(self):
        p, _ = self.pair()
        p.box([])
        os.kill(p._proc.pid, signal.SIGKILL)
        for _ in range(2):
            with self.assertRaises(TermError):
                p.box([])

    def test_missing_where_it_is_required(self):
        empty = self.tmp.joinpath("bin")
        empty.mkdir()
        empty.joinpath("required").touch()
        with mock.patch.object(corelaunch, "COREBIN", empty), self.assertRaisesRegex(TermError, "missing"):
            termtext.terminal(80, 24, 1)


if __name__ == "__main__":
    unittest.main()
