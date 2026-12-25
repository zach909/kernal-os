"""kos-core terminal (store/core/native/terminal.s) against kos/termtext.py's Python, byte for byte, and against attacks."""

import importlib.util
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
from kos.display import Framebuffer, Modal, TerminalBackend, modal_lines, parse_color
from kos.termtext import TerminalText, box_text, shown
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
        empty = n(0)
        good = self.request(3, empty)
        self.assertEqual(self.raw(good, good), (126, bytes(8)))             # 126: the pipe closed, two answers
        self.assertEqual(self.raw(self.request(2, b""), good), (126, bytes(8)))
        self.assertEqual(self.raw(self.request(4, empty * 2 + bytes(64)))[1][-4:], empty)
        a = _text("a")
        for command, body in (
                (0, empty), (5, empty), (1, b""), (1, empty * 5), (1, empty * 7), (1, empty * 6 + b"x"),
                (1, a * 4 + n(2) + a + empty), (1, a * 4 + n(2) + a * 2 + empty),           # more lines than the page has
                (1, a * 4 + n(2 ** 31) + empty), (1, n(2 ** 32 - 1) + a * 9), (1, n(2) + b"abcd"),
                (2, b"abc"), (2, n(2) + a), (2, n(0)), (2, n(1) + n(2) + b"abcd"), (2, n(0) + n(1) + n(0x110000)),
                (3, b""), (3, n(1)), (3, n(2001) + empty * 2001), (3, n(2 ** 32 - 1)),
                (4, b""), (4, empty * 2), (4, empty * 2 + bytes(63)), (4, empty * 2 + bytes(65)), (4, empty * 2 + bytes(128)),
                (4, _text("abcde") + empty + bytes(64))):                   # a status wider than the screen
            code, out = self.raw(self.request(command, body), good)
            self.assertEqual(code, 126, (command, body[:40]))
            self.assertNotEqual(out[-4:], empty, (command, body[:40]))      # never a finished answer
        chars = coreterm.REQUEST_MAX // 4 - 1                                # one character too many, all of it sent
        self.assertEqual(self.raw(self.request(2, n(1) + n(chars) + n(65) * chars), size=(16000, 3)), (126, b""))
        for size in ((0, 5), (5, 0), (16385, 1), (1, 16385), (2000, 2000), ("", 5), ("-1", 5), (5,), (5, 5, 5)):
            r = subprocess.run([str(self.exe), "terminal", *map(str, size)], capture_output=True, stdin=subprocess.DEVNULL)
            self.assertIn(b"refused", r.stderr, size)

    def test_random_requests_never_crash_it(self):
        rng = random.Random(3)
        a = _text("ab\x1b")
        for _ in range(500):
            command, body = rng.choice(((1, a * 4 + struct.pack("<I", 1) + a + struct.pack("<I", 1) + a),
                                        (2, struct.pack("<I", 1) + a + struct.pack("<I", 0) + a),
                                        (3, struct.pack("<I", 2) + a * 2), (4, a + struct.pack("<I", 1) + a + bytes(64))))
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
            termtext.terminal(80, 24)


if __name__ == "__main__":
    unittest.main()
