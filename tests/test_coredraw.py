"""kos-core draw (store/core/native/draw.s) against kos/display.py's Python, pixel for pixel, and against attacks."""

import fcntl
import os
import random
import signal
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

from kos import corelaunch, coredraw, display, font, pointer
from kos.coredraw import DrawError, Painter, pack_op
from kos.display import GraphicalSurface, HeadlessBackend, Modal, Scene, modal_lines
from tests.test_corelaunch import Native

RED = 0xFF0000


class Draw(Native):
    def pair(self, w, h):
        a, b = Painter(w, h), Scene(w, h)
        self.addCleanup(a.close)
        return a, b

    def same(self, pair, what, scale=1, status="", pointer=None, box=None):
        ours, theirs = (bytes(p.output(scale, status, pointer, box)) for p in pair)
        if ours != theirs:
            at = next(i for i in range(len(ours)) if ours[i] != theirs[i]) // 4
            self.fail(f"pixel {at % pair[0].width},{at // pair[0].width} differs: {str(what)[:400]}")

    def both(self, pair, ops, smallest=0):
        ours, theirs = (p.draw(ops, smallest) for p in pair)
        self.assertEqual(ours, theirs, ops)
        return ours


class TestSameAsPython(Draw):
    def test_every_character(self):
        pair = self.pair(97 * font.ADVANCE, 9)
        chars = [chr(c) for c in range(0x110000)]
        different = [c for c in chars if font.glyph(c) is not font._UNKNOWN]
        for i in range(0, len(different), 97):
            self.both(pair, [["clear", "#000000"], ["text", 0, 0, "".join(different[i:i + 97]), "#ffffff", 1]])
            self.same(pair, different[i:i + 97])
        # Every other character is the same box. Ask for all of them, on top of each other, in the box's color:
        # one that drew anything else would leave its mark.
        small = self.pair(font.ADVANCE, font.GLYPH_H)
        rest = sorted(set(chars) - set(different))
        for i in range(0, len(rest), 5000):
            small[0].draw([["text", 0, 0, c, "#ffffff", 1] for c in rest[i:i + 5000]])
        small[1].draw([["text", 0, 0, "\u4e00", "#ffffff", 1]])
        self.same(small, "unknown characters")

    def test_random_drawing(self):
        rng = random.Random(20261225)

        def n():
            return rng.choice((rng.randint(-30, 130), rng.randint(-30, 130), rng.randint(0, 60), rng.choice((-16384, 16384, -1, 0, 1))))

        def size():
            return rng.choice((0, 1, 2, 15, 16, 17, rng.randint(0, 130), 16384))

        def op():
            c = "#%06x" % rng.randrange(1 << 24)
            return rng.choice((lambda: ["rect", n(), n(), size(), size(), c], lambda: ["line", n(), n(), n(), n(), c],
                               lambda: ["text", n(), n(), "".join(rng.choice("aZ09~ .é\u0131\U0001f600\ud800") for _ in range(rng.randrange(12))),
                                        c, rng.randint(1, 8)],
                               lambda: ["clear", c] if rng.random() < .1 else ["rect", n(), n(), 3, 3, c]))()
        dropped = 0
        for w, h in ((100, 70), (1, 1), (1, 90), (90, 1), (3, 5), (128, 64)):
            pair = self.pair(w, h)
            for _ in range(70):
                ops = [op() for _ in range(rng.randrange(1, 9))]
                dropped += self.both(pair, ops, rng.choice((0, 0, 1, 2, w * h // 16, w * h)))
                self.same(pair, ops)
        self.assertGreater(dropped, 100)

    def test_status_pointer_and_password_box(self):
        rng = random.Random(7)
        for w, h in ((320, 200), (160, 100), (1, 1), (5, 5), (20, 200), (300, 12)):
            pair = self.pair(w, h)
            self.both(pair, [["clear", "#204060"], ["text", 3, 3, "app", "#ff8800", 2]])
            for scale in (1, 2, 3, 25):
                for status in ("", "devs | quits", "x" * 5000):
                    for pointer in (None, (0, 0, 20, 8), (w - 1, h - 1, 3, 0), (rng.randrange(w), rng.randrange(h), 12, 5)):
                        self.same(pair, (w, h, scale, status[:9], pointer), scale, status, pointer)
                    for modal in (Modal("T"), Modal("Password for System", ["an app asks", "é" * 70], 0), Modal("T", ["a"] * 60, 3)):
                        self.same(pair, (w, h, scale, status[:9], modal), scale, status, None, modal_lines(modal))
            for lines in (["a" * 30, "b", "c"], ["a", "b" * 20, "c"], ["a"], [""]):      # the longest line sets the width
                self.same(pair, lines, 1, "", None, lines)
            self.same(pair, "the box is gone again")

    def test_the_pointer_and_the_bend(self):
        rng = random.Random(1)

        def busy(w, h, n=150):
            pair = self.pair(w, h)
            self.both(pair, [["rect", rng.randint(-20, w), rng.randint(-20, h), rng.randint(1, 60), rng.randint(1, 60),
                              "#%06x" % rng.randrange(1 << 24)] for _ in range(n)])
            return pair
        # either side of the size where the mark gets smaller, lenses cut off by an edge, and the largest lens
        for w, h, scales in ((640, 400, (1, 2)), (119, 300, (1, 2)), (120, 120, (1, 3)), (80, 46, (1, 2)), (5, 5, (1, 2)),
                             (1, 1, (1,)), (300, 12, (1, 2)), (900, 450, (4, 5))):
            pair = busy(w, h)
            for n in range(16):
                scale, status = rng.choice(scales), rng.choice(("", "KOS"))
                mouse = (rng.choice((0, w - 1, rng.randrange(w))), rng.choice((0, h - 1, rng.randrange(h))),
                         rng.randrange(32), rng.randrange(9))
                self.same(pair, (w, h, scale, mouse, status), scale, status, mouse)
        # every way it can point, and every strength at one place: a table left from the last picture would show
        pair = busy(130, 125)
        for scale in (1, 2):
            for heading in range(pointer.HEADINGS):
                self.same(pair, (scale, heading), scale, "", (60, 60, heading, 0))
        for level in (*range(9), 0, 8, 3):
            self.same(pair, level, 1, "", (60, 60, 5, level))
        for grey in ("#7f7f7f", "#808080"):             # either side of the brightness where the colour turns
            pair = self.pair(60, 60)
            self.both(pair, [["clear", grey]])
            self.same(pair, grey, 1, "", (30, 30, 20, 0))
        self.same(busy(16, 16), "the largest scale", 64, "", (8, 8, 28, 8))

    def test_with_a_password_box_there_is_no_pointer(self):
        for p in self.pair(320, 200):
            p.draw([["rect", 0, 0, 160, 200, "#ffffff"]])
            for status in ("", "KOS"):
                want = bytes(p.output(1, status, None, ["Password"]))
                self.assertEqual(bytes(p.output(1, status, (150, 100, 5, 8), ["Password"])), want)

    def test_whole_surface(self):
        frames = []
        for native in (True, False):
            with mock.patch.object(corelaunch, "available", return_value=native):
                s = GraphicalSurface(HeadlessBackend(1300, 90), status_in_frame=True, budget=10 ** 9)
            self.addCleanup(s.close)
            self.assertIsInstance(s.scene, Painter if native else Scene)
            s.set_status("status")
            s.present({"ops": [["rect", i, i % 80, 5, 5, "#00ff00"] for i in range(300)]})
            s.set_pointer(40, 40)
            s.render()
            s.set_modal(Modal("Password", ["type it"], secret_len=2))
            s.render()
            s.set_modal(None)
            s.render()
            frames.append([bytes(f.buf) for f in s.backend.frames])
        self.assertEqual(*frames)
        self.assertEqual(frames[0][0], frames[0][2])
        self.assertNotEqual(frames[0][0], frames[0][1])


class TestThePasswordBox(Draw):
    def test_an_app_cannot_draw_on_it(self):
        p, _ = self.pair(320, 200)
        lines = modal_lines(Modal("Password", ["type it"], 0))
        p.clear(b"\0\0\0\0")
        clean = bytes(p.output(1, "", None, lines))
        inside = [i for i in range(0, len(clean), 4) if clean[i:i + 4] != b"\0\0\0\0"]
        p.draw([["clear", "#ff00ff"], ["rect", 0, 0, 16384, 16384, "#ff00ff"], ["text", 0, 90, "Password:" * 9, "#00ff00", 8]])
        self.assertEqual(bytes(p.out), clean)                     # drawing alone never reaches the output
        after = bytes(p.output(1, "", None, lines))
        self.assertNotEqual(after, clean)
        self.assertTrue(all(after[i:i + 4] == clean[i:i + 4] for i in inside))

    def test_nothing_but_the_helper_can_change_the_picture(self):
        p, _ = self.pair(8, 8)
        with self.assertRaises(TypeError):
            p.out[0:1] = b"x"


class TestTheRealDisplay(Draw):
    """An ordinary file stands in for /dev/fb0: it is mapped and written the same way."""

    def screen(self, stride, height, extra=0):
        f = tempfile.TemporaryFile()
        self.addCleanup(f.close)
        f.write(b"\xee" * (stride * height + extra))
        f.flush()
        return f

    def backend(self, f, w, h, stride, size):
        """A FbdevBackend on that file: only the two questions to the driver are answered for it."""
        info = {display.FBIOGET_VSCREENINFO: struct.pack("7I", w, h, w, h, 0, 0, 32).ljust(160, b"\0"),
                display.FBIOGET_FSCREENINFO: (b"test".ljust(16, b"\0") + struct.pack("<QIIIIHHHHI", 0, size, 0, 0, 0, 0, 0, 0, 0, stride)).ljust(80, b"\0")}
        real = fcntl.ioctl
        with mock.patch.object(display.fcntl, "ioctl", lambda fd, what, *a: info[what] if what in info else real(fd, what, *a)):
            return display.FbdevBackend(f"/proc/self/fd/{f.fileno()}")

    def test_the_same_as_python_and_nothing_beside_the_picture(self):
        for w, h, pad in ((40, 30, 0), (40, 30, 64), (33, 7, 4), (1, 1, 0), (1, 50, 252), (1300, 90, 128), (5, 3, 2)):
            stride, seen = w * 4 + pad, []
            for core in (True, False):
                f = self.screen(stride, h, 100)
                with mock.patch.object(coredraw, "available", lambda: core), \
                        mock.patch.object(display.FbdevBackend, "show", autospec=True, side_effect=display.FbdevBackend.show) as show:
                    s = GraphicalSurface(self.backend(f, w, h, stride, stride * h + 100), status_in_frame=True, budget=10 ** 9)
                    s.set_status("ready")
                    s.present({"ops": [["clear", "#102030"], ["rect", 1, 1, 9, 4, "#ff0000"], ["line", 0, h - 1, w - 1, 0, "#00ff00"]]})
                    s.render()
                    if w > 1000:
                        s.set_modal(Modal("Password", ["****"]))
                        s.render()
                    self.assertEqual(show.called, not core)
                    self.assertEqual(s.backend.mem is None, core)
                    s.close()
                f.seek(0)
                seen.append(f.read())
            self.assertEqual(seen[0], seen[1], (w, h, pad))
            for y in range(h):
                self.assertEqual(seen[0][y * stride + w * 4:(y + 1) * stride], b"\xee" * pad)
            self.assertEqual(seen[0][h * stride:], b"\xee" * 100)
            self.assertNotEqual(seen[0][:4], b"\xee" * 4)

    def helper(self, w, h, f, stride, *requests):
        fd = os.memfd_create("t", os.MFD_ALLOW_SEALING)
        self.addCleanup(os.close, fd)
        os.ftruncate(fd, w * h * 4)
        fcntl.fcntl(fd, coredraw.F_ADD_SEALS, coredraw.F_SEAL_SHRINK)
        r = subprocess.run([str(self.exe), "draw", *map(str, (fd, w, h)), *map(str, (f, *stride))], input=b"".join(requests),
                           capture_output=True, pass_fds=(fd, f) if isinstance(f, int) and f < 90000 else (fd,), timeout=20)
        return r.returncode, r.stdout, b"refused" in r.stderr

    def test_only_a_whole_request_reaches_it(self):
        out = struct.pack("<IiiIIII", 1, -1, 0, 0, 0, 0, 0)
        fill = TestTheHelper.request(1, bytes(4) + coredraw.OP.pack(0, 0, 0, 0, 0, RED))
        untouched = b"\xee" * 256
        for requests, answers, want in (((fill,), 4, untouched), ((fill, TestTheHelper.request(2, out + b"x")), 4, untouched),
                                        ((fill, TestTheHelper.request(2, out)), 8, struct.pack("<I", RED) * 64)):
            f = self.screen(32, 8)
            self.assertEqual(self.helper(8, 8, f.fileno(), (32,), *requests), (126, bytes(answers), False))
            f.seek(0)
            self.assertEqual(f.read(), want)

    def test_a_display_it_cannot_use_is_refused(self):
        f = self.screen(32, 8)
        n = f.fileno()
        self.assertFalse(self.helper(8, 8, n, (32,))[2])
        for fd, stride in ((n, (31,)), (n, (0,)), (n, ("-32",)), (n, ("",)), (n, ()), (n, (32, 1)), ("x", (32,)), (98765, (32,))):
            self.assertTrue(self.helper(8, 8, fd, stride)[2], (fd, stride))
        with open(os.devnull, "rb") as null, self.assertRaises(DrawError):       # read-only
            Painter(8, 8, (null.fileno(), 32)).draw([])


class TestTheHelper(Draw):
    def test_it_can_only_read_write_and_exit(self):
        p, _ = self.pair(8, 8)
        p.draw([])
        with open(f"/proc/{p._proc.pid}/status") as f:
            self.assertIn("Seccomp:\t1\n", f.read())

    def raw(self, *requests, size=(8, 8)):
        """(exit status, answers) of a helper sent these bytes."""
        fd = os.memfd_create("t", os.MFD_ALLOW_SEALING)
        self.addCleanup(os.close, fd)
        os.ftruncate(fd, size[0] * size[1] * 4)
        fcntl.fcntl(fd, coredraw.F_ADD_SEALS, coredraw.F_SEAL_SHRINK)
        r = subprocess.run([str(self.exe), "draw", str(fd), *map(str, size)], input=b"".join(requests),
                           capture_output=True, pass_fds=(fd,), timeout=20)
        return r.returncode, r.stdout

    @staticmethod
    def request(command, body):
        return struct.pack("<II", len(body), command) + body

    def test_wrong_requests_end_it(self):
        op = coredraw.OP.pack
        good = self.request(1, bytes(4) + op(1, 0, 0, 1, 1, RED))
        self.assertEqual(self.raw(good, good), (126, bytes(8)))        # 126: the pipe closed, two answers
        out = lambda *v: struct.pack("<IiiIIII", *v[:3], *(v[5:] or (0, 0)), *v[3:5])
        for command, body in (
                (0, b""), (3, b""), (1, b""), (1, b"abc"), (1, bytes(5)), (1, bytes(4) + op(4, 0, 0, 0, 0, 0)), (1, bytes(4) + bytes(23)),
                (1, bytes(4) + op(1, 16385, 0, 0, 0, 0)), (1, bytes(4) + op(1, 0, -16385, 0, 0, 0)), (1, bytes(4) + op(1, 0, 0, -1, 0, 0)),
                (1, bytes(4) + op(1, 0, 0, 0, -1, 0)), (1, bytes(4) + op(2, 0, 0, -2 ** 31, 0, 0)), (1, bytes(4) + op(2, 0, 0, 0, 2 ** 31 - 1, 0)),
                (1, bytes(4) + op(3, 0, 0, 0, 0, 0)), (1, bytes(4) + op(3, 0, 0, 65, 0, 0)), (1, bytes(4) + op(3, 0, 0, 1, 1, 0)),
                (1, bytes(4) + op(3, 0, 0, 1, 4097, 0) + bytes(4 * 4097)), (1, bytes(4) + op(3, 0, 0, 1, -1, 0) + bytes(4)),
                (2, b""), (2, out(1, 8, 0, 0, 0)), (2, out(1, 0, 8, 0, 0)), (2, out(1, -2, 0, 0, 0)), (2, out(1, 0, -1, 0, 0)),
                (2, out(1, 0, 0, 0, 0, 32, 0)), (2, out(1, 0, 0, 0, 0, 0, 9)), (2, out(1, -1, 0, 0, 0, 2 ** 32 - 1, 0)), (2, out(0, 0, 0, 0, 0)), (2, out(65, 0, 0, 0, 0)), (2, out(1, 16385, 0, 0, 0)), (2, out(1, 0, 16385, 0, 0)),
                (2, out(1, 0, 0, 1, 0)), (2, out(1, 0, 0, 0, 1)), (2, out(1, 0, 0, 0, 2 ** 32 - 1)), (2, out(1, 0, 0, 2 ** 32 - 1, 0)),
                (2, out(1, 0, 0, 0, 0) + b"x"), (2, out(1, 0, 0, 0, 1) + struct.pack("<I", 9))):
            self.assertEqual(self.raw(self.request(command, body), good), (126, b""), (command, body[:40]))
        full = coredraw.REQUEST_MAX // 24
        self.assertEqual(self.raw(self.request(1, bytes(4) + good[12:] * (full - 1))), (126, bytes(4)))
        self.assertEqual(self.raw(self.request(1, bytes(4) + good[12:] * (full + 1))), (126, b""))       # one too many

    def test_random_requests_never_crash_it(self):
        rng = random.Random(3)
        for _ in range(400):
            body = bytearray(bytes(4) + b"".join(pack_op(rng.choice((["rect", 1, 1, 3, 3, "#ffffff"], ["line", -9, 3, 90, 5, "#ffffff"],
                             ["text", 1, 1, "abc", "#ffffff", 2]))) for _ in range(3)))
            command = 1
            if rng.random() < .5:
                command, body = 2, bytearray(struct.pack("<IiiIIII", 1, 3, 3, 9, 5, 2, 2) + bytes(8) + struct.pack("<II", 1, 65) + struct.pack("<II", 1, 66))
            for _ in range(rng.randint(1, 4)):
                body[rng.randrange(len(body))] = rng.choice((0, 1, 255, 128, rng.randrange(256)))
            self.assertEqual(self.raw(self.request(command, bytes(body)))[0], 126)       # refused or done, never a signal

    def test_wrong_output_file_or_size(self):
        def run(size, sides, seals=coredraw.F_SEAL_SHRINK):
            fd = os.memfd_create("t", os.MFD_ALLOW_SEALING)
            self.addCleanup(os.close, fd)
            os.ftruncate(fd, size)
            fcntl.fcntl(fd, coredraw.F_ADD_SEALS, seals)
            r = subprocess.run([str(self.exe), "draw", str(fd), *sides], capture_output=True, pass_fds=(fd,), stdin=subprocess.DEVNULL)
            return b"refused" in r.stderr
        self.assertFalse(run(256, ("8", "8")))
        self.assertTrue(run(256, ("8", "8"), 0))                  # could be cut short under it
        for size, sides in ((255, ("8", "8")), (252, ("8", "8")), (260, ("8", "8")), (0, ("0", "8")), (0, ("8", "0")), (256, ("-8", "8")),
                            (65540, ("16385", "1")), (65540, ("1", "16385")), (256, ("8", "")), (256, ("8",)), (256, ("8", "8", "8"))):
            self.assertTrue(run(size, sides), (size, sides))
        with open("/dev/null") as f:
            r = subprocess.run([str(self.exe), "draw", str(f.fileno()), "8", "8"], capture_output=True, pass_fds=(f.fileno(),))
            self.assertEqual(r.returncode, 126)

    def test_a_dead_helper_ends_the_session(self):
        p, _ = self.pair(8, 8)
        p.draw([])
        os.kill(p._proc.pid, signal.SIGKILL)
        for _ in range(2):
            with self.assertRaises(DrawError):
                p.output(1, "", None, None)

    def test_missing_where_it_is_required(self):
        empty = self.tmp.joinpath("bin")
        empty.mkdir()
        empty.joinpath("required").touch()
        with mock.patch.object(corelaunch, "COREBIN", empty), self.assertRaisesRegex(DrawError, "missing"):
            GraphicalSurface(HeadlessBackend(8, 8))


if __name__ == "__main__":
    unittest.main()
