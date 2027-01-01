"""Feeds kos-core damaged and oversized requests and looks for a crash. Meant for the builds of tests/guardbuild.py,
where touching memory outside a buffer is one.

    python3 tests/fuzzcore.py after|before SECONDS [KIND...]        try each kind that long
    python3 tests/fuzzcore.py record FILE MODULE...                 keep the requests other tests send, as more to start from:
    KOS_REQUESTS=FILE python3 tests/fuzzcore.py after 60 draw

A request starts right (``MAKE``, or one that was kept) and is then broken in a few places, or is longer than allowed."""

import contextlib
import fcntl
import json
import os
import pickle
import pty
import random
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

NUMBERS = (0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 1023, 1024, 4095, 4096, 65535, 65536, 0x7FFFFFFF, 0x80000000,
           0xFFFFFFFF, 0xFFFFFFFE, 0x3FFFFFFF, 0x40000000, 0x10FFFF, 0x110000, 0xD800)
COUNTS = (2, 17, 65, 101, 257, 501, 1025, 1100, 2001, 2049, 4097, 5001, 16385, 17000, 65537, 66000)
FILL = (b"a\0\0\0", b"a", b"\x3d\xd8\1\0", b"\1\0\0\0", b"\0\0\0\0", b"1,", b"[],", b"\\u0001", b"\xff\xff\xff\x7f", b'"a",')
LARGEST = {"draw": 4 << 20, "messages": 1 << 20, "input": 24 << 16, "terminal": 9 << 20, "ask": 9 << 20}
SIDES = (1, 2, 3, 10, 80, 199, 200, 201, 399, 400, 401, 1000, 1025, 2000, 5000, 16384, 16385, 99999)
KINDS = ("draw", "messages", "input", "terminal", "keys", "seal", "launch", "ask", "audit", "throttle", "admin")
u32 = struct.Struct("<I")
REAPER = """import ctypes, os, sys
ctypes.CDLL(None).prctl(36, 1)
p = os.posix_spawn(sys.argv[1], ["kos-core", "admin", *sys.argv[2:]], {})
for fd in sys.argv[2:5]:
    os.close(int(fd))
for _ in range(2):
    code = os.waitstatus_to_exitcode(os.wait()[1])
    if code:
        break
print(code)"""


def chars(rng, n):
    return b"".join(u32.pack(rng.choice((97, 32, 0xE9, 0x6F22, 0x1F600, 9, 27, 0x301))) for _ in range(min(n, 40))) + b"b\0\0\0" * (n - 40)


def string(rng, most=30, n=None):
    n = rng.randrange(most) if n is None else n
    return u32.pack(n) + chars(rng, n)


def framed(command, body):
    return struct.pack("<II", len(body), command) + body


def some(rng, small, *edges):
    """Mostly an ordinary number, sometimes one at an edge."""
    return rng.choice(edges) if rng.random() < .25 else rng.randrange(small)


class Fuzz:
    def __init__(self, exe, seed=1, kept=None):
        self.exe, self.rng, self.kept = str(exe), random.Random(seed), kept or {}
        self.runs, self.found = 0, []

    # ---- requests that are right, or only too large: the arguments, then what is sent ----
    def make(self, kind):
        if self.kept.get(kind) and (kind == "launch" or self.rng.random() < .5):
            args, sent = self.rng.choice(self.kept[kind])
            if len(sent) > 12:
                i = self.rng.randrange(len(sent) - 10)
                sent = sent[:1] + sent[max(1, i):i + 10]
            return list(args), list(sent)
        return getattr(self, "make_" + kind)(self.rng)

    def make_draw(self, rng):
        def op():
            what = rng.randrange(4)
            n = some(rng, 9, 4096, 4097)
            place = [some(rng, 99, -16384, 16384, 16385, -1) for _ in range(4)]
            if what == 3:
                place[2:] = some(rng, 9, 1, 64, 65), n
            return struct.pack("<I4iI", what, *place, 0x123456) + (chars(rng, n) if what == 3 else b"")

        def output():
            n, lines = some(rng, 20, 4096, 4097), some(rng, 4, 2000, 2001)
            return struct.pack("<IiiIIII", some(rng, 5, 1, 64, 65, 400), some(rng, 300, -1, 16384), some(rng, 200, 16384), rng.randrange(33), rng.randrange(10), n, lines) + \
                chars(rng, n) + b"".join(string(rng) for _ in range(lines))
        sent = [framed(1, u32.pack(0) + b"".join(op() for _ in range(rng.randrange(6)))) if rng.random() < .5 else framed(2, output()) for _ in range(rng.randrange(1, 6))]
        return ["draw", "FD", str(rng.choice((1, 3, 63, 320))), str(rng.choice((1, 9, 200)))], sent

    def make_messages(self, rng):
        def value(deep):
            what = rng.randrange(7 if deep else 5)
            if what > 4:
                return [value(deep - 1) for _ in range(rng.randrange(5))] if what == 5 else {rng.choice(("x", "text", "ops", "name", "é")): value(deep - 1) for _ in range(3)}
            return (rng.randrange(-9, 99), "é😀\x7f" * rng.randrange(9), None, True, rng.choice((2 ** 63, -2 ** 63, 1.5)))[what]
        n = some(rng, 9, 500, 501, 4999, 5000, 5001)
        message = rng.choice(({"cmd": "log", "msg": "a" * some(rng, 50, 1000, 5000)}, {"cmd": "screen", "lines": ["\x7fé"] * n, "title": "t" * n},
                              {"cmd": "frame", "ops": [["rect", 1, 2, 3, 4, "#fff"], ["text", 1, 2, "é" * some(rng, 9, 600), "#123456", 2], ["clear", "#000"]] * n},
                              {"cmd": "request", "id": 1, "action": "file.write", "args": {"path": "a/b", "data": "x" * n}}, {"cmd": "cmd", "x": value(4)}, value(5), [[[]]] * n))
        body = json.dumps(message, ensure_ascii=rng.random() < .5).encode("utf-8", "surrogatepass")
        return ["messages"], [framed(rng.randrange(3), rng.choice((body, b"[" * n, b'{"a":' * n)) if rng.random() < .2 else body) for _ in range(rng.randrange(1, 4))]

    def make_input(self, rng):
        def record():
            return struct.pack("<qqHHi", 0, 0, rng.choice((1, 1, 1, 2, 3, 0)), some(rng, 250, 0x110, 0x111, 767, 65535), rng.choice((0, 1, 2, -1, 1 << 30, -(1 << 31))))
        keys = (b"a", "é漢😀".encode(), b"\x1b[A", b"\x1b[<0;5;3M", b"\x1b[<999999999;99999;1m", b"\x1b[", b"\x1b[" + b"1;" * 20, b"\x7f", b"\xf0\x90", b"\x80")
        layout = framed(2, bytes((rng.randrange(14), rng.randrange(3), rng.randrange(5), 0)))
        sent = [rng.choice((framed(1, b"".join(record() for _ in range(rng.randrange(40)))), layout,
                            framed(3, b"".join(rng.choice(keys) for _ in range(rng.randrange(20)))))) for _ in range(rng.randrange(1, 8))]
        return ["input", str(rng.choice(SIDES)), str(rng.choice(SIDES))], sent

    def make_terminal(self, rng):
        cols, rows = rng.choice(SIDES if rng.random() < .3 else (1, 3, 10, 80, 200)), rng.choice(SIDES if rng.random() < .3 else (1, 2, 3, 24, 60))
        if rng.random() < .02:
            cols, rows = 1025, 1025                                         # more cells than allowed, in a request that is not too long
        box = lambda: (lambda n: u32.pack(n) + b"".join(string(rng) for _ in range(n)))(some(rng, 4, 0, 0, 2000, 2001))

        def request():
            what = rng.randrange(1, 9)
            if what == 1:
                n = rng.randrange(9)
                return what, b"".join(string(rng) for _ in range(4)) + u32.pack(n) + b"".join(string(rng, 300) for _ in range(n)) + box()
            if what == 2:
                return what, b"".join(u32.pack(rng.randrange(2)) + string(rng) for _ in range(rng.randrange(9)))
            if what == 3:
                return what, box()
            if what == 4:
                cells = (rows - 1) * cols
                return what, string(rng, n=rng.choice((0, cols, cols + 1, 16385, 17000))) + box() + (rng.randbytes(8 * cells) if cells < 5000 else bytes(8 * cells) if cells < 1200000 else b"")
            if what == 8:
                return what, u32.pack(rng.randrange(2)) + b"hello \x1b\xff" * rng.randrange(99)
            ops = b"".join(struct.pack("<I4iI", rng.randrange(4), *(some(rng, 99, -16384, 16385, 1 << 30) for _ in range(3)), 0, 0) for _ in range(rng.randrange(5)))
            return what, rng.choice((u32.pack(rng.randrange(2)) + ops, string(rng) + string(rng) + box(), string(rng) + ops))
        return ["terminal", str(cols), str(rows)], [framed(*request()) for _ in range(rng.randrange(1, 4))]

    def make_keys(self, rng):
        def request():
            what = rng.choice((1, 1, 1, 2, 2, 3, 4, 4, 5, 6, 7, 7, 8))
            if what in (1, 2):
                return what, u32.pack(rng.choice((0, 0, 0, 1, 1, 2))) + (b"" if what == 2 else b"p" * some(rng, 30, 65535, 65536, 65537, 65700, 67500)), what == 2
            if what in (4, 5, 6):
                n = some(rng, 40, 1024, 1025, 1100, 2400, 3000, 60000)
                return what, struct.pack("<IIQIIII", 0, rng.randrange(4) if what == 4 else 0, rng.choice((2, 4, 16, 16, 3, 1 << 40)), rng.choice((1, 1, 2, 8, 1 << 20)),
                                         rng.choice((1, 1, 2, 3, 1 << 20)), n, 0)[4:] .rjust(32, b"\0") + rng.randbytes(96) + bytes(n), False
            return what, b"l" * some(rng, 30, 1024, 1025, 2400, 3000) if what == 7 else b"" if what == 3 else bytes(rng.choice((0, 32))), what == 8
        with_key = [(1, bytes(4) + b"p", False), (4, struct.pack("<QQIIII", 0, 16, 1, 1, 8, 0)[4:].rjust(32, b"\0") + bytes(104), False)] if rng.random() < .4 else []
        return [], with_key + [request() for _ in range(rng.randrange(1, 7))]

    def make_seal(self, rng):
        name, version = some(rng, 30, 1024, 1025, 2400, 60000), some(rng, 9, 1024, 1025, 2400, 60000)
        return ["seal", rng.choice(("FD", "make"))], [struct.pack("<8sII32s32sII", b"KOSSEAL1", 88 + name + version, 0, bytes(32), bytes(32), name, version) + b"n" * (name + version)]

    def make_launch(self, rng):
        raise NotImplementedError("only from kept ones")

    def make_ask(self, rng):
        kind = rng.choice(("hidden", "yesno", "fresh", "line", "enter", "live", "live"))
        return ["ask", "FD", kind], [(lambda s: u32.pack(len(s)) + s)(string(rng))]

    def make_audit(self, rng):
        texts = [string(rng, n=some(rng, 30, *edges)) for edges in ((240, 241, 1000), (16384, 16385), (240, 241, 1000))]
        body = b"".join(texts)
        tail = rng.choice((b"", b'{"t":1.5,"action":"a","target":"b","outcome":"c","p":"' + b"0" * 64 + b'","h":"' + b"1" * 64 + b'"}\n', b'"}', b"\n" * rng.choice((1, 5000)),
                           b',"h":"' + b"1" * 64 + b'"}', b',"m":"' + b"1" * 64 + b'"}', b"x" * some(rng, 300, 4095, 4096, 4097)))
        return ["audit", "DIR"], [struct.pack("<8sII32s", b"KOSAUDIT", 48 + len(body), rng.randrange(2), bytes(32)) + body, tail]

    def make_throttle(self, rng):
        return ["throttle", "DIR", rng.choice(("fail", "left", "left", "clear")), str(some(rng, 2000, 0, 999999999999))], \
            [b'{"failures": %d, "last": %d.%d}' % (some(rng, 9, 999999999999, 10 ** 12), some(rng, 2 * 10 ** 9, 999999999999), rng.randrange(10 ** 7))]

    def make_admin(self, rng):
        def request():
            what = rng.choice((1, 2, 2, 2, 2, 3, 3, 4))
            body = b"" if what == 1 else b"l" * some(rng, 30, 1024, 1025, 2400, 60000) if what == 3 else u32.pack(rng.choice((0, 1, 2, os.getpid(), 1 << 31)))
            if what == 2:
                action = rng.choice((b"file.view", b"app.install", b"file.write", b"no.such", b"a" * some(rng, 9, 240, 241)))
                body += u32.pack(len(action)) + action.decode().encode("utf-32-le") + string(rng, n=some(rng, 30, 16384, 16385)) + \
                    u32.pack(5) + "hello".encode("utf-32-le")
            return struct.pack("<II", what, 8 + len(body)) + body
        return [], [request() for _ in range(rng.randrange(1, 9))]

    # ---- broken ones ----
    def blow(self, b, kind):
        """A count and as much as it says, or a request as large as one may be, or larger."""
        rng, b = self.rng, bytearray(b)
        head = 0 if kind in ("keys", "launch", "seal", "audit", "throttle", "admin") else 4 if kind == "ask" else 8
        fill = rng.choice(FILL)
        if kind in LARGEST and rng.random() < (.6 if kind == "ask" else .12) and len(b) >= head:
            n = max(0, LARGEST[kind] + rng.choice((-24, -1, 0, 1, 24, 8192)) - (len(b) - head))
            at = rng.randrange(head, len(b) + 1)
            b[at:at] = (fill * (n // len(fill) + 1))[:n]
            return bytes(b)
        n, at = rng.choice(COUNTS), head + 4 * rng.randrange(24)
        if at + 4 > len(b):
            at = max(head, (len(b) & ~3) - 4)
        if len(b) >= at + 4 and kind != "messages":
            u32.pack_into(b, at, n)
        size, to = n * rng.choice((1, 4, 4, 8, 24)), rng.choice((at + 4, len(b)))
        b[to:to] = (fill * (size // len(fill) + 1))[:size]
        return bytes(b)

    def broken(self, b, kind, others):
        rng = self.rng
        b, blown = bytearray(b), rng.random() < .3
        if blown:
            b = self.blow(b, kind)
        for _ in range(0 if blown else rng.choice((1, 1, 1, 2, 3, 8))):
            what, n = rng.randrange(8), len(b)
            at = rng.randrange((n if rng.random() < .5 else min(n, 64)) + 1)
            word = min(at & ~3, n - 4)
            if what == 0 and n:
                b[at % n] ^= 1 << rng.randrange(8)
            elif what == 1 and n:
                b[at % n] = rng.randrange(256)
            elif what == 2 and n >= 4:
                u32.pack_into(b, word, rng.choice(NUMBERS))
            elif what == 3 and n >= 4:
                u32.pack_into(b, word, (u32.unpack_from(b, word)[0] + rng.choice((-1, 1, 4, -4, 100))) & 0xFFFFFFFF)
            elif what == 4:
                del b[at:at + rng.choice((1, 4, 16, n + 1))]
            elif what == 5:
                b[at:at] = rng.randbytes(rng.choice((1, 4, 40)))
            elif what == 6:
                other = rng.choice(others)
                i = rng.randrange(len(other) + 1)
                b[at:at] = other[i:i + rng.choice((4, 20, 300, 5000))]
            elif what == 7 and n:
                i = rng.randrange(n)
                b[at:at] = b[i:i + rng.choice((4, 30, 400))] * rng.choice((1, 2, 30))
        return self.right_length(bytes(b), kind) if rng.random() < .85 else bytes(b)

    @staticmethod
    def right_length(b, kind):
        """Otherwise the first check would end nearly all of them."""
        if kind == "throttle":
            return b
        if kind == "admin":
            return b[:4] + u32.pack(len(b)) + b[8:] if len(b) >= 8 else b
        if kind in ("seal", "launch", "audit"):
            return b[:8] + u32.pack(len(b)) + b[12:] if len(b) >= 12 else b
        head = 4 if kind == "ask" else 8
        return u32.pack(len(b) - head) + b[4:] if len(b) >= head else b

    # ---- running them ----
    def run(self, kind):
        self.runs += 1
        rng, (args, sent) = self.rng, self.make(kind)
        how_often = rng.choice((0, .35, 1))
        if kind == "keys":
            return self.judge(kind, args, *self.run_keys(sent, how_often))
        whole = [self.broken(r, kind, sent) if rng.random() < how_often else r for r in sent]
        if kind in ("audit", "throttle"):                                   # one of them is the file it finds
            with tempfile.TemporaryDirectory() as d:
                Path(d, "audit.log" if kind == "audit" else "auth-throttle.json").write_bytes(whole[-1])
                p = self.start([d if a == "DIR" else a for a in args], [], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
                with contextlib.suppress(BrokenPipeError):
                    p.stdin.write(whole[0] if kind == "audit" else b"")
                with contextlib.suppress(BrokenPipeError):
                    p.stdin.close()
                return self.judge(kind, args, self.ended(p), whole)
        if kind == "admin":
            return self.judge(kind, args, *self.run_admin(whole))
        if kind == "ask":
            return self.judge(kind, args, *self.run_ask(args, whole))
        fds = []
        if "FD" in args or kind == "launch":
            fds.append(os.memfd_create("fuzz", os.MFD_ALLOW_SEALING))
            args = [str(fds[0]) if a == "FD" else a for a in args]
        if kind == "draw":
            os.ftruncate(fds[0], int(args[2]) * int(args[3]) * 4)
            fcntl.fcntl(fds[0], 1033, 2)                                    # F_ADD_SEALS, F_SEAL_SHRINK
        elif kind == "launch":
            os.write(fds[0], whole[0])
            args = ["launch", str(fds[0]), "true"]
        elif fds:
            os.write(fds[0], b"app")
        p = self.start(args, fds, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        for fd in fds:
            os.close(fd)
        try:
            p.communicate(b"" if kind == "launch" else b"".join(whole), timeout=20)
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            return self.judge(kind, args, "it never ended", whole)
        self.judge(kind, args, p.returncode, whole)

    def start(self, args, fds, **where):
        return subprocess.Popen(["kos-core", *args], executable=self.exe, stderr=subprocess.DEVNULL, env={}, cwd="/", pass_fds=fds, start_new_session=True, **where)

    def run_keys(self, requests, how_often):
        rng, sent = self.rng, []
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        p = self.start(["keys"], [], stdin=theirs, stdout=theirs)
        theirs.close()
        ours.settimeout(1)
        try:
            for what, body, with_fd in requests:
                if rng.random() < how_often:
                    body = self.broken(body, "keys", [r[1] for r in requests])
                packet = struct.pack("<II", what, 8 + len(body)) + body
                sent.append(packet)
                if with_fd or rng.random() < .05:
                    fd = os.memfd_create("typed")
                    os.write(fd, b"p" * some(rng, 20, 65535, 65536, 65537, 70000, 140000) + rng.choice((b"", b"\n")))
                    os.lseek(fd, 0, 0)
                    socket.send_fds(ours, [packet], [fd])
                    os.close(fd)
                else:
                    ours.send(packet)
                if not ours.recv(5000):
                    break
        except OSError:
            pass
        ours.close()
        return self.ended(p), sent

    def run_admin(self, whole):
        """Its work is done in a child nobody waits for, so a small program that gets such children looks how it ended."""
        rng, sent = self.rng, []
        with tempfile.TemporaryDirectory() as d:
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            listener.bind(d + "/s")
            listener.listen(8)
            ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            keys = self.start(["keys"], [], stdin=theirs, stdout=theirs)
            theirs.close()
            for packet in (struct.pack("<III", 1, 13, 0) + b"p", struct.pack("<IIIIQIIII", 4, 136, 0, 0, 16, 1, 1, 0, 0) + bytes(96)):
                ours.send(packet)
                ours.recv(99)
            ready_r, ready_w = os.pipe()
            fds = [listener.fileno(), ours.fileno(), ready_w]
            args = [*map(str, (*fds, os.getsid(0), 600, 600, 0)), d] + ([str(os.getpid()), "hello"] if rng.random() < .5 else [])
            p = subprocess.Popen([sys.executable, "-I", "-S", "-c", REAPER, self.exe, *args], pass_fds=fds, cwd="/", stdout=subprocess.PIPE)
            for fd in (ready_w, listener.detach(), ours.detach()):
                os.close(fd)
            os.read(ready_r, 1)
            os.close(ready_r)
            s, end = None, struct.pack("<II", 5, 8)
            for packet in [*whole, end]:
                try:
                    if s is None or rng.random() < .3 or packet == end:
                        if s:
                            s.close()
                        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                        s.settimeout(5)
                        s.connect(d + "/s")
                    sent.append(packet)
                    s.send(packet or b"x")
                    s.recv(5000)
                except OSError:                                             # too much for a socket, or it has ended
                    s = s.close()
            if s:
                s.close()
            try:
                out = p.communicate(timeout=20)[0]
            except subprocess.TimeoutExpired:
                p.kill()
                p.communicate()
                return "it never ended", sent
            self.ended(keys)
            return int(out or b"1"), sent

    def run_ask(self, args, whole):
        rng = self.rng
        far, near = pty.openpty()
        typed = b"".join(rng.choice((b"a", b"\x7f", b"\x1b[A", "é漢".encode(), b"\xe6\xbc", b"\r", b"\t", b"\x04", b"\x1b[200~x", rng.randbytes(3), b"long " * 30))
                         for _ in range(rng.randrange(1, 60)))[:3000]
        os.write(far, typed)
        if args[2] == "live":                                               # what the assistant has to say, three times
            for _ in range(3):
                size = rng.choice((8, 16, 40, 16390, 16400, 16404, 20000))
                whole.append(struct.pack("<4I", size, rng.randrange(8), rng.choice((1, size // 4 - 2, 4096, 5000)), 97) + b"a\0\0\0" * (max(size - 12, 0) // 4))
        p = self.start([a if a != "FD" else str(near) for a in args], [near], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        os.close(near)
        last = rng.choice((b"\r", b"abc\r", b"\x04", b"\x1b"))

        def send():                                                         # more than it reads would wait for ever
            with contextlib.suppress(OSError), p.stdin:
                p.stdin.write(b"".join(whole))
        sender = threading.Thread(target=send)
        sender.start()
        time.sleep(.01)
        with contextlib.suppress(OSError):
            os.write(far, last)
        sender.join(.05)
        os.close(far)
        code = self.ended(p)
        sender.join()
        return code, [typed, *whole]

    @staticmethod
    def ended(p):
        try:
            return p.wait(20)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            return "it never ended"

    def judge(self, kind, args, code, sent):
        if not isinstance(code, int) or (code < 0 and -code in (signal.SIGSEGV, signal.SIGBUS, signal.SIGILL, signal.SIGFPE, signal.SIGTRAP, signal.SIGSYS)):
            self.found.append((kind, args, code, sent))


def record(where, modules):
    """Run test modules and keep what they send."""
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    import unittest

    from kos import corecheck, corehelper, corelaunch
    kept, seen = {}, set()

    def keep(kind, args, sent):
        kept.setdefault(kind, []).append((args, sent))
    start, exchange, ask, sealed = corehelper.Helper._start, corehelper.Helper._exchange, corecheck._ask, corelaunch._sealed

    def new_start(self, *args, **kw):
        self.kept = []
        if args[0] in KINDS:
            args_kept = ["draw", "FD", *args[2:]] if args[0] == "draw" else ["ask", "FD", *args[2:]] if args[0] == "ask" else list(args[:3])
            keep(args[0], args_kept, self.kept)
        return start(self, *args, **kw)

    def new_exchange(self, request, answer):
        if sum(map(len, self.kept)) < 300000:
            self.kept.append(bytes(request))
        return exchange(self, request, answer)

    def new_ask(args, request, pass_fds=()):
        keep("seal", ["seal", "make" if args[1] == "make" else "FD"], [bytes(request)])
        return ask(args, request, pass_fds)

    def new_sealed(data, *a, **kw):
        if data[:4] == b"KOSL" and data not in seen:
            seen.add(bytes(data))
            keep("launch", [], [bytes(data)])
        return sealed(data, *a, **kw)
    corehelper.Helper._start, corehelper.Helper._exchange, corecheck._ask, corelaunch._sealed = new_start, new_exchange, new_ask, new_sealed
    unittest.main(module=None, argv=["fuzzcore", *modules], verbosity=0, exit=False)
    kept = {kind: [(a, s) for a, s in all_ if s] for kind, all_ in kept.items()}
    Path(where).write_bytes(pickle.dumps(kept))
    print({kind: len(all_) for kind, all_ in kept.items()})


def main():
    if sys.argv[1] == "record":
        return record(sys.argv[2], sys.argv[3:])
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from tests import guardbuild
    kept = pickle.loads(Path(os.environ["KOS_REQUESTS"]).read_bytes()) if "KOS_REQUESTS" in os.environ else {}     # one you made yourself
    with tempfile.TemporaryDirectory() as d:
        exe = Path(d, "kos-core")
        guardbuild.build(sys.argv[1], exe)
        failed = False
        for kind in sys.argv[3:] or [k for k in KINDS if k != "launch" or kept.get(k)]:
            f = Fuzz(exe, int(os.environ.get("KOS_SEED", "1")), kept)
            end = time.monotonic() + int(sys.argv[2])
            while time.monotonic() < end and len(f.found) < 3:
                f.run(kind)
            print(sys.argv[1], kind, f.runs, "runs,", len(f.found), "crashes", flush=True)
            for i, (_, args, code, sent) in enumerate(f.found):
                failed = True
                where = Path(tempfile.gettempdir(), f"fuzz-{sys.argv[1]}-{kind}-{i}")
                where.write_bytes(pickle.dumps((args, sent)))
                print("   ", args, code, [len(s) for s in sent], where)
        sys.exit(failed)


if __name__ == "__main__":
    main()
