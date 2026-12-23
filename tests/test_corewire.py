"""kos-core messages (store/core/native/messages.s) against kos/protocol.py's own Python, and against attacks.

The two readers must give the same message or both refuse, except where the compiled one is stricter
on purpose (``stricter`` below lists every such case)."""

import json
import os
import random
import signal
import socket
import struct
import subprocess
import unittest
from unittest import mock

from kos import corelaunch, corewire, protocol
from kos.corewire import Checked, Reader, Refused, WireError
from kos.protocol import Channel, ProtocolError, validate_app_message
from tests.test_corelaunch import Native

MODES = ("tui", "text", "graphical", "chars", "cmd")


def by_python(line, mode):
    """(the message, or None when refused)"""
    try:
        return validate_app_message(json.loads(line, parse_float=protocol._no_decimal,
                                               parse_constant=protocol._no_decimal), mode)
    except (ProtocolError, ValueError, RecursionError):
        return None


class Wire(Native):
    def setUp(self):
        super().setUp()
        self.reader = Reader()
        self.addCleanup(self.reader.close)

    def native(self, line, mode):
        try:
            return validate_app_message(self.reader.check(line, mode), mode)
        except (ProtocolError, WireError):
            return None

    def same(self, line, mode):
        ours, theirs = self.native(line, mode), by_python(line, mode)
        self.assertEqual(ours, theirs, (mode, line[:300]))
        return ours

    def both_refuse(self, line, mode="tui"):
        self.assertIsNone(self.same(line, mode), line[:100])

    def alive(self):
        """The helper that saw all of it is still the first one: nothing crashed it on the way."""
        self.assertIsNone(self.reader._proc.poll())


class TestSameAsPython(Wire):
    def test_every_kind_of_message(self):
        lines = {
            "tui": [{"cmd": "screen", "title": "t", "lines": ["a", "b\x1b[2J", ""], "status": "s"}, {"cmd": "screen"},
                    {"cmd": "screen", "lines": []}, {"cmd": "screen", "extra": {"a": [1, None, True, False]}, "lines": ["x"]},
                    {"cmd": "log", "msg": "é\u2028\u202e日本\U0001f600\"\\/"}, {"cmd": "log"}, {"cmd": "exit"}, {"cmd": "exit", "code": 255},
                    {"cmd": "request", "action": "apps"}, {"cmd": "request", "action": "write", "path": "/a\u00e9", "text": "x\ny\x00"},
                    {"cmd": "vault", "id": 3, "op": "put", "key": "k", "value": "v\n\x7f\U0001f600"},
                    {"cmd": "service", "id": 1, "name": "audit.tail", "args": {}}],
            "graphical": [{"cmd": "frame", "ops": []},
                          {"cmd": "frame", "ops": [["clear", "#ABCdef"], ["rect", -16384, 16384, 0, 16384, "#000000"],
                                                   ["line", -1, 2, -3, 4, "#ffffff"], ["text", 1, 2, "h\ti", "#1e90ff"],
                                                   ["text", 1, 2, "x" * 300, "#1e90ff", 8]]}],
        }
        for mode, messages in lines.items():
            for m in messages:
                for ascii_only in (True, False):
                    self.assertIsNotNone(self.same(json.dumps(m, ensure_ascii=ascii_only).encode(), mode), m)
        self.alive()

    def test_limits_at_the_edge(self):
        for m, mode, ok in (
                ({"cmd": "screen", "lines": ["x"] * 500}, "tui", True), ({"cmd": "screen", "lines": ["x"] * 501}, "tui", False),
                ({"cmd": "screen", "title": "é" * 81, "lines": ["\x01" + "z" * 1001], "status": "y" * 201}, "text", True),
                ({"cmd": "log", "msg": "\U0001f600" * 2001}, "cmd", True),
                ({"cmd": "frame", "ops": [["clear", "#000000"]] * 5000}, "chars", True),
                ({"cmd": "frame", "ops": [["clear", "#000000"]] * 5001}, "chars", False),
                ({"cmd": "exit", "code": 256}, "tui", False), ({"cmd": "exit", "code": -1}, "tui", False),
                ({"cmd": "exit", "code": True}, "tui", False), ({"cmd": "exit", "code": None}, "tui", False),
                ({"cmd": "log", "msg": None}, "tui", False), ({"cmd": "screen", "lines": None}, "tui", False),
                ({"cmd": "screen", "lines": ["a", 1]}, "tui", False), ({"cmd": 1}, "tui", False), ([], "tui", False),
                ("log", "tui", False), ({}, "tui", False), ({"cmd": "nope"}, "tui", False), ({"cmd": "log\x00"}, "tui", False),
                ({"cmd": "frame", "ops": []}, "tui", False), ({"cmd": "screen"}, "graphical", False),
                ({"cmd": "frame", "ops": []}, "cmd", False), ({"cmd": "screen"}, "cmd", False), ({"cmd": "frame"}, "chars", False)):
            self.assertEqual(self.same(json.dumps(m).encode(), mode) is not None, ok, str(m)[:80])
        c = "#000000"
        for op, ok in ((["rect", 16385, 0, 0, 0, c], 0), (["rect", 0, -16385, 0, 0, c], 0), (["rect", 0, 0, -1, 0, c], 0),
                       (["rect", 0, 0, 0, -1, c], 0), (["rect", 0, 0, 0, 16385, c], 0), (["line", 0, 0, -16384, -16384, c], 1),
                       (["line", 0, 0, 0, 0], 0), (["text", 0, 0, "a", c, 0], 0), (["text", 0, 0, "a", c, 9], 0),
                       (["text", 0, 0, 5, c], 0), (["text", 0, 0, "a"], 0), (["text", 0, 0, "a", c, 1, 1], 0), (["clear"], 0),
                       (["clear", "red"], 0), (["clear", "#00000g"], 0), (["clear", "#0000000"], 0), (["clear", "x000000"], 0),
                       (["clear", "#00000\u0130"], 0), (["clear", 0], 0), ([], 0), ([1], 0), ("clear", 0), (["Clear", c], 0),
                       (["rect", [1, 2, 3], 0, 0, 0, c], 0), (["rect", {"a": 1}, 0, 0, 0, c], 0), (["rect", True, 0, 0, 0, c], 0),
                       (["rect", "0", 0, 0, 0, c], 0), ([["rect"], 0, 0, 0, 0, c], 0), (["line", 0, 0, 0, [[]], c], 0)):
            self.assertEqual(self.same(json.dumps({"cmd": "frame", "ops": [op, op]}).encode(), "graphical") is not None, bool(ok), op)
        self.alive()

    def test_json_that_is_not_json(self):
        good = b'{"cmd":"log","msg":"x"}'
        self.assertIsNotNone(self.same(b" \t\r{ \"cmd\" :\t\"log\" , \"msg\":\"x\" } ", "tui"))
        for bad in (b"", b" ", b"{", b"}", b"[", b"]", b'"', b'"a', b"{}}", good + b"x", good + good, b"[1,]", b"[,1]", b"[1 2]", b'{"a"}',
                    b'{"a":}', b'{"a":1,}', b'{,}', b"{1:2}", b"{'a':1}", b"01", b"-", b"+1", b"1.0", b"1e3", b"1E3", b".5", b"NaN",
                    b"Infinity", b"-Infinity", b"tru", b"truex", b"nul", b"True", b'"\\x41"', b'"\\u12"', b'"\\u12g4"', b'"\\', b'"\\u',
                    b'"\n"', b'"\x00"', b'"\x1f"', b"\x00", b"/**/1", b'"\xff"', b'"\xc0\x80"', b'"\xe0\x80\x80"', b'"\xf4\x90\x80\x80"',
                    b'"\xf0\x80\x80\x80"', b'"\xc3"', b'"\xc3', b'"\x80"', b'"\xf5\x80\x80\x80"', b'"\xe2\x28\xa1"'):
            for line in (bad, b'{"cmd":"log","msg":' + bad + b"}", b'{"cmd":"log","z":[' + bad + b"]}"):
                if by_python(line, "tui") is None:
                    self.both_refuse(line)
                else:
                    self.same(line, "tui")
        self.alive()

    def test_random_messages_and_random_damage(self):
        rng = random.Random(20261224)
        text = ("a", "é", "\u2028", "\u2066", "\x1b", "\x7f", "\x9f", "\xa0", "\U0001f600", "\\", '"', "/", "\n", "#", "\u202f", "\u2027", "\uffff")

        def word():
            return "".join(rng.choice(text) for _ in range(rng.choice((0, 1, 3, 12, 90))))

        def number():
            return rng.choice((0, -1, 1, 8, 9, 255, 256, 16384, 16385, -16384, -16385, 2 ** 31, 10 ** 17, rng.randint(-99, 999)))

        def anything(depth=0):
            pick = rng.randrange(9 if depth < 4 else 7)
            if pick == 7:
                return [anything(depth + 1) for _ in range(rng.randrange(4))]
            if pick == 8:
                return {word(): anything(depth + 1) for _ in range(rng.randrange(4))}
            return (word(), number(), None, True, False, "#12aBcD", "log")[pick]

        def maybe(v):
            return anything() if rng.random() < .04 else v

        def op():
            n, c = [maybe(rng.randint(-20, 16390)) for _ in range(4)], maybe("#%06X" % rng.randrange(1 << 24))
            o = rng.choice((["clear", c], ["rect", *n, c], ["line", *n, c], ["text", *n[:2], maybe(word()), c],
                            ["text", *n[:2], maybe(word()), c, maybe(rng.randint(1, 8))]))
            return maybe(o)

        def message():
            m = rng.choice((lambda: {"cmd": "screen", "title": maybe(word()), "lines": maybe([maybe(word()) for _ in range(rng.randrange(6))]),
                                     "status": maybe(word())},
                            lambda: {"cmd": "frame", "ops": maybe([op() for _ in range(rng.randrange(5))])},
                            lambda: {"cmd": "log", "msg": maybe(word())}, lambda: {"cmd": "exit", "code": maybe(rng.randint(0, 260))},
                            lambda: {"cmd": "vault", "id": number(), "op": rng.choice(protocol.VAULT_OPS), "key": "k", "value": word()},
                            lambda: {"cmd": "request", "action": "ask", "text": word()}, anything))()
            if isinstance(m, dict):
                m = dict(rng.sample(list(m.items()), len(m)))
                if rng.random() < .1:
                    m[word()] = anything()
            return m

        accepted = 0
        for i in range(12000):
            mode = rng.choice(MODES)
            line = json.dumps(message(), ensure_ascii=rng.random() < .5).encode()
            accepted += self.same(line, mode) is not None
            hurt = bytearray(line)
            for _ in range(rng.randint(1, 3)):
                at = rng.randrange(len(hurt) + 1)
                rng.choice((lambda: hurt.__setitem__(slice(at, at + 1), bytes([rng.randrange(256)])),
                            lambda: hurt.__delitem__(slice(at, at + rng.randint(1, 5))),
                            lambda: hurt.__setitem__(slice(at, at), rng.choice((b'"', b"\\", b"[", b"}", b",", b"\\ud83d", b"0", b"\xf0\x9f", b":")))))()
            ours, theirs = self.native(bytes(hurt), mode), by_python(bytes(hurt), mode)
            if ours != theirs:
                self.assertIsNone(ours, (mode, bytes(hurt)))
                self.assertTrue(self.stricter(bytes(hurt)), (mode, bytes(hurt)))
        self.assertGreater(accepted, 3000)          # it is not all refusals
        self.alive()

    @staticmethod
    def stricter(line):
        """The cases kos-core refuses and Python's json takes. Every one is on purpose."""
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            return True                             # UTF-16, a raw half of a surrogate pair
        found = []

        def pairs(items):
            found.append(len({k for k, _ in items}) != len(items) or len(items) > 64)
            return dict(items)

        def whole(digits):
            found.append(len(digits.lstrip("-")) > 18)
            return 0
        json.loads(text, object_pairs_hook=pairs, parse_int=whole)
        return any(found)

    def test_stricter_on_purpose(self):
        deep = b'{"cmd":"log","z":' + b"[" * 15 + b"]" * 15 + b"}"
        self.assertIsNotNone(self.same(deep, "tui"))
        keys = {f"k{i}": 0 for i in range(63)}
        self.assertIsNotNone(self.same(json.dumps({"cmd": "log", **keys}).encode(), "tui"))
        for line in (b'{"cmd":"log","cmd":"exit"}', b'{"cmd":"log","z":{"a":1,"\\u0061":2}}', b'{"cmd":"log","z":' + b"[" * 16 + b"]" * 16 + b"}",
                     json.dumps({"cmd": "log", "x": 0, **keys}).encode(), b'{"cmd":"log","z":' + b"9" * 19 + b"}",
                     '{"cmd":"log"}'.encode("utf-16-le"), b'{"cmd":"log","msg":"\xed\xa0\x80"}'):
            self.assertIsNone(self.native(line, "tui"), line[:60])
        self.assertIsNone(self.native(b"[" * (1 << 20), "tui"))
        self.alive()

    def test_half_a_surrogate_pair_is_never_drawn(self):
        for line, want in ((b'"a\\ud83d"', "a"), (b'"\\ude00\\ud83db"', "b"), (b'"\\ud83d\\ude00"', "\U0001f600"), (b'"\\ud83d\\u0041"', "A"),
                           (b'"\\ud83d\\ud83d\\ude00"', "\U0001f600"), (b'"\\ud83d\\u0001\\ude00"', "")):
            self.assertEqual(self.same(b'{"cmd":"log","msg":' + line + b"}", "tui")["msg"], want)

    def test_the_largest_message_and_the_most_growth(self):
        room = (1 << 20) - len('{"cmd":"vault","id":1,"op":"put","key":"k","value":""}')
        line = json.dumps({"cmd": "vault", "id": 1, "op": "put", "key": "k", "value": "\x7f" * room}, ensure_ascii=False, separators=(",", ":")).encode()
        self.assertEqual(len(line), 1 << 20)
        self.assertEqual(self.reader.check(line)["value"], "\x7f" * room)
        flat = b"[" + b"0," * ((1 << 19) - 1) + b"0]"
        self.assertEqual(len(self.reader.check(flat[:-3] + b"]")), (1 << 19) - 1)
        with self.assertRaises(WireError):
            self.reader.check(line + b" ")
        self.alive()


class TestTheHelper(Wire):
    def test_it_can_only_read_write_and_exit(self):
        self.reader.check(b"{}")
        with open(f"/proc/{self.reader._proc.pid}/status") as f:
            status = dict(l.split(":\t", 1) for l in f.read().splitlines() if ":\t" in l)
        self.assertEqual(status["Seccomp"], "1")                          # strict, not a filter

    def test_answers_do_not_mix_and_nothing_is_left_behind(self):
        secret = "correct-horse-battery"
        self.reader.check(json.dumps({"cmd": "vault", "id": 1, "op": "put", "key": "k", "value": secret}).encode())
        for _ in range(3):
            self.assertIsInstance(self.reader.check(b'{"cmd":"nope"}', "tui"), Refused)
            self.assertEqual(self.reader.check(b'{"cmd":"log","msg":"x"}', "tui"), {"cmd": "log", "msg": "x"})
        if os.geteuid() == 0:
            wide = secret.encode("utf-32-le")
            with open(f"/proc/{self.reader._proc.pid}/maps") as maps, open(f"/proc/{self.reader._proc.pid}/mem", "rb", 0) as mem:
                for l in maps:
                    lo, hi = (int(x, 16) for x in l.split()[0].split("-"))
                    if "rw" in l.split()[1]:
                        mem.seek(lo)
                        part = mem.read(hi - lo)
                        self.assertNotIn(secret.encode(), part)
                        self.assertNotIn(wide, part)

    def test_a_dead_or_lying_helper_is_a_refusal(self):
        self.reader.check(b"{}")
        os.kill(self.reader._proc.pid, signal.SIGKILL)
        with self.assertRaises(WireError):
            self.reader.check(b"{}")
        self.assertEqual(self.reader.check(b"{}"), {})                    # the next message gets a new one
        fake = self.tmp.joinpath("bin")
        fake.mkdir()
        with mock.patch.object(corelaunch, "COREBIN", fake):
            for body in ("exit 0", "printf abc", "printf '\\377\\0\\0\\0\\0\\0\\0\\0'; sleep 1", "printf '\\0\\0\\0\\0\\377\\377\\377\\377'; sleep 1"):
                exe = fake.joinpath("kos-core")
                exe.write_text(f"#!/bin/sh\n{body}\n")
                exe.chmod(0o755)
                r = Reader()
                with self.assertRaises(WireError, msg=body):
                    r.check(b"{}")
                r.close()
            exe.unlink()
            fake.joinpath("required").touch()
            a, b = socket.socketpair()
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            b.sendall(b'{"cmd":"log","msg":"x"}\n')
            with self.assertRaisesRegex(ProtocolError, "missing"):
                Channel(a, "tui").receive()

    def test_a_wrong_header_ends_it(self):
        for head in (struct.pack("<II", (1 << 20) + 1, 0), struct.pack("<II", 2, 6), struct.pack("<II", 0xFFFFFFFF, 0), b"abc"):
            r = subprocess.run([str(self.exe), "messages"], input=head + b"{}", capture_output=True)
            self.assertEqual((r.returncode, r.stdout), (126, b""))


class TestChannel(Wire):
    def channel(self, mode="tui"):
        a, b = socket.socketpair()
        ch = Channel(a, mode)
        self.addCleanup(ch.close)
        self.addCleanup(b.close)
        return ch, b

    def test_good_messages_before_a_bad_one_still_count(self):
        ch, app = self.channel()
        app.sendall(b'{"cmd":"log","msg":"one"}\n\n{"cmd":"screen","lines":7}\n')
        first, second = ch.receive()
        self.assertIsInstance(first, Checked)
        self.assertEqual(validate_app_message(first, "tui")["msg"], "one")
        with self.assertRaisesRegex(ProtocolError, "screen.lines"):
            validate_app_message(second, "tui")
        app.sendall(b"{nope}\n")
        with self.assertRaisesRegex(ProtocolError, "invalid JSON"):
            ch.receive()

    def test_checked_for_one_mode_is_not_checked_for_another(self):
        ch, app = self.channel("tui")
        app.sendall(b'{"cmd":"screen","lines":["x"]}\n')
        msg, = ch.receive()
        for mode in ("graphical", "cmd"):
            with self.assertRaises(ProtocolError):
                validate_app_message(msg, mode)

    def test_an_app_cannot_claim_to_be_checked(self):
        ch, app = self.channel("")
        app.sendall(b'{"cmd":"exit","code":999,"mode":"tui"}\n')
        msg, = ch.receive()
        self.assertNotIsInstance(msg, Checked)
        with self.assertRaises(ProtocolError):
            validate_app_message(msg, "tui")

    def test_closing_the_channel_ends_the_helper(self):
        ch, app = self.channel()
        app.sendall(b"{}\n")
        ch.receive()
        proc = ch._reader._proc
        ch.close()
        self.assertIsNotNone(proc.poll())


if __name__ == "__main__":
    unittest.main()
