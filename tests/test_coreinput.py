"""kos-core input (store/core/native/input.s) against kos/devices.py's EvdevTranslator and kos/term.py's KeyParser,
and against attacks."""

import importlib.util
import json
import os
import random
import signal
import struct
import subprocess
import unittest
from unittest import mock

from kos import corelaunch, coreinput, devices, keylayout
from kos.coreinput import InputError, TerminalKeys, Translator
from kos.devices import _NAMED, _US, INPUT_EVENT, EvdevDevices, EvdevTranslator
from kos.keylayout import CAPS, LAYOUTS, Settings
from kos.term import KeyParser
from tests.test_corelaunch import NATIVE, Native

SHIFT, CTRL, ALT, ALTGR, META, CAPSLOCK = 42, 29, 56, 100, 125, 58
MODS = (SHIFT, 54, CTRL, 97, ALT, ALTGR, META, 126, CAPSLOCK)
ROW_KEYS = [c for row in keylayout.ROWS for c in row]
KEYS = sorted({*ROW_KEYS, *_US, *_NAMED})
SYN = INPUT_EVENT.pack(0, 0, 0, 0, 0)


def raw(code, value):
    return INPUT_EVENT.pack(7, 9, 1, code, value)


def tap(*codes):
    *mods, key = codes
    return b"".join(raw(m, 1) for m in mods) + raw(key, 1) + raw(key, 0) + b"".join(raw(m, 0) for m in reversed(mods))


class Input(Native):
    def pair(self, keyboard=None, w=80, h=24):
        a = Translator(w, h, keyboard)
        self.addCleanup(a.close)
        return a, EvdevTranslator(w, h, keyboard)

    def same(self, pair, data, what=""):
        ours, theirs = (t.feed(data) for t in pair)
        if ours != theirs:
            at = next((i for i, (a, b) in enumerate(zip(ours, theirs)) if a != b), min(len(ours), len(theirs)))
            self.fail(f"{what}: event {at} is {ours[at:at + 2]}, not {theirs[at:at + 2]}")
        return ours


class TestSameAsPython(Input):
    def test_the_tables_are_the_ones_python_has(self):
        spec = importlib.util.spec_from_file_location("mklayouts", NATIVE.joinpath("mklayouts.py"))
        mk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mk)
        self.assertEqual(NATIVE.joinpath("layouts.s").read_text(), mk.text(), "run store/core/native/mklayouts.py")
        self.assertEqual(tuple(coreinput.CAPS), CAPS)

    def test_every_key_in_every_layout_with_every_modifier(self):
        held = [[m for i, m in enumerate((SHIFT, CTRL, ALT, ALTGR, META)) if n >> i & 1] for n in range(32)]
        for keyboard in (None, *(Settings(name) for name in LAYOUTS)):
            pair = self.pair(keyboard)
            for caps in (False, True):
                if caps:
                    self.same(pair, tap(CAPSLOCK))
                for mods in held:
                    codes = [c for c in range(256) if c not in MODS]
                    self.same(pair, b"".join(tap(*mods, c) for c in codes), (keyboard, caps, mods))

    def test_every_accent_with_every_key(self):
        for name, lay in LAYOUTS.items():
            pair = self.pair(Settings(name))
            dead = [(c, mods) for c in ROW_KEYS for level, mods in zip(lay.levels(c), ((), (SHIFT,), (ALTGR,)))
                    if level in keylayout.ACCENTS]
            for code, mods in dead:
                for after in ((), (SHIFT,), (ALTGR,), (CTRL,)):
                    self.same(pair, b"".join(tap(*mods, code) + tap(*after, k) for k in KEYS), (name, code, mods, after))

    def test_random_typing_and_moving(self):
        rng = random.Random(20261226)
        total = 0
        for keyboard in (None, *(Settings(rng.choice(list(LAYOUTS)), rng.choice(("off", "fast")), caps) for caps in CAPS * 5)):
            w, h = rng.choice(((80, 24), (1920, 1080), (1, 1), (16384, 16384)))
            pair = self.pair(keyboard, w, h)
            for _ in range(60):
                data = b""
                for _ in range(rng.randrange(1, 120)):
                    data += rng.choice((
                        lambda: raw(rng.choice(KEYS), rng.choice((0, 1, 1, 2))), lambda: raw(rng.choice(MODS), rng.choice((0, 1, 2))),
                        lambda: raw(rng.choice((0x110, 0x111, 0x112, 0x10F, 0x113)), rng.choice((0, 1, 2, -1))),
                        lambda: INPUT_EVENT.pack(0, 0, 2, rng.choice((0, 1, 8, 6)), rng.choice((-3, 5, 400, -2 ** 31, 2 ** 31 - 1))),
                        lambda: SYN,
                        lambda: INPUT_EVENT.pack(0, 0, rng.choice((0, 1, 1, 2, 4, 65535)), rng.randrange(1 << 16), rng.randrange(-3, 4))))()
                total += len(self.same(pair, data, keyboard))
                if keyboard and rng.random() < .1:
                    new = Settings(rng.choice(list(LAYOUTS)), caps=rng.choice(CAPS))
                    for t in pair:
                        t.set_keyboard(new)
        self.assertGreater(total, 10000)

    def test_a_broken_record_at_the_end_and_a_long_read(self):
        pair = self.pair()
        self.assertEqual(self.same(pair, tap(30) + b"x" * 23), [{"type": "key", "key": "a"}])
        self.assertEqual(self.same(pair, b""), [])
        self.assertEqual(len(self.same(pair, tap(30) * 5000)), 5000)


class TestTerminal(Input):
    def pair(self):
        a = TerminalKeys()
        self.addCleanup(a.close)
        return a, KeyParser()

    def test_keys_and_sequences(self):
        pair = self.pair()
        self.assertEqual([e.get("key") for e in self.same(pair, b"a\r\n\t\x7f\x08\x01\x1b\x1b[A\x1bOB\x1b[1;5C\x1b[3~\x1b[5;2~\x03\x11")],
                         ["a", "enter", "enter", "tab", "backspace", "backspace", "ctrl-a", "escape", "up", "down", "right", "delete",
                          "pageup", "ctrl-c", None])
        self.assertEqual(self.same(pair, b"\x1b[<0;5;3M\x1b[<2;1;1m\x1b[<1;9;9M\x1b[<3;9;9M\x1b[<35;7;8M\x1b[<64;1;2M\x1b[<65;0;0M")[0],
                         {"type": "button", "button": "left", "pressed": True, "x": 4, "y": 2})
        for c in range(256):
            for data in (bytes([c]), b"\x1b" + bytes([c]) + b"q" * 40, b"\x1b[" + bytes([c]) + b"q" * 40, b"\x1bO" + bytes([c]) + b"q" * 40,
                         b"\x1b[12" + bytes([c]) + b"q" * 40, b"\x1b[<1;2;3" + bytes([c]) + b"q" * 40, b"\x1b[<" + bytes([c]) + b";2;3M" + b"q" * 40,
                         b"\x1b[" + bytes([c]) + b"~" + b"q" * 40):
                self.same(self.pair() if len(data) == 1 else pair, data, data)

    def test_a_sequence_cut_anywhere(self):
        for whole in (b"\x1b[<12;345;67Mz", b"\x1b[1;5Hz", b"\x1bOAz", "é日\U0001f600z".encode(), b"\x1b[" + b"1" * 40 + b"~z",
                      b"\x1b[<" + b"9" * 9 + b";1;1Mz", b"\x1b[<" + b"9" * 10 + b";1;1Mz", b"\x1b[<1;1;" + b"0" * 50 + b"Mz", b"\x1b" * 5):
            for size in range(1, len(whole)):
                pair = self.pair()
                for at in range(0, len(whole), size):
                    self.same(pair, whole[at:at + size], (whole, size))

    def test_text_that_is_and_is_not_utf8(self):
        pair = self.pair()
        starts = (b"", b"\xc2", b"\xdf", b"\xe0", b"\xe1", b"\xed", b"\xef", b"\xf0", b"\xf1", b"\xf4", b"\xe0\xa0", b"\xf0\x90", b"\xf0\x90\x80", b"\xf4\x8f\xbf")
        self.same(pair, b"".join(s + bytes([c]) + b"zzz" for s in starts for c in range(0x20, 256)
                                 if not (s == b"\xed" and 0xA0 <= c <= 0xBF)), "every next byte")
        for c in (*range(0x20, 0x3000), *range(0xD7F0, 0xD800), *range(0xE000, 0xE010), 0xFFFF, 0x10000, 0x10FFFF):
            self.same(pair, chr(c).encode(), c)

    def test_half_a_surrogate_pair_is_answered_at_once(self):
        ours, theirs = self.pair()                             # Python answers it with the next key
        for c in range(0xA0, 0xC0):
            self.assertEqual(ours.feed(bytes((0xED, c))), [{"type": "key", "key": "\ufffd\ufffd"}])
            self.assertEqual(ours.feed(b"z"), [{"type": "key", "key": "z"}])
            self.assertEqual(theirs.feed(bytes((0xED, c))) + theirs.feed(b"z"), [{"type": "key", "key": "\ufffd\ufffdz"}])

    def test_random_bytes(self):
        rng = random.Random(5)
        pieces = (b"\x1b", b"\x1b[", b"\x1bO", b"\x1b[<", b";", b"1", b"35", b"M", b"m", b"~", b"A", b"\x03", b"\x11", b"\xf0\x9f\x98\x80", b"\xe2\x82", b"\xff")
        for _ in range(60):
            pair = self.pair()
            for _ in range(60):
                self.same(pair, b"".join(rng.choice(pieces) if rng.random() < .8 else rng.randbytes(2).replace(b"\xed", b"\xee")
                                         for _ in range(rng.randrange(25))))

    def test_the_session_uses_it_and_closes_it(self):
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        d = devices.TerminalDevices(mock.Mock(in_fd=r), cell_to_pixels=True)
        self.assertIsInstance(d.parser, TerminalKeys)
        os.write(w, b"\x1b[<0;5;3M")
        self.assertEqual(d.read(r), [{"type": "button", "button": "left", "pressed": True, "x": 4, "y": 4}])
        proc = d.parser._proc
        d.close()
        self.assertIsNotNone(proc.poll())


class TestTheHelper(Input):
    def test_ctrl_q_always_gets_out_and_ctrl_c_never_does(self):
        for name, lay in LAYOUTS.items():
            q, c = (next(k for k in ROW_KEYS if lay.levels(k)[0] == ch) for ch in "qc")
            for ctrl in (CTRL, 97):
                t, _ = self.pair(Settings(name))
                self.assertEqual(t.feed(tap(ctrl, q)), [{"type": "interrupt"}], name)
                self.assertEqual([e["key"] for mods in ((), (ALT,), (META,), (ALT, SHIFT, META), (SHIFT,)) for e in t.feed(tap(ctrl, *mods, c))],
                                 ["ctrl-c"] * 4 + ["ctrl-shift-c"], name)

    def test_it_can_only_read_write_and_exit(self):
        t, _ = self.pair()
        t.feed(b"")
        with open(f"/proc/{t._proc.pid}/status") as f:
            self.assertIn("Seccomp:\t1\n", f.read())

    @unittest.skipUnless(os.geteuid() == 0, "reads another process's memory")
    def test_no_typed_key_is_left_in_its_memory(self):
        t, _ = self.pair(Settings("french"))
        records = INPUT_EVENT.pack(0x1122334455667788, 5, 1, 30, 1) * 9
        self.assertEqual(t.feed(records), [{"type": "key", "key": "q", "plain": "a"}] * 9)
        with open(f"/proc/{t._proc.pid}/maps") as maps, open(f"/proc/{t._proc.pid}/mem", "rb", 0) as mem:
            for line in maps:
                lo, hi = (int(x, 16) for x in line.split()[0].split("-"))
                if "rw" in line.split()[1]:
                    mem.seek(lo)
                    part = mem.read(hi - lo)
                    self.assertFalse(b'"key":"q' in part or b'"plain":"a' in part)
                    self.assertFalse(struct.pack("<Q", 0x1122334455667788) in part)

    def run_raw(self, data, size=("80", "24")):
        r = subprocess.run([str(self.exe), "input", *size], input=data, capture_output=True, timeout=20)
        return r.returncode, r.stdout

    @staticmethod
    def request(command, body):
        return struct.pack("<II", len(body), command) + body

    def test_wrong_requests_end_it(self):
        good = self.request(1, tap(30))
        answer = b'[{"type":"key","key":"a"}]'
        self.assertEqual(self.run_raw(good), (126, struct.pack("<I", len(answer)) + answer))      # 126: the pipe closed
        for command, body in ((0, b""), (4, b""), (1, b"x"), (1, tap(30)[:-1]), (1, tap(30) + b"x"), (2, b""), (2, bytes(3)), (2, bytes(5)),
                              (2, bytes((12, 0, 0, 0))), (2, bytes((255, 0, 0, 0))), (2, bytes((0, 2, 0, 0))), (2, bytes((0, 0, 4, 0))),
                              (2, bytes((0, 0, 0, 1)))):
            self.assertEqual(self.run_raw(self.request(command, body) + good), (126, b""), (command, body[:9]))
        self.assertEqual(self.run_raw(self.request(1, SYN * 2730))[1], b"\2\0\0\0[]")
        self.assertEqual(self.run_raw(self.request(1, SYN * 2731)), (126, b""))
        for size in (("0", "1"), ("1", "0"), ("16385", "1"), ("1", "16385"), ("-1", "1"), ("a", "1"), ("", "1"), ("1",), ("1", "1", "1")):
            r = subprocess.run([str(self.exe), "input", *size], capture_output=True, stdin=subprocess.DEVNULL)
            self.assertEqual((r.returncode, r.stderr), (126, b"kos-core: refused\n"), size)

    def test_random_bytes_never_crash_it(self):
        rng = random.Random(4)
        for _ in range(150):
            body = bytearray(rng.randbytes(24 * 40))
            for at in range(16, len(body), 24):                      # mostly types it knows
                body[at:at + 2] = struct.pack("<H", rng.choice((0, 1, 1, 1, 2, rng.randrange(65536))))
                if rng.random() < .8:
                    body[at + 3] = rng.choice((0, 0, 1))
                    body[at + 4:at + 8] = struct.pack("<i", rng.choice((0, 1, 2)))
            keyboard = self.request(2, bytes((rng.randrange(12), rng.randrange(2), rng.randrange(4), 0)))
            code, out = self.run_raw(keyboard + self.request(1, bytes(body)))
            self.assertEqual(code, 126)
            self.assertIsInstance(json.loads(out[10:]), list)

    def test_a_dead_or_lying_helper_is_an_error(self):
        t, _ = self.pair()
        os.kill(t._proc.pid, signal.SIGKILL)
        for _ in range(2):
            with self.assertRaises(InputError):
                t.feed(tap(30))
        fake = self.tmp.joinpath("bin")
        fake.mkdir()
        with mock.patch.object(corelaunch, "COREBIN", fake):
            exe = fake.joinpath("kos-core")
            for body in ("printf '\\377\\377\\377\\377'; sleep 1", "printf '\\2\\0\\0\\0]['; sleep 1", "printf '\\2\\0'"):
                exe.write_text(f"#!/bin/sh\n{body}\n")
                exe.chmod(0o755)
                t = Translator(8, 8)
                with self.assertRaises(InputError, msg=body):
                    t.feed(tap(30))


class TestDevices(Input):
    """EvdevDevices with pipes in place of /dev/input, which this machine may not have."""

    def open(self, refuse=(), **kw):
        self.grabbed = []

        def fake_open(this, path):
            if path in refuse:
                raise devices.DeviceError("already grabbed")
            r, w = os.pipe()
            self.addCleanup(os.close, w)
            os.set_blocking(r, False)
            this._fds.append(r)
            self.grabbed.append((r, w))
        with mock.patch.object(devices, "find_evdev", return_value=["/dev/input/event0", "/dev/input/event1"]), \
                mock.patch.object(EvdevDevices, "_open", fake_open):
            return EvdevDevices(80, 24, **kw)

    def test_a_key_goes_through_the_assembly(self):
        d = self.open(keyboard=Settings("german"))
        self.assertIsInstance(d.tr, Translator)
        self.assertTrue(d.reads_us_for_passwords)
        r, w = self.grabbed[0]
        os.write(w, tap(21))
        self.assertEqual(d.read(r), [{"type": "key", "key": "z", "plain": "y"}])
        d.set_keyboard(Settings("us"))
        os.write(w, tap(21))
        self.assertEqual(d.read(r), [{"type": "key", "key": "y"}])
        proc = d.tr._proc
        d.close()
        self.assertIsNotNone(proc.poll())

    def test_a_keyboard_someone_else_has_leaves_nothing_open(self):
        with self.assertRaises(devices.DeviceError):
            self.open(refuse=("/dev/input/event1",))
        with self.assertRaises(OSError):
            os.fstat(self.grabbed[0][0])

    def test_missing_where_it_is_required_takes_no_keyboard(self):
        empty = self.tmp.joinpath("empty")
        empty.mkdir()
        empty.joinpath("required").touch()
        with mock.patch.object(corelaunch, "COREBIN", empty), self.assertRaisesRegex(InputError, "missing"):
            self.open()
        self.assertEqual(self.grabbed, [])

    def test_python_does_it_where_kos_core_is_not_built(self):
        with mock.patch.object(corelaunch, "available", return_value=False):
            d = self.open()
        self.assertIsInstance(d.tr, EvdevTranslator)
        d.close()


if __name__ == "__main__":
    unittest.main()
