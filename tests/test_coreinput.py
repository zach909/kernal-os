"""kos-core input (store/core/native/input.s) against kos/devices.py's EvdevTranslator, and against attacks."""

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
from kos.coreinput import InputError, Translator
from kos.devices import _NAMED, _US, INPUT_EVENT, EvdevDevices, EvdevTranslator
from kos.keylayout import CAPS, LAYOUTS, Settings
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


class TestTheHelper(Input):
    def test_ctrl_c_always_gets_out(self):
        for name, lay in LAYOUTS.items():
            code = next(c for c in ROW_KEYS if lay.levels(c)[0] == "c")
            for mods in ((CTRL,), (97,), (CTRL, SHIFT), (CTRL, ALT), (CTRL, META), (CTRL, ALT, SHIFT, META)):
                t, _ = self.pair(Settings(name))
                self.assertEqual(t.feed(tap(*mods, code)), [{"type": "interrupt"}], (name, mods))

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
        for command, body in ((0, b""), (3, b""), (1, b"x"), (1, tap(30)[:-1]), (1, tap(30) + b"x"), (2, b""), (2, bytes(3)), (2, bytes(5)),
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
