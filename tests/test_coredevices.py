"""kos-core devices and kos-core screen (store/core/native/devices.s, draw.s): opening the real keyboards, mice and
display, against the Python that is the fallback, and against attacks.

A test machine has none of these, so tests/fakedev.py answers for them: pipes for the input devices, an ordinary
file for the display. For the Python side the same answers are given by patching ``open`` and ``ioctl``."""

import errno
import fcntl
import json
import os
import random
import select
import signal
import struct
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

from kos import coredraw, coreinput, corelaunch, devices, display, keylayout
from kos.coredraw import DrawError
from kos.coreinput import InputError
from kos.devices import INPUT_EVENT, DeviceError, EvdevDevices, find_evdev
from kos.display import FbdevBackend, GraphicalSurface, Modal
from kos.keylayout import Settings
from tests.test_boot import KEYBOARD, MOUSE, POWER_BUTTON, WHEEL_KEYBOARD
from tests.test_corelaunch import Native

LIST = "/proc/bus/input/devices"
GRAB, REPEAT = hex(devices.EVIOCGRAB), hex(devices.EVIOCSREP)
SYN = INPUT_EVENT.pack(0, 0, 0, 0, 0)
RED = 0xFF0000


def record(kind, code, value):
    return INPUT_EVENT.pack(7, 9, kind, code, value)


def key(code, value=1):
    return record(1, code, value)


class Fake(Native):
    def setUp(self):
        super().setUp()
        self.events = self.tmp.joinpath("input")
        self.events.mkdir()
        self.log = self.tmp.joinpath("log")
        self.config = {"open": {LIST: str(self.tmp.joinpath("list")), "/dev/input/": f"{self.events}/"}, "ioctl": {}, "log": str(self.log)}
        fake = self.tmp.joinpath("bin")
        fake.mkdir()
        exe = fake.joinpath("kos-core")
        exe.write_text(f"#!/bin/sh\nexec {sys.executable} -I {Path(__file__).with_name('fakedev.py')} {self.tmp}/config {self.exe} \"$@\"\n")
        exe.chmod(0o755)
        p = mock.patch.object(corelaunch, "COREBIN", fake)
        p.start()
        self.addCleanup(p.stop)
        self.pipes = {}
        self.save()

    def save(self):
        self.tmp.joinpath("config").write_text(json.dumps(self.config))

    def has(self, *blocks, text=None):
        """These are the devices of the machine. Each can be written to, and be taken once."""
        text = "\n".join(blocks) if text is None else text
        self.tmp.joinpath("list").write_text(text, encoding="utf-8")
        for name in {t for t in text.split() for t in [t.removeprefix("Handlers=")] if t.startswith("event") and t[5:].isdigit()}:
            if name not in self.pipes:
                os.mkfifo(self.events.joinpath(name))
                self.pipes[name] = os.open(self.events.joinpath(name), os.O_RDWR | os.O_NONBLOCK)
                self.addCleanup(lambda n=name: os.close(self.pipes[n]) if self.pipes.get(n) is not None else None)
            self.config["ioctl"].setdefault(f"/dev/input/{name}", {GRAB: 0, REPEAT: 0})
        self.save()

    def unplug(self, name):
        os.close(self.pipes[name])
        self.pipes[name] = None

    def asked(self, *what):
        """What the program asked the kernel for, as [name, request, value]."""
        found = [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []
        return [row[1:] for row in found if row[0] in what]

    def core_pid(self):
        return self.asked("pid")[-1][0]

    def both(self):
        """Run what follows twice: with kos-core, then with the Python version on the same stand-ins."""
        yield "kos-core"
        real_open, real_ioctl, names = os.open, fcntl.ioctl, {}

        def fake_open(path, *a, **kw):
            answer = self.config["open"].get(str(path))
            folder, _, name = str(path).rpartition("/")
            if answer is None and f"{folder}/" in self.config["open"]:
                answer = self.config["open"][f"{folder}/"] + name
            if answer is None:
                return real_open(path, *a, **kw)
            if isinstance(answer, int):
                raise OSError(answer, os.strerror(answer), path)
            fd = real_open(answer, *a, **kw)
            names[fd] = path
            return fd

        def fake_ioctl(fd, what, arg=0):
            answer = self.config["ioctl"].get(names.get(fd, "tty"), {}).get(hex(what), errno.ENOTTY)
            if isinstance(answer, str):
                return bytes.fromhex(answer)
            if answer:
                raise OSError(answer, os.strerror(answer))
            self.python_asked.append([names.get(fd, "tty"), hex(what), arg if isinstance(arg, int) else arg.hex()])
            return 0
        self.python_asked = []
        with mock.patch.object(corelaunch, "available", return_value=False), mock.patch.object(os, "open", fake_open), \
                mock.patch.object(fcntl, "ioctl", fake_ioctl), \
                mock.patch.object(devices, "find_evdev", lambda kind: find_evdev(kind, self.tmp.joinpath("list").read_text())):
            yield "python"


class TestDevices(Fake):
    def open(self, w=80, h=24, keyboard=None):
        d = EvdevDevices(w, h, keyboard)
        self.addCleanup(d.close)
        return d

    def type(self, name, *records):
        os.write(self.pipes[name], b"".join(records))

    def next(self, d):
        """The events of everything that has some now."""
        ready = select.select(d.fds(), [], [], 10)[0]
        self.assertTrue(ready, "no events")
        return [ev for fd in ready for ev in d.read(fd)]

    def test_keys_and_mouse_from_the_real_devices(self):
        self.has(KEYBOARD, POWER_BUTTON, MOUSE, WHEEL_KEYBOARD)
        for who in self.both():
            with self.subTest(who):
                d = self.open()
                self.assertEqual(d.keyboards.taken, ["/dev/input/event0", "/dev/input/event3"])
                self.type("event0", key(30), SYN, key(30, 0))
                self.assertEqual(self.next(d), [{"type": "key", "key": "a"}])
                self.type("event3", key(42), key(30))                       # shift on one keyboard counts on the other
                self.assertEqual(self.next(d), [{"type": "key", "key": "A"}])
                self.type("event0", key(30), key(30, 2))
                self.assertEqual(self.next(d), [{"type": "key", "key": "A"}] * 2)
                self.type("event2", record(2, 0, 5), SYN)
                self.assertFalse(select.select(d.fds(), [], [], .2)[0])     # nobody allowed the mouse
                self.assertEqual(os.read(os.open(f"/proc/self/fd/{self.pipes['event2']}", os.O_RDONLY | os.O_NONBLOCK), 99)[-24:], SYN)
                self.assertEqual(d.boot_mouse(), "/dev/input/event2")
                self.assertEqual(d.boot_mouse(), "/dev/input/event2")       # twice is once
                self.type("event2", record(2, 0, 5), record(2, 1, -3), SYN, key(0x110), key(0x110, 0), record(2, 8, 1))
                at = {"x": 45, "y": 9}
                self.assertEqual(self.next(d), [{"type": "pointer", **at}, {"type": "button", "button": "left", "pressed": True, **at},
                                                {"type": "button", "button": "left", "pressed": False, **at}, {"type": "scroll", "dy": -1, **at}])
                # a keyboard has a wheel, which turns where the mouse is, but it is no mouse
                self.type("event3", record(2, 0, 9), SYN, key(0x110), key(0x111), key(0x112), record(2, 8, 2), key(42, 0), key(48))
                self.assertEqual(self.next(d), [{"type": "scroll", "dy": -2, **at}, {"type": "key", "key": "b"}])
                self.type("event0", key(29), key(16))
                self.assertEqual(self.next(d), [{"type": "interrupt"}])
                d.close()

    def test_each_one_is_taken_and_only_to_read(self):
        self.has(KEYBOARD, MOUSE, WHEEL_KEYBOARD)
        d = self.open()
        self.assertEqual(self.asked("open"), [[LIST, 0]] + [[f"/dev/input/event{n}", os.O_NONBLOCK | os.O_CLOEXEC] for n in (0, 3)])
        self.assertEqual(self.asked("ioctl"), [[f"/dev/input/event{n}", GRAB, 1] for n in (0, 3)])
        d.boot_mouse()
        self.assertEqual(self.asked("ioctl")[2:], [["/dev/input/event2", GRAB, 1]])
        self.assertNotIn("/dev/input", " ".join(os.readlink(f"/proc/self/fd/{n}") for n in os.listdir("/proc/self/fd") if os.path.islink(f"/proc/self/fd/{n}")))

    def test_which_devices_are_which(self):
        rng = random.Random(20261230)
        bits = lambda n: " ".join(f"{rng.getrandbits(64) & rng.getrandbits(64) if rng.random() < .8 else 0:x}" for _ in range(n))
        found = 0
        for turn in range(60):
            blocks = []
            for n in range(rng.randrange(7)):
                handlers = [h for h in ("sysrq", "kbd", "mouse0", "js0", "leds", "kbdx", "eventual", "event") if rng.random() < .5]
                handlers.insert(rng.randrange(len(handlers) + 1), f"event{turn * 7 + n}")
                if rng.random() < .1:
                    handlers.pop()
                if rng.random() < .1:
                    handlers.append("event999")
                lines = ["I: Bus=0011 Vendor=0001", f'N: Name="B: EV=3 {rng.choice("aé")} H: Handlers=event998"', "P: Phys=", f"H: Handlers={' '.join(handlers)} "]
                rest = ["B: PROP=0", f"B: EV={rng.choice((3, 5, 7, 0x17, 0x120013)):x}", f"B: KEY={bits(rng.choice((1, 4, 5, 6, 12)))}"]
                rest += [f"B: REL={rng.choice((0, 1, 2, 3, 0x103, 0x1943, 0x100)):x}"] if rng.random() < .8 else []
                rng.shuffle(rest)
                blocks.append("\n".join(lines + rest) + "\n")
            text = "\n".join(blocks) + rng.choice(("", "\n", "\n\n"))
            self.has(text=text if rng.random() < .9 else text.rstrip("\n"))
            for kind in ("keyboard", "mouse"):
                want = [p for p in find_evdev(kind, self.tmp.joinpath("list").read_text())]
                if "/dev/input/eventual" in want or "/dev/input/event" in want:
                    continue                                                # the kernel has no such names; Python takes them
                try:
                    d = coreinput.Devices(kind, 9, 9)
                    got = d.taken
                    d.close()
                except OSError as e:
                    self.assertEqual(e.errno, errno.ENODEV)
                    got = []
                self.assertEqual(got, want, text)
                found += len(got)
        self.assertGreater(found, 40)

    def test_what_cannot_be_opened(self):
        for blocks, answers, busy, want in (((POWER_BUTTON, MOUSE), {}, None, "no keyboard found"), ((), {}, None, "no keyboard found"),
                                            ((KEYBOARD, WHEEL_KEYBOARD), {}, "event3", "event3 is already grabbed by someone else"),
                                            ((KEYBOARD, WHEEL_KEYBOARD), {"/dev/input/event3": errno.EACCES}, None, "Permission denied.*event3")):
            self.has(*blocks)
            self.config["open"].update(answers)
            if busy:
                self.config["ioctl"][f"/dev/input/{busy}"][GRAB] = errno.EBUSY
            self.save()
            for who in self.both():
                with self.subTest(who, want=want), self.assertRaisesRegex(DeviceError, want):
                    self.open()
            if busy:
                self.config["ioctl"][f"/dev/input/{busy}"][GRAB] = 0
        self.config["open"] = {"/dev/input/": f"{self.events}/", LIST: errno.ENOENT}
        self.save()
        with self.assertRaisesRegex(DeviceError, "No such file.*input/devices"):
            self.open()

    def test_only_a_name_with_a_number_is_opened(self):
        for name in ("eventual", "event", "event1x", "event/../../../etc/shadow", "event12345678", "xevent1"):
            self.has(KEYBOARD.replace("event0", name), WHEEL_KEYBOARD)
            self.assertEqual(coreinput.Devices("keyboard", 9, 9).taken, ["/dev/input/event3"], name)

    def test_a_program_that_could_not_take_all_ends_by_itself(self):
        self.has(KEYBOARD, WHEEL_KEYBOARD)
        self.config["ioctl"]["/dev/input/event3"][GRAB] = errno.EBUSY
        self.save()
        p = subprocess.Popen([str(corelaunch.binary()), "devices", "keyboard", "9", "9"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.stdin.close)
        self.addCleanup(p.kill)
        p.stdin.write(bytes((255, 0, 0, 0)) + bytes(8))
        p.stdin.flush()                                                             # and it stays open
        self.assertEqual(p.wait(10), 126)
        self.assertEqual(p.stdout.read()[4:], b'["busy","/dev/input/event3"]')

    def test_nothing_is_said_when_nothing_happened(self):
        self.has(KEYBOARD)
        d = self.open()
        self.type("event0", SYN, key(30, 0), SYN)
        self.assertFalse(select.select(d.fds(), [], [], .3)[0])

    def test_a_refusal_leaves_nothing_taken(self):
        self.has(KEYBOARD, WHEEL_KEYBOARD)
        self.config["ioctl"]["/dev/input/event3"][GRAB] = errno.EBUSY
        self.save()
        with self.assertRaises(DeviceError):
            self.open()
        with self.assertRaises(ProcessLookupError):
            for _ in range(200):
                os.kill(self.core_pid(), 0)
                time.sleep(.01)

    def test_no_mouse_and_then_one(self):
        self.has(KEYBOARD)
        for who in self.both():
            with self.subTest(who):
                self.has(KEYBOARD)
                d = self.open()
                with self.assertRaisesRegex(DeviceError, "no mouse found"):
                    d.boot_mouse()
                self.type("event0", key(30))
                self.assertEqual(self.next(d), [{"type": "key", "key": "a"}])       # the keyboard goes on
                self.has(KEYBOARD, MOUSE)
                self.assertEqual(d.boot_mouse(), "/dev/input/event2")
                d.close()

    def test_the_owners_layout_and_repeat(self):
        self.has(KEYBOARD, WHEEL_KEYBOARD)
        self.config["ioctl"]["/dev/input/event0"][REPEAT] = errno.ENOSYS                   # one that has none of its own
        self.save()
        for who in self.both():
            with self.subTest(who):
                self.log.unlink(missing_ok=True)
                d = self.open(keyboard=Settings("german", "slow"))
                self.assertTrue(d.reads_us_for_passwords)
                self.type("event0", key(21))
                self.assertEqual(self.next(d), [{"type": "key", "key": "z", "plain": "y"}])
                d.set_keyboard(Settings("us", "off", "ctrl"))
                self.assertFalse(d.reads_us_for_passwords)
                self.type("event3", key(21), key(21, 2), key(58), key(30))
                self.assertEqual(self.next(d), [{"type": "key", "key": "y"}, {"type": "key", "key": "ctrl-a"}])
                d.set_keyboard(Settings("us", "fast"))
                self.type("event3", key(58, 0), key(29, 0), key(21), key(21, 2))
                self.assertEqual([e["key"][-1] for e in self.next(d)], ["y", "y"])
                asked = self.asked("ioctl") if who == "kos-core" else self.python_asked
                times = [(name[-1], struct.unpack("<II", bytes.fromhex(v))) for name, what, v in asked if what == REPEAT]
                for n in "03" if who == "kos-core" else "3":                        # the refused one is not in Python's list
                    self.assertEqual([t for name, t in times if name == n], [keylayout.REPEAT_MS["slow"], keylayout.REPEAT_MS["fast"]])
                d.close()

    def test_new_settings_count_for_the_very_next_key(self):
        """Sent after the program saw that a keyboard has something, and before it has read it."""
        self.has(KEYBOARD, WHEEL_KEYBOARD)
        hold = self.tmp.joinpath("hold")
        self.addCleanup(lambda: hold.unlink(missing_ok=True))
        self.config["hold"] = str(hold)
        self.save()
        d = self.open(keyboard=Settings("us", "slow"))
        hold.touch()
        self.type("event0", key(30))
        until = time.monotonic() + 10
        while not self.asked("held"):
            self.assertLess(time.monotonic(), until)
            time.sleep(.01)
        d.set_keyboard(Settings("german", "fast"))
        self.type("event0", key(21))
        hold.unlink()
        self.assertEqual([e["key"] for e in self.next(d)], ["a", "z"])
        self.type("event3", key(21))                                        # and the program is still in step
        self.assertEqual([e["key"] for e in self.next(d)], ["z"])
        self.assertEqual([v for _, what, v in self.asked("ioctl") if what == REPEAT][-1],
                         struct.pack("<II", *keylayout.REPEAT_MS["fast"]).hex())
        d.close()

    def test_pulled_out(self):
        for who in self.both():
            with self.subTest(who):
                self.has(KEYBOARD, MOUSE, WHEEL_KEYBOARD)
                d = self.open()
                d.boot_mouse()
                self.unplug("event2")
                self.unplug("event3")
                self.type("event0", key(30))
                seen = []
                while not seen:
                    seen = self.next(d)
                self.assertEqual(seen, [{"type": "key", "key": "a"}])               # what is left still works
                self.unplug("event0")
                with self.assertRaises((InputError, DeviceError)):                  # the session ends, and gives all back
                    while True:
                        self.next(d)
                d.close()
                for name in list(self.pipes):
                    self.events.joinpath(name).unlink()
                self.pipes.clear()

    def test_missing_where_it_is_required_takes_no_keyboard(self):
        empty = self.tmp.joinpath("empty")
        empty.mkdir()
        empty.joinpath("required").touch()
        with mock.patch.object(corelaunch, "COREBIN", empty):
            with self.assertRaisesRegex(InputError, "missing"):
                self.open()
            with self.assertRaisesRegex(DrawError, "missing"):
                FbdevBackend()
        self.assertEqual(self.asked("open"), [])

    def test_closing_gives_them_back(self):
        self.has(KEYBOARD, MOUSE)
        d = self.open()
        first = self.core_pid()
        d.boot_mouse()
        pids = first, self.core_pid()
        d.close()
        for pid in pids:
            with self.assertRaises(ProcessLookupError):
                for _ in range(200):
                    os.kill(pid, 0)
                    time.sleep(.01)

    def test_it_ends_with_the_os_side(self):
        self.has(KEYBOARD)
        r = subprocess.run([str(corelaunch.binary()), "devices", "keyboard", "9", "9"], input=bytes((255, 0, 0, 0)) + bytes(8), capture_output=True, timeout=20)
        self.assertEqual((r.returncode, r.stdout[4:]), (126, b'["ok","/dev/input/event0"]'))

    def test_wrong_requests_and_command_lines(self):
        self.has(KEYBOARD)
        none, us = bytes((255, 0, 0, 0)) + bytes(8), bytes(12)
        for sent, opened in ((b"", False), (none[:11], False), (bytes((99, 0, 0, 0)) + bytes(8), False), (bytes((0, 2, 0, 0)) + bytes(8), False),
                             (bytes((0, 0, 4, 0)) + bytes(8), False), (bytes((0, 0, 0, 1)) + bytes(8), False), (none + us + none, True), (us + us[:5], True)):
            self.log.unlink(missing_ok=True)
            r = subprocess.run([str(corelaunch.binary()), "devices", "keyboard", "9", "9"], input=sent, capture_output=True, timeout=20)
            self.assertEqual((r.returncode, bool(r.stdout), bool(self.asked("open"))), (126, opened, opened), sent)
        for args in (("keyboard", "9"), ("keyboards", "9", "9"), ("", "9", "9"), ("mouse", "0", "9"), ("mouse", "9", "16385"), ("mouse", "9", "x"), ("mouse", "9", "9", "2"), ("mouse", "9", "9", "x"), ("mouse", "9", "9", "9", "9")):
            r = subprocess.run([str(self.exe), "devices", *args], input=none, capture_output=True, timeout=20)
            self.assertEqual((r.returncode, r.stdout), (126, b""), args)
            self.assertIn(b"refused", r.stderr)

    def test_it_can_only_read_write_wait_and_set_the_repeat(self):
        self.has(KEYBOARD)
        d = self.open()
        status = Path(f"/proc/{self.core_pid()}/status").read_text()
        self.assertIn("NoNewPrivs:\t1\n", status)
        self.assertIn("Seccomp:\t2\n", status)
        d.close()
        allowed = self.filter("devices_filter")
        self.assertEqual([nr for nr in range(600) if allowed(nr)], [0, 1, 7, 60, 219])
        self.assertEqual([what for what in (devices.EVIOCSREP, devices.EVIOCGRAB, 0x40084502, 0x5412, 0) if allowed(16, (3, what, 0, 0, 0, 0))], [devices.EVIOCSREP])
        self.assertFalse(allowed(0x40000000))
        self.assertFalse(allowed(0, arch=0x40000003))

    def test_keys_are_wiped(self):
        self.has(KEYBOARD)
        d = self.open()
        letters = [k for k in range(30, 39)]
        self.type("event0", *(key(k) for k in letters))
        self.assertEqual("".join(e["key"] for e in self.next(d)), "asdfghjkl")
        self.type("event0", key(48))
        self.assertEqual(self.next(d), [{"type": "key", "key": "b"}])              # by now the first ones must be gone
        pid = self.core_pid()
        if os.geteuid():
            self.skipTest("only root can look")
        time.sleep(.1)
        with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as mem:
            for l in maps:
                lo, hi = (int(x, 16) for x in l.split()[0].split("-"))
                if "rw" in l.split()[1]:
                    mem.seek(lo)
                    part = mem.read(hi - lo)
                    self.assertNotIn(b'"key":"', part)
                    self.assertNotIn(key(31)[:20], part)


class TestTheRealDisplay(Fake):
    def screen(self, w, h, stride, size=None, bits=32, tty=None):
        size = stride * h if size is None else size
        path = self.tmp.joinpath("fb0")
        path.write_bytes(b"\xee" * size)
        self.config["open"]["/dev/fb0"] = str(path)
        var = struct.pack("<7I", w, h, w, h, 0, 0, bits).ljust(160, b"\0")
        fix = (b"test".ljust(16, b"\0") + struct.pack("<QIIIIHHHHI", 0, size, 1, 2, 3, 4, 5, 6, 0, stride)).ljust(80, b"\0")
        self.config["ioctl"]["/dev/fb0"] = {hex(display.FBIOGET_VSCREENINFO): var.hex(), hex(display.FBIOGET_FSCREENINFO): fix.hex()}
        self.config["ioctl"]["tty"] = {} if tty is None else {hex(display.KDSETMODE): tty}
        self.save()
        return path

    def test_the_same_as_python_and_nothing_beside_the_picture(self):
        for w, h, pad in ((40, 30, 0), (40, 30, 64), (33, 7, 4), (1, 1, 0), (1, 50, 252), (1300, 90, 128), (5, 3, 2)):
            stride, seen = w * 4 + pad, []
            for who in self.both():
                path = self.screen(w, h, stride, stride * h + 100)
                s = GraphicalSurface(FbdevBackend(), status_in_frame=True, budget=10 ** 9)
                self.assertEqual((s.width, s.height), (w, h))
                s.set_status("ready")
                s.present({"ops": [["clear", "#102030"], ["rect", 1, 1, 9, 4, "#ff0000"], ["line", 0, h - 1, w - 1, 0, "#00ff00"]]})
                s.render()
                if w > 1000:
                    s.set_modal(Modal("Password", ["****"]))
                    s.render()
                self.assertEqual(s.backend.painter is not None, who == "kos-core")
                self.assertEqual(s.backend.fd is None, who == "kos-core")            # Python has not opened it
                s.close()
                seen.append(path.read_bytes())
            self.assertEqual(seen[0], seen[1], (w, h, pad))
            for y in range(h):
                self.assertEqual(seen[0][y * stride + w * 4:(y + 1) * stride], b"\xee" * pad)
            self.assertEqual(seen[0][h * stride:], b"\xee" * 100)
            self.assertNotEqual(seen[0][:4], b"\xee" * 4)

    def test_the_console_stops_drawing_and_gets_it_back(self):
        self.screen(8, 8, 32, tty=0)
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        with mock.patch.object(display.fcntl, "ioctl") as ioctl:
            b = FbdevBackend(tty_fd=r)
            ioctl.assert_not_called()                                    # the helper did that
            pid = self.core_pid()                                        # the kernel lets only our own session do it
            self.assertEqual(os.getsid(pid), os.getsid(0))
            self.assertNotEqual(os.getpgid(pid), os.getpgid(0))          # but Ctrl-C is not for it
            self.assertEqual(self.asked("ioctl")[-1], ["tty", hex(display.KDSETMODE), display.KD_GRAPHICS, os.readlink(f"/proc/self/fd/{r}")])
            b.close()
            ioctl.assert_called_once_with(r, display.KDSETMODE, display.KD_TEXT)
        kept = os.dup(0)                                                  # descriptor 0, as in a real session
        self.addCleanup(os.close, kept)
        os.dup2(r, 0)
        try:
            self.log.unlink()
            FbdevBackend(tty_fd=0).close()
        finally:
            os.dup2(kept, 0)
        self.assertEqual(self.asked("ioctl")[-1][-1], os.readlink(f"/proc/self/fd/{r}"))
        self.screen(8, 8, 32, tty=errno.EPERM)
        with mock.patch.object(display.fcntl, "ioctl") as ioctl, self.assertRaisesRegex(OSError, "console"):
            FbdevBackend(tty_fd=r)
        ioctl.assert_called_once_with(r, display.KDSETMODE, display.KD_TEXT)

    def test_a_display_it_cannot_use(self):
        for kw, want in (({"bits": 16}, "16bpp"), ({"bits": 24}, "24bpp"), ({"stride": 31}, "makes no sense"), ({"stride": 0}, "makes no sense"),
                         ({"w": 0}, "makes no sense"), ({"h": 0}, "makes no sense"), ({"w": 16385, "stride": 65540}, "makes no sense"), ({"h": 16385}, "makes no sense")):
            path = self.screen(**{"w": 8, "h": 8, "stride": 32, "size": 300, **kw})
            with self.assertRaisesRegex(OSError, want, msg=kw):
                FbdevBackend()
            self.assertEqual(path.read_bytes(), b"\xee" * 300)
        for what in (display.FBIOGET_VSCREENINFO, display.FBIOGET_FSCREENINFO):
            self.screen(8, 8, 32)
            self.config["ioctl"]["/dev/fb0"][hex(what)] = errno.EIO
            self.save()
            with self.assertRaisesRegex(OSError, "Input/output error.*fb0"):
                FbdevBackend()
        self.config["open"]["/dev/fb0"] = errno.EACCES
        self.save()
        with self.assertRaisesRegex(OSError, "Permission denied.*fb0"):
            FbdevBackend()

    def test_only_a_whole_request_reaches_it(self):
        def request(command, body):
            return struct.pack("<II", len(body), command) + body
        out = struct.pack("<IiiIIII", 1, -1, 0, 0, 0, 0, 0)
        fill = request(1, bytes(4) + coredraw.OP.pack(0, 0, 0, 0, 0, RED))
        size = struct.pack("<II", 8, 8)
        for sent, answers, want in (((), b"", b"\xee" * 256), ((fill,), bytes(4), b"\xee" * 256), ((fill, request(2, out + b"x")), bytes(4), b"\xee" * 256),
                                    ((fill, request(2, out)), bytes(8), struct.pack("<I", RED) * 64)):
            path = self.screen(8, 8, 32)
            r = subprocess.run([str(corelaunch.binary()), "screen", "-"], input=b"".join(sent), capture_output=True, timeout=20)
            self.assertEqual((r.returncode, r.stdout), (126, size + answers))
            self.assertEqual(path.read_bytes(), want)

    def test_it_can_only_read_write_and_exit_then(self):
        self.screen(8, 8, 32)
        b = FbdevBackend()
        self.addCleanup(b.close)
        self.assertIn("Seccomp:\t1\n", Path(f"/proc/{self.core_pid()}/status").read_text())
        self.assertEqual(self.asked("open"), [["/dev/fb0", os.O_RDWR | os.O_CLOEXEC]])
        self.assertIsNone(b.painter.output(1, "", None, None))                      # Python never has the picture
        os.kill(b.painter._proc.pid, signal.SIGKILL)
        with self.assertRaises(DrawError):
            b.painter.draw([])

    def test_wrong_command_lines(self):
        self.screen(8, 8, 32, tty=0)
        for args in ((), ("-", "1"), ("",), ("x",), ("-1",), ("--",)):
            r = subprocess.run([str(corelaunch.binary()), "screen", *args], input=b"", capture_output=True, timeout=20)
            self.assertEqual((r.returncode, r.stdout), (126, b""), args)


if __name__ == "__main__":
    unittest.main()
