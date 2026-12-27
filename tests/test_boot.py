"""What stopped a built image from booting to a usable desktop, found by booting one in QEMU (2026-12-26). Each
test is one of those faults. None of this replaces a boot: these run without a virtual machine."""
import argparse
import os
import pty
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import cli, desktop, devices, display, init  # noqa: E402
from kos.lang import interpret  # noqa: E402

TOOLS = ("busybox", "cryptsetup", "blkid", "cpio", "ldd")
MOUSE = """I: Bus=0003 Vendor=0627 Product=0001 Version=0001
N: Name="QEMU QEMU USB Mouse"
H: Handlers=event2
B: EV=17
B: KEY=70000 0 0 0 0
B: REL=903
"""
KEYBOARD = """I: Bus=0011 Vendor=0001 Product=0001 Version=ab41
N: Name="AT Translated Set 2 keyboard"
H: Handlers=sysrq kbd event0
B: EV=120013
B: KEY=402000000 3803078f800d001 feffffdfffefffff fffffffffffffffe
"""
WHEEL_KEYBOARD = KEYBOARD.replace("event0", "event3").replace("EV=120013", "EV=120017") + "B: REL=140\n"
POWER_BUTTON = """N: Name="Power Button"
H: Handlers=kbd event1
B: EV=3
B: KEY=10000000000000 0
"""


@unittest.skipUnless(all(map(shutil.which, TOOLS)), "needs " + ", ".join(TOOLS))
class TestInitramfs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        out = Path(cls.tmp.name, "initramfs.gz")
        subprocess.run([str(ROOT / "boot/mkinitramfs.sh"), str(out)], check=True, stdout=subprocess.DEVNULL)
        raw = subprocess.run(["gzip", "-dc", str(out)], check=True, capture_output=True).stdout
        listing = subprocess.run(["cpio", "-itv", "--quiet"], input=raw, check=True, capture_output=True, text=False)
        cls.files = {}
        for line in listing.stdout.decode().splitlines():
            words = line.split(" -> ")[0].split()
            cls.files["/" + words[-1].lstrip("./")] = words[0]

    def test_every_library_and_the_loader_may_be_executed(self):
        libs = [f for f in self.files if ".so" in f]
        self.assertTrue(libs)
        self.assertEqual([f for f in libs if self.files[f][3] != "x"], [])

    def test_blkid_is_the_real_one(self):
        self.assertEqual(self.files["/sbin/blkid"][0], "-")          # a file of its own, not a link to busybox
        self.assertNotIn("/bin/blkid", self.files)

    def test_the_library_threads_need_is_there(self):
        libc = [f for f in self.files if f.endswith("/libc.so.6")]
        if not libc:
            self.skipTest("not glibc")
        self.assertIn(str(Path(libc[0]).parent / "libgcc_s.so.1"), self.files)


class TestPreboot(unittest.TestCase):
    def unlock(self, code):
        """The password loop of the pre-boot script, with a cryptsetup that always ends with ``code``."""
        text = (ROOT / "boot/initramfs/init").read_text()
        loop = text[text.index("attempt=1\n"):text.index("[ -b /dev/mapper/kosroot ]")]
        return subprocess.run(["sh", "-c", f"cryptsetup() {{ return {code}; }}; sleep() {{ :; }}; dev=x\n{loop}\necho end"],
                              capture_output=True, text=True).stdout

    def test_only_a_wrong_password_is_called_one(self):
        self.assertEqual(self.unlock(2).count("Wrong password."), 3)
        crashed = self.unlock(134)
        self.assertNotIn("Wrong password", crashed)
        self.assertEqual(crashed.count("cryptsetup error 134"), 3)
        self.assertEqual(self.unlock(0), "end\n")


class TestInit(unittest.TestCase):
    def test_the_kernel_module_can_be_seen(self):
        from kos.kernel import SECURITYFS
        targets = [m[1] for m in init.MOUNTS]
        self.assertIn(str(SECURITYFS.parent), targets)
        self.assertLess(targets.index("/sys"), targets.index(str(SECURITYFS.parent)))

    def test_a_folder_that_cannot_be_made_does_not_stop_pid_1(self):
        with mock.patch.object(init.os, "makedirs", side_effect=PermissionError(1, "no")), \
                mock.patch.object(init, "_libc") as libc, mock.patch("builtins.print"):
            init.mount_all()
        libc.mount.assert_not_called()

    def test_only_the_named_devices_are_given_to_the_owner(self):
        with tempfile.TemporaryDirectory() as d:
            dev = Path(d)
            (dev / "input").mkdir()
            for name in ("fb0", "input/event0", "input/event12", "vda", "mem", "input/mice"):
                (dev / name).touch()
            os.symlink("vda", dev / "input/event9")             # a link is not followed
            real, given = os.lstat, []

            def lstat(p, **kw):
                st = real(p, **kw)
                return st if stat.S_ISLNK(st.st_mode) else mock.Mock(st_mode=stat.S_IFCHR | 0o600)
            with mock.patch.object(init.os, "lstat", lstat), \
                    mock.patch.object(init.os, "chown", lambda p, u, g, follow_symlinks: given.append((p.name, u, g))):
                init.give_devices(dev, 1000)
            self.assertEqual(given, [("fb0", 0, 1000), ("event0", 0, 1000), ("event12", 0, 1000)])
            self.assertEqual(stat.S_IMODE(real(dev / "fb0").st_mode), 0o660)
            given.clear()
            with mock.patch.object(init.os, "chown", lambda *a, **k: given.append(a)):
                init.give_devices(dev, 1000)                    # ordinary files under those names: left alone
            self.assertEqual(given, [])


class TestDevices(unittest.TestCase):
    ALL = "\n".join((KEYBOARD, POWER_BUTTON, MOUSE, WHEEL_KEYBOARD))

    def test_a_mouse_is_found_without_a_mouse0_handler(self):
        self.assertEqual(devices.find_evdev("mouse", self.ALL), ["/dev/input/event2"])

    def test_a_keyboard_with_a_wheel_is_a_keyboard(self):
        self.assertEqual(devices.find_evdev("keyboard", self.ALL), ["/dev/input/event0", "/dev/input/event3"])


class TestScreen(unittest.TestCase):
    def test_a_terminal_that_is_not_the_machines_own_is_not_taken_for_it(self):
        a, b = pty.openpty()
        self.addCleanup(os.close, a)
        self.addCleanup(os.close, b)
        self.assertFalse(display.on_vt(b))

    def test_the_kernel_is_asked_and_not_the_name(self):
        with mock.patch.object(display.fcntl, "ioctl", return_value=bytes(4)), \
                mock.patch.object(os, "ttyname", return_value="/dev/console"):
            self.assertTrue(cli._on_console_vt())


class TestLineShell(unittest.TestCase):
    def test_a_full_command_is_taken_as_it_is(self):
        self.assertEqual(interpret("kos desktop install").argv, ("desktop", "install"))
        self.assertEqual(interpret('KOS pack "my app" -o a.kapp').argv, ("pack", "my app", "-o", "a.kapp"))
        self.assertEqual(interpret("kos").argv, ("help",))
        self.assertEqual(interpret('kos "x').kind, "unknown")
        self.assertEqual(interpret("kosher food").kind, "unknown")
        self.assertEqual(interpret("kos://web").argv, ("open", "kos://web"))

    def test_nothing_in_it_reaches_another_shell(self):
        self.assertEqual(interpret("kos list; rm -rf / $(id)").argv, ("list;", "rm", "-rf", "/", "$(id)"))

    def test_the_assistant_can_be_turned_on(self):
        seen = {}
        with mock.patch("kos.lang.run_shell", lambda *a, **k: seen.update(k) or 0), \
                mock.patch("kos.quickai.Assistant.switch", lambda self, on: seen.update(switched=on)):
            cli.cmd_line(argparse.Namespace(explain=False, ai=True), None)
        self.assertIsNotNone(seen["assistant"])
        self.assertTrue(seen["switched"])


class TestImage(unittest.TestCase):
    def test_the_image_holds_every_app_the_desktop_is_made_of(self):
        mk = (ROOT / "image/mkimage.sh").read_text()
        copied = [p for p in ("apps", "store/apps") if f'cp -r "$repo/{p}"' in mk]
        for name in desktop.SYSTEM_APPS + desktop.FUNCTION_APPS:
            self.assertTrue(any((ROOT / p / name / "manifest.json").is_file() for p in copied), name)


if __name__ == "__main__":
    unittest.main()
