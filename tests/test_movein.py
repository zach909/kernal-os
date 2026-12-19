"""Moving in from another system (kos/movein.py).
Run with: python3 -m unittest tests.test_movein

What is checked: every system in the reference has a map; a home is recognised; a whole drive is refused with
the homes to choose from; the password comes before anything on the old disk is read; files are copied as
data (0600, never executable), never overwritten, never through a link; system folders and settings are not
copied unless asked, and settings land in kos-staging; the source is never changed."""

import argparse
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from kos import movein  # noqa: E402
from kos.auth import AuthorizationDenied  # noqa: E402
from test_linkdev import Device  # noqa: E402

sys.path.insert(0, str(ROOT / "clients" / "kosync"))
from kosync import migrate as kosync_migrate  # noqa: E402


def tree(root: Path, files: dict) -> Path:
    for rel, data in files.items():
        p = root.joinpath(*rel.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return root


def snapshot(root: Path) -> dict:
    out = {}
    for dp, dns, fns in os.walk(root):
        for n in fns + dns:
            p = Path(dp, n)
            st = os.lstat(p)
            out[str(p.relative_to(root))] = (st.st_mode, st.st_size, st.st_mtime_ns,
                                             p.read_bytes() if stat.S_ISREG(st.st_mode) else b"")
    return out


class TestMaps(unittest.TestCase):
    def test_every_system_in_the_reference_is_there(self):
        self.assertEqual(set(movein.SOURCES), {"windows", "debian", "macos", "chromeos", "android", "ios"})
        for alias, name in (("Ubuntu", "debian"), ("iphone", "ios"), ("chromebook", "chromeos"), ("mac", "macos")):
            self.assertEqual(movein.source(alias).name, name)
        with self.assertRaises(movein.MoveInError):
            movein.source("os2")

    def test_reference_folders_are_mapped(self):
        def srcs(n):
            return {u.src for u in movein.SOURCES[n].user}
        self.assertTrue({"Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos", "AppData/Roaming"} <= srcs("windows"))
        self.assertTrue({"Desktop", "Documents", "Downloads", ".config", ".local/share"} <= srcs("debian"))
        self.assertTrue({"Desktop", "Documents", "Downloads", "Movies"} <= srcs("macos"))
        self.assertTrue({"Downloads", "Linux files", "Play files/DCIM"} <= srcs("chromeos"))
        self.assertTrue({"DCIM", "Download", "Documents", "Music", "Pictures"} <= srcs("android"))
        self.assertTrue({"DCIM", "On My iPhone/Downloads", "iCloud Drive/Documents"} <= srcs("ios"))
        system = " ".join(s.path for s in movein.SOURCES["windows"].system)
        for p in ("System32", "Program Files", "ProgramData"):
            self.assertIn(p, system)
        system = " ".join(s.path for s in movein.SOURCES["debian"].system)
        for p in ("/etc", "/usr/bin", "/var", "/tmp", "/opt", "/dev", "/root"):
            self.assertIn(p, system)

    def test_system_folders_are_never_a_user_folder(self):
        never = ("windows", "system32", "program files", "programdata", "etc", "usr", "bin", "sbin", "system",
                 "applications", "android/data", "android/obb", "appdata/local")
        for s in movein.SOURCES.values():
            for u in s.user:
                self.assertNotIn(u.src.casefold(), never, f"{s.name}: {u.src}")
                self.assertFalse(u.dest.startswith(("/", "..")), u.dest)

    def test_the_standard_folders_go_where_kosync_puts_them(self):
        # the client that runs on the old machine and this map must agree on the six standard folders
        for os_name in ("windows", "macos", "linux"):
            for role in ("documents", "pictures", "music", "videos", "downloads", "desktop"):
                there = kosync_migrate.default_dir(role, os_name, home=Path("/h")).name
                src = movein.source("debian" if os_name == "linux" else os_name)
                self.assertIn(there, {u.src for u in src.user}, f"{os_name}/{role}")

    def test_kosync_auto_takes_the_standard_folders_that_exist_and_no_links(self):
        with tempfile.TemporaryDirectory() as t:
            home = tree(Path(t), {"Documents/d": "d", "Movies/m": "m", "Library/Preferences/p": "p"})
            os.symlink(home.joinpath("Documents"), home.joinpath("Desktop"))
            got = kosync_migrate.auto_roots("macos", home)
            self.assertEqual(got, {"documents": home.joinpath("Documents"), "videos": home.joinpath("Movies")})

    def test_describe_says_never_copied_and_points_to_shortcuts(self):
        text = "\n".join(movein.describe(movein.SOURCES["windows"]))
        self.assertIn("never copied", text)
        self.assertIn("kos shortcuts show windows", text)


class TestLooking(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.t = Path(self.tmp.name)

    def test_guess_recognises_homes(self):
        win = tree(self.t.joinpath("w"), {"NTUSER.DAT": "x", "AppData/Roaming/a": "x", "Documents/d": "x"})
        droid = tree(self.t.joinpath("a"), {"DCIM/Camera/1.jpg": "x", "Android/data/x": "x", "Download/f": "x"})
        iphone = tree(self.t.joinpath("i"), {"DCIM/100APPLE/IMG_1.HEIC": "x", "iCloud Drive/Documents/d": "x"})
        self.assertEqual(movein.guess(win)[0], "windows")
        self.assertEqual(movein.guess(droid)[0], "android")
        self.assertEqual(movein.guess(iphone)[0], "ios")

    def test_a_whole_drive_is_refused_with_the_homes_on_it(self):
        drive = tree(self.t.joinpath("c"), {"Windows/System32/k.dll": "x", "Program Files/p/p.exe": "x",
                                           "Users/zach/Documents/d": "x", "Users/Public/x": "x"})
        with self.assertRaises(movein.MoveInError) as e:
            movein.plan(movein.SOURCES["windows"], drive, self.t.joinpath("dest"))
        self.assertIn(str(drive.joinpath("Users", "zach")), str(e.exception))
        self.assertNotIn("Public", str(e.exception))

    def test_case_does_not_matter_and_links_are_not_followed(self):
        home = tree(self.t.joinpath("h"), {"documents/a.txt": "a", "PICTURES/p.png": "p"})
        os.symlink(self.t, home.joinpath("Desktop"))                 # a link where a folder should be
        os.symlink("/etc", home.joinpath("documents", "etc"))         # a link inside a folder
        p = movein.plan(movein.SOURCES["windows"], home, self.t.joinpath("dest"))
        by = {i.folder.src: i for i in p.items}
        self.assertEqual(by["Documents"].files, 1)
        self.assertEqual(by["Pictures"].files, 1)
        self.assertIsNone(by["Desktop"].found)
        self.assertIn(("Documents/etc", "a link (not followed)"), p.skipped)

    def test_settings_only_when_asked_and_other_folders_are_named(self):
        home = tree(self.t.joinpath("h"), {"AppData/Roaming/app/s.ini": "s", "Documents/d": "d", "Games/save": "g"})
        p = movein.plan(movein.SOURCES["windows"], home, self.t.joinpath("dest"))
        self.assertNotIn("AppData/Roaming", [i.folder.src for i in p.items])
        self.assertEqual(p.others, ["Games"])
        p = movein.plan(movein.SOURCES["windows"], home, self.t.joinpath("dest"), settings=True, also=("Games",))
        dests = {i.folder.src: i.dest for i in p.items}
        self.assertEqual(dests["AppData/Roaming"], "kos-staging/from-windows/AppData/Roaming")
        self.assertEqual(dests["Games"], "Games")
        for bad in ("../x", "/etc", "Nope"):
            with self.assertRaises(movein.MoveInError, msg=bad):
                movein.plan(movein.SOURCES["windows"], home, self.t.joinpath("dest"), also=(bad,))


class TestCopying(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.t = Path(self.tmp.name)
        self.dest = self.t.joinpath("owner")

    def copy(self, name, home, **kw):
        return movein.copy(movein.plan(movein.SOURCES[name], home, self.dest, **kw))

    def test_android_photos_land_in_pictures_as_data_and_the_phone_is_untouched(self):
        phone = tree(self.t.joinpath("phone"), {"DCIM/Camera/IMG_1.jpg": b"\xff\xd8jpeg",
                                               "DCIM/Screenshots/s.png": "png", "Download/setup.apk": "PK",
                                               "Download/run.sh": "#!/bin/sh\necho hi\n", "Movies/v.mp4": "v",
                                               "Android/data/com.app/secret": "s", "Pictures/.thumbnails/t": "t"})
        os.chmod(phone.joinpath("Download", "run.sh"), 0o755)
        before = snapshot(phone)
        rep = self.copy("android", phone)
        self.assertEqual(snapshot(phone), before)
        self.assertEqual(self.dest.joinpath("Pictures", "Camera", "IMG_1.jpg").read_bytes(), b"\xff\xd8jpeg")
        self.assertTrue(self.dest.joinpath("Pictures", "Screenshots", "s.png").is_file())
        self.assertTrue(self.dest.joinpath("Videos", "v.mp4").is_file())
        self.assertFalse(self.dest.joinpath("Android").exists())
        self.assertEqual(rep.programs, 2)
        for dp, _, fns in os.walk(self.dest):
            for n in fns:
                self.assertEqual(stat.S_IMODE(os.stat(Path(dp, n)).st_mode), 0o600, n)

    def test_never_overwrites_keeps_both_and_skips_identical(self):
        home = tree(self.t.joinpath("h"), {"Documents/a.txt": "new", "Documents/same.txt": "same", "Documents/b": "b"})
        tree(self.dest, {"Documents/a.txt": "mine", "Documents/same.txt": "same", "Documents/a (from windows).txt": "x"})
        rep = self.copy("windows", home)
        self.assertEqual(self.dest.joinpath("Documents", "a.txt").read_text(), "mine")
        self.assertEqual(self.dest.joinpath("Documents", "a (from windows).txt").read_text(), "x")
        self.assertEqual(self.dest.joinpath("Documents", "a (from windows 2).txt").read_text(), "new")
        self.assertEqual(rep.identical, 1)
        self.assertEqual(rep.copied, 2)
        again = self.copy("windows", home)
        self.assertEqual((again.copied, again.identical), (0, 3))

    def test_a_link_in_the_destination_is_never_written_through(self):
        home = tree(self.t.joinpath("h"), {"Documents/x.txt": "x"})
        outside = self.t.joinpath("outside")
        outside.mkdir()
        self.dest.mkdir()
        os.symlink(outside, self.dest.joinpath("Documents"))
        rep = self.copy("windows", home)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual(rep.copied, 0)
        self.assertTrue(any("symlink" in why for _, why in rep.skipped))

    def test_settings_go_to_staging(self):
        home = tree(self.t.joinpath("h"), {".config/app/conf": "c", "Documents/d": "d", ".bashrc": "b"})
        self.copy("debian", home, settings=True)
        self.assertTrue(self.dest.joinpath("kos-staging", "from-debian", ".config", "app", "conf").is_file())
        self.assertFalse(self.dest.joinpath(".config").exists())
        self.assertFalse(self.dest.joinpath(".bashrc").exists())


class TestCommand(unittest.TestCase):
    def setUp(self):
        self.dev = Device(self, "pc", "correct horse battery")
        self.home = tree(self.dev.paths.root.joinpath("old"), {"Documents/d.txt": "d"})

    def args(self, **kw):
        base = dict(os="windows", src=str(self.home), to="", copy=False, settings=False, also=[])
        return argparse.Namespace(**{**base, **kw})

    def test_the_password_comes_before_anything_is_read_or_copied(self):
        reads = []
        real = movein.plan
        movein.plan = lambda *a, **k: reads.append(1) or real(*a, **k)
        self.addCleanup(setattr, movein, "plan", real)
        with self.assertRaises(AuthorizationDenied):
            movein.cmd_movein(self.args(copy=True), self.dev.paths, lambda: self.dev.authority("no", "no", "no"))
        self.assertEqual(reads, [])
        self.assertFalse(self.dev.paths.root.joinpath("home", "owner").exists())

    def test_look_then_copy(self):
        self.assertEqual(movein.cmd_movein(self.args(), self.dev.paths, lambda: self.dev.authority(self.dev.pw)), 0)
        self.assertFalse(self.dev.paths.root.joinpath("home", "owner", "Documents").exists())
        self.assertEqual(movein.cmd_movein(self.args(copy=True), self.dev.paths,
                                           lambda: self.dev.authority(self.dev.pw)), 0)
        self.assertEqual(self.dev.paths.root.joinpath("home", "owner", "Documents", "d.txt").read_text(), "d")
        self.assertIn("movein.copy", [e.get("action") for e in self.dev.audit()])

    def test_auto_names_the_system_or_says_it_can_not(self):
        with self.assertRaises(movein.MoveInError):
            movein.cmd_movein(self.args(os="auto"), self.dev.paths, lambda: self.dev.authority(self.dev.pw))
        tree(self.home, {"NTUSER.DAT": "x"})
        self.assertEqual(movein.cmd_movein(self.args(os="auto"), self.dev.paths,
                                           lambda: self.dev.authority(self.dev.pw)), 0)


if __name__ == "__main__":
    unittest.main()
