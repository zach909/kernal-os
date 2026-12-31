"""The utilities: Running Programs, Disk Usage, Checksum, Hex Viewer and Duplicate Finder, and what they ask the OS
(kos/programs.py, kos/diskuse.py, kos/filebytes.py).  Run with: python3 -m unittest tests.test_utilities

What is checked: the numbers are the ones the kernel, ``du`` and hashlib give; nothing is read or stopped without the
password, and the prompt names it; links, devices and other disks are never followed; and a stop can not reach a
program that only has the same number."""

import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from kos import diskuse, filebytes, programs, textfile  # noqa: E402
from kos.auth import AuditLog  # noqa: E402
from kos.office.pack_system import compare_sum, size_text  # noqa: E402
from kos.protocol import validate_app_message  # noqa: E402
from kos.services import MAX_REPLY, ServiceHost  # noqa: E402
import test_system_apps  # noqa: E402
from test_system_apps import PW, Os  # noqa: E402


class Utilities(Os):
    def setUp(self):
        super().setUp()
        self.base = Path(os.path.realpath(self.root)) / "files"
        self.base.mkdir()

    def file(self, name, data):
        p = self.base / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return str(p)

    def service(self, name, answers=(PW,), host=None, **args):
        host = host or ServiceHost(self.paths, "utility", frozenset(("files", "disks", "programs")))
        return host.call({"cmd": "service", "id": 1, "name": name, "args": args}, self.authority(*answers))

    def asked(self):
        return " ".join(map(str, self.prompter.asked))


class TestPrograms(Utilities):
    def sleeper(self, *how):
        p = subprocess.Popen(how or ("sleep", "60"))
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.wait()))
        return p, programs._stat("/", p.pid)["started"]

    def test_the_list_is_what_the_kernel_says_and_shows_no_command_line(self):
        p, started = self.sleeper("sleep", "61.4242")
        d = programs.read(wait=lambda s: None)
        row = next(r for r in d["programs"] if r["pid"] == p.pid)
        self.assertEqual((row["name"], row["started"], row["cpu"]), ("sleep", started, 0))
        rss = next(int(l.split()[1]) for l in Path(f"/proc/{p.pid}/status").read_text().splitlines() if l.startswith("VmRSS"))
        self.assertLess(abs(row["memory"] - rss * 1024), 1 << 20)
        self.assertNotIn("4242", json.dumps(d))

    def test_a_busy_program_is_seen_to_be_busy(self):
        p, _ = self.sleeper(sys.executable, "-c", "import os\nos.nice(0)\nwhile True: pass")
        row = next(r for r in programs.read()["programs"] if r["pid"] == p.pid)
        self.assertGreater(row["cpu"], 200)
        self.assertLess(row["cpu"], 1200)

    def test_a_name_with_brackets_and_the_kernels_own_threads(self):
        with tempfile.TemporaryDirectory() as root:
            for pid, name, parent in ((2, "kthreadd", 0), (9, "kworker/0:1", 2), (70, "a) R 2 (b", 1)):
                Path(root, "proc", str(pid)).mkdir(parents=True)
                Path(root, "proc", str(pid), "stat").write_text(f"{pid} ({name}) S {parent} " + " ".join(["7"] * 30))
            d = programs.read(root, wait=lambda s: None)
        self.assertEqual([r["name"] for r in d["programs"]], ["a) R 2 (b"])
        self.assertEqual((d["count"], d["kernel"]), (1, 2))

    def test_stop_asks_names_the_program_and_stops_it(self):
        p, started = self.sleeper()
        r = self.service("programs.stop", pid=p.pid, started=started)
        self.assertEqual((r["ok"], r["data"]), (True, {"name": "sleep", "ended": True}), r)
        self.assertEqual(p.wait(5), -signal.SIGTERM)
        self.assertIn(f"sleep (program {p.pid})", self.asked())
        self.assertIn(("programs.stop", "granted"), [(e["action"], e["outcome"]) for e in AuditLog(self.paths).tail(5)])

    def test_a_wrong_password_stops_nothing(self):
        p, started = self.sleeper()
        self.assertFalse(self.service("programs.stop", ["no"] * 3, pid=p.pid, started=started)["ok"])
        self.assertIsNone(p.poll())

    def test_another_program_with_the_same_number_is_not_stopped(self):
        p, started = self.sleeper()
        r = self.service("programs.stop", pid=p.pid, started=started + 1)
        self.assertIn("not running any more", r["detail"])
        self.assertEqual(self.prompter.asked, [])
        self.assertIsNone(p.poll())

    def test_a_program_that_will_not_stop_says_so_and_force_ends_it(self):
        p = subprocess.Popen([sys.executable, "-c", "import signal,time\nsignal.signal(15, signal.SIG_IGN)\nprint(1, flush=True)\ntime.sleep(60)"],
                             stdout=subprocess.PIPE)
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.wait(), p.stdout.close()))
        p.stdout.readline()
        started = programs._stat("/", p.pid)["started"]
        self.assertFalse(self.service("programs.stop", pid=p.pid, started=started)["data"]["ended"])
        self.assertTrue(self.service("programs.stop", pid=p.pid, started=started, force=True)["data"]["ended"])
        self.assertIn("without letting it save", self.asked())

    def test_kos_and_what_it_was_started_from_are_never_stopped(self):
        for pid in (1, os.getpid(), os.getppid()):
            s = programs._stat("/", pid)
            r = self.service("programs.stop", pid=pid, started=s["started"] if s else 0)
            self.assertFalse(r["ok"], pid)
            self.assertEqual(self.prompter.asked, [])

    def test_the_app_sorts_finds_and_stops(self):
        p, _ = self.sleeper()
        rows = programs.read(wait=lambda s: None)["programs"]
        rows = [r for r in rows if r["pid"] == p.pid] + [{"pid": 5, "started": 1, "name": "Big", "user": "ann", "state": "R",
                                                         "memory": 5 << 30, "cpu": 1234}]
        with mock.patch.object(programs, "read", return_value={"programs": rows, "count": 2, "kernel": 3, "processors": 4}):
            h = self.drive("running-programs", ["r"])
            self.assertIn("5.0 GB", h.text)
            self.assertIn("123.4%", h.text)
            self.assertIn("> Big", h.text)
            self.assertEqual(len(self.prompter.asked), 1)
            self.assertIn("> Big", self.drive("running-programs", ["r", "n"]).text)
            h = self.drive("running-programs", ["r", "/", *"slee", "enter", "s", "y"])
            self.assertIn("sleep has stopped", h.text)
            self.assertEqual(p.wait(5), -signal.SIGTERM)
            self.assertIn("never shown", self.drive("running-programs", ["r", "enter"]).text)
            h = self.drive("running-programs", ["r"], answers=["no"] * 3)
            self.assertIn("refused", h.text)
            self.assertNotIn("Big", h.text)


class TestDisks(Utilities):
    def grow(self):
        self.file("small", b"x" * 10_000)
        self.file("deep/er/large", os.urandom(300_000))
        self.file("deep/one", b"y" * 50_000)
        os.link(self.base / "deep" / "one", self.base / "deep" / "second-name")
        os.symlink("/usr", self.base / "link")
        with open(self.base / "sparse", "wb") as f:
            f.truncate(1 << 30)

    def test_the_sizes_are_what_du_says(self):
        self.grow()
        t = diskuse.Tree(str(self.base))
        for p in (self.base / "deep", self.base / "deep" / "er"):
            du = int(subprocess.run(["du", "-s", "-B1", str(p)], capture_output=True, text=True).stdout.split()[0])
            row = next(r for r in t.rows(str(p.parent))["rows"] if r["name"] == p.name)
            self.assertEqual(row["size"], du)
        d = t.rows(str(self.base))
        self.assertEqual((d["rows"][0]["name"], d["files"], d["cut"], d["closed"]), ("deep", 6, False, 0))
        self.assertLess(d["size"], 1 << 20)                   # not the sparse file's 1 GB, and nothing of /usr

    def test_a_count_that_is_stopped_or_shut_out_says_so(self):
        self.grow()
        with mock.patch.object(diskuse, "MAX_FOLDERS", 2):
            d = diskuse.Tree(str(self.base)).rows(str(self.base))
        self.assertTrue(d["cut"])
        real = os.scandir

        def scan(p):
            if str(p).endswith("er"):
                raise PermissionError(13, "no")
            return real(p)
        with mock.patch.object(os, "scandir", scan):
            self.assertEqual(diskuse.Tree(str(self.base)).closed, 1)
        with self.assertRaises(diskuse.DiskError):
            diskuse.Tree(self.file("f", b"1"))

    def test_another_disk_below_is_left_out(self):
        self.assertFalse([r for r in diskuse.Tree("/dev").rows("/dev")["rows"] if r["name"] in ("shm", "pts") and r["counted"]
                          and os.lstat("/dev/" + r["name"]).st_dev != os.lstat("/dev").st_dev])

    def test_the_disks(self):
        lines = ["1 0 8:1 / / rw - ext4 /dev/sda1 rw", "2 1 8:1 /x /sub rw - ext4 /dev/sda1 rw", "3 1 0:5 / /proc rw - proc proc rw",
                 "4 1 8:2 / /my\\040stick ro - vfat /dev/sdb1 ro", "5 1 0:9 / /far rw - nfs4 host:/x rw", "broken"]
        with tempfile.TemporaryDirectory() as root:
            Path(root, "proc/self").mkdir(parents=True)
            Path(root, "proc/self/mountinfo").write_text("\n".join(lines))
            Path(root, "my stick").mkdir()
            d = diskuse.disks(root)
        self.assertEqual([(r["at"], r["read_only"]) for r in d], [("/", False), ("/my stick", True)])
        for r in d:
            self.assertGreaterEqual(r["size"], r["used"])
        self.assertIsInstance(diskuse.disks(), list)          # and this computer's own

    def test_one_password_for_a_whole_tree_and_only_for_that_tree(self):
        self.grow()
        self.file("../outside/x", b"1")
        host = ServiceHost(self.paths, "disk-usage", frozenset(("disks",)))
        self.assertTrue(self.service("disks.usage", host=host, path=str(self.base))["ok"])
        self.assertIn("whole tree", self.asked())
        r = self.service("disks.usage", ["no"] * 3, host=host, path=str(self.base / "deep"))
        self.assertTrue(r["ok"])
        self.assertEqual(self.prompter.asked, [])
        for path, again in ((str(self.base.parent / "outside"), False), (str(self.base), True), (str(self.base / "deep" / ".."), False)):
            self.assertFalse(self.service("disks.usage", ["no"] * 3, host=host, path=path, again=again)["ok"], path)

    def test_a_folder_with_more_than_fits_in_one_answer(self):
        for i in range(600):
            (self.base / ("\u65e5" * 80 + str(i))).touch()
        r = self.service("disks.usage", path=str(self.base))
        self.assertTrue(r["ok"], r["detail"])
        self.assertLess(len(json.dumps(r["data"])), MAX_REPLY)
        self.assertEqual(r["data"]["count"], 600)

    def test_the_app_goes_in_and_out(self):
        self.grow()
        go = ["g", *["backspace"] * 2, *str(self.base), "enter"]
        h = self.drive("disk-usage", go)
        self.assertIn("deep/", h.text)
        h = self.drive("disk-usage", [*go, "enter"])
        self.assertIn(str(self.base / "deep"), h.text)
        self.assertIn("er/", h.text)
        h = self.drive("disk-usage", [*go, "enter", "enter", "left", "left"])
        self.assertIn("small", h.text)
        self.assertEqual(len(self.prompter.asked), 1)
        self.assertIn("Refused", self.drive("disk-usage", go, answers=["no"] * 3).text)


class TestChecksum(Utilities):
    def test_the_checksums_are_right(self):
        for data in (b"", b"abc", os.urandom((1 << 20) + 17)):
            r = self.service("files.hash", path=self.file("f", data))["data"]
            self.assertEqual(r["size"], len(data))
            self.assertEqual(r["sums"], {k: hashlib.new(k, data).hexdigest() for k in ("md5", "sha1", "sha256", "sha512")})

    def test_a_file_that_changes_meanwhile_has_no_checksum(self):
        p, real = self.file("f", b"a" * 5000), os.pread

        def pread(fd, n, at):
            with open(p, "ab") as f:
                f.write(b"more")
            return real(fd, n, at)
        with mock.patch.object(os, "pread", pread), self.assertRaisesRegex(filebytes.BytesError, "changed"):
            filebytes.digest(p)

    def test_only_files_and_only_after_the_password_that_names_the_real_one(self):
        for p in ("/dev/zero", str(self.base), "/nope", "relative"):
            self.assertFalse(self.service("files.hash", path=p)["ok"], p)
        self.assertFalse(self.service("files.hash", ["no"] * 3, path=self.file("f", b"1"))["ok"])
        os.symlink(self.file("real", b"1"), self.base / "link")
        self.assertTrue(self.service("files.hash", path=str(self.base / "link"))["ok"])
        self.assertIn(str(self.base / "real"), self.asked())

    def test_comparing(self):
        sums = {k: hashlib.new(k, b"abc").hexdigest() for k in ("md5", "sha1", "sha256", "sha512")}
        for k in sums:
            for given in (sums[k], sums[k].upper(), f"{sums[k]} *disk.iso\n", f"SHA256 (disk.iso) = {sums[k]}"):
                self.assertTrue(compare_sum(sums, given)[0].startswith("THE SAME"), given)
            wrong = ("0" if sums[k][0] != "0" else "1") + sums[k][1:]
            self.assertTrue(compare_sum(sums, wrong)[0].startswith("NOT THE SAME"))
        self.assertIn("old", " ".join(compare_sum(sums, sums["md5"])))
        for given in (sums["sha256"][:-1], "hello", f"{sums['md5']} {sums['sha1']}"):
            self.assertNotIn("SAME", compare_sum(sums, given)[0])

    def test_the_app(self):
        p = self.file("f", b"abc")
        want = hashlib.sha256(b"abc").hexdigest()
        self.assertIn(want, self.drive("checksum", ["o", *p, "enter"]).text)
        self.assertIn("THE SAME", self.drive("checksum", ["o", *p, "enter", "c", *want, "enter"]).text)
        self.assertIn("NOT THE SAME", self.drive("checksum", ["o", *p, "enter", "c", *want[::-1], "enter"]).text)


class TestHex(Utilities):
    def test_any_part_of_any_file(self):
        data = os.urandom(200_000)
        p = self.file("f", data)
        for at, n in ((0, 16), (199_990, 100), (70_001, 131_072), (200_000, 5), (1 << 50, 5)):
            r = self.service("files.bytes", path=p, at=at, n=n)["data"]
            self.assertEqual(bytes.fromhex(r["hex"]), data[at:at + n])
            self.assertEqual(r["at"], at)
        self.assertFalse(self.service("files.bytes", path="/dev/zero")["ok"])
        self.assertFalse(self.service("files.bytes", ["no"] * 3, path=p)["ok"])

    def test_the_app_shows_finds_and_goes(self):
        data = bytearray(100_000)
        data[0:4] = b"\x7fELF"
        data[40_000:40_006] = b"needle"
        data[90_000] = 0xEE
        p = self.file("prog", bytes(data))
        go = ["o", *p, "enter"]
        h = self.drive("hex-viewer", go, width=80)
        self.assertIn("compiled program", h.frames[-1][1][0] + self.drive("hex-viewer", go, width=200).text)
        self.assertIn("00000000  7f 45 4c 46 00 00 00 00  00 00 00 00 00 00 00 00  .ELF............", h.text)
        for want in (["needle"], ["0x6e 65 65 64"]):
            self.assertIn(">00009c40  6e 65 65 64", self.drive("hex-viewer", [*go, "/", *want[0], "enter"]).text)
        self.assertIn("] reads the next", self.drive("hex-viewer", [*go, "/", *"0xee", "enter"]).text)
        self.assertIn(">00015f90  ee", self.drive("hex-viewer", [*go, "/", *"0xee", "enter", "]", "n"]).text)
        self.assertIn("00015f90  ee", self.drive("hex-viewer", [*go, "g", *"90000", "enter"]).text)
        self.assertIn("00000000  7f", self.drive("hex-viewer", [*go, "]", "["]).text)
        self.assertIn("type a byte", self.drive("hex-viewer", [*go, "g", *"100000", "enter"]).text)
        self.assertIn("empty", self.drive("hex-viewer", ["o", *self.file("none", b""), "enter"]).text)


class TestDuplicates(Utilities):
    def test_the_same_bytes_and_nothing_else(self):
        big = os.urandom(200_000)
        a, b, c = self.file("a", big), self.file("in/b", big), self.file("in/c", big[:-1] + bytes([big[-1] ^ 1]))
        d, e = self.file("d", b"tiny"), self.file("in/e", b"tiny")
        for n in ("empty1", "empty2"):
            self.file(n, b"")
        os.link(c, self.base / "c-again")                    # one file with two names wastes nothing
        os.symlink(a, self.base / "link")
        r = filebytes.same(str(self.base))
        self.assertEqual([(g["size"], g["paths"]) for g in r["groups"]], [(200_000, [a, b]), (4, [d, e])])
        self.assertEqual((r["found"], r["wasted"], r["cut"]), (2, 200_004, False))
        self.assertTrue(filebytes.same(str(self.base), seconds=0)["cut"])

    def test_a_file_alone_in_its_size_is_never_opened(self):
        self.file("a", b"1")
        self.file("b", b"22")
        with mock.patch.object(filebytes, "_open", side_effect=AssertionError):
            self.assertEqual(filebytes.same(str(self.base))["groups"], [])

    def test_very_many_long_names_still_fit_in_an_answer(self):
        for g in range(60):
            for i in range(50):
                self.file("\u65e5" * 70 + f"/{'x' * 200}{g}-{i}", str(g).encode() * 3)
        r = self.service("files.same", path=str(self.base))
        self.assertTrue(r["ok"], r["detail"])
        self.assertEqual(r["data"]["found"], 60)

    def test_the_app(self):
        self.file("a", b"same bytes")
        self.file("b", b"same bytes")
        go = ["g", *["backspace"] * 2, *str(self.base), "enter"]
        h = self.drive("duplicate-finder", go)
        self.assertIn("The copies take 10 bytes", h.text)
        h = self.drive("duplicate-finder", [*go, "enter"])
        self.assertIn(str(self.base / "b"), h.text)
        self.assertIn("refused", self.drive("duplicate-finder", go, answers=["no"] * 3).text)
        self.assertIn("choose a folder first", self.drive("duplicate-finder", ["r"]).text)


class TestTheRest(Utilities):
    def test_sizes_are_cut_and_never_rounded_up(self):
        for n, want in ((0, "0 bytes"), (1023, "1023 bytes"), (1536, "1.5 KB"), ((1 << 20) - 1, "1023.9 KB"), (3 << 40, "3.0 TB")):
            self.assertEqual(size_text(n), want)

    def test_a_name_that_is_not_text_reaches_the_app_and_a_hostile_one_is_escaped(self):
        for raw in (b"bad\xff\xfe", b"\x1b[2Jred"):
            for n in (b"one", b"two"):
                Path(os.fsdecode(os.fsencode(self.base) + b"/" + raw + n)).write_bytes(b"dup")
        for name in ("disks.usage", "files.same"):
            r = self.service(name, path=str(self.base))
            self.assertTrue(r["ok"], r["detail"])
            self.assertNotIn("\x1b", str(r["data"]))

        h = self.drive("disk-usage", ["g", *["backspace"] * 2, *str(self.base), "enter"])
        validate_app_message({"cmd": "screen", "title": h.frames[-1][0], "lines": h.frames[-1][1], "status": h.frames[-1][2]}, "tui")
        self.assertIn("\\x1b[2Jredone", h.text)

    def test_installed_and_in_the_sandbox(self):
        run = test_system_apps.TestARealInstalledOsApp.run_installed
        seen = run(self, "running-programs", "r", "PROCESSOR")
        self.assertIn("see which programs are running", seen["modal"])


if __name__ == "__main__":
    unittest.main()
