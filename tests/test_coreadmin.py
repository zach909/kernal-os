"""kos-core admin, audit and throttle (store/core/native/admin.s, audit.s, throttle.s), called by kos/coreadmin.py.

Against the Python versions in kos/elevate.py and kos/auth.py, and with what should be refused. That the commands work with
it is in tests/test_elevate.py and tests/test_run_admin.py."""

import contextlib
import fcntl
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from kos import coreadmin, corecheck, elevate
from kos.auth import ACTIONS, AUDIT_KEY_LABEL, GENESIS, AuditLog, Throttle
from kos.corekeys import NativeKeys, PythonKeys
from kos.paths import Paths
from kos.secret import SecretBytes
from tests.test_corekeys import memory, sub
from tests.test_corelaunch import NATIVE, Native

KEY = bytes(range(32))
TEXTS = ("", "x", "a b", 'a "quoted" \\ name', "\n\r\t\b\f\0\x1f\x7f", "é漢😀", "\ud800 \udfff", "\U0010ffff\uffff", "/", '","h":"' + "0" * 64 + '"}',
         "x" * 16384, "😀" * 16384)


def in_python():
    return mock.patch.object(corecheck, "_native", lambda: False)


class Place(Native):
    def setUp(self):
        super().setUp()
        self.paths = Paths(self.tmp.joinpath("root").resolve())
        self.paths.ensure()
        self.log = AuditLog(self.paths)


class TestTheTable(unittest.TestCase):
    def test_it_is_what_the_groups_say(self):
        r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); import mkactions; print(mkactions.text(), end='')", str(NATIVE)],
                           capture_output=True, text=True, check=True)
        self.assertEqual(NATIVE.joinpath("actions.s").read_text(), r.stdout, "run python3 store/core/native/mkactions.py")

    def test_an_answer_and_a_question_come_back_as_they_were(self):
        for msg in ({"op": "status"}, {"op": "end"}, {"op": "follow", "pid": 7}, {"op": "key", "label": "é"},
                    {"op": "grant", "action": "a", "target": "\ud800😀", "app": "", "yes": True}):
            self.assertEqual(coreadmin.unpack_request(coreadmin.pack_request(msg)), msg)
        for bad in ({"op": "key", "label": ""}, {"op": "key", "label": "x" * 1025}, {"op": "follow", "pid": -1},
                    {"op": "grant", "action": "a", "target": "x" * 16385, "app": "", "yes": True}):
            with self.assertRaises(ValueError):
                coreadmin.pack_request(bad)


class TestTheLog(Place):
    def test_python_finds_nothing_wrong_with_it_whoever_wrote_each_line(self):
        rng, want = random.Random(3), []
        for i in range(80):
            target = TEXTS[i % len(TEXTS)] if i < 24 else "".join(chr(rng.randrange(0x110000)) for _ in range(rng.randrange(9)))
            row = (rng.choice(("app.install", "é\n")), target, rng.choice(("granted", "granted-yes", "denied", '"')))
            key = KEY if row[2].startswith("granted") else None
            with in_python() if rng.random() < .4 else contextlib.nullcontext():
                self.log.record(*row, key=key)
            want.append(row)
        self.assertEqual([(e["action"], e["target"], e["outcome"]) for e in self.log.entries()], want)
        rep = self.log.verify(KEY)
        self.assertTrue(rep.ok, rep)
        self.assertEqual(rep.chained, 80)
        self.assertFalse(self.log.verify(bytes(32)).ok)

    def test_a_line_is_the_same_byte_for_byte(self):
        for text in TEXTS:
            self.log.record("app.run", text, "granted", key=KEY)
        lines = self.log.file.read_bytes().splitlines()
        self.log.file.unlink()
        for line in lines:
            with in_python(), mock.patch("kos.auth.time.time", lambda: json.loads(line)["t"]):
                self.log.record(*(json.loads(line)[k] for k in ("action", "target", "outcome")), key=KEY)
        self.assertEqual(self.log.file.read_bytes().splitlines(), lines)

    def test_the_time_is_now_and_written_as_python_does(self):
        for _ in range(60):                                 # some end in a zero, which is left out
            before = time.time()
            self.log.record("a", "b", "c")
            raw = re.search(r'"t":([0-9.]+),', self.log.file.read_text().splitlines()[-1])[1]
            self.assertEqual(repr(float(raw)), raw)
            self.assertTrue(before - .002 <= float(raw) <= time.time())

    def test_what_is_too_long_is_cut_and_still_logged(self):
        self.log.record("a" * 300, "b" * 20000, "c" * 300)
        e = self.log.entries()[0]
        self.assertEqual([len(e[k]) for k in ("action", "target", "outcome")], [240, 16384, 240])
        self.assertTrue(self.log.verify().ok)

    def test_after_a_damaged_line_the_chain_starts_again(self):
        good = {"t": 1.5, "action": "a", "target": "b", "outcome": "c", "p": GENESIS, "h": "1" * 64}
        whole = json.dumps(good, separators=(",", ":"))
        for last, want in ((whole, "1" * 64), (whole[:-1], GENESIS), (whole.replace("1" * 64, "G" * 64), GENESIS),
                           (json.dumps({**good, "m": "2" * 64}, separators=(",", ":")), "1" * 64), ("{}", GENESIS), ("\n\n", GENESIS), ("", GENESIS),
                           ("x" * 5000, GENESIS), ('"}', GENESIS), (whole[-72:], "1" * 64), (whole[-71:], GENESIS),
                           (json.dumps({"t": 1, "action": "a", "target": "b", "outcome": '","h":"' + "1" * 64}, separators=(",", ":")), GENESIS)):
            self.log.file.write_text(last + "\n")
            self.log.record("a", "b", "c")
            self.assertEqual(self.log.entries()[-1]["p"], want, last[:90])

    def test_a_log_that_is_not_a_file_of_its_own_is_refused(self):
        other = self.tmp.joinpath("other")
        for make in (lambda: self.log.file.symlink_to(other), lambda: os.link(other, self.log.file), self.log.file.mkdir, lambda: os.mkfifo(self.log.file)):
            other.write_text("mine\n")
            make()
            with self.assertRaises(OSError):
                self.log.record("a", "b", "c")
            self.assertEqual(other.read_text(), "mine\n")
            self.log.file.rmdir() if self.log.file.is_dir() and not self.log.file.is_symlink() else self.log.file.unlink()

    def test_it_waits_for_who_is_writing_and_finds_the_new_file(self):
        self.log.record("a", "b", "c")
        held = os.open(self.log.file, os.O_RDWR)
        self.addCleanup(os.close, held)
        fcntl.flock(held, fcntl.LOCK_EX)
        p = subprocess.Popen([sys.executable, "-c", "import sys; from pathlib import Path; from kos import corelaunch; from kos.paths import Paths; "
                              "from kos.auth import AuditLog; corelaunch.COREBIN = Path(sys.argv[2]); AuditLog(Paths(Path(sys.argv[1]))).record('late', 'b', 'c')",
                              str(self.paths.root), str(self.out)], cwd=NATIVE.parent.parent.parent)
        time.sleep(.6)
        self.assertEqual(len(self.log.entries()), 1)
        old = self.log.file.read_bytes()
        self.log.file.unlink()                              # as trim does, which puts a new file there
        self.log.file.write_bytes(old)
        fcntl.flock(held, fcntl.LOCK_UN)
        self.assertEqual(p.wait(20), 0)
        self.assertEqual([e["action"] for e in self.log.entries()], ["a", "late"])
        self.assertTrue(self.log.verify().ok)

    def test_many_at_once(self):
        ps = [subprocess.Popen([str(self.exe), "audit", str(self.paths.logs)], stdin=subprocess.PIPE) for _ in range(24)]
        body = coreadmin._text("a") + coreadmin._text("b") + coreadmin._text("c")
        for p in ps:
            p.stdin.write(coreadmin.AUDIT.pack(b"KOSAUDIT", 48 + len(body), 0, bytes(32)) + body)
        for p in ps:
            p.stdin.close()
        self.assertEqual([p.wait(20) for p in ps], [0] * 24)
        self.assertTrue(self.log.verify().ok)
        self.assertEqual(self.log.verify().chained, 24)

    @unittest.skipUnless(os.geteuid() == 0, "needs root to become another user")
    def test_what_root_makes_is_given_to_the_owner_of_the_folder(self):
        for folder, file in ((self.paths.logs, self.log.file), (self.paths.state, self.paths.state.joinpath("auth-throttle.json"))):
            os.chown(folder, 1000, 1001)
            self.log.record("a", "b", "c")
            Throttle(self.paths).fail()
            self.assertEqual((file.stat().st_uid, file.stat().st_gid, file.stat().st_mode & 0o777), (1000, 1001, 0o600))

    def test_broken_requests_write_nothing(self):
        body = coreadmin._text("a") + coreadmin._text("b") + coreadmin._text("c")
        good = coreadmin.AUDIT.pack(b"KOSAUDIT", 48 + len(body), 0, bytes(32)) + body

        def run(raw, folder=self.paths.logs):
            return subprocess.run([str(self.exe), "audit", str(folder)], input=raw, capture_output=True).returncode
        for bad in (b"", good[:-1], good + b"x", b"KOSAUDIX" + good[8:], good[:12] + b"\2" + good[13:], good[:8] + b"\0\0\0\0" + good[12:],
                    good[:48] + b"\xff\xff\xff\xff" + good[52:], good[:52] + b"\0\0\x11\0" + good[56:], good[:60] + b"\0\0\x11\0" + good[64:]):
            self.assertEqual(run(bad), 126, bad)
        self.assertEqual(run(good, self.tmp.joinpath("none")), 126)
        self.assertFalse(self.log.file.exists())
        self.assertEqual(run(good), 0)


class TestTheWait(Place):
    def test_it_waits_as_long_as_the_python_version(self):
        t = Throttle(self.paths, base=1.5)
        for failures, last in ((0, 0), (1, 1), (2, 5), (3, 0), (3, 1.25), (4, .1), (5, 2), (9, 7), (11, 100), (40, 250), (4000, 10), (3, -500), (3, 99999)):
            t.file.write_text(json.dumps({"failures": failures, "last": time.time() - last}))
            with in_python():
                want = t.delay()
            self.assertAlmostEqual(t.delay(), want, delta=.3, msg=(failures, last))
            self.assertLessEqual(want, 300)
        self.assertEqual(Throttle(self.paths, base=0).delay(), 0)

    def test_counting(self):
        t = Throttle(self.paths, base=1.0)
        for n in range(1, 7):
            with in_python() if n % 2 else contextlib.nullcontext():
                t.fail()
            self.assertEqual(t._read()[0], n)
            self.assertAlmostEqual(t._read()[1], time.time(), delta=1)
        self.assertEqual([p.name for p in self.paths.state.glob(".*")], [])
        self.assertTrue(7 < t.delay() <= 8)
        t.success()
        t.success()
        self.assertEqual((t.file.exists(), t.delay()), (False, 0))

    def test_a_file_that_says_nothing_counts_as_none(self):
        t = Throttle(self.paths, base=1.0)
        for text in ("", "{}", "x" * 9000, '{"failures": ', '{"failures": -4, "last": 1.0}', '{"failures": ' + "9" * 300, '{"failures": 5, "last": '):
            t.file.write_text(text)
            self.assertEqual(t.delay(), 0, text[:30])
            t.fail()
            self.assertEqual(t._read()[0], 1, text[:30])


class TestTheSession(Place):
    APP = ""

    def setUp(self):
        super().setUp()
        self.leader = self.process()

    def process(self):
        p = subprocess.Popen(["sleep", "300"], start_new_session=True)
        self.addCleanup(lambda: (p.kill(), p.wait()))
        return p

    def session(self, seconds=600, idle=600, app="", life=0, sid=None, native=True, via=False):
        """A session without the folder and the commands: an address to ask, and the key it has."""
        address = str(self.tmp.joinpath(f"s{time.monotonic_ns()}"))
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        listener.bind(address)
        listener.listen(64)
        sid = os.getsid(0) if sid is None else sid
        with listener:
            if native:
                keys = NativeKeys()
                keys.put(b"a password")
                keys.derive(b"s" * 16, 16, 1, 1)
                before = self.holders()
                self.assertTrue(coreadmin.start_session(listener, keys.fileno(), self.paths.logs, sid, seconds, idle, via, app, life))
                self.pid = (self.holders() - before).pop()
                keys.hand_over()
            else:
                pid = os.fork()
                if pid == 0:
                    try:
                        elevate.Holder(self.paths, PythonKeys(SecretBytes(KEY)), sid, seconds, idle=idle, app=app, life=life, via_admin=via).serve(listener)
                    finally:
                        os._exit(0)
                self.addCleanup(lambda: (os.kill(pid, signal.SIGKILL), os.waitpid(pid, 0)))
        self.addCleanup(lambda: self.ask(address, {"op": "end"}))
        return address

    def holders(self):
        out = set()
        for p in Path("/proc").glob("[0-9]*"):
            with contextlib.suppress(OSError):
                line = p.joinpath("cmdline").read_bytes()
                if line.startswith(b"kos-core\0admin\0") and os.fsencode(self.paths.logs) in line:
                    out.add(int(p.name))
        return out

    def connect(self, address):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(s.close)
        s.settimeout(10)
        try:
            s.connect(address)
        except OSError:
            return None
        return s

    def ask(self, address, msg):
        s = self.connect(address)
        return elevate._ask(s, msg) if s else {}

    def grant(self, address, action, target="x", app="", yes=False):
        s = self.connect(address)
        return s, elevate._ask(s, {"op": "grant", "action": action, "target": target, "app": app, "yes": yes})

    def over(self, address, seconds=10):
        deadline = time.monotonic() + seconds
        while self.ask(address, {"op": "status"}).get("ok"):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.1)
        return self.log.entries()[-1]

    def nobody(self, address):
        deadline = time.monotonic() + 10
        while self.connect(address):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.05)

    def living(self):
        if not elevate._started(os.getsid(0)):
            try:
                os.setsid()
            except PermissionError:
                raise unittest.SkipTest("the terminal session this runs in has lost its first process") from None

    def test_it_decides_every_action_as_the_python_version_does(self):
        self.living()
        for app in ("", "hello"):
            address = self.session(app=app, life=os.getpid() if app else 0)
            for action in [*ACTIONS, "no.such", "", "app.instal", "app.installl", "APP.INSTALL"]:
                for asking in {"hello", app}:
                    kind = elevate.decide(action, bool(asking), bool(app))
                    for yes in (False, True):
                        s, r = self.grant(address, action, app=asking, yes=yes)
                        s.close()
                        self.assertEqual(r.get("ok"), kind == elevate.FREE or (yes and kind == elevate.ASKED), (action, asking, app, yes, r))
        self.assertTrue(self.log.verify().ok)
        self.assertEqual({e["outcome"] for e in self.log.entries()}, {"granted-session", "granted-yes"})

    def test_the_log_has_the_line_under_the_sessions_key(self):
        self.living()
        address = self.session(via=True)
        for text in TEXTS:
            s, r = self.grant(address, "app.install", text)
            self.assertEqual(r, {"ok": True, "via_admin": True})
            key = bytes.fromhex(elevate._ask(s, {"op": "key", "label": AUDIT_KEY_LABEL})["key"])
            s.close()
        self.assertEqual([e["target"] for e in self.log.entries()], list(TEXTS))
        self.assertTrue(self.log.verify(key).ok)

    def test_no_log_no_grant(self):
        self.living()
        address = self.session()
        self.log.file.mkdir()
        s, r = self.grant(address, "app.install")
        self.assertEqual(r, {"ok": False, "why": "the log could not be written"})
        self.assertFalse(elevate._ask(s, {"op": "key", "label": "kapp-seal"})["ok"])

    def test_it_is_for_one_terminal_session_and_ending_it_is_free(self):
        address = self.session(sid=self.leader.pid)
        self.assertEqual(self.ask(address, {"op": "status"}), {"ok": False, "why": "not this terminal session"})
        self.assertEqual(self.grant(address, "app.install")[1], {"ok": False, "why": "not this terminal session"})
        self.assertTrue(self.ask(address, {"op": "end"})["ok"])
        self.nobody(address)
        self.assertEqual((self.log.entries()[-1]["target"], self.log.entries()[-1]["outcome"]), ("ended by the owner", "ended"))

    @unittest.skipUnless(os.geteuid() == 0, "needs root to become another user")
    def test_another_user_may_not_even_end_it(self):
        self.living()
        address = self.session()
        self.tmp.chmod(0o777)
        os.chmod(address, 0o777)
        code = ("import os, socket, sys; os.setresuid(1000, 1000, 1000); s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.connect(sys.argv[1]); "
                "s.send(bytes([5, 0, 0, 0, 8, 0, 0, 0])); print(s.recv(99).hex())")
        r = subprocess.run([sys.executable, "-c", code, address], capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "0100000002000000", r.stderr)
        self.assertTrue(self.ask(address, {"op": "status"})["ok"])

    def test_time_and_idle_limits(self):
        self.living()
        for kw, why in (({"seconds": 2}, "time limit"), ({"idle": 2}, "not used")):
            address = self.session(**kw)
            st = self.ask(address, {"op": "status"})
            self.assertTrue(0 <= st["left"] <= kw.get("seconds", 600) and 0 <= st["idle_left"] <= kw.get("idle", 600), st)
            self.assertEqual(self.over(address)["target"], why)
            self.nobody(address)

    def test_it_ends_with_its_terminal_session_or_its_app_also_with_a_grant_open(self):
        self.living()
        app = self.process()
        address = self.session(app="hello", life=app.pid)
        s, r = self.grant(address, "file.view", app="hello")
        self.assertTrue(r["ok"])
        app.kill()
        app.wait()
        e = self.over(address)
        self.assertEqual((e["action"], e["target"]), ("app.admin", "hello: the app ended"))
        self.assertEqual(elevate._ask(s, {"op": "key", "label": "x"}), {})
        address = self.session(sid=self.leader.pid)
        self.leader.kill()
        self.leader.wait()
        self.nobody(address)
        self.assertEqual(self.log.entries()[-1]["target"], "the terminal session ended")

    def test_a_running_command_may_finish_but_not_for_ever(self):
        self.living()
        folder = self.tmp.joinpath("native")
        shutil.copytree(NATIVE, folder)                     # ten minutes are too long for a test
        source = folder.joinpath("admin.s")
        source.write_text(source.read_text().replace(".equ ADM_FINISH, 600", ".equ ADM_FINISH, 4"))
        subprocess.run(["make", "-C", str(folder), f"OUT={folder}"], capture_output=True, check=True)
        self.exe = folder.joinpath("kos-core")
        with mock.patch("kos.corelaunch.COREBIN", folder):
            address = self.session(seconds=1)
            s, r = self.grant(address, "backup.add")
            self.assertTrue(r["ok"])
            idle, _ = self.connect(address), time.sleep(2.2)
            self.assertEqual(self.ask(address, {"op": "status"})["why"], "the admin session is over")
            self.assertTrue(elevate._ask(s, {"op": "key", "label": "x"})["ok"])
            time.sleep(6)
            self.assertEqual(elevate._ask(s, {"op": "key", "label": "x"}), {})
            self.assertEqual(elevate._ask(idle, {"op": "status"}), {})
            address = self.session(seconds=1)               # and when it has finished, that is the end
            s, _ = self.grant(address, "backup.add")
            time.sleep(1.5)
            s.close()
            self.nobody(address)

    def test_the_master_key_is_not_in_it_and_nothing_stays(self):
        self.living()
        address = self.session()
        with PythonKeys() as same:
            same.put(b"a password")
            same.derive(b"s" * 16, 16, 1, 1)
            master = bytes(same._master.raw)
        s, r = self.grant(address, "app.install")
        key = bytes.fromhex(elevate._ask(s, {"op": "key", "label": "kapp-seal"})["key"])
        self.assertEqual(key, sub(master, "kapp-seal"))
        self.ask(address, {"op": "status"})
        seen = memory(self, self.pid)
        for secret in (master, key, sub(master, AUDIT_KEY_LABEL), sub(master, "verifier"), b"a password"):
            self.assertNotIn(secret, seen)
        self.assertEqual(Path(f"/proc/{self.pid}/stat").stat().st_uid, 0)          # root's: others of this user may not look
        status = Path(f"/proc/{self.pid}/status").read_text()
        self.assertRegex(status, r"NoNewPrivs:\s*1\n")
        self.assertRegex(status, r"Seccomp:\s*2\n")

    def test_what_it_may_ask_of_the_kernel(self):
        allowed = self.filter("admin_filter")
        may = {nr for nr in range(600) if allowed(nr)}
        self.assertEqual(may, {0, 1, 2, 3, 5, 7, 17, 35, 44, 45, 55, 73, 74, 89, 93, 102, 107, 124, 219, 228, 231, 257, 262, 263, 264, 288, 318})
        self.assertFalse(allowed(0, arch=0x40000003))

    def test_more_who_ask_than_it_has_room_for(self):
        self.living()
        address = self.session()
        many = [self.connect(address) for _ in range(40)]
        ok = [bool(elevate._ask(s, {"op": "status"})) for s in many]
        self.assertEqual(ok, [True] * 32 + [False] * 8)
        for s in many:
            s.close()
        self.assertTrue(self.ask(address, {"op": "status"})["ok"])

    def test_both_answer_the_same(self):
        self.living()
        rng = random.Random(8)
        grant = coreadmin.pack_request({"op": "grant", "action": "app.install", "target": "a target", "app": "", "yes": False})
        asked = [b"\0", bytes(8), bytes(9), grant, grant[:-4], grant + bytes(4), coreadmin.HEAD.pack(1, 8), coreadmin.HEAD.pack(1, 9) + b"x", coreadmin.HEAD.pack(3, 8),
                 coreadmin.HEAD.pack(3, 9) + b"x", coreadmin.HEAD.pack(3, 8 + 1024) + b"x" * 1024, coreadmin.HEAD.pack(3, 8 + 1025) + b"x" * 1025,
                 coreadmin.HEAD.pack(4, 12) + bytes(4), coreadmin.HEAD.pack(4, 12) + b"\xff" * 4, coreadmin.HEAD.pack(9, 8)]
        for _ in range(150):
            raw = bytearray(rng.choice((grant, grant, rng.choice(asked))))
            for _ in range(rng.randrange(3)):
                raw[rng.randrange(len(raw))] = rng.choice((0, 1, 2, 4, 97, 255))
            asked.append(bytes(raw))
        for app in ("", "hello"):
            pair = [self.session(app=app, life=os.getpid() if app else 0, native=n) for n in (True, False)]
            for first in (False, True):                     # with a grant already, or not
                for raw in asked:
                    said = []
                    for address in pair:
                        s = self.connect(address)
                        if first:
                            self.assertTrue(elevate._ask(s, {"op": "grant", "action": "file.view", "target": "", "app": app, "yes": True})["ok"])
                        s.send(raw)
                        got = s.recv(5000)
                        said.append(got[:8] if got[:4] == bytes(4) else got)       # a yes has keys and times in it
                        s.close()
                    self.assertEqual(said[0], said[1], (raw, app, first))

    def test_arguments_that_make_no_sense(self):
        good = ["3", "4", "5", "1", "60", "60", "0", "/"]
        for i, bad in ((0, "x"), (1, ""), (3, "0"), (4, "0"), (4, "28801"), (4, "-1"), (5, "0"), (6, "2"), (3, "99999999999999")):
            args = [*good[:i], bad, *good[i + 1:]]
            self.assertEqual(subprocess.run([self.exe, "admin", *args], capture_output=True).returncode, 126, args)
        for app in ("", "a b", 'a"', "a\\", "é", "a" * 33):
            self.assertEqual(subprocess.run([self.exe, "admin", *good, "1", app], capture_output=True).returncode, 126, app)


if __name__ == "__main__":
    unittest.main()
