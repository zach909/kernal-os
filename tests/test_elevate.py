"""The admin session (kos/elevate.py): one password, then none for everyday work - and what still asks."""

import json
import os
import pty
import re
import select
import signal
import socket
import subprocess
import sys
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from kos import coreadmin, corecheck, elevate, system  # noqa: E402
from kos.auth import ACTIONS, AuditLog, Authority, AuthorizationDenied, KdfParams, PasswordStore  # noqa: E402
from kos.prompt import ScriptedPrompter  # noqa: E402
from kos.corekeys import PythonKeys  # noqa: E402
from kos.secret import SecretBytes  # noqa: E402
from kos.session import SessionPrompter  # noqa: E402
from test_kos import PW, AdminEnv, Env  # noqa: E402

GROUPS = (elevate.LOOK, elevate.CHANGE, elevate.ASK, elevate.PASSWORD)


class TestGroups(unittest.TestCase):
    def test_every_action_is_in_exactly_one_group(self):
        for a in ACTIONS:
            self.assertEqual(sum(a in g for g in GROUPS), 1, f"{a}: put it in exactly one group of kos/elevate.py")
        self.assertEqual(set().union(*GROUPS) - set(ACTIONS), set())

    def test_an_unclassified_or_unknown_action_needs_the_password(self):
        self.assertEqual(elevate.decide("no.such", False), elevate.NEEDS_PASSWORD)
        with mock.patch.dict(ACTIONS, {"brand.new": "do something new"}):
            self.assertEqual(elevate.decide("brand.new", False), elevate.NEEDS_PASSWORD)
            self.assertEqual(elevate.decide("brand.new", True), elevate.NEEDS_PASSWORD)

    def test_a_script_always_needs_the_password(self):
        for action in ("routine.add", "routine.run", "routine.remove"):
            for for_app in (False, True):
                self.assertEqual(elevate.decide(action, for_app), elevate.NEEDS_PASSWORD, action)

    def test_nothing_is_ever_free_for_an_app(self):
        for a in ACTIONS:
            self.assertNotEqual(elevate.decide(a, True), elevate.FREE, a)

    def test_owner_only_actions_always_need_the_password(self):
        self.assertLessEqual(Authority.OWNER_ONLY, elevate.PASSWORD)


def living_leader():
    """The test runner may have outlived the shell that started it (nohup, some CI). A real admin session then ends
    at once, as it should; the tests that are not about that need a terminal session with its first process."""
    if not elevate._started(os.getsid(0)):
        try:
            os.setsid()
        except PermissionError:
            raise unittest.SkipTest("the terminal session this runs in has lost its first process") from None
    return os.getsid(0)


class ElevatedEnv(Env):
    def setUp(self):
        super().setUp()
        self.sid = living_leader()

    def tearDown(self):
        elevate.end(self.paths)
        super().tearDown()

    def begin(self, minutes=5):
        with self.authority(PW).authorize("admin.session") as g:
            elevate.start(self.paths, g.share_master(), self.sid, minutes)

    def elevated(self, *answers, app=""):
        self.prompter = ScriptedPrompter(answers)
        a = Authority(self.paths, self.prompter, elevation=elevate.Session(self.paths))
        a.asking_app = app
        return a


class TestOwnerCommands(ElevatedEnv):
    def test_one_password_then_none_and_the_keys_are_the_real_ones(self):
        with self.authority(PW).authorize("app.run", "x") as g:
            real = g.key("kapp-seal")
        self.begin()
        a = self.elevated()                                  # no answers: any prompt fails the test
        for action in ("app.install", "backup.list", "disk.optimize", "file.view"):
            with a.authorize(action, "x") as g:
                g.check(action, "x")
                self.assertEqual(g.key("kapp-seal"), real)
                with self.assertRaises(AuthorizationDenied):
                    g.check("app.remove", "x")
        self.assertEqual(self.prompter.asked, [])

    def test_the_log_has_every_action_anchored(self):
        self.begin()
        self.elevated().authorize("app.install", "x").close()
        with self.authority(PW).authorize("audit.verify") as g:
            log = AuditLog(self.paths)
            self.assertIn(("app.install", "x", "granted-session"),
                          [(e["action"], e["target"], e["outcome"]) for e in log.entries()])
            self.assertTrue(log.verify(g.key("audit-chain")).ok)
        lines = log.file.read_text().splitlines()           # a grant without its anchor is noticed
        i = next(i for i, l in enumerate(lines) if "granted-session" in l)
        lines[i] = json.dumps({k: v for k, v in json.loads(lines[i]).items() if k != "m"})
        log.file.write_text("\n".join(lines) + "\n")
        self.assertFalse(log.verify().ok)

    def test_the_dangerous_actions_still_ask_for_the_password(self):
        self.begin()
        for action in sorted(elevate.PASSWORD):
            a = self.elevated(PW)
            a.authorize(action, "x").close()
            self.assertEqual(len(self.prompter.asked), 1, action)
            self.assertIn("Password", self.prompter.asked[0])

    def test_ask_actions_ask_yes_or_no_every_time(self):
        self.begin()
        a = self.elevated(True, True, False)
        a.authorize("agent.tool", "x").close()
        a.authorize("agent.tool", "x").close()
        with self.assertRaises(AuthorizationDenied):
            a.authorize("agent.tool", "x")
        self.assertTrue(all(q.startswith("Allow") for q in self.prompter.asked))

    def test_an_authority_that_did_not_opt_in_always_asks(self):
        self.begin()
        a = self.authority(PW)
        a.authorize("app.install", "x").close()
        self.assertEqual(len(self.prompter.asked), 1)

    def test_no_session_means_the_password(self):
        self.elevated(PW).authorize("app.install", "x").close()
        self.assertEqual(len(self.prompter.asked), 1)

    def test_off_ends_it_at_once_even_for_a_held_grant(self):
        self.begin()
        held = self.elevated().authorize("app.install", "x")
        self.assertTrue(elevate.end(self.paths, self.sid))
        with self.assertRaises(AuthorizationDenied):
            held.key("kapp-seal")
        held.close()
        self.elevated(PW).authorize("app.install", "x").close()
        self.assertEqual(len(self.prompter.asked), 1)

    def test_a_changed_password_makes_it_useless(self):
        self.begin()
        PasswordStore(self.paths).create(b"another password", KdfParams.fresh(n=2**10), 0, overwrite=True).wipe()
        a = self.elevated("another password")
        a.authorize("app.install", "x").close()
        self.assertEqual(len(self.prompter.asked), 1)

    def test_the_master_key_is_never_given(self):
        self.begin()
        with self.elevated().authorize("app.install", "x") as g:
            for take in (g.share_master, lambda: g.chip_master(b"x" * 32)):
                with self.assertRaises(AuthorizationDenied):
                    take()

    def test_locking_ends_the_session_of_every_terminal(self):
        self.begin()
        self.assertTrue(elevate.end(self.paths))
        self.assertIsNone(elevate.Session(self.paths).status())
        self.assertFalse(elevate.end(self.paths))

    def test_a_folder_others_can_open_is_not_trusted(self):
        self.begin()
        folder = self.paths.runtime.joinpath(f"{elevate.FOLDER}{os.getuid()}")
        folder.chmod(0o755)
        self.elevated(PW).authorize("app.install", "x").close()
        self.assertEqual(len(self.prompter.asked), 1)
        folder.chmod(0o700)

    def test_minutes_are_bounded(self):
        for bad in (0, -1, elevate.MAX_MINUTES + 1):
            with self.assertRaises(elevate.ElevateError):
                elevate.start(self.paths, b"k" * 32, self.sid, bad)


class TestAppsAsking(ElevatedEnv):
    def test_an_app_gets_a_question_not_a_free_pass(self):
        self.begin()
        a = self.elevated(True, False, app="spy")
        a.authorize("app.open", "x").close()
        with self.assertRaises(AuthorizationDenied):
            a.authorize("app.open", "x")                     # a change is asked every time
        self.assertIn("spy", self.prompter.asked[0])

    def test_a_look_is_remembered_for_that_app_and_target_only(self):
        self.begin()
        a = self.elevated(True, True, True, app="files")
        a.authorize("file.view", "/a").close()
        a.authorize("file.view", "/a").close()
        self.assertEqual(len(self.prompter.asked), 1)
        a.authorize("file.view", "/b").close()
        a.asking_app = "other"
        a.authorize("file.view", "/a").close()
        self.assertEqual(len(self.prompter.asked), 3)

    def test_what_would_give_an_app_power_still_needs_the_password(self):
        self.begin()
        for action in sorted(elevate.APP_PASSWORD):
            self.elevated(PW, app="spy").authorize(action, "x").close()
            self.assertIn("Password", self.prompter.asked[0], action)

    def test_after_three_refusals_the_app_is_not_heard(self):
        self.begin()
        a = self.elevated(False, False, False, app="nag")
        for _ in range(5):
            with self.assertRaises(AuthorizationDenied):
                a.authorize("app.open", "x")
        self.assertEqual(len(self.prompter.asked), elevate.MAX_REFUSALS)

    def test_an_admin_write_for_an_app_does_not_inherit_the_session(self):
        a = self.elevated(app="writer")
        devices = mock.Mock()
        with mock.patch("kos.admin.open_admin_devices", lambda lease: devices):
            with system._admin_authority(object(), a) as writer:
                self.assertIsNone(writer.elevation)


class TestHolderRefuses(ElevatedEnv):
    def raw(self, msg):
        s = elevate._connect(self.paths, self.sid)
        self.addCleanup(s.close)
        s.send(msg if isinstance(msg, bytes) else coreadmin.pack_request(msg))
        return s, coreadmin.unpack_reply("key" if isinstance(msg, bytes) else msg["op"], s.recv(65536))

    def test_the_holder_itself_enforces_the_groups(self):
        self.begin()
        g = {"op": "grant", "target": "", "app": "", "yes": True}
        self.assertFalse(self.raw({**g, "action": "auth.change"})[1]["ok"])
        self.assertFalse(self.raw({**g, "action": "agent.tool", "yes": False})[1]["ok"])
        self.assertFalse(self.raw({**g, "action": "app.open", "app": "x", "yes": False})[1]["ok"])
        self.assertFalse(self.raw({**g, "action": "no.such"})[1]["ok"])

    def test_no_key_without_a_grant_and_one_grant_per_connection(self):
        self.begin()
        self.assertFalse(self.raw({"op": "key", "label": "kapp-seal"})[1]["ok"])
        g = {"op": "grant", "action": "app.install", "target": "", "app": "", "yes": False}
        s, r = self.raw(g)
        self.assertTrue(r["ok"])
        self.assertEqual(elevate._ask(s, g), {"ok": False, "why": "one grant per connection"})

    def test_garbage_does_not_break_it(self):
        self.begin()
        g = coreadmin.pack_request({"op": "grant", "action": "app.install", "target": "x", "app": "", "yes": False})
        for bad in (b"\xff\xfe", b"[]", b"3", b"[" * 5000, b"[" * 70000, bytes(8), g[:-1], g + b"x", g[:4] + b"\xff" * 4 + g[8:],
                    g[:8] + b"\2" + g[9:], g[:12] + b"\xff" * 4 + g[16:], coreadmin.HEAD.pack(6, 8), coreadmin.HEAD.pack(4, 8),
                    coreadmin.HEAD.pack(1, 12) + bytes(4)):
            self.assertFalse(self.raw(bad)[1]["ok"], bad[:40])
        self.elevated().authorize("app.install", "x").close()

    def child(self, new_session, unshare=False):
        code = textwrap.dedent(f"""
            import os, sys, ctypes
            sys.path.insert(0, {str(ROOT)!r})
            from kos import elevate
            from kos.paths import Paths
            from pathlib import Path
            if {unshare} and ctypes.CDLL(None).unshare(0x10000000) != 0:
                print("SKIP"); sys.exit()
            s = elevate.Session(Paths(Path({str(self.paths.root)!r})), {self.sid})
            print("IN" if s.status() or s.grant("app.install", "x") else "OUT")
        """)
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, start_new_session=new_session)
        return out.stdout.strip() or out.stderr

    def test_only_this_terminal_session_may_use_it(self):
        self.begin()
        self.assertEqual(self.child(False), "IN")
        self.assertEqual(self.child(True), "OUT")

    def test_a_process_in_another_user_namespace_may_not(self):
        self.begin()
        got = self.child(False, unshare=True)
        if got == "SKIP":
            self.skipTest("no user namespaces here")
        self.assertEqual(got, "OUT")


class InPython:
    """The same with the holder in Python, for where kos-core is not built."""

    def setUp(self):
        p = mock.patch.object(corecheck, "_native", lambda: False)
        p.start()
        self.addCleanup(p.stop)
        super().setUp()


class TestOwnerCommandsInPython(InPython, TestOwnerCommands):
    pass


class TestAppsAskingInPython(InPython, TestAppsAsking):
    pass


class TestHolderRefusesInPython(InPython, TestHolderRefuses):
    pass


class TestEnding(ElevatedEnv):
    def holder(self, seconds=600, idle=900):
        self.now = 1000
        return elevate.Holder(self.paths, PythonKeys(SecretBytes(b"k" * 32)), self.sid, seconds, idle=idle, clock=lambda: self.now)

    def test_time_limit_and_idle_limit(self):
        h = self.holder(seconds=600)
        self.now += 599
        self.assertEqual(h.check_end(), "")
        self.now += 1
        self.assertEqual(h.check_end(), "time limit")
        self.assertFalse(h.master)
        h = self.holder(seconds=6000, idle=900)
        self.now += 900
        self.assertEqual(h.check_end(), "not used")
        self.assertFalse(h.master)

    def test_a_running_command_may_finish_but_not_for_ever(self):
        h = self.holder(seconds=600)
        h.clients["a command"] = ("backup.add", "x")
        self.now += 600
        h.check_end()
        self.assertTrue(h.master)
        self.now += elevate.FINISH_S
        h.check_end()
        self.assertFalse(h.master)

    def test_it_ends_when_the_terminal_session_does(self):
        h = self.holder()
        h.leader = "started some other time"
        self.assertEqual(h.check_end(), "the terminal session ended")
        self.assertFalse(h.master)

    def test_the_holder_process_goes_away_with_its_terminal_session(self):
        leader = subprocess.Popen(["sleep", "60"], start_new_session=True)
        self.addCleanup(leader.kill)
        elevate.start(self.paths, PythonKeys(SecretBytes(b"k" * 32)), leader.pid, 5)
        first = elevate._connect(self.paths, leader.pid)
        self.assertIsNotNone(first)
        first.close()
        leader.kill()
        leader.wait()
        deadline = time.monotonic() + 15
        while (s := elevate._connect(self.paths, leader.pid)) and time.monotonic() < deadline:
            s.close()
            time.sleep(0.2)
        self.assertIsNone(s)


class FakeSession:
    """The part of kos.session.Session a prompt uses; ``script`` is (seconds to wait, key)."""

    def __init__(self, script):
        from collections import deque
        self.script, self.pending = list(script), deque([{"type": "key", "key": "y"}])   # typed before the question
        self.surface_dirty = self.stop_requested = self.detached = self.detach_on_interrupt = False
        self.now = 0

    def show_modal(self, modal):
        self.modal = modal

    def pull_input(self, timeout, include_app):
        wait, key = self.script.pop(0)
        self.now += wait * 1_000_000_000 // 10
        self.pending.append({"type": key} if key == "interrupt" else {"type": "key", "key": key})


class TestApprove(unittest.TestCase):
    def ask(self, *script):                                  # waits in tenths of a second
        s = FakeSession(script)
        with mock.patch("kos.session.time.monotonic_ns", lambda: s.now):
            return SessionPrompter(s).approve("Allow?")

    def test_a_yes_after_a_quiet_second_counts(self):
        self.assertTrue(self.ask((12, "y")))
        self.assertFalse(self.ask((12, "n")))
        self.assertFalse(self.ask((12, "escape")))
        self.assertFalse(self.ask((1, "interrupt")))

    def test_keys_already_on_their_way_do_not_count(self):
        self.assertFalse(self.ask((1, "y"), (2, "y"), (9, "y"), (12, "n")))

    def test_a_ctrl_c_already_on_its_way_still_stops(self):
        s = FakeSession([])
        s.pending.append({"type": "interrupt"})
        self.assertFalse(SessionPrompter(s).approve("Allow?"))
        self.assertTrue(s.stop_requested)

    def test_enter_and_other_keys_never_mean_yes(self):
        self.assertFalse(self.ask((12, "enter"), (12, "a"), (12, "n")))


class TestAdminLogin(AdminEnv):
    def test_logging_in_with_the_admin_password_is_an_admin_session_that_ends_with_the_shell(self):
        import kos.init as kinit
        from kos.adminslot import AdminStore
        with self.authority(PW).authorize("admin.create") as g:
            AdminStore(self.paths).create(b"admin password 123", g.share_master(), KdfParams.fresh(n=2**10))
        for typed, want in (("admin password 123", True), (PW, False)):
            seen = {}
            living_leader()

            def shell(console, as_root=False, started=None):
                if started:
                    started(os.getsid(0))
                a = Authority(self.paths, ScriptedPrompter([]), elevation=elevate.Session(self.paths))
                try:
                    a.authorize("app.install", "x").close()
                    seen["free"] = True
                except AssertionError:                      # it asked, and the script has no answer
                    seen["free"] = False
                return 0

            with mock.patch.object(kinit, "TTYPrompter", lambda c: ScriptedPrompter([typed])), \
                    mock.patch.object(kinit, "AdminKeyboard", lambda paths: self.kb()), \
                    mock.patch.object(kinit, "start_shell", shell), \
                    mock.patch.object(kinit.time, "sleep", lambda s: None):
                with self.assertRaises(AssertionError):
                    kinit.login_loop(self.paths, "/dev/null")
            self.assertEqual(seen["free"], want)
            self.assertIsNone(elevate.Session(self.paths).status())


class TestOnARealTerminal(Env):
    """The commands themselves, in a real pseudo-terminal, with a real shell between them."""

    def test_admin_on_then_no_password_then_off(self):
        self.walk_through(None)

    @unittest.skipUnless(os.geteuid() == 0, "needs root to become another user")
    def test_the_same_as_an_ordinary_user_like_the_owners_shell(self):
        for p in [self.paths.root, *self.paths.root.rglob("*")]:
            os.chown(p, 1000, 1000)
        self.walk_through(1000)

    def walk_through(self, uid):
        env = {**os.environ, "KOS_ROOT": str(self.paths.root), "PS1": "", "PS2": "", "PYTHONPATH": str(ROOT)}
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(ROOT)
            if uid is not None:
                os.setgroups([])
                os.setresgid(uid, uid, uid)
                os.setresuid(uid, uid, uid)
            os.execve("/bin/sh", ["sh"], env)
        self.addCleanup(lambda: (os.kill(pid, signal.SIGKILL), os.waitpid(pid, 0), os.close(fd)))
        buf = [""]

        def until(pattern, seconds=60):
            deadline = time.monotonic() + seconds
            while not re.search(pattern, buf[0]):
                if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
                    self.fail(f"no {pattern!r} in {buf[0]!r}")
                buf[0] += os.read(fd, 65536).decode(errors="replace")
            out, buf[0] = buf[0], ""
            return out

        def kos(line):
            os.write(fd, f"{sys.executable} -m kos.cli {line}; echo code=$?=\n".encode())

        kos("ps")
        until("Password to .*: ")
        os.write(fd, PW.encode() + b"\n")
        until(r"code=0=")
        kos("admin on --minutes 5")
        until("Password to .*: ")
        os.write(fd, PW.encode() + b"\n")
        self.assertIn("ON in this terminal", until(r"code=\d="))
        for _ in range(3):
            kos("ps")
            self.assertNotIn("Password", until(r"code=0="))
        kos("admin off")
        self.assertIn("ended", until(r"code=0="))
        kos("ps")
        until("Password to .*: ")


if __name__ == "__main__":
    unittest.main()
