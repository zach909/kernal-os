"""Run one app as administrator (``kos run --admin``, kos/elevate.py AppRun): what it gives, and what it does not."""

import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from kos import cli, elevate, layers  # noqa: E402
from kos.auth import ACTIONS, Authority, AuthorizationDenied  # noqa: E402
from kos.autonomy import AUTONOMOUS_ACTIONS, PRIVILEGED_ACTIONS  # noqa: E402
from kos.kapp import KApp, KAppError, pack  # noqa: E402
from kos.lang import interpret  # noqa: E402
from kos.permit import PermitError, PermitStore  # noqa: E402
from kos.prompt import ScriptedPrompter  # noqa: E402
from kos.protocol import ProtocolError, validate_app_message  # noqa: E402
from kos.registry import Registry  # noqa: E402
from kos.store import AppStore  # noqa: E402
from kos.system import SystemBridge, bridge_for, open_background  # noqa: E402
from test_elevate import leader_alive  # noqa: E402
import test_kos as tk  # noqa: E402
from test_kos import PW, AdminEnv  # noqa: E402

KOS = f"{sys.executable} -m kos.cli"

# Asks for a file listing, then for a file to be written, then shows both answers.
TOOL = '''
from kos.sdk import App


def main():
    app = App()
    seen = ["", ""]
    for ev in app.events():
        if ev["cmd"] == "hello":
            app.send({"cmd": "service", "id": 1, "name": "files.list", "args": {"path": "%s"}})
        elif ev["cmd"] == "service":
            seen[0] = "LIST-" + ("YES" if ev["ok"] else "NO")
            app.request_write("%s/made.txt", "by the tool")
        elif ev["cmd"] == "result":
            seen[1] = "WRITE-" + ("YES" if ev["ok"] else "NO") + " " + ev["detail"][:60]
        app.screen("Tool", seen)
'''


class RunEnv(AdminEnv):
    def setUp(self):
        super().setUp()
        alive = leader_alive(os.getsid(0))
        alive.start()
        self.addCleanup(alive.stop)
        self.work = Path(self.tmp.name).joinpath("work")
        self.work.mkdir()
        AppStore(self.paths).install(self.kapp, self.authority(PW))
        PermitStore(self.paths).grant("hello", KApp.from_file(self.kapp).manifest.permissions)

    def tearDown(self):
        elevate.end(self.paths)
        super().tearDown()

    def passage(self, *answers, name="hello"):
        self.auth = self.authority(*answers)
        return layers.traverse(self.paths, self.auth, layers.Request("run", name, admin=True))

    def serving(self, run, *answers, app="hello"):
        """The authority of a session that serves ``app``."""
        self.prompter = ScriptedPrompter(answers)
        a = Authority(self.paths, self.prompter, elevation=run)
        a.asking_app = app
        return a

    def spawner(self, inst, app, mode, policy, registry, log_path, cache_dir=None):
        self.proc = subprocess.Popen(["sleep", "60"], start_new_session=True)
        self.addCleanup(lambda: (self.proc.kill(), self.proc.wait()))
        inst.status, inst.broker_pid = "running", self.proc.pid
        registry.write(inst)

    def nothing_answers(self, seconds=15):
        """Every holder is gone (it may take a moment to exit after it gave up the key)."""
        deadline = time.monotonic() + seconds
        for s in self.sockets():
            while (c := elevate._connect(self.paths, s.stem)) is not None:
                c.close()
                self.assertLess(time.monotonic(), deadline, "a holder is still there")
                time.sleep(0.1)

    def sockets(self):
        return list(self.paths.runtime.glob(f"{elevate.FOLDER}*/{elevate.RUN}*.sock"))


class TestStarting(RunEnv):
    def test_it_asks_for_the_password_once_and_says_what_for(self):
        p = self.passage(PW)
        self.assertEqual(len(self.prompter.asked), 1)
        self.assertIn("run app as administrator 'hello'", self.prompter.asked[0])
        self.assertTrue(p.admin_run.status())
        self.assertIn(("app.admin", "hello", "granted"),
                      [(e["action"], e["target"], e["outcome"]) for e in self.auth.audit.entries()])

    def test_an_ordinary_run_is_not_one(self):
        p = layers.traverse(self.paths, self.authority(PW), layers.Request("run", "hello"))
        self.assertIsNone(p.admin_run)

    def test_it_needs_the_password_inside_an_admin_session_too(self):
        with self.authority(PW).authorize("admin.session") as g:
            elevate.start(self.paths, g.share_master(), os.getsid(0), 5)
        prompter = ScriptedPrompter([PW])
        a = Authority(self.paths, prompter, elevation=elevate.Session(self.paths))
        layers.traverse(self.paths, a, layers.Request("run", "hello", admin=True))
        self.assertIn("Password", prompter.asked[0])

    def test_a_wrong_password_starts_nothing(self):
        with self.assertRaises(AuthorizationDenied):
            self.passage("no", "no", "no")
        self.assertEqual(self.sockets(), [])

    def test_no_permit_no_question(self):
        PermitStore(self.paths).revoke("hello")
        with self.assertRaises(PermitError):
            self.passage()
        self.assertEqual(self.prompter.asked, [])

    def test_an_app_that_fails_its_proof_does_not_run_as_administrator_either(self):
        from kos.proof import ProofError
        with mock.patch("kos.store.proof.require", side_effect=ProofError("broken proof")):
            with self.assertRaises(ProofError):
                self.passage(PW)
        self.assertEqual(self.sockets(), [])

    def test_a_changed_app_does_not_run_as_administrator(self):
        f = self.paths.apps.joinpath("hello.kapp")
        f.write_bytes(f.read_bytes() + b"x")
        with self.assertRaises(Exception) as ctx:
            self.passage(PW)
        self.assertEqual(ctx.exception.layer, "kernel")
        self.assertEqual(self.sockets(), [])

    def test_a_refusal_after_the_password_ends_it(self):
        with mock.patch("kos.layers.firewall.prepare_launch", side_effect=KAppError("no")):
            with self.assertRaises(KAppError):
                self.passage(PW)
        self.nothing_answers()

    def test_an_add_on_cannot(self):
        from kos import system
        row = dict(system.describe_app(self.paths, "hello"), kind="extension", extends="web")
        with mock.patch("kos.system.describe_app", return_value=row):
            with self.assertRaises(KAppError):
                self.passage()
        self.assertEqual(self.prompter.asked, [])

    def test_no_token_stands_in_for_it(self):
        self.assertNotIn(layers.RUN_ADMIN, AUTONOMOUS_ACTIONS | PRIVILEGED_ACTIONS)
        self.assertEqual(elevate.decide(layers.RUN_ADMIN, True, True), elevate.NEEDS_PASSWORD)

    def test_not_in_a_kernel_cell(self):
        with mock.patch.dict(os.environ, {"KOS_ROOT": str(self.paths.root)}):
            args = cli.build_parser().parse_args(["run", "--admin", "--cell", "c", "hello"])
            with self.assertRaises(KAppError):
                cli.cmd_run(args, self.paths)


class TestWhatItGives(RunEnv):
    def setUp(self):
        super().setUp()
        self.run_ = self.passage(PW).admin_run

    def test_every_action(self):
        for action in ACTIONS:
            a = self.serving(self.run_, PW)
            kind = elevate.decide(action, True, True)
            if kind == elevate.ASKED:
                a = self.serving(self.run_, True)
            a.authorize(action, "x").close()
            asked = "".join(self.prompter.asked)
            want = {elevate.FREE: "", elevate.ASKED: "Allow hello to", elevate.NEEDS_PASSWORD: "Password"}[kind]
            self.assertTrue(asked.startswith(want) and bool(asked) == bool(want), (action, kind, asked))

    def test_only_looking_is_free(self):
        for action in ACTIONS:
            if elevate.decide(action, True, True) == elevate.FREE:
                self.assertIn(action, elevate.LOOK)
        self.assertEqual(elevate.decide("autofill.fill", True, True), elevate.ASKED)

    def test_power_that_outlives_the_run_still_needs_the_password(self):
        for action in (elevate.APP_PASSWORD - {"file.write"}) | elevate.PASSWORD:
            self.assertEqual(elevate.decide(action, True, True), elevate.NEEDS_PASSWORD, action)

    def test_a_no_is_a_no(self):
        with self.assertRaises(AuthorizationDenied):
            self.serving(self.run_, False).authorize("app.install", "x")

    def test_it_is_for_that_app_only(self):
        self.serving(self.run_, PW, app="other").authorize("file.view", "/x").close()
        self.assertIn("Password", self.prompter.asked[0])
        self.assertIsNone(elevate.app_run(self.paths, "other", self.run_.token))

    def test_the_holder_enforces_it_whatever_the_client_says(self):
        def raw(**msg):
            s = elevate._connect(self.paths, self.run_.sid)
            with s:
                return elevate._ask(s, {"op": "grant", "target": "", "app": "hello", "yes": False, **msg})
        self.assertTrue(raw(action="file.view")["ok"])
        self.assertFalse(raw(action="file.view", app="")["ok"])           # not even as the owner's own command
        self.assertFalse(raw(action="file.view", app="other")["ok"])
        self.assertFalse(raw(action="app.install")["ok"])                 # a change without a yes
        self.assertFalse(raw(action="app.permit", yes=True)["ok"])
        self.assertFalse(raw(action="auth.change", yes=True)["ok"])

    def test_the_admin_write_asks_yes_or_no_and_only_for_an_administrator(self):
        with mock.patch.dict(os.environ, {"KOS_DEV_ADMIN_WEAK": "1"}):
            from kos.admin import AdminKeyboard
            with self.authority(PW).authorize("admin.boot") as g:
                AdminKeyboard(self.paths).boot(g)
            out = self.work.joinpath("a.txt")
            req = {"cmd": "request", "action": "write", "path": str(out), "text": "hi"}
            sent = []
            self.assertIsNone(bridge_for(self.paths, "hello", ()))        # the ordinary app cannot even ask
            bridge = bridge_for(self.paths, "hello", ("admin",))
            bridge.handle(req, sent.append, self.serving(self.run_, False))
            self.assertFalse(sent[-1]["ok"])
            self.assertFalse(out.exists())
            bridge.handle(req, sent.append, self.serving(self.run_, True))
            self.assertTrue(sent[-1]["ok"], sent[-1])
            self.assertEqual(out.read_text(), "hi")
            self.assertIn(str(out), self.prompter.asked[0])


class TestEnding(RunEnv):
    def gone(self, run, seconds=15):
        deadline = time.monotonic() + seconds
        while run.status() and time.monotonic() < deadline:
            time.sleep(0.2)
        return run.status() is None

    def test_it_ends_with_the_app(self):
        inst = open_background(self.paths, self.authority(PW), "hello", spawner=self.spawner, admin=True)
        run = elevate.app_run(self.paths, "hello", Registry(self.paths).get(inst.id).admin_run)
        self.assertTrue(run.status())
        self.proc.kill()
        self.proc.wait()
        self.assertTrue(self.gone(run))
        self.serving(run, PW).authorize("file.view", "/x").close()        # back to the password
        self.assertIn("Password", self.prompter.asked[0])

    def test_it_is_tied_to_one_process_once_and_by_the_launcher_only(self):
        run = self.passage(PW).admin_run
        ask = f"from kos import elevate; from kos.paths import Paths; from pathlib import Path; import os; " \
              f"print(elevate._ask(elevate._connect(Paths(Path({str(self.paths.root)!r})), {run.sid!r}), " \
              f"{{'op': 'follow', 'pid': os.getppid()}}))"
        out = subprocess.run([sys.executable, "-c", ask], cwd=ROOT, capture_output=True, text=True).stdout
        self.assertIn("'ok': False", out)
        self.assertTrue(run.follow(os.getpid()))
        self.assertFalse(run.follow(os.getpid()))                         # a second time ends it
        self.assertIsNone(run.status())

    def test_an_app_that_did_not_start_leaves_nothing_on(self):
        def broken(*a, **k):
            raise OSError("no")
        with self.assertRaises(OSError):
            open_background(self.paths, self.authority(PW), "hello", spawner=broken, admin=True)
        self.nothing_answers()

    def test_admin_lock_ends_it(self):
        run = self.passage(PW).admin_run
        self.assertTrue(elevate.end(self.paths))
        self.assertIsNone(run.status())

    def test_a_token_from_a_changed_record_is_no_path(self):
        for bad in ("", "../../x", "0" * 15, "0" * 16 + "\n", "0" * 16):
            self.assertIsNone(elevate.app_run(self.paths, "hello", bad))


class TestAsking(RunEnv):
    def test_the_protocol(self):
        ask = {"cmd": "request", "action": "open", "app": "hello"}
        self.assertTrue(validate_app_message({**ask, "admin": True}, "tui")["admin"])
        self.assertNotIn("admin", validate_app_message({**ask, "admin": False}, "tui"))
        for bad in (1, "true", None, []):
            with self.assertRaises(ProtocolError):
                validate_app_message({**ask, "admin": bad}, "tui")

    def test_an_app_may_ask_and_the_owner_types_the_password(self):
        bridge, sent = SystemBridge(self.paths, self.spawner), []
        req = validate_app_message({"cmd": "request", "action": "open", "app": "hello", "admin": True}, "tui")
        bridge.handle(req, sent.append, self.authority(PW))
        self.assertTrue(sent[-1]["ok"], sent[-1])
        self.assertIn("as administrator 'hello'", self.prompter.asked[0])
        self.assertTrue(Registry(self.paths).get(sent[-1]["id"]).admin_run)

    def test_an_app_running_as_administrator_cannot_make_another_one(self):
        run = self.passage(PW).admin_run
        bridge, sent = SystemBridge(self.paths, self.spawner), []
        bridge.handle({"cmd": "request", "action": "open", "app": "hello", "mode": "tui", "admin": True},
                      sent.append, self.serving(run, None))
        self.assertFalse(sent[-1]["ok"])
        self.assertIn("Password", self.prompter.asked[0])

    def test_in_words(self):
        for said in ("run hello as administrator", "Run Hello as an admin.", "run as administrator hello",
                     "ejecuta hello como administrador", "lance hello en tant qu'administrateur",
                     "starte hello als Administrator"):
            self.assertEqual(interpret(said).argv, ("run", "--admin", "hello"), said)
        self.assertEqual(interpret("open graphical hello as admin").argv, ("open", "--admin", "graphical", "hello"))
        self.assertEqual(interpret("run admin").argv, ("run", "admin"))
        self.assertNotIn("--admin", interpret('run "hello as admin"').argv)


class TestFromTheAppLibrary(tk.DesktopSessionEnv):
    def test_a_asks_for_it_and_the_password_is_typed_in_the_os_prompt(self):
        AppStore(self.paths).install(self.kapp, self.authority(PW))
        PermitStore(self.paths).grant("hello")
        s = self.start(tk.SYSTEM_DIR / "app-library", "app-library", bridge=SystemBridge(self.paths))
        self.boot_both()
        threading.Timer(3, lambda: self.devices.push(*tk._keys("a"))).start()
        self.when_modal("Password to run app as administrator 'hello'", [*tk._keys(PW), tk.ENTER])
        stop = threading.Timer(25, lambda: self.devices.push({"type": "interrupt"}))
        stop.start()
        self.addCleanup(stop.cancel)
        s.run(first_frame_timeout=1)
        self.assertIsNotNone(self.outcome["switch"], self.output()[-1500:])
        inst = Registry(self.paths).get(self.outcome["switch"][1])
        self.addCleanup(lambda: os.kill(inst.broker_pid, signal.SIGTERM))
        with leader_alive(os.getsid(0)):
            self.assertTrue(elevate.app_run(self.paths, "hello", inst.admin_run))
        elevate.end(self.paths)


class TestOnARealTerminal(RunEnv):
    """The real command, the real sandbox and a real app, in a pseudo-terminal."""

    def setUp(self):
        super().setUp()
        src = Path(self.tmp.name).joinpath("tool")
        src.mkdir()
        src.joinpath("manifest.json").write_text(json.dumps(
            {"name": "tool", "version": "1.0", "runtime": "python", "entry": "app:main",
             "modes": ["tui", "graphical"], "permissions": ["service:files"]}))
        src.joinpath("app.py").write_text(TOOL % (self.work, self.work))
        pack(src, src.with_suffix(".kapp"))
        AppStore(self.paths).install(src.with_suffix(".kapp"), self.authority(PW))
        PermitStore(self.paths).grant("tool", ["service:files"])
        with mock.patch.dict(os.environ, {"KOS_DEV_ADMIN_WEAK": "1"}):
            from kos.admin import AdminKeyboard
            with self.authority(PW).authorize("admin.boot") as g:
                AdminKeyboard(self.paths).boot(g)

    def terminal(self, script):
        env = {**os.environ, "KOS_ROOT": str(self.paths.root), "KOS_DEV_ADMIN_WEAK": "1", "TERM": "xterm",
               "PYTHONPATH": str(ROOT)}
        pid, fd = pty.fork()
        if pid == 0:
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("4H", 40, 150, 0, 0))
            os.chdir(ROOT)
            os.execve("/bin/sh", ["sh", "-c", script], env)
        self.addCleanup(lambda: (os.kill(pid, signal.SIGKILL), os.waitpid(pid, 0), os.close(fd)))
        self.fd, self.buf = fd, ""

    def until(self, pattern, seconds=60):
        deadline = time.monotonic() + seconds
        while not re.search(pattern, text := re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", self.buf)):
            if not select.select([self.fd], [], [], max(0, deadline - time.monotonic()))[0]:
                self.fail(f"no {pattern!r} in {re.sub(" +", " ", text)[-3000:]!r}")
            self.buf += os.read(self.fd, 65536).decode(errors="replace")
        return text

    def answer(self, prompts):
        """Answer these prompts, in whatever order the app and the OS happen to ask them."""
        seen, left = [], dict(prompts)
        while left:
            text = self.until("|".join(left))
            asked = next(p for p in left if p in text)
            seen.append(asked)
            self.buf = ""
            time.sleep(1.3)                 # a yes counts only after a quiet second
            os.write(self.fd, left.pop(asked))
        return seen

    def test_as_administrator_one_password_then_a_yes(self):
        self.terminal(f"{KOS} run --admin tool")
        self.until("Password to run app as administrator 'tool'")
        os.write(self.fd, PW.encode() + b"\n")
        prompts = self.answer({"Allow tool to write file": b"y", "Boot mouse": b"n", "Boot keyboard": b"n"})
        self.assertEqual(len(prompts), 3)                  # and nothing else: the listing asked for nothing
        self.assertIn("ADMINISTRATOR", self.until("LIST-YES[^$]*WRITE-YES"))
        self.assertEqual(self.work.joinpath("made.txt").read_text(), "by the tool")

    def test_opened_in_the_background_it_still_is_one_in_this_terminal_and_ends_when_closed(self):
        self.terminal(f"""id=$({KOS} open --admin tool | sed -n 's/^opened.* as //p'); {KOS} attach $id; """
                      f"echo LEFT; read x")
        self.until("Password to run app as administrator 'tool'")
        os.write(self.fd, PW.encode() + b"\n")
        self.answer({"Allow tool to write file": b"y", "Boot mouse": b"n", "Boot keyboard": b"n"})
        self.assertIn("ADMINISTRATOR", self.until("LIST-YES[^$]*WRITE-YES"))
        inst = Registry(self.paths).list()[0]
        self.assertTrue(inst.admin_run)
        self.assertIsNone(elevate.app_run(self.paths, "tool", inst.admin_run))     # another terminal session: no
        os.write(self.fd, b"\x03")              # Ctrl-C copies: the app is still there
        self.assertIn("ADMINISTRATOR", self.until("copied"))
        os.write(self.fd, b"\x11")              # Ctrl-Q leaves
        self.until("LEFT")
        os.kill(inst.broker_pid, signal.SIGTERM)
        self.nothing_answers()

    def test_not_as_administrator_the_same_app_needs_the_password_and_cannot_write(self):
        self.terminal(f"{KOS} run tool")
        self.until("Password to run app 'tool'")
        os.write(self.fd, PW.encode() + b"\n")
        self.answer({"Password to view file": PW.encode() + b"\r", "Boot mouse": b"n", "Boot keyboard": b"n"})
        self.until("LIST-YES[^$]*WRITE-NO")
        self.assertFalse(self.work.joinpath("made.txt").exists())


if __name__ == "__main__":
    unittest.main()
