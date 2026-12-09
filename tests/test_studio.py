"""Studio (``apps/studio``): finds the steps you repeat in the authorization log and runs them as routines.

Driven through the real ``kos.sdk.App`` (every message it sends goes through the OS's own validator), the
real authorization log and the real ``audit.tail`` service with a scripted password prompt, and packed
through the real proof gate. What is not covered: a live session with a broker and a real OS prompt."""

import importlib.util
import json
import sys
import tempfile
import unittest
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import sdk  # noqa: E402
from kos.auth import AuditLog, Authority, AuthorizationDenied, KdfParams, PasswordStore, Throttle  # noqa: E402
from kos.kapp import KApp, pack  # noqa: E402
from kos.paths import Paths  # noqa: E402
from kos.prompt import ScriptedPrompter  # noqa: E402
from kos.protocol import validate_app_message  # noqa: E402
from kos.services import ServiceHost  # noqa: E402

DIR = ROOT / "apps" / "studio"
spec = importlib.util.spec_from_file_location("studio_app", DIR / "app.py")
studio = importlib.util.module_from_spec(spec)
spec.loader.exec_module(studio)

PW = "correct horse"


def granted(*pairs):
    return [{"t": "2026-12-04 10:00:00", "outcome": "granted", "action": a, "target": t} for a, t in pairs]


class OS(sdk.App):
    """The real SDK, with the socket swapped for: validate every message as the OS would, keep a vault,
    and answer services from a function."""

    def __init__(self, services=None, vault=None, refuse_writes=False):
        self.mode, self.width, self.height = "tui", 80, 24
        self.devices, self.address, self.extensions = set(), "", []
        self._queue, self._seq, self.ai_error, self.vault_error = deque(), 0, "", ""
        self.sent, self.vault, self.services = [], dict(vault or {}), services or {}
        self.refuse_writes, self.replies = refuse_writes, deque()
        self.pages, self._drawn_pages, self._page_buttons, self._page_size = True, False, [], (80, 24)

    def send(self, obj):
        validate_app_message(json.loads(json.dumps(obj)), self.mode)     # raises ProtocolError like the OS
        self.sent.append(obj)
        if obj["cmd"] == "vault":
            self.replies.append(self._vault_reply(obj))
        elif obj["cmd"] == "service":
            fn = self.services.get(obj["name"])
            reply = fn(obj["args"]) if fn else {"ok": False, "detail": "no such service", "data": {}}
            self.replies.append(dict(reply, cmd="service", id=obj["id"]))

    def _vault_reply(self, m):
        r = {"cmd": "vault", "id": m["id"], "ok": True, "detail": ""}
        if m["op"] == "put":
            if self.refuse_writes:
                return dict(r, ok=False, detail="storage is full")
            self.vault[m["key"]] = m["value"]
        elif m["op"] == "get":
            if m["key"] not in self.vault:
                return dict(r, ok=False, detail="no such key")
            r["value"] = self.vault[m["key"]]
        elif m["op"] == "list":
            r["keys"] = sorted(self.vault)
        elif m["op"] == "delete":
            r["ok"] = self.vault.pop(m["key"], None) is not None
        return r

    def _read_event(self):
        return self.replies.popleft() if self.replies else None

    def opens(self):
        return [(m["app"], m["mode"]) for m in self.sent if m["cmd"] == "request" and m["action"] == "open"]

    def screen_text(self):
        last = [m for m in self.sent if m["cmd"] == "screen"][-1]
        return "\n".join(last["lines"]) + "\n" + last["status"]


def tail_of(entries):
    return {"audit.tail": lambda args: {"ok": True, "detail": "", "data": {"entries": entries}}}


def press(app, st, *keys):
    for k in keys:
        studio.handle(app, st, {"cmd": "key", "key": k})
        studio.draw(app, st)


WORKDAY = granted(("app.open", "mail"), ("app.open", "notes"), ("file.write", "/home/z/todo.txt"),
                  ("app.open", "zip"), ("app.open", "mail"), ("app.open", "notes"),
                  ("file.write", "/home/z/todo.txt"), ("code.run", "sandbox"),
                  ("app.open", "mail"), ("app.open", "notes"), ("file.write", "/home/z/todo.txt"))


class TestSpotting(unittest.TestCase):
    def test_a_run_done_three_times_is_found_and_its_parts_are_not_listed_again(self):
        found = studio.find_repeats(studio.steps_from_log(WORKDAY))
        self.assertEqual(found[0]["steps"], [["app.open", "mail"], ["app.open", "notes"],
                                             ["file.write", "/home/z/todo.txt"]])
        self.assertEqual(found[0]["seen"], 3)
        self.assertNotIn([["app.open", "mail"], ["app.open", "notes"]], [f["steps"] for f in found])

    def test_refusals_retries_bookkeeping_and_studio_itself_are_not_steps(self):
        log = granted(("app.open", "mail"), ("app.open", "mail"), ("layer.gui", "mail"), ("audit.read", ""),
                      ("app.open", "studio"))
        log.append({"t": "x", "outcome": "bad-password", "action": "app.open", "target": "evil"})
        log.append({"t": "x", "outcome": "denied", "action": "app.remove", "target": "mail"})
        self.assertEqual(studio.steps_from_log(log), [["app.open", "mail"]])

    def test_nothing_repeated_is_nothing_found_and_one_step_over_and_over_is_not_a_routine(self):
        self.assertEqual(studio.find_repeats(studio.steps_from_log(granted(("app.open", "a"), ("app.open", "b")))), [])
        alternating = [["app.open", "a"], ["app.open", "b"]] * 4
        self.assertTrue(all(len({tuple(s) for s in f["steps"]}) > 1 for f in studio.find_repeats(alternating)))

    def test_overlapping_sightings_are_counted_once(self):
        steps = [["x", "1"], ["y", "1"], ["x", "1"], ["y", "1"], ["x", "1"]]
        seen = {tuple(map(tuple, f["steps"])): f["seen"] for f in studio.find_repeats(steps)}
        self.assertEqual(seen.get((("x", "1"), ("y", "1"), ("x", "1"))), None)   # x,y,x overlaps itself
        self.assertEqual(seen.get((("x", "1"), ("y", "1"))), 2)

    def test_hostile_log_lines_become_inert_text_or_nothing(self):
        log = [None, 3, "line", {"outcome": "granted"}, {"outcome": "granted", "action": 5, "target": ""},
               {"outcome": "granted", "action": "app.open", "target": "a\x1b[2J\nb" + "z" * 500}]
        steps = studio.steps_from_log(log)
        self.assertEqual(len(steps), 1)
        self.assertNotIn("\x1b", steps[0][1])
        self.assertLessEqual(len(steps[0][1]), 60)
        self.assertFalse(studio.can_do(steps[0]))               # not an app name: never asked of the OS
        self.assertEqual(studio.steps_from_log("not a list"), [])

    def test_prediction_names_what_you_usually_do_next(self):
        routine = {"key": "routine.1", "steps": [["app.open", "mail"], ["app.open", "notes"], ["code.run", "x"]],
                   "runs": 0}
        r, done = studio.predict([["app.open", "zip"], ["app.open", "mail"], ["app.open", "notes"]], [routine])
        self.assertEqual(done, 2)
        self.assertIsNone(studio.predict([["app.open", "zip"]], [routine]))


class TestRoutines(unittest.TestCase):
    def test_watch_save_and_run_opens_through_the_os_and_waits_for_you_on_the_rest(self):
        app = OS(tail_of(WORKDAY))
        st = studio.new_state()
        studio.handle(app, st, {"cmd": "hello"})
        press(app, st, "w")
        self.assertIn("3x  open mail -> open notes -> write file /home/z/todo.txt", app.screen_text())
        press(app, st, "s")
        self.assertIn("saved as 1", st["note"])
        stored = json.loads(app.vault["routine.1"])
        self.assertEqual(len(stored["steps"]), 3)
        self.assertEqual(len(st["routines"]), 1)
        st["steps"] = []                                     # no prediction: run from the start
        st["sel"] = len(st["patterns"])                      # the routine row
        press(app, st, "enter")
        self.assertEqual(app.opens(), [("mail", "tui")])     # one at a time: waits for the OS's answer
        studio.handle(app, st, {"cmd": "result", "action": "open", "ok": True, "detail": "opened mail", "id": "i1"})
        self.assertEqual(app.opens(), [("mail", "tui"), ("notes", "tui")])
        studio.handle(app, st, {"cmd": "result", "action": "open", "ok": True, "detail": "opened notes", "id": "i2"})
        self.assertEqual(st["runner"].waiting, "you")         # writing a file is yours to do
        self.assertIn("now do: write file /home/z/todo.txt", st["runner"].log[-1])
        press(app, st, "n")
        self.assertTrue(st["runner"].done)
        self.assertEqual(json.loads(app.vault["routine.1"])["runs"], 1)

    def test_a_refused_open_stops_the_routine_and_nothing_after_it_runs(self):
        app = OS(vault={"routine.1": json.dumps({"steps": [["app.open", "a"], ["app.open", "b"]], "runs": 0})})
        st = studio.new_state()
        studio.handle(app, st, {"cmd": "hello"})
        press(app, st, "enter")
        studio.handle(app, st, {"cmd": "result", "action": "open", "ok": False, "detail": "cancelled"})
        self.assertEqual(app.opens(), [("a", "tui")])
        self.assertTrue(st["runner"].done)
        self.assertIn("stopped", st["runner"].log[-1])
        studio.handle(app, st, {"cmd": "result", "action": "open", "ok": True, "detail": "late"})
        self.assertEqual(app.opens(), [("a", "tui")])

    def test_x_stops_and_a_stray_answer_does_nothing(self):
        app = OS(vault={"routine.1": json.dumps({"steps": [["app.open", "a"], ["app.open", "b"]], "runs": 0})})
        st = studio.new_state()
        studio.handle(app, st, {"cmd": "hello"})
        press(app, st, "enter", "x")
        studio.handle(app, st, {"cmd": "result", "action": "open", "ok": True, "detail": ""})
        self.assertEqual(app.opens(), [("a", "tui")])

    def test_tampered_or_hostile_stored_routines_are_ignored(self):
        bad = {"routine.1": "not json", "routine.2": json.dumps({"steps": [["app.open", "a"]]}),
               "routine.3": json.dumps({"steps": [["app.open", "a\x1b"], ["app.open", "b"]]}),
               "routine.4": json.dumps({"steps": [["app.open", "a", "x"], ["app.open", "b"]]}),
               "routine.5": json.dumps({"steps": [["app.open", "a"]] * 50}),
               "routine.6": json.dumps([1, 2]),
               "routine.7": json.dumps({"steps": [["app.open", "a"], ["app.open", "b"]], "runs": -4}),
               "other": "x"}
        rs = studio.load_routines(OS(vault=bad))
        self.assertEqual([r["key"] for r in rs], ["routine.7"])
        self.assertEqual(rs[0]["runs"], 0)

    def test_an_unsafe_app_name_is_never_asked_of_the_os_it_waits_for_you(self):
        app = OS(vault={"routine.1": json.dumps({"steps": [["app.open", "../etc"], ["app.open", "Bad Name"]]})})
        st = studio.new_state()
        studio.handle(app, st, {"cmd": "hello"})
        press(app, st, "enter")
        self.assertEqual(app.opens(), [])
        self.assertEqual(st["runner"].waiting, "you")

    def test_refused_write_is_reported_and_duplicates_are_not_saved(self):
        steps = [["app.open", "a"], ["app.open", "b"]]
        self.assertIn("not saved: storage is full", studio.save_routine(OS(refuse_writes=True), [], steps))
        self.assertEqual(studio.save_routine(OS(), [{"key": "routine.1", "steps": steps, "runs": 0}], steps),
                         "already a routine")

    def test_delete(self):
        app = OS(vault={"routine.1": json.dumps({"steps": [["app.open", "a"], ["app.open", "b"]]})})
        st = studio.new_state()
        studio.handle(app, st, {"cmd": "hello"})
        press(app, st, "d")
        self.assertEqual(app.vault, {})
        self.assertEqual(st["routines"], [])

    def test_refused_watch_says_so_and_finds_nothing(self):
        app = OS({"audit.tail": lambda a: {"ok": False, "detail": "cancelled", "data": {}}})
        st = studio.new_state()
        press(app, st, "w")
        self.assertIn("Not read: cancelled", app.screen_text())
        self.assertFalse(st["looked"])

    def test_escape_leaves(self):
        self.assertFalse(studio.handle(OS(), studio.new_state(), {"cmd": "key", "key": "escape"}))


class TestAgainstTheRealLog(unittest.TestCase):
    """The log's real shape, written by the real Authority and read by the real audit.tail service."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        root.chmod(0o755)
        self.paths = Paths(root)
        PasswordStore(self.paths).create(PW.encode(), KdfParams.fresh(n=2**10), throttle_base=0)

    def authority(self, *answers):
        return Authority(self.paths, ScriptedPrompter(answers), Throttle(self.paths, base=0))

    def test_real_log_lines_become_steps_and_a_repeat_is_found(self):
        for _ in range(2):
            for action, target in (("app.open", "mail"), ("app.open", "notes")):
                with self.authority(PW).authorize(action, target):
                    pass
        with self.assertRaises(AuthorizationDenied):
            with self.authority(None).authorize("app.remove", "mail"):
                pass
        host = ServiceHost(self.paths, "studio", frozenset({"audit"}))
        reply = host.call({"cmd": "service", "id": 1, "name": "audit.tail", "args": {"n": 500}}, self.authority(PW))
        self.assertTrue(reply["ok"], reply)
        steps = studio.steps_from_log(reply["data"]["entries"])
        self.assertEqual(steps, [["app.open", "mail"], ["app.open", "notes"]] * 2)
        self.assertEqual(studio.find_repeats(steps)[0]["seen"], 2)
        self.assertTrue(all(studio.can_do(s) for s in steps))
        self.assertTrue(any(e["action"] == "audit.read" for e in AuditLog(self.paths).entries()))

    def test_without_the_audit_group_the_os_refuses_before_any_password(self):
        host = ServiceHost(self.paths, "studio", frozenset())
        reply = host.call({"cmd": "service", "id": 1, "name": "audit.tail", "args": {"n": 500}}, self.authority())
        self.assertFalse(reply["ok"])


class TestPackaging(unittest.TestCase):
    def test_packs_through_the_proof_gate_with_only_what_it_needs(self):
        with tempfile.TemporaryDirectory() as t:
            m = pack(DIR, Path(t) / "studio.kapp")
            self.assertEqual(KApp.from_file(Path(t) / "studio.kapp").manifest.name, "studio")
        self.assertEqual(sorted(m.permissions), ["service:audit", "storage", "system"])

    def test_imports_only_the_sdk_from_the_os(self):
        src = (DIR / "app.py").read_text()
        kos_imports = [l for l in src.splitlines() if l.startswith(("from kos", "import kos"))]
        self.assertEqual(kos_imports, ["from kos.sdk import App"])


if __name__ == "__main__":
    unittest.main()
