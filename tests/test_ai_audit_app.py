"""The AI Audit and Search Folders apps (apps/ai-audit, apps/search-folders): they only ask the OS's services, show
hostile text as plain text, and send exactly the undo the owner pressed."""

from __future__ import annotations

import importlib.util
import json
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import protocol  # noqa: E402
from kos.kapp import pack  # noqa: E402
from kos.sdk import App  # noqa: E402


def load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def drive(mod, events, services):
    """Run ``mod.main()`` against a fake OS: the next event goes after each screen the app draws; every service call
    is answered by ``services[name](args)``. Returns every message the app sent."""
    a, b = socket.socketpair()
    sent, queue = [], list(events)

    def os_side():
        f = b.makefile("rb")
        b.sendall(json.dumps(queue.pop(0)).encode() + b"\n")
        for line in f:
            m = json.loads(line)
            protocol.validate_app_message(m, "tui")
            sent.append(m)
            if m["cmd"] == "service":
                data = services[m["name"]](m["args"])
                ok = not isinstance(data, str)
                ans = {"cmd": "service", "id": m["id"], "ok": ok, "detail": data if not ok else "",
                       "data": data if ok else {}}
                b.sendall(json.dumps(ans).encode() + b"\n")
            elif m["cmd"] == "screen" and queue:
                b.sendall(json.dumps(queue.pop(0)).encode() + b"\n")
            elif m["cmd"] == "exit":
                break
    t = threading.Thread(target=os_side, daemon=True)
    t.start()
    mod.App = lambda **kw: App(a)
    try:
        mod.main()
    finally:
        a.close()
    t.join(5)
    b.close()
    return sent


HELLO = {"cmd": "hello", "mode": "tui", "width": 80, "height": 24}


def key(k):
    return {"cmd": "key", "key": k}


class TestAiAudit(unittest.TestCase):
    def setUp(self):
        self.m = load("apps/ai-audit/app.py", "ai_audit_app")
        self.rows = [{"id": 3, "t": 1_765_000_000, "kind": "tool", "run": "r1", "tool": "write_file",
                      "what": "CREATE todo.md (5 bytes)\x1b[2J", "outcome": "done", "reversible": True, "undone": 0},
                     {"id": 1, "t": 1_765_000_000, "kind": "run", "run": "r1", "tool": "", "what": "tidy notes",
                      "outcome": "started", "reversible": False, "undone": 0}]
        self.undos = []

    def services(self):
        return {"aiaudit.list": lambda a: {"entries": self.rows, "total": 2},
                "aiaudit.show": lambda a: {**self.rows[0], "why": "the user asked", "permission":
                                           {"action": "agent.tool", "rule": "every"},
                                           "explain": ["The assistant did: CREATE todo.md.", "Allowed by: agent.tool."]},
                "aiaudit.undo": lambda a: (self.undos.append(a), {"undone": [a["id"]], "entry": 9})[1]}

    def test_list_why_and_undo(self):
        sent = drive(self.m, [HELLO, key("enter"), key("u"), key("escape"), key("U"), key("escape")], self.services())
        names = [m["name"] for m in sent if m["cmd"] == "service"]
        self.assertEqual(names[0], "aiaudit.list")
        self.assertIn("aiaudit.show", names)
        self.assertEqual(self.undos, [{"id": 3, "run": False}, {"id": 3, "run": True}])
        screens = [m for m in sent if m["cmd"] == "screen"]
        self.assertTrue(any("Allowed by" in " ".join(s["lines"]) for s in screens))
        self.assertFalse(any("\x1b" in " ".join(s["lines"]) for s in screens))

    def test_a_refusal_is_shown_and_nothing_else_happens(self):
        svc = self.services()
        svc["aiaudit.undo"] = lambda a: "x.md has changed since the assistant touched it"
        sent = drive(self.m, [HELLO, key("u"), key("escape")], svc)
        last = [m for m in sent if m["cmd"] == "screen"][-1]
        self.assertTrue(any("Not undone" in l for l in last["lines"]))

    def test_the_clock_is_whole_numbers_and_right(self):
        self.assertEqual(self.m.clock(0), "1970-01-01 00:00")
        self.assertEqual(self.m.clock(951_782_400), "2000-02-29 00:00")
        self.assertEqual(self.m.clock(1_765_000_000), "2025-12-06 05:46")
        self.assertEqual(self.m.clock(-1), "????-??-?? ??:??")
        self.assertEqual(self.m.clock("x"), "????-??-?? ??:??")


class TestSearchFolders(unittest.TestCase):
    def setUp(self):
        self.m = load("apps/search-folders/app.py", "search_folders_app")
        self.roots = []

    def services(self):
        def add(a):
            self.roots.append(a["path"])
            return {"added": 3, "changed": 0, "removed": 0, "files": 3, "words": 10}
        return {"search.status": lambda a: {"roots": self.roots, "files": len(self.roots) * 3, "words": 10, "built": 0},
                "search.add": add,
                "search.forget": lambda a: (self.roots.remove(a["path"]), {"removed": 3, "files": 0})[1],
                "search.refresh": lambda a: {"added": 0, "changed": 1, "removed": 0, "files": 3, "words": 10}}

    def test_add_then_forget(self):
        typed = [key(c) for c in "/home/owner/work"]
        sent = drive(self.m, [HELLO, key("a"), *typed, key("enter"), key("i"), key("f"), key("escape")], self.services())
        calls = [(m["name"], m["args"]) for m in sent if m["cmd"] == "service"]
        self.assertIn(("search.add", {"path": "/home/owner/work"}), calls)
        self.assertIn(("search.refresh", {}), calls)
        self.assertIn(("search.forget", {"path": "/home/owner/work"}), calls)
        self.assertEqual(self.roots, [])


class TestPacking(unittest.TestCase):
    def test_both_pack_through_the_proof_gate_with_one_service_group_each(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, perm in (("ai-audit", "service:aiaudit"), ("search-folders", "service:search")):
                m = pack(ROOT / "apps" / name, Path(tmp) / f"{name}.kapp")
                self.assertEqual(list(m.permissions), [perm])
                self.assertEqual(sorted(m.modes), ["graphical", "tui"])


if __name__ == "__main__":
    unittest.main()
