"""The command palette (kos/cmdtiers.py, apps/search): every command named with a tier, run only as the app it is,
and logged by name. Breaking tests: a command with no tier, a stale copy in the app, a command name smuggled into
an open of a different app, and hostile command fields."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from kos import cmdtiers, protocol  # noqa: E402
from kos.auth import AuditLog  # noqa: E402
from kos.kapp import KAppError  # noqa: E402
from kos.office.cmdindex import COMMANDS  # noqa: E402
from kos.system import palette_check  # noqa: E402
from test_linkdev import Device  # noqa: E402
from test_search_key import TestSearchApp  # noqa: E402


class TestTiers(unittest.TestCase):
    def test_every_command_has_exactly_one_known_tier(self):
        names = {n for n, _, _ in COMMANDS}
        self.assertEqual(set(cmdtiers.TIER), names, "a command was added or removed: give it a tier in kos/cmdtiers.py")
        self.assertTrue(set(cmdtiers.TIER.values()) <= set(cmdtiers.TIERS_IN_ORDER))

    def test_the_apps_copy_is_current(self):
        have = ROOT.joinpath("apps", "search", "commands.py").read_text()
        self.assertEqual(have, cmdtiers.render(), "run: python3 -m kos.cmdtiers --write")

    def test_the_dangerous_ones_are_not_called_harmless(self):
        for name in ("passwd", "remove", "setup", "debian", "usb"):
            self.assertEqual(cmdtiers.tier(name), cmdtiers.LASTING)
        for name in ("admin", "adminslot"):
            self.assertEqual(cmdtiers.tier(name), cmdtiers.ADMIN)


class TestProtocol(unittest.TestCase):
    def test_a_command_name_is_carried(self):
        m = protocol.validate_app_message({"cmd": "request", "action": "open", "app": "audit-log", "mode": "tui",
                                           "command": "audit"}, "tui")
        self.assertEqual(m["command"], "audit")

    def test_without_one_nothing_changes(self):
        m = protocol.validate_app_message({"cmd": "request", "action": "open", "app": "audit-log", "mode": "tui"}, "tui")
        self.assertNotIn("command", m)

    def test_hostile_command_fields_are_refused(self):
        for bad in ("Audit", "audit; rm -rf /", "", 7, None, "a" * 64, "../x", "\x1b[31m"):
            with self.assertRaises(protocol.ProtocolError):
                protocol.validate_app_message({"cmd": "request", "action": "open", "app": "audit-log", "mode": "tui",
                                               "command": bad}, "tui")


class TestPaletteCheck(unittest.TestCase):
    def setUp(self):
        self.d = Device(self, "box", "pw for palette")

    def test_the_right_pair_is_logged_by_name_and_tier(self):
        palette_check(self.d.paths, "audit", "audit-log")
        last = AuditLog(self.d.paths).tail(1)[0]
        self.assertEqual((last["action"], last["target"]), ("command.run", "kos audit [look] opens audit-log"))

    def test_a_command_cannot_open_another_app(self):
        for cmd, app in (("audit", "files"), ("passwd", "audit-log"), ("nosuch", "audit-log")):
            with self.assertRaises(KAppError):
                palette_check(self.d.paths, cmd, app)
            self.assertEqual(AuditLog(self.d.paths).tail(1)[0]["outcome"], "refused")


class TestPaletteApp(TestSearchApp):
    def test_commands_show_with_their_tier(self):
        st = {"query": "audit", "installed": self.installed, "found": []}
        cmds = [r for r in self.s.rows(st) if r["kind"] == "command"]
        self.assertEqual(cmds[0]["name"], "audit")
        self.assertEqual(cmds[0]["tier"], "look")
        self.assertIn("[look]", self.s.label(cmds[0]))
        self.assertEqual(self.s.command_hits("kos passwd")[0]["tier"], "lasting")
        self.assertEqual(self.s.command_hits(""), [])

    def test_enter_on_a_command_opens_its_app_as_that_command(self):
        keys = [{"cmd": "key", "key": c} for c in "audit"]
        sent = self.drive([{"cmd": "hello", "mode": "tui", "width": 80, "height": 24}, *keys,
                           {"cmd": "key", "key": "enter"}, {"cmd": "quit"}])
        self.assertIn({"cmd": "request", "action": "open", "app": "audit-log", "mode": "tui", "command": "audit"}, sent)

    def test_an_os_command_is_shown_never_run(self):
        keys = [{"cmd": "key", "key": c} for c in "passwd"]
        sent = self.drive([{"cmd": "hello", "mode": "tui", "width": 80, "height": 24}, *keys,
                           {"cmd": "key", "key": "enter"}, {"cmd": "quit"}])
        self.assertFalse([m for m in sent if m.get("action") == "open"])

    def test_search_everywhere_only_on_enter(self):
        keys = [{"cmd": "key", "key": c} for c in "zz"]
        sent = self.drive([{"cmd": "hello", "mode": "tui", "width": 80, "height": 24}, *keys, {"cmd": "quit"}])
        self.assertFalse([m for m in sent if m.get("cmd") == "service"])     # typing never asks for a password
        sent = self.drive([{"cmd": "hello", "mode": "tui", "width": 80, "height": 24}, *keys,
                           {"cmd": "key", "key": "enter"}, {"cmd": "quit"}])
        calls = [m for m in sent if m.get("cmd") == "service"]
        self.assertEqual([(c["name"], c["args"]["text"]) for c in calls], [("search.query", "zz")])

    def test_hostile_results_draw_as_plain_text(self):
        class Fake:
            width, height, mode = 640, 400, "graphical"

            def present(self, c):
                self.ops = c.ops
        found = [{"kind": "file", "name": "/x", "title": "\x1b[2Jevil‮", "snippet": "\x00" * 50}] * 30
        f = Fake()
        st = {"installed": self.installed, "open": [], "query": "ev", "sel": 25, "note": "", "background": "#000000",
              "found": found}
        self.s.draw_graphical(f, st)
        protocol.validate_app_message({"cmd": "frame", "ops": f.ops}, "graphical")
        self.assertFalse(any("\x1b" in str(op) for op in f.ops))


for _name in [n for n in dir(TestSearchApp) if n.startswith("test_") and n not in TestPaletteApp.__dict__]:
    setattr(TestPaletteApp, _name, None)     # those run in test_search_key; only setUp and drive are reused here
del TestSearchApp


if __name__ == "__main__":
    unittest.main()
