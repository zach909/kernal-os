"""The AI Audit and Search Folders apps, driven end to end like the other OS apps (tests/test_system_apps.py): a key,
the service call, the password in the OS's prompt, the OS's answer on the screen."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from kos import agentrun, crypto  # noqa: E402
from kos.kapp import pack  # noqa: E402
from test_system_apps import PW, Os  # noqa: E402


@unittest.skipUnless(crypto.available(), "the encryption library is not installed")
class TestAiAudit(Os):
    def setUp(self):
        super().setUp()
        self.ws = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(self.ws, ignore_errors=True))
        replies = [json.dumps({"tool": "write_file", "args": {"path": "todo.md", "text": "- milk"},
                               "why": "the owner wants a list\x1b[2J"}), json.dumps({"final": "made todo.md"})]
        agentrun.run_agent(self.paths, self.authority(*[PW] * 5), "make a todo list", self.ws,
                           lambda s, m: replies.pop(0))

    def test_read_then_why(self):
        h = self.drive("ai-audit", ["r"])
        self.assertIn("write_file", h.text)
        self.assertIn("[can undo]", h.text)
        h = self.drive("ai-audit", ["r", "down", "enter"])      # newest first: END, then the write
        self.assertIn("created", h.text)
        self.assertIn("Allowed by: agent.tool", h.text)
        self.assertIn("its words, not checked", h.text)
        self.assertNotIn("\x1b", h.text)

    def test_one_key_undo(self):
        self.assertTrue((self.ws / "todo.md").exists())
        h = self.drive("ai-audit", ["r", "down", "u"])
        self.assertIn("Put back", h.text)
        self.assertFalse((self.ws / "todo.md").exists())
        h = self.drive("ai-audit", ["r"])
        self.assertIn("[undone]", h.text)
        h = self.drive("ai-audit", ["r", "down", "down", "u"])   # the undo entry is now on top: same one again
        self.assertIn("already undone", h.text)

    def test_wrong_password_shows_nothing(self):
        h = self.drive("ai-audit", ["r"], answers=["no", "no", "no"])
        self.assertNotIn("write_file", h.text)
        self.assertIn("refused", h.text)


@unittest.skipUnless(crypto.available(), "the encryption library is not installed")
class TestSearchFolders(Os):
    def test_add_update_forget(self):
        d = self.root / "notes"
        d.mkdir()
        (d / "a.txt").write_text("quarterly report\n")
        h = self.drive("search-folders", ["a", *str(d), "enter"])
        self.assertIn("1 new", h.text)
        h = self.drive("search-folders", ["r"])
        self.assertIn(str(d), h.text)
        self.assertIn("1 files", h.text)
        h = self.drive("search-folders", ["r", "f"])
        self.assertIn("1 files left the index", h.text)


class TestPacking(unittest.TestCase):
    def test_both_pack_through_the_proof_gate_with_their_service_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, perm in (("ai-audit", "service:aiaudit"), ("search-folders", "service:search")):
                m = pack(ROOT / "apps" / name, Path(tmp) / f"{name}.kapp")
                self.assertIn(perm, m.permissions)
                self.assertEqual(sorted(m.modes), ["graphical", "tui"])


if __name__ == "__main__":
    unittest.main()
