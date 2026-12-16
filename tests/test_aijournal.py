"""The AI journal (kos/aijournal.py): every action the assistant takes is recorded with what it did, its reason and the
permission that allowed it, and what changed a file can be put back - but never over later work.

Breaking tests: a flipped byte, the wrong key, a journal swapped for an older copy, a deleted journal, an undo after
the file changed again, an undo twice, an action that cannot be undone, and a run with no journal at all."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from kos import agentrun, aijournal, crypto  # noqa: E402
from kos.services import HANDLERS, Ctx, ServiceError  # noqa: E402
from test_linkdev import Device  # noqa: E402

PW = "journal owner password"


def call(tool, why="", **args):
    d = {"tool": tool, "args": args}
    if why:
        d["why"] = why
    return json.dumps(d)


def final(text):
    return json.dumps({"final": text})


class Script:
    def __init__(self, *replies):
        self.replies = list(replies)

    def __call__(self, system, messages):
        return self.replies.pop(0)


@unittest.skipUnless(crypto.available(), "the encryption library is not installed")
class Base(unittest.TestCase):
    def setUp(self):
        self.d = Device(self, "box", PW)
        self.ws = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(self.ws, ignore_errors=True))
        (self.ws / "notes.txt").write_text("remember the milk\n")

    def run_agent(self, *replies, tools=None, answers=None):
        auth = self.d.authority(*(answers if answers is not None else [PW] * 20))
        return agentrun.run_agent(self.d.paths, auth, "tidy my notes", self.ws, Script(*replies), tools=tools)

    def journal(self):
        with self.d.authority(PW).authorize("ai.audit") as g:
            return aijournal.Journal.open(self.d.paths, g)

    def ctx(self, *answers):
        return Ctx(self.d.paths, self.d.authority(*(answers or [PW])), "ai-audit")

    def tools_with_edit(self):
        from kos import agenttools
        t = agentrun.workspace_tools(self.ws)
        t.update(agenttools.file_tools(self.ws))
        return t


class TestRecording(Base):
    def test_every_step_is_recorded_with_its_reason_and_permission(self):
        res = self.run_agent(call("read_file", why="to see what is there", path="notes.txt"),
                             call("write_file", why="the user wants a list", path="todo.md", text="- milk\n"),
                             final("done"))
        self.assertEqual(res.stopped, "final")
        rows = self.journal().entries()
        kinds = [r["kind"] for r in rows]
        self.assertEqual(kinds, ["run", "tool", "tool", "end"])
        read, write = rows[1], rows[2]
        self.assertEqual(read["permission"], {"action": "agent.tool", "rule": "once"})
        self.assertEqual(read["why"], "to see what is there")
        self.assertFalse(read["reversible"])                     # a read changed nothing
        self.assertEqual(write["permission"], {"action": "agent.tool", "rule": "every"})
        self.assertTrue(write["reversible"])
        self.assertEqual(write["changes"][0]["existed"], False)
        self.assertTrue(all(r["run"] == res.run for r in rows))
        text = "\n".join(aijournal.explain(write))
        self.assertIn("created", text)
        self.assertIn("you typed your password for this one call", text)
        self.assertIn("its words, not checked", text)            # the model's reason is labelled as the model's

    def test_a_no_is_recorded_too(self):
        res = self.run_agent(call("write_file", path="x.md", text="x"), answers=[PW, "no", "no", "no"])
        self.assertEqual(res.stopped, "denied")
        tool = [r for r in self.journal().entries() if r["kind"] == "tool"][0]
        self.assertEqual(tool["outcome"], "denied")
        self.assertFalse(tool["reversible"])

    def test_the_store_is_sealed(self):
        self.run_agent(call("write_file", why="secretword reason", path="todo.md", text="secretword body"), final("ok"))
        for f in self.d.paths.state.joinpath("ai").rglob("*.bin"):
            self.assertNotIn(b"secretword", f.read_bytes())
            self.assertNotIn(b"todo.md", f.read_bytes())


class TestUndo(Base):
    def test_undo_a_new_file_removes_it(self):
        self.run_agent(call("write_file", path="todo.md", text="- milk\n"), final("ok"))
        j = self.journal()
        e = [r for r in j.entries() if r.get("tool") == "write_file"][0]
        j.undo(e["id"])
        self.assertFalse((self.ws / "todo.md").exists())
        rows = j.entries()
        self.assertEqual(rows[-1]["kind"], "undo")
        self.assertEqual([r for r in rows if r["id"] == e["id"]][0]["undone"], rows[-1]["id"])
        with self.assertRaisesRegex(aijournal.JournalError, "already undone"):
            j.undo(e["id"])

    def test_undo_an_edit_puts_the_old_bytes_back(self):
        self.run_agent(call("edit_file", path="notes.txt", old="milk", new="bread"), final("ok"),
                       tools=self.tools_with_edit())
        self.assertIn("bread", (self.ws / "notes.txt").read_text())
        j = self.journal()
        e = [r for r in j.entries() if r.get("tool") == "edit_file"][0]
        self.assertTrue(e["reversible"])
        j.undo(e["id"])
        self.assertEqual((self.ws / "notes.txt").read_text(), "remember the milk\n")

    def test_undo_never_overwrites_later_work(self):
        self.run_agent(call("edit_file", path="notes.txt", old="milk", new="bread"), final("ok"),
                       tools=self.tools_with_edit())
        (self.ws / "notes.txt").write_text("the owner changed it afterwards\n")
        j = self.journal()
        e = [r for r in j.entries() if r.get("tool") == "edit_file"][0]
        with self.assertRaisesRegex(aijournal.JournalError, "changed since"):
            j.undo(e["id"])
        self.assertEqual((self.ws / "notes.txt").read_text(), "the owner changed it afterwards\n")

    def test_undo_a_whole_run_newest_first(self):
        self.run_agent(call("edit_file", path="notes.txt", old="milk", new="bread"),
                       call("edit_file", path="notes.txt", old="bread", new="eggs"),
                       call("write_file", path="new.md", text="n"), final("ok"), tools=self.tools_with_edit())
        j = self.journal()
        run = j.entries()[0]["run"]
        out = j.undo_run(run)
        self.assertEqual(len(out["undone"]), 3)
        self.assertEqual(out["undone"], sorted(out["undone"], reverse=True))
        self.assertEqual((self.ws / "notes.txt").read_text(), "remember the milk\n")
        self.assertFalse((self.ws / "new.md").exists())

    def test_a_read_cannot_be_undone(self):
        self.run_agent(call("read_file", path="notes.txt"), final("ok"))
        j = self.journal()
        e = [r for r in j.entries() if r.get("kind") == "tool"][0]
        with self.assertRaisesRegex(aijournal.JournalError, "cannot be undone"):
            j.undo(e["id"])


class TestBreaking(Base):
    def setUp(self):
        super().setUp()
        self.run_agent(call("write_file", path="todo.md", text="x"), final("ok"))
        self.file = self.d.paths.state.joinpath("ai", "journal.bin")

    def test_flipped_byte_gives_the_one_error(self):
        b = bytearray(self.file.read_bytes())
        b[len(b) // 2] ^= 1
        self.file.write_bytes(bytes(b))
        with self.assertRaises(aijournal.JournalError) as c:
            self.journal().entries()
        self.assertEqual(str(c.exception), aijournal.ERROR)

    def test_wrong_key_gives_the_one_error(self):
        j = aijournal.Journal(self.d.paths, bytearray(32))
        with self.assertRaises(aijournal.JournalError) as c:
            j.entries()
        self.assertEqual(str(c.exception), aijournal.ERROR)

    def test_an_older_copy_put_back_is_refused(self):
        old = self.file.read_bytes()
        self.run_agent(call("write_file", path="second.md", text="y"), final("ok"))
        self.file.write_bytes(old)
        with self.assertRaises(aijournal.JournalError) as c:
            self.journal().entries()
        self.assertEqual(str(c.exception), aijournal.ERROR)

    def test_a_deleted_journal_is_noticed(self):
        self.file.unlink()
        with self.assertRaises(aijournal.JournalError):
            self.journal().entries()

    def test_no_journal_means_no_file_changes(self):
        self.file.write_bytes(b"garbage")
        res = self.run_agent(call("write_file", path="third.md", text="z"), final("ok"))
        self.assertFalse((self.ws / "third.md").exists())
        self.assertEqual(res.steps[0].detail, "no undo log")


class TestServices(Base):
    def test_list_show_and_undo_through_the_door(self):
        self.run_agent(call("write_file", why="list for the user", path="todo.md", text="x"), final("ok"))
        listed = HANDLERS["aiaudit.list"](self.ctx(), n=50)
        tool = [r for r in listed["entries"] if r["kind"] == "tool"][0]
        self.assertTrue(tool["reversible"])
        shown = HANDLERS["aiaudit.show"](self.ctx(), id=tool["id"])
        self.assertEqual(shown["why"], "list for the user")
        self.assertEqual(shown["permission"]["action"], "agent.tool")
        self.assertTrue(any("Allowed by" in line for line in shown["explain"]))
        HANDLERS["aiaudit.undo"](self.ctx(), id=tool["id"], run=False)
        self.assertFalse((self.ws / "todo.md").exists())
        actions = [e["action"] for e in self.d.audit(80)]
        self.assertIn("ai.undo", actions)
        self.assertIn("ai.audit", actions)

    def test_a_wrong_password_reads_nothing(self):
        self.run_agent(call("write_file", path="todo.md", text="x"), final("ok"))
        with self.assertRaises(Exception):
            HANDLERS["aiaudit.list"](self.ctx("wrong", "wrong", "wrong"), n=5)

    def test_undo_of_unknown_entry_is_a_refusal(self):
        self.run_agent(call("read_file", path="notes.txt"), final("ok"))
        with self.assertRaises(ServiceError):
            HANDLERS["aiaudit.undo"](self.ctx(), id=999, run=False)


if __name__ == "__main__":
    unittest.main()
