"""System-wide search and memory (kos/recall.py): local only, your chosen folders, sealed at rest.

Breaking tests: secrets, hidden folders and symlinks are never indexed; the index file holds no readable word; a
flipped byte or the wrong key gives the one error; nothing is searched without the password. The integer logarithm
the ranking uses is checked exactly against its definition with whole numbers."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from kos import crypto, recall  # noqa: E402
from kos.services import HANDLERS, Ctx  # noqa: E402
from test_linkdev import Device  # noqa: E402

PW = "search owner password"


class TestLog(unittest.TestCase):
    def test_log2_q8_is_the_floor_of_256_log2(self):
        # v = floor(256*log2(n/d))  <=>  d^256 * 2^v <= n^256 < d^256 * 2^(v+1)
        for n, d in [(1, 1), (2, 1), (3, 1), (10, 3), (1001, 7), (5000, 4999), (1 << 40, 3), (17, 16)]:
            v = recall.log2_q8(n, d)
            self.assertLessEqual(d ** 256 * 2 ** v, n ** 256, (n, d, v))
            self.assertLess(n ** 256, d ** 256 * 2 ** (v + 1), (n, d, v))

    def test_out_of_range_is_zero(self):
        self.assertEqual(recall.log2_q8(1, 2), 0)
        self.assertEqual(recall.log2_q8(5, 0), 0)


@unittest.skipUnless(crypto.available(), "the encryption library is not installed")
class Base(unittest.TestCase):
    def setUp(self):
        self.d = Device(self, "box", PW)
        self.home = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: shutil.rmtree(self.home, ignore_errors=True))
        w = self.home / "work"
        w.mkdir()
        (w / "budget-2026.txt").write_text("rent groceries budget spreadsheet for the household\n")
        (w / "trip.md").write_text("Trip to Lisbon: flights, hotel, budget notes\n")
        (w / "poem.txt").write_text("the sea the sea the sea\n")
        (w / ".env").write_text("APIKEY=zebrasecret\n")
        (w / "id_ed25519").write_text("zebrasecret private key\n")
        (w / "passwords.txt").write_text("zebrasecret\n")
        (w / ".git").mkdir()
        (w / ".git" / "config").write_text("zebrasecret\n")
        (w / "blob.bin").write_bytes(b"\x00\x01zebrasecret\x00")
        os.symlink("/etc/hostname", w / "link.txt")

    def index(self):
        with self.d.authority(PW).authorize("search.index") as g:
            return recall.Index.open(self.d.paths, g)

    def ctx(self, *answers):
        return Ctx(self.d.paths, self.d.authority(*(answers or [PW])), "search")


class TestIndex(Base):
    def test_finds_by_name_and_content_ranked(self):
        ix = self.index()
        out = ix.add_root(str(self.home / "work"))
        self.assertEqual(out["files"], 4)                  # budget, trip, poem, blob.bin (by name only); nothing secret, hidden or linked
        hits = ix.search("budget")
        self.assertEqual([h["title"] for h in hits], ["budget-2026.txt", "trip.md"])   # the name counts more
        self.assertIn("budget", hits[0]["snippet"])
        self.assertEqual(ix.search("lisb")[0]["title"], "trip.md")                     # the start of a word
        self.assertEqual(ix.search("nothing-like-this"), [])

    def test_secrets_are_never_indexed(self):
        ix = self.index()
        ix.add_root(str(self.home / "work"))
        self.assertEqual(ix.search("zebrasecret"), [])
        self.assertFalse(any("hostname" in d[0] for d in ix.data["docs"].values()))

    def test_sealed_at_rest(self):
        ix = self.index()
        ix.add_root(str(self.home / "work"))
        raw = ix.file.read_bytes()
        for word in (b"groceries", b"Lisbon", b"budget", b"work"):
            self.assertNotIn(word, raw)

    def test_flipped_byte_and_wrong_key_give_the_one_error(self):
        ix = self.index()
        ix.add_root(str(self.home / "work"))
        b = bytearray(ix.file.read_bytes())
        b[40] ^= 1
        ix.file.write_bytes(bytes(b))
        with self.assertRaises(recall.RecallError) as c:
            self.index()
        self.assertEqual(str(c.exception), recall.ERROR)
        with self.assertRaises(recall.RecallError) as c:
            recall.Index(self.d.paths, bytearray(32)).load()
        self.assertEqual(str(c.exception), recall.ERROR)

    def test_refresh_sees_changes_and_deletions(self):
        ix = self.index()
        ix.add_root(str(self.home / "work"))
        (self.home / "work" / "poem.txt").unlink()
        (self.home / "work" / "trip.md").write_text("Trip to Porto instead\n")
        os.utime(self.home / "work" / "trip.md", ns=(1, 1))
        out = ix.refresh()
        self.assertEqual((out["removed"], out["changed"]), (1, 1))
        self.assertEqual(ix.search("sea"), [])
        self.assertEqual(ix.search("porto")[0]["title"], "trip.md")
        self.assertEqual(ix.search("lisbon"), [])

    def test_forget_a_folder(self):
        ix = self.index()
        ix.add_root(str(self.home / "work"))
        ix.forget_root(str(self.home / "work"))
        self.assertEqual(ix.search("budget"), [])
        self.assertEqual(ix.status()["roots"], [])
        with self.assertRaises(recall.RecallError):
            ix.forget_root(str(self.home / "work"))

    def test_a_file_is_not_a_folder(self):
        with self.assertRaises(recall.RecallError):
            self.index().add_root(str(self.home / "work" / "poem.txt"))


class TestServices(Base):
    def test_search_through_the_door(self):
        HANDLERS["search.add"](self.ctx(), path=str(self.home / "work"))
        out = HANDLERS["search.query"](self.ctx(), text="household budget", n=10)
        self.assertEqual(out["results"][0]["title"], "budget-2026.txt")
        self.assertEqual(out["status"]["files"], 4)
        actions = [e["action"] for e in self.d.audit(50)]
        self.assertIn("search.index", actions)
        self.assertIn("search.read", actions)

    def test_wrong_password_searches_nothing(self):
        HANDLERS["search.add"](self.ctx(), path=str(self.home / "work"))
        with self.assertRaises(Exception):
            HANDLERS["search.query"](self.ctx("x", "y", "z"), text="budget", n=5)

    def test_notes_and_ai_journal_are_searched_too(self):
        import json
        from kos import agentrun
        ws = self.home / "work"
        replies = [json.dumps({"tool": "write_file", "args": {"path": "packing.md", "text": "passport"},
                               "why": "packing list for the Lisbon trip"}), json.dumps({"final": "made a packing list"})]
        agentrun.run_agent(self.d.paths, self.d.authority(*[PW] * 5), "make a packing list", ws,
                           lambda s, m: replies.pop(0))
        HANDLERS["search.add"](self.ctx(), path=str(ws))
        out = HANDLERS["search.query"](self.ctx(), text="packing", n=10)
        kinds = {r["kind"] for r in out["results"]}
        self.assertEqual(kinds, {"file", "ai"})

    def test_the_assistant_searches_through_the_same_door(self):
        from kos import agenttools
        HANDLERS["search.add"](self.ctx(), path=str(self.home / "work"))
        auth = self.d.authority(PW)
        tool = agenttools.system_tools(self.d.paths, auth)["search_computer"]
        self.assertTrue(tool.asks_itself)
        out = tool.run(tool.check({"query": "household"}))
        self.assertIn("budget-2026.txt", out)
        self.assertEqual(self.d.audit(1)[0]["action"], "search.read")


if __name__ == "__main__":
    unittest.main()
