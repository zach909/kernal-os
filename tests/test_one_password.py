"""One password per admin command (Authority.once): asked once, reused inside the command, gone after."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from kos import backup as kbackup  # noqa: E402
from kos.admin import settle, write_file  # noqa: E402
from kos.adminslot import AdminStore as AdminSlot  # noqa: E402
from kos.auth import AuthorizationDenied, KdfParams  # noqa: E402
from test_kos import PW, AdminEnv  # noqa: E402

ADMIN_PW = "admin password 123"


class TestOnce(AdminEnv):
    def test_second_action_in_a_command_asks_no_password(self):
        a = self.authority(PW)                       # one answer only: a second prompt would fail
        with a.once():
            with a.authorize("app.install", "x") as g1:
                g1.check("app.install", "x")
            with a.authorize("disk.optimize") as g2:
                g2.check("disk.optimize", "")
                with self.assertRaises(AuthorizationDenied):   # still bound to its own action
                    g2.check("app.install", "x")
        self.assertEqual(len(self.prompter.asked), 1)
        outcomes = [e["outcome"] for e in a.audit.entries()]
        self.assertEqual(outcomes[-2:], ["granted", "granted-once"])
        self.assertTrue(a.audit.verify().ok)

    def test_the_password_is_forgotten_when_the_command_ends(self):
        a = self.authority(PW, PW)
        with a.once():
            a.authorize("app.install", "x").close()
        self.assertIsNone(a._once)
        a.authorize("app.install", "x").close()     # outside the block: asks again
        self.assertEqual(len(self.prompter.asked), 2)

    def test_without_once_every_action_still_asks(self):
        a = self.authority(PW, PW)
        a.authorize("app.install", "x").close()
        a.authorize("disk.optimize").close()
        self.assertEqual(len(self.prompter.asked), 2)

    def test_a_wrong_password_is_not_remembered(self):
        a = self.authority("nope", PW)
        with a.once():
            a.authorize("app.install", "x").close()
            a.authorize("disk.optimize").close()
        self.assertEqual(len(self.prompter.asked), 2)

    def test_closing_one_grant_does_not_wipe_the_next(self):
        a = self.authority(PW)
        with a.once():
            a.authorize("app.install", "x").close()
            with a.authorize("disk.optimize") as g:
                self.assertEqual(len(g.key("label")), 32)

    def test_an_admin_slot_password_is_not_reused_for_an_owner_only_action(self):
        with self.authority(PW).authorize("admin.create") as g:
            AdminSlot(self.paths).create(ADMIN_PW.encode(), g.share_master(), params=KdfParams.fresh(n=2**10))
        a = self.authority(ADMIN_PW, PW)
        with a.once():
            with a.authorize("app.install", "x") as g:
                self.assertTrue(g.via_admin)
            with a.authorize("auth.change") as g:    # owner-only: asks for the owner's own password
                self.assertFalse(g.via_admin)
        self.assertEqual(len(self.prompter.asked), 2)


class TestOneCommandOnePassword(AdminEnv):
    def test_a_write_and_its_optimize_ask_once(self):
        kb = self.booted()
        a = self.authority(PW)
        target = Path(self.tmp.name) / "out.txt"
        with a.once():
            report = write_file(self.paths, a, kb, str(target), b"hello")
        self.assertEqual(target.read_bytes(), b"hello")
        self.assertIn("reclaimed", report.optimize_summary)
        self.assertEqual(len(self.prompter.asked), 1)

    def test_a_backup_restore_asks_once(self):
        kb = self.booted()
        src = Path(self.tmp.name) / "note.txt"
        src.write_bytes(b"remember me")
        kbackup.add(self.paths, self.authority(PW), [str(src)])
        item = kbackup.snapshot(self.paths, self.authority(PW))[0][0]
        dest = Path(self.tmp.name) / "restored"
        dest.mkdir()
        a = self.authority(PW)
        with a.once():
            kbackup.restore(self.paths, a, a, kb, item.id, str(dest))
        self.assertEqual((dest / "note.txt").read_bytes(), b"remember me")
        self.assertEqual(len(self.prompter.asked), 1)

    def test_several_writes_in_one_command_ask_once(self):
        kb = self.booted()
        a = self.authority(PW)
        with a.once():
            for n in range(3):
                write_file(self.paths, a, kb, str(Path(self.tmp.name) / f"f{n}.txt"), b"x")
            self.assertEqual(settle(self.paths, a), ["nothing is owed"])
        self.assertEqual(len(self.prompter.asked), 1)


if __name__ == "__main__":
    unittest.main()
