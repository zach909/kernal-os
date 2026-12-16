"""Whole-system snapshots (kos/snapshot.py) and routines (kos/routine.py).

Every test that tries to break something is a refusal test: a wrong password, a flipped byte, a swapped chunk,
a manifest that points outside the system, a flagged file, a forbidden step. Nothing here is a Z3 proof."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import crypto  # noqa: E402
from kos import routine as krt  # noqa: E402
from kos import snapshot as ks  # noqa: E402
from kos.admin import AdminError  # noqa: E402
from kos.auth import ACTIONS, Authority, AuthorizationDenied, KdfParams, PasswordStore, Throttle  # noqa: E402
from kos.paths import Paths  # noqa: E402
from kos.prompt import ScriptedPrompter  # noqa: E402
from kos.scan import EICAR, scan_bytes  # noqa: E402

PW = "correct horse battery"


class Keyboard:
    def __init__(self, booted=True):
        self.booted = booted

    def require_booted(self):
        if not self.booted:
            raise AdminError("the administrator keyboard is not booted")


class Env(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.paths = Paths(self.root)
        self.paths.ensure()
        PasswordStore(self.paths).create(PW.encode(), KdfParams.fresh(n=2**10), throttle_base=0)

    def tearDown(self):
        self.tmp.cleanup()

    def authority(self, *answers):
        self.prompter = ScriptedPrompter(answers or (PW,))
        return Authority(self.paths, self.prompter, Throttle(self.paths, base=0))

    def put(self, rel, data=b"x", mode=0o644):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        os.chmod(p, mode)
        return p


class SnapEnv(Env):
    def setUp(self):
        super().setUp()
        self.put("opt/kos/kos/core.py", b"print('v1')\n")
        self.put("usr/bin/tool", b"\x7fELF v1", 0o755)
        self.put("usr/lib/big.so", os.urandom(ks.CHUNK + 1000))
        self.put("etc/hostname", b"kos\n")
        os.symlink("usr/bin", self.root / "bin")
        self.put("home/owner/notes.txt", b"mine")
        self.put("var/lib/kos/apps/hello.kapp", b"app v1")

    def create(self, name="base"):
        return ks.create(self.paths, self.authority(), name)

    def restore(self, ident, **kw):
        kw.setdefault("as_root", False)
        return ks.restore(self.paths, self.authority(), Keyboard(), ident, **kw)


class TestSnapshotCreate(SnapEnv):
    def test_records_the_system_trees_not_home_and_not_kept_state(self):
        r = self.create()
        self.assertEqual(r.links, 1)                                     # bin -> usr/bin, not followed
        with ks._opened(self.paths, self.authority().authorize("snapshot.list")) as store:
            doc = store.load_manifest(r.id)
        rels = {e["p"] for e in doc["entries"]}
        self.assertIn("opt/kos/kos/core.py", rels)
        self.assertIn("usr/lib/big.so", rels)
        self.assertFalse(any(p.startswith("home") for p in rels))
        self.assertNotIn("etc/kos/auth.json", rels)                     # the password verifier is never captured
        self.assertFalse(any(p.startswith("var/lib/kos/log") for p in rels))
        self.assertFalse(any(p.startswith("var/lib/kos/snapshots") for p in rels))

    def test_the_store_is_ciphertext_and_private(self):
        r = self.create("my secret name")
        blobs = [p.read_bytes() for p in self.paths.snapshots.rglob("*") if p.is_file() and p.name != ".lock"]
        self.assertTrue(blobs)
        for b in blobs:
            self.assertTrue(b.startswith(crypto.MAGIC))
            for plain in (b"print('v1')", b"my secret name", b"core.py", b"ELF v1"):
                self.assertNotIn(plain, b)
        self.assertEqual(oct(self.paths.snapshots.stat().st_mode & 0o777), "0o700")
        self.assertEqual(oct((self.paths.snapshots / f"{r.id}.snap").stat().st_mode & 0o777), "0o600")

    def test_same_content_is_stored_once(self):
        first = self.create("one")
        second = self.create("two")
        self.assertGreater(first.new_chunks, 0)
        self.assertEqual(second.new_chunks, 0)
        self.assertEqual(second.bytes, first.bytes)

    def test_a_wrong_password_creates_nothing(self):
        with self.assertRaises(AuthorizationDenied):
            ks.create(self.paths, self.authority("no", "no", "no"), "x")
        self.assertEqual(list(self.paths.snapshots.glob("*.snap")) if self.paths.snapshots.exists() else [], [])

    def test_hostile_names_are_refused_before_the_password(self):
        for bad in ("\x1b[2J", "x" * 81):
            with self.assertRaises(ks.SnapshotError):
                ks.create(self.paths, self.authority("unused"), bad)
            self.assertEqual(self.prompter.asked, [])


class TestSnapshotRestore(SnapEnv):
    def break_system(self):
        self.put("opt/kos/kos/core.py", b"print('broken')\n")
        os.unlink(self.root / "usr/bin/tool")
        self.put("usr/bin/malware", b"bad update")
        os.chmod(self.root / "etc/hostname", 0o600)
        os.unlink(self.root / "bin")
        os.symlink("elsewhere", self.root / "bin")
        self.put("home/owner/new.txt", b"written after the snapshot")

    def test_rolls_the_whole_system_back_and_keeps_home(self):
        base = self.create()
        self.break_system()
        report = self.restore(base.id)
        self.assertEqual((self.root / "opt/kos/kos/core.py").read_bytes(), b"print('v1')\n")
        self.assertEqual((self.root / "usr/bin/tool").read_bytes(), b"\x7fELF v1")
        self.assertEqual(oct((self.root / "usr/bin/tool").stat().st_mode & 0o777), "0o755")
        self.assertFalse((self.root / "usr/bin/malware").exists())
        self.assertEqual(oct((self.root / "etc/hostname").stat().st_mode & 0o777), "0o644")
        self.assertEqual(os.readlink(self.root / "bin"), "usr/bin")
        self.assertEqual((self.root / "home/owner/new.txt").read_bytes(), b"written after the snapshot")
        self.assertIsNotNone(report.before)
        # running it again changes nothing
        again = self.restore(base.id)
        self.assertEqual(again.plan.changes, 0)

    def test_the_restore_itself_can_be_rolled_back(self):
        base = self.create()
        self.break_system()
        report = self.restore(base.id)
        self.restore(report.before.id)
        self.assertEqual((self.root / "opt/kos/kos/core.py").read_bytes(), b"print('broken')\n")
        self.assertTrue((self.root / "usr/bin/malware").exists())

    def test_kept_security_state_is_never_rolled_back(self):
        base = self.create()
        auth_before = (self.root / "etc/kos/auth.json").read_bytes()
        audit = self.paths.logs / "audit.log"
        self.restore(base.id)
        self.assertEqual((self.root / "etc/kos/auth.json").read_bytes(), auth_before)
        log = audit.read_text()
        self.assertIn("snapshot.restore", log)                           # the restore is in the log, kept

    def test_dry_run_changes_nothing(self):
        base = self.create()
        self.break_system()
        report = self.restore(base.id, dry_run=True)
        self.assertTrue(report.dry_run)
        self.assertGreater(report.plan.changes, 0)
        self.assertEqual((self.root / "opt/kos/kos/core.py").read_bytes(), b"print('broken')\n")
        self.assertEqual(len(list(self.paths.snapshots.glob("*.snap"))), 1)   # no "before" snapshot either

    def test_needs_the_admin_keyboard_before_any_password(self):
        base = self.create()
        a = self.authority("unused")
        with self.assertRaises(AdminError):
            ks.restore(self.paths, a, Keyboard(booted=False), base.id, as_root=False)
        self.assertEqual(self.prompter.asked, [])

    def test_restore_is_owner_only(self):
        self.assertIn("snapshot.restore", Authority.OWNER_ONLY)

    def test_a_flagged_file_refuses_the_whole_restore_and_writes_nothing(self):
        self.put("opt/kos/kos/evil.py", EICAR)
        base = self.create()
        os.unlink(self.root / "opt/kos/kos/evil.py")
        self.break_system()
        with self.assertRaises(ks.SnapshotError) as cm:
            self.restore(base.id)
        self.assertIn("evil.py", str(cm.exception))
        self.assertEqual((self.root / "opt/kos/kos/core.py").read_bytes(), b"print('broken')\n")
        self.assertTrue((self.root / "usr/bin/malware").exists())

    def test_never_writes_through_a_symlinked_parent(self):
        self.put("opt/kos/sub/f.txt", b"v1")
        base = self.create()
        outside = Path(self.tmp.name + "-outside")
        outside.mkdir()
        self.addCleanup(lambda: __import__("shutil").rmtree(outside, ignore_errors=True))
        import shutil
        shutil.rmtree(self.root / "opt/kos/sub")
        os.symlink(outside, self.root / "opt/kos/sub")
        self.restore(base.id)
        self.assertEqual(list(outside.iterdir()), [])                    # nothing landed outside
        self.assertEqual((self.root / "opt/kos/sub/f.txt").read_bytes(), b"v1")
        self.assertFalse(os.path.islink(self.root / "opt/kos/sub"))


class TestSnapshotTamper(SnapEnv):
    def grant_store(self):
        return ks._opened(self.paths, self.authority().authorize("snapshot.list"), create=True)

    def chunk_files(self):
        return sorted(p for p in (self.paths.snapshots / "chunks").rglob("*") if p.is_file())

    def assert_uniform(self, fn):
        with self.assertRaises(crypto.CryptoError) as cm:
            fn()
        self.assertEqual(str(cm.exception), "cannot decrypt")

    def test_a_flipped_byte_in_a_manifest_is_the_uniform_error(self):
        base = self.create()
        m = self.paths.snapshots / f"{base.id}.snap"
        b = bytearray(m.read_bytes())
        b[-1] ^= 1
        m.write_bytes(bytes(b))
        self.assert_uniform(lambda: ks.listing(self.paths, self.authority()))

    def test_a_flipped_or_swapped_chunk_is_refused_before_anything_is_written(self):
        base = self.create()
        self.put("opt/kos/kos/core.py", b"print('broken')\n")
        self.put("usr/bin/tool", b"also broken")
        files = self.chunk_files()
        for p in files[1:]:
            p.write_bytes(files[0].read_bytes())                         # swap: valid blobs, the wrong ones
        self.assert_uniform(lambda: self.restore(base.id))
        self.assertEqual((self.root / "opt/kos/kos/core.py").read_bytes(), b"print('broken')\n")

    def test_a_missing_chunk_is_the_uniform_error(self):
        base = self.create()
        self.put("opt/kos/kos/core.py", b"print('broken')\n")
        self.put("usr/bin/tool", b"also broken")
        for p in self.chunk_files():
            p.unlink()
        self.assert_uniform(lambda: self.restore(base.id))

    def test_another_key_can_not_open_it(self):
        base = self.create()
        with self.grant_store() as store:
            other = ks.Store(self.paths, bytearray(os.urandom(32)))
            self.assert_uniform(lambda: other.load_manifest(base.id))

    def test_a_manifest_that_points_outside_the_system_is_refused(self):
        with self.grant_store() as store:
            store.ensure()
            for bad in ("../../etc/shadow", "/etc/passwd", "home/owner/x", "etc/kos/auth.json", "var/lib/kos/log/a"):
                doc = {"format": 1, "id": "aaaaaaaaaaaa", "name": "", "created": 0,
                       "entries": [{"p": bad, "t": "d", "m": 0o755, "u": 0, "g": 0, "mt": 0}]}
                store.save_manifest(doc)
                self.assert_uniform(lambda: store.load_manifest("aaaaaaaaaaaa"))

    def test_bad_ids_are_refused(self):
        for bad in ("../x", "", "ABCDEFABCDEF", "a" * 13):
            with self.assertRaises(ks.SnapshotError):
                ks.remove(self.paths, self.authority("unused"), bad)


class TestSnapshotRemove(SnapEnv):
    def test_remove_deletes_only_chunks_nothing_else_uses(self):
        one = self.create("one")
        self.put("usr/bin/tool", b"v2 only in two")
        two = self.create("two")
        _, gone = ks.remove(self.paths, self.authority(), one.id)
        self.assertEqual(gone, 1)                                        # only v1 of the tool
        infos, _ = ks.listing(self.paths, self.authority())
        self.assertEqual([i.id for i in infos], [two.id])
        self.restore(two.id)                                             # still whole


class TestRoutines(Env):
    def add(self, name, *steps, **kw):
        return krt.add(self.paths, self.authority(), name, list(steps), **kw)

    def test_save_list_and_remove(self):
        self.add("start my workday", "open calendar", "kos backup list")
        rs = krt.listing(self.paths, self.authority())
        self.assertEqual([r.name for r in rs], ["start my workday"])
        self.assertEqual(rs[0].steps, (("open", "calendar"), ("backup", "list")))
        krt.remove(self.paths, self.authority(), "start my workday")
        self.assertEqual(krt.listing(self.paths, self.authority()), [])

    def test_stored_sealed(self):
        self.add("start my workday", "open calendar")
        raw = self.paths.routines_file.read_bytes()
        self.assertTrue(raw.startswith(crypto.MAGIC))
        self.assertNotIn(b"workday", raw)
        self.assertNotIn(b"calendar", raw)
        b = bytearray(raw)
        b[-1] ^= 1
        self.paths.routines_file.write_bytes(bytes(b))
        with self.assertRaises(crypto.CryptoError) as cm:
            krt.listing(self.paths, self.authority())
        self.assertEqual(str(cm.exception), "cannot decrypt")

    def test_bad_steps_are_refused_before_the_password(self):
        for bad in ("routine run x", "passwd", "setup", "snapshot restore aaaaaaaaaaaa", "debian finish",
                    "nosuchcommand", "line", "install", "open calendar\x1b[2J", "", "'unbalanced"):
            a = self.authority("unused")
            with self.assertRaises(krt.RoutineError, msg=bad):
                krt.add(self.paths, a, "r", [bad])
            self.assertEqual(self.prompter.asked, [], bad)
        with self.assertRaises(krt.RoutineError):
            krt.add(self.paths, self.authority("unused"), "r", ["list"] * (krt.MAX_STEPS + 1))
        with self.assertRaises(krt.RoutineError):
            krt.add(self.paths, self.authority("unused"), "\x1b]0;x", ["list"])

    def test_snapshot_create_may_be_a_step(self):
        self.add("end my day", "snapshot create evening")

    def test_a_name_is_not_overwritten_without_replace(self):
        self.add("r", "list")
        with self.assertRaises(krt.RoutineError):
            self.add("r", "ps")
        self.add("r", "ps", replace=True)
        self.assertEqual(krt.listing(self.paths, self.authority())[0].steps, (("ps",),))

    def test_run_goes_through_each_command_and_stops_at_a_failure(self):
        r = krt.Routine("r", (("list",), ("ps",), ("open", "x")))
        ran = []
        report = krt.run(r, lambda argv: ran.append(argv) or (1 if argv == ["ps"] else 0), say=lambda s: None)
        self.assertEqual(ran, [["list"], ["ps"]])
        self.assertFalse(report.ok)
        self.assertEqual([c for _, c in report.results], [0, 1, None])
        ran.clear()
        krt.run(r, lambda argv: ran.append(argv) or (1 if argv == ["ps"] else 0), keep_going=True, say=lambda s: None)
        self.assertEqual(len(ran), 3)

    def test_a_forbidden_step_slipped_into_the_store_is_still_refused_at_run(self):
        r = krt.Routine("r", (("passwd",), ("routine", "run", "r")))
        ran = []
        report = krt.run(r, lambda argv: ran.append(argv) or 0, keep_going=True, say=lambda s: None)
        self.assertEqual(ran, [])
        self.assertEqual([c for _, c in report.results], [2, 2])

    def test_each_step_asks_its_own_commands_password(self):
        """Through the real command line: the routine's password only opens the list; each step's command
        then asks for its OWN action, named in its own prompt. One password can not run two steps."""
        from unittest import mock
        from kos import cli
        self.add("look", "snapshot list", "backup list")
        prompts = []
        answers = [PW, PW, PW]

        class P(ScriptedPrompter):
            def password(self, prompt):
                prompts.append(prompt)
                return super().password(prompt)

        def auth(paths):
            p = P([])
            p.answers = answers                                          # one shared queue for every prompt
            return Authority(paths, p, Throttle(paths, base=0)), None

        env = {"KOS_ROOT": str(self.root)}
        with mock.patch.dict(os.environ, env), mock.patch.object(cli, "_authority", auth), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(["routine", "run", "look"])
        self.assertEqual(code, 0, out.getvalue())
        self.assertEqual(len(prompts), 3)
        self.assertIn(ACTIONS["routine.run"], prompts[0])
        self.assertIn(ACTIONS["snapshot.list"], prompts[1])
        self.assertIn(ACTIONS["backup.list"], prompts[2])
        self.assertEqual(answers, [])

    def test_a_step_refused_by_its_own_password_stops_the_routine(self):
        from unittest import mock
        from kos import cli
        self.add("look", "snapshot list", "backup list")
        answers = [PW, "wrong", "wrong", "wrong"]

        def auth(paths):
            p = ScriptedPrompter([])
            p.answers = answers
            return Authority(paths, p, Throttle(paths, base=0)), None

        with mock.patch.dict(os.environ, {"KOS_ROOT": str(self.root)}), mock.patch.object(cli, "_authority", auth), \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["routine", "run", "look"])
        self.assertEqual(code, 1)
        self.assertIn("1 not run", out.getvalue())


class TestActions(unittest.TestCase):
    def test_every_new_action_is_known(self):
        for a in ("snapshot.create", "snapshot.list", "snapshot.restore", "snapshot.remove",
                  "routine.add", "routine.list", "routine.run", "routine.remove"):
            self.assertIn(a, ACTIONS)


if __name__ == "__main__":
    unittest.main()
