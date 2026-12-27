"""kos-init is root, the owner's shell is not: what root writes at login must still work for the owner's commands."""

import ctypes
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from kos import elevate  # noqa: E402
from kos.admin import AdminKeyboard  # noqa: E402
from kos.auth import AUDIT_KEY_LABEL, AuditLog, Authority, AuthorizationDenied, KdfParams, PasswordStore  # noqa: E402
from kos.paths import Paths, atomic_write  # noqa: E402
from kos.prompt import ScriptedPrompter  # noqa: E402
from test_kos import GOOD_KERNEL, PW  # noqa: E402

OWNER = 1000


@unittest.skipUnless(os.geteuid() == 0, "needs root, like kos-init")
class BootEnv(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        root.chmod(0o755)
        self.paths = Paths(root)
        for d in (self.paths.etc, self.paths.state):         # exactly what image/mkimage.sh makes
            d.mkdir(parents=True)
            d.chmod(0o700)
            os.chown(d, OWNER, OWNER)
        root.joinpath("run").mkdir()

    def authority(self, *answers):
        return Authority(self.paths, ScriptedPrompter(answers))

    def as_owner(self, fn):
        """Run fn in a child with the owner's ids, as start_shell does. Returns its value or the error's text."""
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.setsid()
                os.setgroups([])
                os.setresgid(OWNER, OWNER, OWNER)
                os.setresuid(OWNER, OWNER, OWNER)
                # Changing user makes a process unreadable to others of that user until it starts a program, as the
                # real shell does (PR_SET_DUMPABLE): the admin session must be able to look at who is asking.
                ctypes.CDLL(None).prctl(4, 1, 0, 0, 0)
                out = fn()
            except BaseException as e:
                out = f"{type(e).__name__}: {e}"
            os.write(w, json.dumps(out).encode())
            os._exit(0)
        os.close(w)
        with os.fdopen(r, "rb") as f:
            data = f.read()
        os.waitpid(pid, 0)
        return json.loads(data)


class TestOwnerShellAfterBoot(BootEnv):
    def login(self, shell):
        """The real login loop, first boot included, with ``shell`` run as the owner where the shell would start."""
        import kos.init as kinit
        result = []
        kb = lambda paths: AdminKeyboard(paths, kernel_report=lambda: dict(GOOD_KERNEL), probe=lambda: ["/dev/input/event0"])
        with mock.patch.object(kinit, "TTYPrompter", lambda c: ScriptedPrompter([PW, PW, "wrong one", PW])), \
                mock.patch.object(kinit, "AdminKeyboard", kb), \
                mock.patch.object(KdfParams, "DEFAULT_N", 2**10), \
                mock.patch.object(KdfParams.fresh.__func__, "__defaults__", (2**10, 8, 1)), \
                mock.patch.object(kinit, "start_shell", lambda c, as_root=False: result.append(self.as_owner(shell))), \
                mock.patch.object(kinit.time, "sleep", lambda s: None):
            AuditLog(self.paths).record("firmware.gate", "", "ok")      # main() logs before anyone has logged in
            with self.assertRaises(AssertionError):                      # the next login has no answer
                kinit.login_loop(self.paths, "/dev/null")
        return result[0]

    def test_the_owner_can_authorize_and_the_log_still_verifies(self):
        def shell():
            self.paths.ensure()
            with self.authority(PW).authorize("audit.verify") as g:
                rep = AuditLog(self.paths).verify(g.key(AUDIT_KEY_LABEL))
            with self.authority(PW).authorize("admin.session") as g:
                kb = AdminKeyboard(self.paths, kernel_report=lambda: dict(GOOD_KERNEL))
                kb.verify(g)                                             # the lease root wrote can be read
                elevate.start(self.paths, g.share_master(), os.getsid(0), 5)
            a = Authority(self.paths, ScriptedPrompter([]), elevation=elevate.Session(self.paths))
            a.authorize("app.install", "x").close()                      # and nothing is asked
            return [rep.ok, rep.anchors_checked, rep.anchored > 0]
        self.assertEqual(self.login(shell), [True, True, True])
        self.assertIsNone(self.as_owner(lambda: elevate.Session(self.paths).status()))
        self.assertTrue(AuditLog(self.paths).verify().ok)

    def test_nothing_the_boot_wrote_is_left_unusable_or_open_to_others(self):
        self.login(lambda: True)
        for p in [self.paths.runtime, *self.paths.state.rglob("*"), *self.paths.etc.rglob("*")]:
            self.assertEqual(p.stat().st_uid, OWNER, p)
            self.assertEqual(p.stat().st_mode & 0o077, 0, p)

    def test_a_log_an_earlier_boot_left_to_root_is_repaired(self):
        self.paths.logs.mkdir(mode=0o700)
        self.paths.logs.joinpath("audit.log").touch(mode=0o600)
        self.assertEqual(self.login(lambda: self.authority(PW).authorize("app.install", "x").close() or "ok"), "ok")


class TestStillTamperEvident(BootEnv):
    def test_an_edit_by_the_owners_own_programs_is_noticed(self):
        self.paths.ensure()
        PasswordStore(self.paths).create(PW.encode(), KdfParams.fresh(n=2**10), 0).wipe()
        for t in ("one", "two"):
            self.authority(PW).authorize("app.install", t).close()
        log = self.paths.logs.joinpath("audit.log")
        self.as_owner(lambda: log.write_text(log.read_text().replace('"one"', '"xxx"')))
        self.assertFalse(AuditLog(self.paths).verify().ok)


class TestRootIsNotTricked(BootEnv):
    """The owner can change these folders, so root must not be led to write in, or give away, a system file."""

    def setUp(self):
        super().setUp()
        self.paths.ensure()
        self.secret = Path(self.tmp.name).joinpath("shadow")
        self.secret.write_text("root only")
        self.secret.chmod(0o600)
        self.log = self.paths.logs.joinpath("audit.log")

    def untouched(self):
        st = self.secret.stat()
        self.assertEqual((st.st_uid, self.secret.read_text()), (0, "root only"))

    def test_a_symlink_or_hard_link_as_the_log(self):
        for link in (os.symlink, os.link):
            link(self.secret, self.log)
            with self.assertRaises(OSError):
                AuditLog(self.paths).record("x", "", "y")
            self.log.unlink()
            self.untouched()

    def test_a_symlink_as_a_folder(self):
        target = Path(self.tmp.name).joinpath("rootdir")
        target.mkdir()
        self.paths.logs.rmdir()
        os.symlink(target, self.paths.logs)
        with self.assertRaises(OSError):
            self.paths.ensure()
        self.assertEqual(target.stat().st_uid, 0)

    def test_files_in_root_folders_and_nobodys_folders_stay_roots(self):
        for uid in (0, 65534):
            d = Path(self.tmp.name).joinpath(f"d{uid}")
            d.mkdir()
            os.chown(d, uid, uid)
            atomic_write(d.joinpath("f"), b"x")
            self.assertEqual(d.joinpath("f").stat().st_uid, 0)


if __name__ == "__main__":
    unittest.main()
