"""Does kos-core ever touch memory outside a buffer? Assembly has no compiler that sees to it, so a build of it in which
that is a crash (tests/guardbuild.py) runs the other tests and gets broken requests (tests/fuzzcore.py)."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from tests import guardbuild
from tests.fuzzcore import KINDS, Fuzz
from tests.test_corelaunch import can_build

ROOT = Path(__file__).resolve().parent.parent
FED = [k for k in KINDS if k != "launch"]               # its broken requests are in tests/test_corelaunch.py
# A check taken out, and what then has to crash: (file, the check, the kind of request that finds it)
PLANTED = (("draw.s", "    cmp     edx, DRAW_MAX\n    ja      strict_exit\n", "draw"),
           ("messages.s", "    cmp     edx, MSG_MAX\n    ja      strict_exit ", "messages"),
           ("terminal.s", "    cmp     edx, TERM_REQUEST\n    ja      strict_exit\n", "terminal"),
           ("terminal.s", "    cmp     rcx, qword ptr [rip + term_cols]\n    ja      strict_exit\n    push    rsi\n", "terminal"),
           ("input.s", "    cmp     edx, EVENTS_MAX\n    ja      strict_exit\n", "input"),
           ("keys.s", "    cmp     rbp, 12 + PASSWORD_MAX\n    ja      keys_die\n", "keys"),
           ("keys.s", "    cmp     rbp, 8 + LABEL_MAX\n    ja      keys_die\n", "keys"),
           ("check.s", "    cmp     r12d, LABEL_MAX\n    ja      check_refused\n", "seal"),
           ("ask.s", "    cmp     edx, TERM_REQUEST\n    ja      strict_exit\n", "ask"),
           ("audit.s", "    cmp     ecx, edx\n    ja      1f\n", "audit"),
           ("admin.s", "    cmp     ecx, LABEL_MAX\n    ja      .Ladm_malformed\n", "admin"))


@unittest.skipUnless(can_build(), "needs an x86-64 machine with make, as and ld")
class TestGuarded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.out, ignore_errors=True)
        for side in ("after", "before"):
            guardbuild.build(side, cls.out.joinpath(side))

    def test_broken_requests(self):
        def feed(job):
            side, kind = job
            f = Fuzz(self.out.joinpath(side), 20261231)
            for _ in range(60 if kind == "ask" else 250):
                f.run(kind)
            return [(side, *found[:3], [s[:200] for s in found[3]]) for found in f.found]
        with ThreadPoolExecutor(2) as ex:
            for found in ex.map(feed, [(side, kind) for kind in FED for side in ("after", "before")]):
                self.assertEqual(found, [])

    def test_a_missing_check_is_found(self):
        """The control: without one of the checks, it does crash."""
        def look(job):
            n, (name, check, kind) = job
            exe = self.out.joinpath(f"planted{n}")
            guardbuild.build("after", exe, (name, check, "    push    rsi\n" if "push" in check else "nop #" if check[-1] == " " else ""))
            f = Fuzz(exe, 5)
            while not f.found and f.runs < 4000:
                f.run(kind)
            return check, bool(f.found)
        with ThreadPoolExecutor(2) as ex:
            for check, found in ex.map(look, enumerate(PLANTED)):
                with self.subTest(check):
                    self.assertTrue(found)

    def test_the_other_tests_in_it(self):
        def run(job):
            side, module = job
            r = subprocess.run([sys.executable, "-W", "ignore", "-m", "unittest", f"tests.test_core{module}"], cwd=ROOT,
                               env={**os.environ, "KOS_GUARD": side}, capture_output=True, text=True, timeout=300)
            return f"{side} {module}: {r.stderr[-2000:]}" if r.returncode else ""
        jobs = [(side, m) for m in ("devices", "secret", "keys", "tty", "term", "launch", "draw", "wire", "input", "check", "admin") for side in ("after", "before")
                if side == "after" or m not in ("devices", "secret", "tty", "launch", "admin")]          # those take longest
        with ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as ex:
            self.assertEqual([failed for failed in ex.map(run, jobs) if failed], [])


if __name__ == "__main__":
    unittest.main()
