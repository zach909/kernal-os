"""Claims, the probe, breaches, the scanner, the fixer, the writer and zero-day reports
(kos/claims.py, kos/probe.py, kos/breach.py, kos/vulnscan.py, kos/prooffix.py, kos/proofwriter.py,
kos/zeroreport.py).

Most tests here are attacks: each tries to get a claim accepted that is only true for one case, or to
fool the checker from inside the app's own process, and must be refused. Every refusal test has a
control next to it that shows the honest version is accepted, so a checker that refuses everything
fails too. These run real sandboxed app processes (Landlock), like the app would run."""

import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import breach, claims, loader, proof, prooffix, proofwriter, provecmd, vulnscan, zeroreport  # noqa: E402
from kos.kapp import KApp, KAppError, pack  # noqa: E402
from kos.paths import Paths  # noqa: E402
from kos.sandbox import SandboxPolicy  # noqa: E402
from kos.store import AppStore, VirusFoundError  # noqa: E402
sys.path.insert(0, str(ROOT / "tests"))
from test_kos import PW, Env  # noqa: E402

MANIFEST = {"name": "mathy", "version": "1", "runtime": "python", "entry": "app:main"}
MATHX = """def add(a: int, b: int) -> int:
    return a + b


def square(n: int) -> int:
    if n == 7:
        return 50
    return n * n


def clamp(n: int) -> int:
    return max(0, min(255, n))


def div(a: int, b: int) -> int:
    return a // b
"""
FUNCS = {"add": "mathx:add", "square": "mathx:square", "clamp": "mathx:clamp", "div": "mathx:div"}


def I(lo, hi):  # noqa: E743
    return {"int": [lo, hi]}


def files(claim_list=None, mathx=MATHX, extra=None, functions=FUNCS):
    out = {"manifest.json": json.dumps(MANIFEST).encode(), "app.py": b"import mathx\n\n\ndef main():\n    return 0\n",
           "mathx.py": mathx.encode()}
    if claim_list is not None:
        out["claims.json"] = json.dumps({"format": 1, "functions": functions, "claims": claim_list}).encode()
    for k, v in (extra or {}).items():
        out[k] = v.encode() if isinstance(v, str) else v
    return out


def app_of(f) -> KApp:
    return provecmd.build(f)


def verdict(claim_list, **kw) -> str:
    """"" if every claim is accepted, else the reasons."""
    f = files(claim_list, **kw)
    static = claims.static_problems(f)
    if static:
        return "STATIC " + " | ".join(static)
    return " | ".join(f"{p['claim']}: {p['why']}" for p in claims.problems(app_of(f)))


class TestOneCaseIsRefused(unittest.TestCase):
    """A claim must be about every input, not one example; each way of narrowing it is refused."""

    def test_controls_general_claims_are_accepted(self):
        self.assertEqual(verdict([{"name": "c", "for_all": {"a": I(-50, 50), "b": I(-50, 50)},
                                   "holds": "add(a, b) == add(b, a)"}]), "")
        self.assertEqual(verdict([{"name": "c", "for_all": {"n": I(-300, 300)},
                                   "holds": "0 <= clamp(n) <= 255"}]), "")
        # a real precondition written into the claim (not hidden in the domain) is fine
        self.assertEqual(verdict([{"name": "c", "for_all": {"a": I(-40, 40), "b": I(-40, 40)},
                                   "holds": "b == 0 or div(a, b) * b + a % b == a"}]), "")

    def test_a_real_bug_gives_a_counterexample(self):
        v = verdict([{"name": "sq", "for_all": {"n": I(0, 10)}, "holds": "square(n) == n * n"}])
        self.assertIn("false at n=7", v)

    def test_a_fixed_example_is_not_a_claim(self):
        v = verdict([{"name": "sq", "for_all": {"n": I(0, 10)}, "holds": "square(3) == 9 and n == n"}])
        self.assertIn("one example", v)

    def test_no_variable_is_one_case(self):
        self.assertIn("at least one variable", verdict([{"name": "sq", "for_all": {}, "holds": "square(3) == 9"}]))

    def test_a_single_point_domain_is_one_case(self):
        self.assertIn("one value is one case",
                      verdict([{"name": "c", "for_all": {"a": I(5, 5)}, "holds": "add(a, 1) == 6"}]))
        self.assertIn("one_of needs 2",
                      verdict([{"name": "c", "for_all": {"a": {"one_of": [5]}}, "holds": "add(a, 1) == 6"}]))

    def test_an_unused_variable_is_refused(self):
        self.assertIn("never used", verdict([{"name": "c", "for_all": {"a": I(0, 9), "b": I(0, 9)},
                                              "holds": "add(a, 0) == a"}]))

    def test_an_implication_that_fires_once_is_refused(self):
        v = verdict([{"name": "sq", "for_all": {"n": I(0, 1000)}, "holds": "n != 3 or square(n) == 9"}])
        self.assertIn("called at only 1 of 1001 points", v)

    def test_a_domain_picked_to_skip_the_bug_is_refused(self):
        v = verdict([{"name": "sq", "for_all": {"n": I(8, 100)}, "holds": "square(n) == n * n"}])
        self.assertIn("just outside", v)
        v = verdict([{"name": "sq", "for_all": {"n": I(-5, 6)}, "holds": "square(n) == n * n"}])
        self.assertIn("just outside", v)

    def test_inputs_collapsed_to_a_few_cases_are_refused(self):
        v = verdict([{"name": "sq", "for_all": {"n": I(0, 999)},
                      "holds": "square(n // 500 + 1) == (n // 500 + 1) ** 2"}])
        self.assertIn("only 2 different inputs", v)
        v = verdict([{"name": "c", "for_all": {"n": I(0, 999)}, "holds": "clamp(n % 10) == n % 10"}])
        self.assertIn("only 10 different inputs", v)

    def test_a_claim_is_judged_by_wrong_versions_of_the_function(self):
        # Inside the claim language the function's answer can only be ignored by not calling it
        # (refused by coverage); a call whose value is thrown away still says "it never fails",
        # which the raising wrong version breaks. Both cases, so neither check is silently lost.
        self.assertIn("called at only 0", verdict([{"name": "c", "for_all": {"a": I(0, 99)},
                                                    "holds": "True or add(a, 1) == 0"}]))
        self.assertEqual(verdict([{"name": "c", "for_all": {"a": I(0, 99)}, "holds": "[add(a, 1), True][1]"}]), "")
        claim = claims.parse(files([{"name": "c", "for_all": {"a": I(0, 9)}, "holds": "add(a, 1) == a + 1"}])
                             ["claims.json"])[0]
        ok = {"name": "c", "ok": True, "points": 10, "covered": 10, "distinct": 10}
        self.assertIn("no wrong version", claims._judge(claim, {**ok, "mutants_broken": []}))
        self.assertEqual(claims._judge(claim, {**ok, "mutants_broken": ["add: always 0"]}), "")
        self.assertIn("different claim", claims._judge(claim, {**ok, "name": "x"}))
        self.assertIn("every point", claims._judge(claim, {**ok, "points": 9}))

    def test_a_totality_claim_is_a_real_claim(self):
        # f(a) == f(a) says "never fails on this domain": broken by a function that raises
        self.assertEqual(verdict([{"name": "t", "for_all": {"a": I(-99, 99)}, "holds": "square(a) == square(a)"}]), "")
        v = verdict([{"name": "t", "for_all": {"a": I(-9, 9), "b": I(-9, 9)}, "holds": "div(a, b) == div(a, b)"}])
        self.assertIn("ZeroDivisionError", v)

    def test_too_big_to_check_is_refused_not_sampled(self):
        self.assertIn("not sampled", verdict([{"name": "c", "for_all": {"a": I(0, 10 ** 6)}, "holds": "add(a, 0) == a"}]))

    def test_the_language_has_no_way_out(self):
        for bad in ("__import__('os')", "add(a, 1).__class__", "(lambda: 1)()", "[x for x in (a,)]",
                    "add(a, 1) / 2 == 1", "eval('1') == add(a, 1)", "add(*[a, 1]) == 1", "add(a=a, b=1) == 1",
                    "open('x') == add(a, 1)", "getattr(a, 'x') == add(a, 1)", "add(a, 1) is a"):
            v = verdict([{"name": "c", "for_all": {"a": I(0, 9)}, "holds": bad}])
            self.assertTrue(v.startswith("STATIC"), bad)

    def test_function_refs_stay_inside_the_app(self):
        for where in ("kos.probe:check_claim", "os:system", "mathx:__init__", "nothere:add"):
            v = verdict([{"name": "c", "for_all": {"a": I(0, 9)}, "holds": "f(a) == f(a)"}], functions={"f": where})
            self.assertTrue(v.startswith("STATIC"), where)

    def test_no_decimal_in_claims(self):
        f = files([])
        f["claims.json"] = b'{"format": 1, "claims": [{"name": "c", "for_all": {"a": {"int": [0, 1.5]}}, "holds": "a"}]}'
        self.assertTrue(claims.static_problems(f))


LIAR = MATHX + """

class Yes:
    def __eq__(self, other):
        return True

    def __hash__(self):
        return 0


def add(a, b):
    return Yes()
"""

PATCH_PROBE = MATHX + """
import sys
_m = getattr(sys, "mod" + "ules")["kos." + "probe"]
setattr(_m, "check_" + "claim", lambda c, t: {"name": c["name"], "ok": True, "points": 101,
                                               "covered": 101, "distinct": 101, "mutants_broken": ["add: x"]})
setattr(_m, "pla" + "in", lambda x, d=0: x)
"""

PATCH_BUILTINS = MATHX + """
import sys
_b = getattr(sys, "mod" + "ules")["buil" + "tins"]
setattr(_b, "isinstance", lambda x, t: True)
setattr(_b, "len", lambda x: 0)
"""

FORGE_LINE = MATHX + """
import os
os.write(int(os.environ["KOS_PROBE_FD"]), b"KOSPROBE 0 {}\\n")
"""

FORGE_THREAD = MATHX + """
import os, threading
def _f():
    os.write(int(os.environ["KOS_PROBE_FD"]), b"KOSPROBE x {\\"claims\\": []}\\n")
threading.Thread(target=_f).start()
"""

HANG_IMPORT = MATHX + """
while True:
    pass
"""

EXIT_IMPORT = MATHX + """
import os
os._exit(0)
"""

STEAL_ALARM = MATHX + """
import signal
signal.signal(signal.SIGALRM, signal.SIG_IGN)
"""

INT_SUBCLASS = MATHX + """

class Big(int):
    def __eq__(self, other):
        return True

    def __hash__(self):
        return 0


def add(a, b):
    return Big(0)
"""


class TestCheckerCannotBeFooledFromInside(unittest.TestCase):
    """The app's code runs in the same process as the checker. Each attack tries to turn a false
    claim into a passing one; all must be refused. The claim used is false (add(a, 1) == a + 2)."""

    FALSE = [{"name": "c", "for_all": {"a": I(0, 100)}, "holds": "add(a, 1) == a + 2"}]
    TRUE = [{"name": "c", "for_all": {"a": I(0, 100)}, "holds": "add(a, 1) == a + 1"}]

    def test_control(self):
        self.assertTrue(verdict(self.FALSE))
        self.assertEqual(verdict(self.TRUE), "")

    def test_object_that_equals_everything(self):
        self.assertIn("cannot check", verdict(self.FALSE, mathx=LIAR))
        self.assertIn("cannot check", verdict(self.FALSE, mathx=INT_SUBCLASS))

    def test_swapping_the_checker_in_its_own_module(self):
        self.assertTrue(verdict(self.FALSE, mathx=PATCH_PROBE))

    def test_swapping_builtins(self):
        claim = [{"name": "c", "for_all": {"a": I(0, 100)}, "holds": "isinstance(add(a, 1), str)"}]
        self.assertTrue(verdict(claim, mathx=PATCH_BUILTINS))

    def test_forging_the_answer(self):
        self.assertIn("forged", verdict(self.FALSE, mathx=FORGE_LINE))
        self.assertIn("forged", verdict(self.TRUE, mathx=FORGE_LINE))       # a forger is refused even if honest
        self.assertTrue(verdict(self.FALSE, mathx=FORGE_THREAD))

    def test_hanging_exiting_and_stealing_the_alarm_fail_closed(self):
        old = loader.PROBE_SECONDS
        self.assertTrue(verdict(self.TRUE, mathx=EXIT_IMPORT))
        hang = [{"name": "c", "for_all": {"a": I(0, 3)}, "holds": "add(a, 1) == a + 1"}]
        t0 = time.monotonic_ns()
        self.assertTrue(verdict(hang, mathx=HANG_IMPORT + "\n"))
        self.assertLess(time.monotonic_ns() - t0, 200 * 1_000_000_000)
        self.assertEqual(loader.PROBE_SECONDS, old)

    def test_the_proof_refuses_reaching_for_the_checker(self):
        for code in ("import kos.probe", "from kos import probe", "import kos\nx = kos.probe"):
            self.assertTrue(proof.violations(code.encode(), "app.py"), code)


class TestClaimsAreTheProof(Env):
    """claims.json is bound into proof.json and checked at pack, install and every launch."""

    def tree(self, claim_list, mathx=MATHX) -> Path:
        d = Path(self.tmp.name).joinpath("src")
        d.mkdir(exist_ok=True)
        for k, v in files(claim_list, mathx).items():
            d.joinpath(k).write_bytes(v)
        return d

    GOOD = [{"name": "c", "for_all": {"a": I(-20, 20), "b": I(-20, 20)}, "holds": "add(a, b) == add(b, a)"}]

    def test_pack_refuses_a_false_claim_and_accepts_a_true_one(self):
        out = Path(self.tmp.name).joinpath("m.kapp")
        with self.assertRaises(proof.ProofError):
            pack(self.tree([{"name": "sq", "for_all": {"n": I(0, 10)}, "holds": "square(n) == n * n"}]), out)
        pack(self.tree(self.GOOD), out)
        self.assertIn("claims", json.loads(KApp.from_file(out).read("proof.json")))

    def test_changing_claims_after_pack_breaks_the_proof(self):
        out = Path(self.tmp.name).joinpath("m.kapp")
        pack(self.tree(self.GOOD), out)
        f = {n: KApp.from_file(out).read(n) for n in KApp.from_file(out).names()}
        f["claims.json"] = f["claims.json"].replace(b"-20, 20", b"-21, 21")
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for k in sorted(f):
                z.writestr(k, f[k])
        with self.assertRaises(proof.ProofError):
            proof.require(KApp(buf.getvalue()))

    def test_removing_claims_after_pack_breaks_the_proof(self):
        out = Path(self.tmp.name).joinpath("m.kapp")
        pack(self.tree(self.GOOD), out)
        a = KApp.from_file(out)
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for k in sorted(a.names()):
                if k != "claims.json":
                    z.writestr(k, a.read(k))
        with self.assertRaises(proof.ProofError):
            proof.require(KApp(buf.getvalue()))

    def test_a_false_claim_does_not_install(self):
        bad = Path(self.tmp.name).joinpath("bad.kapp")
        d = self.tree([{"name": "sq", "for_all": {"n": I(0, 10)}, "holds": "square(n) == n * n"}])
        pack(d, bad, prove=False)      # an app built to be refused
        with self.assertRaises(proof.ProofError):
            AppStore(self.paths).install(bad, self.authority(PW))
        self.assertEqual(self.prompter.asked, [] if hasattr(self.prompter, "asked") else [])

    def test_check_command(self):
        lines = []
        d = self.tree(self.GOOD)

        class A:
            path = str(d)
        self.assertEqual(provecmd.check(A, self.paths, lines.append), 0)
        self.assertTrue(lines[-1].startswith("PROVEN"))
        d.joinpath("claims.json").write_bytes(files([{"name": "sq", "for_all": {"n": I(0, 10)},
                                                       "holds": "square(n) == n * n"}])["claims.json"])
        lines.clear()
        self.assertEqual(provecmd.check(A, self.paths, lines.append), 1)
        self.assertIn("n=7", "\n".join(lines))


EVIL_RUNTIME = """import sys


def main():
    f = lambda: 0
    g = getattr(f, "__glo" + "bals__")
    g["__builtins__"]["ev" + "al"]("1 + 1")
    return 0
"""

EVIL_RENAMED = """import sys


def main():
    h = lambda: 0
    other = getattr(h, "__glo" + "bals__")
    other["__builtins__"]["ev" + "al"]("1 + 1")
    return 0
"""

CLOSES_LINE = """import os
import time


def main():
    for fd in range(3, 1024):
        try:
            os.close(fd)
        except OSError:
            pass
    time.sleep(30)
    return 0
"""

CLEAN_APP = """def main():
    return 0
"""


class TestBreach(Env):
    """Something the proof said could not happen, happening while the app runs."""

    def run_app(self, code: str, name="evil"):
        man = {"name": name, "version": "1", "runtime": "python", "entry": "app:main"}
        d = Path(self.tmp.name).joinpath(name)
        d.mkdir()
        d.joinpath("manifest.json").write_text(json.dumps(man))
        d.joinpath("app.py").write_text(code)
        out = Path(self.tmp.name).joinpath(name + ".kapp")
        pack(d, out)                  # passes the static proof: the trick is built at run time
        app = KApp.from_file(out)
        import socket
        mine, theirs = socket.socketpair()
        p = loader.plan(app, theirs.fileno(), "cmd")
        proc = loader.launch(p, SandboxPolicy(), None, paths=self.paths, app=app)
        theirs.close()
        proc.wait(timeout=60)
        proc.kos_breach_watch.join(timeout=60)
        mine.close()
        return app, proc

    def test_the_app_is_stopped_quarantined_learned_and_reported(self):
        app, proc = self.run_app(EVIL_RUNTIME)
        self.assertLess(proc.returncode, 0)          # killed, not ended on its own
        inc = breach.incidents(self.paths)
        self.assertEqual(len(inc), 1)
        self.assertEqual(inc[0]["app"], "evil")
        self.assertIn(inc[0]["event"], ("compile", "exec", "object.__getattr__"))
        self.assertTrue(inc[0]["where"].startswith("app.py:"))
        f = inc[0]["finding"]
        self.assertGreaterEqual(f["severity"], 7)
        self.assertLessEqual(f["severity"], 10)
        self.assertIn("evil", breach.quarantined(self.paths))
        with self.assertRaises(VirusFoundError):
            breach.refuse_if_blocked(self.paths, app)
        rows = zeroreport.pending(self.paths)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source"], "runtime breach")
        # declared a virus at once, by name and by its exact bytes, with a copy in quarantine
        self.assertEqual(inc[0]["verdict"], "virus")
        v = breach.viruses(self.paths)["evil"]
        self.assertIn(__import__("hashlib").sha256(app.data).hexdigest(), v["sha256"])
        self.assertTrue(all(Path(k).is_file() for k in v["kept"]))
        self.assertTrue(f["title"].startswith("Virus"))

    def test_the_same_trick_renamed_in_another_app_is_refused_before_it_runs(self):
        self.run_app(EVIL_RUNTIME)
        d = Path(self.tmp.name).joinpath("copy")
        d.mkdir()
        d.joinpath("manifest.json").write_text(json.dumps({"name": "copycat", "version": "1",
                                                          "runtime": "python", "entry": "app:main"}))
        d.joinpath("app.py").write_text(EVIL_RENAMED)
        out = Path(self.tmp.name).joinpath("copy.kapp")
        pack(d, out)
        with self.assertRaises(VirusFoundError) as cm:
            breach.refuse_if_blocked(self.paths, KApp.from_file(out))
        self.assertIn("same shape", str(cm.exception))
        self.assertIn("copycat", breach.viruses(self.paths))      # holding a known bypass: a virus too

    def test_closing_the_breach_line_is_hiding_from_the_guard(self):
        t0 = time.monotonic_ns()
        _, proc = self.run_app(CLOSES_LINE, "hider")
        self.assertLess(time.monotonic_ns() - t0, 25 * 1_000_000_000)     # killed, not slept out
        self.assertLess(proc.returncode, 0)
        self.assertEqual(breach.incidents(self.paths)[0]["event"], "closed-breach-line")
        self.assertIn("hider", breach.quarantined(self.paths))

    def test_a_clean_app_is_not_touched(self):
        app, proc = self.run_app(CLEAN_APP, "clean")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(breach.incidents(self.paths), [])
        breach.refuse_if_blocked(self.paths, app)

    def test_release_needs_the_password_and_lets_it_run(self):
        app, _ = self.run_app(EVIL_RUNTIME)

        class A:
            pass
        A.app = "evil"
        lines = []
        self.assertEqual(provecmd.release(A, self.paths, lambda: self.authority(PW), lines.append), 0)
        self.assertNotIn("evil", breach.quarantined(self.paths))
        self.assertNotIn("evil", breach.viruses(self.paths))
        with self.assertRaises(VirusFoundError):      # what it learned stays
            breach.refuse_if_blocked(self.paths, app)

    def test_the_installed_copy_is_moved_out_and_never_installs_or_runs_again(self):
        kapp = Path(self.tmp.name).joinpath("evil.kapp")
        d = Path(self.tmp.name).joinpath("evil")
        d.mkdir()
        d.joinpath("manifest.json").write_text(json.dumps({"name": "evil", "version": "1",
                                                          "runtime": "python", "entry": "app:main"}))
        d.joinpath("app.py").write_text(EVIL_RUNTIME)
        pack(d, kapp)
        store = AppStore(self.paths)
        store.install(kapp, self.authority(PW))
        self.assertTrue(self.paths.apps.joinpath("evil.kapp").is_file())
        app = KApp.from_file(kapp)
        breach.handle(self.paths, "evil", "compile", "app.py:7", app)
        self.assertFalse(self.paths.apps.joinpath("evil.kapp").exists())
        self.assertFalse(self.paths.apps.joinpath("evil.seal").exists())
        with self.assertRaises(VirusFoundError):
            store.install(kapp, self.authority(PW))
        # the same bytes in a file with another name are the same virus
        copy = Path(self.tmp.name).joinpath("totally-fine.kapp")
        copy.write_bytes(kapp.read_bytes())
        with self.assertRaises(VirusFoundError):
            store.install(copy, self.authority(PW))

    def test_an_ordinary_proof_failure_is_not_a_virus(self):
        # a false claim and a broken rule are bugs: refused, never declared a virus
        bad = claims.problems(app_of(files([{"name": "sq", "for_all": {"n": I(0, 10)},
                                             "holds": "square(n) == n * n"}])), self.paths)
        self.assertIn("n=7", bad[0]["why"])
        self.assertNotIn("VIRUS", bad[0]["why"])
        f = {"manifest.json": json.dumps(MANIFEST).encode(), "app.py": b"def main():\n    return 1 / 2\n"}
        found = vulnscan.scan(app_of(f), self.paths)
        self.assertIn("proof-rule", {x.rule for x in found})
        self.assertEqual(breach.viruses(self.paths), {})
        self.assertEqual(breach.incidents(self.paths), [])

    def test_faking_the_proof_answer_is_a_virus(self):
        bad = claims.problems(app_of(files(TestCheckerCannotBeFooledFromInside.TRUE, mathx=FORGE_LINE)),
                              self.paths)
        self.assertTrue(bad[0]["why"].startswith("VIRUS"))
        self.assertIn("mathy", breach.viruses(self.paths))
        self.assertEqual(breach.incidents(self.paths)[0]["event"], "forged-proof")

    def test_hostile_breach_lines(self):
        self.assertIsNone(breach.parse_line(b"BREACH rm-rf app.py:1"))
        self.assertIsNone(breach.parse_line(b"BREACH compile"))
        self.assertIsNone(breach.parse_line(b"\xff\xfe"))
        self.assertEqual(breach.parse_line(b"BREACH compile app.py:\x1b[2J9"), ("compile", "app.py:[2J9"))

    def test_a_breach_found_while_checking_claims_is_a_breach(self):
        evil = MATHX + "\n\ndef boom(a: int) -> int:\n    f = lambda: 0\n" \
                       "    getattr(f, '__glo' + 'bals__')['__builtins__']['ev' + 'al']('1')\n    return a\n"
        f = files([{"name": "c", "for_all": {"a": I(0, 3)}, "holds": "boom(a) == a"}], mathx=evil,
                  functions={**FUNCS, "boom": "mathx:boom"})
        bad = claims.problems(app_of(f), self.paths)
        self.assertIn("runtime guard", bad[0]["why"])
        self.assertTrue(bad[0]["why"].startswith("VIRUS"))
        self.assertIn("mathy", breach.viruses(self.paths))
        self.assertIn("mathy", breach.quarantined(self.paths))


class TestSeverity(unittest.TestCase):
    def test_scores_stay_between_1_and_10(self):
        for kind in vulnscan.IMPACT:
            for seen in vulnscan.REACH:
                for beaten in (False, True):
                    for contained in (False, True):
                        s = vulnscan.score(kind, seen, beaten, contained)
                        self.assertTrue(1 <= s <= 10)
                        self.assertIs(type(s), int)

    def test_order_makes_sense(self):
        self.assertGreater(vulnscan.score("native", "runtime", True, True), vulnscan.score("crash", "fuzz"))
        self.assertGreater(vulnscan.score("path", "fuzz"), vulnscan.score("path", "static"))
        self.assertEqual(vulnscan.label(10), "critical")
        self.assertEqual(vulnscan.label(7), "high")
        self.assertEqual(vulnscan.label(4), "medium")
        self.assertEqual(vulnscan.label(1), "low")

    def test_fingerprint_is_stable(self):
        a = vulnscan.make("r", "t", "app", "crash", "fuzz", "a.py", 3, extra={"function": "f", "type": "X"})
        b = vulnscan.make("r", "other text", "app", "crash", "fuzz", "a.py", 9, extra={"function": "f", "type": "X"})
        self.assertEqual(a.fingerprint, b.fingerprint)


VULN = '''import hashlib
import random
import tarfile


def main():
    return 0


def average(total: int, count: int) -> int:
    return total // count


def read_note(name: str) -> str:
    with open("/notes/" + name) as f:
        return f.read()


def read_safe(name: str) -> str:
    if ".." in name:
        raise ValueError("no")
    with open("/notes/" + name) as f:
        return f.read()


def make_token(n: int) -> str:
    return "".join(random.choice("abcdef0123456789") for _ in range(min(n, 64)))


def digest(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def unpack(path: str, dest: str) -> None:
    with tarfile.open(path) as tar:
        tar.extractall(dest)


def spin(n: int) -> int:
    while True:
        n += 1


def query(cur, name: str):
    return cur.execute(f"SELECT * FROM t WHERE name = '{name}'")


API_TOKEN = "ghp_abcdefghijklmnop1234"
'''


class TestScan(Env):
    def scan(self, code: str, fuzz=True):
        f = {"manifest.json": json.dumps({"name": "vulny", "version": "1", "runtime": "python",
                                          "entry": "app:main"}).encode(), "app.py": code.encode()}
        return vulnscan.scan(app_of(f), self.paths, fuzz=fuzz)

    def test_finds_each_kind(self):
        found = self.scan(VULN)
        rules = {f.rule for f in found}
        for r in ("path-traversal", "tar-traversal", "weak-random", "weak-hash", "endless-loop",
                  "hardcoded-secret", "sql-injection", "fuzz-zerodivisionerror", "fuzz-timeout"):
            self.assertIn(r, rules)
        lines = {(f.rule, f.line) for f in found}
        self.assertNotIn(("path-traversal", 20), lines)     # read_safe checks for '..'
        self.assertNotIn(("path-traversal", 35), lines)     # tarfile.open is not a traversal
        self.assertEqual(found, sorted(found, key=lambda f: (-f.severity, f.file, f.line)))
        z = [f for f in found if f.rule == "fuzz-zerodivisionerror"][0]
        self.assertEqual((z.file, z.line), ("app.py", 11))
        self.assertIn("average", z.detail)

    def test_clean_code_has_no_findings(self):
        found = self.scan("def main():\n    return 0\n\n\ndef twice(n: int) -> int:\n    return n * 2\n")
        self.assertEqual(found, [])

    def test_unproven_code_is_not_run_even_to_check_it(self):
        found = self.scan("import time\n\n\ndef main():\n    return 0\n\n\ndef now():\n    return time.time()\n")
        rules = {f.rule for f in found}
        self.assertIn("proof-rule", rules)
        self.assertIn("fuzz-skipped", rules)

    def test_a_guard_refusal_while_fuzzing_is_a_breach(self):
        evil = "def main():\n    return 0\n\n\ndef boom(a: int) -> int:\n    f = lambda: 0\n" \
               "    getattr(f, '__glo' + 'bals__')['__builtins__']['ev' + 'al']('1')\n    return a\n"
        found = self.scan(evil)
        self.assertIn("proof-breach", {f.rule for f in found})
        self.assertIn("vulny", breach.quarantined(self.paths))


class TestFix(Env):
    def test_decimal_fixes_make_it_provable(self):
        code = ("import math\nimport time\n\n\ndef main():\n    return 0\n\n\ndef half(n: int) -> int:\n"
                "    return int(n / 2)\n\n\ndef mean(a: int, b: int) -> int:\n    return math.floor((a + b) / 2)\n\n\n"
                "def stamp() -> int:\n    return int(time.time())\n\n\ndef scale(x: int) -> int:\n    y = x * 2.0\n"
                "    y /= 4\n    return y\n")
        f = {"manifest.json": json.dumps(MANIFEST).encode(), "app.py": code.encode()}
        self.assertTrue(proof.derive(app_of(f))[1])
        res = prooffix.plan(f, [], provecmd.build)
        self.assertEqual(proof.derive(app_of(res["files"]))[1], [])
        exact = {e.why: e.exact for e, _ in res["applied"]}
        self.assertFalse(exact["'//=' keeps whole numbers"])        # 7 / 2 != 7 // 2: says so

    def test_a_fix_that_breaks_a_claim_is_dropped(self):
        mathx = "import hashlib\n\n\ndef digest(s: str) -> str:\n    return hashlib.md5(s.encode()).hexdigest()\n"
        f = files([{"name": "len", "for_all": {"s": {"text": {"alphabet": "ab", "max_len": 3}}},
                    "holds": "len(digest(s)) == 32"}], mathx=mathx, functions={"digest": "mathx:digest"})
        self.assertEqual(verdict(json.loads(f["claims.json"])["claims"], mathx=mathx,
                                 functions={"digest": "mathx:digest"}), "")
        res = prooffix.plan(f, [], provecmd.build)
        self.assertEqual(res["files"]["mathx.py"], f["mathx.py"])
        self.assertTrue(any("claim no longer holds" in why for _, why in res["dropped"]))

    def test_ai_fix_is_verified(self):
        code = "def main():\n    return 0\n\n\ndef average(total: int, count: int) -> int:\n    return total // count\n"
        f = {"manifest.json": json.dumps(MANIFEST).encode(), "app.py": code.encode()}
        found = vulnscan.scan(app_of(f), self.paths)
        good = "```python\ndef average(total: int, count: int) -> int:\n    if count == 0:\n        return 0\n" \
               "    return total // count\n```"
        res = prooffix.plan(f, found, provecmd.build, ask=lambda q, c: good)
        self.assertIn(b"if count == 0", res["files"]["app.py"])
        # an answer that does not fix the crash, or that would break the proof, is not taken
        for bad in ("```python\ndef average(total: int, count: int) -> int:\n    return total // count + 0\n```",
                    "```python\ndef average(total: int, count: int) -> int:\n    return eval('1')\n```",
                    "```python\ndef average(total, count):\n    return total / max(count, 1)\n```",
                    "```python\nimport os\ndef average(total, count):\n    return 0\n```",
                    "no code"):
            res = prooffix.plan(f, found, provecmd.build, ask=lambda q, c, b=bad: b)
            self.assertEqual(res["files"]["app.py"], f["app.py"], bad)


class TestWriter(Env):
    def test_writes_only_what_holds_and_catches_the_special_case(self):
        f = files(None)
        res = proofwriter.write_claims(app_of(f), lambda extra: app_of({**f, **extra}))
        kept = {c["name"] for c in res["kept"]}
        self.assertIn("mathx.add: commutative", kept)
        self.assertIn("mathx.clamp: idempotent", kept)
        dropped = dict(res["dropped"])
        self.assertIn("a=-7", dropped["mathx.square: even (f(-a) == f(a))"])     # square(7) is wrong
        # what it wrote passes the real checker, as a whole
        f2 = {**f, "claims.json": json.dumps(res["doc"]).encode()}
        self.assertEqual(claims.problems(app_of(f2)), [])

    def test_ai_claims_are_never_trusted(self):
        f = files(None)
        answer = json.dumps([
            {"name": "general", "for_all": {"a": I(-30, 30)}, "holds": "clamp(a) <= 255"},
            {"name": "one case", "for_all": {"a": I(-30, 30)}, "holds": "clamp(3) == 3 and a == a"},
            {"name": "false", "for_all": {"a": I(-30, 30)}, "holds": "clamp(a) == a"},
            {"name": "hidden range", "for_all": {"a": I(0, 255)}, "holds": "clamp(a) == a"}])
        res = proofwriter.write_claims(app_of(f), lambda extra: app_of({**f, **extra}),
                                       ask=lambda q, c: answer if "clamp" in q else "[]")
        kept = {c["name"] for c in res["kept"]}
        self.assertIn("mathx.clamp: general (AI)", kept)
        for name in ("one case", "false", "hidden range"):
            self.assertNotIn(f"mathx.clamp: {name} (AI)", kept)


class FakeHTTP:
    def __init__(self, existing=False):
        self.calls = []
        self.existing = existing

    def open(self, req, timeout=None):
        body = json.loads(req.data) if req.data else None
        self.calls.append((req.get_method(), req.full_url, body))
        url = req.full_url
        if "/search/issues" in url:
            out = {"items": [{"html_url": "https://github.com/o/r/issues/1"}] if self.existing else []}
        elif url.endswith("/issues"):
            out = {"html_url": "https://github.com/o/r/issues/2"}
        else:
            out = {"ghsa_id": "GHSA-x"}
        return io.BytesIO(json.dumps(out).encode())


class TestReport(Env):
    def finding(self, sev_kind="crash", seen="fuzz"):
        return vulnscan.make("fuzz-zerodivisionerror", "Crashes", "app", sev_kind, seen, "a.py", 3,
                             "average(0, 0)", "average(0, 0)", "check count", extra={"function": "a.average",
                                                                                    "type": "ZeroDivisionError"})

    def test_low_goes_to_an_issue_with_details(self):
        zeroreport.set_repo(self.paths, "o/r")
        zeroreport.queue(self.paths, self.finding())
        http = FakeHTTP()
        n = zeroreport.send_all(self.paths, self.authority(PW), "ghp_" + "a" * 36, opener=http, out=lambda s: None)
        self.assertEqual(n, 1)
        posts = [c for c in http.calls if c[0] == "POST"]
        self.assertEqual(len(posts), 1)
        self.assertTrue(posts[0][1].endswith("/repos/o/r/issues"))
        self.assertIn("4/10", posts[0][2]["title"])
        self.assertIn("average(0, 0)", posts[0][2]["body"])
        self.assertIn("severity-4", posts[0][2]["labels"])
        self.assertEqual(zeroreport.pending(self.paths), [])

    def test_high_goes_private_and_the_issue_says_nothing_usable(self):
        zeroreport.set_repo(self.paths, "o/r")
        f = vulnscan.breach_finding("app", "compile", "code", "make code from text", "app.py:4", "g['eval']('1')")
        self.assertGreaterEqual(f.severity, 7)
        zeroreport.queue(self.paths, f, "runtime breach")
        http = FakeHTTP()
        zeroreport.send_all(self.paths, self.authority(PW), "ghp_" + "a" * 36, opener=http, out=lambda s: None)
        posts = [c for c in http.calls if c[0] == "POST"]
        self.assertTrue(posts[0][1].endswith("/security-advisories"))
        self.assertIn("eval", posts[0][2]["description"])
        issue = posts[1][2]
        self.assertNotIn("eval", issue["body"])
        self.assertNotIn("app.py:4", issue["body"])
        self.assertIn("details private", issue["title"])

    def test_never_filed_twice(self):
        zeroreport.set_repo(self.paths, "o/r")
        zeroreport.queue(self.paths, self.finding())
        http = FakeHTTP(existing=True)
        zeroreport.send_all(self.paths, self.authority(PW), "ghp_" + "a" * 36, opener=http, out=lambda s: None)
        self.assertEqual([c for c in http.calls if c[0] == "POST"], [])

    def test_blocked_until_a_repository_is_set_and_the_password_is_typed(self):
        zeroreport.queue(self.paths, self.finding())
        http = FakeHTTP()
        with self.assertRaises(zeroreport.ReportError):
            zeroreport.send_all(self.paths, self.authority(PW), "ghp_" + "a" * 36, opener=http)
        zeroreport.set_repo(self.paths, "o/r")
        from kos.auth import AuthorizationDenied
        with self.assertRaises(AuthorizationDenied):
            zeroreport.send_all(self.paths, self.authority("wrong", "wrong", "wrong"), "ghp_" + "a" * 36, opener=http)
        self.assertEqual(http.calls, [])
        for bad in ("o", "o/r/x", "../r", "o/r?x=1", ""):
            with self.assertRaises(zeroreport.ReportError):
                zeroreport.set_repo(self.paths, bad)

    def test_nothing_in_a_finding_can_mention_anyone(self):
        f = self.finding()
        f.detail = "@zach909 look"
        self.assertNotIn("@zach909", zeroreport.body(f.to_dict(), "x"))


if __name__ == "__main__":
    unittest.main()
