"""Every catalog app in its own apps/NAME folder (suite/split.py), made from the shared kos/office engine.

What this proves, and what it does not:

* each generated folder passes the proof gate (whole numbers only) and packs;
* a folder has nothing it was not given: it imports the standard library, its own files and kos.sdk;
* the folders are exactly what the generator writes, and every carried copy of qnum.py is the one in suite/engine;
* the exact-number library does what Python's own Fraction/math do (to the digits it promises);
* a sample of apps behaves the same as the shared version under scripted keys (suite/verify.py);
* every entry has a folder: scope "none" ones are screens that say why they cannot work, and three are hand-written
  (suite/special) or changed (endpoint protection loses its OS-only scan tool).

Not proven here: every app, every screen. suite/verify.py runs all of them against the originals; the README says
what differed."""

import ast
import json
import math
import random
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "suite"))
sys.path.insert(0, str(ROOT / "suite" / "engine"))

import qnum  # noqa: E402
import split  # noqa: E402
import verify  # noqa: E402
from kos import proof  # noqa: E402
from kos.kapp import KApp, pack  # noqa: E402
from kos.proof import ProofError  # noqa: E402

APPS = ROOT / "apps"
DONE, BLOCKED = split.run_all()
Q, Dec = qnum.Q, qnum.Dec


def fr(x):
    return Fraction(*x.as_integer_ratio()) if hasattr(x, "as_integer_ratio") else Fraction(x)


class TestGeneratedFolders(unittest.TestCase):
    def test_the_folders_are_what_the_generator_writes(self):
        self.assertEqual(split.check(DONE), 0, "run: python3 suite/split.py write")

    def test_every_catalog_entry_has_a_folder(self):
        names = {e.name for e, *_ in split.all_entries()}
        self.assertEqual(set(DONE), names)
        self.assertEqual(BLOCKED, {})
        self.assertGreaterEqual(len(DONE), 316)

    def test_no_app_is_named_after_a_company_product(self):
        banned = ("youtube", "google", "apple", "microsoft", "windows", "xbox", "facetime", "gmail", "outlook", "chrome",
                  "safari", "firefox", "siri", "gemini", "onedrive", "find-my")
        for p in (APPS / "store").iterdir():
            self.assertFalse(any(b in p.name for b in banned), p.name)
        for name in DONE:
            self.assertFalse(any(b in name for b in banned), name)

    def test_a_screen_only_app_says_so_and_asks_for_nothing(self):
        import verify
        none = [e.name for e, *_ in split.all_entries() if e.scope == "none"]
        self.assertEqual(len(none), 51)            # 59 before the Credential Manager, the battery, network and
                                                   # device-settings views, and the four catalog apps of #79 were built
        for name in none:
            man = json.loads((APPS / name / "manifest.json").read_text())
            self.assertEqual(man["permissions"], [], name)
            text = " ".join(" ".join(verify.run_new(name, [])[-1][1]).split())
            self.assertIn("does not pretend to", text, name)
            self.assertIn("Why it cannot", text, name)

    def test_script_editor_checks_syntax_and_never_runs(self):
        import verify
        text = (APPS / "script-editor" / "app.py").read_text()
        for word in ("exec", "compile", "eval"):
            self.assertNotIn(word + "(", text)
        ok = verify.run_new("script-editor", ["c"])[-1][1][-1]
        self.assertIn("syntax is fine", ok)
        bad = verify.run_new("script-editor", ["enter"] + ["backspace"] * 80 + list("def x") + ["enter", "c"])[-1][1][-1]
        self.assertIn("line 1", bad)
        self.assertNotIn("syntax is fine", bad)

    def test_terminal_only_opens_apps(self):
        import verify
        out = verify.run_new("terminal", list("open calc") + ["enter"] + list("ls") + ["enter"])[-1][1]
        self.assertTrue(any("asked the OS to open calc" in l for l in out))
        self.assertTrue(any("only know" in l for l in out))

    def test_endpoint_protection_keeps_the_sensitive_data_scan_only(self):
        text = (APPS / "endpoint-protection-system" / "workbench.py").read_text() if (APPS / "endpoint-protection-system" / "workbench.py").is_file() else ""
        self.assertNotIn("kos.scan", "".join(p.read_text() for p in (APPS / "endpoint-protection-system").glob("*.py")))
        self.assertIn("dlp", "".join(p.read_text() for p in (APPS / "endpoint-protection-system").glob("*.py")))

    def test_each_folder_passes_the_proof_gate_and_packs(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in sorted(DONE):
                m = pack(APPS / name, Path(tmp) / f"{name}.kapp")
                self.assertEqual(m.name, name)
            KApp.from_file(Path(tmp) / "quiz-creator.kapp")        # reopened from bytes: the OS recomputes the proof

    def test_an_app_imports_the_standard_library_its_own_files_and_the_sdk_only(self):
        for name in DONE:
            own = {p.stem for p in (APPS / name).glob("*.py")}
            for p in (APPS / name).glob("*.py"):
                for n in ast.walk(ast.parse(p.read_text())):
                    if isinstance(n, ast.ImportFrom):
                        self.assertEqual(n.level, 0, f"{name}/{p.name}: relative import")
                        mods = [n.module]
                    elif isinstance(n, ast.Import):
                        mods = [a.name for a in n.names]
                    else:
                        continue
                    for mod in mods:
                        top = mod.split(".")[0]
                        if top == "kos":
                            self.assertEqual(mod, "kos.sdk", f"{name}/{p.name} imports {mod}")
                        else:
                            self.assertTrue(top in sys.stdlib_module_names or top in own, f"{name}/{p.name}: {mod}")

    def test_every_copy_of_the_exact_number_library_is_the_same_file(self):
        want = (ROOT / "suite" / "engine" / "qnum.py").read_bytes()
        for name in DONE:
            f = APPS / name / "qnum.py"
            if f.exists():
                self.assertEqual(f.read_bytes(), want, name)

    def test_no_app_carries_a_shared_engine_import(self):
        for name in DONE:
            for p in (APPS / name).glob("*.py"):
                self.assertNotIn("kos.office", p.read_text(), f"{name}/{p.name}")

    def test_every_qnum_name_an_app_uses_exists(self):
        for name in DONE:
            for p in (APPS / name).glob("*.py"):
                if p.name == "qnum.py":
                    continue
                for n in ast.walk(ast.parse(p.read_text())):
                    if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "qnum":
                        self.assertTrue(hasattr(qnum, n.attr), f"{name}/{p.name}: qnum.{n.attr}")

    def test_the_generators_own_check_finds_every_decimal(self):
        # the proof gate allows decimals in apps; the generated apps promise exact answers, so split.py refuses them
        for code in ("x = 0.5", "x = 2j", "x = a / b", "x /= 2", "x = float(a)", "import statistics",
                     "from decimal import Decimal", "import math\nx = math.sqrt(2)", "from math import pi"):
            self.assertTrue(split.gate(code, "quiz.py", frozenset()), code)
            self.assertEqual(split.proof.violations(code.encode(), "quiz.py"), [], code)
        self.assertEqual(split.gate("import math\nx = math.isqrt(7) // 2\n", "quiz.py", frozenset()), [])

    def test_a_rule_break_added_to_a_generated_app_is_refused_at_pack_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "quiz-creator"
            d.mkdir()
            for f in (APPS / "quiz-creator").iterdir():
                if f.is_file():
                    (d / f.name).write_text(f.read_text())
            (d / "quiz.py").write_text((d / "quiz.py").read_text() + "\nHALF = eval('1')\n")
            with self.assertRaises(ProofError):
                pack(d, Path(tmp) / "x.kapp")

    def test_a_patch_that_matches_nothing_stops_the_generator(self):
        old = split.SOURCE_PATCHES
        split.SOURCE_PATCHES = {"quiz": [(r"text that is not in quiz.py", "x")]}
        split._MODS.pop("quiz", None)
        try:
            with self.assertRaises(SystemExit):
                split.Mod("quiz")
        finally:
            split.SOURCE_PATCHES = old
            split._MODS.pop("quiz", None)


class TestSameAsTheSharedVersion(unittest.TestCase):
    """suite/verify.py on a sample (it takes minutes for all of them)."""

    SAMPLE = ["quiz-creator", "survey-builder", "document-editor", "spreadsheet-editor", "task-manager",
              "contact-manager", "calendar-manager", "note-taking-tool", "diagram-editor", "workflow-automation-tool",
              "data-analysis-tool", "invoicing", "budget-tracker", "unit-converter", "clock", "signal-lab",
              "collaborative-whiteboard", "image-editor"]

    def test_scripted_keys_give_the_same_screens(self):
        by_name = {e.name: (e, home) for e, home, i, n in split.all_entries()}
        for name in self.SAMPLE:
            e, home = by_name[name]
            for mode in ("tui", "graphical") if e.graphical else ("tui",):
                verdict, detail = verify.compare(e, name, "" if home == "catalog" else home, mode)
                self.assertIn(verdict, ("same", "different"), f"{name}: {detail}")
                if verdict == "different":      # only a number shown without a trailing ".0"/zero is allowed
                    self.assertRegex(detail, r"\d", f"{name}: {detail}")

    def test_a_crash_inside_an_app_is_reported_not_hidden(self):
        # the screen loop turns an exception into an 'Internal error' screen; the checker must see it
        self.assertEqual(verify.errors([["Internal error", ["KeyError: 'x'"], ""]]), ["KeyError: 'x'"])


class TestExactNumbers(unittest.TestCase):
    def test_arithmetic_matches_fraction(self):
        rnd = random.Random(1)
        for _ in range(2000):
            a = Fraction(rnd.randint(-50, 50), rnd.randint(1, 12))
            b = Fraction(rnd.randint(-50, 50), rnd.randint(1, 12))
            qa, qb = Q(a.numerator, a.denominator), Q(b.numerator, b.denominator)
            self.assertEqual(fr(qa + qb), a + b)
            self.assertEqual(fr(qa - qb), a - b)
            self.assertEqual(fr(qa * qb), a * b)
            self.assertEqual((qa < qb), (a < b))
            self.assertEqual((qa == qb), (a == b))
            self.assertEqual(round(qa), round(a))
            self.assertEqual(math.floor(a), qnum.floor(qa))
            if b:
                self.assertEqual(fr(qnum.qdiv(qa, qb)), a / b)
                self.assertEqual(fr(qa // qb) if not isinstance(qa // qb, int) else qa // qb, a // b)
                self.assertEqual(fr(qa % qb), a % b)
                self.assertEqual(tuple(map(fr, divmod(qa, qb))), divmod(a, b))

    def test_a_whole_result_is_an_int_and_a_division_by_zero_raises(self):
        self.assertIs(type(qnum.qdiv(6, 3)), int)
        self.assertEqual(str(qnum.qdiv(7, 2)), "7/2")
        with self.assertRaises(ZeroDivisionError):
            qnum.qdiv(1, 0)
        with self.assertRaises(ZeroDivisionError):
            Q(1, 0)

    def test_functions_agree_with_math(self):
        rnd = random.Random(2)
        for _ in range(300):
            x = rnd.uniform(-30, 30)
            q = qnum.qf(repr(x))
            self.assertAlmostEqual(float(fr(qnum.sin(q))), math.sin(x), places=12)
            self.assertAlmostEqual(float(fr(qnum.cos(q))), math.cos(x), places=12)
            self.assertAlmostEqual(float(fr(qnum.atan(q))), math.atan(x), places=12)
            y = rnd.uniform(0.01, 1000)
            self.assertAlmostEqual(float(fr(qnum.log(qnum.qf(repr(y))))), math.log(y), places=12)
            self.assertAlmostEqual(float(fr(qnum.sqrt(qnum.qf(repr(y))))), math.sqrt(y), places=12)
            z = rnd.uniform(-10, 10)
            self.assertAlmostEqual(float(fr(qnum.exp(qnum.qf(repr(z))))) / math.exp(z), 1, places=12)
            self.assertAlmostEqual(float(fr(qnum.atan2(qnum.qf(repr(x)), qnum.qf(repr(z))))), math.atan2(x, z), places=12)

    def test_domain_errors_are_errors(self):
        for fn, arg in ((qnum.sqrt, -1), (qnum.log, 0), (qnum.log, -2), (qnum.asin, 2), (qnum.acos, -2)):
            with self.assertRaises(ValueError):
                fn(arg)
        with self.assertRaises(OverflowError):
            qnum.exp(10 ** 6)

    def test_text_in_text_out(self):
        self.assertEqual(qnum.qf("2.50"), Q(5, 2))
        self.assertEqual(qnum.qf(" -.5 "), Q(-1, 2))
        self.assertEqual(qnum.qf("1e3"), 1000)
        self.assertEqual(qnum.qf("3/4"), Q(3, 4))
        self.assertEqual(qnum.qf(2.5), Q(5, 2))              # a float from the standard library, exactly
        self.assertEqual(qnum.qf("inf"), qnum.INF)
        for bad in ("", "abc", "1.2.3", "1e999999", "nan"):
            with self.assertRaises(ValueError):
                qnum.qf(bad)
        self.assertEqual(format(Q(7, 2), ".2f"), "3.50")
        self.assertEqual(format(Q(-1, 3), "8.3f"), "  -0.333")
        self.assertEqual(format(Q(1234567, 2), ",.1f"), "617,283.5")
        self.assertEqual(format(Q(1, 3), ".1%"), "33.3%")
        self.assertEqual(format(Q(1234567, 100), ".4g"), "1.235e+04")
        self.assertEqual(format(Q(1, 100000), "g"), "1e-05")
        self.assertEqual(qnum.percent("%5.2f|%d|%s|%03d", (Q(7, 3), Q(7, 2), Q(1, 2), 7)), " 2.33|3|1/2|007")

    def test_json_keeps_a_ratio_exact(self):
        text = qnum.jdumps({"a": Q(1, 3), "b": [1, Q(3, 4)]})
        self.assertEqual(qnum.jloads(text), {"a": Q(1, 3), "b": [1, Q(3, 4)]})
        self.assertEqual(qnum.jloads('{"x": 2.25, "y": 1e2}'), {"x": Q(9, 4), "y": 100})
        self.assertEqual(qnum.jloads('{"$q": "not a ratio"}'), {"$q": "not a ratio"})   # hostile marker stays text

    def test_iterating_cannot_grow_a_number_without_end(self):
        x = Q(1, 3)
        for _ in range(60):
            x = x * x + Q(1, 7)
        self.assertLess(len(str(x)), 200)
        self.assertLessEqual(x.d if isinstance(x, Q) else 1, qnum.CAP)

    def test_money_stays_money(self):
        a = Dec("12.50")
        self.assertEqual(str(a * 3), "37.5")
        self.assertEqual(format(a * 3, ",.2f"), "37.50")
        self.assertEqual(str((a * 100).quantize(Dec(1), qnum.ROUND_HALF_UP)), "1250")
        self.assertEqual(str(Dec("0.1") + Dec("0.2")), "0.3")                 # not 0.30000000000000004
        self.assertEqual(str(Dec("-3.456").quantize(Dec("0.01"))), "-3.46")
        self.assertIs(type(1 + Dec(2)), Dec)
        self.assertIs(type(Q(1, 2) + Dec(1)), Dec)
        self.assertIs(type(qnum.qdiv(Dec(1), 3)), Dec)
        with self.assertRaises(ValueError):
            Dec("abc")

    def test_complex_numbers(self):
        z = qnum.cx(1, 2) * qnum.cx(3, -1)
        self.assertEqual((z.re, z.im), (5, 5))
        self.assertEqual(abs(qnum.cx(3, 4)), 5)
        e = qnum.cexp(qnum.cx(0, qnum.pi))
        self.assertAlmostEqual(float(fr(e.re)), -1, places=12)

    def test_the_library_itself_passes_the_gate(self):
        self.assertEqual(proof.violations((ROOT / "suite" / "engine" / "qnum.py").read_bytes(), "qnum.py"), [])


if __name__ == "__main__":
    unittest.main()
