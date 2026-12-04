"""A fraction or a decimal, whichever one is accurate."""

import json
import sys
import unittest
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import exact, rulecheck  # noqa: E402


class TestExact(unittest.TestCase):
    def test_fractions_in_and_out(self):
        self.assertEqual(exact.frac("3/4"), Fraction(3, 4))
        self.assertEqual(exact.frac(" -6 / 8 "), Fraction(-3, 4))
        self.assertEqual(exact.frac(5), Fraction(5))
        self.assertEqual(exact.show("6/8"), "3/4")
        self.assertEqual(exact.show(Fraction(10, 5)), "2")
        self.assertEqual(exact.show(-7 * Fraction(1, 2)), "-7/2")

    def test_exact_decimals_are_read_exactly(self):
        self.assertEqual(exact.frac("0.5"), Fraction(1, 2))
        self.assertEqual(exact.frac("-3.25"), Fraction(-13, 4))
        self.assertEqual(exact.frac(" 2.50 "), Fraction(5, 2))
        self.assertEqual(exact.frac("0.1"), Fraction(1, 10))   # not the nearest float
        self.assertNotEqual(exact.frac("0.1"), Fraction(0.1))
        self.assertEqual(exact.frac("-0.0"), 0)

    def test_what_is_not_accurate_is_refused_never_rounded(self):
        for bad in ("1e3", ".5", "5.", "1/0", "1/2/3", "", "nan", "1_0", "+1/2x", "١/٢",
                    "1.5/2", "1..5", "--1.5", "0.5.5", "1" + "0" * 5000 + ".5"):
            with self.assertRaises(exact.DecimalRefused, msg=bad[:20]):
                exact.frac(bad)
        for bad in (0.5, 1.0, True, None, [1]):    # a float object must say it came from outside
            with self.assertRaises(exact.DecimalRefused, msg=repr(bad)):
                exact.frac(bad)

    def test_terminates_is_true_only_when_an_exact_decimal_exists(self):
        for yes in ("1/2", "7/2", "1/8", "3/20", "-1/4", "5", "0"):
            self.assertTrue(exact.terminates(yes), yes)
        for no in ("1/3", "1/6", "2/7", "1/12", "-5/9"):
            self.assertFalse(exact.terminates(no), no)

    def test_decimal_text_is_exact_or_nothing(self):
        for text, want in (("7/2", "3.5"), ("1/8", "0.125"), ("-1/4", "-0.25"), ("3/20", "0.15"),
                           ("5", "5"), ("-5", "-5"), ("0", "0"), ("1/1000", "0.001"), ("-1/2", "-0.5")):
            self.assertEqual(exact.decimal_text(text), want, text)
        for text in ("1/3", "1/6", "-2/7", "1/12"):
            self.assertIsNone(exact.decimal_text(text), text)

    def test_decimal_text_round_trips_for_every_small_fraction(self):
        for n in range(-60, 61):
            for d in range(1, 41):
                f = Fraction(n, d)
                text = exact.decimal_text(f)
                if exact.terminates(f):
                    self.assertEqual(exact.frac(text), f, (n, d, text))
                else:
                    self.assertIsNone(text, (n, d))

    def test_show_best_uses_whichever_is_accurate(self):
        self.assertEqual(exact.show_best("7/2"), "3.5")
        self.assertEqual(exact.show_best("1/3"), "1/3")       # 0.333 would be wrong
        self.assertEqual(exact.show_best(Fraction(-2, 7)), "-2/7")
        self.assertEqual(exact.show_best(4), "4")
        for n in range(-30, 31):
            for d in range(1, 25):
                f = Fraction(n, d)
                self.assertEqual(exact.frac(exact.show_best(f)), f, (n, d))   # never loses accuracy

    def test_a_float_from_hardware_is_kept_exactly(self):
        x = 0.1
        self.assertEqual(exact.from_hardware(x), Fraction(x))
        self.assertEqual(float(exact.from_hardware(x)), x)
        for bad in (float("nan"), float("inf")):
            with self.assertRaises(exact.DecimalRefused):
                exact.from_hardware(bad)

    def test_exact_division(self):
        self.assertEqual(exact.div(1, 3) * 3, 1)         # a float would give 0.9999...
        with self.assertRaises(exact.DecimalRefused):
            exact.div(1, 0)

    def test_nothing_shown_has_a_decimal_point(self):
        for n in range(-20, 21):
            for d in range(1, 13):
                self.assertNotIn(".", exact.show(Fraction(n, d)))


class TestChecker(unittest.TestCase):
    def found(self, src):
        return [w for _, w in rulecheck.breaches(src)]

    def test_it_finds_each_kind(self):
        self.assertEqual(len(self.found("x = 0.1")), 1)       # the float is not 1/10
        self.assertEqual(len(self.found("x = 3.14")), 1)
        self.assertEqual(len(self.found("x = -0.7")), 1)
        self.assertEqual(len(self.found("x = 1e-3")), 1)
        self.assertEqual(len(self.found("x = 1e999")), 1)     # becomes inf: not accurate
        self.assertEqual(len(self.found("x = float(a)")), 1)
        self.assertEqual(len(self.found("x = a / 2")), 1)
        self.assertEqual(len(self.found("x = len(a) / len(b)")), 1)
        self.assertEqual(len(self.found("x /= y")), 1)

    def test_an_exact_decimal_is_accurate_so_it_passes(self):
        for ok in ("x = 0.5", "x = -1.5", "x = 0.125", "x = 1.0", "x = 0.0", "x = 1e3",
                   "x = 2.25", "x = 1_000.5"):
            self.assertEqual(self.found(ok), [], ok)

    def test_it_leaves_fractions_and_paths_alone(self):
        for ok in ("x = Fraction(1, 2)", "x = a // 2", 'p = base / "dir"', "p = paths.apps / name",
                   "x = frac('3/4')", "x = int(a) // 3", "x = frac('0.1')"):
            self.assertEqual(self.found(ok), [], ok)

    def test_new_code_has_no_decimals_and_old_code_cannot_grow(self):
        baseline = json.loads((ROOT / "tests" / "fractions_baseline.json").read_text())
        now = rulecheck.scan_tree(ROOT)
        grew = {f: (baseline.get(f, 0), n) for f, n in now.items() if n > baseline.get(f, 0)}
        self.assertEqual(grew, {}, "inexact decimals added (file: was, now) - use Fraction or frac(), see kos/exact.py")

    def test_the_new_security_code_is_clean(self):
        for f in ("kos/exact.py", "kos/crypt.py", "kos/proofs.py", "kos/rulecheck.py", "kos/cellread.py"):
            self.assertEqual(rulecheck.scan_file(ROOT / f), [], f)


if __name__ == "__main__":
    unittest.main()
