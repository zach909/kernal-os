"""Catalog apps moved out of kos/office into their own apps/NAME folder (suite/split.py).

Each folder must pack through the proof gate (whole numbers only), import nothing from the OS but kos.sdk,
match what the generator writes, and behave like the shared version it was copied from, except that a
decimal is shown as a fraction."""

import ast
import importlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "suite"))

import split  # noqa: E402
from kos.kapp import KApp, pack  # noqa: E402
from kos.office.ui import FakeHost  # noqa: E402  (the test host; the apps' own copy leaves it out)
from kos.proof import ProofError  # noqa: E402

APPS = ROOT / "apps"
MODS = ("ui", "quiz")


def load(app):
    """The app folder's own ui and quiz, imported alone so two apps' copies never mix."""
    for m in MODS:
        sys.modules.pop(m, None)
    sys.path.insert(0, str(APPS / app))
    try:
        return {m: importlib.import_module(m) for m in MODS}
    finally:
        sys.path.remove(str(APPS / app))
        for m in MODS:
            sys.modules.pop(m, None)


def drive(app, keys, mode):
    mods = load(app)
    h = FakeHost(keys, data={})
    mods["ui"].run(h, mods["quiz"].QuizApp(h, "T", mode))
    return h


class TestSplitApps(unittest.TestCase):
    def test_each_folder_packs_through_the_proof_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            for app in split.PLAN:
                m = pack(APPS / app, Path(tmp) / f"{app}.kapp")
                self.assertEqual(m.name, app)
                KApp.from_file(Path(tmp) / f"{app}.kapp")

    def test_the_folders_are_what_the_generator_writes(self):
        self.assertEqual(split.check(), 0, "run: python3 suite/split.py write")

    def test_an_app_imports_the_sdk_and_its_own_files_only(self):
        for app in split.PLAN:
            own = {p.stem for p in (APPS / app).glob("*.py")}
            for p in (APPS / app).glob("*.py"):
                for n in ast.walk(ast.parse(p.read_text())):
                    mods = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module] if isinstance(n, ast.ImportFrom) else []
                    for mod in mods:
                        top = (mod or "").split(".")[0]
                        if top == "kos":
                            self.assertEqual(mod, "kos.sdk", f"{app}/{p.name} imports {mod}")
                        self.assertFalse(isinstance(n, ast.ImportFrom) and n.level, f"{app}/{p.name}: relative import")
                        self.assertNotEqual(top, "FakeHost")
            self.assertTrue({"app", "ui", "quiz"} <= own)

    def test_the_old_shared_engine_is_a_decimal_the_copy_is_not(self):
        # the gate is what makes the copy different: the same text through it is refused
        from kos import proof
        shared = (ROOT / "kos" / "office" / "quiz.py").read_bytes()
        self.assertTrue(proof.violations(shared, "quiz.py"))
        for app in split.PLAN:
            for f in (APPS / app).glob("*.py"):
                self.assertEqual(proof.violations(f.read_bytes(), f.name, frozenset({"ui", "quiz", "app"})), [], f"{app}/{f.name}")

    def test_a_patch_that_no_longer_applies_stops_the_generator(self):
        old = split.PATCHES["ui.py"]
        split.PATCHES["ui.py"] = [("text that is not in ui.py", "x")]
        try:
            with self.assertRaises(SystemExit):
                split.vendored("ui.py")
        finally:
            split.PATCHES["ui.py"] = old

    def test_a_decimal_in_a_copy_is_refused_at_pack_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "quiz-creator"
            d.mkdir()
            for f in (APPS / "quiz-creator").iterdir():
                (d / f.name).write_text(f.read_text())
            (d / "quiz.py").write_text((d / "quiz.py").read_text() + "\nHALF = 0.5\n")
            with self.assertRaises(ProofError):
                pack(d, Path(tmp) / "x.kapp")

    def test_quiz_scores_like_the_shared_version(self):
        for app in ("quiz-creator", "educational-assessment-tool"):
            h = drive(app, ["t", "down", "enter", "down", "enter", *"blue", "enter"], "quiz")
            self.assertIn("Score: 2/2", h.text)

    def test_survey_average_is_a_whole_number_or_a_fraction(self):
        h = drive("survey-builder", ["t", "right", "right", "enter", "enter", "nice", "enter", "escape", "r"], "survey")
        self.assertIn("average 3 of", h.text)
        self.assertNotIn("3.00", h.text)

    def test_ratio_is_lowest_terms_never_a_decimal(self):
        q = load("quiz-creator")["quiz"]
        self.assertEqual(q.ratio(7, 2), "7/2")
        self.assertEqual(q.ratio(6, 4), "3/2")
        self.assertEqual(q.ratio(4, 2), "2")
        self.assertEqual(q.ratio(0, 3), "0")
        self.assertEqual(q.ratio(-7, 2), "-7/2")

    def test_bar_rounds_with_whole_numbers(self):
        u = load("quiz-creator")["ui"]
        self.assertEqual(u.bar(1, 2, 10), "█" * 5)
        self.assertEqual(u.bar(1, 3, 10), "█" * 3)
        self.assertEqual(u.bar(0, 5, 10), "")
        self.assertEqual(u.bar(3, 0, 10), "")
        self.assertEqual(u.bar(1, 1000, 10), "█")     # a nonzero count always shows


if __name__ == "__main__":
    unittest.main()
