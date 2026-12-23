"""Code Translator (``apps/code-translator``): a program in one language, the same program in another.

The proof that a translation is right is that it does the same thing, so ``tests/translate_samples`` holds eight
programs and what each printed in its own language, and every translation is run and compared (Python always; Node,
Go, Java and C++ when they are installed). C# was run by hand while this was written and is only checked for being
complete here, because building one C# program takes longer than all the other tests together.

Then what must not happen: broken input never raises or hangs, and what has no translation is never dropped without a
word. The app itself runs through the real ``kos.sdk.App`` (every message goes through the OS's own validator), once in
a real sandboxed session, and through the real proof gate."""

import importlib.util
import json
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from kos import sdk  # noqa: E402
from kos.kapp import KApp, KAppError, pack  # noqa: E402
from kos.protocol import validate_app_message  # noqa: E402
from test_kos import DesktopSessionEnv, _keys  # noqa: E402

DIR = ROOT / "apps" / "code-translator"
SAMPLES = ROOT / "tests" / "translate_samples"


def load():
    """The app and its translator, loaded from its folder without leaving anything of it importable by other tests."""
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    sys.path.insert(0, str(DIR))
    try:
        spec = importlib.util.spec_from_file_location("code_translator_app", DIR / "app.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        import tr_main
        import tr_static  # noqa: F401  (tr_main brings it in when it is first needed)
        return mod, tr_main
    finally:
        sys.path.remove(str(DIR))
        sys.dont_write_bytecode = before


ui, tr = load()
LANGS = {"py": "python", "js": "javascript", "ts": "typescript", "java": "java", "cpp": "cpp", "cs": "csharp", "go": "go"}


def runner(lang):
    """How to run a program in a language here, or None: [(words of a command, ...)], in order, in its folder."""
    need = {"python": [sys.executable], "javascript": ["node"], "java": ["javac", "java"], "cpp": ["g++"], "go": ["go"]}
    if lang not in need or not all(shutil.which(w) for w in need[lang]):
        return None
    return {"python": [(sys.executable, "-I", "Main.py")], "javascript": [("node", "Main.js")],
            "java": [("javac", "Main.java"), ("java", "-cp", ".", "Main")],
            "cpp": [("g++", "-std=c++17", "-w", "-o", "main", "Main.cpp"), ("./main",)],
            "go": [("go", "run", "Main.go")]}[lang]


def run(text, lang):
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / ("Main." + tr.ENDINGS[lang])).write_text(text)
        out = ""
        for words in runner(lang):
            got = subprocess.run(words, cwd=d, capture_output=True, text=True, timeout=120)
            if got.returncode:
                return "FAILED " + " ".join(words) + "\n" + (got.stderr or got.stdout)[-1500:]
            out = got.stdout
        return out


def same(text, lang):
    """The differences the app tells people about: True/true, 3.0/3, quotes inside a printed list, and the order
    Go's and C++'s maps go through their keys."""
    text = re.sub(r"\b(True|False)\b", lambda m: m.group().lower(), text)
    text = re.sub(r"\b(\d+)\.0\b", r"\1", text).replace("'", "").replace("[ ", "[").replace(" ]", "]")
    lines = text.rstrip("\n").split("\n")
    return sorted(lines) if lang in ("go", "cpp") else lines


class TestSameProgram(unittest.TestCase):
    def test_every_sample_does_the_same_in_every_language_that_can_run_here(self):
        jobs = []
        for sample in sorted(p for p in SAMPLES.iterdir() if p.suffix != ".out"):
            source = LANGS[sample.suffix[1:]]
            want = Path(str(sample) + ".out").read_text()
            for target in tr.TITLES:
                if target != source:
                    jobs.append((sample.name, target, tr.translate(sample.read_text(), source, target), want))
        self.assertEqual(len(jobs), 8 * 6)
        for name, target, r, _want in jobs:
            with self.subTest(sample=name, target=target):
                self.assertEqual((r.error, r.kept), ("", 0))         # nothing left out, in all 48
        ready = [j for j in jobs if runner(j[1])]
        self.assertTrue(ready)                                       # Python at the least
        with ThreadPoolExecutor(4) as pool:
            got = list(pool.map(lambda j: run(j[2].text, j[1]), ready))
        for (name, target, _r, want), out in zip(ready, got):
            with self.subTest(sample=name, target=target):
                self.assertEqual(same(out, target), same(want, target))

    def test_there_and_back_again_still_does_the_same(self):
        text = (SAMPLES / "inventory.py").read_text()
        want = (SAMPLES / "inventory.py.out").read_text()
        for middle in ("javascript", "go"):
            there = tr.translate(text, "python", middle)
            back = tr.translate(there.text, middle, "python")
            if back.kept or back.error:
                continue                                             # it said so; that is the promise
            with self.subTest(middle=middle):
                self.assertEqual(same(run(back.text, "python"), "python"), same(want, "python"))


class TestMeaning(unittest.TestCase):
    """The places where the same spelling means something else in the other language."""

    def go(self, text, source, target):
        r = tr.translate(text, source, target)
        self.assertEqual((r.error, r.kept), ("", 0), r.text)
        return r.text

    def test_whole_number_division_rounds_the_way_the_first_language_did(self):
        self.assertIn("Math.floor(", self.go("def f(a, b):\n    return a // b\nprint(f(-7, 2))\n", "python", "javascript"))
        out = self.go("public class Main { static int f(int a, int b) { return a / b; }\n"
                      "public static void main(String[] x) { System.out.println(f(-7, 2)); } }", "java", "python")
        self.assertEqual(run(out, "python"), "-3\n")                  # Python's // would say -4

    def test_an_empty_list_counts_as_false_in_python_only(self):
        text = "xs = []\nif xs:\n    print('some')\nelse:\n    print('none')\n"
        for target in ("javascript", "java", "cpp", "go"):
            with self.subTest(target=target):
                out = self.go(text, "python", target)
                self.assertNotIn("if (xs)", out)
                if runner(target):
                    self.assertEqual(run(out, target), "none\n")

    def test_a_python_loop_variable_is_still_there_after_the_loop(self):
        text = "for i in range(3):\n    pass\nprint(i)\n"
        for target in ("javascript", "java", "cpp", "go"):
            if runner(target):
                with self.subTest(target=target):
                    self.assertEqual(run(self.go(text, "python", target), target), "2\n")

    def test_a_name_that_is_a_word_of_the_other_language_gets_a_new_one(self):
        out = self.go("new = 1\nswitch = new + 1\nprint(new, switch)\n", "python", "java")
        self.assertNotIn("int new ", out)
        self.assertNotIn("int switch ", out)

    def test_text_never_breaks_out_of_its_quotes(self):
        nasty = 'print("a\\"; System.exit(1); //\\n${x} {y} %d \\\\")\n'
        want = 'a"; System.exit(1); //\n${x} {y} %d \\\n'
        for target in ("javascript", "java", "cpp", "go"):
            if runner(target):
                with self.subTest(target=target):
                    self.assertEqual(run(self.go(nasty, "python", target), target), want)

    def test_a_number_above_two_billion_stays_whole(self):
        out = self.go("public class Main { public static void main(String[] a) { long b = 1L << 40; "
                      "System.out.println(b); } }", "java", "javascript")
        if runner("javascript"):
            self.assertEqual(run(out, "javascript"), "1099511627776\n")


class TestNotTranslated(unittest.TestCase):
    """What has no translation is marked and counted, never dropped and never guessed."""
    CASES = (("python", "import os\nprint(os.getcwd())\n", "os.getcwd()"),
             ("python", "with open('f') as f:\n    print(f.read())\n", "with open('f') as f:"),
             ("python", "t = (1, 2)\nprint(t)\n", "t = (1, 2)"),
             ("javascript", "const r = /a+/.test('aa');\nconsole.log(r);\n", "/a+/"),
             ("javascript", "fetch('x').then(r => console.log(r));\n", "fetch('x')"),
             ("java", "class A { void f() { Thread t = new Thread(); t.start(); } }", "new Thread()"),
             ("cpp", "int main() { int a = 1; int *p = &a; return 0; }", "int *p = &a;"),
             ("cpp", "void f(int &a) { a = 2; }\nint main() { int b = 1; f(b); return b; }", "void f(int &a)"),
             ("go", "package main\nfunc main() { c := make(chan int); go f(c) }", "make(chan int)"))

    def test_each_one_is_kept_as_a_comment_with_the_reason_and_counted(self):
        for source, text, piece in self.CASES:
            for target in tr.TITLES:
                if target == source:
                    continue
                with self.subTest(source=source, target=target, piece=piece):
                    r = tr.translate(text, source, target)
                    self.assertEqual(r.error, "")
                    self.assertGreaterEqual(r.kept, 1)
                    marked = [l for l in r.text.split("\n") if piece in l]
                    self.assertTrue(marked, r.text)
                    self.assertTrue(all(l.strip().startswith(("#", "//")) for l in marked), marked)
                    self.assertEqual(r.text.count("NOT TRANSLATED ("), r.kept)
                    self.assertGreaterEqual(len(r.notes), 1)

    def test_the_rest_of_the_program_is_still_translated(self):
        r = tr.translate("import os\nprint(1 + 1)\n", "python", "javascript")
        self.assertIn("console.log(1 + 1);", r.text)

    def test_a_comment_cannot_be_ended_by_what_it_holds(self):
        r = tr.translate("import os; x = '*/ alert(1) //'\n", "python", "javascript")
        for line in r.text.split("\n"):
            self.assertTrue(not line.strip() or line.strip().startswith(("//", "let", "const")), line)


class TestHostileInput(unittest.TestCase):
    def test_broken_programs_never_raise_or_hang(self):
        rnd = random.Random(7)
        samples = [(p.read_text(), LANGS[p.suffix[1:]]) for p in sorted(SAMPLES.iterdir()) if p.suffix != ".out"]
        end, tried, slowest = time.monotonic() + 8, 0, 0
        while time.monotonic() < end:
            text, source = rnd.choice(samples)
            words = re.findall(r"\s+|\w+|.", text)
            for _ in range(rnd.choice((1, 2, 5))):
                i = rnd.randrange(len(words))
                if rnd.random() < 0.5:
                    del words[i:i + rnd.choice((1, 3, 40))]
                else:
                    words.insert(i, rnd.choice(words + list("(){}[]\"'\\\n;")))
            began = time.monotonic()
            r = tr.translate("".join(words), rnd.choice((source, rnd.choice(tuple(tr.TITLES)))),
                             rnd.choice(tuple(tr.TITLES)))
            slowest = max(slowest, time.monotonic() - began)
            self.assertIsInstance(r, tr.Result)
            tried += 1
        self.assertGreater(tried, 50)
        self.assertLess(slowest, 5)

    def test_a_program_cut_off_anywhere_ends(self):
        """Each sample cut at every tenth place: a loop that waits for a } must not wait for ever."""
        for p in sorted(SAMPLES.iterdir()):
            if p.suffix == ".out":
                continue
            text, source = p.read_text(), LANGS[p.suffix[1:]]
            for i in range(0, len(text), max(10, len(text) // 40)):
                self.assertIsInstance(tr.translate(text[:i], source, "go" if source != "go" else "python"), tr.Result)
        for text in ("switch (a) { case 1: x();", "switch (a) { case 1:", "do {", "class A {", "for (;;) {", "if (a) {"):
            for source in ("javascript", "java", "cpp", "csharp", "go"):
                self.assertIsInstance(tr.translate(text, source, "python"), tr.Result)

    def test_too_deep_too_long_and_empty(self):
        self.assertIn("deep", tr.translate("x = " + "(" * 5000 + "1" + ")" * 5000, "python", "go").error)
        self.assertIn("too long", tr.translate("x" * (tr.MAX_SOURCE + 1), "python", "go").error)
        for source in tr.TITLES:
            for target in tr.TITLES:
                self.assertEqual(tr.translate("", source, target).error, "")
        with self.assertRaises(ValueError):
            tr.translate("x", "python", "cobol")

    def test_odd_characters(self):
        for text in ("\x00", "\ufeffx = 1", "x = 'é ☃ \U0001f600'\nprint(x)", "\\", "'", '"""', "/*", "`", "$", "#"):
            for source in tr.TITLES:
                self.assertIsInstance(tr.translate(text, source, "java" if source != "java" else "go"), tr.Result)


class TestGuess(unittest.TestCase):
    def test_every_sample_is_recognised(self):
        for p in SAMPLES.iterdir():
            if p.suffix != ".out":
                self.assertEqual(tr.guess(p.read_text()), LANGS[p.suffix[1:]], p.name)
        self.assertEqual(tr.guess("hello there"), "")


class OS(sdk.App):
    """The real SDK, with the socket swapped for: validate every message as the OS would, keep a vault, and answer
    services from a function."""

    def __init__(self, files=None, refuse=False, width=120, height=30):
        self.mode, self.width, self.height = "tui", width, height
        self.devices, self.address, self.extensions = set(), "", []
        self._queue, self._seq, self.ai_error, self.vault_error = deque(), 0, "", ""
        self.pages, self._drawn_pages, self._page_buttons, self._page_size = True, False, [], (80, 24)
        self.files, self.refuse, self.vault, self.sent, self.replies = files or {}, refuse, {}, [], deque()

    def send(self, obj):
        validate_app_message(json.loads(json.dumps(obj)), self.mode)
        self.sent.append(obj)
        if obj["cmd"] == "vault":
            self.replies.append(self.keep(obj))
        elif obj["cmd"] == "service":
            text = self.files.get(obj["args"]["path"])
            self.replies.append({"cmd": "service", "id": obj["id"], "ok": text is not None, "detail": "cancelled",
                                 "data": {} if text is None else {"size": len(text), "shown": min(len(text), 200_000),
                                                                  "binary": "\x00" in text, "text": text[:200_000]}})

    def keep(self, m):
        r, at = {"cmd": "vault", "id": m["id"], "ok": True, "detail": ""}, (m.get("space"), m.get("key"))
        if m["op"] == "put":
            if self.refuse:
                return dict(r, ok=False, detail="storage is full")
            self.vault[at] = m["value"]
        elif m["op"] == "get":
            return dict(r, value=self.vault[at]) if at in self.vault else dict(r, ok=False, detail="no such key")
        elif m["op"] == "list":
            r["keys"] = sorted(k for s, k in self.vault if s == m.get("space"))
        elif m["op"] == "delete":
            r["ok"] = self.vault.pop(at, None) is not None
        return r

    def _read_event(self):
        return self.replies.popleft() if self.replies else None

    def shown(self):
        last = [m for m in self.sent if m["cmd"] == "screen"][-1]
        return "\n".join(last["lines"] + [last["status"]])


class TestScreen(unittest.TestCase):
    def start(self, **kw):
        app, st = OS(**kw), ui.State()
        ui.handle(app, st, {"cmd": "hello"})
        ui.draw(app, st)
        return app, st

    def press(self, app, st, *keys):
        for k in keys:
            going = ui.handle(app, st, {"cmd": "key", "key": k})
            if not going:
                return False
            ui.draw(app, st)
        return True

    def paste(self, app, st, text):
        self.press(app, st, "e", *["enter" if c == "\n" else "tab" if c == "\t" else c for c in text], "escape")

    def test_type_a_program_and_read_the_translation(self):
        app, st = self.start()
        self.assertIn("Press e", app.shown())
        self.press(app, st, "t")
        self.paste(app, st, "def f(a):\n    return a * 2\n\nprint(f(4))")
        self.assertEqual(st.text(), "def f(a):\n    return a * 2\n\nprint(f(4))")        # nothing indented twice
        self.assertIn("function f(a) {", app.shown())
        self.assertIn("From Python (guessed)  to  JavaScript", app.shown())
        self.assertIn("all of it translated", app.shown())

    def test_t_goes_round_every_other_language_and_never_the_same_one(self):
        app, st = self.start()
        self.press(app, st, "t")
        self.paste(app, st, "print(1)\nx = None\nif x is None:\n    print(2)")
        seen = set()
        for _ in range(6):
            seen.add(st.target)
            self.assertIsNotNone(st.result)
            self.press(app, st, "t")
        self.assertEqual(seen, set(tr.TITLES) - {"python"})

    def test_what_is_missing_is_said_on_the_screen(self):
        app, st = self.start()
        self.press(app, st, "t")
        self.paste(app, st, "import os\nprint(os.getcwd())")
        self.assertIn("NOT translated, marked in the result", app.shown())
        self.assertIn("Check these:", app.shown())

    def test_open_a_file_asks_the_os_and_a_refusal_is_said(self):
        app, st = self.start(files={"/home/owner/a.py": "print('hi')\n"})
        self.press(app, st, "o", *"/home/owner/a.py", "enter")
        asked = [m for m in app.sent if m["cmd"] == "service"]
        self.assertEqual([(m["name"], m["args"]["path"]) for m in asked], [("files.read", "/home/owner/a.py")])
        self.assertIn('console.log("hi");', app.shown())
        self.press(app, st, "o", *"/etc/shadow", "enter")
        self.assertIn("Not opened: cancelled", app.shown())
        self.assertIn('console.log("hi");', app.shown())                 # what was there stays

    def test_a_binary_or_cut_off_file_is_not_translated(self):
        app, st = self.start(files={"/a.py": "a\x00b", "/b.py": "x = 1\n" * 50_000})
        self.press(app, st, "o", *"/a.py", "enter")
        self.assertIn("not text", app.shown())
        self.press(app, st, "o", *"/b.py", "enter")
        self.assertIn("too long", app.shown())
        self.assertIsNone(st.result)

    def test_save_goes_to_the_shared_folder_and_comes_back(self):
        app, st = self.start()
        self.press(app, st, "s")
        self.assertIn("no translation to save", app.shown())
        self.press(app, st, "t")
        self.paste(app, st, "print(1 + 2)")
        self.press(app, st, "f") if st.language() != "python" else None
        ui.run(st)
        self.press(app, st, "s", *["backspace"] * 7, *"../My Prog", "enter")
        self.assertEqual([k for k in app.vault if k[0] == "translated-code"], [("translated-code", "my-prog.js")])
        self.press(app, st, "n", "l")
        self.assertIn("> my-prog.js", app.shown())
        self.press(app, st, "enter")
        self.assertEqual(st.source, "javascript")
        self.assertIn("console.log(1 + 2);", st.text())
        self.press(app, st, "l", "d")
        self.assertNotIn(("translated-code", "my-prog.js"), app.vault)

    def test_a_save_the_os_refuses_is_said(self):
        app, st = self.start(refuse=True)
        self.press(app, st, "t")
        self.paste(app, st, "print(1)\nprint(2)")
        self.press(app, st, "s", "enter")
        self.assertIn("Not saved: storage is full", app.shown())

    def test_your_program_is_kept_between_visits_in_private_storage(self):
        app, st = self.start()
        self.paste(app, st, "print(1)")
        self.assertFalse(self.press(app, st, "escape"))
        self.assertEqual(app.vault[(None, "draft")], "print(1)")
        again = ui.State()
        ui.handle(app, again, {"cmd": "hello"})
        self.assertEqual(again.text(), "print(1)")

    def test_swap_makes_the_result_the_program(self):
        app, st = self.start()
        self.press(app, st, "t")
        self.paste(app, st, "print(1)\nprint(2)")
        self.press(app, st, "x")
        self.assertEqual((st.source, st.target), ("javascript", "python"))
        self.assertIn("print(2)", st.result.text)

    def test_every_size_of_screen_and_every_key_is_accepted_by_the_os(self):
        keys = ["up", "down", "left", "right", "home", "end", "pageup", "pagedown", "tab", "backspace", "delete", "enter",
                "f", "t", "o", "s", "l", "x", "n", "e", "z", "ctrl-x", "ctrl-h", "é"]
        for width, height in ((20, 6), (40, 10), (80, 24), (89, 21), (92, 24), (300, 100)):
            app, st = self.start(width=width, height=height)
            self.press(app, st, "t")
            self.paste(app, st, (SAMPLES / "counter.py").read_text()[:300] + "\nimport os")
            rnd = random.Random(width)
            for _ in range(250):
                k = rnd.choice(keys)
                if not self.press(app, st, k):
                    break
                last = [m for m in app.sent if m["cmd"] == "screen"][-1]
                self.assertTrue(all(len(l) <= max(24, width) for l in last["lines"]))


class TestAsAnApp(DesktopSessionEnv):
    def test_it_packs_through_the_proof_gate_and_a_division_would_stop_it(self):
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "a.kapp"
            self.assertEqual(pack(DIR, out).name, "code-translator")
            self.assertEqual(KApp.from_file(out).manifest.name, "code-translator")
            bad = Path(t) / "code-translator"
            shutil.copytree(DIR, bad, ignore=shutil.ignore_patterns("__pycache__"))
            (bad / "tr_main.py").write_text((DIR / "tr_main.py").read_text() + "\nHALF = 1 / 2\n")
            with self.assertRaises(KAppError):
                pack(bad, Path(t) / "b.kapp")

    def test_it_asks_for_nothing_but_storage_its_folder_and_files(self):
        asked = json.loads((DIR / "manifest.json").read_text())["permissions"]
        self.assertEqual(sorted(asked), ["owns:translated-code", "service:files", "storage"])

    def test_a_real_sandboxed_session_translates(self):
        s = self.start(DIR, "code-translator")
        self.boot_both()
        typed = [{"type": "key", "key": "enter" if c == "\n" else c} for c in "def f(a):\n    return a\nprint(f(3))"]
        esc = {"type": "key", "key": "escape"}
        threading.Timer(3, lambda: self.devices.push(*_keys("te"), *typed, esc)).start()
        threading.Timer(7, lambda: self.devices.push({"type": "interrupt"})).start()
        s.run(first_frame_timeout=2.0)
        self.assertIn("function f(a) {", self.output())


if __name__ == "__main__":
    unittest.main()
