"""The seven translator apps (``apps/python-translator`` ... ``apps/go-translator``): a program in one language, the same
program in x86-64 assembly or in another language.

The proof that a translation is right is that it does the same thing. ``tests/translate_samples`` holds eight programs
and what each printed in its own language; every translation of them is run and compared (assembly when ``as`` and
``ld`` are there, Python always; Node, Go, Java and C++ when they are installed). C# was run by hand while this was
written and is only checked for being complete here, because building one C# program takes longer than all the other
tests together. ``tests/translate_asm`` holds eight more, for assembly only, where every character has to be the same.

Then what must not happen: broken input never raises or hangs, a program made from it never crashes the machine's way
(it stops with a message instead), and what has no translation is never dropped without a word. The apps are copies of
one source (``suite/translators``) and must be current. An app itself runs through the real ``kos.sdk.App`` (every
message goes through the OS's own validator), once in a real sandboxed session, and through the real proof gate."""

import hashlib
import importlib.util
import json
import platform
import random
import re
import resource
import shutil
import signal
import struct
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

DIR = ROOT / "apps" / "python-translator"
SUITE = ROOT / "suite" / "translators"
SOURCE = SUITE / "source"
SAMPLES = ROOT / "tests" / "translate_samples"
EXACT = ROOT / "tests" / "translate_asm"


def load():
    """The app and its translator, loaded from their source without leaving anything of it importable by other tests."""
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    sys.path.insert(0, str(SOURCE))
    try:
        spec = importlib.util.spec_from_file_location("translator_app", SOURCE / "app.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        import tr_main
        import tr_asm
        import tr_static  # noqa: F401  (tr_main brings them in when they are first needed)
        spec = importlib.util.spec_from_file_location("translators_write", SUITE / "write.py")
        write = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(write)
        return mod, tr_main, tr_asm, write
    finally:
        sys.path.remove(str(SOURCE))
        sys.dont_write_bytecode = before


ui, tr, asm, write = load()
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
            for target in tr.READERS:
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
            r = tr.translate("".join(words), rnd.choice((source, rnd.choice(tuple(tr.READERS)))),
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
        for source in tr.READERS:
            for target in tr.TITLES:
                self.assertEqual(tr.translate("", source, target).error, "")
        with self.assertRaises(ValueError):
            tr.translate("x", "python", "cobol")

    def test_odd_characters(self):
        for text in ("\x00", "\ufeffx = 1", "x = 'é ☃ \U0001f600'\nprint(x)", "\\", "'", '"""', "/*", "`", "$", "#"):
            for source in tr.READERS:
                self.assertIsInstance(tr.translate(text, source, "java" if source != "java" else "go"), tr.Result)


BUILD = ("as --64 --fatal-warnings p.s -o p.o && ld -m elf_x86_64 -pie --no-dynamic-linker -z noexecstack "
         "-z separate-code -z relro -z now --build-id=none -o p p.o")            # as store/core/native is built
CAN_BUILD = shutil.which("as") and shutil.which("ld") and platform.machine() == "x86_64"


def limits():
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 22, 1 << 22))


def assembled(text, given=b"", timeout=20):
    """Build an assembly program and run it. -> (exit code or "slow", what it printed, what it said went wrong)"""
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "p.s").write_text(text)
        built = subprocess.run(BUILD, shell=True, cwd=d, capture_output=True, text=True)
        if built.returncode:
            return "not built", "", built.stderr[:2000]
        try:
            got = subprocess.run(["./p"], cwd=d, input=given, capture_output=True, timeout=timeout, env={}, preexec_fn=limits)
        except subprocess.TimeoutExpired:
            return "slow", "", ""
        return got.returncode, got.stdout.decode("utf-8", "replace"), got.stderr.decode("utf-8", "replace")


@unittest.skipUnless(CAN_BUILD, "needs as and ld on x86-64")
class TestAssembly(unittest.TestCase):
    def done(self, text, source="python", given=b""):
        r = tr.translate(text, source, "asm")
        self.assertEqual((r.error, r.kept), ("", 0), r.notes)
        return assembled(r.text, given)

    def test_every_sample_prints_exactly_what_the_original_did(self):
        paths = [p for d in (SAMPLES, EXACT) for p in sorted(d.iterdir()) if p.suffix != ".out"]
        self.assertEqual(len(paths), 16)
        with ThreadPoolExecutor(3) as pool:
            got = list(pool.map(lambda p: self.done(p.read_text(), LANGS[p.suffix[1:]]), paths))
        for p, (code, out, err) in zip(paths, got):
            with self.subTest(program=p.name):
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(out, Path(str(p) + ".out").read_text())

    def test_it_needs_nothing_but_the_kernel_and_can_be_loaded_anywhere(self):
        r = tr.translate((SAMPLES / "inventory.py").read_text(), "python", "asm")
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "p.s").write_text(r.text)
            subprocess.run(BUILD, shell=True, cwd=d, check=True)
            data = (Path(d) / "p").read_bytes()
        self.assertEqual(data[16:18], b"\x03\x00")                      # ET_DYN: position independent
        kinds = [int.from_bytes(data[64 + 56 * i:68 + 56 * i], "little") for i in range(data[56])]
        self.assertNotIn(3, kinds)                                       # no PT_INTERP: no loader, so no library

    def test_decimal_numbers_print_as_python_prints_them(self):
        rnd = random.Random(3)
        xs = [struct.unpack("d", struct.pack("Q", rnd.getrandbits(63)))[0] for _ in range(300)]
        xs = [x for x in xs if x == x and x < 1e308] + [round(rnd.uniform(0, 10 ** rnd.randint(-6, 17)), 4) for _ in range(300)]
        xs += [0.0, 5e-324, 1.7976931348623157e308, 2.2250738585072014e-308, 1e16, 1e15, 1e22, 1e23, 0.1, 9007199254740993.0]
        text = "\n".join("print(" + repr(x) + ")" for x in xs)
        self.assertEqual(self.done(text)[1].split("\n")[:-1], [repr(x) for x in xs])
        few = [x for x in xs if x < 1e14][:150]
        text = "for x in " + repr(few) + ":\n    print(f'{x:.2f} {x:.0f}', x * 1.1, x / 3, int(x), round(x), x % 7.3, x // 0.7)\n"
        want = "".join(f"{x:.2f} {x:.0f} {x * 1.1} {x / 3} {int(x)} {round(x)} {x % 7.3} {x // 0.7}\n" for x in few)
        self.assertEqual(self.done(text)[1], want)

    def test_a_decimal_number_in_the_program_becomes_the_right_64_bits(self):
        rnd = random.Random(4)
        cases = ["0", "0.0", "1.7976931348623158e308", "1.7976931348623159e308", "2.4703282292062327e-324",
                 "2.4703282292062328e-324", "9007199254740993", "1e400", "1e-400"]
        cases += [str(rnd.getrandbits(rnd.randint(1, 80))) + "e" + str(rnd.randint(-330, 320)) for _ in range(3000)]
        for text in cases:
            self.assertEqual(asm.double(text), struct.unpack("Q", struct.pack("d", float(text)))[0], text)

    def test_what_goes_wrong_stops_the_program_with_a_message_and_never_reads_other_memory(self):
        java = "public class Main { static int f(int n) { return f(n + 1) + 1; } public static void main(String[] a) { %s } }"
        for source, text, said in (
                ("python", "xs = [1]\nprint(xs[0])\nprint(xs[1])", "list index out of range"),
                ("python", "xs = [1]\nprint(xs[0])\nxs[-2] = 5", "list index out of range"),
                ("python", "print(1)\nd = {'a': 1}\nprint(d['b'])", "'b'"),
                ("python", "print(1)\nx = 0\nprint(5 // x)", "division by zero"),
                ("python", "print(1)\nx = 0\nprint(5 / x)", "division by zero"),
                ("python", "print(1)\nx = 3 ** 30\nprint(x * x * x)", "64 bits"),
                ("python", "print(1)\nprint(int('4x'))", "invalid literal for int() with base 10: '4x'"),
                ("python", "print(1)\nxs = []\nxs.append(2)\nxs.pop()\nxs.pop()", "pop from empty list"),
                ("python", "def f(n):\n    return f(n + 1) + 1\nprint(1)\nprint(f(0))", "too many calls"),
                ("python", "class A:\n    def __init__(self):\n        self.next = None\n        self.n = 1\na = A()\nb = A()\n"
                 "a.next = b\nprint(b.n)\nprint(a.next.next.n)", "empty (None or null)"),
                ("java", java % "System.out.println(1); f(0);", "too many calls"),
                ("java", java % "int[] x = new int[2]; System.out.println(1); x[2] = 1;", "Index 2 out of bounds for length 2"),
                ("java", java % "String s = null; System.out.println(1); System.out.println(s.length());", "empty")):
            with self.subTest(text=text):
                code, out, err = self.done(text, source)
                self.assertEqual((code, out), (1, "1\n"))              # what was printed before it is not lost
                self.assertIn(said, err)

    def test_whole_numbers_wrap_where_the_language_does(self):
        text = ("public class Main { public static void main(String[] a) { int x = 2147483647; x += 1; long y = 3000000000L; "
                "System.out.println(x + \" \" + (int) y + \" \" + y * 2 + \" \" + (1 << 33) + \" \" + (x - 1)); } }")
        self.assertEqual(self.done(text, "java")[1], "-2147483648 -1294967296 6000000000 2 2147483647\n")

    def test_it_reads_what_is_typed(self):
        text = "name = input('Name? ')\nn = int(input())\nprint('hi ' + name, n * 2)"
        self.assertEqual(self.done(text, given="Zoé\r\n21".encode())[1], "Name? hi Zoé 42\n")

    def test_a_growing_text_and_a_large_list_are_not_slow(self):
        text = ("s = ''\nfor i in range(200000):\n    s += str(i % 10)\nxs = [(i * 7919) % 100003 for i in range(200000)]\nxs.sort()\n"
                "d = {}\nfor x in xs:\n    d[x] = d.get(x, 0) + 1\nprint(len(s), xs[0], xs[-1], len(d))")
        r = tr.translate(text, "python", "asm")
        self.assertEqual(assembled(r.text, timeout=5)[:2], (0, "200000 0 100002 100003\n"))

    def test_text_in_the_program_cannot_become_assembly(self):
        nasty = 'print("a\\"\\n.globl x\\nsyscall # \\\\ \\0", 1)  # c\n# 12 "evil" 3\n'
        code, out, _err = self.done(nasty)
        self.assertEqual((code, out), (0, 'a"\n.globl x\nsyscall # \\ \x00 1\n'))
        r = tr.translate("rax = 1\nmov = 2\nprint(rax + mov)\ndef ret(offset):\n    return offset\nprint(ret(4))", "python", "asm")
        self.assertEqual(assembled(r.text)[1], "3\n4\n")               # names that are words of the assembler

    def test_a_function_that_was_not_translated_says_so_when_it_is_called(self):
        r = tr.translate("def f(*a):\n    return 1\nprint(1)\ndef g(a, b):\n    return a\nprint(2)", "python", "asm")
        self.assertGreater(r.kept, 0)
        code, out, err = assembled(r.text)
        self.assertEqual((code, out), (0, "1\n2\n"), err)

    def test_a_damaged_program_never_crashes(self):
        """Broken pieces are left out as comments; what is left must build, and run or stop with a message."""
        rnd = random.Random(5)
        samples = [(p.read_text(), LANGS[p.suffix[1:]]) for d in (SAMPLES, EXACT) for p in sorted(d.iterdir())
                   if p.suffix != ".out"]
        jobs = []
        for _ in range(240):
            text, source = rnd.choice(samples)
            words = re.findall(r"\s+|\w+|.", text)
            for _ in range(rnd.choice((1, 1, 2, 3))):
                i, how = rnd.randrange(len(words)), rnd.random()
                if how < 0.35:
                    del words[i:i + rnd.choice((1, 2, 3, 8))]
                elif how < 0.7:
                    words[i] = rnd.choice(words)
                else:
                    words.insert(i, rnd.choice(words + list("(){}[];+-*/<>") + ["None", "null", "0", "-1", "1.5"]))
            jobs.append(("".join(words), source))

        def one(job):
            r = tr.translate(job[0], job[1], "asm")
            return 0 if r.error else assembled(r.text, timeout=2)[0]
        with ThreadPoolExecutor(3) as pool:
            for job, code in zip(jobs, pool.map(one, jobs)):
                self.assertIn(code, (0, 1, "slow", -signal.SIGXFSZ), job[0])
        self.assertGreater(len(jobs), 200)


class TestCopies(unittest.TestCase):
    def test_every_app_is_what_the_source_makes(self):
        self.assertEqual({code: write.differs(code) for code in write.LANGUAGES}, {code: [] for code in tr.READERS})

    def test_the_helper_routines_were_made_from_the_c_file_beside_them(self):
        from_ = hashlib.sha256((SUITE / "runtime.c").read_bytes()).hexdigest()
        self.assertIn("MADE_FROM = " + repr(from_), (SOURCE / "tr_runtime.py").read_text())
        self.assertEqual(asm.missing(), [])

    def test_each_app_reads_its_own_language_and_no_other(self):
        for sample in ("counter.py", "bank.js", "cart.ts", "Zoo.java", "shapes.cpp", "library.cs", "stack.go"):
            code = LANGS[sample.split(".")[1]]
            folder = ROOT / "apps" / (code + "-translator")
            script = ("import sys; sys.path.insert(0, sys.argv[1]); import tr_main as t\n"
                      "print(sorted(t.READERS)); sys.stdout.write(t.translate(open(sys.argv[2]).read(), sys.argv[3], 'asm').text)")
            got = subprocess.run([sys.executable, "-B", "-I", "-c", script, str(folder), str(SAMPLES / sample), code],
                                 capture_output=True, text=True)
            with self.subTest(app=folder.name):
                self.assertEqual(got.stdout, repr([code]) + "\n" + tr.translate((SAMPLES / sample).read_text(), code, "asm").text,
                                 got.stderr)
                self.assertIn('SOURCE = "' + code + '"', (folder / "app.py").read_text())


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
        self.assertIn("From Python  to  JavaScript", app.shown())
        self.assertIn("all of it translated", app.shown())

    def test_t_goes_round_every_other_language_and_never_the_same_one(self):
        app, st = self.start()
        self.assertEqual(st.target, "asm")
        self.paste(app, st, "print(1)\nx = None\nif x is None:\n    print(2)")
        seen = set()
        for _ in range(7):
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
        self.assertIn("From Python  to  x86-64 assembly", app.shown())
        self.assertIn("_start:", app.shown())
        self.press(app, st, "o", *"/etc/shadow", "enter")
        self.assertIn("Not opened: cancelled", app.shown())
        self.assertIn("_start:", app.shown())                 # what was there stays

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
        self.press(app, st, "s", *["backspace"] * 7, *"../My Prog", "enter")
        self.assertEqual([k for k in app.vault if k[0] == "python-translations"], [("python-translations", "my-prog.js")])
        self.press(app, st, "n", "l")
        self.assertIn("> my-prog.js", app.shown())
        self.press(app, st, "enter")
        self.assertIn("console.log(1 + 2);", app.shown())
        self.assertIn("my-prog.js, as you saved it", app.shown())
        self.press(app, st, "l", "d")
        self.assertNotIn(("python-translations", "my-prog.js"), app.vault)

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

    def test_a_program_in_another_language_is_sent_to_its_own_app(self):
        app, st = self.start()
        self.paste(app, st, "package main\nimport \"fmt\"\nfunc main() {\n\tx := 1\n\tfmt.Println(x)\n}")
        self.assertIn("This looks like Go: the Go Translator reads that.", app.shown())

    def test_every_size_of_screen_and_every_key_is_accepted_by_the_os(self):
        keys = ["up", "down", "left", "right", "home", "end", "pageup", "pagedown", "tab", "backspace", "delete", "enter",
                "t", "o", "s", "l", "n", "e", "z", "ctrl-x", "ctrl-h", "é"]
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
    def test_each_packs_through_the_proof_gate_and_a_division_would_stop_it(self):
        with tempfile.TemporaryDirectory() as t:
            for code in write.LANGUAGES:
                name, out = code + "-translator", Path(t) / (code + ".kapp")
                self.assertEqual(pack(ROOT / "apps" / name, out).name, name)
                self.assertEqual(KApp.from_file(out).manifest.name, name)
            bad = Path(t) / "python-translator"
            shutil.copytree(DIR, bad, ignore=shutil.ignore_patterns("__pycache__"))
            (bad / "tr_main.py").write_text((DIR / "tr_main.py").read_text() + "\nHALF = 1 / 2\n")
            with self.assertRaises(KAppError):
                pack(bad, Path(t) / "b.kapp")

    def test_each_asks_for_nothing_but_storage_its_folder_and_files(self):
        for code in write.LANGUAGES:
            asked = json.loads((ROOT / "apps" / (code + "-translator") / "manifest.json").read_text())["permissions"]
            self.assertEqual(sorted(asked), ["owns:" + code + "-translations", "service:files", "storage"])

    def test_a_real_sandboxed_session_translates(self):
        s = self.start(DIR, "python-translator")
        self.boot_both()
        typed = [{"type": "key", "key": "enter" if c == "\n" else c} for c in "def f(a):\n    return a\nprint(f(3))"]
        esc = {"type": "key", "key": "escape"}
        threading.Timer(3, lambda: self.devices.push(*_keys("te"), *typed, esc)).start()
        threading.Timer(7, lambda: self.devices.push({"type": "interrupt"})).start()
        s.run(first_frame_timeout=2.0)
        self.assertIn("function f(a) {", self.output())


if __name__ == "__main__":
    unittest.main()
