"""The runtime guard every Python app process starts with (kos/loader.py _BOOTSTRAP).

It stands behind the proof gate: these apps are written to slip past a static check (or are run
here with no proof check at all) and the guard must refuse each one as it happens. Each attack
runs in a real isolated interpreter started the way the loader starts apps; exit 3 means the
guard refused, exit 0 means the attack worked (a failure)."""

import io
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos.loader import _BOOTSTRAP  # noqa: E402

TEMPLATE = """import sys, os
def main():
    try:
%s
    except PermissionError as e:
        if str(e).startswith("kos: refused"):
            return 3
        raise
    return 0
"""

HELPER = "def two():\n    return 2\n"

ATTACKS = {
    "eval": "eval('1 + 1')",
    "exec": "exec('x = 1')",
    "compile": "compile('1', 'a.py', 'eval')",
    "os_system": "os.system('true')",
    "os_exec": "os.execv('/bin/true', ['true'])",
    "fork": "os.fork()",
    "posix_spawn": "os.posix_spawn('/bin/true', ['true'], {})",
    "subprocess": "import subprocess\n        subprocess.run(['true'])",
    "ctypes": "import ctypes",
    "pickle": "import pickle",
    "globals_to_eval": "f = lambda: 0\n        getattr(f, '__glo' + 'bals__')['__builtins__']['eval']('1')",
    "code_object": "f = lambda: 0\n        getattr(f, '__co' + 'de__')",
    "frame": "getattr(sys, '_get' + 'frame')()",
    "settrace": "getattr(sys, 'set' + 'trace')(None)",
    # Python swallows a refused addaudithook; what counts is that the new hook never runs.
    "new_hook": ("seen = []\n        getattr(sys, 'add' + 'audithook')(lambda e, a: seen.append(e))\n"
                 "        import colorsys\n        if not seen:\n"
                 "            raise PermissionError('kos: refused (the new hook was never added)')"),
    "unproven_file": ("import tempfile\n        d = tempfile.mkdtemp()\n"
                      "        open(os.path.join(d, 'evil_mod.py'), 'w').write('X = 1\\n')\n"
                      "        sys.path.insert(0, d)\n        import evil_mod"),
    "importlib_via_modules": "getattr(sys, 'mod' + 'ules')['builtins'].exec('x = 1')",
}

ALLOWED = ("import json, dataclasses, collections, helper\n"
           "        @dataclasses.dataclass\n        class P:\n            x: int = 1\n"
           "        T = collections.namedtuple('T', 'a b')\n"
           "        assert helper.two() == 2 and P().x == 1 and T(1, 2).b == 2\n"
           "        assert json.loads('[1]') == [1]\n"
           "        import kos.exact")


def kapp(body: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("manifest.json", '{"name": "g", "version": "1", "runtime": "python", "entry": "app"}')
        z.writestr("app.py", TEMPLATE % ("        " + body))
        z.writestr("helper.py", HELPER)
    return buf.getvalue()


def run(body: str) -> tuple:
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "a.kapp"
        path.write_bytes(kapp(body))
        p = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", _BOOTSTRAP, str(path), "app:main", str(ROOT)],
                           env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=60, cwd="/")
        return p.returncode, p.stderr.decode(errors="replace")


class TestRuntimeGuard(unittest.TestCase):
    def test_ordinary_app_code_still_runs(self):
        code, err = run(ALLOWED)
        self.assertEqual(code, 0, err)

    def test_the_number_modules_work_under_the_guard(self):
        code, err = run("import cmath, decimal, fractions, math, random, statistics, time\n"
                        "        assert abs(math.sqrt(2) ** 2 - 2) < 1e-9 and 7 / 2 == 3.5\n"
                        "        assert decimal.Decimal('0.1') * 3 == decimal.Decimal('0.3')\n"
                        "        assert fractions.Fraction(1, 3) * 3 == 1 and cmath.sqrt(-1) == 1j\n"
                        "        assert statistics.mean([1, 2]) == 1.5 and 0 <= random.random() < 1\n"
                        "        assert statistics.stdev([1.0, 2.0, 4.0]) > 1.5 and time.time() > 0")
        self.assertEqual(code, 0, err)

    def test_each_attack_is_refused_as_it_happens(self):
        for name, body in ATTACKS.items():
            with self.subTest(name):
                code, err = run(body)
                self.assertEqual(code, 3, f"{name}: exit {code}\n{err[-800:]}")

    def test_negative_control_without_the_guard_the_attack_works(self):
        # The same eval, started without the hook, succeeds: the refusal above is the guard's doing.
        unguarded = _BOOTSTRAP.replace("sys.addaudithook(_guard)\n", "")
        self.assertNotEqual(unguarded, _BOOTSTRAP)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "a.kapp"
            path.write_bytes(kapp(ATTACKS["eval"]))
            p = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", unguarded, str(path), "app:main", str(ROOT)],
                               env={"PATH": "/usr/bin:/bin"}, capture_output=True, timeout=60, cwd="/")
            self.assertEqual(p.returncode, 0, p.stderr)

    def test_the_guard_is_installed_before_any_app_code_is_imported(self):
        self.assertLess(_BOOTSTRAP.index("sys.addaudithook(_guard)"), _BOOTSTRAP.index("import_module(mod)"))
        self.assertLess(_BOOTSTRAP.index("sys.addaudithook(_guard)"), _BOOTSTRAP.index("sys.path[:0]"))


if __name__ == "__main__":
    unittest.main()
