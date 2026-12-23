"""The system proof (kos/coreproof.py): the whole OS must pass, and the core is sealed only if it does."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import coreproof  # noqa: E402


def core(src: str, rel: str = "kos/new_module.py") -> list:
    return coreproof.core_findings(src.encode(), rel)


class TestCoreRules(unittest.TestCase):
    def test_each_forbidden_thing_is_found_in_os_code(self):
        bad = {
            "os.system": "import os\nos.system('ls')",
            "os.popen": "import os\nos.popen('ls')",
            "shell=True": "import subprocess\nsubprocess.run('ls', shell=True)",
            "shell=variable": "import subprocess\nsubprocess.run('ls', shell=x)",
            "pickle": "import pickle",
            "marshal": "from marshal import loads",
            "shelve": "import shelve",
            "eval unlisted": "x = eval('1')",
            "exec unlisted": "exec('x = 1')",
            "compile unlisted": "c = compile('1', 'a', 'eval')",
            "subprocess unlisted": "import subprocess",
            "ctypes unlisted": "import ctypes",
            "importlib unlisted": "import importlib",
            "runpy": "import runpy",
            "__import__ of a variable": "m = __import__(name)",
            "syntax error": "def (:",
        }
        for why, src in bad.items():
            with self.subTest(why):
                self.assertTrue(core(src), why)

    def test_a_capability_covers_only_its_own_file_and_power(self):
        self.assertEqual(core("import ctypes", "kos/sandbox.py"), [])
        self.assertTrue(core("import subprocess", "kos/sandbox.py"))      # sandbox may use ctypes, not subprocess
        self.assertTrue(core("import ctypes", "kos/loader.py"))           # loader may start processes, not ctypes
        self.assertTrue(core("import os\nos.system('x')", "kos/loader.py"))  # never, whatever the list says

    def test_ordinary_os_code_is_clean(self):
        self.assertEqual(core("import json, os, re\nR = __import__('re').compile('x')\n"
                              "subprocess_like = 1\nx = os.environ.get('A')\n"), [])

    def test_every_capability_has_a_reason(self):
        for rel, (powers, reason) in coreproof.CAPABILITIES.items():
            self.assertTrue(powers <= coreproof.POWER, rel)
            self.assertGreater(len(reason), 10, rel)


class TestTheWholeOsIsProved(unittest.TestCase):
    def test_this_tree_passes_the_system_proof(self):
        r = coreproof.check()
        self.assertEqual(r["findings"], [])
        self.assertGreater(r["apps"], 500)
        self.assertGreater(r["core_files"], 100)


class TestSeal(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        r = self.root = self.tmp / "root"
        (r / "kos").mkdir(parents=True)
        (r / "bin").mkdir()
        (r / "tests").mkdir()
        (r / "kos" / "a.py").write_text("A = 1\n")
        (r / "kos" / "data.txt").write_text("not python\n")
        (r / "bin" / "kos").write_text("print('core')\n")
        (r / "kos" / "nodecimal_baseline.json").write_text("{}\n")
        app = r / "apps" / "hello"
        app.mkdir(parents=True)
        (app / "manifest.json").write_text(json.dumps({"name": "hello", "version": "1", "runtime": "python",
                                                       "entry": "app"}))
        (app / "app.py").write_text("def main():\n    return 7 // 2\n")
        for name in ("__init__.py", "coreproof.py", "proof.py", "kapp.py", "servicespec.py",
                     "nodecimal_baseline.json"):        # the checker kos-boot runs on the device
            shutil.copy2(ROOT / "kos" / name, r / "kos" / name)
        self.out = self.tmp / "sealed"

    def seal(self, python=""):
        return coreproof.seal(self.out, python, self.root, every_capability_file=False)

    def test_a_proven_tree_is_sealed_with_every_core_file(self):
        rec = self.seal(sys.executable)
        text = (self.out / "CORE.sha256").read_text()
        for rel in ("kos/a.py", "kos/data.txt", "bin/kos"):
            self.assertIn(f"{hashlib.sha256((self.root / rel).read_bytes()).hexdigest()}  {rel}\n", text)
        self.assertTrue(text.endswith("  @interpreter\n"))
        self.assertEqual(rec["manifest_sha256"], hashlib.sha256(text.encode()).hexdigest())
        self.assertEqual(json.loads((self.out / "CORE.proof.json").read_text())["apps_proven"], 1)

    def test_without_python_the_seal_pins_no_interpreter(self):
        self.seal()
        self.assertNotIn("@interpreter", (self.out / "CORE.sha256").read_text())

    def test_one_app_that_fails_means_nothing_is_sealed(self):
        (self.root / "apps" / "hello" / "app.py").write_text("def main():\n    return eval('1')\n")
        with self.assertRaises(SystemExit) as e:
            self.seal(sys.executable)
        self.assertIn("not sealed", str(e.exception))
        self.assertFalse((self.out / "CORE.sha256").exists())

    def test_one_core_file_that_fails_means_nothing_is_sealed(self):
        (self.root / "kos" / "b.py").write_text("import os\nos.system('x')\n")
        with self.assertRaises(SystemExit):
            self.seal(sys.executable)
        self.assertFalse((self.out / "CORE.sha256").exists())

    def test_a_new_decimal_in_the_core_means_nothing_is_sealed(self):
        (self.root / "kos" / "a.py").write_text("A = 1 / 2\n")
        with self.assertRaises(SystemExit):
            self.seal(sys.executable)

    @unittest.skipUnless(shutil.which("make") and shutil.which("gcc"), "needs make and gcc")
    def test_kos_boot_accepts_exactly_what_was_sealed(self):
        self.seal(sys.executable)
        exe = self.tmp / "kb" / "kos-boot"
        r = subprocess.run(["make", "-C", str(ROOT / "store" / "core" / "boot"), f"OUT={exe.parent}"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        args = [str(exe), "--root", str(self.root), "--manifest", str(self.out / "CORE.sha256"),
                "--python", sys.executable, "--check"]
        r = subprocess.run(args, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        (self.root / "kos" / "a.py").write_text("A = 2\n")
        self.assertEqual(subprocess.run(args, capture_output=True, text=True).returncode, 1)

    @unittest.skipUnless(shutil.which("make") and shutil.which("gcc"), "needs make and gcc")
    def test_kos_boot_refuses_a_core_only_seal_with_no_interpreter_pin(self):
        self.seal()
        exe = self.tmp / "kb" / "kos-boot"
        subprocess.run(["make", "-C", str(ROOT / "store" / "core" / "boot"), f"OUT={exe.parent}"],
                       capture_output=True, check=True)
        r = subprocess.run([str(exe), "--root", str(self.root), "--manifest", str(self.out / "CORE.sha256"),
                            "--python", sys.executable], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)


class TestWorkflow(unittest.TestCase):
    def test_the_workflow_file_is_valid_yaml(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("needs PyYAML")
        wf = yaml.safe_load((ROOT / ".github" / "workflows" / "proof.yml").read_text())
        self.assertEqual(set(wf["jobs"]), {"prove"})

    def test_push_runs_the_proof_and_nothing_is_trusted_because_of_it(self):
        wf = (ROOT / ".github" / "workflows" / "proof.yml").read_text()
        self.assertIn("python -m kos.coreproof check", wf)
        self.assertNotIn("attest", wf.split("\n\n", 1)[1])          # no seal or attestation to trust
        self.assertFalse((ROOT / "store" / "core" / "boot" / "fetch-seal.sh").exists())

if __name__ == "__main__":
    unittest.main()
