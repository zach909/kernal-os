"""The booting binary (store/core/boot/kos-boot.c): checks the core against a sealed manifest, then starts it.

Every test that must be refused also checks the refusal is the ONE uniform message, and that the
core was never started (a marker the fake core would print is absent)."""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BOOT = ROOT / "store" / "core" / "boot"
UNIFORM = "kos-boot: refusing to start\n"
# The proof checker kos-boot runs on the device before it starts the core, and what it imports.
CHECKER = ("__init__.py", "coreproof.py", "proof.py", "kapp.py", "servicespec.py", "nodecimal_baseline.json")
MARK = "CORE-STARTED"


def can_build():
    return bool(shutil.which("make") and shutil.which("gcc"))


def interp_line(python=sys.executable):
    return f"{hashlib.sha256(Path(os.path.realpath(python)).read_bytes()).hexdigest()}  @interpreter"


@unittest.skipUnless(can_build(), "needs make and gcc to build kos-boot")
class TestBootBinary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = Path(tempfile.mkdtemp())
        r = subprocess.run(["make", "-C", str(BOOT), f"OUT={cls.out}"], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr          # -Wall -Wextra -Werror -pedantic
        cls.exe = cls.out / "kos-boot"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.out, ignore_errors=True)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = self.tmp / "root"
        (self.root / "kos").mkdir(parents=True)
        (self.root / "bin").mkdir()
        (self.root / "kos" / "a.py").write_text("A = 1\n")
        for name in CHECKER:
            shutil.copy2(ROOT / "kos" / name, self.root / "kos" / name)
        (self.root / "bin" / "kos").write_text(
            "import os, sys\nprint('%s', sys.flags.isolated, sys.argv[1:], "
            "'PYTHONPATH' in os.environ, 'LD_PRELOAD' in os.environ)\n" % MARK)
        self.manifest = self.tmp / "CORE.sha256"
        self.seal()

    def seal(self):
        lines = []
        for d in ("kos", "bin"):
            for p in sorted((self.root / d).rglob("*")):
                if p.is_file() and not p.is_symlink() and "__pycache__" not in p.parts:
                    lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(self.root)}")
        lines.append(interp_line())
        self.manifest.write_text("\n".join(lines) + "\n")

    def run_boot(self, *args, env=None):
        base = {**os.environ, **(env or {})}
        return subprocess.run([str(self.exe), "--root", str(self.root), "--manifest", str(self.manifest),
                               "--python", sys.executable, *args], capture_output=True, text=True, env=base)

    def refused(self, r, why=""):
        self.assertEqual(r.returncode, 1, why)
        self.assertEqual(r.stderr, UNIFORM, why)
        self.assertNotIn(MARK, r.stdout, "the core was started although it was refused: " + why)

    # --- the happy path ------------------------------------------------------------------------

    def test_a_verified_core_starts_isolated_with_args_and_a_clean_environment(self):
        r = self.run_boot("--", "hello", "--flag", env={"PYTHONPATH": "/evil", "LD_PRELOAD": "/evil.so"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), f"{MARK} 1 ['hello', '--flag'] False False")

    def test_check_mode_verifies_and_starts_nothing(self):
        r = self.run_boot("--check")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.splitlines()[-1],
                         f"kos-boot: core verified ({2 + len(CHECKER)} files) and proved on this device")
        self.assertNotIn(MARK, r.stdout)

    # --- refusals: one message, nothing started --------------------------------------------------

    def test_a_changed_file_is_refused(self):
        (self.root / "kos" / "a.py").write_text("A = 2\n")
        self.refused(self.run_boot())

    def test_a_missing_file_is_refused(self):
        (self.root / "kos" / "a.py").unlink()
        self.refused(self.run_boot())

    def test_a_file_not_in_the_manifest_is_refused(self):
        (self.root / "kos" / "extra.py").write_text("import os\n")
        self.refused(self.run_boot())

    def test_a_file_hidden_in_a_new_folder_is_refused(self):
        (self.root / "kos" / "sub").mkdir()
        (self.root / "kos" / "sub" / "x.py").write_text("x\n")
        self.refused(self.run_boot())

    def test_a_link_in_place_of_a_file_is_refused(self):
        real = self.tmp / "real.py"
        real.write_text("A = 1\n")                      # same bytes as the sealed file
        (self.root / "kos" / "a.py").unlink()
        (self.root / "kos" / "a.py").symlink_to(real)
        self.refused(self.run_boot())

    def test_a_link_in_place_of_a_folder_is_refused(self):
        moved = self.tmp / "kosdir"
        shutil.move(str(self.root / "kos"), str(moved))
        (self.root / "kos").symlink_to(moved)
        self.refused(self.run_boot())

    def test_a_special_file_in_the_core_is_refused(self):
        os.mkfifo(self.root / "kos" / "pipe")
        self.refused(self.run_boot())

    def test_a_missing_manifest_is_refused(self):
        self.manifest.unlink()
        self.refused(self.run_boot())

    def test_hostile_manifests_are_refused(self):
        good = hashlib.sha256((self.root / "kos" / "a.py").read_bytes()).hexdigest()
        script = hashlib.sha256((self.root / "bin" / "kos").read_bytes()).hexdigest()
        bad = {
            "dot-dot": f"{good}  kos/../kos/a.py\n{script}  bin/kos\n",
            "absolute": f"{good}  /etc/passwd\n{script}  bin/kos\n",
            "duplicate": f"{good}  kos/a.py\n{good}  kos/a.py\n{script}  bin/kos\n",
            "uppercase hex": f"{good.upper()}  kos/a.py\n{script}  bin/kos\n",
            "one space": f"{good} kos/a.py\n{script}  bin/kos\n",
            "short hash": f"{good[:60]}  kos/a.py\n{script}  bin/kos\n",
            "blank line": f"{good}  kos/a.py\n\n{script}  bin/kos\n",
            "no final newline": f"{good}  kos/a.py\n{script}  bin/kos",
            "control character": f"{good}  kos/a\x01.py\n{script}  bin/kos\n",
            "space in path": f"{good}  kos/a b.py\n{script}  bin/kos\n",
            "empty": "",
            "bin/kos missing": f"{good}  kos/a.py\n",
        }
        for why, text in bad.items():
            if text and text.endswith("\n"):
                text += interp_line() + "\n"
            self.manifest.write_text(text)
            self.refused(self.run_boot(), why)

    def test_a_manifest_with_a_nul_byte_is_refused(self):
        self.manifest.write_bytes(self.manifest.read_bytes() + b"\0")
        self.refused(self.run_boot())

    def test_an_oversized_manifest_is_refused(self):
        self.manifest.write_bytes(b"0" * (1024 * 1024 + 1))
        self.refused(self.run_boot())

    def test_a_relative_interpreter_is_refused(self):
        r = subprocess.run([str(self.exe), "--root", str(self.root), "--manifest", str(self.manifest),
                            "--python", "python3"], capture_output=True, text=True)
        self.refused(r)

    def test_an_interpreter_that_cannot_start_is_refused(self):
        r = subprocess.run([str(self.exe), "--root", str(self.root), "--manifest", str(self.manifest),
                            "--python", "/nonexistent/python"], capture_output=True, text=True)
        self.refused(r)

    def test_every_refusal_says_the_same_thing(self):
        """No hint which check failed: a changed file and a missing manifest look identical."""
        (self.root / "kos" / "a.py").write_text("A = 2\n")
        first = self.run_boot().stderr
        self.manifest.unlink()
        self.assertEqual(self.run_boot().stderr, first)

    def test_check_mode_is_the_only_place_that_says_why(self):
        (self.root / "kos" / "a.py").write_text("A = 2\n")
        r = self.run_boot("--check")
        self.assertEqual(r.returncode, 1)
        self.assertTrue(r.stderr.startswith(UNIFORM))
        self.assertIn("does not match the manifest", r.stderr)

    # --- hardening, 2026-12-12 -------------------------------------------------------------------

    def test_the_binary_links_nothing_but_the_c_library(self):
        """No OpenSSL or any other third-party library in the booting binary."""
        if not shutil.which("readelf"):
            self.skipTest("needs readelf")
        out = subprocess.run(["readelf", "-d", str(self.exe)], capture_output=True, text=True).stdout
        needed = [l.split("[")[1].rstrip("]") for l in out.splitlines() if "(NEEDED)" in l]
        self.assertEqual([n for n in needed if not n.startswith("libc.so")], [], needed)

    def test_its_sha256_matches_hashlib_on_every_length_and_the_nist_vectors(self):
        """Its own SHA-256 is checked through the real path: a core of files of every length from 0 to
        1,100 bytes (every padding case, several blocks) plus the FIPS 180-4 example messages, sealed
        with Python's hashlib, must verify; one changed byte in any of them must not."""
        nist = {"abc": b"abc", "empty": b"",
                "448": b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "896": b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopq"
                       b"klmnopqrlmnopqrsmnopqrstnopqrstu",
                "million": b"a" * 1000000}
        known = {"abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                 "empty": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                 "million": "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"}
        for k, h in known.items():
            self.assertEqual(hashlib.sha256(nist[k]).hexdigest(), h)      # the vectors are the real ones
        d = self.root / "kos" / "len"
        d.mkdir()
        for n in range(0, 1101):
            (d / f"f{n}").write_bytes(bytes((i * 7 + n) % 256 for i in range(n)))
        for k, data in nist.items():
            (d / f"nist-{k}").write_bytes(data)
        self.seal()
        r = self.run_boot("--check")
        self.assertEqual(r.returncode, 0, r.stderr)
        for victim in ("f0", "f55", "f56", "f64", "f1100", "nist-million"):
            path = d / victim
            data = path.read_bytes()
            path.write_bytes(data + b"x" if not data else bytes([data[0] ^ 1]) + data[1:])
            self.refused(self.run_boot(), victim)
            path.write_bytes(data)

    def test_a_manifest_that_does_not_pin_the_interpreter_is_refused(self):
        text = "".join(l + "\n" for l in self.manifest.read_text().splitlines() if not l.endswith("@interpreter"))
        self.manifest.write_text(text)
        self.refused(self.run_boot())
        r = self.run_boot("--check")
        self.assertEqual(r.returncode, 1)
        self.assertIn("does not pin the interpreter", r.stderr)

    def test_a_different_interpreter_is_refused(self):
        other = self.tmp / "python-copy"
        shutil.copy2(os.path.realpath(sys.executable), other)
        with open(other, "ab") as f:
            f.write(b"\0")                                 # one byte more: a different program
        r = subprocess.run([str(self.exe), "--root", str(self.root), "--manifest", str(self.manifest),
                            "--python", str(other)], capture_output=True, text=True)
        self.refused(r)

    def test_the_interpreter_named_twice_is_refused(self):
        self.manifest.write_text(self.manifest.read_text() + interp_line() + "\n")
        self.refused(self.run_boot())

    def test_files_others_can_write_are_refused(self):
        cases = (self.root / "kos" / "a.py", self.root / "kos", self.root, self.manifest)
        for target in cases:
            for bits in (0o002, 0o020):
                with self.subTest(target=str(target), bits=oct(bits)):
                    old = target.stat().st_mode & 0o7777
                    os.chmod(target, old | bits)
                    try:
                        self.refused(self.run_boot(), f"{target} {oct(bits)}")
                    finally:
                        os.chmod(target, old)
        r = self.run_boot("--check")
        self.assertEqual(r.returncode, 0, r.stderr)        # and back to normal it verifies again

    # --- no trusted proof: the device proves its own core, 2026-12-15 ------------------------------

    def test_a_sealed_core_that_breaks_the_core_rules_is_refused_on_the_device(self):
        """The hashes all match (it was sealed like that), but the device's own proof fails, so it
        does not start: a seal is not a proof."""
        for bad in ("import os\nos.system('x')\n", "import pickle\n", "x = eval('1')\n", "def (:\n"):
            with self.subTest(bad):
                (self.root / "kos" / "b.py").write_text(bad)
                self.seal()
                self.refused(self.run_boot(), bad)
                r = self.run_boot("--check")
                self.assertEqual(r.returncode, 1)
                self.assertIn("does not pass its own proof", r.stderr)
                (self.root / "kos" / "b.py").unlink()
        self.seal()
        self.assertEqual(self.run_boot().returncode, 0)

    def test_a_core_without_the_checker_is_refused(self):
        (self.root / "kos" / "coreproof.py").unlink()
        self.seal()
        self.refused(self.run_boot())

    # --- the boot animation (splash.c): drawn on a terminal, changes nothing it decides ----------

    def run_boot_tty(self, *args, env=None):
        """Run kos-boot with a pseudo-terminal as its console; return (exit status, everything shown)."""
        import fcntl
        import pty
        import struct
        import termios
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
        base = {**os.environ, "TERM": "linux", **(env or {})}
        p = subprocess.Popen([str(self.exe), "--root", str(self.root), "--manifest", str(self.manifest),
                              "--python", sys.executable, *args], stdin=slave, stdout=slave, stderr=slave,
                             env=base, close_fds=True)
        os.close(slave)
        shown = b""
        while True:
            try:
                chunk = os.read(master, 65536)
            except OSError:            # EIO: every writer has closed the terminal
                break
            if not chunk:
                break
            shown += chunk
        os.close(master)
        return p.wait(timeout=60), shown.decode("utf-8", "replace")

    def test_on_a_terminal_it_animates_the_check_then_hands_over_a_clean_screen(self):
        code, shown = self.run_boot_tty("--", "hi")
        self.assertEqual(code, 0, shown)
        self.assertIn("\u2588", shown)                                  # the mark is drawn in blocks
        self.assertIn(f"Checking the core against its seal  {3 + len(CHECKER)}/{3 + len(CHECKER)}", shown)
        self.assertIn("Proving the core on this device", shown)
        self.assertIn("Core proved. Starting KOS", shown)
        handover = shown.rindex("\033[2J\033[H\033[?25h")
        self.assertLess(handover, shown.index(MARK), "the core must start on a cleared screen")
        self.assertIn(f"{MARK} 1 ['hi'] False False", shown)

    def test_on_a_terminal_a_refusal_clears_the_animation_and_says_only_the_one_message(self):
        for spoil in ("changed", "unproved"):
            with self.subTest(spoil=spoil):
                if spoil == "changed":
                    (self.root / "kos" / "a.py").write_text("A = 2\n")
                else:                                   # sealed, so the hashes pass, but fails the proof
                    (self.root / "kos" / "a.py").write_text("import os\nos.system('true')\n")
                    self.seal()
                code, shown = self.run_boot_tty()
                self.assertEqual(code, 1)
                self.assertNotIn(MARK, shown)
                self.assertNotIn("Core proved", shown)
                after = shown[shown.rindex("\033[2J\033[H\033[?25h") + len("\033[2J\033[H\033[?25h"):]
                self.assertEqual(after.replace("\r\n", "\n"), UNIFORM)

    def test_the_animation_is_off_for_check_mode_no_splash_dumb_terminals_and_pipes(self):
        for args, env in ((("--check",), None), (("--no-splash",), None), ((), {"TERM": "dumb"})):
            with self.subTest(args=args, env=env):
                code, shown = self.run_boot_tty(*args, env=env)
                self.assertEqual(code, 0, shown)
                self.assertNotIn("\033[", shown)
        r = self.run_boot()                                     # not a terminal: plain as before
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stderr, "")
        self.assertNotIn("\033", r.stdout)

    # --- the real core ---------------------------------------------------------------------------

    def test_the_real_core_seals_and_verifies(self):
        """make seal on this repo's own kos/ and bin/, then the binary accepts exactly that tree."""
        r = subprocess.run(["make", "-C", str(BOOT), "seal", f"OUT={self.tmp / 'sealed'}", f"ROOT={ROOT}",
                            f"PYTHON={sys.executable}"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run([str(self.exe), "--root", str(ROOT), "--manifest", str(self.tmp / "sealed" / "CORE.sha256"),
                            "--python", sys.executable, "--check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stdout, r"core verified \(\d+ files\)")


if __name__ == "__main__":
    unittest.main()
