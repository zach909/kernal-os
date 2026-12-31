"""kos-core (store/core/native), the compiled sandbox launcher, against the Python one and against attacks.

Every refusal test also checks that the program did not start: it would create a marker file."""

import hashlib
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import guardbuild
from kos import corelaunch, kernel, loader, sandbox
from kos.sandbox import SandboxError, SandboxPolicy

NATIVE = Path(__file__).resolve().parent.parent.joinpath("store", "core", "native")
PY = os.path.realpath(sys.executable)
PLAIN = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}


def can_build():
    return os.uname().machine == "x86_64" and all(shutil.which(t) for t in ("make", "as", "ld"))


# What an app can see and do, printed as one comparable text.
LOOK = r'''
import ctypes, errno, os, resource, socket, sys
def attempt(f):
    try:
        f(); return "ok"
    except OSError as e:
        return errno.errorcode[e.errno]
allowed, secret, cache, outside = sys.argv[1:5]
print("ids", os.getresuid(), os.getresgid(), os.getgroups())
for line in open("/proc/self/status"):
    if line.split(":")[0] in ("NoNewPrivs", "Seccomp", "Seccomp_filters", "CapInh", "CapPrm", "CapEff",
                              "CapBnd", "CapAmb", "Umask"):
        print(line.strip())
for name in ("CORE", "NOFILE", "AS", "FSIZE", "NPROC", "STACK"):
    print(name, resource.getrlimit(getattr(resource, "RLIMIT_" + name)))
print("fds", sorted(os.listdir("/proc/self/fd")))
print("argv0", open("/proc/self/cmdline", "rb").read().split(b"\0")[0], "env", sorted(os.environ))
print("read allowed", attempt(lambda: open(allowed).read()))
print("read secret", attempt(lambda: open(secret).read()))
print("list root", attempt(lambda: os.listdir("/")))
print("write allowed", attempt(lambda: open(allowed, "a")))
print("write cache", attempt(lambda: open(cache + "/f", "w").write("x")))
print("delete cache", attempt(lambda: os.unlink(cache + "/f")))
print("write tmp", attempt(lambda: open("/tmp/kos-corelaunch-escape", "w")))
print("write null", attempt(lambda: open("/dev/null", "w").write("x")))
print("random", attempt(lambda: open("/dev/urandom", "rb").read(1)))
print("run", attempt(lambda: os.close(os.open("/usr/bin/env", os.O_RDONLY))))
print("nets", sorted(n for _, n in socket.if_nameindex()))
s = socket.socket()
print("bind", attempt(lambda: s.bind(("127.0.0.1", 0))))
print("signal parent", attempt(lambda: os.kill(os.getppid(), 0)))
print("abstract socket", attempt(lambda: socket.socket(socket.AF_UNIX).connect("\0" + outside)))
libc = ctypes.CDLL(None, use_errno=True)
for nr in __DENY__:
    ctypes.set_errno(0)
    print("nr", nr, libc.syscall(nr, 0, 0, 0, 0, 0, 0), ctypes.get_errno())
print("x32", libc.syscall(ctypes.c_long(0x40000000 + 39)), ctypes.get_errno())
'''.replace("__DENY__", repr(sorted(sandbox.SECCOMP_DENY_X86_64.values())))


@unittest.skipUnless(can_build(), "needs an x86-64 machine with make, as and ld")
class Native(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.out, ignore_errors=True)
        r = subprocess.run(["make", "-C", str(NATIVE), f"OUT={cls.out}"], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
        cls.exe = cls.out.joinpath("kos-core")
        if os.environ.get("KOS_GUARD"):                 # "after" or "before": tests/test_coreguard.py
            guardbuild.build(os.environ["KOS_GUARD"], cls.exe)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.tmp.chmod(0o755)
        self.cache = self.tmp.joinpath("cache")
        self.cache.mkdir()
        self.cache.chmod(0o777)
        self.marker = self.cache.joinpath("started")
        p = mock.patch.object(corelaunch, "COREBIN", self.out)
        p.start()
        self.addCleanup(p.stop)

    def filter(self, name):
        """The seccomp filter at this place in kos-core, as a function: would it allow this system call?"""
        syms = subprocess.run(["nm", str(self.exe)], capture_output=True, text=True, check=True).stdout
        at = {n: int(a, 16) for a, n in re.findall(rf"^(\w+) \w ({name}\w*)$", syms, re.M)}
        raw = self.exe.read_bytes()
        for i in range(struct.unpack_from("<H", raw, 56)[0]):
            kind, _, off, start, _, size, _, _ = struct.unpack_from("<IIQQQQQQ", raw, struct.unpack_from("<Q", raw, 32)[0] + 56 * i)
            if kind == 1 and start <= at[name] < start + size:
                table = raw[off + at[name] - start:off + at[name + "_end"] - start]
        raw = table
        program = [struct.unpack_from("<HBBI", raw, i) for i in range(0, len(raw), 8)]

        def allowed(nr, args=(0,) * 6, arch=0xC000003E):
            data, a, pc = struct.pack("<IIQ6Q", nr, arch, 0, *args), 0, 0
            while True:
                code, jt, jf, k = program[pc]
                pc += 1
                if code == 0x20:
                    a = struct.unpack_from("<I", data, k)[0]
                elif code == 0x15:
                    pc += jt if a == k else jf
                else:
                    self.assertEqual(code, 0x06)
                    self.assertIn(k, (0x80000000, 0x7FFF0000))
                    return k == 0x7FFF0000
        return allowed

    def policy(self, **kw):
        p = SandboxPolicy(**kw)
        p.rw_dirs = [str(self.cache)]
        return p

    def start(self, code, policy=None, args=(), **kw):
        kw = {"stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "cwd": "/", **kw}
        return corelaunch.popen([PY, "-I", "-S", "-B", "-c", code, *args], policy or self.policy(),
                                executable=PY, env=PLAIN, **kw)

    def run_code(self, *args, **kw):
        proc = self.start(*args, **kw)
        proc.communicate(timeout=30)
        return proc.returncode

    def mark(self):
        return f"open({str(self.marker)!r}, 'w').close()"


class TestSameAsPython(Native):
    def look(self, native, **kw):
        allowed, secret = self.tmp.joinpath("allowed"), self.tmp.joinpath("secret")
        for f in (allowed, secret):
            f.write_text("x")
            f.chmod(0o666)
        policy = self.policy(**kw)
        policy.ro_files = [*policy.ro_files, str(allowed)]
        name = f"kos-corelaunch-{os.getpid()}"
        listener = socket.socket(socket.AF_UNIX)          # an abstract socket outside the sandbox
        self.addCleanup(listener.close)
        listener.bind("\0" + name + str(native))
        listener.listen()
        # started with extra groups when we may, so that dropping them shows
        extra = {"extra_groups": [4, 24]} if os.geteuid() == 0 else {}
        with mock.patch.object(corelaunch, "available", lambda: native):
            proc = self.start(LOOK, policy, [str(allowed), str(secret), str(self.cache), name + str(native)], **extra)
        out, err = proc.communicate(timeout=60)
        self.assertEqual(proc.returncode, 0, err.decode())
        return out.decode()

    def test_an_app_sees_the_same_sandbox_from_both(self):
        ours = self.look(True)
        self.assertEqual(ours, self.look(False))
        if os.geteuid() == 0:
            self.assertIn("ids (65534, 65534, 65534) (65534, 65534, 65534) []\n", ours)
        # and it is a sandbox, not two equal nothings
        for line in ("read allowed ok", "read secret EACCES", "write allowed EACCES", "write cache ok",
                     "delete cache EACCES", "write tmp EACCES", "NoNewPrivs:\t1", "Seccomp:\t2",
                     "CapEff:\t0000000000000000", "signal parent EPERM", "bind EACCES", "x32 -1 1"):
            self.assertIn(line + "\n", ours)
        for nr in sandbox.SECCOMP_DENY_X86_64.values():
            self.assertIn(f"nr {nr} -1 1\n", ours)

    def test_the_same_with_the_network_allowed(self):
        ours = self.look(True, allow_network=True)
        self.assertEqual(ours, self.look(False, allow_network=True))
        self.assertIn("bind ok\n", ours)
        self.assertIn("abstract socket EPERM\n", ours)     # same network, still out of reach

    def test_compiler_scratch_folder_is_the_same(self):
        script = self.cache.joinpath("tool")
        code = (f"import os, shutil\nshutil.copy('/usr/bin/true', {str(script)!r}); os.chmod({str(script)!r}, 0o700)\n"
                f"print(os.spawnv(os.P_WAIT, {str(script)!r}, ['t'])); os.unlink({str(script)!r}); print('gone')")
        for native in (True, False):
            for exec_dirs, want in (([str(self.cache)], "0\ngone\n"), ([], None)):
                policy = self.policy()
                policy.exec_dirs = exec_dirs
                with mock.patch.object(corelaunch, "available", lambda: native):
                    proc = self.start(code, policy)
                out = proc.communicate(timeout=60)[0].decode()
                if want is None:
                    self.assertNotIn("gone", out)
                    script.unlink(missing_ok=True)
                else:
                    self.assertEqual(out, want)

    def test_the_seccomp_table_is_the_python_one(self):
        syms = subprocess.run(["nm", str(self.exe)], capture_output=True, text=True, check=True).stdout
        at = {n: int(a, 16) for a, _, n in (l.split() for l in syms.splitlines() if len(l.split()) == 3)}
        lo, hi = at["seccomp_filter"], at["seccomp_filter_end"]
        raw = self.exe.read_bytes()
        phoff, = struct.unpack_from("<Q", raw, 32)
        phnum, = struct.unpack_from("<H", raw, 56)
        for i in range(phnum):
            kind, _, off, vaddr, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", raw, phoff + 56 * i)
            if kind == 1 and vaddr <= lo and hi <= vaddr + filesz:
                table = raw[off + lo - vaddr:off + hi - vaddr]
        self.assertEqual([struct.unpack_from("<HBBI", table, i) for i in range(0, len(table), 8)],
                         sandbox.seccomp_program())

    def test_steps_have_the_same_numbers_on_both_sides(self):
        text = NATIVE.joinpath("launch.s").read_text()
        self.assertEqual({int(n) for n in re.findall(r"^\.equ STEP_\w+, (\d+)", text, re.M)}, set(corelaunch.STEPS))


    def test_the_kos_kernel_number_is_the_python_one(self):
        text = NATIVE.joinpath("linux.inc").read_text()
        for name, want in (("PR_KOS_CONFINE", kernel.PR_CONFINE), ("KOS_APP_MAX", kernel.APP_MAX)):
            self.assertEqual(int(re.search(rf"^\.equ {name}, (\w+)", text, re.M)[1], 0), want)


class TestRefuses(Native):
    def refused(self, why, *, image_fd=-1, sha="", policy=None, executable=PY):
        with self.assertRaisesRegex(SandboxError, why):
            corelaunch.popen([PY, "-I", "-S", "-c", self.mark()], policy or self.policy(), executable=executable,
                             env=PLAIN, pass_fds=[image_fd] if image_fd >= 0 else [], image_fd=image_fd,
                             image_sha256=sha, cwd="/")
        self.assertFalse(self.marker.exists(), "the program ran although the launch was refused")

    def test_control_the_marker_program_does_run(self):
        self.assertEqual(self.run_code(self.mark()), 0)
        self.assertTrue(self.marker.exists())

    def test_image_must_be_the_approved_one_and_sealed(self):
        good = hashlib.sha256(b"approved").hexdigest()
        fd = loader.sealed_memfd("t", b"approved")
        self.addCleanup(os.close, fd)
        proc = self.start("pass", pass_fds=[fd], image_fd=fd, image_sha256=good)
        proc.communicate()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)            # hashing did not move the app's image
        other = loader.sealed_memfd("t", b"approveD")
        self.addCleanup(os.close, other)
        self.refused("match the app image", image_fd=other, sha=good)
        for i in (0, 15, 16, 31):                                    # every part of the hash counts
            bad = bytearray.fromhex(good)
            bad[i] ^= 1
            self.refused("match the app image", image_fd=fd, sha=bad.hex())
        loose = os.memfd_create("t", os.MFD_ALLOW_SEALING)
        self.addCleanup(os.close, loose)
        os.write(loose, b"approved")
        self.refused("is sealed", image_fd=loose, sha=good)

    def test_a_program_that_is_not_there(self):
        self.refused("start the program", executable="/nonexistent/x")

    def test_a_kernel_id_without_the_kos_kernel(self):
        self.refused("KOS kernel", policy=self.policy(kernel_app_id=7))

    def test_missing_optional_path_stays_closed_and_does_not_stop_the_launch(self):
        policy = self.policy()
        policy.read_paths = ["/nonexistent/x", *policy.read_paths]
        self.assertEqual(self.run_code("pass", policy), 0)

    def test_no_answer_is_a_failure(self):
        for body in ("exit 0", "exit 126", "sleep 0.1; kill -9 $$"):
            fake = self.tmp.joinpath("bin")
            fake.mkdir(exist_ok=True)
            fake.joinpath("kos-core").write_text(f"#!/bin/sh\n{body}\n")
            fake.joinpath("kos-core").chmod(0o755)
            with mock.patch.object(corelaunch, "COREBIN", fake):
                self.refused("no answer")

    def test_required_turns_the_python_fallback_off(self):
        empty = self.tmp.joinpath("empty")
        empty.mkdir()
        with mock.patch.object(corelaunch, "COREBIN", empty):
            self.assertEqual(self.run_code("pass"), 0)          # control: falls back
            empty.joinpath("required").touch()
            self.refused("only through kos-core")
        self.out.joinpath("required").touch()
        self.addCleanup(self.out.joinpath("required").unlink)
        self.refused("only through kos-core", policy=self.policy(weak=True))


class TestHostileSpec(Native):
    """The spec parser is the launcher's only input. Drive the binary directly with broken ones."""

    def feed(self, make):
        """Run the launcher on make(status_fd); (records said, exit status)."""
        r, w = os.pipe()
        data = make(w)
        fd = corelaunch._sealed(data)
        try:
            proc = subprocess.Popen(["kos-core", "launch", str(fd), PY, "-I", "-S", "-c", self.mark()],
                                    executable=str(self.exe), env=PLAIN, pass_fds=[fd, w], cwd="/",
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            os.close(w)
            os.close(fd)
        said = corelaunch._read_all(r)
        os.close(r)
        return said, proc.wait(30)

    def refused(self, make, why):
        said, status = self.feed(make)
        self.assertEqual(status, 126, why)                           # refused, never a crash (negative)
        self.assertNotEqual(said[:8], bytes(8), why)
        self.assertFalse(self.marker.exists(), why)

    def good(self, w):
        return corelaunch.spec(self.policy(), PY, w)

    def test_control_the_good_spec_starts(self):
        self.assertEqual(self.feed(self.good), (bytes(8), 0))
        self.assertTrue(self.marker.exists())

    def patched(self, offset, fmt, value):
        def make(w):
            data = bytearray(self.good(w))
            struct.pack_into(fmt, data, offset, value)
            return bytes(data)
        return make

    def test_each_field(self):
        first_rule = 88 + 4 + len(PY) + 1
        for why, make in {
            "empty": lambda w: b"",
            "magic": self.patched(0, "<Q", 0),
            "length too small": self.patched(8, "<I", 87),
            "length too big": self.patched(8, "<I", 1 << 31),
            "unknown flag": self.patched(12, "<I", 2),
            "high flag": self.patched(12, "<I", 1 << 31),
            "kernel id out of range": self.patched(16, "<I", 1 << 30),
            "status is stdout": self.patched(20, "<I", 1),
            "status negative": self.patched(20, "<i", -1),
            "status not open": self.patched(20, "<I", 9999),
            "image not open": self.patched(48, "<I", 9999),
            "more rules than there are": self.patched(52, "<I", 1000),
            "fewer rules than there are": self.patched(52, "<I", 1),
            "huge rule count": self.patched(52, "<I", 0xFFFFFFFF),
            "empty program": self.patched(88, "<I", 0),
            "program length wraps": self.patched(88, "<I", 0xFFFFFFFF),
            "NUL in program": self.patched(94, "<B", 0),
            "no NUL after program": self.patched(first_rule - 1, "<B", 65),
            "kind 0": self.patched(first_rule, "<I", 0),
            "kind 6": self.patched(first_rule, "<I", 6),
            "kind wraps": self.patched(first_rule, "<I", 0xFFFFFFFF),
            "relative rule path": self.patched(first_rule + 8, "<B", 65),
            "trailing byte": lambda w: (lambda d: d[:8] + struct.pack("<I", len(d) + 1) + d[12:] + b"x")(self.good(w)),
            "too long": lambda w: self.good(w) + bytes(1 << 18),
        }.items():
            with self.subTest(why):
                self.refused(make, why)

    def test_cut_short_anywhere(self):
        whole = len(self.good(3))
        for n in [*range(0, 130), *range(130, whole, 7), whole - 1]:
            def make(w):
                d = self.good(w)[:n]
                return d[:8] + struct.pack("<I", n) + d[12:] if n >= 12 else d
            self.refused(make, f"cut to {n} bytes")

    def test_random_damage_is_refused_or_harmless_never_a_crash(self):
        rng = random.Random(20261223)
        for i in range(400):
            def make(w):
                d = bytearray(self.good(w))
                for _ in range(rng.randint(1, 4)):
                    d[rng.randrange(len(d))] = rng.choice((0, 1, 47, 127, 128, 255, rng.randrange(256)))
                return bytes(d)
            state = rng.getstate()
            said, status = self.feed(make)
            self.assertIn(len(said), (0, 8, 16), i)
            # A signal is only possible after "complete": a damaged limit can kill the interpreter.
            if said[:8] != bytes(8):
                self.assertEqual(status, 126, (i, state[1][:2]))

    def test_command_line(self):
        for args in ([], ["launch"], ["launch", "3"], ["launch", "x", "a"], ["launch", "-1", "a"], ["launch", "", "a"],
                     ["launch", "999999", "a"], ["launch", "99", "a"], ["launchx", "3", "a"], ["sha256"], ["sha256", "0", "1"]):
            r = subprocess.run([str(self.exe), *args], capture_output=True, stdin=subprocess.DEVNULL)
            self.assertEqual((r.returncode, r.stdout, r.stderr), (126, b"", b"kos-core: refused\n"), args)


class TestSha256(Native):
    def digest(self, data):
        fd = loader.sealed_memfd("t", data)
        try:
            return subprocess.run([str(self.exe), "sha256", str(fd)], pass_fds=[fd], capture_output=True,
                                  check=True, text=True).stdout.strip()
        finally:
            os.close(fd)

    def test_nist_vectors(self):
        for data, want in (
                (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
                (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                 "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
                (b"a" * 1000000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")):
            self.assertEqual(self.digest(data), want)

    def test_every_length_around_the_edges_against_hashlib(self):
        rng = random.Random(7)
        for n in [*range(0, 200), *range(65536 - 70, 65536 + 70), 131072, 131071, 3 * 65536 + 55]:
            data = rng.randbytes(n)
            self.assertEqual(self.digest(data), hashlib.sha256(data).hexdigest(), n)


class TestBinary(Native):
    def test_it_needs_nothing_and_nothing_is_both_writable_and_executable(self):
        out = subprocess.run(["readelf", "-lrdW", str(self.exe)], capture_output=True, text=True, check=True).stdout
        self.assertNotIn("NEEDED", out)
        self.assertNotIn("INTERP", out)
        self.assertIn("no relocations", out)
        flags = [l for l in out.splitlines() if re.match(r"\s+(LOAD|GNU_STACK)\s", l)]
        self.assertTrue(any("GNU_STACK" in l for l in flags))
        for l in flags:
            self.assertNotRegex(l, r"RWE|WE ")

    def test_a_real_app_starts_through_it(self):
        """The whole path: plan, image hash, launcher, runtime guard, app."""
        from kos.coderun import build_kapp
        from kos.protocol import Channel
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        app = build_kapp("print('hi')")
        real = subprocess.Popen
        with mock.patch.object(corelaunch.subprocess, "Popen", side_effect=real) as popen:
            proc = loader.launch(loader.plan(app, b.fileno(), "cmd"), SandboxPolicy(), None)
        b.close()
        self.assertEqual(popen.call_args.kwargs["executable"], str(self.exe))
        ch = Channel(a)
        ch.send({"cmd": "hello", "mode": "cmd", "width": 80, "height": 24})
        proc.wait(30)
        a.setblocking(True)
        self.assertIn(b"hi", a.recv(65536))
        plan = loader.plan(app, 0, "cmd")
        plan.image_sha256 = "00" * 32
        with self.assertRaisesRegex(SandboxError, "match the app image"):
            loader.launch(plan, SandboxPolicy(), None)


if __name__ == "__main__":
    unittest.main()
