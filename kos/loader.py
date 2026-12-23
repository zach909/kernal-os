"""Run an app straight out of its zip, without unzipping anything to disk.

1. The verified zip bytes are copied into a ``memfd`` (an anonymous file that
   exists only in RAM) and the memfd is *sealed*: after sealing, the kernel
   refuses every write, shrink or grow, even from us. What runs is therefore
   byte-for-byte what the seal check approved - there is no window in which
   the file on disk could be swapped (no TOCTOU).
2. Python apps: the interpreter imports modules directly from the zip in the
   memfd (``zipimport`` on ``/proc/self/fd/N``).
   Native apps: the ELF entry is read from the zip into a second sealed memfd
   and executed with ``fexecve`` semantics (exec of ``/proc/self/fd/N``).
   Native apps must be statically linked.
3. The app gets one inherited socket (``KOS_CHANNEL_FD``). Its stdin/stdout
   are ``/dev/null``: it cannot write to your terminal. Everything it wants to
   show goes through the session as validated commands.
"""

from __future__ import annotations

import fcntl
import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import corelaunch
from .address import check_launch
from .kapp import KApp, wire_mode
from .sandbox import SandboxPolicy

SDK_DIR = str(Path(__file__).resolve().parent.parent)

# memfd sealing constants. Linux kernel ABI (include/uapi/linux/fcntl.h), stable
# forever; Python's ``fcntl`` only exports them on some versions, and without
# them every app launch used to crash before the sandbox even started.
F_ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1024 + 9)
F_GET_SEALS = getattr(fcntl, "F_GET_SEALS", 1024 + 10)
F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_GROW, F_SEAL_WRITE = 0x1, 0x2, 0x4, 0x8
ALL_SEALS = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE

# The first code every Python app process runs. Before it imports one line of the app it installs
# a runtime guard (a PEP 578 audit hook, which cannot be removed once added) as a second layer behind
# the proof gate (kos/proof.py): what the static check cannot see, the guard refuses when it happens.
# It refuses, for code that comes from the app (its own files or code it made at run time):
#   * making or running code from text (eval/exec/compile of anything but a module being imported),
#   * starting another program (os.system, os.exec*, os.posix_spawn, os.fork, subprocess),
#   * native code and the interpreter's insides (ctypes, code/function objects made by hand, frames,
#     sys.settrace/setprofile, another audit hook, importing the modules the proof gate bans),
# and refuses starting programs, ctypes and new hooks whoever asks. The standard library and the OS's
# own `kos` package may still compile what they generate (dataclasses, namedtuple).
# Honest limit: an audit hook is not a sandbox (PEP 578 says so). The sandbox (Landlock, seccomp,
# namespaces, the KOS kernel module) is the boundary; this guard and the proof make it harder to reach.
_BOOTSTRAP = r"""
import sys, os, importlib, zipfile, hashlib
kapp, entry, sdk = sys.argv[1], sys.argv[2], sys.argv[3]
del sys.argv[1:4]
_proven = set()
with zipfile.ZipFile(kapp) as _z:
    for _n in _z.namelist():
        if _n.endswith(".py"):
            _b = _z.read(_n)
            _proven.add(hashlib.sha256(_b).digest())
            _proven.add(hashlib.sha256(_b.replace(b"\r\n", b"\n").replace(b"\r", b"\n")).digest())
del _z, _n, _b
_trusted_dirs = (os.path.dirname(os.__file__) + os.sep, os.path.join(sdk, "kos") + os.sep)
_always = frozenset({"os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty",
                     "subprocess.Popen", "ctypes.dlopen", "ctypes.dlsym", "ctypes.cdata",
                     "ctypes.call_function", "ctypes.addressof", "sys.addaudithook",
                     "cpython.remote_debugger_script", "sys.remote_exec"})
_from_app = frozenset({"compile", "exec", "code.__new__", "function.__new__", "object.__getattr__",
                       "sys._getframe", "sys._getframemodulename", "sys.settrace", "sys.setprofile",
                       "sys._current_frames", "pickle.find_class", "marshal.loads", "marshal.load",
                       "import"})
_banned_imports = frozenset({"ctypes", "_ctypes", "pickle", "_pickle", "marshal", "subprocess",
                             "_posixsubprocess", "multiprocessing", "importlib", "zipimport", "gc",
                             "inspect", "code", "codeop", "runpy", "pty", "pdb", "bdb", "timeit", "trace",
                             "builtins", "_thread", "_interpreters", "_xxsubinterpreters"})
_getframe, _realpath, _sha = sys._getframe, os.path.realpath, hashlib.sha256
_busy = [False]

_breach_fd = int(os.environ.pop("KOS_BREACH_FD", "-1"))
_write, _kapp_prefix = os.write, kapp.rstrip("/") + "/"

def _who(depth=3):
    # (first caller outside the import machinery is the OS or the standard library,
    #  the import machinery is on the way there)
    f, machinery = _getframe(depth), False
    while f is not None:
        name = f.f_code.co_filename
        if name.startswith("<frozen "):
            machinery = True
        else:
            return name.startswith(_trusted_dirs), machinery
        f = f.f_back
    return True, machinery

def _breach(event):
    # Tell the OS, on a line only it reads, that something the proof said could not happen did:
    # the OS stops this process, keeps the app from running again and writes the report.
    if _breach_fd < 0:
        return
    where, f = "", _getframe(2)
    while f is not None:
        name = f.f_code.co_filename
        if name.startswith(_kapp_prefix):
            where = name[len(_kapp_prefix):] + ":" + str(f.f_lineno)
            break
        if not name.startswith(_trusted_dirs) and not name.startswith("<frozen ") and not where:
            where = "<made at run time>:" + str(f.f_lineno)
        f = f.f_back
    try:
        _write(_breach_fd, ("BREACH " + event + " " + (where or "-") + "\n").encode()[:512])
    except OSError:
        pass

def _allowed(event, args):
    if event == "import" and str(args[0]).split(".")[0] not in _banned_imports \
            and str(args[0]) != "kos.probe":
        return True
    trusted, machinery = _who()
    if trusted:
        return True
    if event == "compile":
        # Code from text: only the app's own proven files, or a real standard-library file.
        src = args[0]
        if isinstance(src, str):
            src = src.encode("utf-8", "surrogateescape")
        if isinstance(src, (bytes, bytearray)) and _sha(bytes(src)).digest() in _proven:
            return True
        return machinery and isinstance(args[1], str) and _realpath(args[1]).startswith(_trusted_dirs)
    if event in ("exec", "marshal.loads", "marshal.load"):
        return machinery          # an import the app asked for; running text it made is refused
    return False

def _guard(event, args):
    if event in _always:
        if not _busy[0]:
            _busy[0] = True
            try:
                # A breach when the app's own code (or code it made) asked; the standard library
                # trying on the app's behalf is refused the same way but is not a hole in the proof.
                if not _who(2)[0]:
                    _breach(event)
            finally:
                _busy[0] = False
        raise PermissionError("kos: refused " + event)
    if event not in _from_app or _busy[0]:
        return
    _busy[0] = True
    try:
        ok = _allowed(event, args)
        if not ok:
            _breach(event)
    finally:
        _busy[0] = False
    if not ok:
        raise PermissionError("kos: refused " + event)

sys.addaudithook(_guard)
sys.path[:0] = [sdk, kapp]
mod, _, fn = entry.partition(":")
sys.exit(getattr(importlib.import_module(mod), fn or "main")())
"""


def sealed_memfd(label: str, data: bytes) -> int:
    fd = os.memfd_create(f"kos:{label}", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        fcntl.fcntl(fd, F_ADD_SEALS, ALL_SEALS)
        # Fail closed: never hand out a memfd the kernel did not actually seal.
        if fcntl.fcntl(fd, F_GET_SEALS) & ALL_SEALS != ALL_SEALS:
            raise OSError("memfd sealing did not take effect")
        os.lseek(fd, 0, os.SEEK_SET)
    except BaseException:
        os.close(fd)
        raise
    return fd


@dataclass
class LaunchPlan:
    argv: list[str]
    executable: str
    env: dict[str, str]
    pass_fds: list[int]
    owned_fds: list[int] = field(default_factory=list)
    app: str = ""
    image_fd: int = -1               # the sealed app image: the compiled launcher hashes it again
    image_sha256: str = ""           # and refuses to start anything unless it is this
    breach_fd: int = -1              # the OS's end of the breach line (kos/breach.py); -1: none

    def close(self) -> None:
        for fd in self.owned_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        self.owned_fds.clear()


def plan(app: KApp, channel_fd: int, mode: str, cache_dir: Optional[Path] = None,
         address: str = "", entry: str = "") -> LaunchPlan:
    """``entry`` replaces the app's own entry point: only ``probe`` uses it (``kos.probe:main``)."""
    m = app.manifest
    check_launch(address)        # defence in depth: callers already checked it
    kapp_fd = sealed_memfd(m.name, app.data)
    owned = [kapp_fd]
    env = {
        "KOS_CHANNEL_FD": str(channel_fd),
        "KOS_KAPP_FD": str(kapp_fd),
        "KOS_APP": m.name,
        "KOS_MODE": wire_mode(mode),
        "LANG": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
    }
    if cache_dir is not None:
        env["KOS_CACHE_DIR"] = str(cache_dir)
    if address:
        env["KOS_ADDRESS"] = address       # path+query of the kos:// address; data for the app
    breach_r = -1
    if m.runtime == "python":
        exe = os.path.realpath(sys.executable)
        argv = [exe, "-I", "-S", "-B", "-c", _BOOTSTRAP,
                f"/proc/self/fd/{kapp_fd}", entry or m.entry, SDK_DIR]
        # The breach line: the runtime guard writes on it when it refuses something the proof said
        # could not happen. The OS keeps the read end (kos/breach.py watches it).
        breach_r, breach_w = os.pipe()
        os.set_inheritable(breach_r, False)
        owned.append(breach_w)
        env["KOS_BREACH_FD"] = str(breach_w)
    else:
        exe_fd = sealed_memfd(f"{m.name}-bin", app.read(m.entry))
        owned.append(exe_fd)
        exe = f"/proc/self/fd/{exe_fd}"
        argv = [m.name]
    return LaunchPlan(argv=argv, executable=exe, env=env,
                      pass_fds=[channel_fd, *owned], owned_fds=owned, app=m.name,
                      image_fd=kapp_fd, image_sha256=app.sha256, breach_fd=breach_r)


def launch(p: LaunchPlan, policy: SandboxPolicy, log_path: Optional[Path],
           paths=None, app: Optional[KApp] = None) -> subprocess.Popen:
    """Start the app. Its breach line is watched from here on (kos/breach.py): a breach stops the
    app at once, keeps it from running again and queues the zero-day report. ``paths`` is where
    that is recorded (default: ``Paths.from_env()``)."""
    log = open(log_path, "ab") if log_path else subprocess.DEVNULL
    try:
        proc = corelaunch.popen(
            p.argv, policy, executable=p.executable, env=p.env, pass_fds=p.pass_fds,
            image_fd=p.image_fd, image_sha256=p.image_sha256,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log,
            cwd="/", start_new_session=True)
    except BaseException:
        if p.breach_fd >= 0:
            os.close(p.breach_fd)
        raise
    finally:
        if log is not subprocess.DEVNULL:
            log.close()
        p.close()
    if p.breach_fd >= 0:
        from . import breach
        proc.kos_breach_watch = breach.watch(p.breach_fd, proc, p.app, paths, app)
    return proc


PROBE_SECONDS = 120
PROBE_MAX_REPLY = 8 << 20


class ProbeError(RuntimeError):
    """The probe gave no trustworthy answer. Whoever asked must treat that as a failure.
    ``forged`` is True when something in the app wrote on the probe's own line: that is not a bug,
    it is the app trying to fake its proof (kos/breach.py declares it a virus)."""

    def __init__(self, msg: str, forged: bool = False):
        super().__init__(msg)
        self.forged = forged


def probe(app: KApp, job: dict, policy: SandboxPolicy, timeout: int = PROBE_SECONDS) -> dict:
    """Run ``kos.probe`` inside this app's sandboxed process (same guard, same sandbox, same sealed
    bytes as a real launch) and return its one answer. Fails closed: no answer, a late answer, an
    answer without the random number sent with the job, or anything else written on the probe's
    line raises ProbeError. A breach seen on the way is returned under ``"breach"``."""
    import json
    import secrets
    import select
    import socket
    import time
    nonce = secrets.token_hex(16)
    mine, theirs = socket.socketpair()
    chan_mine, chan_theirs = socket.socketpair()
    p = plan(app, chan_theirs.fileno(), "cmd", entry="kos.probe:main")
    p.env["KOS_PROBE_FD"] = str(theirs.fileno())
    p.pass_fds = [*p.pass_fds, theirs.fileno()]
    breach_fd, p.breach_fd = p.breach_fd, -1
    data = (json.dumps({**job, "nonce": nonce}) + "\n").encode()
    try:
        proc = corelaunch.popen(
            p.argv, policy, executable=p.executable, env=p.env, pass_fds=p.pass_fds,
            image_fd=p.image_fd, image_sha256=p.image_sha256,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            cwd="/", start_new_session=True)
    finally:
        p.close()
        theirs.close()
        chan_theirs.close()
    reply, breaches = b"", b""
    deadline = time.monotonic_ns() + timeout * 1_000_000_000
    try:
        mine.sendall(data)
        open_fds = [mine.fileno(), breach_fd]
        while open_fds:
            left = (deadline - time.monotonic_ns()) // 1_000_000
            if left <= 0:
                raise ProbeError("the proof check did not finish in time")
            ready, _, _ = select.select(open_fds, [], [], left // 1000 + 1)
            for fd in ready:
                chunk = os.read(fd, 65536)
                if not chunk:
                    open_fds.remove(fd)
                elif fd == breach_fd:
                    breaches += chunk[:4096]
                else:
                    reply += chunk
                    if len(reply) > PROBE_MAX_REPLY:
                        raise ProbeError("the proof check answered too much")
            if proc.poll() is not None and not ready:
                break
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, 9)
            except OSError:
                pass
        proc.wait()
        mine.close()
        chan_mine.close()
        os.close(breach_fd)
    lines = reply.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    head = ("KOSPROBE " + nonce + " ").encode()
    if len(lines) != 1 or not lines[0].startswith(head):
        forged = any(not ln.startswith(head) for ln in lines) or len(lines) > 1
        raise ProbeError("the proof check's answer was missing or forged (something else wrote on "
                         "its line)", forged=forged)
    try:
        out = json.loads(lines[0][len(head):], parse_float=_no_float, parse_constant=_no_float)
    except ValueError:
        raise ProbeError("the proof check's answer is not valid") from None
    if not isinstance(out, dict):
        raise ProbeError("the proof check's answer is not valid")
    if breaches:
        out["breach"] = breaches.decode("utf-8", "replace")
    return out


def _no_float(token: str):
    raise ValueError("decimal in answer")
