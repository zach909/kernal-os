"""Start a sandboxed app through ``kos-core``, the compiled part of the core (store/core/native).

The sandbox used to be built by Python code running between ``fork`` and ``exec``. Now this file only
writes down the facts (which paths, which limits, which image) in a sealed memory file; ``kos-core``,
about 700 lines of x86-64 assembly with no C library, checks every byte of them, hashes the app's
image again, confines itself and becomes the app. It has no way to skip a step. See launch.s for the
order and the format.

``popen`` waits until the sandbox is complete, so a failure is an exception here and never an app that
runs half confined: the launcher must say "complete" on a status pipe and then vanish into the app.
No answer is a failure.

Where ``kos-core`` is not built (another CPU, a tree nobody ran ``make`` in), the Python sandbox in
kos/sandbox.py does the same work and ``kos doctor`` says so. A file ``kos/corebin/required``, which
image/mkimage.sh writes, turns that fallback off.
"""

from __future__ import annotations

import fcntl
import os
import struct
import subprocess
from pathlib import Path

from .sandbox import SandboxError, SandboxPolicy

COREBIN = Path(__file__).resolve().parent.joinpath("corebin")

MAGIC = b"KOSLNCH1"
FLAG_NETWORK = 1
NO_IMAGE = 0xFFFFFFFF
# struct at offset 0 of the spec (launch.s): magic, length, flags, kernel id, status fd, 3 limits,
# image fd, rule count, image hash
HEAD = struct.Struct("<8sIIIIQQQII32s")
READ_TREE, READ_FILE, WRITE_FILE, CACHE_DIR, EXEC_DIR = 1, 2, 3, 4, 5
SEALS = 0xF                       # memfd: seal | shrink | grow | write (Linux ABI, see kos/loader.py)
F_ADD_SEALS = 1024 + 9

# launch.s STEP_*: what it was doing when it failed.
STEPS = {
    1: "read the launch spec",
    2: "check that the app image is sealed",
    3: "match the app image to the approved one",
    4: "find Landlock in this kernel",
    5: "confine the app in the KOS kernel",
    6: "drop root",
    7: "set no_new_privs",
    8: "make the app's own namespaces",
    9: "set the resource limits",
    10: "apply Landlock",
    11: "apply the seccomp filter",
    12: "start the program",
}


def binary() -> Path:
    return COREBIN.joinpath("kos-core")


def available() -> bool:
    return os.uname().machine == "x86_64" and os.access(binary(), os.X_OK)


def required() -> bool:
    return COREBIN.joinpath("required").exists()


def _string(text: str) -> bytes:
    raw = os.fsencode(text)
    return struct.pack("<I", len(raw)) + raw + b"\x00"


def spec(policy: SandboxPolicy, executable: str, status_fd: int, image_fd: int = -1,
         image_sha256: str = "") -> bytes:
    rules = [(READ_TREE, p) for p in policy.read_paths]
    rules += [(READ_FILE, p) for p in policy.ro_files]
    rules += [(WRITE_FILE, p) for p in policy.rw_files]
    rules += [(CACHE_DIR, p) for p in policy.rw_dirs]
    rules += [(EXEC_DIR, p) for p in policy.exec_dirs]
    body = _string(executable) + b"".join(struct.pack("<I", kind) + _string(p) for kind, p in rules)
    return HEAD.pack(
        MAGIC, HEAD.size + len(body), FLAG_NETWORK if policy.allow_network else 0,
        policy.kernel_app_id, status_fd,
        policy.max_open_files, policy.max_memory, policy.max_file_size,
        NO_IMAGE if image_fd < 0 else image_fd, len(rules),
        bytes.fromhex(image_sha256) if image_fd >= 0 else bytes(32)) + body


def _sealed(data: bytes) -> int:
    fd = os.memfd_create("kos:launch", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        while data:
            data = data[os.write(fd, data):]
        fcntl.fcntl(fd, F_ADD_SEALS, SEALS)
        os.lseek(fd, 0, os.SEEK_SET)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_all(fd: int) -> bytes:
    out = b""
    while True:
        chunk = os.read(fd, 64)
        if not chunk:
            return out
        out += chunk


def popen(argv: list[str], policy: SandboxPolicy, *, executable: str, env: dict,
          pass_fds=(), image_fd: int = -1, image_sha256: str = "", **kw) -> subprocess.Popen:
    """``subprocess.Popen`` for one app, confined by ``policy`` before its first instruction.
    Raises SandboxError, with nothing left running, if any part of the sandbox could not be applied."""
    unusual = policy.weak or not policy.seccomp      # development only: kos-core has no weaker mode
    if not available() or unusual:
        if required():
            raise SandboxError("this system starts apps only through kos-core, in full, and it cannot be used here")
        return subprocess.Popen(argv, executable=executable, env=env, pass_fds=pass_fds,
                                preexec_fn=policy.preexec(), **kw)
    policy.probe()
    status_r, status_w = os.pipe()
    spec_fd = -1
    try:
        spec_fd = _sealed(spec(policy, executable, status_w, image_fd, image_sha256))
        proc = subprocess.Popen(["kos-core", "launch", str(spec_fd), *argv], executable=str(binary()),
                                env=env, pass_fds=[*pass_fds, spec_fd, status_w], **kw)
    except BaseException:
        os.close(status_r)
        raise
    finally:
        os.close(status_w)
        if spec_fd >= 0:
            os.close(spec_fd)
    try:
        said = _read_all(status_r)
    finally:
        os.close(status_r)
    if said == bytes(8):
        return proc
    proc.kill()
    proc.wait()
    if len(said) in (8, 16):
        step, errno = struct.unpack("<II", said[-8:])
        raise SandboxError(f"the app was not started: could not {STEPS.get(step, 'finish the sandbox')} "
                           f"({os.strerror(errno)})")
    raise SandboxError("the app was not started: the launcher gave no answer")
