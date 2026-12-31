"""Making and checking the seal of an app, done by ``kos-core`` (store/core/native/check.s). The password check is in corekeys.py.

This file only writes the question down and reads the answer. The HMAC and the comparison happen in the
compiled program, which answers yes or no; "could not tell" is an error and never a yes. Where
``kos-core`` is not built the same work is done here with hashlib and hmac, unless
``kos/corebin/required`` says this system has no fallback (kos/corelaunch.py).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
import subprocess

from . import corelaunch

SEAL_HEAD = struct.Struct("<8sII32s32sII")
MAX_LABEL = 1024


class CheckError(RuntimeError):
    """The check could not be made. Never means yes."""


def _native() -> bool:
    if corelaunch.available():
        return True
    if corelaunch.required():
        raise CheckError("this system checks passwords and seals only with kos-core, and it is missing")
    return False


def _ask(args: list[str], request: bytes, pass_fds=()) -> tuple[bool, bytes]:
    r = subprocess.run(["kos-core", *args], executable=str(corelaunch.binary()), input=request, env={},
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, pass_fds=pass_fds, close_fds=True)
    if r.returncode not in (0, 1):
        raise CheckError("kos-core could not make the check")
    return r.returncode == 0, r.stdout


def make_seal(key: bytes, name: str, version: str, sha256_hex: str) -> str:
    """The seal of the app with this SHA-256, as ``name`` ``version``."""
    raw_name, raw_version, digest = name.encode(), version.encode(), bytes.fromhex(sha256_hex)
    if len(digest) != 32 or max(len(raw_name), len(raw_version)) > MAX_LABEL:
        raise CheckError("that app cannot be sealed")
    if not _native():
        from .kapp import compute_seal
        return compute_seal(key, name, version, digest.hex())
    ok, seal = _ask(["seal", "make"], SEAL_HEAD.pack(b"KOSSEAL1", SEAL_HEAD.size + len(raw_name) + len(raw_version), 0, key,
                                                     digest, len(raw_name), len(raw_version)) + raw_name + raw_version)
    if not ok or len(seal) != 64:
        raise CheckError("kos-core could not make the seal")
    return seal.decode("ascii")


def seal_ok(key: bytes, name, version, data: bytes, seal) -> bool:
    """Is ``data`` the app that was sealed as ``name`` ``version``? Anything malformed is a no: the name,
    version and seal come from a file on disk."""
    try:
        name, version, want = name.encode(), version.encode(), bytes.fromhex(seal)
    except (AttributeError, TypeError, ValueError):
        return False
    if len(want) != 32 or seal != want.hex() or max(len(name), len(version)) > MAX_LABEL:
        return False
    if not _native():
        from .kapp import compute_seal
        digest = hashlib.sha256(data).hexdigest()
        return hmac.compare_digest(compute_seal(key, name.decode(), version.decode(), digest), seal)
    fd = corelaunch._sealed(data)
    try:
        return _ask(["seal", str(fd)], SEAL_HEAD.pack(b"KOSSEAL1", SEAL_HEAD.size + len(name) + len(version), 0,
                                                      key, want, len(name), len(version)) + name + version, [fd])[0]
    finally:
        os.close(fd)
