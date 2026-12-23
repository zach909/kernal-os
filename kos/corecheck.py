"""The password check and the app seal check, done by ``kos-core`` (store/core/native/check.s).

This file only writes the question down and reads the answer. The key derivation (scrypt), the HMACs
and the comparison happen in the compiled program, which answers yes or no; "could not tell" is an
error and never a yes. Where ``kos-core`` is not built the same work is done here with hashlib and
hmac, unless ``kos/corebin/required`` says this system has no fallback (kos/corelaunch.py).

What this does not change yet: Python still holds the typed password, and the master key comes back
to Python on a yes, because the rest of the core derives its other keys from it here.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
import subprocess
from typing import Optional

from . import corelaunch

PASS_HEAD = struct.Struct("<8sIIQIIII32s32s")
SEAL_HEAD = struct.Struct("<8sII32s32sII")
CHIP, VERIFY = 1, 2
MAX_PASSWORD, MAX_LABEL = 65536, 1024
MIX_LABEL, VERIFIER_LABEL = b"kos:chip:v1:", b"kos:v1:verifier"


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


def master_key(password: bytes, salt: bytes, n: int, r: int, p: int, chip_secret: Optional[bytes] = None,
               verifier: Optional[bytes] = None) -> Optional[bytearray]:
    """The master key this password gives. With ``verifier``: only if it matches, else None."""
    for secret in (chip_secret, verifier):
        if secret is not None and len(secret) != 32:
            raise CheckError("a stored secret has the wrong length")
    if not _native():
        maxmem = 256 * r * n * max(1, p) + (1 << 24)
        key = hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=32)
        if chip_secret is not None:
            key = hmac.new(chip_secret, MIX_LABEL + key, hashlib.sha256).digest()
        if verifier is not None and not hmac.compare_digest(
                hmac.new(key, VERIFIER_LABEL, hashlib.sha256).digest(), verifier):
            return None
        return bytearray(key)
    if len(password) > MAX_PASSWORD:
        raise CheckError("that password is too long")
    try:
        head = PASS_HEAD.pack(b"KOSPASS1", PASS_HEAD.size + len(salt) + len(password),
                              (CHIP if chip_secret is not None else 0) | (VERIFY if verifier is not None else 0),
                              n, r, p, len(salt), len(password), chip_secret or bytes(32), verifier or bytes(32))
    except struct.error:
        raise CheckError("the password settings are not valid") from None
    yes, key = _ask(["password"], head + salt + bytes(password))
    if not yes:
        return None
    if len(key) != 32:
        raise CheckError("kos-core gave no key")
    return bytearray(key)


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
