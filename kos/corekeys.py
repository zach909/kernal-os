"""A typed password and the master key it gives, held by ``kos-core keys`` (store/core/native/keys.s).

A :class:`Keys` is one hold on such a master key. The compiled program reads the password from the
terminal itself, runs scrypt, checks the verifier and keeps the key; what comes back here is yes or no,
the length of what was typed, and keys derived from the master under a label. There is no request that
returns the password or the master key. ``share`` gives a second, independent hold on the same key,
``wipe`` lets go of one, and the program ends with the last.

A password that was not typed on a terminal (inside an app's screen, where the OS draws the box and reads
the keyboard itself, kos/session.py) is handed over with ``put``, so it has been in this process before.

Where ``kos-core`` is not built, ``PythonKeys`` does the same in this process, unless
``kos/corebin/required`` says this system has no fallback (kos/corelaunch.py).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
import subprocess
import threading
from typing import Optional

from . import corecheck, corelaunch
from .corecheck import CheckError
from .prompt import read_line
from .secret import SecretBytes

MAX_PASSWORD, MAX_LABEL, MAX_SALT = 65536, 1024, 1024
LABEL = b"kos:v1:"
MIX_LABEL, VERIFIER_LABEL = b"kos:chip:v1:", "verifier"
WRAP_LABEL, ADMIN_VERIFIER_LABEL = "admin-wrap", "admin-verifier"
PUT, READ, SAME, DERIVE, ADMIN_OPEN, ADMIN_WRAP, SUBKEY, SHARE, CANCEL = range(1, 10)
YES, NO, FULL, TERMINAL, STOPPED = range(5)
CHIP, VERIFY = 1, 2
HEAD = struct.Struct("<II")
SETTINGS = struct.Struct("<IIQIIII32s32s32s")


def hold() -> "Keys":
    """An empty :class:`Keys`, ready for a password."""
    return NativeKeys() if corecheck._native() else PythonKeys()


class Keys:
    """One hold on a master key. False until there is one, and after ``wipe``."""

    typed = 0                               # length of the password in slot 0

    def put(self, password: bytes, slot: int = 0) -> int:
        raise NotImplementedError

    def read(self, fd: int, slot: int = 0) -> Optional[int]:
        """Read a password from the terminal ``fd``: its length, or None if the person cancelled. The caller
        turns the echo off (kos/prompt.py)."""
        raise NotImplementedError

    def same(self) -> bool:
        """Are the passwords in slots 0 and 1 the same?"""
        raise NotImplementedError

    def derive(self, salt: bytes, n: int, r: int, p: int, chip_secret: Optional[bytes] = None,
               verifier: Optional[bytes] = None) -> bool:
        """Make the master key from the password in slot 0. With ``verifier``: only if it matches, else False
        and the password stays, for ``admin_open``."""
        raise NotImplementedError

    def admin_open(self, salt: bytes, n: int, r: int, p: int, verifier: bytes, wrapped: bytes) -> bool:
        """Slot 0 as the administrator's password: does it unwrap the master key? (kos/adminslot.py)"""
        raise NotImplementedError

    def admin_wrap(self, salt: bytes, n: int, r: int, p: int) -> tuple[bytes, bytes]:
        """Wrap this master key under the password in slot 0: (verifier, wrapped master)."""
        raise NotImplementedError

    def subkey(self, label: str) -> bytes:
        raise NotImplementedError

    def share(self, chip_secret: Optional[bytes] = None) -> "Keys":
        """Another hold on this master key, or on the one it gives mixed with a chip's secret (kos/chip.py)."""
        raise NotImplementedError

    def adopt(self) -> None:
        """In a forked child: this hold is the child's now. The parent calls ``hand_over``."""

    def hand_over(self) -> None:
        self.wipe()

    def fileno(self) -> int:
        return -1

    def wipe(self) -> None:
        raise NotImplementedError

    def __bool__(self) -> bool:
        raise NotImplementedError

    def __enter__(self) -> "Keys":
        return self

    def __exit__(self, *exc) -> None:
        self.wipe()

    def __del__(self) -> None:
        try:
            self.wipe()
        except Exception:
            pass

    def __repr__(self) -> str:
        return "<Keys redacted>"


def _password(password: bytes) -> bytes:
    if len(password) > MAX_PASSWORD:
        raise CheckError("that password is too long")
    return password


def _label(label: str) -> bytes:
    raw = label.encode()
    if len(raw) > MAX_LABEL:
        raise CheckError("that key label is too long")
    return raw


def _check_settings(salt: bytes, n: int, r: int, p: int, *secrets) -> None:
    """The limits of keys.s, so that a damaged settings file is refused with a reason."""
    if any(s is not None and len(s) != 32 for s in secrets):
        raise CheckError("a stored secret has the wrong length")
    if not (len(salt) <= MAX_SALT and 2 <= n < 1 << 32 and not n & (n - 1) and 1 <= r <= 64 and 1 <= p <= 16
            and 128 * n * r <= 1 << 32):
        raise CheckError("the password settings are not valid")


class _Program:
    """The running ``kos-core keys``, for whoever started it: it has to be waited for when it ends."""

    def __init__(self, sock: socket.socket):
        self.pid, self.holds, self.shared_out = os.getpid(), 1, False
        self.lock = threading.Lock()
        # In the caller's own session and process group, so that Ctrl-Z stops both and a prompt in the
        # background cannot take the shell's input. It ignores Ctrl-C itself.
        self.proc = subprocess.Popen(["kos-core", "keys"], executable=str(corelaunch.binary()), env={}, cwd="/",
                                     stdin=sock, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def one_more(self) -> None:
        with self.lock:
            self.holds += 1

    def let_go(self) -> None:
        if self.pid != os.getpid():
            return
        with self.lock:
            self.holds -= 1
            if self.holds:
                return
        if self.shared_out:                 # another process holds it: it ends when that one lets go
            self.proc.poll()
            return
        try:
            self.proc.wait(timeout=1)
        except subprocess.TimeoutExpired:   # in the middle of a derivation nobody waits for
            self.proc.kill()
            self.proc.wait()


class NativeKeys(Keys):
    def __init__(self, sock: Optional[socket.socket] = None, program: Optional[_Program] = None):
        self._sock, self._program, self._pid = sock, program, os.getpid()
        self._lock = threading.Lock()
        self._has = sock is not None
        if sock is not None:
            return
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            self._program = _Program(theirs)
        except BaseException:
            ours.close()
            raise
        finally:
            theirs.close()
        self._sock = ours

    # -- one request, one answer
    def _send(self, what: int, body: bytes = b"", fds=()) -> None:
        packet = HEAD.pack(what, HEAD.size + len(body)) + body
        if fds:
            socket.send_fds(self._sock, [packet], fds)
        else:
            self._sock.send(packet)

    def _receive(self) -> tuple[int, int, bytes]:
        answer = self._sock.recv(4096)
        if len(answer) < HEAD.size:
            raise CheckError("kos-core keys stopped")
        return (*HEAD.unpack_from(answer), answer[HEAD.size:])

    def _ask(self, what: int, body: bytes = b"", fds=(), size: int = 0) -> tuple[int, int, bytes]:
        with self._lock:
            if self._sock is None:
                raise CheckError("the key has been wiped")
            try:
                self._send(what, body, fds)
                status, value, data = self._receive()
                if len(data) != (size if status == YES else 0) or status > TERMINAL:
                    raise CheckError("kos-core keys gave a wrong answer")
                return status, value, data
            except BaseException as e:      # after half an exchange the next answer would be the wrong one
                if what == READ and isinstance(e, KeyboardInterrupt) and self._cancelled():
                    raise
                self.wipe()
                if isinstance(e, OSError):
                    raise CheckError("kos-core keys stopped") from None
                raise

    def _cancelled(self) -> bool:
        """Stop a read that is waiting for the person. False if that did not work."""
        try:
            self._send(CANCEL)
            while self._receive()[0] != STOPPED:
                pass
            return True
        except BaseException:
            return False

    # -- the password
    def put(self, password: bytes, slot: int = 0) -> int:
        self._ask(PUT, struct.pack("<I", slot) + _password(password))
        if slot == 0:
            self.typed = len(password)
        return len(password)

    def read(self, fd: int, slot: int = 0) -> Optional[int]:
        status, value, _ = self._ask(READ, struct.pack("<I", slot), [fd])
        if status == TERMINAL:
            raise OSError(value, os.strerror(value))
        if slot == 0:
            self.typed = value
        return value if status == YES else None

    def same(self) -> bool:
        return self._ask(SAME)[0] == YES

    # -- the master key
    def _derive(self, what: int, flags: int, salt, n, r, p, chip_secret, verifier, wrapped, size=0):
        _check_settings(salt, n, r, p, chip_secret, verifier, wrapped)
        none = bytes(32)
        return self._ask(what, SETTINGS.pack(0, flags, n, r, p, len(salt), 0, chip_secret or none, verifier or none,
                                             wrapped or none) + salt, size=size)

    def _took(self, yes: bool) -> bool:
        if yes:
            self._has, self.typed = True, 0
        return yes

    def derive(self, salt, n, r, p, chip_secret=None, verifier=None) -> bool:
        flags = (CHIP if chip_secret is not None else 0) | (VERIFY if verifier is not None else 0)
        return self._took(self._derive(DERIVE, flags, salt, n, r, p, chip_secret, verifier, None)[0] == YES)

    def admin_open(self, salt, n, r, p, verifier, wrapped) -> bool:
        return self._took(self._derive(ADMIN_OPEN, 0, salt, n, r, p, None, verifier, wrapped)[0] == YES)

    def admin_wrap(self, salt, n, r, p) -> tuple[bytes, bytes]:
        data = self._derive(ADMIN_WRAP, 0, salt, n, r, p, None, None, None, 64)[2]
        self.typed = 0
        return data[:32], data[32:]

    def subkey(self, label: str) -> bytes:
        return self._ask(SUBKEY, _label(label), size=32)[2]

    def share(self, chip_secret=None) -> Keys:
        if chip_secret is not None and len(chip_secret) != 32:
            raise CheckError("a stored secret has the wrong length")
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            status = self._ask(SHARE, chip_secret or b"", [theirs.fileno()])[0]
            if status != YES:
                raise CheckError("too many grants are open at once")
        except BaseException:
            ours.close()
            raise
        finally:
            theirs.close()
        if self._program is not None:
            self._program.one_more()
        return NativeKeys(ours, self._program)

    # -- letting go
    def adopt(self) -> None:
        self._pid, self._program = os.getpid(), None

    def hand_over(self) -> None:
        if self._program is not None:
            self._program.shared_out = True
        self._close(shut=False)

    def fileno(self) -> int:
        return -1 if self._sock is None else self._sock.fileno()

    def wipe(self) -> None:
        self._close(shut=self._pid == os.getpid())      # a forked child's copy must not end its parent's

    def _close(self, shut: bool) -> None:
        sock, self._sock = getattr(self, "_sock", None), None
        if sock is None:
            return
        self._has, self.typed = False, 0
        if shut:
            try:
                sock.shutdown(socket.SHUT_RDWR)         # also ends it where a forked child still has a copy
            except OSError:
                pass
        sock.close()
        if self._program is not None:
            self._program.let_go()

    def __bool__(self) -> bool:
        return self._has


class PythonKeys(Keys):
    def __init__(self, master: Optional[SecretBytes] = None):
        self._slots: list[Optional[SecretBytes]] = [None, None]
        self._master = master

    def put(self, password: bytes, slot: int = 0) -> int:
        self._forget(slot)
        self._slots[slot] = SecretBytes(_password(password))
        if slot == 0:
            self.typed = len(password)
        return len(password)

    def read(self, fd: int, slot: int = 0) -> Optional[int]:
        self._forget(slot)
        line = read_line(fd)
        return None if line is None else self.put(line, slot)

    def _forget(self, *slots: int) -> None:
        for slot in slots:
            if self._slots[slot] is not None:
                self._slots[slot].wipe()
            self._slots[slot] = None
        if 0 in slots:
            self.typed = 0

    def _typed(self, slot: int) -> bytes:
        held = self._slots[slot]
        if held is None:
            raise CheckError("no password was typed")
        return bytes(held.raw) if held else b""

    def same(self) -> bool:
        return hmac.compare_digest(self._typed(0), self._typed(1))

    def _scrypt(self, salt, n, r, p, *secrets) -> bytes:
        _check_settings(salt, n, r, p, *secrets)
        return hashlib.scrypt(self._typed(0), salt=salt, n=n, r=r, p=p, maxmem=256 * r * n * p + (1 << 24), dklen=32)

    def _take(self, key: bytes) -> bool:
        if self._master is not None:
            self._master.wipe()
        self._master = SecretBytes(key)
        self._forget(0, 1)
        return True

    def derive(self, salt, n, r, p, chip_secret=None, verifier=None) -> bool:
        key = self._scrypt(salt, n, r, p, chip_secret, verifier)
        if chip_secret is not None:
            key = _hmac(chip_secret, MIX_LABEL + key)
        if verifier is not None and not hmac.compare_digest(_hmac(key, LABEL + VERIFIER_LABEL.encode()), verifier):
            return False
        return self._take(key)

    def admin_open(self, salt, n, r, p, verifier, wrapped) -> bool:
        slot = self._scrypt(salt, n, r, p, verifier, wrapped)
        if not hmac.compare_digest(_hmac(slot, LABEL + ADMIN_VERIFIER_LABEL.encode()), verifier):
            return False
        return self._take(_xor(wrapped, _hmac(slot, LABEL + WRAP_LABEL.encode())))

    def admin_wrap(self, salt, n, r, p) -> tuple[bytes, bytes]:
        master = self._key()
        slot = self._scrypt(salt, n, r, p)
        self._forget(0, 1)
        return (_hmac(slot, LABEL + ADMIN_VERIFIER_LABEL.encode()),
                _xor(master, _hmac(slot, LABEL + WRAP_LABEL.encode())))

    def _key(self) -> bytes:
        if not self:
            raise CheckError("the key has been wiped")
        return bytes(self._master.raw)

    def subkey(self, label: str) -> bytes:
        return _hmac(self._key(), LABEL + _label(label))

    def share(self, chip_secret=None) -> Keys:
        if chip_secret is not None and len(chip_secret) != 32:
            raise CheckError("a stored secret has the wrong length")
        key = self._key()
        return PythonKeys(SecretBytes(key if chip_secret is None else _hmac(chip_secret, MIX_LABEL + key)))

    def adopt(self) -> None:
        old, self._master = self._master, SecretBytes(self._key())      # locked memory is not locked after a fork
        old.wipe()

    def wipe(self) -> None:
        if hasattr(self, "_master"):
            self._forget(0, 1)
            if self._master is not None:
                self._master.wipe()

    def __bool__(self) -> bool:
        return bool(self._master)


def _hmac(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))
