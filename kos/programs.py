"""The programs that are running now, for the Running Programs app (``programs.list`` and ``programs.stop``).

Read from the kernel's own files in /proc: the short name the kernel keeps (at most 15 letters), whose program it is,
how much memory it holds and how much processor time it used during one second. What a program was started *with* (its
command line, its environment, its open files) is never read: passwords and private file names end up there.

A stop goes to one exact program. The kernel hands out a number again after its program ends, so a stop names the
number *and* the moment the program started, holds the program with a pidfd while the owner is asked, and signals
through that: it can not reach another program that got the same number meanwhile.

Whole numbers only: ``cpu`` is tenths of a percent of one processor (1000 is one processor, fully busy).
Nothing here asks for the password: the caller (kos/services.py) does.
"""

from __future__ import annotations

import os
import signal
import time
from typing import Optional

MAX_PROGRAMS = 1000
SAMPLE_S = 1
KERNEL = 2                      # kthreadd: every thread of the kernel itself is its child


class ProgramsError(Exception):
    """A refusal with a reason the app may show."""


def _stat(root: str, pid: int) -> Optional[dict]:
    """One program's /proc/N/stat, or None when it is gone. The name may hold spaces and brackets: the last ')' ends it."""
    try:
        with open(os.path.join(root, "proc", str(pid), "stat"), "rb") as f:
            raw = f.read(4096)
            owner = os.fstat(f.fileno()).st_uid
        name, rest = raw[raw.index(b"(") + 1:raw.rindex(b")")], raw[raw.rindex(b")") + 1:].split()
        return {"pid": pid, "name": name.decode("utf-8", "replace"), "state": rest[0].decode("ascii", "replace"),
                "parent": int(rest[1]), "ticks": int(rest[11]) + int(rest[12]), "started": int(rest[19]),
                "pages": int(rest[21]), "uid": owner}
    except (OSError, ValueError, IndexError):
        return None


def _all(root: str) -> dict[int, dict]:
    found = (_stat(root, int(n)) for n in os.listdir(os.path.join(root, "proc")) if n.isdecimal())
    return {s["pid"]: s for s in found if s}


def _kernel_own(s: dict) -> bool:
    return s["pid"] == KERNEL or s["parent"] == KERNEL


def read(root: str = "/", wait=time.sleep) -> dict:
    """Every program, the largest first. Takes ``SAMPLE_S`` seconds: processor use is what changed between two looks."""
    from .textfile import _name
    hz, page = os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE")
    before, t0 = _all(root), time.monotonic_ns()
    wait(SAMPLE_S)
    now, ns = _all(root), max(1, time.monotonic_ns() - t0)
    rows = []
    for s in now.values():
        if _kernel_own(s):
            continue
        old = before.get(s["pid"])
        used = max(0, s["ticks"] - old["ticks"]) if old and old["started"] == s["started"] else 0
        rows.append({"pid": s["pid"], "started": s["started"], "name": s["name"], "user": _name("user", s["uid"]),
                     "state": s["state"], "memory": s["pages"] * page, "cpu": used * 1000 * 10 ** 9 // (hz * ns)})
    rows.sort(key=lambda r: (-r["memory"], r["pid"]))
    return {"programs": rows[:MAX_PROGRAMS], "count": len(rows), "kernel": len(now) - len(rows),
            "processors": os.cpu_count() or 1}


def _holding_this_up(root: str = "/") -> set[int]:
    """This program and everything it was started from: the session, the login, up to the first program."""
    out, pid = set(), os.getpid()
    while pid > 0 and pid not in out:
        out.add(pid)
        s = _stat(root, pid)
        pid = s["parent"] if s else 0
    return out


class Held:
    """One running program, held so that its number can not come to mean another. Use as a context manager."""

    def __init__(self, pid: int, started: int):
        if pid == 1:
            raise ProgramsError("that is the first program: stopping it stops the computer")
        try:
            self.fd = os.pidfd_open(pid)
        except OSError:
            raise ProgramsError("that program is not running any more") from None
        try:
            s = _stat("/", pid)
            if s is None or s["started"] != started:
                raise ProgramsError("that program is not running any more")
            if _kernel_own(s):
                raise ProgramsError("that is a part of the kernel, not a program")
            if pid in _holding_this_up():
                raise ProgramsError("KOS itself is running in that program: leave it with `kos close` or by logging out")
        except BaseException:
            os.close(self.fd)
            raise
        self.pid, self.name = pid, s["name"]

    def __enter__(self): return self

    def __exit__(self, *_): os.close(self.fd)

    def stop(self, force: bool) -> bool:
        """Ask it to end, or (``force``) end it. True when it has ended within two seconds."""
        import select
        try:
            signal.pidfd_send_signal(self.fd, signal.SIGKILL if force else signal.SIGTERM)
        except ProcessLookupError:
            return True
        except PermissionError:
            raise ProgramsError("that program belongs to another user, so KOS may not stop it") from None
        ended = select.poll()
        ended.register(self.fd, select.POLLIN)
        return bool(ended.poll(2000))
