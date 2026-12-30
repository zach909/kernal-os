"""A long-running ``kos-core`` helper process and the pipe to it: send some bytes, read an answer.

The helpers (``kos-core messages``, ``kos-core draw``) enter strict seccomp before their first request,
so all they can do is read, write and exit. Anything that goes wrong here ends the helper: after half
an exchange the next answer would be the wrong one.
"""

from __future__ import annotations

import os
import subprocess

from . import corelaunch


class Helper:
    Error: type = RuntimeError             # what a dead or lying helper raises
    STOPPED = "a kos-core helper stopped"

    def __init__(self):
        self._proc = None
        self._pid = 0

    def _start(self, *args: str, pass_fds=(), console: bool = False,
               with_us: bool = False) -> None:
        """``console``: it must be able to ask something of our terminal, so it stays in our session. Either way
        the Ctrl-C of a terminal does not reach it. ``with_us``: it is stopped and goes on with us (Ctrl-Z), and
        ignores Ctrl-C by itself."""
        where = {} if with_us else {"process_group": 0} if console else {"start_new_session": True}
        self._proc = subprocess.Popen(["kos-core", *args], executable=str(corelaunch.binary()), env={}, bufsize=0,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      cwd="/", pass_fds=pass_fds, **where)
        self._pid = os.getpid()

    def _running(self) -> bool:
        """Is there a helper, and is it ours? One helper is never shared across a fork."""
        return self._proc is not None and self._pid == os.getpid()

    def _read(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            chunk = self._proc.stdout.read(n - len(out))
            if not chunk:
                raise self.Error(self.STOPPED)
            out += chunk
        return bytes(out)

    def _exchange(self, request: bytes, answer):
        """Send ``request``, then return ``answer()``, which reads the reply with ``_read``."""
        try:
            data = memoryview(request)
            while data:
                data = data[self._proc.stdin.write(data):]
            return answer()
        except BaseException as e:             # also Ctrl-C half way
            self.close()
            if isinstance(e, OSError):
                raise self.Error(self.STOPPED) from None
            raise

    def _finish(self, last: bytes, seconds: int) -> int:
        """Send a last request and let the helper end by itself, or end it when the time is up. Its status, 0 if
        all is well. Only closing the pipes would not do: a child of ours may still have them."""
        proc = self._proc
        try:
            proc.stdin.write(last)
        except OSError:
            pass
        for pipe in (proc.stdin, proc.stdout):
            pipe.close()
        try:
            return proc.wait(seconds)
        except subprocess.TimeoutExpired:
            proc.kill()
            return proc.wait()

    def close(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        for pipe in (proc.stdin, proc.stdout):
            try:
                pipe.close()
            except OSError:
                pass
        if self._pid == os.getpid():
            proc.kill()
            proc.wait()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass
