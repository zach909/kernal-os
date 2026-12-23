"""What an app sent, read by ``kos-core messages`` (store/core/native/messages.s) instead of by Python.

One helper process per connection. It enters strict seccomp before it reads its first byte, so all it
can ever do is read, write and exit: a hostile message that found a bug in it would be stuck there.
It gives back a message built anew from the values it accepted, never the app's own bytes. Drawing,
log and exit messages come back checked in full. For ``request``, ``vault`` and ``service`` it has
settled that the JSON is sound, and kos/protocol.py still checks what they ask for.

If the helper is missing, dies or answers nonsense, the message is refused (``WireError``). Where
``kos-core`` is not built, kos/protocol.py does all of it, unless ``kos/corebin/required`` forbids that.
"""

from __future__ import annotations

import json
import os
import struct
import subprocess

from . import corelaunch

MAX_MESSAGE = 1 << 20
MODES = {"": 0, "tui": 1, "text": 2, "graphical": 3, "chars": 4, "cmd": 5}
CHECKED, REBUILT, BAD_JSON = 0, 1, 2
# messages.s S_*: why a message was refused
WHY = {
    2: "app sent invalid JSON",
    3: "message must be an object with a 'cmd'",
    4: "cmd mode has no drawing surface; use log",
    5: "that command is not allowed in this mode",
    6: "screen.lines must be a list of at most 500 strings",
    7: "expected a string",
    8: "frame.ops must be a list of at most 5000 ops",
    9: "bad draw op",
    10: "expected a color like '#1e90ff'",
    11: "expected an integer in range",
}


class WireError(Exception):
    pass


class Checked(dict):
    """A drawing, log or exit message kos-core checked in full, for the session mode in ``mode``.
    Only ``Reader`` makes one; an app's JSON can only ever become a plain dict."""
    mode = ""


class Refused:
    """Stands in for a message that was sound JSON but broke the protocol, so that it is refused in its
    turn, after the good messages before it."""

    def __init__(self, why: str):
        self.why = why


def available() -> bool:
    if corelaunch.available():
        return True
    if corelaunch.required():
        raise WireError("this system reads app messages only with kos-core, and it is missing")
    return False


class Reader:
    def __init__(self):
        self._proc = None
        self._pid = 0

    def _start(self) -> None:
        self._proc = subprocess.Popen(["kos-core", "messages"], executable=str(corelaunch.binary()), env={}, bufsize=0,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      cwd="/", start_new_session=True)
        self._pid = os.getpid()

    def _read(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            chunk = self._proc.stdout.read(n - len(out))
            if not chunk:
                raise WireError("the message checker stopped")
            out += chunk
        return bytes(out)

    def check(self, line: bytes, mode: str = ""):
        """One line from an app: a Checked, a plain dict/list/... still to be validated, or a Refused.
        WireError if it is not JSON or could not be checked."""
        if len(line) > MAX_MESSAGE:
            raise WireError("app sent an oversized message")
        if self._proc is None or self._pid != os.getpid():     # never share one helper across a fork
            self._start()
        try:
            data = memoryview(struct.pack("<II", len(line), MODES.get(mode, 0)) + line)
            while data:
                data = data[self._proc.stdin.write(data):]
            status, size = struct.unpack("<II", self._read(8))
            if size > 6 * MAX_MESSAGE + 65536:
                raise WireError("the message checker gave a wrong answer")
            answer = self._read(size)
        except BaseException as e:             # also Ctrl-C half way: the next answer would be the wrong one
            self.close()
            if isinstance(e, OSError):
                raise WireError("the message checker stopped") from None
            raise
        if status == BAD_JSON:
            raise WireError(WHY[BAD_JSON])
        if status in WHY:
            return Refused(WHY[status])
        if status == REBUILT:
            return json.loads(answer)
        if status != CHECKED:
            self.close()
            raise WireError("the message checker gave a wrong answer")
        msg = Checked(json.loads(answer))
        msg.mode = mode
        return msg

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
