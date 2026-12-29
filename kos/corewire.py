"""What an app sent, read by ``kos-core messages`` (store/core/native/messages.s) instead of by Python.

One helper process per connection. It enters strict seccomp before it reads its first byte, so all it
can ever do is read, write and exit: a hostile message that found a bug in it would be stuck there.
It gives back a message built anew from the values it accepted, never the app's own bytes, and checked in
full: what is drawn, and every field of a ``request``, ``vault`` or ``service`` (asks.s). Whether this app may
have what it asks for is decided afterwards, by the OS, with the password.

If the helper is missing, dies or answers nonsense, the message is refused (``WireError``). Where
``kos-core`` is not built, kos/protocol.py does all of it, unless ``kos/corebin/required`` forbids that.
"""

from __future__ import annotations

import json
import struct

from . import corelaunch
from .corehelper import Helper
from .servicespec import SPECS, SpecError

MAX_MESSAGE = 1 << 20
MODES = {"": 0, "tui": 1, "text": 2, "graphical": 3, "chars": 4, "cmd": 5}
CHECKED, REBUILT, BAD_JSON = 0, 1, 2
# messages.s and asks.s S_*: why a message was refused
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
    12: "unknown request",
    13: "request.app must be an app name",
    14: "request.mode must be tui, text, graphical, chars or cmd",
    15: "request.address is not an address (or an app was named as well)",
    16: "request.command must be a command name",
    17: "request.admin must be true or false",
    18: "request.id must be an open instance id",
    19: "the request has a field it does not take",
    20: "request.ask takes text, context and source, and not too long",
    21: "request.topic must be mouse, keyboard or display",
    22: "request.text must be text of at most 10000 characters",
    23: "request.path must be an absolute file path",
    24: "request.text must be valid text of at most 200000 characters",
    25: "request.path must be a file or folder path",
    26: "request.id must be a backup item id",
    27: "vault.op must be put, get, list, delete or spaces",
    28: "vault.id must be a whole number from 0 to 2147483648",
    29: "vault.space must be a plain space name (and not used with 'spaces')",
    30: "vault.command must be a plain command name",
    31: "vault.store must be cookies or passwords (not used with 'space' or 'spaces')",
    32: "vault.key must be a plain lowercase name",
    33: "vault.value must be text of at most 400000 characters",
    34: "service.name is not a service",
    35: "service.id must be a whole number from 0 to 2147483648",
    36: "service.args: args must be an object",
}
UNKNOWN_ARG, MISSING_ARG, BAD_ARG = 37, 38, 39          # with which argument << 8 and which service << 16


class WireError(Exception):
    pass


def _why(status: int) -> str | None:
    """The words for a refusal, or None when it is not one."""
    kind, which, service = status & 0xFF, status >> 8 & 0xFF, status >> 16
    if kind not in (UNKNOWN_ARG, MISSING_ARG, BAD_ARG):
        return WHY.get(status)
    if service >= len(SPECS):
        return None
    name, spec = list(SPECS.items())[service]
    if kind == UNKNOWN_ARG:
        return f"service.args: {name} has no such argument"
    if which >= len(spec.args):
        return None
    key, arg = list(spec.args.items())[which]
    if kind == MISSING_ARG:
        return f"service.args: {name} needs {key!r}"
    try:
        arg.check(key, None)                            # nothing is ever allowed to be None: this has the words
    except SpecError as e:
        return f"service.args: {e}"
    return None


class Checked(dict):
    """A message kos-core checked in full, for the session mode in ``mode``.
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


class Reader(Helper):
    Error = WireError
    STOPPED = "the message checker stopped"

    def _answer(self) -> tuple[int, bytes]:
        status, size = struct.unpack("<II", self._read(8))
        if size > 6 * MAX_MESSAGE + 65536:
            raise WireError("the message checker gave a wrong answer")
        return status, self._read(size)

    def check(self, line: bytes, mode: str = ""):
        """One line from an app: a Checked, a Refused, or with no ``mode`` whatever the JSON was, not validated.
        WireError if it is not JSON or could not be checked."""
        if len(line) > MAX_MESSAGE:
            raise WireError("app sent an oversized message")
        if not self._running():
            self._start("messages")
        status, answer = self._exchange(struct.pack("<II", len(line), MODES.get(mode, 0)) + line, self._answer)
        if status == BAD_JSON:
            raise WireError(WHY[BAD_JSON])
        why = _why(status)
        if why:
            return Refused(why)
        if status == REBUILT and not MODES.get(mode, 0):
            return json.loads(answer)
        if status != CHECKED:
            self.close()
            raise WireError("the message checker gave a wrong answer")
        msg = Checked(json.loads(answer))
        msg.mode = mode
        return msg
