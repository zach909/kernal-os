"""The administrator's part of ``kos-core``: admin sessions, the authorization log and the wait after wrong passwords.

The work is done by compiled code (store/core/native/admin.s, audit.s, throttle.s). This file starts it, writes requests
down and reads answers. Where ``kos-core`` is not built, kos/elevate.py and kos/auth.py do the same in Python, unless
``kos/corebin/required`` says this system has no fallback (kos/corelaunch.py).

Requests and answers of an admin session are the same for both. They are dicts here and, on the socket, the little-endian
packets that the top of admin.s describes."""

from __future__ import annotations

import os
import socket
import struct
import subprocess
from pathlib import Path
from typing import Optional

from . import corecheck, corelaunch

HEAD = struct.Struct("<II")
U32 = struct.Struct("<I")
STATUS = struct.Struct("<8s32sII")
AUDIT = struct.Struct("<8sII32s")
OPS = {"status": 1, "grant": 2, "key": 3, "follow": 4, "end": 5}
WHY = {1: "malformed", 2: "not this terminal session", 3: "the admin session is over", 4: "one grant per connection",
       5: "not this app", 6: "not covered", 7: "the log could not be written"}
NUMBER = {why: n for n, why in WHY.items()}
MAX_NAME, MAX_TARGET, MAX_LABEL = 240, 16384, 1024       # characters, characters, bytes: audit.s, check.s
MAX_APP = 32
MAX_PACKET = 2048 + 65536                                # check.s REQUEST_MAX


def native() -> bool:
    return corecheck._native()


# ---- texts ---------------------------------------------------------------------------------------

def _text(text: str) -> bytes:
    raw = text.encode("utf-32-le", "surrogatepass")
    return U32.pack(len(raw) // 4) + raw


def _take_text(data: bytes, limit: int) -> tuple[str, bytes]:
    n = U32.unpack_from(data)[0]
    if n > limit or len(data) < 4 + 4 * n:
        raise ValueError("a text that does not fit")
    return data[4:4 + 4 * n].decode("utf-32-le", "surrogatepass"), data[4 + 4 * n:]


# ---- an admin session's packets ------------------------------------------------------------------

def pack_request(msg: dict) -> bytes:
    """Raises ValueError for one that cannot be asked."""
    op = msg["op"]
    body = b""
    if op == "grant":
        if max(len(msg["action"]), len(msg["app"])) > MAX_NAME or len(msg["target"]) > MAX_TARGET:
            raise ValueError("too long")
        body = U32.pack(bool(msg["yes"])) + _text(msg["action"]) + _text(msg["target"]) + _text(msg["app"])
    elif op == "key":
        body = msg["label"].encode()
        if not 0 < len(body) <= MAX_LABEL:
            raise ValueError("no such label")
    elif op == "follow":
        if not 0 <= msg["pid"] < 1 << 31:
            raise ValueError("no such process")
        body = U32.pack(msg["pid"])
    return HEAD.pack(OPS[op], HEAD.size + len(body)) + body


def unpack_request(raw: bytes) -> dict:
    """The other way round, for the holder in Python. Raises ValueError for anything that is not one."""
    try:
        what, size = HEAD.unpack_from(raw)
        op, body = next(name for name, n in OPS.items() if n == what), raw[HEAD.size:]
        if size != len(raw) or len(raw) > MAX_PACKET:
            raise ValueError
        msg: dict = {"op": op}
        if op == "grant":
            yes, body = U32.unpack_from(body)[0], body[4:]
            if yes > 1:
                raise ValueError
            msg["yes"] = yes == 1
            for name, limit in (("action", MAX_NAME), ("target", MAX_TARGET), ("app", MAX_NAME)):
                msg[name], body = _take_text(body, limit)
            if body:
                raise ValueError
        elif op == "key":
            msg["label"] = body.decode()
            if not 0 < len(body) <= MAX_LABEL:
                raise ValueError
        elif op == "follow":
            msg["pid"] = struct.unpack("<i", body)[0]
        elif op == "status" and body:
            raise ValueError
        return msg
    except (struct.error, StopIteration, UnicodeError):
        raise ValueError("malformed") from None


def pack_reply(op: str, reply: dict) -> bytes:
    if not reply.get("ok"):
        return HEAD.pack(1, NUMBER[reply["why"]])
    body = b""
    if op == "status":
        body = STATUS.pack(bytes.fromhex(reply["id"]), bytes.fromhex(reply["verifier"]), max(0, reply["left"]),
                           max(0, reply["idle_left"])) + reply["app"].encode("ascii")
    elif op == "key":
        body = bytes.fromhex(reply["key"])
    return HEAD.pack(0, bool(reply.get("via_admin"))) + body


def unpack_reply(op: str, raw: bytes) -> dict:
    """{} for an answer that is none."""
    try:
        status, value = HEAD.unpack_from(raw)
        body = raw[HEAD.size:]
        if status:
            return {"ok": False, "why": WHY.get(value, "")} if status == 1 else {}
        if op == "status":
            token, verifier, left, idle_left = STATUS.unpack_from(body)
            return {"ok": True, "id": token.hex(), "verifier": verifier.hex(), "left": left, "idle_left": idle_left,
                    "app": body[STATUS.size:].decode("ascii")}
        if op == "key":
            return {"ok": True, "key": body.hex()} if len(body) == 32 else {}
        return {"ok": True, "via_admin": value == 1} if op == "grant" else {"ok": True}
    except (struct.error, UnicodeError):
        return {}


# ---- starting the programs -----------------------------------------------------------------------

def start_session(listener: socket.socket, keys_fd: int, logs: Path, sid: int, seconds: int, idle: int, via_admin: bool,
                  app: str = "", life: int = 0) -> bool:
    """Start ``kos-core admin`` in a session of its own. True once it answers; then it has its own hold on
    ``listener`` and ``keys_fd``, and it is nobody's child."""
    ready_r, ready_w = os.pipe()
    try:
        try:
            args = [listener.fileno(), keys_fd, ready_w, sid, seconds, idle, int(via_admin), logs.absolute()]
            proc = subprocess.Popen(["kos-core", "admin", *map(str, args), *([str(life), app] if app else [])],
                                    executable=str(corelaunch.binary()), env={}, cwd="/", stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                                    pass_fds=(listener.fileno(), keys_fd, ready_w))
        finally:
            os.close(ready_w)
        proc.wait()
        return os.read(ready_r, 1) == b"1"
    finally:
        os.close(ready_r)


def _run(args: list[str], request: bytes = b"") -> Optional[bytes]:
    """What ``kos-core`` wrote, or None if it did not do it."""
    r = subprocess.run(["kos-core", *args], executable=str(corelaunch.binary()), input=request, env={}, cwd="/",
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return r.stdout if r.returncode == 0 else None


def audit_record(logs: Path, action: str, target: str, outcome: str, key: Optional[bytes]) -> None:
    """Add one line to the authorization log. OSError if it is not there afterwards."""
    if key is not None and len(key) != 32:
        raise ValueError("the log is anchored with a derived key")
    body = _text(action) + _text(target) + _text(outcome)
    head = AUDIT.pack(b"KOSAUDIT", AUDIT.size + len(body), key is not None, key or bytes(32))
    if _run(["audit", str(logs.absolute())], head + body) is None:
        raise OSError("the authorization log could not be written")


def throttle(folder: Path, what: str, base_ms: int = 0) -> int:
    """``fail`` or ``clear`` the count of wrong passwords, or how many milliseconds are ``left`` to wait."""
    said = _run(["throttle", str(folder.absolute()), what, str(base_ms)])
    if said is None or len(said) != (4 if what == "left" else 0):
        raise OSError("the count of wrong passwords could not be read or written")
    return U32.unpack(said)[0] if said else 0
