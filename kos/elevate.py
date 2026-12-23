"""The admin session: the password once, then no password for everyday work (``kos admin on``).

Why
---
A password for every action trains people to type it without reading, to pick a short one, or to leave.
So the owner can open an *admin session* in one terminal: type the password once, and for a limited time
the OS does not ask for it again there. This is what ``sudo`` does, with three differences:

* **Not everything is covered.** Every action is in exactly one group below. An action in no group always
  needs the password, so forgetting to classify a new one fails safe.

      ``LOOK``, ``CHANGE``  run with no question when you type the command yourself;
      ``ASK``               a yes/no question every time (it sends something out, opens something up, or lets
                            an AI agent act);
      ``PASSWORD``          still the password, every time: it changes who holds the keys, reveals or destroys
                            something for good, or rewrites the machine.

* **An app never gets a free pass.** When an *app* asks the OS for something in the session, you get a yes/no
  question in the OS's own overlay instead of a password. A ``LOOK`` you already allowed for the same app and
  the same target is not asked again; a ``CHANGE`` is asked every time; what is in ``APP_PASSWORD`` still
  needs the password. After ``MAX_REFUSALS`` refusals an app is answered no without asking you.

* **The master key does not leave the holder.** A small process keeps it, in locked memory it does not let
  other programs read. Commands ask that process for a grant and get only the derived keys that grant needs.
  It decides the group itself, writes the audit line itself, and refuses what is not covered.

One app as administrator
------------------------
``kos run --admin APP`` is the same thing for one app, for one run (``start_for_app``, ``AppRun``). It always costs
the password, also inside an admin session. Its holder answers for that app only:

* what is in ``LOOK`` it may see without a question (not ``autofill.fill``: that hands it your details);
* a ``CHANGE`` or an ``ASK`` is a yes/no question every time, also when no admin session is on;
* it may ask to write a file as the administrator (``file.write``), a yes/no naming the file, although its manifest
  does not have the ``admin`` permission. Where the administrator keyboard is exclusive, the password is typed on it;
* the rest of ``APP_PASSWORD`` and all of ``PASSWORD`` still need the password: they would outlive the run.

It does not loosen the sandbox, the firewall, the seal or the proof, and it ends with the app.

When it ends
------------
``kos admin off``; the terminal session ending (logout, lock, window closed); ``IDLE_S`` without use; the time
limit you gave; a changed password; a reboot. Nothing is written to disk.

Honest limits
-------------
* It is bound to the terminal session (like ``sudo``), not to you: any *unconfined* program started in that
  terminal while the session is on can use it. Sandboxed apps cannot: they run in another session and another
  user namespace, and both are checked by the holder.
* A program running as you could ask for a derived key and keep it. It cannot get the master key, so it cannot
  change the password or make an admin account, but a derived key is good until the password is changed.
* Root can read any process.
"""

from __future__ import annotations

import base64
import contextlib
import hmac
import json
import os
import re
import select
import signal
import socket
import struct
import time
from pathlib import Path
from typing import Optional

from . import layers
from .auth import (ACTIONS, AUDIT_KEY_LABEL, AuditLog, AuthError, AuthorizationDenied, Grant, PasswordStore,
                   subkey)
from .paths import Paths
from .secret import SecretBytes, undumpable

IDLE_S = 15 * 60
DEFAULT_MINUTES = 60
MAX_MINUTES = 8 * 60
FINISH_S = 10 * 60          # after the end, a command already holding a grant may finish its work
MAX_REFUSALS = 3
MAX_CLIENTS = 32
MAX_PACKET = 64 << 10
POLL_S = 2                  # how often the holder looks whether its terminal session is still there

RUN = "run-"                # the socket of one app run as administrator: run-TOKEN.sock
RUN_TOKEN = re.compile(r"[0-9a-f]{16}")
FOLDER = "elevated-"        # one folder for each user id: root and the owner never share one

FREE, ASKED, NEEDS_PASSWORD = "free", "ask", "password"

LOOK = frozenset({
    "file.view", "audit.read", "audit.verify", "activity.read", "security.check", "system.read", "firewall.read",
    "backup.list", "applink.list", "cell.list", "app.list", "space.list", "state.view", "hardware.scan",
    "snapshot.list", "routine.list", "overlay.view", "compute.list", "link.list", "sync.read", "movein.look",
    "ai.audit", "search.read", "camera.list", "sensor.list", "sensor.read", "sensor.sweep", "clock.read",
    "norestart.read", "credential.list", "autofill.read", "autofill.fill", "shortcuts.read",
})

CHANGE = frozenset({
    "app.install", "app.pack", "app.update", "app.remove",
    "app.permit", "app.revoke", "app.update.all", "app.install.all", "app.convert",
    "device.mouse", "device.keyboard", "device.desktop", "device.control", "space.grant", "space.revoke",
    "scan.watch", "scan.protect", "fs.move", "fs.verify", "disk.optimize", "autonomy.revoke", "cell.start",
    "cell.stop", "file.write", "code.run", "zip.run", "runtime.add", "runtime.remove", "backup.add",
    "backup.restore", "applink.add", "applink.remove", "applink.fetch", "folders.create", "skill.make",
    "proof.write", "proof.fix", "snapshot.create", "routine.add", "routine.run", "routine.remove", "overlay.order",
    "proof.write", "proof.fix", "snapshot.create", "overlay.order",
    "compute.choose", "link.remove", "link.scope", "sync.run", "movein.copy", "shortcuts.profile",
    "shortcuts.change", "ai.undo",
    "search.index", "autofill.remember", "autofill.change", "credential.add", "model.fetch", "model.start",
    "model.stop", "model.remove", "norestart.refresh", "norestart.stop", "app.storage",
    *layers.USE_ACTIONS,
})

ASK = frozenset({
    "app.network", layers.MOD, "scan.unprotect", "firewall.change", "ai.ask", "ai.config", "agent.run", "agent.tool",
    "link.connect", "link.listen", "sync.apply", "camera.capture", "norestart.auto",
})

PASSWORD = frozenset({
    "session.login", "admin.session", layers.RUN_ADMIN, "auth.change", "admin.create", "admin.remove", "admin.boot",
    "session.login", "admin.session", "auth.change", "admin.create", "admin.remove", "admin.boot",
    "autonomy.grant", "autonomy.grant.privileged", "firmware.flash", "chip.enroll", "chip.remove", "chip.recover",
    "chip.allow.invite", "chip.allow.add", "chip.allow.remove", "snapshot.restore", "snapshot.remove",
    "backup.remove", "credential.get", "credential.delete", "proof.report", "proof.release", "link.add",
    "link.identity", "migrate.export", "migrate.import",
    # scripts (kos/routine.py): the owner asked that they always need the password, admin session or not
    "routine.add", "routine.run", "routine.remove",
})

# Fine when the owner types the command, but an app asking for it still needs the password: these give an app
# (perhaps the one asking) more power than it had, or write any file as the administrator.
APP_PASSWORD = frozenset({"file.write", "firewall.change", "app.permit", layers.MOD, "space.grant"})


# What an app run as administrator is asked a yes or no for, though for any other app it needs the password.
RUN_ASKED = frozenset({"file.write"})
# ... and the one LOOK it does not get for free: it puts your own details into the app.
RUN_NOT_FREE = frozenset({"autofill.fill"})


def decide(action: str, for_app: bool, as_admin: bool = False) -> str:
    """FREE, ASKED or NEEDS_PASSWORD. Anything not classified needs the password. ``as_admin``: the app asking
    was run as administrator."""
    if action not in ACTIONS or action in PASSWORD:
        return NEEDS_PASSWORD
    if for_app and action in APP_PASSWORD and not (as_admin and action in RUN_ASKED):
        return NEEDS_PASSWORD
    if for_app and as_admin and action in LOOK - RUN_NOT_FREE:
        return FREE
def decide(action: str, for_app: bool) -> str:
    """FREE, ASKED or NEEDS_PASSWORD. Anything not classified needs the password."""
    if action not in ACTIONS or action in PASSWORD or (for_app and action in APP_PASSWORD):
        return NEEDS_PASSWORD
    if action in ASK:
        return ASKED
    if action in LOOK or action in CHANGE:
        return ASKED if for_app else FREE
    return NEEDS_PASSWORD


class ElevateError(AuthError):
    pass


def _now() -> int:
    """Whole seconds that keep counting while the computer sleeps and that nobody can set back."""
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000_000


@contextlib.contextmanager
def _address(paths: Paths, name: str, create: bool = False, folder: Optional[Path] = None):
    """A short address for a socket in this user's private runtime folder (a socket path is limited to 107 bytes)."""
    folder = folder or paths.runtime.joinpath(f"{FOLDER}{os.getuid()}")
    if create:
        paths.ensure()
        folder.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if os.getuid() not in (st.st_uid, 0) or st.st_mode & 0o077:
            raise ElevateError("the admin session folder is not private")
        yield f"/proc/self/fd/{fd}/{name}"
    finally:
        os.close(fd)


def _peer(sock: socket.socket) -> tuple[int, int]:
    pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    return pid, uid


def _started(pid: int) -> str:
    """When a process started, so a reused pid is not mistaken for it. '' if it is gone or a zombie."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            fields = f.read().rsplit(b")", 1)[1].split()
    except (OSError, IndexError):
        return ""
    return "" if fields[0] in (b"Z", b"X") else fields[19].decode()


# ---- the holder ----------------------------------------------------------------------------------

class Holder:
    """The process that keeps the master key. One per terminal session."""

    def __init__(self, paths: Paths, master: SecretBytes, sid: int, seconds: int, *, via_admin: bool = False,
                 idle: int = IDLE_S, clock=_now, app: str = "", life: int = 0):
        self.paths, self.master, self.sid, self.via_admin = paths, master, sid, via_admin
        # Of one app run as administrator: ``app`` is that app, and ``life`` the process it ends with.
        self.app, self.life, self.life_started = app, life, _started(life) if life else ""
        self.followed = False
                 idle: int = IDLE_S, clock=_now):
        self.paths, self.master, self.sid, self.via_admin = paths, master, sid, via_admin
        self.clock, self.idle = clock, idle
        self.id = os.urandom(8).hex()
        self.until = clock() + seconds
        self.last = clock()
        self.leader = _started(sid)
        self.userns = os.readlink("/proc/self/ns/user")
        self.audit = AuditLog(paths)
        self.clients: dict[socket.socket, Optional[tuple]] = {}      # socket -> (action, target) once granted
        self.ended = ""

    # -- who may talk to it
    def _peer_ok(self, sock: socket.socket) -> tuple[bool, bool]:
        """(may use the session, may end it). Ending needs only the same user (or root)."""
        pid, uid = _peer(sock)
        if uid not in (os.getuid(), 0):
            return False, False
        try:
            same = os.getsid(pid) == self.sid and os.readlink(f"/proc/{pid}/ns/user") == self.userns
        except OSError:
            return False, False
        return same and uid == os.getuid(), True

    # -- when it is over
    def check_end(self) -> str:
        now = self.clock()
        if not self.ended:
            if now >= self.until:
                self.end("time limit")
            elif now - self.last >= self.idle:
                self.end("not used")
            elif not self.leader or _started(self.sid) != self.leader:
                self.end("the terminal session ended", at_once=True)
            elif self.app and (not self.life_started or _started(self.life) != self.life_started):
                self.end("the app ended", at_once=True)
        elif now >= self.until + FINISH_S:
            self.master.wipe()
        return self.ended

    def end(self, why: str, at_once: bool = False) -> None:
        """No more grants. A command in the middle of its work keeps its keys until it finishes (at most
        FINISH_S), unless the owner ended the session or went away."""
        if not self.ended:
            self.ended, self.until = why, self.clock()
            with contextlib.suppress(OSError):
                self.audit.record(layers.RUN_ADMIN if self.app else "admin.session",
                                  f"{self.app}: {why}" if self.app else why, "ended")
                self.audit.record("admin.session", why, "ended")
        if at_once or not any(self.clients.values()):
            self.master.wipe()

    # -- answering
    def answer(self, sock: socket.socket, raw: bytes) -> dict:
        try:
            msg = json.loads(raw)
            op = msg["op"]
        except (ValueError, TypeError, KeyError):
            return {"ok": False, "why": "malformed"}
        use, stop = self._peer_ok(sock)
        if op == "end" and stop:
            self.end("ended by the owner", at_once=True)
            return {"ok": True}
        if not use:
            return {"ok": False, "why": "not this terminal session"}
        if op == "key" and self.clients.get(sock) and self.master:
            label = msg.get("label")
            if isinstance(label, str) and label:
                return {"ok": True, "key": subkey(self.master, label).hex()}
            return {"ok": False, "why": "malformed"}
        if self.check_end():
            return {"ok": False, "why": self.ended}
        if op == "status":
            now = self.clock()
            return {"ok": True, "id": self.id, "verifier": subkey(self.master, "verifier").hex(),
                    "left": self.until - now, "idle_left": self.idle - (now - self.last), "app": self.app}
        if op == "follow":
            return self._follow(sock, msg.get("pid"))
                    "left": self.until - now, "idle_left": self.idle - (now - self.last)}
        if op == "grant":
            return self._grant(sock, msg)
        return {"ok": False, "why": "malformed"}

    def _follow(self, sock: socket.socket, pid) -> dict:
        """The process that started the app says, once, which process the app lives in."""
        started = _started(pid) if type(pid) is int and pid > 1 else ""
        if not self.app or self.followed or _peer(sock)[0] != self.life or not started:
            return {"ok": False, "why": "malformed"}
        self.life, self.life_started, self.followed = pid, started, True
        return {"ok": True}

    def _grant(self, sock: socket.socket, msg: dict) -> dict:
        action, target, app, said_yes = (msg.get(k) for k in ("action", "target", "app", "yes"))
        if not all(isinstance(v, str) for v in (action, target, app)) or type(said_yes) is not bool:
            return {"ok": False, "why": "malformed"}
        if self.clients.get(sock):
            return {"ok": False, "why": "one grant per connection"}
        if self.app and app != self.app:
            return {"ok": False, "why": "not this app"}
        kind = decide(action, bool(app), bool(self.app))
        kind = decide(action, bool(app))
        if kind == NEEDS_PASSWORD or (kind == ASKED and not said_yes):
            return {"ok": False, "why": "not covered"}
        self.audit.record(action, target, "granted-yes" if kind == ASKED else "granted-session",
                          key=subkey(self.master, AUDIT_KEY_LABEL))       # logged first: no log, no grant
        self.clients[sock] = (action, target)
        self.last = self.clock()
        return {"ok": True, "via_admin": self.via_admin}

    def serve(self, listener: socket.socket) -> None:
        try:
            while self.master:
                self.check_end()
                if not self.master:
                    break
                ready, _, _ = select.select([listener, *self.clients], [], [], POLL_S)
                for s in ready:
                    if s is listener:
                        c, _ = listener.accept()
                        c.setblocking(False)
                        if len(self.clients) >= MAX_CLIENTS:
                            c.close()
                        else:
                            self.clients[c] = None
                        continue
                    try:
                        raw = s.recv(MAX_PACKET)
                        if raw:
                            s.send(json.dumps(self.answer(s, raw)).encode())
                    except OSError:
                        raw = b""
                    if not raw:
                        self.clients.pop(s, None)
                        s.close()
                        if self.ended and not any(self.clients.values()):
                            self.master.wipe()
        finally:
            self.master.wipe()


def start(paths: Paths, master: bytes, sid: int, minutes: int = DEFAULT_MINUTES, *, via_admin: bool = False) -> None:
    """Start the holder for terminal session ``sid``. Returns once it is listening."""
    if not 1 <= minutes <= MAX_MINUTES:
        raise ElevateError(f"an admin session lasts 1 to {MAX_MINUTES} minutes")
    end(paths, sid)
    _launch(paths, master, sid, minutes, via_admin, f"{sid}.sock")


def start_for_app(paths: Paths, master: bytes, app: str, *, via_admin: bool = False) -> "AppRun":
    """Start the holder for one run of ``app`` as administrator. Until ``AppRun.follow`` it ends with this process."""
    if not app:
        raise ElevateError("no app to run as administrator")
    sid, token = os.getsid(0), os.urandom(8).hex()
    _launch(paths, master, sid, MAX_MINUTES, via_admin, f"{RUN}{token}.sock", app, os.getpid())
    return AppRun(paths, app, token)


def _launch(paths: Paths, master: bytes, sid: int, minutes: int, via_admin: bool, name: str,
            app: str = "", life: int = 0) -> None:
    name = f"{sid}.sock"
    end(paths, sid)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        with _address(paths, name, create=True) as addr:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(addr)
            listener.bind(addr)
        listener.listen(8)
        ready_r, ready_w = os.pipe()
        pid = os.fork()
        if pid == 0:
            _become_holder(paths, master, sid, minutes, via_admin, listener, ready_w, app, life)
            _become_holder(paths, master, sid, minutes, via_admin, listener, ready_w)
    finally:
        listener.close()
    os.close(ready_w)
    os.waitpid(pid, 0)
    try:
        ok = os.read(ready_r, 1) == b"1"
    finally:
        os.close(ready_r)
    if not ok:
        raise ElevateError("the admin session could not start")


def _become_holder(paths, master, sid, minutes, via_admin, listener, ready_w, app, life) -> None:
def _become_holder(paths, master, sid, minutes, via_admin, listener, ready_w) -> None:
    """The child of ``start``: never returns, so nothing of the command it was forked from runs twice."""
    try:
        undumpable()
        os.setsid()
        if os.fork():                         # the holder is nobody's child, so it never lingers as a zombie
            os._exit(0)
        for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM, signal.SIGQUIT):
            signal.signal(sig, signal.SIG_DFL if sig == signal.SIGTERM else signal.SIG_IGN)
        os.chdir("/")
        null = os.open("/dev/null", os.O_RDWR)
        for std in (0, 1, 2):
            os.dup2(null, std)
        keep = sorted({listener.fileno(), ready_w})
        low = 3
        for fd in keep:                       # let go of everything else the command had open (its terminal too)
            os.closerange(low, fd)
            low = fd + 1
        os.closerange(low, 1 << 16)
        holder = Holder(paths, SecretBytes(master), sid, minutes * 60, via_admin=via_admin, app=app, life=life,
                        idle=minutes * 60 if app else IDLE_S)         # an app's run ends with the app
        holder = Holder(paths, SecretBytes(master), sid, minutes * 60, via_admin=via_admin)
        os.write(ready_w, b"1")
        os.close(ready_w)
        holder.serve(listener)
    finally:
        os._exit(0)


# ---- the commands' side --------------------------------------------------------------------------

class SessionGrant(Grant):
    """A grant backed by the holder: gives derived keys, never the master key."""

    def __init__(self, action: str, target: str, sock: socket.socket, via_admin: bool):
        self.action, self.target, self.via_admin = action, target, via_admin
        self._sock: Optional[socket.socket] = sock

    def check(self, action: str, target: str) -> None:
        if self._sock is None:
            raise AuthorizationDenied("grant already closed")
        if (action, target) != (self.action, self.target):
            raise AuthorizationDenied(f"grant is for {self.action}:{self.target}, not {action}:{target}")

    def key(self, label: str) -> bytes:
        if self._sock is None:
            raise AuthorizationDenied("grant already closed")
        reply = _ask(self._sock, {"op": "key", "label": label})
        if not reply.get("ok"):
            raise AuthorizationDenied("the admin session has ended")
        return bytes.fromhex(reply["key"])

    def raw_master(self) -> bytes:
        raise AuthorizationDenied("an admin session never gives out the master key")

    def chip_master(self, chip_secret: bytes) -> SecretBytes:
        raise AuthorizationDenied("an admin session never gives out the master key")

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None


def _ask(sock: socket.socket, msg: dict) -> dict:
    try:
        sock.send(json.dumps(msg).encode())
        reply = json.loads(sock.recv(MAX_PACKET))
        return reply if isinstance(reply, dict) else {}
    except (OSError, ValueError):
        return {}


def _connect(paths: Paths, sid, folder: Optional[Path] = None) -> Optional[socket.socket]:
    """``sid``: a terminal session, or the ``run-TOKEN`` of an app run as administrator."""
def _connect(paths: Paths, sid: int, folder: Optional[Path] = None) -> Optional[socket.socket]:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    sock.settimeout(10)
    try:
        with _address(paths, f"{sid}.sock", folder=folder) as addr:
            sock.connect(addr)
        if folder or _peer(sock)[1] == os.getuid():        # another user's holder is only ever told to end
            return sock
    except (OSError, ElevateError):
        pass
    sock.close()
    return None


class Session:
    """The admin session of this terminal, if there is one. Holds nothing: it asks the holder each time, so a
    session opened, ended or expired in the meantime is seen at once."""

    def __init__(self, paths: Paths, sid: Optional[int] = None):
        self.paths = paths
        self.sid = os.getsid(0) if sid is None else sid

    def decide(self, action: str, for_app: bool) -> str:
        return decide(action, for_app)

    def status(self) -> Optional[dict]:
        """The holder's answer, or None if there is no session or it holds the key of an older password."""
        sock = _connect(self.paths, self.sid)
        if sock is None:
            return None
        with sock:
            reply = _ask(sock, {"op": "status"})
        try:
            current = base64.b64decode(PasswordStore(self.paths)._load()["verifier"])
            if reply.get("ok") and hmac.compare_digest(bytes.fromhex(reply["verifier"]), current):
                return reply
        except (AuthError, KeyError, ValueError):
            pass
        return None

    def grant(self, action: str, target: str, app: str = "", yes: bool = False) -> Optional[SessionGrant]:
        sock = _connect(self.paths, self.sid)
        if sock is None:
            return None
        reply = _ask(sock, {"op": "grant", "action": action, "target": target, "app": app, "yes": yes})
        if not reply.get("ok"):
            sock.close()
            return None
        return SessionGrant(action, target, sock, bool(reply.get("via_admin")))


class AppRun(Session):
    """One app that was run as administrator, for as long as it runs. Like ``Session`` it holds nothing."""

    def __init__(self, paths: Paths, app: str, token: str):
        if not RUN_TOKEN.fullmatch(token):
            raise ElevateError("not a run as administrator")
        super().__init__(paths, f"{RUN}{token}")
        self.app, self.token = app, token

    def decide(self, action: str, for_app: bool) -> str:
        return decide(action, for_app, True)

    def status(self) -> Optional[dict]:
        reply = super().status()
        return reply if reply and reply.get("app") == self.app else None

    def follow(self, pid: int) -> bool:
        """Tie it to the process the app lives in now. False (and it is over) if that process is not there."""
        sock = _connect(self.paths, self.sid)
        if sock is not None:
            with sock:
                if _ask(sock, {"op": "follow", "pid": pid}).get("ok"):
                    return True
        self.end()
        return False

    def end(self) -> None:
        end(self.paths, self.sid)


def app_run(paths: Paths, app: str, token: str) -> Optional[AppRun]:
    """The run as administrator an open app was started with, if this terminal may use it and it is still on."""
    if not RUN_TOKEN.fullmatch(token):
        return None
    run = AppRun(paths, app, token)
    return run if run.status() else None


def end(paths: Paths, sid=None) -> bool:
    """End the admin session of one terminal, or everything (``sid`` None): every terminal's, and every app run as
    administrator. Giving power up needs no password. True if one was running."""
    if sid is None:
        found_at = [(p.stem, p.parent) for p in paths.runtime.glob(f"{FOLDER}*/*.sock")
                    if p.stem.isdigit() or p.stem.startswith(RUN)]
def end(paths: Paths, sid: Optional[int] = None) -> bool:
    """End the admin session of one terminal, or of every terminal (``sid`` None). Giving power up needs no
    password. True if one was running."""
    if sid is None:
        found_at = [(int(p.stem), p.parent) for p in paths.runtime.glob(f"{FOLDER}*/*.sock") if p.stem.isdigit()]
    else:
        found_at = [(sid, None)]
    found = False
    for one, folder in found_at:
        sock = _connect(paths, one, folder)
        if sock is not None:
            with sock:
                found = bool(_ask(sock, {"op": "end"}).get("ok")) or found
    return found


def describe(paths: Paths) -> str:
    st = Session(paths).status()
    if st is None:
        return "admin session: OFF (kos admin on: type the password once, then work without it)"
    return (f"admin session: ON in this terminal ({st['left'] // 60} min left; ends after "
            f"{IDLE_S // 60} min without use, or: kos admin off)")
