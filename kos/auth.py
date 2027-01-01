"""The Authority: every privileged action in KOS is gated on the owner's password.

How the password is tied to everything
--------------------------------------
The password is never stored. At setup we pick a random salt and run scrypt
(memory-hard, so GPU guessing is expensive) to derive a 256-bit *master key*.
We store only the scrypt parameters and a *verifier* = HMAC(master, "verifier").

Every other secret in the system is derived from the master key with a label,
e.g. the key that seals installed apps is HMAC(master, "kapp-seal"). That means:

* Without the password nobody (including root on a running system, or someone
  who copied the disk) can produce a valid app seal, so they cannot slip a
  modified app in.
* There is no key sitting in a file or a daemon waiting to be used. Each action
  asks for the password, derives the master key inside ``kos-core keys``
  (kos/corekeys.py; it never comes back to Python), uses keys derived from it and
  wipes it. Nothing can act autonomously because there is nothing to act *with*.

Grants
------
``Authority.authorize(action, target)`` prompts, verifies, and returns a
:class:`Grant` bound to exactly that ``(action, target)`` pair. Components that
perform the action call ``grant.check(action, target)`` so a grant for
"boot the mouse" cannot be reused to install an app.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import stat
import time
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Callable, Optional

from . import coreadmin, corekeys
from .corekeys import CheckError, Keys
from .paths import Paths, atomic_write, hand_over

# Every action the system knows about. Anything not listed here is refused.
ACTIONS: dict[str, str] = {
    "session.login": "log in",
    "admin.session": "start an admin session (no password for everyday work until it ends)",
    "auth.change": "change password",
    "app.install": "install app",
    "app.pack": "pack an app folder into a .kapp",
    "app.update": "update app",
    "app.remove": "remove app",
    "file.view": "view file",
    "app.run": "run app",
    "app.graphical": "run app graphically",
    "app.admin": "run app as administrator",
    "app.network": "give app network access",
    "device.mouse": "boot mouse",
    "device.keyboard": "boot keyboard",
    "device.desktop": "boot desktop",
    "app.open": "open app",
    "app.storage": "open an app's level-sealed shared folders when you attach to it",
    "app.close": "close app",
    "app.permit": "give app permission to run",
    "app.revoke": "revoke app's permission to run",
    "space.grant": "give an app access to a shared folder",
    "space.revoke": "take an app's access to a shared folder away",
    "app.update.all": "update all apps",
    "app.install.all": "install the OS's own apps",
    "scan.watch": "start virus scan watcher",
    "scan.protect": "lock directory until scanner runs",
    "scan.unprotect": "unlock directory permanently",
    "device.control": "send a command to a booted device",
    "fs.move": "move or rename a file",
    "fs.verify": "scan a file after changing it",
    "disk.optimize": "optimize disk space",
    "autonomy.grant": "issue a temporary autonomous permission",
    "autonomy.revoke": "revoke an autonomous permission",
    "autonomy.grant.privileged": "issue a PRIVILEGED autonomous permission",
    "admin.create": "create an admin account",
    "admin.remove": "remove the admin account",
    "cell.start": "start kernel cell",
    "cell.stop": "stop kernel cell",
    "file.write": "write file",
    "code.run": "run code",
    "runtime.add": "add a programming language to run code in",
    "runtime.remove": "remove a programming language you added",
    "admin.boot": "boot the administrator keyboard",
    "backup.add": "back up",
    "backup.list": "list backups",
    "backup.remove": "remove backup",
    "backup.restore": "restore backup",
    "applink.add": "back up an app as a download address",
    "applink.list": "list app download addresses",
    "applink.remove": "forget an app download address",
    "applink.fetch": "download a linked app",
    "folders.create": "create the standard data folders",
    "app.convert": "convert a Debian package into an app",
    "skill.make": "make agent skills from the installed apps and commands",
    "audit.verify": "check the authorization log for tampering",
    "app.extend": "switch on an extension for an app",
    "app.mod": "let a mod modify a system app",
    "app.unextend": "switch off an extension or mod",
    # what the system apps ask for (kos/services.py): each shows or changes private state
    "audit.read": "view the authorization log",
    "activity.read": "view recent activity",
    "security.check": "run the security check",
    "system.read": "read system information",
    "firewall.read": "view the firewall",
    "firewall.change": "change the firewall",
    # the Credential Manager (kos/credentials.py): the label is shown in the prompt, never written to the log
    "credential.list": "list the names of your stored credentials",
    "credential.get": "show a stored credential",
    "credential.add": "store a credential",
    "credential.delete": "delete a stored credential",
    "cell.list": "list kernel cells",
    "app.list": "list installed apps and their permissions",
    "space.list": "list who may use which shared folder",
    "ai.ask": "send text to the AI",
    # the quick assistant (kos/quickai.py): what you type goes to the model KOS runs on this computer, no further
    "ai.command": "let the assistant on this computer turn what you type into commands",
    "proof.write": "write proof claims into an app folder",
    "proof.fix": "write verified fixes into an app folder",
    "proof.report": "send zero-day reports to GitHub",
    "proof.release": "let an app the proof quarantined run again",
    "ai.config": "set up or look at the AI connection",
    "state.view": "look at what is installed, open or logged",
    "hardware.scan": "look at every piece of hardware and record it in the permission store",
    "firmware.flash": "rewrite a chip's firmware with a KOS firmware image",
    "chip.enroll": "tie this computer's password to its security chip (TPM)",
    "chip.remove": "stop using the security chip (TPM) with the password",
    "chip.recover": "recover the password's security chip secret with the recovery key",
    "chip.allow.invite": "make a one-time pairing code so another computer can open this drive",
    "chip.allow.add": "add this computer to the drive's allow list (pairing code or recovery key)",
    "chip.allow.remove": "take a computer or pairing code off the drive's allow list",
    # whole-system snapshots (kos/snapshot.py) and routines (kos/routine.py)
    "snapshot.create": "take a snapshot of the whole system",
    "snapshot.list": "list the system snapshots",
    "snapshot.restore": "roll the whole system back to a snapshot",
    "snapshot.remove": "delete a system snapshot",
    "routine.add": "save a routine",
    "routine.list": "list your routines",
    "routine.run": "open your routines to run one (each step still asks for its own password)",
    "routine.remove": "delete a routine",
    "overlay.order": "set the load order of mod file layers",
    "overlay.view": "look at the merged mod file layers",
    "compute.list": "look at the compute devices",
    "compute.choose": "choose a device for a task",
    # linked devices, sync, migration and the agent runner (kos/linkdev.py, syncer.py, migrate.py, agentrun.py)
    "link.add": "link another device to this one",
    "link.remove": "unlink a device",
    "link.list": "look at the linked devices",
    "link.scope": "pause or resume a linked device",
    "link.identity": "create or unlock this device's identity",
    "link.connect": "connect to a linked device",
    "link.listen": "let a linked device connect to this one",
    "sync.read": "look at what is synced with a linked device",
    "sync.run": "sync a shared folder with a linked device",
    "sync.apply": "change files here to match a linked device",
    "migrate.export": "pack everything you have into a migration bundle",
    "migrate.import": "unpack a migration bundle onto this computer",
    # moving in from another system (kos/movein.py, kos/shortcuts.py)
    "movein.look": "look at the folders on a disk or phone from another system",
    "movein.copy": "copy your folders from another system into your home",
    "shortcuts.profile": "choose which keyboard shortcuts the desktop answers",
    "shortcuts.read": "see your keyboard shortcuts and scripts",
    "keyboard.change": "change your keyboard layout, key repeat and Caps Lock",
    "shortcuts.change": "change a keyboard shortcut",
    "agent.run": "run a local AI agent",
    "agent.tool": "let a local AI agent use a tool",
    "ai.audit": "read what the AI assistant did and why",
    "ai.undo": "undo something the AI assistant did",
    "search.read": "search your files, the assistant's notes and what it did",
    "search.index": "choose which folders search reads, and index them",
    # autofill for every app (kos/autofill.py): the prompt names the kind of field, never the app's own words
    "autofill.fill": "fill in a field in an app from your autofill card",
    "autofill.remember": "let an app add what it shows you (emails, phones, dates) to your suggestions",
    "autofill.read": "see everything on your autofill card",
    "autofill.change": "change your autofill card",
    # the assistant's own model on this computer (kos/localmodel.py)
    "model.fetch": "download the assistant's model",
    "model.start": "start the assistant's model on this computer",
    "model.stop": "stop the assistant's model",
    "model.remove": "delete the assistant's model",
    # senses and the zip runner (kos/camera.py, kos/sensors.py, kos/filewalk.py, kos/ziprun.py)
    # what this computer is connected to (kos/connections.py)
    "connections.read": "see what this computer is connected to",
    "connections.radio": "switch a radio",
    # running programs (kos/programs.py); disks and files are "system.read" and "file.view"
    "programs.read": "see which programs are running",
    "programs.stop": "stop a running program",
    "camera.list": "look at which cameras are plugged in",
    "camera.capture": "take pictures with a camera",
    "sensor.list": "look at which sensors are plugged in",
    "sensor.read": "read a sensor",
    "sensor.sweep": "read every sensor",
    "clock.read": "read the clock",
    "zip.run": "run the program in a zip file",
    # no reboot (kos/norestart.py): swap out-of-date apps for new files without restarting the machine
    "norestart.read": "see which apps are out of date and whether a reboot is really needed",
    "norestart.refresh": "swap out-of-date apps for their new files now",
    "norestart.auto": "let the OS swap out-of-date apps by itself while this computer is unlocked",
    "norestart.stop": "stop the OS swapping out-of-date apps by itself",
}


class AuthError(Exception):
    pass


class AuthorizationDenied(AuthError):
    pass


@dataclass(frozen=True)
class KdfParams:
    n: int
    r: int
    p: int
    salt: bytes

    # ~128 MiB of RAM per attempt: each guess costs an attacker real memory.
    DEFAULT_N = 2**17
    DEFAULT_R = 8
    DEFAULT_P = 1

    @classmethod
    def fresh(cls, n: int = DEFAULT_N, r: int = DEFAULT_R, p: int = DEFAULT_P) -> "KdfParams":
        return cls(n=n, r=r, p=p, salt=os.urandom(32))

    def to_json(self) -> dict:
        return {"alg": "scrypt", "n": self.n, "r": self.r, "p": self.p,
                "salt": base64.b64encode(self.salt).decode()}

    @classmethod
    def from_json(cls, d: dict) -> "KdfParams":
        if d.get("alg") != "scrypt":
            raise AuthError(f"unsupported KDF {d.get('alg')!r}")
        params = cls(n=int(d["n"]), r=int(d["r"]), p=int(d["p"]),
                     salt=base64.b64decode(d["salt"]))
        if params.n < 2**10 or params.n & (params.n - 1) or len(params.salt) < 16:
            raise AuthError("refusing weak or malformed KDF parameters")
        return params


@contextlib.contextmanager
def core_errors():
    """What the key program (kos/corekeys.py) could not do is an AuthError here, and never a yes."""
    try:
        yield
    except CheckError as e:
        raise AuthError(str(e)) from None


def type_password(prompter, prompt: str, keys: Optional[Keys] = None, slot: int = 0) -> Optional[Keys]:
    """Ask for one of KOS's own passwords. It goes into ``keys`` (new ones if there are none), and on a terminal
    it is never in this process at all. None if the person cancelled."""
    ours = keys is None
    with core_errors():
        keys = corekeys.hold() if ours else keys
        try:
            hidden = getattr(prompter, "hidden", None)
            if hidden is not None:
                typed = hidden(prompt, lambda: keys.read(prompter.fd, slot))
            else:
                password = prompter.password(prompt)
                typed = None if password is None else keys.put(password, slot)
        except BaseException:
            if ours:
                keys.wipe()
            raise
    if typed is None and ours:
        keys.wipe()
    return None if typed is None else keys


def derive_master(password: bytes | Keys, params: KdfParams, chip_secret: Optional[bytes] = None) -> Keys:
    """scrypt(password); with a security chip enrolled, mixed with the chip's secret (kos/chip.py)."""
    return _check(password, params, chip_secret, None)


def _check(password: bytes | Keys, params: KdfParams, chip_secret: Optional[bytes],
           verifier: Optional[bytes]) -> Optional[Keys]:
    """The master key, or None if ``verifier`` says no. A password that is already in ``Keys`` stays there, and
    the same ``Keys`` come back holding the master key."""
    with core_errors():
        keys = password if isinstance(password, Keys) else corekeys.hold()
        try:
            if keys is not password:
                keys.put(password)
            if keys.derive(params.salt, params.n, params.r, params.p, chip_secret, verifier):
                return keys
        except BaseException:
            keys.wipe()
            raise
    if keys is not password:
        keys.wipe()
    return None


def subkey(master: Keys, label: str) -> bytes:
    """HMAC(master, "kos:v1:" + label), made where the master key is."""
    with core_errors():
        return master.subkey(label)


_KEEP = object()


class PasswordStore:
    """Holds the KDF parameters and verifier, never the password itself."""

    def __init__(self, paths: Paths):
        self.paths = paths

    def exists(self) -> bool:
        return self.paths.auth_file.exists()

    def _load(self) -> dict:
        try:
            return json.loads(self.paths.auth_file.read_text())
        except FileNotFoundError:
            raise AuthError("no password has been set up (run: kos setup)") from None

    def create(self, password: bytes | Keys, params: Optional[KdfParams] = None,
               throttle_base: float = 1.0, overwrite: bool = False) -> Keys:
        if self.exists() and not overwrite:
            raise AuthError("a password already exists (use: kos passwd)")
        if (password.typed if isinstance(password, Keys) else len(password)) < 8:
            raise AuthError("password must be at least 8 characters")
        params = params or KdfParams.fresh()
        master = derive_master(password, params)
        self.write(params, master, throttle_base, chip=None)
        return master

    def params(self) -> KdfParams:
        return KdfParams.from_json(self._load()["kdf"])

    def matches(self, master: Keys) -> bool:
        """Does this master key match the stored verifier?"""
        expected = base64.b64decode(self._load()["verifier"])
        return hmac.compare_digest(subkey(master, "verifier"), expected)

    def chip_block(self) -> Optional[dict]:
        """The security-chip block of auth.json, or None when no chip is enrolled."""
        block = self._load().get("chip")
        return block if isinstance(block, dict) else None

    def chip_secret(self) -> Optional[bytes]:
        """The chip's secret, read from the chip (None when no chip is enrolled)."""
        block = self.chip_block()
        if block is None:
            return None
        from .chip import unseal_for
        return unseal_for(block)

    def update_chip(self, block: dict) -> None:
        """Replace only the chip block (the allow list), keeping the verifier. The master key does not
        change, so nothing is re-sealed. Callers hold a password grant (kos/chipcmd.py)."""
        if not isinstance(block, dict):
            raise AuthError("the chip block must be a dict")
        doc = self._load()
        doc["chip"] = block
        atomic_write(self.paths.auth_file, json.dumps(doc, indent=2).encode())

    def write(self, params: KdfParams, master: Keys, throttle_base: float = 1.0,
              chip: object = _KEEP) -> None:
        """Save the verifier. ``chip`` is the chip block to store; left out, the existing one is kept
        (so ``kos passwd`` cannot drop the chip); ``None`` removes it."""
        doc = {
            "version": 1,
            "kdf": params.to_json(),
            "verifier": base64.b64encode(subkey(master, "verifier")).decode(),
            "throttle_base": throttle_base,
        }
        if chip is _KEEP:
            try:
                chip = self.chip_block()
            except AuthError:
                chip = None
        if chip is not None:
            doc["chip"] = chip
        self.paths.ensure()
        atomic_write(self.paths.auth_file, json.dumps(doc, indent=2).encode())

    def verify(self, password: bytes | Keys) -> Optional[Keys]:
        """The master key if this is the password, else None (and typed ``Keys`` still hold the password)."""
        doc = self._load()
        params = KdfParams.from_json(doc["kdf"])
        expected = base64.b64decode(doc["verifier"])
        chip_secret = None
        if isinstance(doc.get("chip"), dict):
            from .chip import unseal_for
            chip_secret = unseal_for(doc["chip"])       # ChipError (an AuthError) if the chip says no
        return _check(password, params, chip_secret, expected)

    def throttle_base(self) -> float:
        return float(self._load().get("throttle_base", 1.0))


class Throttle:
    """Persistent back-off after failed attempts.

    Stored on disk so that restarting the program does not reset the delay.
    The first three failures are free (typos happen); after that each failure
    doubles the wait, capped at five minutes.

    ``kos-core throttle`` (store/core/native/throttle.s) keeps the count and works out the wait. The rest of
    this class does the same where it is not built.
    """

    FREE_ATTEMPTS = 3
    MAX_DELAY = 300.0

    def __init__(self, paths: Paths, base: float = 1.0,
                 sleep: Callable[[float], None] = time.sleep):
        self.file = paths.state / "auth-throttle.json"
        self.base = base
        self._sleep = sleep

    def _read(self) -> tuple[int, float]:
        try:
            d = json.loads(self.file.read_text())
            return int(d["failures"]), float(d["last"])
        except (FileNotFoundError, ValueError, KeyError):
            return 0, 0.0

    def delay(self) -> float:
        if self.base > 0 and coreadmin.native() and self.file.parent.is_dir():
            left = coreadmin.throttle(self.file.parent, "left", int(self.base * 1000))
            return timedelta(milliseconds=left).total_seconds()
        failures, last = self._read()
        if failures < self.FREE_ATTEMPTS or self.base <= 0:
            return 0.0
        d = min(self.base * 2 ** min(failures - self.FREE_ATTEMPTS, 20), self.MAX_DELAY)
        return min(d, max(0.0, last + d - time.time()))     # a clock that was set back does not make it longer

    def wait(self, notify: Optional[Callable[[str], None]] = None) -> None:
        d = self.delay()
        if d > 0:
            if notify:
                notify(f"too many failed attempts; waiting {d:.0f}s")
            self._sleep(d)

    def fail(self) -> None:
        self.file.parent.mkdir(parents=True, exist_ok=True)
        if coreadmin.native():
            coreadmin.throttle(self.file.parent, "fail")
            return
        failures, _ = self._read()
        atomic_write(self.file, json.dumps({"failures": failures + 1, "last": time.time()}).encode())

    def success(self) -> None:
        if coreadmin.native():
            if self.file.parent.is_dir():
                coreadmin.throttle(self.file.parent, "clear")
            return
        try:
            self.file.unlink()
        except FileNotFoundError:
            pass


GENESIS = "0" * 64
AUDIT_KEY_LABEL = "audit-chain"
_TAIL_CHUNK = 64 << 10
_LOCK_WAIT = 5.0
_FACTS = ("t", "action", "target", "outcome")
# Outcomes written while the key was in hand: each must carry its anchor. "granted-session" ran inside an admin
# session (kos/elevate.py) with no question; "granted-yes" after a yes in the OS's own prompt.
ANCHORED = ("granted", "granted-admin", "granted-once", "granted-once-admin", "granted-session", "granted-yes")


def _link(prev: str, entry: dict) -> str:
    """Hash of one entry, committing to the entry before it."""
    facts = json.dumps({k: entry[k] for k in _FACTS}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(prev.encode() + b"\n" + facts.encode()).hexdigest()


def _anchor(key: bytes, h: str) -> str:
    return hmac.new(key, h.encode(), hashlib.sha256).hexdigest()


@dataclass
class ChainReport:
    entries: int = 0        # lines in the file
    legacy: int = 0         # written before the chain existed: unprotected
    chained: int = 0
    anchored: int = 0       # chained lines carrying a password-derived MAC
    anchors_checked: bool = False   # a key was given and every anchor matched
    trimmed: bool = False   # the file starts mid-chain (optimize dropped older lines)
    problem: Optional[str] = None
    bad_line: Optional[int] = None  # 1-based

    @property
    def ok(self) -> bool:
        return self.problem is None


class AuditLog:
    """Append-only, tamper-evident record of every authorization decision.
    Contains no secrets.

    Each line commits to the one before it (``p`` is the previous ``h``; ``h`` is
    SHA-256 over ``p`` and the entry), so editing, deleting or reordering a line
    breaks the chain from there on. A line written while the owner's password was
    in hand (a grant) also carries ``m``, an HMAC of ``h`` under a key derived from
    the password. Anyone can recompute a plain chain after editing it; nobody can
    recompute ``m`` without the password, so rewriting history *before* a grant
    is noticed by :meth:`verify` given the key.

    Limits, stated plainly: a forger who also relabels every grant, or who cuts
    the end off the log, is not caught - nothing outside this file remembers what
    it should say. And ``optimize`` trims old lines, so the chain is checked from
    the first line that is left."""

    def __init__(self, paths: Paths):
        self.file = paths.logs / "audit.log"

    # --- writing ----------------------------------------------------------
    @contextlib.contextmanager
    def _locked(self):
        """The log open for appending and exclusively locked, and guaranteed to be
        the file that is at ``self.file`` now (``trim`` replaces the file)."""
        self.file.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + _LOCK_WAIT
        while True:
            # O_NOFOLLOW: root writes this log too, in a folder the owner can change, so a link planted there must
            # not make root append to some other file. A log root made is handed to the owner (paths.hand_over).
            fd = os.open(self.file, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                    raise OSError("the audit log is not a plain file of its own")
                hand_over(fd, self.file.parent)
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() > deadline:
                            raise OSError("audit log is locked by another process") from None
                        time.sleep(0.005)
                try:
                    current = os.fstat(fd).st_ino == os.stat(self.file).st_ino
                except FileNotFoundError:
                    current = False
                if current:
                    yield fd
                    return
            finally:
                os.close(fd)        # also releases the lock
            if time.monotonic() > deadline:
                raise OSError("audit log kept changing under us")

    @staticmethod
    def _last_line(fd: int) -> bytes:
        end = os.fstat(fd).st_size
        buf = b""
        while end > 0:
            start = max(0, end - _TAIL_CHUNK)
            buf = os.pread(fd, end - start, start) + buf
            end = start
            body = buf.rstrip(b"\n")
            cut = body.rfind(b"\n")
            if cut >= 0 or start == 0:
                return body[cut + 1:]
        return b""

    def _head(self, fd: int) -> str:
        """Hash of the newest chained line (GENESIS if there is none yet). A corrupt
        or old-format last line starts a fresh chain - ``verify`` reports the
        damage; recording an event must never fail because of it."""
        try:
            h = json.loads(self._last_line(fd)).get("h")
        except (ValueError, AttributeError):
            return GENESIS
        return h if isinstance(h, str) and len(h) == 64 else GENESIS

    def record(self, action: str, target: str, outcome: str, key: Optional[bytes] = None) -> None:
        """Append one decision. Pass ``key`` (``grant.key(AUDIT_KEY_LABEL)``) when the
        password was just verified, so the line is anchored to it. ``kos-core audit`` writes it
        (store/core/native/audit.s); what is below does the same where that is not built."""
        action, outcome, target = action[:coreadmin.MAX_NAME], outcome[:coreadmin.MAX_NAME], target[:coreadmin.MAX_TARGET]
        if coreadmin.native():
            self.file.parent.mkdir(parents=True, exist_ok=True)
            coreadmin.audit_record(self.file.parent, action, target, outcome, key)
            return
        facts = {"t": round(time.time(), 3), "action": action, "target": target, "outcome": outcome}
        with self._locked() as fd:
            prev = self._head(fd)
            entry = dict(facts, p=prev, h=_link(prev, facts))
            if key is not None:
                entry["m"] = _anchor(key, entry["h"])
            data = json.dumps(entry, separators=(",", ":")).encode() + b"\n"
            while data:
                data = data[os.write(fd, data):]

    def trim(self, keep: int) -> int:
        """Keep only the newest ``keep`` lines; returns how many were dropped. The
        chain stays valid from the first line kept."""
        with self._locked() as fd:
            lines = [l for l in os.pread(fd, os.fstat(fd).st_size, 0).split(b"\n") if l]
            if len(lines) <= keep:
                return 0
            atomic_write(self.file, b"\n".join(lines[-keep:]) + b"\n")
            return len(lines) - keep

    # --- reading ----------------------------------------------------------
    @staticmethod
    def _parse(raw: bytes) -> Optional[dict]:
        try:
            e = json.loads(raw)
        except ValueError:
            return None
        return e if isinstance(e, dict) and all(k in e for k in _FACTS) else None

    def entries(self) -> list[dict]:
        try:
            data = self.file.read_bytes()
        except FileNotFoundError:
            return []
        return [e for e in map(self._parse, data.split(b"\n")) if e]

    def tail(self, n: int) -> list[dict]:
        """The newest ``n`` entries, reading only the end of the file."""
        if n <= 0:
            return []
        try:
            fd = os.open(self.file, os.O_RDONLY | os.O_CLOEXEC)
        except FileNotFoundError:
            return []
        try:
            end, buf = os.fstat(fd).st_size, b""
            while end > 0 and buf.count(b"\n") <= n:
                start = max(0, end - _TAIL_CHUNK)
                buf = os.pread(fd, end - start, start) + buf
                end = start
        finally:
            os.close(fd)
        lines = buf.split(b"\n")
        if end > 0:
            lines = lines[1:]       # the first piece is the end of a line we did not read
        return [e for e in map(self._parse, lines) if e][-n:]

    def verify(self, key: Optional[bytes] = None) -> ChainReport:
        """Check the chain (and, given ``key``, every password anchor)."""
        rep = ChainReport()
        try:
            data = self.file.read_bytes()
        except FileNotFoundError:
            return rep

        def fail(n: int, why: str) -> ChainReport:
            rep.problem, rep.bad_line = why, n
            return rep

        prev: Optional[str] = None
        for n, raw in enumerate(data.split(b"\n"), 1):
            if not raw.strip():
                continue
            rep.entries += 1
            e = self._parse(raw)
            if e is None:
                return fail(n, "not a valid log entry (damaged or inserted)")
            if "h" not in e:
                if prev is not None:
                    return fail(n, "an unchained line after the chain began (inserted or rewritten)")
                rep.legacy += 1
                continue
            p, h = e.get("p"), e["h"]
            if not (isinstance(p, str) and isinstance(h, str)):
                return fail(n, "malformed chain fields")
            if prev is None:
                rep.trimmed = p != GENESIS
            elif p != prev:
                return fail(n, "chain broken: this line does not follow the one before it "
                               "(a line was deleted, moved or edited)")
            if h != _link(p, e):
                return fail(n, "line does not match its hash (it was edited)")
            prev = h
            rep.chained += 1
            m = e.get("m")
            if e["outcome"] in ANCHORED and m is None:
                return fail(n, "a grant is missing its password anchor (removed or rewritten)")
            if m is not None:
                rep.anchored += 1
                if key is not None and not (isinstance(m, str) and hmac.compare_digest(m, _anchor(key, h))):
                    return fail(n, "password anchor does not match: history was rewritten "
                                   "without the password")
        rep.anchors_checked = key is not None
        return rep


class Grant:
    """Proof that a valid password (the owner's, or an admin's - see
    ``via_admin``) was typed for one specific action."""

    def __init__(self, action: str, target: str, master: Keys, via_admin: bool = False):
        self.action = action
        self.target = target
        self._master = master
        self.via_admin = via_admin

    def check(self, action: str, target: str) -> None:
        if not self._master:
            raise AuthorizationDenied("grant already closed")
        if (action, target) != (self.action, self.target):
            raise AuthorizationDenied(
                f"grant is for {self.action}:{self.target}, not {action}:{target}")

    def key(self, label: str) -> bytes:
        if not self._master:
            raise AuthorizationDenied("grant already closed")
        return subkey(self._master, label)

    def share_master(self) -> Keys:
        """A second hold on the master key, which outlives this grant: for an admin session (kos/elevate.py) and
        for wrapping the key under an administrator's password (kos/adminslot.py). The key itself stays in the
        key program (kos/corekeys.py). Whoever takes it wipes it."""
        if not self._master:
            raise AuthorizationDenied("grant already closed")
        with core_errors():
            return self._master.share()

    def chip_master(self, chip_secret: bytes) -> Keys:
        """The master key this grant's password gives once a chip secret is mixed in (kos/chip.py).
        Only meaningful while no chip is enrolled: the master is then the plain scrypt key."""
        if not self._master:
            raise AuthorizationDenied("grant already used")
        with core_errors():
            return self._master.share(chip_secret)

    def close(self) -> None:
        self._master.wipe()

    def __enter__(self) -> "Grant":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class Authority:
    MAX_ATTEMPTS = 3

    def __init__(self, paths: Paths, prompter, throttle: Optional[Throttle] = None, elevation=None):
        self.paths = paths
        # The terminal's admin session (kos/elevate.py), only where the caller says so: an Authority made
        # without it always asks for the password. ``asking_app`` is set by a session that serves an app, and
        # then nothing is ever granted without at least a yes from the owner.
        self.elevation = elevation
        self.asking_app = ""
        self._allowed: set[tuple] = set()
        self._refusals: dict[tuple, int] = {}
        self.store = PasswordStore(paths)
        self.prompter = prompter
        self.audit = AuditLog(paths)
        self._throttle = throttle
        # One password per command (``once``): the master key the first prompt of the command
        # unlocked, kept until the command ends. None outside a ``once`` block.
        self._once: Optional[Keys] = None
        self._once_admin = False
        self._once_depth = 0

    @contextlib.contextmanager
    def once(self):
        """One password for one admin command. Inside this block the first ``authorize`` prompts as
        usual; every later ``authorize`` of the same command reuses that password instead of asking
        again. Each action still gets its own grant, bound to its own ``(action, target)``, and its
        own audit line (``granted-once``). Leaving the block wipes the key, so the next command asks
        again. Only short commands open this block: a long-running session (``run``, ``open``,
        an app asking the OS) never does, so an app's requests still ask every time.

        An admin-slot unlock is never reused for an owner-only action: that action asks for the
        owner's own password, as it always has."""
        self._once_depth += 1
        try:
            yield self
        finally:
            self._once_depth -= 1
            if not self._once_depth:
                self.forget()

    def forget(self) -> None:
        """Wipe the password a ``once`` block is holding. Safe to call at any time."""
        if self._once is not None:
            self._once.wipe()
        self._once, self._once_admin = None, False

    def _reuse(self, action: str, target: str) -> Optional[Grant]:
        if self._once is None or not self._once_depth:
            return None
        if self._once_admin and action in self.OWNER_ONLY:
            return None
        with core_errors():
            master = self._once.share()
        self.audit.record(action, target, "granted-once-admin" if self._once_admin else "granted-once",
                          key=subkey(master, AUDIT_KEY_LABEL))
        return Grant(action, target, master, via_admin=self._once_admin)

    def _elevated(self, action: str, target: str, asked: str, confirmed: bool) -> Optional[Grant]:
        """A grant from the terminal's admin session, or None: then the password is asked as always."""
        if self.elevation is None:
            return None
        from . import elevate
        app = self.asking_app
        kind = self.elevation.decide(action, bool(app))
        if kind == elevate.NEEDS_PASSWORD:
            return None
        status = self.elevation.status()
        if status is None:
            return None
        yes = confirmed
        if kind == elevate.ASKED and not yes:
            who, what = (status["id"], app), (status["id"], app, action, target)
            yes = what in self._allowed
            if not yes:
                if app and self._refusals.get(who, 0) >= elevate.MAX_REFUSALS:
                    self.audit.record(action, target, "refused")
                    raise AuthorizationDenied(f"refused: you said no to {app} {elevate.MAX_REFUSALS} times")
                approve = getattr(self.prompter, "approve", self.prompter.confirm)
                if not approve(f"Allow {app} to {asked}?" if app else f"Allow: {asked}?"):
                    self._refusals[who] = self._refusals.get(who, 0) + 1
                    self.audit.record(action, target, "cancelled")
                    raise AuthorizationDenied("cancelled")
                yes = True
                if app and action in elevate.LOOK:
                    self._allowed.add(what)
        return self.elevation.grant(action, target, app, yes)

    @property
    def throttle(self) -> Throttle:
        if self._throttle is None:
            self._throttle = Throttle(self.paths, base=self.store.throttle_base())
        return self._throttle

    # Actions only the owner's own password can authorize, even if an admin
    # slot exists - an admin cannot use their own password to erase the
    # record of their own elevation, or to remove the owner's password.
    OWNER_ONLY = frozenset({"admin.remove", "auth.change", "snapshot.restore",
                            "chip.allow.invite", "chip.allow.remove"})

    def authorize(self, action: str, target: str = "", *, shown: str = "",
                  confirmed: bool = False) -> Grant:
        """``shown`` is extra text for the prompt ONLY (for example which credential): it is never written to
        the audit log and never put in an error. ``confirmed``: the OS itself has just asked the owner exactly
        this in its own prompt and got a yes, so an admin session need not ask it a second time."""
        if action not in ACTIONS:
            raise AuthorizationDenied(f"unknown action {action!r}")
        if not self.store.exists():
            raise AuthError("no password has been set up (run: kos setup)")
        reused = self._reuse(action, target)
        if reused is not None:
            return reused
        label = ACTIONS[action] + (f" '{target}'" if target else "")
        asked = label + (f" - {shown}" if shown else "")
        elevated = self._elevated(action, target, asked, confirmed)
        if elevated is not None:
            return elevated
        for _ in range(self.MAX_ATTEMPTS):
            self.throttle.wait(self.prompter.info)
            typed = type_password(self.prompter, f"Password to {asked}: ")
            if typed is None:
                self.audit.record(action, target, "cancelled")
                raise AuthorizationDenied("cancelled")
            try:
                master, via_admin = self.store.verify(typed), False
                if master is None and action not in self.OWNER_ONLY:
                    from .adminslot import AdminStore
                    master = AdminStore(self.paths).unlock(typed)
                    via_admin = master is not None
            except BaseException:
                typed.wipe()
                raise
            if master is not None:
                self.throttle.success()
                self.audit.record(action, target, "granted-admin" if via_admin else "granted",
                                  key=subkey(master, AUDIT_KEY_LABEL))
                if self._once_depth and self._once is None:
                    with core_errors():
                        self._once, self._once_admin = master.share(), via_admin
                return Grant(action, target, master, via_admin=via_admin)
            typed.wipe()
            self.throttle.fail()
            self.audit.record(action, target, "bad-password")
            self.prompter.info("Wrong password.")
        self.audit.record(action, target, "denied")
        raise AuthorizationDenied(f"not authorized to {label}")
