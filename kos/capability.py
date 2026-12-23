"""Per-command permissions with encryption levels: the rule, the file that states it, and the keys.

The owner's rules (2026-12-15/16): don't trust the hardware or the kernel; each app carries, per file
and per command, the permissions for that program; the kernel holds none; and **permissions are
encryption levels: an app may act on a file only if the file's level is the same as or lower than
the app's**.

This module is the decision and the keys. It decides nothing on its own authority: the app states
what it needs in ``permissions.json`` (covered by the app proof), the owner approves it with the
password, and this answers yes or no for one command, one object and one right.

The rule, exactly (and why it is stricter than "same or lower" for writing):

* **read**: the object's level is at or below the app's level, AND the object is listed, with
  ``read``, under the command that is running.
* **write**: the object's level is **equal** to the app's level, AND it is listed with ``write``
  under that command. Writing *down* is refused: an app at level 3 that could write a level-1 file
  could copy a level-3 secret into it for any level-1 app to read. Writing *up* is refused by the
  owner's rule (the file would be above the app). Lowering a file's level is the owner's act, with
  the password, never an app's (not built yet).
* both halves must say yes. A level alone would let every level-3 app touch every level-3 file;
  a list alone would ignore the levels.

Enforced by keys, not by trusting the kernel: the OS hands an app at level ``L`` a ``LevelRing``
holding the decryption keys and verification keys for levels ``0..L``, and the signing key for
level ``L`` only. A file at level ``n`` is sealed with the level-``n`` key (AES-256-GCM, through
``kos/crypto.py``) and signed with the level-``n`` signing key (Ed25519). So a file above the app is
ciphertext it cannot open, and a file it writes below its level fails every reader's signature check,
whatever the kernel lets through. Encryption keys are symmetric, which is why the signature is what
stops writing down.

What this does NOT do yet (README gaps table): nothing in the OS hands out rings or asks this module
before a space or file is opened; the command protocol does not say which of an app's commands a
request belongs to, so "per command" cannot be enforced at run time until it does; and a key in an
app's memory is only as safe as that process (an app at level 3 that is broken into gives up the
keys for levels 0 to 3).

Whole numbers only.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from . import crypto

PERMISSIONS_FILE = "permissions.json"
FORMAT = 1
MAX_LEVEL = 7                       # levels 0 (public) .. 7
RIGHTS = ("read", "write")
KINDS = ("space", "file", "folder", "service")
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")          # no wildcards, no paths: one object, typed out
COMMAND_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
MAX_COMMANDS = 64
MAX_ENTRIES = 32
SIG_LEN = 64


class CapabilityError(Exception):
    """The permission file is not valid, or a request is refused. One message per cause, no detail of keys."""


@dataclass(frozen=True)
class Entry:
    kind: str
    name: str
    rights: frozenset
    level: int


@dataclass(frozen=True)
class Policy:
    level: int
    commands: dict                  # command -> tuple[Entry, ...]


def _no_decimal(token):
    raise ValueError("decimal")


def _whole(v, what: str) -> int:
    if type(v) is not int or not 0 <= v <= MAX_LEVEL:
        raise CapabilityError(f"{what} must be a whole number from 0 to {MAX_LEVEL}")
    return v


def parse(raw: bytes) -> Policy:
    """A validated policy, or CapabilityError naming the first problem."""
    try:
        d = json.loads(raw, parse_float=_no_decimal, parse_constant=_no_decimal)
    except (ValueError, UnicodeDecodeError):
        raise CapabilityError(f"{PERMISSIONS_FILE} is not valid JSON with whole numbers") from None
    if not isinstance(d, dict) or set(d) != {"format", "level", "commands"} or d["format"] != FORMAT:
        raise CapabilityError(f"{PERMISSIONS_FILE} must be exactly {{format: {FORMAT}, level, commands}}")
    level = _whole(d["level"], "level")
    cmds = d["commands"]
    if not isinstance(cmds, dict) or not 1 <= len(cmds) <= MAX_COMMANDS:
        raise CapabilityError(f"commands must name 1 to {MAX_COMMANDS} commands")
    out = {}
    for cmd, entries in cmds.items():
        if not isinstance(cmd, str) or not COMMAND_RE.fullmatch(cmd):
            raise CapabilityError(f"bad command name {cmd!r}")
        if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
            raise CapabilityError(f"{cmd}: a list of at most {MAX_ENTRIES} objects")
        parsed, seen = [], set()
        for e in entries:
            if not isinstance(e, dict) or set(e) - {"kind", "name", "rights", "level"} \
                    or not {"kind", "name", "rights", "level"} <= set(e):
                raise CapabilityError(f"{cmd}: each object is exactly {{kind, name, rights, level}}")
            if e["kind"] not in KINDS:
                raise CapabilityError(f"{cmd}: kind must be one of {', '.join(KINDS)}")
            if not isinstance(e["name"], str) or not NAME_RE.fullmatch(e["name"]):
                raise CapabilityError(f"{cmd}: name {e['name']!r} is not one object typed out (no wildcards)")
            rights = e["rights"]
            if not isinstance(rights, list) or not rights or len(set(rights)) != len(rights) \
                    or not set(rights) <= set(RIGHTS):
                raise CapabilityError(f"{cmd}: rights must be read and/or write")
            lvl = _whole(e["level"], f"{cmd}/{e['name']} level")
            if lvl > level:
                raise CapabilityError(f"{cmd}/{e['name']}: level {lvl} is above the app's level {level}")
            if "write" in rights and lvl != level:
                raise CapabilityError(f"{cmd}/{e['name']}: an app may write only at its own level "
                                      f"({level}), never down to {lvl}")
            key = (e["kind"], e["name"])
            if key in seen:
                raise CapabilityError(f"{cmd}: {e['kind']} {e['name']} is listed twice")
            seen.add(key)
            parsed.append(Entry(e["kind"], e["name"], frozenset(rights), lvl))
        out[cmd] = tuple(parsed)
    return Policy(level, out)


def level_allows(app_level: int, obj_level: int, right: str) -> bool:
    """The level half of the rule alone: read at or below, write only at the same level."""
    if right == "read":
        return obj_level <= app_level
    if right == "write":
        return obj_level == app_level
    return False


def allowed(policy: Policy, command: str, kind: str, name: str, right: str, obj_level: int) -> bool:
    """Both halves: the level rule AND the object listed with that right under that command, at that level."""
    if type(obj_level) is not int or not 0 <= obj_level <= MAX_LEVEL:
        return False
    if not level_allows(policy.level, obj_level, right):
        return False
    for e in policy.commands.get(command, ()):
        if e.kind == kind and e.name == name and right in e.rights and e.level == obj_level:
            return True
    return False


# ------------------------------------------------------------------------------ one key per level ----
def _level_key(dek, n: int) -> bytes:
    return crypto.purpose_key(dek, f"level-seal:{n}")


def _level_signer(dek, n: int):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(crypto.purpose_key(dek, f"level-sign:{n}"))


class LevelRing:
    """What the OS hands an app at level ``L``: open and verify levels 0..L, seal and sign at L only.

    Built from the device's data key by the OS; the app never sees the data key. A ring holds no
    signing key for any level but its own, so it cannot make a file any other level will accept."""

    def __init__(self, dek, level: int):
        self.level = _whole(level, "level")
        self._open = {n: _level_key(dek, n) for n in range(self.level + 1)}
        self._verify = {n: _level_signer(dek, n).public_key() for n in range(self.level + 1)}
        self._seal_key = self._open[self.level]
        self._signer = _level_signer(dek, self.level)

    def seal(self, level: int, plaintext: bytes) -> bytes:
        if level != self.level:
            raise CapabilityError("refused")              # write only at the ring's own level
        aad = f"kos-level:{level}".encode()
        body = crypto._seal(self._seal_key, aad, plaintext)
        return self._signer.sign(aad + body) + body

    def open(self, level: int, blob: bytes) -> bytes:
        if type(level) is not int or level not in self._open or not isinstance(blob, (bytes, bytearray)) \
                or len(blob) < SIG_LEN + crypto.MIN_BLOB:
            raise CapabilityError("refused")
        aad = f"kos-level:{level}".encode()
        sig, body = bytes(blob[:SIG_LEN]), bytes(blob[SIG_LEN:])
        try:
            self._verify[level].verify(sig, aad + body)
            return crypto._open(self._open[level], aad, body)
        except Exception:
            pass
        raise CapabilityError("refused")                  # one error: wrong level, forged, tampered, cut

    def close(self) -> None:
        self._open.clear()
        self._seal_key = b""
        self._signer = None
