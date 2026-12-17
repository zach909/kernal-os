"""The security chip (TPM 2.0) as a second factor next to the password.

What it does
------------
``kos chip enroll`` makes a random 32-byte *chip secret*, seals it inside the TPM, and mixes it into
the master key:

    master = HMAC(chip_secret, "kos:chip:v1:" + scrypt(password))

From then on the password alone derives the wrong master, so the verifier in ``auth.json`` does not
match and every seal and audit anchor stays closed. A copy of the disk or of ``auth.json`` is useless
on another machine, however good the password guess. The chip *adds to* the password; it never
replaces it (README rule 1).

Deleting the ``chip`` block from ``auth.json`` does not downgrade anything: the verifier was made from
the chip-mixed master, so a plain password no longer matches it.

The lock-out problem, and the recovery key
------------------------------------------
Sealing to a TPM means a dead board, a cleared TPM or (with a PCR policy) a changed Secure Boot state
makes the secret unreadable. So enrolling also prints a **recovery key** exactly once. It wraps the same
chip secret (ChaCha20-Poly1305, HKDF-SHA256) and is stored only in wrapped form. ``kos chip recover``
takes password + recovery key, proves them against the verifier, and seals the same secret to the
chip now present. The master does not change, so no app is re-sealed. Whoever holds the recovery key
but not the password still has nothing: the scrypt part of the master is missing.

Hardware rules (kos-hardware)
-----------------------------
* Detecting the chip reads sysfs only and opens no device (``status``).
* The device is opened only inside ``seal`` / ``unseal``, which the OS calls while a password is being
  checked (login, ``kos chip ...``). Nothing in an app can reach it: apps have no handle to ``/dev``
  and the guard's ``no-device-handles`` check would refuse one.
* The TPM is driven through the ``tpm2-tools`` programs, run as an argument list (never a shell), with
  the secret only on stdin/stdout, never on a command line or in a file.

Honest limits
-------------
* **The real TPM path has not run.** This container has no TPM, no ``swtpm`` and no ``tpm2-tools``.
  The tests use a fake backend; the exact ``tpm2_*`` command lines are written from the tool's
  documentation and still need a first run on a real machine (or ``swtpm``).
* A PCR policy (default ``sha256:7``, the Secure Boot state) ties the secret to boot state; any other
  firmware or boot-chain change then needs ``kos chip recover``. ``--pcr none`` seals with no policy.
* The password and chip secret meet in Python memory, which cannot be wiped reliably (see ``secret.py``).
* An attacker who owns the running machine after it unlocks can use the chip like the OS does.
* Not in the TPM: the recovery key is the owner's to keep offline. Lose it and the chip, and the
  disk is gone, by design.

The allow list: more than one computer
--------------------------------------
One chip means the drive only opens in one computer. So the chip block holds a LIST of allowed
computers. Each entry is the same 32-byte secret sealed to that computer's own chip; a computer that
is not on the list has no sealed copy its chip can open, so it is refused whatever password is typed.
The password is always needed as well: the list only decides which chips may supply the secret.

* ``kos chip allow invite NAME`` (on an allowed computer, owner password) makes a one-time
  **pairing code** that wraps the secret (same wrap as the recovery key, its own label) and expires.
* ``kos chip allow add`` (on the new computer, with the drive in it): password + pairing code, checked
  against the verifier, throttled and audited; the secret is sealed to this chip and appended. The
  code is used up. ``--recovery`` uses the recovery key instead of a code.
* ``kos chip allow remove NAME`` (owner password) drops a computer or a pending code. At least one
  computer always stays (``kos chip remove`` goes back to the password alone).

Why not the network card's MAC address: it is not a secret. Any machine can be told to report any
MAC, and the value is readable by every program and every device on the network, so binding a key
to it adds nothing an attacker cannot copy. A TPM's sealed object can only be opened by that chip.

Allow-list limits, stated plainly:

* Removing a computer deletes its sealed copy from ``auth.json``. Someone who kept an OLD copy of
  ``auth.json``, has that removed computer AND knows the password could still derive the master. If
  that worries you (stolen laptop), also change the password: ``kos passwd``.
* A pending pairing code is as strong as the recovery key while it exists: whoever has the drive,
  the code and the password gets in. The expiry is enforced by KOS, not by the cryptography (the
  wrap is in ``auth.json``); it is truly gone only once used, removed, or cleared by the next
  allow-list change. Keep codes short-lived and remove unused ones.
* Which computer is which is only the name you gave it. Names are labels, never secrets.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Optional, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .auth import AuthError

SYSFS_TPM = Path("/sys/class/tpm/tpm0")
DEVICE = "/dev/tpmrm0"
SECRET_LEN = 32
DEFAULT_PCR = "sha256:7"
PCR_RE = re.compile(r"^(sha256|sha384):[0-9]{1,2}(,[0-9]{1,2}){0,7}$")
MIX_LABEL = b"kos:chip:v1:"
WRAP_LABEL = b"kos:chip:recovery:v1"
PAIR_LABEL = b"kos:chip:pairing:v1"
TOOL_TIMEOUT = 20
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$")
MAX_MACHINES = 16
PAIR_HOURS = 24
PAIR_MAX_HOURS = 168
NOT_ALLOWED = ("this computer's chip is not on this drive's allow list (or its boot state changed). "
               "On an allowed computer run 'kos chip allow invite NAME', then here 'kos chip allow add'; "
               "or here: 'kos chip allow add --recovery' with the recovery key")


class ChipError(AuthError):
    """The chip could not do what was asked. Subclasses AuthError so a login that needs the chip
    stops with a message; it is never counted as a wrong password."""


def _not_opened(last: Optional["ChipError"]) -> "ChipError":
    """No allowed copy opened. A chip that refused is 'not on the list'; a chip that did not answer, or
    missing tools, keep their own message (those are not about the list)."""
    if last is None or str(last).startswith("the chip refused"):
        return ChipError(NOT_ALLOWED)
    return last


class Backend(Protocol):
    def seal(self, secret: bytes, pcr: str) -> dict: ...
    def unseal(self, blob: dict, pcr: str) -> bytes: ...


# --- the key mixing and the recovery wrap (pure functions: testable, provable) ---

def mix(chip_secret: bytes, scrypt_key: bytes) -> bytes:
    """The master key when a chip is enrolled."""
    if len(chip_secret) != SECRET_LEN:
        raise ChipError("the chip secret has the wrong length")
    return hmac.new(chip_secret, MIX_LABEL + bytes(scrypt_key), hashlib.sha256).digest()


def _wrap_key(recovery: bytes, label: bytes = WRAP_LABEL) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=label).derive(recovery)


def wrap_secret(recovery: bytes, chip_secret: bytes, label: bytes = WRAP_LABEL) -> str:
    nonce = os.urandom(12)
    ct = ChaCha20Poly1305(_wrap_key(recovery, label)).encrypt(nonce, chip_secret, label)
    return base64.b64encode(nonce + ct).decode()


def unwrap_secret(recovery: bytes, wrapped: str, label: bytes = WRAP_LABEL) -> bytes:
    try:
        raw = base64.b64decode(wrapped, validate=True)
        return ChaCha20Poly1305(_wrap_key(recovery, label)).decrypt(raw[:12], raw[12:], label)
    except (InvalidTag, ValueError, TypeError):
        raise ChipError("that recovery key does not open this computer's chip secret") from None


def new_recovery_key() -> bytes:
    return os.urandom(32)


def format_recovery(key: bytes) -> str:
    """52 base32 characters in groups of four, so it can be written down and read back."""
    text = base64.b32encode(key).decode().rstrip("=")
    return "-".join(text[i:i + 4] for i in range(0, len(text), 4))


def parse_recovery(text: str) -> bytes:
    clean = re.sub(r"[\s-]", "", text or "").upper()
    if not re.fullmatch(r"[A-Z2-7]{52}", clean):
        raise ChipError("a recovery key is 52 letters and digits (groups of four, dashes optional)")
    return base64.b32decode(clean + "====")


def check_pcr(pcr: str) -> str:
    if pcr in ("", "none"):
        return ""
    if not PCR_RE.match(pcr):
        raise ChipError("PCR selection looks like sha256:7 or sha256:0,2,7 (or 'none')")
    return pcr


# --- detection: read-only, opens nothing under /dev ---

def status(sysfs: Path = SYSFS_TPM, device: str = DEVICE) -> dict:
    """What the kernel says about the chip. Reads two sysfs attributes and stats the device node."""
    out = {"present": False, "version": "", "device": False, "tools": _tool("tpm2_unseal") is not None}
    try:
        out["version"] = sysfs.joinpath("tpm_version_major").read_text(errors="replace").strip()[:3]
        out["present"] = True
    except OSError:
        pass
    out["device"] = os.path.exists(device)
    out["usable"] = out["present"] and out["version"] == "2" and out["device"] and out["tools"]
    return out


def _tool(name: str) -> Optional[str]:
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, name)
        if d and os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


# --- the real chip, through tpm2-tools (not run in this container: see the module note) ---

class Tpm2Tools:
    def __init__(self, device: str = DEVICE):
        self.device = device

    def _run(self, argv: list[str], stdin: bytes = b"", cwd: Optional[str] = None) -> bytes:
        exe = _tool(argv[0])
        if exe is None:
            raise ChipError("tpm2-tools is not installed (need tpm2_createprimary, tpm2_create, "
                            "tpm2_load, tpm2_unseal, tpm2_createpolicy)")
        env = {"PATH": os.environ.get("PATH", ""), "TPM2TOOLS_TCTI": f"device:{self.device}"}
        try:
            p = subprocess.run([exe] + argv[1:], input=stdin, capture_output=True, cwd=cwd, env=env,
                               timeout=TOOL_TIMEOUT, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise ChipError(f"the chip did not answer ({argv[0]}: {type(e).__name__})") from None
        if p.returncode != 0:
            raise ChipError(f"the chip refused ({argv[0]} exit {p.returncode}); if this is another computer "
                            f"or its boot state changed, use: kos chip allow add")
        return p.stdout

    def _primary(self, d: str) -> None:
        self._run(["tpm2_createprimary", "-C", "o", "-g", "sha256", "-G", "ecc", "-c", "primary.ctx"], cwd=d)

    def seal(self, secret: bytes, pcr: str) -> dict:
        pcr = check_pcr(pcr)
        with tempfile.TemporaryDirectory(prefix="kos-chip-") as d:
            os.chmod(d, 0o700)
            self._primary(d)
            argv = ["tpm2_create", "-C", "primary.ctx", "-i", "-", "-u", "seal.pub", "-r", "seal.priv"]
            if pcr:
                self._run(["tpm2_createpolicy", "--policy-pcr", "-l", pcr, "-L", "policy.dat"], cwd=d)
                # no userwithauth: with it an empty password would unseal and skip the PCR policy
                argv += ["-L", "policy.dat", "-a", "fixedtpm|fixedparent|adminwithpolicy|noda"]
            self._run(argv, stdin=secret, cwd=d)
            return {"pub": base64.b64encode(Path(d, "seal.pub").read_bytes()).decode(),
                    "priv": base64.b64encode(Path(d, "seal.priv").read_bytes()).decode()}

    @staticmethod
    def _decode(blob: dict) -> tuple[bytes, bytes]:
        try:
            return (base64.b64decode(blob["pub"], validate=True), base64.b64decode(blob["priv"], validate=True))
        except (KeyError, TypeError, ValueError):
            raise ChipError("the sealed chip secret in auth.json is damaged") from None

    def _unseal_in(self, d: str, blob: dict, pcr: str) -> bytes:
        pub, priv = self._decode(blob)
        Path(d, "seal.pub").write_bytes(pub)
        Path(d, "seal.priv").write_bytes(priv)
        self._run(["tpm2_load", "-C", "primary.ctx", "-u", "seal.pub", "-r", "seal.priv",
                   "-c", "seal.ctx"], cwd=d)
        argv = ["tpm2_unseal", "-c", "seal.ctx"] + (["-p", f"pcr:{pcr}"] if pcr else [])
        secret = self._run(argv, cwd=d)
        if len(secret) != SECRET_LEN:
            raise ChipError("the chip returned a secret of the wrong length")
        return secret

    def unseal(self, blob: dict, pcr: str) -> bytes:
        return self.unseal_any([(blob, pcr)])[1]

    def unseal_any(self, entries: list) -> tuple[int, bytes]:
        """Try each (blob, pcr) of the allow list against this chip; the first one it opens wins. The
        primary key is made once: a blob sealed by another chip fails at tpm2_load."""
        checked = [(blob, check_pcr(pcr)) for blob, pcr in entries]
        last: Optional[ChipError] = None
        with tempfile.TemporaryDirectory(prefix="kos-chip-") as d:
            os.chmod(d, 0o700)
            self._primary(d)
            for i, (blob, pcr) in enumerate(checked):
                try:
                    return i, self._unseal_in(d, blob, pcr)
                except ChipError as e:
                    last = e
        raise _not_opened(last)


_backend: Optional[Backend] = None      # tests put a fake here; nothing else ever sets it


def backend() -> Backend:
    return _backend if _backend is not None else Tpm2Tools()


# --- the allow list (pure functions over the chip block of auth.json) ---

def check_name(name: str) -> str:
    name = (name or "").strip() if isinstance(name, str) else ""
    if not NAME_RE.match(name):
        raise ChipError("a computer's name is 1-40 letters, digits, spaces, dots, dashes or underscores, "
                        "starting with a letter or digit")
    return name


def machines(block: dict) -> list:
    """The allowed computers. A block written before the allow list (one ``blob``) is one computer."""
    if not isinstance(block, dict):
        raise ChipError("the chip block in auth.json is damaged")
    if "machines" not in block:
        if "blob" not in block:
            raise ChipError("the chip block in auth.json is damaged")
        return [{"name": "computer 1", "pcr": block.get("pcr", ""), "blob": block["blob"]}]
    out = block["machines"]
    if not isinstance(out, list) or not all(isinstance(m, dict) and "blob" in m for m in out):
        raise ChipError("the chip block in auth.json is damaged")
    return out


def invites(block: dict) -> list:
    out = block.get("invites", []) if isinstance(block, dict) else []
    if not isinstance(out, list) or not all(isinstance(i, dict) for i in out):
        raise ChipError("the chip block in auth.json is damaged")
    return out


def _names(block: dict) -> set:
    return {str(m.get("name", "")) for m in machines(block)} | {str(i.get("name", "")) for i in invites(block)}


def free_name(block: dict, wanted: Optional[str] = None) -> str:
    """``wanted``, checked and unused; or the first unused ``computer N``."""
    taken = _names(block)
    if wanted:
        name = check_name(wanted)
        if name in taken:
            raise ChipError(f"'{name}' is already on the allow list (pick another name)")
        return name
    n = 1
    while f"computer {n}" in taken:
        n += 1
    return f"computer {n}"


def _block(recovery_wrap: str, machine_list: list, invite_list: list) -> dict:
    return {"kind": "tpm2", "recovery": recovery_wrap, "machines": machine_list, "invites": invite_list}


def _recovery(block: dict) -> str:
    wrap = block.get("recovery") if isinstance(block, dict) else None
    if not isinstance(wrap, str):
        raise ChipError("the chip block in auth.json is damaged (no recovery wrap)")
    return wrap


def _today() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


def now() -> int:
    return int(time.time())


def unseal_index(block: dict) -> tuple[int, bytes]:
    """(which allowed computer this is, the chip secret). Called while a password is being checked."""
    entries = machines(block)
    if not entries:
        raise ChipError(NOT_ALLOWED)
    pairs = []
    for m in entries:
        if not isinstance(m.get("blob"), dict):
            raise ChipError("the sealed chip secret in auth.json is damaged")
        pairs.append((m["blob"], str(m.get("pcr", ""))))
    b = backend()
    many = getattr(b, "unseal_any", None)
    if many is not None:
        return many(pairs)
    last: Optional[ChipError] = None
    for i, (blob, pcr) in enumerate(pairs):
        try:
            return i, b.unseal(blob, pcr)
        except ChipError as e:
            last = e
    raise _not_opened(last)


def unseal_for(block: dict) -> bytes:
    """The chip secret, read from whichever allowed computer's chip this is."""
    return unseal_index(block)[1]


def machine_entry(secret: bytes, pcr: str, name: str) -> dict:
    pcr = check_pcr(pcr)
    return {"name": check_name(name), "pcr": pcr, "blob": backend().seal(secret, pcr), "added": _today()}


def make_block(secret: bytes, pcr: str, recovery: bytes, name: str = "computer 1") -> dict:
    return _block(wrap_secret(recovery, secret), [machine_entry(secret, pcr, name)], [])


def _live_invites(block: dict, at: int) -> list:
    return [i for i in invites(block) if isinstance(i.get("expires"), int) and i["expires"] > at]


def pruned(block: dict, at: Optional[int] = None) -> dict:
    """The block with expired pairing codes left out (and in the allow-list shape)."""
    return _block(_recovery(block), machines(block), _live_invites(block, now() if at is None else at))


def with_machine(block: dict, entry: dict, used_invite: Optional[str] = None, at: Optional[int] = None) -> dict:
    """The block with one more allowed computer. The pairing code it came with, and every expired one,
    are dropped."""
    ms = machines(block)
    if len(ms) >= MAX_MACHINES:
        raise ChipError(f"the allow list is full ({MAX_MACHINES} computers); remove one first")
    if entry["name"] in {m.get("name") for m in ms}:
        raise ChipError(f"'{entry['name']}' is already on the allow list")
    keep = [i for i in _live_invites(block, now() if at is None else at) if i.get("name") != used_invite]
    return _block(_recovery(block), ms + [entry], keep)


def reseal_block(old: dict, secret: bytes, pcr: Optional[str] = None, name: Optional[str] = None) -> dict:
    """The same secret also sealed to the chip that is here now (the recovery path). Entries for chips
    that can no longer open it stay until removed: KOS cannot tell a dead chip from one that is away."""
    if pcr is None:
        ms = machines(old)
        pcr = ms[-1].get("pcr", "") if ms else DEFAULT_PCR
    entry = machine_entry(secret, pcr, free_name(old, name))
    return with_machine(old, entry)


def add_invite(block: dict, secret: bytes, name: Optional[str], hours: int = PAIR_HOURS,
               at: Optional[int] = None) -> tuple[dict, bytes]:
    """(new block, the pairing code). The code is shown once and never stored, only its wrap."""
    if not isinstance(hours, int) or not 1 <= hours <= PAIR_MAX_HOURS:
        raise ChipError(f"a pairing code lasts 1 to {PAIR_MAX_HOURS} hours")
    at = now() if at is None else at
    live = _live_invites(block, at)
    name = free_name(_block(_recovery(block), machines(block), live), name)
    if len(machines(block)) + len(live) >= MAX_MACHINES:
        raise ChipError(f"the allow list is full ({MAX_MACHINES} computers and codes); remove one first")
    code = new_recovery_key()
    inv = {"name": name, "wrapped": wrap_secret(code, secret, PAIR_LABEL), "expires": at + hours * 3600}
    return _block(_recovery(block), machines(block), live + [inv]), code


def redeem(block: dict, code: bytes, at: Optional[int] = None) -> tuple[bytes, str]:
    """(the chip secret, the code's computer name) for a pairing code that is still live."""
    at = now() if at is None else at
    for inv in _live_invites(block, at):
        try:
            return unwrap_secret(code, inv.get("wrapped", ""), PAIR_LABEL), str(inv.get("name", ""))
        except ChipError:
            continue
    raise ChipError("that pairing code is not one this drive is waiting for (used, removed or expired)")


def without(block: dict, name: str, at: Optional[int] = None) -> tuple[dict, str]:
    """(new block, 'computer' or 'code'): drop an allowed computer or a pending pairing code by name.
    The last computer is never dropped here."""
    ms, live = machines(block), _live_invites(block, now() if at is None else at)
    if any(i.get("name") == name for i in invites(block)):
        return _block(_recovery(block), ms, [i for i in live if i.get("name") != name]), "code"
    keep = [m for m in ms if m.get("name") != name]
    if len(keep) == len(ms):
        raise ChipError(f"no computer or pairing code called '{name}' (see: kos chip allow)")
    if not keep:
        raise ChipError("that is the last allowed computer; to stop using the chip, run: kos chip remove")
    return _block(_recovery(block), keep, live), "computer"
