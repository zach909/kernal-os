"""This computer's key and the KOS computers it is linked with, in one file sealed under a password.

scrypt from the password, then ChaCha20-Poly1305. A wrong password and a damaged file give the same error.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"KOSDRIVE1"
COST = 1 << 17


class KeyFileError(Exception):
    pass


def default_file() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home())
    elif sys.platform == "darwin":
        base = Path.home().joinpath("Library", "Application Support")
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home().joinpath(".config"))
    return base.joinpath("kosdrive", "keys.bin")


def _key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=COST, r=8, p=1).derive(password.encode("utf-8"))


def new() -> dict:
    return {"seed": os.urandom(32).hex(), "peers": {}}


def load(file: Path, password: str) -> dict:
    try:
        blob = file.read_bytes()
    except FileNotFoundError:
        raise KeyFileError("this computer is not linked with a KOS computer yet: run 'pair' first") from None
    head = len(MAGIC)
    try:
        if blob[:head] != MAGIC:
            raise ValueError
        salt, nonce, body = blob[head:head + 16], blob[head + 16:head + 28], blob[head + 28:]
        data = json.loads(ChaCha20Poly1305(_key(password, salt)).decrypt(nonce, body, MAGIC))
        if len(bytes.fromhex(data["seed"])) != 32 or not isinstance(data["peers"], dict):
            raise ValueError
        return data
    except (InvalidTag, ValueError, KeyError, TypeError):
        raise KeyFileError("the key file did not open (wrong password, or the file is damaged)") from None


def save(file: Path, password: str, data: dict) -> None:
    salt, nonce = os.urandom(16), os.urandom(12)
    blob = MAGIC + salt + nonce + ChaCha20Poly1305(_key(password, salt)).encrypt(
        nonce, json.dumps(data).encode("utf-8"), MAGIC)
    file.parent.mkdir(parents=True, exist_ok=True)
    tmp = file.with_name(file.name + ".new")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(blob)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, file)
