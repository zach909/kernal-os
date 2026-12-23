"""The KOS link, spoken from a computer that is not KOS (docs/SYNC.md, sections 2 to 4).

One TCP connection, mutually authenticated with pinned Ed25519 keys, fresh X25519 keys every time,
ChaCha20-Poly1305 records with counters. Any failure ends the connection; nothing is retried in the clear.
The primitives are the vetted ``cryptography`` ones. Whole numbers only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import socket
import struct
import threading
from dataclasses import dataclass
from typing import Optional

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

LABEL = b"kos:link:v1"
PLATFORMS = ("kos", "linux", "windows", "macos", "android", "ios")
MAX_PLAIN = 1 << 20
CONNECT_TIMEOUT = 15
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


class LinkDead(Exception):
    """The connection cannot be used any more (or never came up)."""


class Refused(Exception):
    """The KOS computer answered no. The connection is still good."""


def clean(text, limit: int = 300) -> str:
    """Text the other computer chose: shown, never obeyed."""
    return _CONTROL.sub("", text if isinstance(text, str) else "")[:limit]


def raw_public(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def device_id(public: bytes) -> str:
    return hashlib.sha256(public).hexdigest()[:32]


def _loads(raw: bytes) -> dict:
    def bad(_token):
        raise ValueError("non-whole number")
    try:
        msg = json.loads(raw.decode("utf-8"), parse_float=bad, parse_constant=bad)
    except (ValueError, RecursionError):
        raise LinkDead("the KOS computer sent something that is not a message") from None
    if not isinstance(msg, dict):
        raise LinkDead("the KOS computer sent something that is not a message")
    return msg


class Channel:
    """The record layer: ``length || ciphertext``, one counter for each direction."""

    def __init__(self, sock: socket.socket, send_key: bytes, recv_key: bytes):
        self.sock = sock
        self._send, self._recv = ChaCha20Poly1305(send_key), ChaCha20Poly1305(recv_key)
        self._send_n = self._recv_n = 0
        self.dead = False

    def _seal(self, kind: int, payload: bytes) -> None:
        if self.dead:
            raise LinkDead("the connection is closed")
        header = struct.pack(">I", len(payload) + 17)
        nonce = bytes(4) + self._send_n.to_bytes(8, "big")
        self._send_n += 1
        try:
            self.sock.sendall(header + self._send.encrypt(nonce, bytes([kind]) + payload, header))
        except OSError as e:
            self.dead = True
            raise LinkDead(f"the connection was lost ({e})") from None

    def send(self, obj: dict) -> None:
        raw = json.dumps(obj, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(raw) > MAX_PLAIN:
            raise Refused("that message is too large")
        self._seal(0, raw)

    def recv(self) -> dict:
        if self.dead:
            raise LinkDead("the connection is closed")
        try:
            header = recv_exact(self.sock, 4)
            length = struct.unpack(">I", header)[0]
            if not 17 <= length <= MAX_PLAIN + 17:
                raise LinkDead("the connection was damaged")
            nonce = bytes(4) + self._recv_n.to_bytes(8, "big")
            body = self._recv.decrypt(nonce, recv_exact(self.sock, length), header)
            self._recv_n += 1
            if body[0] == 1:
                raise LinkDead("the KOS computer closed the connection")
            if body[0] != 0:
                raise LinkDead("the connection was damaged")
            return _loads(body[1:])
        except InvalidTag:
            self.dead = True
            raise LinkDead("the connection was damaged or tampered with") from None
        except OSError as e:
            self.dead = True
            raise LinkDead(f"the connection was lost ({e})") from None
        except LinkDead:
            self.dead = True
            raise

    def close(self) -> None:
        if not self.dead:
            try:
                self._seal(1, b"")
            except LinkDead:
                pass
        self.dead = True
        self.sock.close()


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise LinkDead("the connection was cut")
        buf += part
    return bytes(buf)


def handshake(sock: socket.socket, seed: bytes, expect: Optional[bytes]) -> tuple[Channel, bytes, str]:
    """This side always opens the connection. ``expect`` is the pinned key; ``None`` only when pairing, where
    the person comparing the code on both screens is what proves who is there. -> (channel, peer key, code)"""
    me, eph, nonce = Ed25519PrivateKey.from_private_bytes(seed), X25519PrivateKey.generate(), os.urandom(16)
    id_i, eph_i = raw_public(me), raw_public(eph)
    try:
        sock.settimeout(CONNECT_TIMEOUT)
        sock.sendall(eph_i + id_i + nonce)
        reply = recv_exact(sock, 144)
        eph_r, id_r, nonce_r, sig_r = reply[:32], reply[32:64], reply[64:80], reply[80:]
        if id_r == id_i:
            raise LinkDead("that is this computer talking to itself")
        if expect is not None and not hmac.compare_digest(id_r, expect):
            raise LinkDead("that is not the KOS computer this one was linked with")
        tr = eph_i + eph_r + id_i + id_r + nonce + nonce_r
        Ed25519PublicKey.from_public_bytes(id_r).verify(sig_r, LABEL + b"R" + tr)
        sock.sendall(me.sign(LABEL + b"I" + tr))
        shared = eph.exchange(X25519PublicKey.from_public_bytes(eph_r))
        sock.settimeout(None)               # a person types a password on the other side: wait for them
    except (InvalidSignature, ValueError):
        sock.close()
        raise LinkDead("the other computer could not prove who it is") from None
    except OSError as e:
        sock.close()
        raise LinkDead(f"could not set up the connection ({e})") from None
    except LinkDead as e:
        sock.close()
        if "cut" in str(e):
            raise LinkDead("the KOS computer hung up: is this computer linked with it, and is it waiting?") from None
        raise
    salt = hashlib.sha256(LABEL + tr).digest()

    def derive(info: bytes, length: int) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=LABEL + info).derive(shared)
    keys = derive(b"keys", 64)
    code = f"{int.from_bytes(derive(b'sas', 4), 'big') % 1_000_000:06d}"
    return Channel(sock, keys[:32], keys[32:]), id_r, code


def connect(host: str, port: int) -> socket.socket:
    try:
        return socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    except OSError as e:
        raise LinkDead(f"could not reach {host} port {port} ({e}). Is the KOS computer waiting for a device?") from None


@dataclass
class Offer:
    channel: Channel
    public: bytes
    code: str
    name: str
    platform: str


def start_pairing(sock: socket.socket, seed: bytes, name: str, platform: str) -> Offer:
    channel, public, code = handshake(sock, seed, None)
    channel.send({"t": "hello", "name": name, "platform": platform})
    msg = channel.recv()
    their = clean(msg.get("name"), 40).strip()
    if msg.get("t") != "hello" or set(msg) - {"t", "name", "platform"} or not their \
            or msg.get("platform") not in PLATFORMS:
        channel.close()
        raise LinkDead("the other computer did not introduce itself")
    return Offer(channel, public, code, their, msg["platform"])


def finish_pairing(offer: Offer, same: bool) -> bool:
    """Say whether the codes matched, and hear the other owner's answer. True only if both said yes."""
    try:
        offer.channel.send({"t": "pair", "ok": bool(same)})
        reply = offer.channel.recv()
        return bool(same) and reply.get("t") == "pair" and reply.get("ok") is True
    finally:
        offer.channel.close()


class Client:
    """One request at a time, from any thread."""

    def __init__(self, channel: Channel):
        self.channel = channel
        self._id = 0
        self._lock = threading.Lock()

    @property
    def dead(self) -> bool:
        return self.channel.dead

    def call(self, action: str, target: str, args: dict) -> dict:
        with self._lock:
            self._id += 1
            self.channel.send({"t": "req", "id": self._id, "action": action, "target": target, "args": args})
            msg = self.channel.recv()
            if (msg.get("t") != "res" or msg.get("id") != self._id or type(msg.get("ok")) is not bool
                    or not isinstance(msg.get("detail"), str) or not isinstance(msg.get("data"), dict)):
                self.channel.close()
                raise LinkDead("the KOS computer sent an answer that does not match the question")
        if not msg["ok"]:
            raise Refused(clean(msg["detail"]) or "refused")
        return msg["data"]

    def close(self) -> None:
        self.channel.close()
