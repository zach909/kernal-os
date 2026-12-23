"""The drive itself: folders and files on the KOS computer, as plain calls. Nothing is kept on this computer.

The KOS side checks every path, every write and every hash again (kos/syncer.py); what is checked here is what
the KOS computer sends *us*, because a name in a listing ends up in a page and in a file manager.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass
from typing import Iterator, Optional

from .link import Client, LinkDead, Refused, _CONTROL

CHUNK = 192 * 1024
PAGE = 500
MAX_ITEMS = 100_000
MAX_WRITE = 256 << 20          # a file being saved is held in memory (never on this computer's disk) until sent


@dataclass(frozen=True)
class Item:
    name: str
    is_dir: bool
    size: int
    mtime: int
    digest: str = ""


def _item(d) -> Item:
    if not (isinstance(d, dict) and isinstance(d.get("name"), str) and type(d.get("dir")) is bool
            and type(d.get("n")) is int and d["n"] >= 0 and type(d.get("m")) is int and 0 <= d["m"] < 1 << 36):
        raise Refused("the KOS computer sent a bad listing")
    name = d["name"]
    if "/" in name or "\\" in name or name in (".", "..") or _CONTROL.search(name):
        raise Refused("the KOS computer listed a name this computer refuses")
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        raise Refused("the KOS computer listed a name this computer refuses") from None
    return Item(name, d["dir"], d["n"], d["m"], d.get("h") if isinstance(d.get("h"), str) else "")


class Drive:
    def __init__(self, client: Client, folder: str, read_only: bool = False):
        self.client, self.folder, self.read_only = client, folder, read_only

    def _read(self, **args) -> dict:
        return self.client.call("sync.read", f"space {self.folder}", {"space": self.folder, **args})

    def _apply(self, op: str, path: str, **args) -> dict:
        if self.read_only:
            raise Refused("this drive was opened read-only")
        return self.client.call("sync.apply", f"space {self.folder}", {"space": self.folder, "op": op, "path": path, **args})

    # -- looking
    def stat(self, path: str, want_hash: bool = False) -> Item:
        return _item(self._read(mode="stat", path=path, hash=want_hash))

    def find(self, path: str, want_hash: bool = False) -> Optional[Item]:
        """The item, or None when nothing is there. Any other refusal (paused, said no) is still raised."""
        try:
            return self.stat(path, want_hash)
        except Refused as e:
            if str(e).endswith(": gone"):
                return None
            raise

    def list(self, path: str) -> list[Item]:
        out, after = [], ""
        while True:
            d = self._read(mode="list", path=path, after=after, limit=PAGE)
            items = d.get("items")
            if not isinstance(items, list) or len(out) + len(items) > MAX_ITEMS:
                raise Refused("the KOS computer sent a bad listing")
            out += [_item(x) for x in items]
            following = d.get("next")
            if not following:
                return out
            if not isinstance(following, str) or following <= after:
                raise Refused("the KOS computer sent a bad listing")
            after = following

    def read(self, path: str, start: int, length: int) -> Iterator[bytes]:
        """Exactly ``length`` bytes from ``start``, or an error part way: never a short file passed off as whole."""
        while length:
            d = self._read(mode="chunk", path=path, offset=start, length=min(CHUNK, length))
            try:
                data = base64.b64decode(d.get("data", ""), validate=True)
            except (binascii.Error, ValueError, TypeError):
                raise Refused(f"{path}: bad data") from None
            if not data or len(data) > length:
                raise Refused(f"{path}: changed while it was being read")
            yield data
            start += len(data)
            length -= len(data)

    # -- changing
    def write(self, path: str, data: bytes) -> bool:
        """Save a whole file. True if it is new. The KOS computer keeps the old version in its trash, and
        refuses if the file changed between looking and saving."""
        if self.read_only:
            raise Refused("this drive was opened read-only")
        old = self.find(path, want_hash=True)
        if old and old.is_dir:
            raise Refused(f"{path}: is a folder")
        digest = hashlib.sha256(data).hexdigest()
        if old and old.digest == digest:
            return False
        self._apply("begin", path, size=len(data), hash=digest, replaces=old.digest if old else None)
        for off in range(0, len(data), CHUNK):
            self._apply("chunk", path, offset=off, data=base64.b64encode(data[off:off + CHUNK]).decode("ascii"))
        self._apply("end", path)
        return old is None

    def mkdir(self, path: str) -> None:
        self._apply("mkdir", path)

    def rename(self, path: str, to: str) -> None:
        self._apply("rename", path, to=to)

    def remove(self, path: str) -> None:
        """Files go to the trash on the KOS computer; folders are removed once they are empty."""
        item = self.stat(path, want_hash=True)
        if not item.is_dir:
            self._apply("trash", path, hash=item.digest)
            return
        for child in self.list(path):
            self.remove(f"{path}/{child.name}")
        self._apply("rmdir", path)

    @property
    def dead(self) -> bool:
        return self.client.dead


__all__ = ["Drive", "Item", "LinkDead", "Refused", "MAX_WRITE"]
