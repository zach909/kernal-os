"""Per-app durable storage, owned and written by the OS.

The sandbox gives an app one scratch directory that is wiped the moment the
app ends (``cache.py``), so a document editor, a contact manager or a task
list could never keep anything. The vault is the OS-mediated answer, in the
same spirit as every other capability here: the app only *asks* (a ``vault``
command), the OS decides, the OS touches the disk.

* needs the ``storage`` permission in the manifest, and the app must have
  been permitted to run (that is enforced before the session even starts);
* each app sees only its own vault - the name is the OS's, never the app's;
* keys are plain names (no paths, so no traversal), values are text;
* item size, item count and total size are capped.

Shared folders are the same store at a different path; who may open one is decided
by spaces.py and the universal permission store.

Sealed shared folders: a shared folder opened by an app that ships
``permissions.json`` is sealed with its level's keys (kos/capability.LevelRing):
every item and its summary is encrypted, signed for that level, and bound to its
folder and key name, so it cannot be read below the level, forged by a lower
level, or moved to another name or folder. Any failure is the one error
``refused``. The ring is built by the OS from the password-typed data key when
the app starts; the app never holds it.

Gap, stated honestly: private data, cookies, passwords and folders of apps with
no levels are still stored in clear on the (LUKS2-encrypted) root volume.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .paths import Paths, atomic_write
from .summary import summarize

KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
MAX_ITEM = 400_000          # characters; keeps one message under the 1 MiB wire limit
MAX_ITEMS = 500
MAX_TOTAL = 64 << 20


class VaultError(Exception):
    pass


class Vault:
    """A folder of named text items. By default an app's private data folder;
    pass ``directory`` for a shared space (see spaces.py)."""

    def __init__(self, paths: Paths, app: str = "", directory: Path | None = None,
                 ring=None, level: int | None = None, bind: str = ""):
        """``ring``/``level``/``bind``: a shared folder sealed at ``level`` (kos/capability.LevelRing). Every
        item is sealed and bound to ``bind`` (the folder's name) and its key, so it opens only there."""
        from .appdirs import AppDirs
        self.dir = directory if directory is not None else AppDirs(paths, app).data
        self.ring, self.level, self.bind = ring, level, bind

    # -- sealing ------------------------------------------------------------------------------------
    def _context(self, path: Path) -> bytes:
        where = path.name if path.parent == self.dir else f".summaries/{path.name}"
        return f"kos-space:{self.bind}/{where}\n".encode("utf-8")

    def _encode(self, path: Path, text: str) -> bytes:
        data = text.encode("utf-8")
        if self.ring is None:
            return data
        from .capability import CapabilityError
        try:
            return self.ring.seal(self.level, self._context(path) + data)
        except CapabilityError:
            raise VaultError("refused") from None

    def _decode(self, path: Path, data: bytes) -> str:
        if self.ring is None:
            try:
                return data.decode("utf-8")
            except UnicodeDecodeError:
                raise VaultError("refused") from None
        from .capability import CapabilityError
        try:
            plain = self.ring.open(self.level, data)
            ctx = self._context(path)
            if plain[:len(ctx)] != ctx:
                raise CapabilityError("refused")                 # moved here from another name or folder
            return plain[len(ctx):].decode("utf-8")
        except (CapabilityError, UnicodeDecodeError):
            pass
        raise VaultError("refused")

    def _read(self, path: Path):
        try:
            return self._decode(path, path.read_bytes())
        except FileNotFoundError:
            return None

    def _path(self, key: str) -> Path:
        if not isinstance(key, str) or not KEY_RE.match(key):
            raise VaultError("key must be lowercase letters, digits, '.', '_' or '-'")
        return self.dir / key

    def _ensure(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)

    def keys(self) -> list[str]:
        if not self.dir.is_dir():
            return []
        return sorted(p.name for p in self.dir.iterdir()
                      if p.is_file() and not p.name.startswith("."))

    def get(self, key: str):
        return self._read(self._path(key))

    def put(self, key: str, value: str) -> None:
        p = self._path(key)
        if not isinstance(value, str) or len(value) > MAX_ITEM:
            raise VaultError(f"value must be text of at most {MAX_ITEM} characters")
        self._ensure()
        data = self._encode(p, value)
        existing = p.stat().st_size if p.exists() else 0
        if not p.exists() and len(self.keys()) >= MAX_ITEMS:
            raise VaultError(f"vault is full ({MAX_ITEMS} items)")
        total = sum(q.stat().st_size for q in self.dir.iterdir() if q.is_file())
        if total - existing + len(data) > MAX_TOTAL:
            raise VaultError("vault is out of space")
        atomic_write(p, data)
        self._write_summary(key, value)

    def _summary_path(self, key: str) -> Path:
        self._path(key)                                   # same key check
        return self.dir.joinpath(".summaries", f"{key}.txt")

    def _write_summary(self, key: str, value: str) -> None:
        """Every item has a text summary next to it (see summary.py). It is a
        dot-folder, so it is not an item: it is not listed and not counted."""
        sp = self._summary_path(key)
        sp.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(sp.parent, 0o700)
        atomic_write(sp, self._encode(sp, summarize(key, value.encode("utf-8")) + "\n"))

    def summary(self, key: str):
        """The text summary of an item, or None if there is no such item. An item
        written before summaries existed gets one the first time it is asked for."""
        value = self.get(key)
        if value is None:
            return None
        text = self._read(self._summary_path(key))
        if text is None:
            self._write_summary(key, value)
            text = self._read(self._summary_path(key))
        return text.strip()

    def seal_legacy(self) -> int:
        """Seal every item still in clear (written before this folder had level keys). An item that already
        opens with this folder's keys is left alone, so a seal cut short by a crash can simply run again.
        Anything that neither opens nor is text is refused, and nothing is marked sealed. Returns how many
        items were sealed now."""
        if self.ring is None:
            raise VaultError("refused")
        n = 0
        for key in self.keys():
            p = self._path(key)
            raw = p.read_bytes()
            try:
                value = self._decode(p, raw)
            except VaultError:
                try:
                    value = raw.decode("utf-8")
                except UnicodeDecodeError:
                    raise VaultError("refused") from None
                atomic_write(p, self._encode(p, value))
                n += 1
            self._write_summary(key, value)                     # the old summary was in clear too
        sdir = self.dir.joinpath(".summaries")
        if sdir.is_dir():                                       # summaries of items that are gone
            alive = {f"{k}.txt" for k in self.keys()}
            for q in sdir.iterdir():
                if q.is_file() and q.name not in alive:
                    q.unlink()
        return n

    def delete(self, key: str) -> bool:
        try:
            self._path(key).unlink()
        except FileNotFoundError:
            return False
        try:
            self._summary_path(key).unlink()
        except FileNotFoundError:
            pass
        return True
