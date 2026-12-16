"""``kos snapshot``: whole-system snapshots, so the entire OS can be rolled back.

    kos snapshot create [NAME]            record the whole system as it is now (password)
    kos snapshot list                     the snapshots, newest last (password: their names are sealed)
    kos snapshot restore ID [--dry-run]   roll the whole system back to snapshot ID (owner's password)
    kos snapshot remove ID                delete one (password); chunks nothing else uses go with it

What "the whole system" is
--------------------------
KOS's root is ext4 on LUKS2 (image/mkimage.sh). ext4 has no block-level snapshots, so a snapshot here is a
file-level copy of every tree the OS is made of, relative to ``KOS_ROOT``:

    opt/kos      the KOS code         etc        system configuration     var/lib/kos   KOS state
    usr, bin, sbin, lib, lib32, lib64, libx32    the Linux userland under KOS

Each file's type, mode, owner, times, extended attributes (file capabilities included), symlink target and
content are recorded. Directories are walked without following symlinks (``bin -> usr/bin`` on a merged-/usr
system is recorded as the link it is). Device nodes, sockets and FIFOs are not copied (the kernel makes
those). What is NOT in a snapshot, on purpose:

* **Your files.** ``/home`` is never captured and never touched: rolling the OS back must not take your
  documents back with it. Back them up with ``kos backup``.
* **Security state that must only ever move forward** (``KEEP``): the password verifier and the keyring
  (rolling them back would bring back a password you changed because it leaked), the failed-password
  throttle (rolling it back would reset a lockout), the audit log (a rollback must not erase the record of
  what happened, least of all the restore itself), autonomy grants (a revoked grant must stay revoked), the
  administrator lease, the quarantine, and the snapshot and backup stores themselves. Restore leaves these
  exactly as they are now. Data sealed under the keyring still opens after a restore: a password change
  re-wraps the data key, it never replaces it (kos/crypto.py).

How it is stored (rule 8: encrypted at rest)
--------------------------------------------
* File content is cut into chunks of ``CHUNK`` bytes, each compressed (zlib) and then sealed with
  ``crypto.seal`` (AES-256-GCM under a purpose subkey of the data key). A chunk is named by
  HMAC-SHA256 of its plain bytes under another subkey, so the same bytes are stored once across every
  snapshot - and the name tells nobody without the key what the bytes are.
* A snapshot's manifest (every entry above, plus its name and time) is compressed and sealed too, so even the
  list of what is installed is ciphertext on disk.
* Every read re-checks: AES-GCM authenticates each blob, and an opened chunk must hash back to its own name,
  so a chunk swapped for another one is refused. Any failure - wrong key, a flipped byte, a swapped or missing
  chunk, a manifest that names a path outside the system trees - is the ONE uniform error ``cannot decrypt``.

Restore
-------
1. Cheap refusals first: the administrator keyboard must be booted (a restore is a write).
2. The OWNER's password for ``snapshot.restore`` (an admin password is not enough: ``Authority.OWNER_ONLY``).
3. The live system is compared with the snapshot, file by file, by content (a keyed hash of every byte, not
   size or time, which anything can fake).
4. Every file the restore would write is decrypted, verified and scanned (kos/scan.py) BEFORE anything is
   changed. One flagged file - or one too large to scan - refuses the whole restore, and nothing is written.
5. The system as it is now is recorded first, as an automatic snapshot "before restoring ID", so a restore
   can itself be rolled back.
6. Then: directories, files (each written to a temporary name and renamed over the old one, so a running
   program keeps the old file it already opened), symlinks, then everything the snapshot does not have is
   deleted, deepest first. Nothing is ever written through a symlinked parent directory.
7. Reboot afterwards: programs already running still have the old code in memory.

``--dry-run`` does steps 1-4 and prints the plan; it changes nothing.

Honest limits
-------------
* File level, not block level: a power cut in the middle of step 6 leaves a system that is part old, part
  new. Run the same restore again to finish it (it only writes what still differs), or roll back with the
  automatic snapshot from step 5.
* Owners are only restored when the restore runs as root (it does on a real KOS install).
* Restoring a snapshot taken before this command existed puts back code that does not have it; the
  snapshots stay on disk but need a KOS that has ``kos snapshot`` to restore them.
* Reading is by bytes, not by cell fill level (rule 9): no KOS driver supplies levels yet (README gaps).
* Python, like the rest of the core today: not yet a native binary.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import time
import zlib
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator, Optional

from . import crypto
from .auth import Authority
from .paths import Paths, atomic_write
from .scan import MAX_SCAN, ScanResult, scan_bytes

TREES = ("opt/kos", "etc", "usr", "bin", "sbin", "lib", "lib32", "lib64", "libx32", "var/lib/kos")

# Never captured, never changed or deleted by a restore. Paths relative to the root; a directory covers
# everything under it.
KEEP = (
    "etc/kos/auth.json",                 # the password verifier (and chip binding)
    "etc/kos/autonomy.key",
    "var/lib/kos/keyring.bin",
    "var/lib/kos/keyring.bin.new",
    "var/lib/kos/auth-throttle.json",
    "var/lib/kos/log",                   # the audit log and every other log
    "var/lib/kos/autonomy",
    "var/lib/kos/autonomy_privileged",
    "var/lib/kos/admin-lease.json",
    "var/lib/kos/quarantine",
    "var/lib/kos/snapshots",
    "var/lib/kos/backup",
    "var/lib/kos/firmware-backup",
)

CHUNK = 4 << 20                  # 4 MiB of plain bytes per chunk
MAX_ENTRIES = 2_000_000
MAX_NAME = 80
MAX_XATTR = 64 << 10
_ID_RE = re.compile(r"^[0-9a-f]{12}$")
_CHUNK_RE = re.compile(r"^[0-9a-f]{64}$")
CHUNK_PURPOSE = "snapshot-chunk"
CHUNK_ID_PURPOSE = "snapshot-chunk-id"
MANIFEST_PURPOSE = "snapshot-manifest"
FORMAT = 1


class SnapshotError(Exception):
    """A refusal that is not about the stored data (bad name, unknown id, keyboard, flagged file...)."""


def _uniform() -> crypto.CryptoError:
    return crypto.CryptoError()            # "cannot decrypt": the same text for every broken store


# ------------------------------------------------------------------------------------------ helpers ----
def _now() -> int:
    return time.time_ns() // 1_000_000_000


def _show(text: str) -> str:
    """Printable only: a name or path never moves the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def check_name(name: str) -> str:
    name = (name or "").strip()
    if not name:
        return ""
    if len(name) > MAX_NAME or not name.isprintable():
        raise SnapshotError(f"a snapshot name is up to {MAX_NAME} printable characters")
    return name


def check_id(ident: str) -> str:
    if not isinstance(ident, str) or not _ID_RE.match(ident):
        raise SnapshotError("no such snapshot")
    return ident


def _kept(rel: str) -> bool:
    return any(rel == k or rel.startswith(k + "/") for k in KEEP)


def _in_trees(rel: str) -> bool:
    return any(rel == t or rel.startswith(t + "/") for t in TREES)


def _safe_rel(rel) -> bool:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\x00" in rel:
        return False
    parts = rel.split("/")
    return all(p not in ("", ".", "..") for p in parts) and _in_trees(rel) and not _kept(rel)


def _human(n: int) -> str:
    for unit in ("bytes", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:,} {unit}"
        n //= 1024
    return f"{n:,} GiB"


def _when(sec: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(sec))


# ----------------------------------------------------------------------------------------- the store ----
class Store:
    """The sealed store under ``<state>/snapshots``. Holds the open data key only while a grant is held."""

    def __init__(self, paths: Paths, dek: bytearray):
        self.paths = paths
        self.dir = paths.snapshots
        self.chunks = self.dir.joinpath("chunks")
        self._dek = dek
        self._idkey = crypto.purpose_key(dek, CHUNK_ID_PURPOSE)

    def ensure(self) -> None:
        for d in (self.dir, self.chunks):
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)

    # chunks
    def chunk_id(self, data: bytes) -> str:
        return hmac.new(self._idkey, data, hashlib.sha256).hexdigest()

    def _chunk_path(self, cid: str) -> Path:
        return self.chunks.joinpath(cid[:2]).joinpath(cid)

    def put_chunk(self, data: bytes) -> tuple[str, bool]:
        cid = self.chunk_id(data)
        path = self._chunk_path(cid)
        if path.exists():
            return cid, False
        path.parent.mkdir(exist_ok=True)
        os.chmod(path.parent, 0o700)
        atomic_write(path, crypto.seal(self._dek, CHUNK_PURPOSE, zlib.compress(data, 6)))
        return cid, True

    def get_chunk(self, cid: str) -> bytes:
        if not isinstance(cid, str) or not _CHUNK_RE.match(cid):
            raise _uniform()
        try:
            blob = self._chunk_path(cid).read_bytes()
            d = zlib.decompressobj()
            data = d.decompress(crypto.open_(self._dek, CHUNK_PURPOSE, blob), CHUNK + 1)
        except (OSError, zlib.error, crypto.CryptoError):
            raise _uniform() from None
        if len(data) > CHUNK or d.unconsumed_tail or not hmac.compare_digest(self.chunk_id(data), cid):
            raise _uniform()
        return data

    def all_chunks(self) -> Iterator[Path]:
        if self.chunks.is_dir():
            for sub in self.chunks.iterdir():
                if sub.is_dir():
                    yield from sub.iterdir()

    # manifests
    def _manifest_path(self, sid: str) -> Path:
        return self.dir.joinpath(f"{sid}.snap")

    def ids(self) -> list[str]:
        if not self.dir.is_dir():
            return []
        return sorted(p.stem for p in self.dir.glob("*.snap") if _ID_RE.match(p.stem))

    def save_manifest(self, doc: dict) -> None:
        raw = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()
        atomic_write(self._manifest_path(doc["id"]), crypto.seal(self._dek, MANIFEST_PURPOSE, zlib.compress(raw, 6)))

    def load_manifest(self, sid: str) -> dict:
        check_id(sid)
        path = self._manifest_path(sid)
        if not path.exists():
            raise SnapshotError("no such snapshot")
        try:
            doc = json.loads(zlib.decompress(crypto.open_(self._dek, MANIFEST_PURPOSE, path.read_bytes())))
        except (OSError, zlib.error, ValueError, crypto.CryptoError):
            raise _uniform() from None
        if not _valid_manifest(doc, sid):
            raise _uniform()
        return doc

    def remove_manifest(self, sid: str) -> None:
        self._manifest_path(check_id(sid)).unlink()


def _valid_manifest(doc, sid: str) -> bool:
    """A manifest that opened is still checked: one that names a path outside the system trees, a kept path,
    or a malformed entry is treated exactly like a broken seal."""
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or doc.get("id") != sid:
        return False
    if not isinstance(doc.get("name"), str) or not isinstance(doc.get("created"), int):
        return False
    entries = doc.get("entries")
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        return False
    for e in entries:
        if not isinstance(e, dict) or not _safe_rel(e.get("p")) or e.get("t") not in ("f", "d", "l", "s"):
            return False
        if e["t"] == "f" and not (isinstance(e.get("c"), list) and all(isinstance(c, str) and _CHUNK_RE.match(c)
                                                                     for c in e["c"])):
            return False
        if e["t"] == "f" and (not isinstance(e.get("z"), int) or isinstance(e.get("z"), bool) or e["z"] < 0):
            return False
        if e["t"] == "l" and not isinstance(e.get("l"), str):
            return False
        if e["t"] in ("f", "d", "l"):
            for k in ("m", "u", "g", "mt"):
                if not isinstance(e.get(k), int) or isinstance(e.get(k), bool):
                    return False
    return True


@contextmanager
def _locked(paths: Paths) -> Iterator[None]:
    paths.snapshots.mkdir(parents=True, exist_ok=True)
    os.chmod(paths.snapshots, 0o700)
    fd = os.open(paths.snapshots.joinpath(".lock"), os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


@contextmanager
def _opened(paths: Paths, grant, create: bool = False) -> Iterator[Store]:
    dek = crypto.dek_for(paths, grant, create=create)
    try:
        yield Store(paths, dek)
    finally:
        crypto.wipe(dek)


# ------------------------------------------------------------------------------------- walking a tree ----
@dataclass
class Live:
    """One thing on disk, found by the walker."""
    rel: str
    kind: str                    # f d l (or "x" for a device/socket/fifo, never copied)
    st: os.stat_result


def _walk(root: Path, skipped: list) -> Iterator[Live]:
    """Every entry under the system trees, parents before children, symlinks never followed, kept paths and
    special files left out. A directory that cannot be read is reported in ``skipped`` (and left alone by a
    restore: it is recorded as an "s" entry)."""
    for top in TREES:
        p = root.joinpath(top)
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            continue
        except OSError as e:
            skipped.append((top, e.strerror or "unreadable"))
            continue
        yield from _walk_entry(root, top, st, skipped)


def _kind(st: os.stat_result) -> str:
    if stat.S_ISREG(st.st_mode):
        return "f"
    if stat.S_ISDIR(st.st_mode):
        return "d"
    if stat.S_ISLNK(st.st_mode):
        return "l"
    return "x"


def _walk_entry(root: Path, rel: str, st: os.stat_result, skipped: list) -> Iterator[Live]:
    if _kept(rel):
        return
    kind = _kind(st)
    yield Live(rel, kind, st)
    if kind != "d":
        return
    try:
        with os.scandir(root.joinpath(rel)) as it:
            children = sorted((e.name, e) for e in it)
    except OSError as e:
        skipped.append((rel, e.strerror or "unreadable"))
        return
    for name, e in children:
        child = f"{rel}/{name}"
        try:
            cst = e.stat(follow_symlinks=False)
        except OSError as err:
            skipped.append((child, err.strerror or "unreadable"))
            continue
        yield from _walk_entry(root, child, cst, skipped)


def _xattrs(path: Path) -> dict:
    out = {}
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except OSError:
        return out
    for n in sorted(names):
        try:
            v = os.getxattr(path, n, follow_symlinks=False)
        except OSError:
            continue
        if len(v) <= MAX_XATTR:
            out[n] = base64.b64encode(v).decode()
    return out


def _file_chunks(path: Path, each: Callable[[bytes], str]) -> list[str]:
    """Read a regular file without following a symlink swapped in after the walk, CHUNK bytes at a time."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise OSError(0, "not a regular file any more")
        ids = []
        while True:
            data = f.read(CHUNK)
            if not data:
                break
            ids.append(each(data))
        return ids


# ------------------------------------------------------------------------------------------- create ----
@dataclass
class CreateReport:
    id: str
    name: str
    files: int = 0
    dirs: int = 0
    links: int = 0
    bytes: int = 0
    new_bytes: int = 0
    new_chunks: int = 0
    skipped: list = field(default_factory=list)

    def summary(self) -> str:
        s = (f"snapshot {self.id}" + (f" '{_show(self.name)}'" if self.name else "")
             + f": {self.files:,} files, {self.dirs:,} folders, {self.links:,} links, {_human(self.bytes)}; "
             + f"{_human(self.new_bytes)} new in {self.new_chunks:,} chunks (the rest was already stored)")
        if self.skipped:
            s += f"; {len(self.skipped):,} not copied (left alone by a restore)"
        return s


def _record(store: Store, root: Path, report: CreateReport) -> list[dict]:
    entries: list[dict] = []
    skipped: list = []

    def put(data: bytes) -> str:
        cid, new = store.put_chunk(data)
        if new:
            report.new_chunks += 1
            report.new_bytes += len(data)
        report.bytes += len(data)
        return cid

    for item in _walk(root, skipped):
        if len(entries) >= MAX_ENTRIES:
            raise SnapshotError(f"more than {MAX_ENTRIES:,} entries; not a system tree KOS can snapshot")
        st, path = item.st, root.joinpath(item.rel)
        base = {"p": item.rel, "m": stat.S_IMODE(st.st_mode), "u": st.st_uid, "g": st.st_gid,
                "mt": st.st_mtime_ns}
        if item.kind == "x":
            skipped.append((item.rel, "device, socket or fifo"))
            continue
        if item.kind == "d":
            entries.append({**base, "t": "d", "x": _xattrs(path)})
            report.dirs += 1
        elif item.kind == "l":
            try:
                target = os.readlink(path)
            except OSError as e:
                skipped.append((item.rel, e.strerror or "unreadable"))
                continue
            entries.append({**base, "t": "l", "l": target})
            report.links += 1
        else:
            sizes = [0]

            def put_counted(data: bytes, sizes=sizes) -> str:
                sizes[0] += len(data)
                return put(data)
            try:
                ids = _file_chunks(path, put_counted)
            except OSError as e:
                skipped.append((item.rel, e.strerror or "unreadable"))
                continue
            entries.append({**base, "t": "f", "c": ids, "z": sizes[0], "x": _xattrs(path)})
            report.files += 1
    for rel, why in skipped:
        if _safe_rel(rel):
            entries.append({"p": rel, "t": "s"})
    report.skipped = skipped
    return entries


def _create_into(store: Store, root: Path, name: str) -> CreateReport:
    store.ensure()
    sid = secrets.token_hex(6)
    while (store.dir.joinpath(f"{sid}.snap")).exists():
        sid = secrets.token_hex(6)
    report = CreateReport(sid, name)
    entries = _record(store, root, report)
    store.save_manifest({"format": FORMAT, "id": sid, "name": name, "created": _now(), "entries": entries,
                         "files": report.files, "bytes": report.bytes})
    return report


def create(paths: Paths, authority: Authority, name: str = "") -> CreateReport:
    name = check_name(name)
    with authority.authorize("snapshot.create", name) as grant, _locked(paths), \
            _opened(paths, grant, create=True) as store:
        return _create_into(store, paths.root, name)


# --------------------------------------------------------------------------------------------- list ----
@dataclass(frozen=True)
class Info:
    id: str
    name: str
    created: int
    files: int
    bytes: int

    def line(self) -> str:
        return (f"  {self.id}  {_when(self.created)}  {self.files:>9,} files  {_human(self.bytes):>14}  "
                f"{_show(self.name)}")


def listing(paths: Paths, authority: Authority) -> tuple[list[Info], int]:
    """The snapshots, oldest first, and the bytes the store takes on disk."""
    with authority.authorize("snapshot.list") as grant, _locked(paths):
        if not paths.snapshots.is_dir() or not any(paths.snapshots.glob("*.snap")):
            return [], 0
        with _opened(paths, grant) as store:
            infos = []
            for sid in store.ids():
                d = store.load_manifest(sid)
                infos.append(Info(sid, d["name"], d["created"], int(d.get("files", 0)), int(d.get("bytes", 0))))
            used = sum(p.stat().st_size for p in store.all_chunks())
            return sorted(infos, key=lambda i: (i.created, i.id)), used


# ------------------------------------------------------------------------------------------- remove ----
def _gc(store: Store) -> int:
    """Delete every chunk no remaining snapshot names. Returns how many went."""
    wanted: set[str] = set()
    for sid in store.ids():
        for e in store.load_manifest(sid)["entries"]:
            if e["t"] == "f":
                wanted.update(e["c"])
    gone = 0
    for p in list(store.all_chunks()):
        if p.name not in wanted:
            p.unlink()
            gone += 1
    return gone


def remove(paths: Paths, authority: Authority, ident: str) -> tuple[str, int]:
    check_id(ident)
    with authority.authorize("snapshot.remove", ident) as grant, _locked(paths), _opened(paths, grant) as store:
        doc = store.load_manifest(ident)               # refuses an unknown or broken one before deleting
        store.remove_manifest(ident)
        return doc["name"], _gc(store)


# ------------------------------------------------------------------------------------------ restore ----
@dataclass
class Plan:
    write: list = field(default_factory=list)       # file entries whose content (or type) differs
    link: list = field(default_factory=list)        # symlink entries that differ
    mkdir: list = field(default_factory=list)       # directory entries missing (or of another type)
    meta: list = field(default_factory=list)        # same content, other mode / owner
    delete: list = field(default_factory=list)      # live paths the snapshot does not have (deepest first)
    unchanged: int = 0

    @property
    def changes(self) -> int:
        return len(self.write) + len(self.link) + len(self.mkdir) + len(self.meta) + len(self.delete)

    def summary(self) -> str:
        return (f"{len(self.write):,} files to write, {len(self.link):,} links, {len(self.mkdir):,} folders to make, "
                f"{len(self.meta):,} to fix permissions on, {len(self.delete):,} to delete; "
                f"{self.unchanged:,} already as in the snapshot")


def _differs_meta(e: dict, st: os.stat_result, as_root: bool) -> bool:
    if stat.S_IMODE(st.st_mode) != e["m"]:
        return True
    return as_root and (st.st_uid, st.st_gid) != (e["u"], e["g"])


def plan(store: Store, root: Path, doc: dict, as_root: Optional[bool] = None) -> Plan:
    as_root = (os.geteuid() == 0) if as_root is None else as_root
    want = {e["p"]: e for e in doc["entries"]}
    leave = {p for p, e in want.items() if e["t"] == "s"}
    live_skipped: list = []
    live = {i.rel: i for i in _walk(root, live_skipped)}
    leave.update(rel for rel, _ in live_skipped)
    out = Plan()
    for rel, e in want.items():               # manifest order: parents before children
        if e["t"] == "s":
            continue
        cur = live.get(rel)
        if e["t"] == "d":
            if cur is None or cur.kind != "d":
                out.mkdir.append(e)
            elif _differs_meta(e, cur.st, as_root):
                out.meta.append(e)
            else:
                out.unchanged += 1
        elif e["t"] == "l":
            try:
                same = cur is not None and cur.kind == "l" and os.readlink(root.joinpath(rel)) == e["l"]
            except OSError:
                same = False
            if same:
                out.unchanged += 1
            else:
                out.link.append(e)
        else:
            same = False
            if cur is not None and cur.kind == "f" and cur.st.st_size == e["z"]:
                try:
                    same = _file_chunks(root.joinpath(rel), store.chunk_id) == e["c"]
                except OSError:
                    same = False
            if not same:
                out.write.append(e)
            elif _differs_meta(e, cur.st, as_root):
                out.meta.append(e)
            else:
                out.unchanged += 1
    for rel in sorted(live, key=lambda r: (-r.count("/"), r)):
        if rel in want or any(rel == s or rel.startswith(s + "/") for s in leave):
            continue
        out.delete.append(rel)
    return out


def _content(store: Store, e: dict) -> Iterator[bytes]:
    for cid in e["c"]:
        yield store.get_chunk(cid)


def _check_writes(store: Store, root: Path, p: Plan, scanner: Callable[[bytes, str], ScanResult]) -> None:
    """Decrypt, verify and scan everything the restore would write, before anything is written."""
    flagged = []
    for e in p.write:
        size = 0
        parts = []
        for data in _content(store, e):         # every chunk is opened and verified, whatever its size
            size += len(data)
            if size <= MAX_SCAN:
                parts.append(data)
        if size > MAX_SCAN:
            flagged.append(f"{e['p']} (too large to scan: {_human(size)})")
            continue
        result = scanner(b"".join(parts), "/" + e["p"])
        if not result.clean:
            flagged.append(f"{e['p']} ({result.summary()})")
    if flagged:
        raise SnapshotError("not restored - nothing was changed. These files would be written but do not scan "
                            "clean:\n  " + "\n  ".join(_show(f) for f in flagged[:20])
                            + (f"\n  ... and {len(flagged) - 20:,} more" if len(flagged) > 20 else ""))


def _real_parent(root: Path, rel: str) -> Path:
    """The parent directory of ``rel``, refusing if any part of the way there is not a real directory (a
    symlink there could send the write outside the system trees)."""
    parts = rel.split("/")[:-1]
    cur = root
    for part in parts:
        cur = cur.joinpath(part)
        st = os.lstat(cur)
        if not stat.S_ISDIR(st.st_mode):
            raise SnapshotError(f"/{_show(rel)}: a parent folder is not a real folder; not restored")
    return cur


def _clear(root: Path, rel: str) -> None:
    """Take whatever is at ``rel`` away so something of another type can go there."""
    path = root.joinpath(rel)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode):
        for k in KEEP:
            if k.startswith(rel + "/"):
                raise SnapshotError(f"/{_show(rel)} holds kept security state; not replaced")
        shutil.rmtree(path)
    else:
        os.unlink(path)


def _set_meta(path: Path, e: dict, as_root: bool) -> None:
    if as_root:
        os.chown(path, e["u"], e["g"], follow_symlinks=False)
    if e["t"] != "l":
        os.chmod(path, e["m"])
        for name, value in (e.get("x") or {}).items():
            try:
                os.setxattr(path, name, base64.b64decode(value), follow_symlinks=False)
            except OSError:
                pass


def _set_time(path: Path, e: dict) -> None:
    try:
        os.utime(path, ns=(e["mt"], e["mt"]), follow_symlinks=False)
    except (OSError, NotImplementedError):
        pass


def _write_file(store: Store, root: Path, e: dict, as_root: bool) -> None:
    parent = _real_parent(root, e["p"])
    name = e["p"].rsplit("/", 1)[-1]
    tmp = parent.joinpath(f".{name}.kos-restore.{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            for data in _content(store, e):
                f.write(data)
            f.flush()
            os.fsync(f.fileno())
        _set_meta(tmp, e, as_root)
        _set_time(tmp, e)
        target = parent.joinpath(name)
        if os.path.lexists(target) and os.path.isdir(target) and not os.path.islink(target):
            _clear(root, e["p"])
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def _write_link(root: Path, e: dict, as_root: bool) -> None:
    parent = _real_parent(root, e["p"])
    name = e["p"].rsplit("/", 1)[-1]
    target = parent.joinpath(name)
    if os.path.lexists(target) and os.path.isdir(target) and not os.path.islink(target):
        _clear(root, e["p"])
    tmp = parent.joinpath(f".{name}.kos-restore.{secrets.token_hex(4)}")
    os.symlink(e["l"], tmp)
    try:
        if as_root:
            os.chown(tmp, e["u"], e["g"], follow_symlinks=False)
        _set_time(tmp, e)
        os.replace(tmp, target)
    except BaseException:
        os.unlink(tmp)
        raise


@dataclass
class RestoreReport:
    id: str
    plan: Plan
    before: Optional[CreateReport] = None
    dry_run: bool = False

    def summary(self) -> str:
        if self.dry_run:
            return (f"dry run of restoring {self.id}: {self.plan.summary()}. Every file it would write opened, "
                    "verified and scanned clean. Nothing was changed.")
        s = f"restored {self.id}: {self.plan.summary()}."
        if self.before is not None:
            s += f" The system as it was is snapshot {self.before.id} ('{_show(self.before.name)}') if you want it back."
        return s + " Reboot now: programs already running still have the old code."


def restore(paths: Paths, authority: Authority, keyboard, ident: str, *, dry_run: bool = False,
            scanner: Callable[[bytes, str], ScanResult] = scan_bytes, as_root: Optional[bool] = None) -> RestoreReport:
    check_id(ident)
    keyboard.require_booted()                       # a restore is a write: refuse before any password
    as_root = (os.geteuid() == 0) if as_root is None else as_root
    root = paths.root
    with authority.authorize("snapshot.restore", ident) as grant, _locked(paths), _opened(paths, grant) as store:
        doc = store.load_manifest(ident)
        p = plan(store, root, doc, as_root)
        _check_writes(store, root, p, scanner)
        if dry_run:
            return RestoreReport(ident, p, dry_run=True)
        before = _create_into(store, root, f"before restoring {ident}")
        for e in p.mkdir:
            parent = _real_parent(root, e["p"])
            _clear(root, e["p"])
            os.mkdir(parent.joinpath(e["p"].rsplit("/", 1)[-1]), 0o700)
            _set_meta(root.joinpath(e["p"]), e, as_root)
        for e in p.write:
            _write_file(store, root, e, as_root)
        for e in p.link:
            _write_link(root, e, as_root)
        for e in p.meta:
            _set_meta(root.joinpath(e["p"]), e, as_root)
        for rel in p.delete:
            path = root.joinpath(rel)
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(st.st_mode):
                try:
                    os.rmdir(path)
                except OSError:
                    pass                            # something kept is inside: it stays
            else:
                os.unlink(path)
        for e in reversed([e for e in doc["entries"] if e["t"] == "d"]):
            _set_time(root.joinpath(e["p"]), e)            # last: writing into a folder changes its time
        return RestoreReport(ident, p, before)


# --------------------------------------------------------------------------------------- command line ----
def add_parser(sub) -> None:
    s = sub.add_parser("snapshot", help="whole-system snapshots to roll the OS back: create | list | restore | remove")
    ss = s.add_subparsers(dest="snap_cmd")
    c = ss.add_parser("create", help="record the whole system as it is now (password)")
    c.add_argument("name", nargs="?", default="", help="a name to remember it by")
    ss.add_parser("list", help="the snapshots, oldest first (password)")
    r = ss.add_parser("restore", help="roll the whole system back to a snapshot (owner's password, admin keyboard)")
    r.add_argument("id")
    r.add_argument("--dry-run", action="store_true", help="check everything and show what would change; change nothing")
    r = ss.add_parser("remove", help="delete a snapshot (password)")
    r.add_argument("id")


def cmd_snapshot(args, paths: Paths, authority: Authority, keyboard_factory=None) -> int:
    action = args.snap_cmd or "list"
    if action == "create":
        report = create(paths, authority, args.name)
        for rel, why in report.skipped[:20]:
            print(f"  not copied: /{_show(rel)} ({_show(why)})")
        if len(report.skipped) > 20:
            print(f"  ... and {len(report.skipped) - 20:,} more not copied")
        print(report.summary())
        return 0
    if action == "list":
        infos, used = listing(paths, authority)
        for i in infos:
            print(i.line())
        print(f"{len(infos)} snapshot(s); the store takes {_human(used)} on disk" if infos
              else "no snapshots yet (kos snapshot create NAME)")
        return 0
    if action == "remove":
        name, gone = remove(paths, authority, args.id)
        print(f"removed snapshot {args.id}" + (f" '{_show(name)}'" if name else "")
              + f"; {gone:,} chunk(s) nothing else used were deleted")
        return 0
    if action == "restore":
        if keyboard_factory is None:
            from .admin import AdminKeyboard
            keyboard_factory = AdminKeyboard
        report = restore(paths, authority, keyboard_factory(paths), args.id, dry_run=args.dry_run)
        if report.dry_run:
            for e in report.plan.write[:30]:
                print(f"  write   /{_show(e['p'])}")
            for rel in report.plan.delete[:30]:
                print(f"  delete  /{_show(rel)}")
        print(report.summary())
        return 0
    raise SnapshotError(f"unknown snapshot action {action!r}")
