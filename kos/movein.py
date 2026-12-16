"""Move in from another system: your folders from Windows, Debian/Ubuntu, macOS, ChromeOS, Android or an iPhone,
put where KOS keeps the same things.

``kos movein windows`` shows the map: each folder you know on that system, and where its things are in KOS.
``kos movein windows --from /media/old/Users/zach`` looks at a home folder on a disk or phone you plugged in and
says what would be copied (password). Add ``--copy`` to copy it into ``/home/owner`` (password).

How it is kept safe
-------------------
* **Your files only, never another system's programs or settings as anything KOS runs.** The map names the
  user folders (Desktop, Documents, Downloads, Pictures, DCIM...). System folders (``C:\\Windows\\System32``,
  ``Program Files``, ``/etc``, ``/usr/bin``, ``/System``, ``Android/data``...) are listed with what KOS has in
  their place and are never copied. Apps come to KOS only as proven, sealed ``.kapp`` files (``kos install``);
  to find KOS apps for your Debian programs see ``kos debian check``.
* **Copied files are data.** Every file lands with mode 0600 (owner only, never executable), whatever it was.
  A ``.exe``, a shell script or an ELF program in your Downloads is copied like a photo; KOS will not run it,
  because nothing runs without a proof (README rule 1). The report counts them.
* **App settings are opt-in and staged.** ``--settings`` also copies ``AppData\\Roaming``, ``~/.config``,
  ``~/Library/Application Support``... into ``/home/owner/kos-staging/from-OS/`` for you to read. Nothing in
  KOS reads that folder.
* **Nothing is overwritten, nothing is followed.** A file already there with the same bytes is left alone; a
  different one is kept and the new copy is written beside it as ``name (from windows).ext``. Symbolic links
  and Windows junctions are not followed (listed as skipped), so a loop or a link out of the folder can not
  pull other files in. The source is only ever read: nothing on the old disk or phone is changed or moved.
* **Hostile names stay inside.** Every path is checked with ``portable.safe_relative`` and written through
  ``syncer.Applier``'s symlink-safe target, so ``..``, absolute paths and links on the way down are refused.

Not done (say so, never claim it): files are read as bytes, not through ``cellread`` (rule 9 is not met here,
as for migrate and sync); cloud-only files (OneDrive placeholders, iCloud "download" items, Google Drive) can
only be copied once they are on the disk; an iPhone's photo library is reached through its DCIM folder when
it is plugged in, not through Photos. On this same computer, Debian is better moved with ``kos debian``
(installs KOS beside Debian; ``kos debian finish`` moves your whole home into /home/owner).
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import portable
from .auth import AuditLog, Authority
from .paths import Paths
from .syncer import Applier, SyncError


class MoveInError(Exception):
    pass


@dataclass(frozen=True)
class UserFolder:
    src: str                 # under the home you name, "/" separated; matched ignoring case
    dest: str                # under /home/owner
    what: str
    settings: bool = False   # an app's settings or data: only with --settings, into kos-staging


@dataclass(frozen=True)
class SystemFolder:
    path: str                # as people write it on that system
    what: str
    kos: str                 # what KOS has in its place; these are never copied


@dataclass(frozen=True)
class Source:
    name: str
    title: str
    home: str                # where to find the folder to give --from
    user: tuple
    system: tuple
    markers: tuple = ()      # names at the top of --from that say "this is that system's home"
    whole_drive: tuple = ()  # names at the top that say "this is the whole drive, not a home"
    notes: tuple = ()


_APPS = "apps are sealed, proven .kapp files under /var/lib/kos/apps: install with 'kos install', see 'kos list'"

SOURCES: dict = {s.name: s for s in (
    Source("windows", "Windows 10 / 11", r"C:\Users\NAME (on the old disk: .../Users/NAME)", (
        UserFolder("Desktop", "Desktop", "files on the desktop"),
        UserFolder("Documents", "Documents", "documents"),
        UserFolder("Downloads", "Downloads", "downloads"),
        UserFolder("Pictures", "Pictures", "pictures and screenshots"),
        UserFolder("Music", "Music", "music"),
        UserFolder("Videos", "Videos", "videos"),
        UserFolder("OneDrive", "OneDrive", "OneDrive files that are on this disk (cloud-only ones are not)"),
        UserFolder("AppData/Roaming", "AppData/Roaming", "app settings that roam with you", settings=True),
    ), (
        SystemFolder("C:\\", "the system drive", "/ (the encrypted KOS root)"),
        SystemFolder(r"C:\Users\NAME\AppData\Local, LocalLow", "app caches and per-computer data",
                     "each app's own cache, wiped when it ends (kos dirs APP)"),
        SystemFolder(r"C:\Program Files, Program Files (x86)", "installed programs", _APPS),
        SystemFolder(r"C:\ProgramData", "data shared by programs", "apps share only through shared folders you grant (kos spaces)"),
        SystemFolder(r"C:\Windows\System32", "the OS's own files and drivers", "the KOS kernel and core: sealed, never mixed with imports"),
    ), markers=("NTUSER.DAT", "AppData"), whole_drive=("Windows", "Program Files", "Users"),
        notes=("Junctions such as 'My Music' inside Documents are links: skipped, the real folder is copied once.",)),
    Source("debian", "Debian / Ubuntu", "/home/NAME (on the old disk: .../home/NAME)", (
        UserFolder("Desktop", "Desktop", "files on the desktop"),
        UserFolder("Documents", "Documents", "documents"),
        UserFolder("Downloads", "Downloads", "downloads"),
        UserFolder("Pictures", "Pictures", "pictures and screenshots"),
        UserFolder("Music", "Music", "music"),
        UserFolder("Videos", "Videos", "videos"),
        UserFolder("Templates", "Templates", "document templates"),
        UserFolder("Public", "Public", "the shared-with-others folder"),
        UserFolder(".config", ".config", "app settings", settings=True),
        UserFolder(".local/share", ".local/share", "app data", settings=True),
    ), (
        SystemFolder("/", "the root directory", "/ (the encrypted KOS root)"),
        SystemFolder("/root", "the superuser's home", "KOS has one owner, /home/owner, and no superuser login"),
        SystemFolder("/etc", "system-wide settings", "/etc/kos holds KOS's own; another system's are never used"),
        SystemFolder("/bin, /usr/bin, /sbin, /usr/sbin", "programs", _APPS),
        SystemFolder("/opt", "add-on software", _APPS),
        SystemFolder("/var", "logs, caches, databases", "/var/lib/kos; the audit log is 'kos audit'"),
        SystemFolder("/tmp", "temporary files", "each app's own cache, wiped when it ends"),
        SystemFolder("/dev", "device files", "only the OS opens devices; apps ask for them"),
        SystemFolder("/mnt, /media", "drives you plug in", "the same: plugged-in drives appear there"),
        SystemFolder("~/.local/bin", "programs you installed for yourself", _APPS),
    ), markers=(".bashrc", ".profile", ".config"), whole_drive=("etc", "usr", "home", "bin"),
        notes=("Moving from Debian on this same computer: 'kos debian' installs KOS beside it, and "
               "'kos debian finish' moves your whole home into /home/owner.",)),
    Source("macos", "macOS", "/Users/NAME (on the old disk: .../Users/NAME)", (
        UserFolder("Desktop", "Desktop", "files on the desktop"),
        UserFolder("Documents", "Documents", "documents"),
        UserFolder("Downloads", "Downloads", "downloads"),
        UserFolder("Pictures", "Pictures", "pictures (a Photos library is copied as the folder it is)"),
        UserFolder("Music", "Music", "music"),
        UserFolder("Movies", "Videos", "movies and videos"),
        UserFolder("Library/Application Support", "Library/Application Support", "app data", settings=True),
        UserFolder("Library/Preferences", "Library/Preferences", "app settings", settings=True),
    ), (
        SystemFolder("/", "Macintosh HD", "/ (the encrypted KOS root)"),
        SystemFolder("/Applications, ~/Applications", "installed apps (.app bundles)", _APPS),
        SystemFolder("/System", "the OS's own read-only files", "the KOS kernel and core: sealed, never mixed with imports"),
        SystemFolder("/Library", "system-wide support files and fonts", "KOS's own fonts; apps carry what they need"),
        SystemFolder("~/Library (the rest)", "caches, containers, logs", "each app's own data and cache folders (kos dirs APP)"),
        SystemFolder("/Volumes", "plugged-in drives and disk images", "/media and /mnt"),
    ), markers=("Library",), whole_drive=("System", "Applications", "Users"),
        notes=("Finder tags, resource forks and extended attributes are not carried; file bytes and times are.",)),
    Source("chromeos", "ChromeOS", "My files (copy it to a USB drive first: Files app, select all, copy)", (
        UserFolder("Downloads", "Downloads", "downloads"),
        UserFolder("Play files/DCIM", "Pictures", "camera photos from Android apps"),
        UserFolder("Play files/Pictures", "Pictures", "pictures from Android apps"),
        UserFolder("Play files/Documents", "Documents", "documents from Android apps"),
        UserFolder("Play files/Music", "Music", "music from Android apps"),
        UserFolder("Play files/Movies", "Videos", "videos from Android apps"),
        UserFolder("Play files/Download", "Downloads", "downloads from Android apps"),
        UserFolder("Linux files", "Linux files", "your Linux (Crostini) home, as it was"),
    ), (
        SystemFolder("Google Drive", "cloud storage", "not on the disk: download what you want first (Google Takeout)"),
        SystemFolder("Play files/Android", "Android apps' own data", "Android apps do not run on KOS"),
    ), markers=("Play files", "Linux files")),
    Source("android", "Android", "the phone's internal storage (plug it in, choose 'File transfer')", (
        UserFolder("DCIM", "Pictures", "camera photos (DCIM/Camera) and screenshots (DCIM/Screenshots)"),
        UserFolder("Pictures", "Pictures", "pictures and newer screenshots"),
        UserFolder("Download", "Downloads", "downloads"),
        UserFolder("Documents", "Documents", "documents"),
        UserFolder("Music", "Music", "music"),
        UserFolder("Movies", "Videos", "videos"),
        UserFolder("Recordings", "Recordings", "voice recordings"),
    ), (
        SystemFolder("/storage/emulated/0", "internal storage root", "/home/owner"),
        SystemFolder("Android/data, Android/obb", "apps' own data and game files", "Android apps do not run on KOS"),
    ), markers=("DCIM", "Android", "Download")),
    Source("ios", "iPhone / iPad", "the iPhone's DCIM folder (plug it in and trust the computer), "
                                   "or Files app folders copied to a drive", (
        UserFolder("DCIM", "Pictures", "camera photos and screenshots (100APPLE...)"),
        UserFolder("On My iPhone/Downloads", "Downloads", "Safari downloads"),
        UserFolder("iCloud Drive/Desktop", "Desktop", "iCloud Desktop (files that are downloaded)"),
        UserFolder("iCloud Drive/Documents", "Documents", "iCloud Documents (files that are downloaded)"),
        UserFolder("iCloud Drive/Downloads", "Downloads", "iCloud Downloads"),
    ), (
        SystemFolder("On My iPhone/APP", "a folder an app made", "copied only if you name it: --also 'On My iPhone/APP'"),
        SystemFolder("Recents, Shared", "views, not folders", "nothing to copy"),
    ), markers=("DCIM", "iCloud Drive", "On My iPhone")),
)}
ALIASES = {"ubuntu": "debian", "linux": "debian", "mac": "macos", "osx": "macos", "chromebook": "chromeos",
           "iphone": "ios", "ipad": "ios", "win": "windows", "win10": "windows", "win11": "windows"}

PROGRAM_SUFFIXES = (".exe", ".dll", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".com", ".sh", ".run",
                    ".appimage", ".deb", ".rpm", ".apk", ".ipa", ".pkg", ".dmg", ".jar")
CLUTTER = ("desktop.ini", "thumbs.db", ".ds_store")
MAX_FILES = 2_000_000
STAGING = "kos-staging"


def source(name: str) -> Source:
    key = ALIASES.get(str(name).lower(), str(name).lower())
    if key not in SOURCES:
        raise MoveInError(f"no system called {name!r}; choose one of: {', '.join(SOURCES)}")
    return SOURCES[key]


# ---- looking at what is there -------------------------------------------------------------------------

def _child(folder: Path, name: str) -> Optional[Path]:
    """``name`` inside ``folder``, matched ignoring case (an NTFS or FAT disk keeps any case), never a link."""
    try:
        entries = list(os.scandir(folder))
    except OSError:
        return None
    exact = [e for e in entries if e.name == name] or [e for e in entries if e.name.casefold() == name.casefold()]
    for e in exact:
        if not e.is_symlink() and e.is_dir(follow_symlinks=False):
            return Path(e.path)
    return None


def find(root: Path, rel: str) -> Optional[Path]:
    cur: Optional[Path] = root
    for part in rel.split("/"):
        cur = _child(cur, part) if cur is not None else None
    return cur


def guess(root: Path) -> list:
    """Which systems ``root`` looks like the home of, best first (by how many of its markers are there)."""
    try:
        names = {e.name.casefold() for e in os.scandir(root)}
    except OSError as e:
        raise MoveInError(f"cannot read {root}: {e.strerror}") from None
    scored = []
    for s in SOURCES.values():
        hits = sum(1 for m in s.markers if m.casefold() in names)
        if hits:
            scored.append((-hits, s.name))
    return [n for _, n in sorted(scored)]


def _whole_drive(src: Source, root: Path) -> list:
    """If ``root`` is the whole drive (C:\\, Macintosh HD, a Debian /), the homes on it, to choose from."""
    if not src.whole_drive:
        return []
    try:
        names = {e.name.casefold() for e in os.scandir(root)}
    except OSError:
        return []
    if sum(1 for w in src.whole_drive if w.casefold() in names) < 2:
        return []
    homes = find(root, "Users") or find(root, "home")
    if homes is None:
        return []
    try:
        return sorted(str(Path(e.path)) for e in os.scandir(homes)
                      if e.is_dir(follow_symlinks=False) and e.name.casefold() not in ("public", "default", "all users",
                                                                                         "default user", "shared"))
    except OSError:
        return []


@dataclass
class Item:
    folder: UserFolder
    found: Optional[Path]
    dest: str                # under the destination, "/" separated
    files: int = 0
    bytes: int = 0


@dataclass
class Plan:
    source: Source
    root: Path
    dest: Path
    items: list = field(default_factory=list)
    others: list = field(default_factory=list)       # top-level folders the map does not name
    skipped: list = field(default_factory=list)      # (path, why)
    programs: int = 0

    @property
    def files(self) -> int:
        return sum(i.files for i in self.items)

    @property
    def bytes(self) -> int:
        return sum(i.bytes for i in self.items)


def _walk(top: Path, label: str, skipped: list):
    """(relative path, absolute path, size, mtime) of every regular file under ``top``; links and odd files are
    listed in ``skipped``. Never follows a link."""
    stack = [(top, "")]
    while stack:
        folder, prefix = stack.pop()
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError as e:
            skipped.append((f"{label}/{prefix}", f"cannot read ({e.strerror})"))
            continue
        for e in entries:
            rel = prefix + e.name
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                skipped.append((f"{label}/{rel}", "cannot read"))
                continue
            if stat.S_ISLNK(st.st_mode):
                skipped.append((f"{label}/{rel}", "a link (not followed)"))
            elif stat.S_ISDIR(st.st_mode):
                stack.append((Path(e.path), rel + "/"))
            elif stat.S_ISREG(st.st_mode):
                if e.name.casefold() in CLUTTER or e.name.startswith("._"):
                    continue                     # Explorer and Finder bookkeeping, not your files
                yield rel, Path(e.path), st.st_size, int(st.st_mtime)
            else:
                skipped.append((f"{label}/{rel}", "not a regular file"))


def _is_program(name: str, path: Path) -> bool:
    if name.lower().endswith(PROGRAM_SUFFIXES):
        return True
    try:
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError:
        return False
    return head == b"\x7fELF" or head[:2] in (b"MZ", b"#!")


def plan(src: Source, root: Path, dest: Path, settings: bool = False, also: tuple = ()) -> Plan:
    """What would be copied from ``root`` (a home on ``src``) into ``dest``. Reads names and sizes only."""
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise MoveInError(f"{root} is not a folder (a link is not followed)")
    homes = _whole_drive(src, root)
    if homes:
        raise MoveInError(f"{root} is the whole {src.title} drive, not one person's folder; give one of:\n  "
                          + "\n  ".join(homes[:20]))
    p = Plan(src, root, Path(dest))
    named = []
    for uf in src.user:
        if uf.settings and not settings:
            continue
        top = uf.src.split("/")[0].casefold()
        named.append(top)
        found = find(root, uf.src)
        d = f"{STAGING}/from-{src.name}/{uf.dest}" if uf.settings else uf.dest
        p.items.append(Item(uf, found, d))
    for extra in also:
        try:
            portable.safe_relative(extra)
        except portable.PathRefused as e:
            raise MoveInError(f"--also {extra!r}: {e}") from None
        found = find(root, extra)
        if found is None:
            raise MoveInError(f"--also {extra!r}: there is no such folder in {root}")
        named.append(extra.split("/")[0].casefold())
        p.items.append(Item(UserFolder(extra, extra, "a folder you named"), found, extra))
    for it in p.items:
        if it.found is None:
            continue
        for rel, path, size, _ in _walk(it.found, it.folder.src, p.skipped):
            it.files += 1
            it.bytes += size
            if p.files > MAX_FILES:
                raise MoveInError(f"more than {MAX_FILES:,} files: copy a few folders at a time with --also")
    try:
        for e in sorted(os.scandir(root), key=lambda e: e.name.casefold()):
            n = e.name.casefold()
            if (e.is_dir(follow_symlinks=False) and n not in named and not e.name.startswith(".")
                    and n not in ("appdata", "library", "android")):
                p.others.append(e.name)
    except OSError:
        pass
    return p


# ---- copying --------------------------------------------------------------------------------------------

@dataclass
class Report:
    copied: int = 0
    bytes: int = 0
    identical: int = 0
    kept_both: list = field(default_factory=list)    # (wanted, written)
    programs: int = 0
    skipped: list = field(default_factory=list)


def _beside(rel: str, label: str, n: int) -> str:
    head, slash, name = rel.rpartition("/")
    stem, dot, ext = name.rpartition(".")
    tag = f" (from {label})" if n == 1 else f" (from {label} {n})"
    return head + slash + (f"{stem}{tag}.{ext}" if dot and stem else f"{name}{tag}")


def _copy_one(ap: Applier, rel: str, src: Path, mtime: int, label: str, rep: Report) -> None:
    portable.safe_relative(rel)
    final = ap._target(rel)                               # refuses a link or a file in the way
    final.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = final.parent.joinpath(f".kos-tmp-movein-{os.getpid()}")
    h = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(src, flags)
    try:
        with os.fdopen(fd, "rb") as fin, open(tmp, "wb") as fout:
            os.fchmod(fout.fileno(), 0o600)              # data, owner only, never executable
            for blk in iter(lambda: fin.read(1 << 20), b""):
                h.update(blk)
                fout.write(blk)
            fout.flush()
            os.fsync(fout.fileno())
        digest = h.hexdigest()
        os.utime(tmp, (mtime, mtime))
        want, n = rel, 0
        while True:
            target = ap._target(want)
            if not os.path.lexists(target):
                os.link(tmp, target)                     # never replaces: fails if something appeared
                break
            if ap.current_hash(want) == digest:
                rep.identical += 1
                return
            n += 1
            want = _beside(rel, label, n)
        if want != rel:
            rep.kept_both.append((rel, want))
        rep.copied += 1
        rep.bytes += os.stat(target).st_size
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def copy(p: Plan) -> Report:
    """Copy what ``p`` found. The source is only read; nothing in ``p.dest`` is overwritten."""
    rep = Report(skipped=list(p.skipped))
    p.dest.mkdir(parents=True, exist_ok=True, mode=0o700)
    ap = Applier(p.dest)
    for it in p.items:
        if it.found is None:
            continue
        for rel, path, _, mtime in _walk(it.found, it.folder.src, []):
            whole = f"{it.dest}/{rel}"
            try:
                if _is_program(rel, path):
                    rep.programs += 1
                _copy_one(ap, whole, path, mtime, p.source.name, rep)
            except portable.PathRefused as e:
                rep.skipped.append((f"{it.folder.src}/{rel}", str(e)))
            except (SyncError, OSError) as e:
                rep.skipped.append((f"{it.folder.src}/{rel}", str(getattr(e, "strerror", None) or e)))
    return rep


# ---- the command --------------------------------------------------------------------------------------

def _human(n: int) -> str:
    for unit in ("bytes", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:,} {unit}"
        n //= 1024
    return f"{n:,} GiB"


def describe(src: Source) -> list:
    lines = [f"Moving in from {src.title}", f"  Give --from: {src.home}", "", "  Your folders, and where they go in KOS:"]
    w = max(len(u.src) for u in src.user) + 2
    for u in src.user:
        where = f"/home/owner/{STAGING}/from-{src.name}/{u.dest}  (only with --settings)" if u.settings \
            else f"/home/owner/{u.dest}"
        lines.append(f"    {u.src:<{w}}-> {where}   {u.what}")
    lines += ["", "  System folders: never copied. What KOS has in their place:"]
    for s in src.system:
        lines.append(f"    {s.path}  ({s.what})")
        lines.append(f"        KOS: {s.kos}")
    lines += [f"  {n}" for n in src.notes]
    lines += ["", f"  Keys you know from {src.title}: kos shortcuts show {src.name}"]
    return lines


def add_parser(sub) -> None:
    s = sub.add_parser("movein", help="your folders from Windows, Debian, macOS, ChromeOS, Android or iPhone: "
                                      "show the map, or copy them into /home/owner (password)")
    s.add_argument("os", nargs="?", default="", help="windows, debian, macos, chromeos, android, ios, or auto")
    s.add_argument("--from", dest="src", default="", help="the old home folder (a plugged-in disk or phone)")
    s.add_argument("--to", default="", help="where to put it (default /home/owner)")
    s.add_argument("--copy", action="store_true", help="copy (without it: only show what would be copied)")
    s.add_argument("--settings", action="store_true", help="also copy app settings, into kos-staging, to read")
    s.add_argument("--also", action="append", default=[], metavar="FOLDER",
                   help="also copy this folder of the old home (repeat)")


def cmd_movein(args, paths: Paths, authority_factory) -> int:
    if not args.os and not args.src:
        print("Move in from another system. kos movein OS shows its map; add --from FOLDER to look, --copy to copy.\n")
        for s in SOURCES.values():
            print(f"  {s.name:9} {s.title:18} --from {s.home}")
        return 0
    name = args.os or "auto"
    if name != "auto":
        src = source(name)
        if not args.src:
            print("\n".join(describe(src)))
            return 0
    elif not args.src:
        raise MoveInError("auto needs --from FOLDER to look at")
    dest = Path(args.to) if args.to else paths.root.joinpath("home", "owner")
    # the password before anything on the old disk is read, even its folder names
    authority: Authority = authority_factory()
    with authority.authorize("movein.copy" if args.copy else "movein.look", args.src):
        pass
    if name == "auto":
        found = guess(Path(args.src))
        if not found:
            raise MoveInError(f"{args.src} does not look like a home on any system KOS knows; name it: "
                              f"kos movein windows --from ...")
        src = SOURCES[found[0]]
        print(f"{args.src} looks like {src.title}.")
    p = plan(src, Path(args.src), dest, settings=args.settings, also=tuple(args.also))
    for it in p.items:
        state = f"{it.files:,} files, {_human(it.bytes)}" if it.found else "not there"
        print(f"  {it.folder.src:28} -> {dest.joinpath(*it.dest.split('/'))}   {state}")
    if p.others:
        print("  Also there, not copied unless you name it with --also: " + ", ".join(p.others[:30]))
    for path, why in p.skipped[:20]:
        print(f"  skipped: {path} ({why})")
    if len(p.skipped) > 20:
        print(f"  ... and {len(p.skipped) - 20:,} more skipped")
    if not args.copy:
        print(f"Would copy {p.files:,} files ({_human(p.bytes)}). Nothing was changed. Add --copy to copy.")
        return 0
    log = AuditLog(paths)
    rep = copy(p)
    log.record("movein.copy", f"{rep.copied} files from {src.name}", "done")
    print(f"Copied {rep.copied:,} files ({_human(rep.bytes)}) into {dest}; {rep.identical:,} were already there.")
    for want, got in rep.kept_both[:20]:
        print(f"  kept both: {want} was already there and different; the copy is {got}")
    if rep.programs:
        print(f"  {rep.programs:,} program files (.exe, scripts, installers...) were copied as plain data: "
              "KOS does not run them. Apps come only as proven .kapp files.")
    if len(rep.skipped) > len(p.skipped):
        for path, why in rep.skipped[len(p.skipped):][:20]:
            print(f"  not copied: {path} ({why})")
    print(f"The old files were only read; nothing on {args.src} was changed.")
    return 0
