"""Upgrade a running Debian machine to KOS, in place, with Debian kept as the way back.

    kos debian check                      look only: can this machine become KOS, and what changes
    kos debian upgrade --kernel bzImage   install KOS beside Debian and boot it ONCE
    kos debian confirm                    make KOS the default boot (run from Debian, after KOS booted)
    kos debian finish                     replace Debian for good, like an update: system out, your files kept
    kos debian undo                       take everything back out; Debian is as it was (not after finish)
    kos debian status                     what an earlier upgrade did, from its journal

What "in place" means here
--------------------------
KOS's pre-boot environment (boot/initramfs/init) unlocks a LUKS2 volume and mounts the ext4 on it as
the root. A Debian machine installed with "Guided - use entire disk and set up encrypted LVM" has LVM
between the two, which the pre-boot cannot open; one installed without encryption has nothing to unlock.
So ``upgrade`` only works today when Debian's root is **ext4 directly on LUKS2**. ``check`` says which
case a machine is in and what to do about it; it never changes anything.

When it does apply, the upgrade **adds** KOS to Debian's root and never edits a file Debian owns:

* the KOS tree goes to ``/opt/kos`` and ``/sbin/kos-init`` is created (as image/mkimage.sh does);
* ``/etc/kos``, ``/var/lib/kos`` and ``/home/owner`` are created for user id 1000. Your Debian files
  stay where they are; under KOS the owner runs as the same user id, so they are still readable;
* if no user has id 1000, an ``owner`` line is added to /etc/passwd and /etc/group (undo takes it out);
* the KOS apps that take over from the Debian programs in its menus (the hit list, kos/debapps.py,
  shown by ``check``) are packed into ``/home/owner/kos-staging/apps``. They are **not installed**:
  installing needs the KOS password, which is chosen at the first KOS boot (``kos install`` that folder);
* the KOS kernel plus the pre-boot environment are built into one UEFI image (``ukify``), written to
  the EFI partition at ``EFI/KOS/kos.efi`` and given a firmware boot entry, set as **BootNext only**:
  the next boot is KOS, every boot after that is Debian again until ``confirm``. A KOS boot that
  fails therefore costs one reboot, not the machine.

Nothing is deleted from Debian. ``/etc/systemd`` and setuid programs stay (the pre-boot mounts the root
``nosuid``, and kos-init starts no service), so Debian still boots from GRUB exactly as before.

Finish: replace Debian, keep your files
--------------------------------------
``finish`` is the update itself: once KOS has booted on the machine and its password was chosen
(``/etc/kos/auth.json`` exists), it

* **moves** every file and folder in the uid-1000 user's Debian home into ``/home/owner`` (a rename on
  the same disk: nothing is copied, nothing is deleted; a name already there gets " (from Debian)");
* makes KOS the only system the firmware boots and deletes Debian's boot entries;
* removes Debian's system: every package Debian installed and everything only they needed
  (``apt-get autoremove --purge``), except what KOS runs on (``KEEP_PACKAGES``: python3,
  cryptography, cryptsetup, the boot-image tools) and Debian's Essential packages; then deletes
  ``EFI/debian`` from the EFI partition.

It asks you to type REPLACE and the disk password. Other users' home folders, ``/srv`` and any other data
outside the system packages are left where they are. Removing Debian cannot be undone: ``undo``
refuses after ``finish``.

Verification
------------
There is no KOS password yet on a Debian machine (it is chosen at the first KOS boot), so the
upgrade, confirm and undo are each verified with the **disk password**: ``cryptsetup`` itself reads it
(the text never passes through this program) and tests it against Debian's root volume before anything
is written. That is the same password the KOS pre-boot will ask for. Root is needed as well.

Every change is written to a journal (``/var/lib/kos-debian/journal.json``, on the encrypted root) as
it is made, with the SHA-256 of each file written, so ``undo`` removes exactly what was added and
leaves anything that changed since (KOS state made at first boot, for example) and says so.

Not covered (see the README gaps table): unencrypted or LVM roots; building the KOS kernel (run
kernel/build.sh first and pass its bzImage); converting Debian's programs into apps (only static ones
can be, with ``kos convert``, one package at a time); Debian services do not run under KOS at all.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

JOURNAL = "var/lib/kos-debian/journal.json"
ESP_LOADER = "EFI/KOS/kos.efi"
EFI_LOADER_PATH = "\\EFI\\KOS\\kos.efi"
BOOT_LABEL = "KOS"
OWNER_UID = 1000
MIN_PYTHON = (3, 11)
ESP_FREE_MIB = 128
SECURE_BOOT_VAR = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"

# tool -> the Debian package that provides it (shown in the fix line)
TOOLS = {
    "cryptsetup": "cryptsetup", "blkid": "util-linux", "efibootmgr": "efibootmgr",
    "ukify": "systemd-ukify", "busybox": "busybox-static", "cpio": "cpio", "gzip": "gzip",
}

KOS_INIT = """#!/usr/bin/python3 -I
import sys
sys.path.insert(0, "/opt/kos")
from kos.init import main
main()
"""

# what goes to /opt/kos (the same list as image/mkimage.sh)
TREE = ("kos", "apps", "examples")
BIN = ("bin/kos", "bin/run")


class UpgradeError(Exception):
    pass


# --- the machine ------------------------------------------------------------------------------

@dataclass
class Result:
    rc: int
    out: str = ""


class Host:
    """The machine being upgraded. ``root`` is "/" for real; tests point it at a fake tree and give a
    ``runner`` that records commands instead of running them."""

    def __init__(self, root: str | Path = "/", runner=None, euid: int | None = None):
        self.root = Path(root)
        self._runner = runner
        self.euid = os.geteuid() if euid is None else euid

    def path(self, p: str) -> Path:
        return self.root.joinpath(p.lstrip("/"))

    def read(self, p: str, limit: int = 1 << 20) -> str | None:
        try:
            with open(self.path(p), "rb") as f:
                return f.read(limit).decode("utf-8", "replace")
        except OSError:
            return None

    def run(self, argv: list[str], interactive: bool = False) -> Result:
        if self._runner is not None:
            return self._runner(argv, interactive)
        if interactive:          # the tool talks to the terminal itself (cryptsetup reads the password)
            return Result(subprocess.call(argv))
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return Result(p.returncode, p.stdout)

    def which(self, tool: str) -> str | None:
        if self._runner is not None:
            for d in ("usr/sbin", "usr/bin", "sbin", "bin"):
                if self.path(f"{d}/{tool}").exists():
                    return f"/{d}/{tool}"
            return None
        return shutil.which(tool, path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")


# --- what check finds -------------------------------------------------------------------------

@dataclass
class Finding:
    name: str
    status: str          # "ok", "warn" or "block"
    detail: str
    fix: str = ""


@dataclass
class Survey:
    findings: list[Finding] = field(default_factory=list)
    luks_device: str = ""        # e.g. /dev/nvme0n1p3: what the pre-boot unlocks
    luks_uuid: str = ""
    esp_mount: str = ""
    esp_disk: str = ""
    esp_part: str = ""
    owner: tuple[str, str] | None = None     # (name, home) of uid 1000 on Debian
    tools: dict[str, str] = field(default_factory=dict)
    programs: list[tuple[str, str | None]] = field(default_factory=list)   # (Debian name, KOS app id or None)

    def add(self, name, status, detail, fix=""):
        self.findings.append(Finding(name, status, detail, fix))

    @property
    def blocked(self) -> list[Finding]:
        return [f for f in self.findings if f.status == "block"]


def _mounts(host: Host) -> list[tuple[str, str, str]]:
    text = host.read("proc/self/mounts") or ""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            out.append((parts[0].replace("\\040", " "), parts[1].replace("\\040", " "), parts[2]))
    return out


def _mount_of(host: Host, where: str):
    found = None
    for src, mnt, fstype in _mounts(host):
        if mnt == where:
            found = (src, fstype)        # the last one wins, as the kernel shows it
    return found


def _block_name(host: Host, dev: str) -> str:
    """/dev/mapper/NAME or /dev/dm-N or /dev/sda2 -> the name under /sys/class/block."""
    base = dev.rsplit("/", 1)[-1]
    if dev.startswith("/dev/mapper/"):
        sysb = host.path("sys/class/block")
        for d in sorted(sysb.glob("dm-*")) if sysb.is_dir() else []:
            if (host.read(f"sys/class/block/{d.name}/dm/name") or "").strip() == base:
                return d.name
    return base


def _luks_uuid_from_dm(dm_uuid: str) -> str:
    # CRYPT-LUKS2-<32 hex>-<name>
    m = re.match(r"CRYPT-LUKS2-([0-9a-f]{32})-", dm_uuid)
    if not m:
        return ""
    h = m.group(1)
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def _partition(host: Host, dev: str) -> tuple[str, str]:
    """('/dev/nvme0n1', '1') for /dev/nvme0n1p1, from sysfs (the parent directory is the disk)."""
    name = dev.rsplit("/", 1)[-1]
    num = (host.read(f"sys/class/block/{name}/partition") or "").strip()
    link = host.path(f"sys/class/block/{name}")
    try:
        disk = Path(os.path.realpath(link)).parent.name
    except OSError:
        disk = ""
    if not num.isdigit() or not disk or disk == "block":
        return "", ""
    return f"/dev/{disk}", num


def _passwd_uid(host: Host, uid: int):
    for line in (host.read("etc/passwd") or "").splitlines():
        f = line.split(":")
        if len(f) >= 7 and f[2] == str(uid):
            return f[0], f[5]
    return None


def survey(host: Host, kernel: str | None = None) -> Survey:
    s = Survey()

    # Debian?
    osr = {}
    for line in (host.read("etc/os-release") or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            osr[k] = v.strip().strip('"')
    if osr.get("ID") == "debian" or "debian" in osr.get("ID_LIKE", "").split():
        s.add("system", "ok", f"{osr.get('PRETTY_NAME', 'Debian')}")
    else:
        s.add("system", "block", f"this is not Debian ({osr.get('PRETTY_NAME') or 'no /etc/os-release'})",
              "run this on the Debian machine you want to upgrade")

    # UEFI + Secure Boot
    if host.path("sys/firmware/efi").is_dir():
        s.add("firmware", "ok", "UEFI")
    else:
        s.add("firmware", "block", "booted with legacy BIOS; KOS boots only as a UEFI image",
              "switch the firmware to UEFI mode (Debian must be reinstalled for that)")
    try:
        sb = host.path(SECURE_BOOT_VAR).read_bytes()
        on = len(sb) >= 5 and sb[4] == 1
    except OSError:
        on = None
    if on:
        s.add("secure boot", "warn", "on: the KOS image must be signed with a key the firmware trusts",
              "pass --sb-key and --sb-cert, and enroll that certificate (mokutil --import)")
    elif on is False:
        s.add("secure boot", "warn", "off: nothing checks the KOS image at power-on",
              "sign it (--sb-key/--sb-cert) and turn Secure Boot on afterwards")

    # root: ext4 directly on LUKS2
    root = _mount_of(host, "/")
    if root is None:
        s.add("root disk", "block", "cannot see where / is mounted")
    else:
        src, fstype = root
        name = _block_name(host, src)
        dm_uuid = (host.read(f"sys/class/block/{name}/dm/uuid") or "").strip()
        if fstype != "ext4":
            s.add("root disk", "block", f"root is {fstype}; the KOS pre-boot mounts ext4 only",
                  "not supported in place yet")
        elif dm_uuid.startswith("CRYPT-LUKS2-"):
            slaves = host.path(f"sys/class/block/{name}/slaves")
            under = sorted(p.name for p in slaves.iterdir()) if slaves.is_dir() else []
            if len(under) != 1:
                s.add("root disk", "block", "cannot tell which partition holds the encrypted root")
            else:
                s.luks_device = f"/dev/{under[0]}"
                s.luks_uuid = _luks_uuid_from_dm(dm_uuid)
                s.add("root disk", "ok", f"ext4 on LUKS2 ({s.luks_device}, UUID {s.luks_uuid})")
        elif dm_uuid.startswith("CRYPT-LUKS1-"):
            s.add("root disk", "block", "root is encrypted with LUKS1; the KOS pre-boot opens LUKS2 only",
                  "convert it from a live USB: cryptsetup convert --type luks2 DEVICE (back up first)")
        elif dm_uuid.startswith("LVM-"):
            s.add("root disk", "block", "root is on LVM (Debian's 'encrypted LVM' layout); "
                  "the KOS pre-boot unlocks LUKS2 and mounts ext4 directly, with no LVM", "not supported in place yet")
        else:
            s.add("root disk", "block", f"root ({src}) is not encrypted; KOS only boots from an encrypted disk",
                  "not supported in place yet: use the KOS USB image and 'kos migrate' for your files")

    # EFI system partition
    for where in ("/boot/efi", "/efi", "/boot"):
        m = _mount_of(host, where)
        if m and m[1] == "vfat":
            s.esp_mount = where
            s.esp_disk, s.esp_part = _partition(host, m[0])
            break
    if not s.esp_mount:
        s.add("EFI partition", "block", "no EFI system partition is mounted (looked at /boot/efi, /efi, /boot)",
              "mount it, then run check again")
    elif not s.esp_disk:
        s.add("EFI partition", "block", f"cannot tell which disk {s.esp_mount} is on")
    else:
        try:
            st = os.statvfs(host.path(s.esp_mount))
            free = st.f_bavail * st.f_frsize // (1 << 20)
        except OSError:
            free = 0
        if free < ESP_FREE_MIB:
            s.add("EFI partition", "block", f"{s.esp_mount} has {free} MiB free; the KOS image needs {ESP_FREE_MIB}",
                  "remove old kernels from it")
        else:
            s.add("EFI partition", "ok", f"{s.esp_mount} ({s.esp_disk} partition {s.esp_part}, {free} MiB free)")

    # tools
    missing = []
    for tool, pkg in TOOLS.items():
        p = host.which(tool)
        if p:
            s.tools[tool] = p
        else:
            missing.append(pkg)
    if missing:
        s.add("tools", "block", "missing: " + ", ".join(sorted(set(missing))),
              "sudo apt install " + " ".join(sorted(set(missing))))
    else:
        s.add("tools", "ok", "cryptsetup, efibootmgr, ukify, busybox, cpio")
    bb = s.tools.get("busybox")
    if bb:
        from .debconv import elf_info
        try:
            with open(host.path(bb), "rb") as f:
                kind, _ = elf_info(f.read(1 << 16))
        except OSError:
            kind = "not-elf"
        if kind == "dynamic":
            s.add("busybox", "block", "busybox is dynamically linked; the pre-boot needs a static one",
                  "sudo apt install busybox-static")

    # python3 + cryptography (KOS runs on the root's own python3)
    r = host.run(["/usr/bin/python3", "-c", "import sys, cryptography; print(*sys.version_info[:2])"])
    ver = tuple(int(x) for x in r.out.split()[:2] if x.isdigit()) if r.rc == 0 else ()
    if len(ver) == 2 and ver >= MIN_PYTHON:
        s.add("python", "ok", f"python3 {ver[0]}.{ver[1]} with cryptography")
    elif r.rc != 0:
        s.add("python", "block", "python3 or its cryptography module is missing", "sudo apt install python3-cryptography")
    else:
        s.add("python", "block", f"python3 is older than {MIN_PYTHON[0]}.{MIN_PYTHON[1]}", "upgrade Debian first")

    # kernel
    if kernel is None:
        s.add("KOS kernel", "warn", "not given yet", "build it with kernel/build.sh, then pass --kernel build/kernel/bzImage")
    else:
        try:
            with open(kernel, "rb") as f:
                head = f.read(0x210)
        except OSError:
            head = b""
        if head[0x202:0x206] == b"HdrS":
            s.add("KOS kernel", "ok", kernel)
        else:
            s.add("KOS kernel", "block", f"{kernel} is not a Linux bzImage", "pass the bzImage that kernel/build.sh made")

    # owner, services, packages: what changes for the person
    s.owner = _passwd_uid(host, OWNER_UID)
    if s.owner:
        s.add("owner", "ok", f"Debian user {s.owner[0]} (id {OWNER_UID}) becomes the KOS owner; "
              f"files in {s.owner[1]} stay there, KOS's own home is /home/owner")
    else:
        s.add("owner", "warn", f"no user has id {OWNER_UID}; an 'owner' user will be added")
    units = set()
    sysd = host.path("etc/systemd/system")
    if sysd.is_dir():
        for wants in sysd.glob("*.wants"):
            units.update(p.name for p in wants.iterdir())
    s.programs = hit_list(host)
    pkgs = (host.read("var/lib/dpkg/status", 64 << 20) or "").count("Status: install ok installed")
    s.add("Debian programs", "warn",
          f"{pkgs} packages and {len(units)} services stay on disk for Debian; under KOS no service starts "
          "and no Debian program runs unless it is converted into an app",
          "kos convert PACKAGE.deb -o APP.kapp (statically linked programs only)")

    # an earlier upgrade?
    j = load_journal(host)
    if j:
        s.add("earlier upgrade", "warn", f"already upgraded ({j.get('state')})",
              "kos debian status / confirm / undo")
    return s


MAX_PROGRAMS = 500


def hit_list(host: Host) -> list[tuple[str, str | None]]:
    """Every program Debian shows in its menus, and the KOS app that takes over from it (kos/debapps.py)."""
    from . import debapps
    seen: dict[str, tuple[str, str | None]] = {}
    for folder in ("usr/share/applications", "usr/local/share/applications"):
        d = host.path(folder)
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.desktop"))[:MAX_PROGRAMS]:
            if f.is_symlink() or not f.is_file():
                continue
            entry = debapps.read_desktop(host.read(f"{folder}/{f.name}", 64 << 10) or "")
            if entry is None:
                continue
            key = entry["name"].lower()
            if key not in seen:
                seen[key] = (entry["name"], debapps.lookup(f.name[:-len(".desktop")], entry["exe"]))
    return sorted(seen.values(), key=lambda x: x[0].lower())


def format_hit_list(s: Survey) -> str:
    from .debapps import APPS, SCOPE_TEXT
    if not s.programs:
        return ""
    lines = [f"Your Debian programs and what replaces them on KOS ({len(s.programs)}):"]
    width = min(max(len(n) for n, _ in s.programs), 32)
    for name, app in s.programs:
        if app:
            title, scope = APPS[app]
            lines.append(f"  {name[:width]:<{width}}  -> {title} ({app}): {SCOPE_TEXT[scope]}")
        else:
            lines.append(f"  {name[:width]:<{width}}  -> no KOS app yet")
    covered = sum(1 for _, a in s.programs if a)
    working = sum(1 for _, a in s.programs if a and APPS[a][1] != "screen")
    lines.append(f"  {covered} of {len(s.programs)} have a KOS app; {working} of those can do the job now, "
                 "the rest are screens that say what KOS still needs.")
    return "\n".join(lines)


def format_survey(s: Survey) -> str:
    mark = {"ok": "ok   ", "warn": "note ", "block": "STOP "}
    lines = []
    for f in s.findings:
        lines.append(f"{mark[f.status]} {f.name}: {f.detail}")
        if f.fix and f.status != "ok":
            lines.append(f"      -> {f.fix}")
    lines.append("")
    hits = format_hit_list(s)
    if hits:
        lines += [hits, ""]
    if s.blocked:
        lines.append(f"This machine cannot be upgraded in place yet: {len(s.blocked)} thing(s) above say STOP.")
    else:
        lines.append("This machine can be upgraded: sudo kos debian upgrade --kernel PATH/TO/bzImage")
    return "\n".join(lines)


# --- the journal -------------------------------------------------------------------------------

def load_journal(host: Host) -> dict | None:
    text = host.read(JOURNAL)
    if text is None:
        return None
    try:
        j = json.loads(text)
    except ValueError:
        raise UpgradeError(f"/{JOURNAL} is damaged; nothing was changed")
    if not isinstance(j, dict) or not isinstance(j.get("added"), list):
        raise UpgradeError(f"/{JOURNAL} is damaged; nothing was changed")
    return j


def save_journal(host: Host, j: dict) -> None:
    p = host.path(JOURNAL)
    p.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(p.parent, 0o700)
    tmp = p.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(j, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


# --- the steps ---------------------------------------------------------------------------------

def check_disk_password(host: Host, s: Survey) -> None:
    """cryptsetup reads the password from the terminal itself and only tests it."""
    print(f"Type the disk password for {s.luks_device} (it is tested, not stored; the KOS pre-boot asks for it too).")
    r = host.run(["cryptsetup", "open", "--test-passphrase", "--type", "luks2", "--tries", "3", s.luks_device],
                 interactive=True)
    if r.rc != 0:
        raise UpgradeError("the disk password was not accepted; nothing was changed")


def _need_root(host: Host) -> None:
    if host.euid != 0:
        raise UpgradeError("run it as root: sudo kos debian ...")


def _efi_entries(host: Host) -> tuple[list[str], dict[str, str]]:
    r = host.run(["efibootmgr"])
    if r.rc != 0:
        raise UpgradeError("efibootmgr could not read the firmware boot entries")
    order: list[str] = []
    labels: dict[str, str] = {}
    for line in r.out.splitlines():
        if line.startswith("BootOrder:"):
            order = [x for x in line.split(":", 1)[1].strip().split(",") if re.fullmatch(r"[0-9A-Fa-f]{4}", x)]
        m = re.match(r"Boot([0-9A-Fa-f]{4})\*?\s+(.*)", line)
        if m:
            labels[m.group(1).upper()] = m.group(2).split("\t")[0].strip()
    return [o.upper() for o in order], labels


def plan(s: Survey, kernel: str, signed: bool) -> list[str]:
    return [
        f"test the disk password against {s.luks_device}",
        "copy KOS to /opt/kos and create /sbin/kos-init",
        f"create /etc/kos, /var/lib/kos and /home/owner for user id {OWNER_UID}"
        + ("" if s.owner else " (and add the 'owner' user)"),
        f"pack the {len(apps_to_stage(s))} KOS apps that take over from your Debian programs into "
        f"/{STAGING} (installed after the first KOS boot, with the KOS password)",
        "build the pre-boot environment (boot/mkinitramfs.sh)",
        f"build one UEFI image from {kernel} + the pre-boot + kernel/cmdline.txt (root UUID {s.luks_uuid})"
        + (", signed" if signed else ", NOT signed"),
        f"write it to {s.esp_mount}/{ESP_LOADER}",
        f"add a '{BOOT_LABEL}' firmware boot entry and set it as BootNext only (Debian stays the default)",
    ]


STAGING = "home/owner/kos-staging/apps"


def apps_to_stage(s: Survey) -> list[str]:
    """The KOS apps that take over from this machine's Debian programs and can do (part of) the job.
    Screen-only apps are left out: they would install a screen that does nothing."""
    from .debapps import APPS
    return sorted({a for _, a in s.programs if a and APPS[a][1] != "screen"})


def pack_apps(app_ids: list[str], out: Path, src: Path = REPO) -> list[str]:
    """Pack each app into OUT/<id>.kapp, through the proof gate, the same way `bin/suite build` and
    `kos pack` do. Returns the ids packed. Nothing is installed: that needs the KOS password."""
    import sys
    from .kapp import pack
    out.mkdir(parents=True, exist_ok=True)
    made = []
    with tempfile.TemporaryDirectory(prefix="kos-suite-") as td:
        sys.path.insert(0, str(src))
        try:
            from suite.gen import build
            build(Path(td))
        finally:
            sys.path.remove(str(src))
        for a in app_ids:
            built = Path(td).joinpath(f"{a}.kapp")
            if built.is_file():
                shutil.copyfile(built, out.joinpath(f"{a}.kapp"))
                made.append(a)
            elif src.joinpath("apps/store", a, "manifest.json").is_file():
                pack(src.joinpath("apps/store", a), out.joinpath(f"{a}.kapp"))
                made.append(a)
    return made


def upgrade(host: Host, kernel: str, sb_key: str | None = None, sb_cert: str | None = None,
            dry_run: bool = False, src: Path = REPO, packer=pack_apps) -> list[str]:
    s = survey(host, kernel)
    if s.blocked:
        raise UpgradeError("cannot upgrade in place:\n" + format_survey(s))
    if bool(sb_key) != bool(sb_cert):
        raise UpgradeError("give both --sb-key and --sb-cert, or neither")
    steps = plan(s, kernel, bool(sb_key))
    if dry_run:
        return steps
    _need_root(host)
    if load_journal(host):
        raise UpgradeError("this machine was already upgraded: kos debian status (or undo first)")
    for p in ("opt/kos", "sbin/kos-init", f"{s.esp_mount.lstrip('/')}/{ESP_LOADER}"):
        if os.path.lexists(host.path(p)):
            raise UpgradeError(f"/{p} already exists and no upgrade journal says why; nothing was changed")

    check_disk_password(host, s)

    j = {"state": "installing", "luks_device": s.luks_device, "luks_uuid": s.luks_uuid,
         "esp_mount": s.esp_mount, "added": [], "dirs": [], "lines": [], "boot": {}}
    save_journal(host, j)

    def mkdirs(rel: str, mode: int = 0o755):
        """Make a folder and any missing parents, journalling each one made so undo can remove it."""
        missing = []
        p = host.path(rel)
        while not p.exists():
            missing.append(p)
            p = p.parent
        for d in reversed(missing):
            d.mkdir(mode=mode)
            j["dirs"].append("/" + str(d.relative_to(host.root)))
        save_journal(host, j)

    def added(rel: str, kind: str = "file"):
        p = host.path(rel)
        j["added"].append({"path": "/" + rel, "kind": kind, "sha256": _sha(p) if kind == "file" else ""})
        save_journal(host, j)

    # 1. KOS files
    mkdirs("opt")
    opt = host.path("opt/kos")
    opt.mkdir()
    j["added"].append({"path": "/opt/kos", "kind": "tree", "sha256": ""})
    save_journal(host, j)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc")
    for d in TREE:
        if (src.joinpath(d)).is_dir():
            shutil.copytree(src.joinpath(d), opt.joinpath(d), ignore=ignore, symlinks=False)
    (opt.joinpath("bin")).mkdir(exist_ok=True)
    for b in BIN:
        if (src.joinpath(b)).is_file():
            shutil.copy2(src.joinpath(b), opt.joinpath(b))
    init = host.path("sbin/kos-init")
    mkdirs("sbin")
    with open(init, "x") as f:
        f.write(KOS_INIT)
    os.chmod(init, 0o755)
    added("sbin/kos-init")

    # 2. state folders + the owner
    if not s.owner:
        for rel, line in (("etc/passwd", "owner:x:1000:1000:KOS owner:/home/owner:/bin/sh"),
                          ("etc/group", "owner:x:1000:")):
            with open(host.path(rel), "a") as f:
                f.write(line + "\n")
            j["lines"].append({"path": "/" + rel, "line": line})
            save_journal(host, j)
    for rel in ("etc/kos", "var/lib/kos", "home/owner"):
        mkdirs(rel, 0o700)
        _chown(host, host.path(rel))
    allow = host.path("etc/kos/firmware.allow")
    if not allow.exists():
        shutil.copyfile(src.joinpath("boot/firmware.allow"), allow)
        os.chmod(allow, 0o600)
        added("etc/kos/firmware.allow")

    # 3. the apps that take over from Debian's programs, packed but not installed
    wanted = apps_to_stage(s)
    if wanted:
        mkdirs(STAGING, 0o700)
        for d in ("home/owner/kos-staging", STAGING):
            _chown(host, host.path(d))
        with tempfile.TemporaryDirectory(prefix="kos-apps-") as td:
            made = packer(wanted, Path(td), src)
            for a in made:
                rel = f"{STAGING}/{a}.kapp"
                shutil.copyfile(Path(td).joinpath(f"{a}.kapp"), host.path(rel))
                _chown(host, host.path(rel))
                added(rel)
        j["staged"] = made
        save_journal(host, j)

    # 4. the UEFI image
    with tempfile.TemporaryDirectory(prefix="kos-debian-") as work:
        initrd, cmdline, efi = f"{work}/initramfs.cpio.gz", f"{work}/cmdline", f"{work}/kos.efi"
        _ok(host.run([str(src.joinpath("boot/mkinitramfs.sh")), initrd]), "building the pre-boot environment")
        text = (src.joinpath("kernel/cmdline.txt")).read_text().strip().replace("@LUKS_UUID@", s.luks_uuid)
        Path(cmdline).write_text(text + "\n")
        _ok(host.run(["ukify", "build", "--linux", kernel, "--initrd", initrd,
                      "--cmdline", f"@{cmdline}", "--output", efi]), "building the UEFI image")
        if sb_key:
            _ok(host.run(["sbsign", "--key", sb_key, "--cert", sb_cert, "--output", efi, efi]), "signing")
        dest_rel = f"{s.esp_mount.lstrip('/')}/{ESP_LOADER}"
        dest = host.path(dest_rel)
        mkdirs(str(Path(dest_rel).parent))
        shutil.copyfile(efi, dest)
        added(dest_rel)

    # 5. the firmware boot entry: BootNext only
    order, before = _efi_entries(host)
    j["boot"] = {"order_before": order}
    save_journal(host, j)
    _ok(host.run(["efibootmgr", "--create", "--disk", s.esp_disk, "--part", s.esp_part,
                  "--label", BOOT_LABEL, "--loader", EFI_LOADER_PATH]), "adding the boot entry")
    _, after = _efi_entries(host)
    new = [n for n, label in after.items() if n not in before and label.startswith(BOOT_LABEL)]
    if len(new) != 1:
        raise UpgradeError("the boot entry was not found after adding it; run kos debian undo")
    j["boot"]["entry"] = new[0]
    save_journal(host, j)
    if order:
        _ok(host.run(["efibootmgr", "--bootorder", ",".join(order)]), "keeping Debian first")
    _ok(host.run(["efibootmgr", "--bootnext", new[0]]), "setting the next boot to KOS")
    j["state"] = "installed: boots KOS once"
    save_journal(host, j)
    return steps


def _ok(r: Result, what: str) -> None:
    if r.rc != 0:
        raise UpgradeError(f"{what} failed (exit {r.rc}); run 'kos debian undo' to take back what was added\n"
                           + r.out[-2000:])


def _chown(host: Host, p: Path) -> None:
    if host.euid == 0 and host.root == Path("/"):
        os.chown(p, OWNER_UID, OWNER_UID)


def confirm(host: Host) -> str:
    _need_root(host)
    j = load_journal(host)
    if not j or "entry" not in j.get("boot", {}):
        raise UpgradeError("there is no finished upgrade to confirm")
    s = Survey(luks_device=j["luks_device"])
    check_disk_password(host, s)
    order, labels = _efi_entries(host)
    entry = j["boot"]["entry"]
    if entry not in labels:
        raise UpgradeError(f"boot entry {entry} is gone from the firmware; run kos debian undo")
    _ok(host.run(["efibootmgr", "--bootorder", ",".join([entry] + [o for o in order if o != entry])]),
        "making KOS the default")
    j["state"] = "confirmed: KOS boots by default, Debian is still in the boot menu"
    save_journal(host, j)
    return j["state"]


# --- finish: replace Debian, keep the owner's files ---------------------------------------------

# What KOS itself needs from Debian's packages, so it stays when the rest of Debian goes (with whatever
# these depend on, and Debian's Essential/required packages, which apt never removes).
KEEP_PACKAGES = ("apt", "python3", "python3-cryptography", "cryptsetup", "busybox-static", "efibootmgr",
                 "systemd-ukify", "cpio", "gzip", "util-linux", "e2fsprogs", "dosfstools")
FROM_DEBIAN = " (from Debian)"


def _kos_has_booted(host: Host) -> bool:
    """kos-init asks for a KOS password at the first boot and writes /etc/kos/auth.json."""
    from .paths import Paths
    return Paths(host.root).auth_file.is_file()


def _debian_entries(labels: dict[str, str]) -> list[str]:
    return sorted(n for n, label in labels.items() if "debian" in label.lower())


def _manual_packages(host: Host) -> list[str]:
    r = host.run(["apt-mark", "showmanual"])
    if r.rc != 0:
        raise UpgradeError("apt-mark could not list Debian's packages")
    return sorted({p.strip() for p in r.out.split() if re.fullmatch(r"[a-z0-9][a-z0-9+.:-]*", p.strip())})


def finish_plan(host: Host) -> tuple[dict, list[str], list[str]]:
    j = load_journal(host)
    if not j or "entry" not in j.get("boot", {}):
        raise UpgradeError("there is no finished upgrade: run kos debian upgrade first")
    if j.get("finished"):
        raise UpgradeError("this machine was already finished: Debian is gone and KOS is the system")
    owner = _passwd_uid(host, OWNER_UID)
    remove = [p for p in _manual_packages(host) if p not in KEEP_PACKAGES]
    steps = []
    if owner and owner[1].rstrip("/") != "/home/owner":
        steps.append(f"move everything in {owner[1]} into /home/owner (your files, settings and folders; "
                     f"a name already there gets '{FROM_DEBIAN}' added)")
    steps += ["make KOS the only system the firmware boots (Debian's boot entries are deleted)",
              f"remove Debian's system: {len(remove)} packages it installed and everything only they needed "
              f"(apt-get autoremove --purge), keeping what KOS runs on: {', '.join(KEEP_PACKAGES)}",
              f"delete Debian's boot loader from the EFI partition (EFI/debian)"]
    return j, steps, remove


def _move_home(host: Host, j: dict, src_home: str) -> list[dict]:
    """Rename each entry of the old home into /home/owner (same filesystem: nothing is copied)."""
    src, dst = host.path(src_home), host.path("home/owner")
    moved = j.setdefault("moved", [])
    if not src.is_dir() or src.is_symlink():
        return moved
    for entry in sorted(src.iterdir(), key=lambda p: p.name):
        target = dst.joinpath(entry.name)
        if os.path.lexists(target):
            target = dst.joinpath(entry.name + FROM_DEBIAN)
            n = 2
            while os.path.lexists(target):
                target = dst.joinpath(f"{entry.name}{FROM_DEBIAN[:-1]} {n})")
                n += 1
        os.rename(entry, target)
        moved.append({"from": "/" + str(entry.relative_to(host.root)), "to": "/" + str(target.relative_to(host.root))})
        save_journal(host, j)
    return moved


def finish(host: Host, confirm_word=input, dry_run: bool = False) -> list[str]:
    """Replace Debian with KOS for good, like a system update: the system goes, the owner's files stay.

    Only after KOS has booted on this machine and its password was chosen, so a machine is never left
    with no system that works. Moving the files is undone by ``undo``; removing Debian is not."""
    j, steps, remove = finish_plan(host)
    if dry_run:
        return steps + ["packages that go: " + (" ".join(remove) or "none")]
    _need_root(host)
    if not _kos_has_booted(host):
        raise UpgradeError("KOS has not booted on this machine yet (no KOS password was chosen). "
                           "Reboot into KOS once first; Debian stays until then")
    print("This replaces Debian with KOS. Your files are kept; Debian's system, programs and boot loader are removed "
          "and cannot be brought back with undo.")
    for i, st in enumerate(steps, 1):
        print(f"  {i}. {st}")
    if confirm_word("Type REPLACE to go on: ").strip() != "REPLACE":
        raise UpgradeError("not confirmed; nothing was changed")
    check_disk_password(host, Survey(luks_device=j["luks_device"]))

    # 1. the owner's files, moved, never copied or deleted
    owner = _passwd_uid(host, OWNER_UID)
    if owner and owner[1].rstrip("/") != "/home/owner":
        j["old_home"] = owner[1]
        _move_home(host, j, owner[1])

    # 2. boot: KOS first and only
    order, labels = _efi_entries(host)
    entry = j["boot"]["entry"]
    if entry not in labels:
        raise UpgradeError(f"boot entry {entry} is gone from the firmware; nothing more was changed")
    gone = _debian_entries(labels)
    j["boot"]["debian_removed"] = gone
    _ok(host.run(["efibootmgr", "--bootorder", ",".join([entry] + [o for o in order if o != entry and o not in gone])]),
        "making KOS the default")
    for n in gone:
        _ok(host.run(["efibootmgr", "--bootnum", n, "--delete-bootnum"]), f"removing Debian's boot entry {n}")
    j["state"] = "finishing: removing Debian"
    j["finished"] = True          # from here on undo cannot bring Debian back
    save_journal(host, j)

    # 3. Debian's system: everything not needed by what KOS runs on
    if remove:
        _ok(host.run(["apt-mark", "auto", *remove]), "marking Debian's packages for removal")
    _ok(host.run(["apt-mark", "manual", *KEEP_PACKAGES]), "keeping what KOS runs on")
    _ok(host.run(["apt-get", "autoremove", "--purge", "-y"]), "removing Debian's packages")
    esp_debian = host.path(f"{j['esp_mount'].lstrip('/')}/EFI/debian")
    if esp_debian.is_dir() and not esp_debian.is_symlink():
        shutil.rmtree(esp_debian)
    j["removed_packages"] = remove
    j["state"] = "finished: KOS is the system; Debian was removed, your files are in /home/owner"
    save_journal(host, j)
    return steps


def undo(host: Host) -> list[str]:
    """Take back what the journal says was added. A file that changed since is left, and listed."""
    _need_root(host)
    j = load_journal(host)
    if not j:
        raise UpgradeError("there is no upgrade to undo")
    if j.get("finished"):
        raise UpgradeError("Debian was already removed by 'kos debian finish', so there is nothing to go back to; "
                           "your files are in /home/owner")
    check_disk_password(host, Survey(luks_device=j.get("luks_device", "")))
    kept = []
    boot = j.get("boot", {})
    entry = boot.get("entry")
    if entry:
        order, labels = _efi_entries(host)
        if entry in labels:
            _ok(host.run(["efibootmgr", "--bootnum", entry, "--delete-bootnum"]), "removing the boot entry")
        restore = [o for o in boot.get("order_before", []) if o != entry]
        if restore:
            _ok(host.run(["efibootmgr", "--bootorder", ",".join(restore)]), "restoring the boot order")
    for item in reversed(j["added"]):
        p = host.path(item["path"])
        if item["kind"] == "tree":
            if p.is_dir() and not p.is_symlink():
                shutil.rmtree(p)
        elif p.is_file() and not p.is_symlink():
            if _sha(p) == item["sha256"]:
                p.unlink()
            else:
                kept.append(f"{item['path']} changed since the upgrade; left in place")
    for item in reversed(j.get("moved", [])):       # a finish stopped before Debian was touched
        src, dst = host.path(item["to"]), host.path(item["from"])
        if os.path.lexists(src) and not os.path.lexists(dst):
            os.rename(src, dst)
        else:
            kept.append(f"{item['to']} could not go back to {item['from']}; left in place")
    for item in j.get("lines", []):
        p = host.path(item["path"])
        text = p.read_text()
        lines = text.splitlines(keepends=True)
        want = item["line"] + "\n"
        if want in lines:
            idx = len(lines) - 1 - lines[::-1].index(want)
            del lines[idx]
            p.write_text("".join(lines))
    for d in reversed(j.get("dirs", [])):
        p = host.path(d)
        try:
            p.rmdir()
        except OSError:
            if p.exists():
                kept.append(f"{d} holds files made under KOS (its password store, apps); left in place")
    host.path(JOURNAL).unlink()
    try:
        host.path(JOURNAL).parent.rmdir()
    except OSError:
        pass
    return kept


def status(host: Host) -> str:
    j = load_journal(host)
    if not j:
        return "No upgrade on this machine. Start with: kos debian check"
    lines = [f"state: {j.get('state')}", f"disk: {j.get('luks_device')} (UUID {j.get('luks_uuid')})",
             f"boot entry: {j.get('boot', {}).get('entry', 'none')}",
             f"apps waiting to install: {', '.join(j.get('staged', [])) or 'none'}",
             f"files moved into /home/owner: {len(j.get('moved', []))}", "added:"]
    lines += [f"  {a['path']}" for a in j["added"]]
    lines += [f"  {d}/" for d in j.get("dirs", [])]
    lines += [f"  a line in {x['path']}" for x in j.get("lines", [])]
    return "\n".join(lines)


# --- command line ------------------------------------------------------------------------------

def add_parser(sub) -> None:
    s = sub.add_parser("debian", help="upgrade this Debian machine to KOS in place: check | upgrade | confirm | finish | undo | status")
    s.add_argument("action", choices=["check", "upgrade", "confirm", "finish", "undo", "status"])
    s.add_argument("--kernel", help="the KOS kernel (bzImage from kernel/build.sh)")
    s.add_argument("--sb-key", help="Secure Boot signing key")
    s.add_argument("--sb-cert", help="Secure Boot certificate")
    s.add_argument("--dry-run", action="store_true", help="upgrade, finish: show the steps, change nothing")


def cmd_debian(args, paths=None, host: Host | None = None) -> int:
    host = host or Host()
    try:
        if args.action == "check":
            s = survey(host, args.kernel)
            print(format_survey(s))
            return 1 if s.blocked else 0
        if args.action == "status":
            print(status(host))
            return 0
        if args.action == "upgrade":
            if not args.kernel:
                raise UpgradeError("give the KOS kernel: --kernel build/kernel/bzImage (made by kernel/build.sh)")
            steps = upgrade(host, args.kernel, args.sb_key, args.sb_cert, dry_run=args.dry_run)
            print(("Would do:" if args.dry_run else "Done:"))
            for i, st in enumerate(steps, 1):
                print(f"  {i}. {st}")
            if not args.dry_run:
                print("\nReboot now. The next boot is KOS: the pre-boot asks for the disk password, then KOS asks "
                      "you to choose the KOS password.\nIf KOS does not start, reboot again: Debian comes back. "
                      "When KOS works, boot Debian once more and run: sudo kos debian confirm")
                print(f"\nIn KOS, install the apps that replace your Debian programs: kos install /{STAGING} "
                      "(each asks for the KOS password)")
            return 0
        if args.action == "confirm":
            print(confirm(host))
            return 0
        if args.action == "finish":
            steps = finish(host, dry_run=args.dry_run)
            if args.dry_run:
                print("Would do:")
                for i, st in enumerate(steps, 1):
                    print(f"  {i}. {st}")
            else:
                print("Done: KOS is the system. Debian is gone; your files are in /home/owner.")
            return 0
        if args.action == "undo":
            kept = undo(host)
            print("Undone: KOS is out of the boot menu and its files are removed.")
            for k in kept:
                print("  kept: " + k)
            return 0
    except UpgradeError as e:
        print(f"kos debian: {e}")
        return 2
    return 2
