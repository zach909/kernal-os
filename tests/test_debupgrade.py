"""kos debian: upgrading a Debian machine to KOS in place, against a fake machine.

Nothing here touches the real disk, firmware or boot entries: the machine is a folder that looks
like one (/etc/os-release, /proc/self/mounts, /sys/class/block, ...) and every command the upgrade
would run is answered by a fake that keeps the firmware's boot entries in a dict.
"""

import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from kos import debupgrade as du

LUKS_HEX = "0123456789abcdef0123456789abcdef"
LUKS_UUID = "01234567-89ab-cdef-0123-456789abcdef"


def static_elf() -> bytes:
    h = bytearray(64)
    h[:4] = b"\x7fELF"
    h[4], h[5] = 2, 1
    struct.pack_into("<H", h, 18, 62)
    struct.pack_into("<Q", h, 32, 64)
    struct.pack_into("<HH", h, 54, 56, 0)     # no program headers, so no PT_INTERP
    return bytes(h)


def dynamic_elf() -> bytes:
    h = bytearray(static_elf()) + bytearray(56)
    struct.pack_into("<HH", h, 54, 56, 1)
    struct.pack_into("<I", h, 64, 3)          # PT_INTERP
    return bytes(h)


class FakeMachine:
    def __init__(self, td: Path, root_kind="luks2", efi=True, owner=True, os_id="debian"):
        self.root = td / "root"
        r = self.root
        self.w(f"etc/os-release", f'ID={os_id}\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n')
        if efi:
            (r / "sys/firmware/efi/efivars").mkdir(parents=True)
        root_src = {"luks2": "/dev/mapper/root", "luks1": "/dev/mapper/root", "lvm": "/dev/mapper/vg-root",
                    "plain": "/dev/nvme0n1p2", "btrfs": "/dev/mapper/root"}[root_kind]
        fstype = "btrfs" if root_kind == "btrfs" else "ext4"
        self.w("proc/self/mounts", f"{root_src} / {fstype} rw 0 0\nproc /proc proc rw 0 0\n"
               "/dev/nvme0n1p1 /boot/efi vfat rw 0 0\n")
        dm_uuid = {"luks2": f"CRYPT-LUKS2-{LUKS_HEX}-root", "btrfs": f"CRYPT-LUKS2-{LUKS_HEX}-root",
                   "luks1": f"CRYPT-LUKS1-{LUKS_HEX}-root", "lvm": "LVM-abcdef"}.get(root_kind)
        if dm_uuid:
            self.w("sys/class/block/dm-0/dm/name", root_src.rsplit("/", 1)[1] + "\n")
            self.w("sys/class/block/dm-0/dm/uuid", dm_uuid + "\n")
            (r / "sys/class/block/dm-0/slaves/nvme0n1p2").mkdir(parents=True)
        for d in ("sys/class/block", "opt", "home", "sbin", "var/lib"):
            (r / d).mkdir(parents=True, exist_ok=True)
        dev = r / "sys/devices/pci0/nvme0n1/nvme0n1p1"
        dev.mkdir(parents=True)
        (dev / "partition").write_text("1\n")
        os.symlink(dev, r / "sys/class/block/nvme0n1p1")
        (r / "boot/efi").mkdir(parents=True)
        for tool in ("cryptsetup", "blkid", "efibootmgr", "ukify", "cpio", "gzip", "python3"):
            self.w(f"usr/bin/{tool}", "")
        (r / "usr/bin/busybox").write_bytes(static_elf())
        self.w("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"
               + ("dana:x:1000:1000:Dana:/home/dana:/bin/bash\n" if owner else ""))
        self.w("etc/group", "root:x:0:\n")
        self.w("etc/systemd/system/multi-user.target.wants/ssh.service", "")
        self.w("var/lib/dpkg/status", "Package: a\nStatus: install ok installed\n\n"
               "Package: b\nStatus: install ok installed\n")
        self.kernel = td / "bzImage"
        self.kernel.write_bytes(b"\0" * 0x202 + b"HdrS" + b"\0" * 64)
        # a small source tree stands in for the repository
        self.src = td / "src"
        for rel in ("kos/__init__.py", "kos/init.py", "apps/desktop/app.py", "examples/hello/app.py", "bin/kos", "bin/run"):
            p = self.src / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# " + rel + "\n")
        (self.src / "kos/__pycache__").mkdir()
        (self.src / "kos/__pycache__/init.cpython-313.pyc").write_bytes(b"x")
        (self.src / "boot").mkdir()
        (self.src / "boot/firmware.allow").write_text("# allow\n")
        (self.src / "boot/mkinitramfs.sh").write_text("#!/bin/sh\n")
        (self.src / "kernel").mkdir()
        (self.src / "kernel/cmdline.txt").write_text(
            (Path(du.REPO) / "kernel/cmdline.txt").read_text())
        # the firmware's boot entries and what the fake tools should do
        self.entries = {"0000": "debian", "0001": "UEFI: PXE IPv4"}
        self.order = ["0000", "0001"]
        self.bootnext = None
        self.password_ok = True
        self.fail = set()
        self.calls = []
        self.cmdline = ""
        self.manual = {"linux-image-amd64", "grub-efi-amd64", "gnome", "firefox-esr", "python3", "sudo"}
        self.purged = False

    def w(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def host(self, euid=0):
        return du.Host(self.root, runner=self.run, euid=euid)

    def run(self, argv, interactive):
        self.calls.append((list(argv), interactive))
        name = os.path.basename(argv[0])
        if name in self.fail:
            return du.Result(1, f"{name} failed")
        if name == "python3":
            return du.Result(0, "3 13\n")
        if name == "cryptsetup":
            assert interactive and "--test-passphrase" in argv
            return du.Result(0 if self.password_ok else 2)
        if name == "mkinitramfs.sh":
            Path(argv[1]).write_bytes(b"initrd")
            return du.Result(0)
        if name == "ukify":
            out = argv[argv.index("--output") + 1]
            self.cmdline = Path(argv[argv.index("--cmdline") + 1][1:]).read_text()
            Path(out).write_bytes(b"MZ uki")
            return du.Result(0)
        if name == "apt-mark":
            if argv[1] == "showmanual":
                return du.Result(0, "\n".join(sorted(self.manual)) + "\n")
            if argv[1] == "auto":
                self.manual -= set(argv[2:])
            if argv[1] == "manual":
                self.manual |= set(argv[2:])
            return du.Result(0)
        if name == "apt-get":
            self.purged = True
            return du.Result(0)
        if name == "efibootmgr":
            a = argv[1:]
            if not a:
                text = f"BootCurrent: 0000\nBootOrder: {','.join(self.order)}\n"
                text += "".join(f"Boot{n}* {label}\tHD(1,GPT)\n" for n, label in self.entries.items())
                return du.Result(0, text)
            if a[0] == "--create":
                n = f"{len(self.entries):04X}"
                self.entries[n] = a[a.index("--label") + 1]
                self.order.insert(0, n)          # what efibootmgr really does
                return du.Result(0)
            if a[0] == "--bootorder":
                self.order = a[1].split(",")
                return du.Result(0)
            if a[0] == "--bootnext":
                self.bootnext = a[1]
                return du.Result(0)
            if a[0] == "--bootnum":
                del self.entries[a[1]]
                self.order = [o for o in self.order if o != a[1]]
                return du.Result(0)
        return du.Result(0)


def snapshot(root: Path) -> dict:
    out = {}
    for p in sorted(root.rglob("*")):
        rel = str(p.relative_to(root))
        out[rel] = p.read_bytes() if p.is_file() and not p.is_symlink() else None
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def machine(self, **kw):
        return FakeMachine(self.td, **kw)

    def statuses(self, m, **kw):
        s = du.survey(m.host(), str(m.kernel), **kw)
        return {f.name: f.status for f in s.findings}, s


class TestCheck(Base):
    def test_good_machine_can_upgrade(self):
        m = self.machine()
        st, s = self.statuses(m)
        self.assertEqual(s.blocked, [], du.format_survey(s))
        self.assertEqual(s.luks_device, "/dev/nvme0n1p2")
        self.assertEqual(s.luks_uuid, LUKS_UUID)
        self.assertEqual((s.esp_disk, s.esp_part), ("/dev/nvme0n1", "1"))
        self.assertIn("can be upgraded", du.format_survey(s))

    def test_check_changes_nothing(self):
        m = self.machine()
        before = snapshot(m.root)
        out = du.cmd_debian(SimpleNamespace(action="check", kernel=str(m.kernel)), host=m.host(euid=1000))
        self.assertEqual(out, 0)
        self.assertEqual(snapshot(m.root), before)

    def test_layouts_the_preboot_cannot_open_are_refused(self):
        for kind, word in (("plain", "not encrypted"), ("lvm", "LVM"), ("luks1", "LUKS1"), ("btrfs", "ext4")):
            with self.subTest(kind):
                td = self.td / kind
                td.mkdir()
                st, s = self.statuses_in(td, root_kind=kind)
                self.assertEqual(st["root disk"], "block")
                self.assertIn(word, du.format_survey(s))

    def statuses_in(self, td, **kw):
        m = FakeMachine(td, **kw)
        s = du.survey(m.host(), str(m.kernel))
        return {f.name: f.status for f in s.findings}, s

    def test_bios_and_not_debian_are_refused(self):
        st, _ = self.statuses(self.machine(efi=False, os_id="fedora"))
        self.assertEqual(st["firmware"], "block")
        self.assertEqual(st["system"], "block")

    def test_missing_tools_name_the_apt_packages(self):
        m = self.machine()
        os.unlink(m.root / "usr/bin/ukify")
        os.unlink(m.root / "usr/bin/efibootmgr")
        s = du.survey(m.host(), str(m.kernel))
        self.assertIn("sudo apt install efibootmgr systemd-ukify", du.format_survey(s))

    def test_dynamic_busybox_is_refused(self):
        m = self.machine()
        (m.root / "usr/bin/busybox").write_bytes(dynamic_elf())
        st, _ = self.statuses(m)
        self.assertEqual(st["busybox"], "block")

    def test_a_file_that_is_not_a_kernel_is_refused(self):
        m = self.machine()
        m.kernel.write_bytes(b"#!/bin/sh\nrm -rf /\n")
        st, _ = self.statuses(m)
        self.assertEqual(st["KOS kernel"], "block")


class TestUpgrade(Base):
    def upgrade(self, m, **kw):
        return du.upgrade(m.host(**{k: kw.pop(k) for k in ("euid",) if k in kw}), str(m.kernel), src=m.src, **kw)

    def test_upgrade_adds_kos_and_boots_it_once(self):
        m = self.machine()
        self.upgrade(m)
        r = m.root
        self.assertTrue((r / "opt/kos/kos/init.py").is_file())
        self.assertTrue((r / "opt/kos/apps/desktop/app.py").is_file())
        self.assertTrue((r / "opt/kos/bin/kos").is_file())
        self.assertFalse((r / "opt/kos/kos/__pycache__").exists())
        self.assertIn("from kos.init import main", (r / "sbin/kos-init").read_text())
        self.assertEqual((r / "sbin/kos-init").stat().st_mode & 0o777, 0o755)
        self.assertTrue((r / "etc/kos/firmware.allow").is_file())
        self.assertEqual((r / "home/owner").stat().st_mode & 0o777, 0o700)
        self.assertEqual((r / "boot/efi/EFI/KOS/kos.efi").read_bytes(), b"MZ uki")
        self.assertIn(f"kos.root=UUID={LUKS_UUID} ", m.cmdline)
        self.assertNotIn("@LUKS_UUID@", m.cmdline)
        # one new entry, Debian still first, KOS only for the next boot
        new = [n for n, label in m.entries.items() if label == "KOS"]
        self.assertEqual(len(new), 1)
        self.assertEqual(m.order, ["0000", "0001"])
        self.assertEqual(m.bootnext, new[0])
        j = du.load_journal(m.host())
        self.assertTrue(j["state"].startswith("installed"))
        self.assertEqual(j["boot"]["entry"], new[0])
        # Debian's own files are untouched (a uid-1000 user exists, so no passwd line)
        self.assertEqual(j["lines"], [])
        self.assertNotIn("owner", (r / "etc/passwd").read_text())

    def test_the_password_is_tested_before_anything_is_written(self):
        m = self.machine()
        m.password_ok = False
        before = snapshot(m.root)
        with self.assertRaisesRegex(du.UpgradeError, "disk password"):
            self.upgrade(m)
        self.assertEqual(snapshot(m.root), before)
        self.assertIsNone(m.bootnext)
        crypt = [c for c in m.calls if os.path.basename(c[0][0]) == "cryptsetup"]
        self.assertEqual(crypt[0][0][-1], "/dev/nvme0n1p2")
        self.assertTrue(crypt[0][1], "cryptsetup must read the password from the terminal itself")

    def test_needs_root(self):
        m = self.machine()
        with self.assertRaisesRegex(du.UpgradeError, "root"):
            self.upgrade(m, euid=1000)
        self.assertFalse((m.root / "opt/kos").exists())

    def test_dry_run_changes_nothing_and_needs_no_root(self):
        m = self.machine()
        before = snapshot(m.root)
        steps = self.upgrade(m, euid=1000, dry_run=True)
        self.assertTrue(any("BootNext" in s for s in steps))
        self.assertEqual(snapshot(m.root), before)
        self.assertEqual([c for c in m.calls if os.path.basename(c[0][0]) != "python3"], [])

    def test_blocked_machine_is_refused_before_anything(self):
        m = self.machine(root_kind="plain")
        before = snapshot(m.root)
        with self.assertRaisesRegex(du.UpgradeError, "cannot upgrade in place"):
            self.upgrade(m)
        self.assertEqual(snapshot(m.root), before)

    def test_refuses_twice_and_refuses_an_unexplained_opt_kos(self):
        m = self.machine()
        self.upgrade(m)
        with self.assertRaisesRegex(du.UpgradeError, "already"):
            self.upgrade(m)
        m2 = FakeMachine(self.td / "two")
        (m2.root / "opt/kos").mkdir(parents=True)
        with self.assertRaisesRegex(du.UpgradeError, "no upgrade journal"):
            du.upgrade(m2.host(), str(m2.kernel), src=m2.src)

    def test_unsigned_key_without_cert_is_refused(self):
        m = self.machine()
        with self.assertRaisesRegex(du.UpgradeError, "both"):
            self.upgrade(m, sb_key="k")

    def test_signing_runs_sbsign(self):
        m = self.machine()
        self.upgrade(m, sb_key="db.key", sb_cert="db.crt")
        self.assertIn("sbsign", [os.path.basename(c[0][0]) for c in m.calls])


class TestUndoConfirm(Base):
    def test_undo_puts_the_machine_back(self):
        m = self.machine(owner=False)
        before = snapshot(m.root)
        du.upgrade(m.host(), str(m.kernel), src=m.src)
        self.assertIn("owner:x:1000", (m.root / "etc/passwd").read_text())
        kept = du.undo(m.host())
        self.assertEqual(kept, [])
        self.assertEqual(snapshot(m.root), before)
        self.assertEqual(m.entries, {"0000": "debian", "0001": "UEFI: PXE IPv4"})
        self.assertEqual(m.order, ["0000", "0001"])

    def test_undo_keeps_what_changed_under_kos(self):
        m = self.machine()
        du.upgrade(m.host(), str(m.kernel), src=m.src)
        (m.root / "etc/kos/firmware.allow").write_text("# edited under KOS\n")
        (m.root / "var/lib/kos/password").write_text("sealed")
        kept = du.undo(m.host())
        self.assertTrue((m.root / "etc/kos/firmware.allow").exists())
        self.assertTrue((m.root / "var/lib/kos/password").exists())
        self.assertEqual(len(kept), 3, kept)      # the edited file, /etc/kos and /var/lib/kos
        self.assertFalse((m.root / "opt/kos").exists())
        self.assertFalse((m.root / "sbin/kos-init").exists())
        self.assertFalse((m.root / "home/owner").exists())
        self.assertIsNone(du.load_journal(m.host()))

    def test_undo_after_a_failed_build(self):
        m = self.machine()
        before = snapshot(m.root)
        m.fail = {"ukify"}
        with self.assertRaisesRegex(du.UpgradeError, "kos debian undo"):
            du.upgrade(m.host(), str(m.kernel), src=m.src)
        self.assertIsNone(m.bootnext)
        self.assertEqual(du.load_journal(m.host())["state"], "installing")
        du.undo(m.host())
        self.assertEqual(snapshot(m.root), before)

    def test_undo_needs_the_password(self):
        m = self.machine()
        du.upgrade(m.host(), str(m.kernel), src=m.src)
        m.password_ok = False
        with self.assertRaisesRegex(du.UpgradeError, "disk password"):
            du.undo(m.host())
        self.assertTrue((m.root / "opt/kos").exists())

    def test_confirm_makes_kos_the_default_and_keeps_debian(self):
        m = self.machine()
        du.upgrade(m.host(), str(m.kernel), src=m.src)
        entry = du.load_journal(m.host())["boot"]["entry"]
        du.confirm(m.host())
        self.assertEqual(m.order, [entry, "0000", "0001"])
        self.assertIn("confirmed", du.status(m.host()))

    def test_confirm_without_an_upgrade_is_refused(self):
        m = self.machine()
        with self.assertRaisesRegex(du.UpgradeError, "no finished upgrade"):
            du.confirm(m.host())

    def test_a_damaged_journal_changes_nothing(self):
        m = self.machine()
        m.w(du.JOURNAL, "{not json")
        with self.assertRaisesRegex(du.UpgradeError, "damaged"):
            du.undo(m.host())
        m.w(du.JOURNAL, json.dumps({"added": "x"}))
        with self.assertRaisesRegex(du.UpgradeError, "damaged"):
            du.status(m.host())


def add_programs(m):
    m.w("usr/share/applications/org.gnome.Calculator.desktop",
        "[Desktop Entry]\nType=Application\nName=Calculator\nExec=gnome-calculator\n")
    m.w("usr/share/applications/firefox-esr.desktop",
        "[Desktop Entry]\nType=Application\nName=Firefox ESR\nExec=/usr/lib/firefox-esr/firefox-esr %u\n")
    m.w("usr/share/applications/vendor-gimp.desktop",
        "[Desktop Entry]\nType=Application\nName=GNU Image Manipulation Program\nExec=gimp-2.10 %U\n")
    m.w("usr/share/applications/my-tool.desktop", "[Desktop Entry]\nType=Application\nName=My Tool\nExec=my-tool\n")
    m.w("usr/share/applications/hidden.desktop", "[Desktop Entry]\nName=Helper\nExec=gimp\nNoDisplay=true\n")


def fake_packer(ids, out, src):
    for a in ids:
        out.joinpath(f"{a}.kapp").write_bytes(b"PK kapp " + a.encode())
    return list(ids)


class TestHitList(Base):
    def test_check_lists_each_program_and_its_kos_app(self):
        m = self.machine()
        add_programs(m)
        s = du.survey(m.host(), str(m.kernel))
        self.assertEqual(s.programs, [("Calculator", "calculator"), ("Firefox ESR", "browser"),
                                      ("GNU Image Manipulation Program", "image-editor"), ("My Tool", None)])
        out = du.format_survey(s)
        self.assertIn("Calculator", out)
        self.assertIn("-> Browser (browser): screen only", out)
        self.assertIn("My Tool", out)
        self.assertIn("no KOS app yet", out)
        self.assertNotIn("Helper", out)
        self.assertIn("3 of 4 have a KOS app; 2 of those can do the job now", out)
        self.assertEqual(du.apps_to_stage(s), ["calculator", "image-editor"])

    def test_upgrade_stages_the_apps_and_undo_removes_them(self):
        m = self.machine()
        add_programs(m)
        before = snapshot(m.root)
        steps = du.upgrade(m.host(), str(m.kernel), src=m.src, packer=fake_packer)
        self.assertTrue(any("pack the 2 KOS apps" in st for st in steps))
        staged = sorted(p.name for p in (m.root / du.STAGING).iterdir())
        self.assertEqual(staged, ["calculator.kapp", "image-editor.kapp"])
        self.assertEqual(du.load_journal(m.host())["staged"], ["calculator", "image-editor"])
        self.assertIn("apps waiting to install: calculator, image-editor", du.status(m.host()))
        du.undo(m.host())
        self.assertEqual(snapshot(m.root), before)

    def test_the_real_packer_packs_catalog_and_store_apps(self):
        out = self.td / "packed"
        made = du.pack_apps(["calculator", "text-editor", "no-such-app"], out)
        self.assertEqual(made, ["calculator", "text-editor"])
        import zipfile
        for a in made:
            with zipfile.ZipFile(out / f"{a}.kapp") as z:
                self.assertIn("proof.json", z.namelist())


class TestFinish(Base):
    def upgraded(self):
        m = self.machine()
        home = m.root / "home/dana"
        (home / "Documents").mkdir(parents=True)
        (home / "Documents/thesis.txt").write_text("my work")
        (home / ".bashrc").write_text("alias ll='ls -l'")
        (home / "kos-staging").mkdir()            # a name /home/owner already has
        (home / "kos-staging/mine.txt").write_text("mine")
        (m.root / "boot/efi/EFI/debian").mkdir(parents=True)
        (m.root / "boot/efi/EFI/debian/shimx64.efi").write_bytes(b"shim")
        add_programs(m)
        du.upgrade(m.host(), str(m.kernel), src=m.src, packer=fake_packer)
        m.w("etc/kos/auth.json", "{}")            # what the first KOS boot writes
        return m

    def test_finish_replaces_debian_and_keeps_the_files(self):
        m = self.upgraded()
        entry = du.load_journal(m.host())["boot"]["entry"]
        du.finish(m.host(), confirm_word=lambda _: "REPLACE")
        owner = m.root / "home/owner"
        self.assertEqual((owner / "Documents/thesis.txt").read_text(), "my work")
        self.assertEqual((owner / ".bashrc").read_text(), "alias ll='ls -l'")
        self.assertEqual((owner / "kos-staging (from Debian)/mine.txt").read_text(), "mine")
        self.assertTrue((owner / "kos-staging/apps/calculator.kapp").exists(), "the staged apps stay")
        self.assertEqual(list((m.root / "home/dana").iterdir()), [])
        # KOS is the only system that boots; the PXE entry is not Debian's and stays
        self.assertEqual(m.order, [entry, "0001"])
        self.assertNotIn("0000", m.entries)
        # Debian's packages go, what KOS runs on stays
        self.assertTrue(m.purged)
        self.assertNotIn("linux-image-amd64", m.manual)
        self.assertNotIn("grub-efi-amd64", m.manual)
        self.assertIn("python3", m.manual)
        self.assertIn("python3-cryptography", m.manual)
        self.assertFalse((m.root / "boot/efi/EFI/debian").exists())
        self.assertTrue((m.root / "boot/efi/EFI/KOS/kos.efi").exists())
        with self.assertRaisesRegex(du.UpgradeError, "nothing to go back to"):
            du.undo(m.host())
        with self.assertRaisesRegex(du.UpgradeError, "already finished"):
            du.finish(m.host(), confirm_word=lambda _: "REPLACE")

    def test_finish_waits_until_kos_has_booted(self):
        m = self.upgraded()
        (m.root / "etc/kos/auth.json").unlink()
        with self.assertRaisesRegex(du.UpgradeError, "has not booted"):
            du.finish(m.host(), confirm_word=lambda _: "REPLACE")
        self.assertTrue((m.root / "home/dana/Documents/thesis.txt").exists())
        self.assertFalse(m.purged)

    def test_finish_needs_the_word_and_the_password(self):
        m = self.upgraded()
        with self.assertRaisesRegex(du.UpgradeError, "not confirmed"):
            du.finish(m.host(), confirm_word=lambda _: "yes")
        m.password_ok = False
        with self.assertRaisesRegex(du.UpgradeError, "disk password"):
            du.finish(m.host(), confirm_word=lambda _: "REPLACE")
        self.assertTrue((m.root / "home/dana/Documents/thesis.txt").exists())
        self.assertIn("0000", m.entries)
        self.assertFalse(m.purged)

    def test_dry_run_lists_the_packages_and_changes_nothing(self):
        m = self.upgraded()
        before = snapshot(m.root)
        steps = du.finish(m.host(euid=1000), dry_run=True)
        self.assertIn("/home/dana", steps[0])
        self.assertIn("firefox-esr gnome grub-efi-amd64 linux-image-amd64 sudo", steps[-1])
        self.assertNotIn("python3 ", steps[-1])
        self.assertEqual(snapshot(m.root), before)

    def test_a_finish_that_stops_before_debian_is_touched_can_be_undone(self):
        m = self.upgraded()
        del m.entries[du.load_journal(m.host())["boot"]["entry"]]     # someone removed the KOS entry
        with self.assertRaisesRegex(du.UpgradeError, "gone from the firmware"):
            du.finish(m.host(), confirm_word=lambda _: "REPLACE")
        self.assertFalse(m.purged)
        self.assertTrue((m.root / "home/owner/Documents/thesis.txt").exists())
        du.undo(m.host())
        self.assertEqual((m.root / "home/dana/Documents/thesis.txt").read_text(), "my work")
        self.assertEqual((m.root / "home/dana/kos-staging/mine.txt").read_text(), "mine")
        self.assertFalse((m.root / "home/owner").exists())


class TestCommand(unittest.TestCase):
    def test_registered(self):
        from kos import cli
        from kos.office import cmdindex
        self.assertIn("debian", cli.COMMANDS)
        self.assertIn("debian", [c[0] for c in cmdindex.COMMANDS])
        args = cli.build_parser().parse_args(["debian", "upgrade", "--kernel", "k", "--dry-run"])
        self.assertEqual((args.action, args.kernel, args.dry_run), ("upgrade", "k", True))


if __name__ == "__main__":
    unittest.main()
