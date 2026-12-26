"""kos-init: PID 1 of the real system (after the pre-boot environment has
unlocked the encrypted disk and switched to it).

What it does, in order:
  1. Mount the kernel pseudo-filesystems with restrictive options.
  2. Apply kernel hardening sysctls.
  3. Firmware gate: if a management processor (Intel ME, AMD PSP, a BMC) is
     running below the OS and is not provably off, say so and refuse to go on
     (kos/firmware.py; the pre-boot environment already refused once).
  4. Ask for the password again (second gate). First boot: choose one.
  5. Start the owner's shell, as an unprivileged user, on the console.
  6. When the shell exits, lock: back to the password prompt.

What it deliberately does NOT do: start any service, daemon, network, timer or
anything else on its own. There is no autostart list to edit, because there is
no autostart. Everything after boot is started by a person who typed the
password.
"""

from __future__ import annotations

import ctypes
import fcntl
import grp
import os
import shlex
import signal
import stat
import subprocess
import sys
import termios
import time

from pathlib import Path

from . import elevate, firmware
from .admin import AdminKeyboard, requirements
from .auth import AuditLog, AuthError, Authority, AuthorizationDenied, PasswordStore
from .paths import Paths
from .prompt import TTYPrompter
from .requires import Ledger, Unsatisfied
from .secret import SecretBytes

_libc = ctypes.CDLL(None, use_errno=True)
MS_NOSUID, MS_NODEV, MS_NOEXEC = 2, 4, 8

MOUNTS = [
    ("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, "hidepid=invisible"),
    ("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, ""),
    # where the KOS kernel module shows itself (kos/kernel.py): unmounted, KOS cannot see its own kernel
    ("securityfs", "/sys/kernel/security", "securityfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, ""),
    ("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "mode=0620,ptmxmode=0666"),
    ("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=1777"),
    ("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755"),
    ("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=1777"),
]

SYSCTLS = {
    "kernel/kptr_restrict": "2",
    "kernel/dmesg_restrict": "1",
    "kernel/perf_event_paranoid": "3",
    "kernel/unprivileged_bpf_disabled": "1",
    "kernel/kexec_load_disabled": "1",
    "kernel/sysrq": "0",
    "kernel/yama/ptrace_scope": "2",
    "net/core/bpf_jit_harden": "2",
    "fs/protected_symlinks": "1",
    "fs/protected_hardlinks": "1",
    "fs/protected_fifos": "2",
    "fs/protected_regular": "2",
    "fs/suid_dumpable": "0",
    "vm/unprivileged_userfaultfd": "0",
}

OWNER_UID = 1000
OWNER_GROUPS = ("video", "input", "kvm")
BANNER = r"""
  _  _____  ____
 | |/ / _ \/ ___|   security first:
 | ' / | | \___ \   nothing runs without your password.
 | . \ |_| |___) |
 |_|\_\___/|____/
"""


def mount_all() -> None:
    for src, target, fstype, flags, data in MOUNTS:
        try:
            os.makedirs(target, exist_ok=True)
        except OSError as e:        # a kernel without it (/sys takes no new folders); PID 1 must go on
            print(f"kos-init: mount {target} failed: {e.strerror}")
            continue
        if os.path.ismount(target):
            continue
        if _libc.mount(src.encode(), target.encode(), fstype.encode(),
                       ctypes.c_ulong(flags), data.encode() or None) != 0:
            print(f"kos-init: mount {target} failed: {os.strerror(ctypes.get_errno())}")


def harden() -> None:
    for key, value in SYSCTLS.items():
        try:
            with open(f"/proc/sys/{key}", "w") as f:
                f.write(value)
        except OSError:
            pass  # not every kernel has every knob


def _owner_groups() -> list[int]:
    out = []
    for name in OWNER_GROUPS:
        try:
            out.append(grp.getgrnam(name).gr_gid)
        except KeyError:
            pass
    return out


# What the OS opens for the owner: the screen, the keyboards and mice, and KVM for cells. An app reaches none
# of them (Landlock and the KOS kernel module).
OWNER_DEVICES = ("fb0", "kvm", "input/event*")


def give_devices(dev: Path = Path("/dev"), gid: int = OWNER_UID) -> None:
    """The kernel makes every device root's alone and KOS runs no udev, so without this the owner's side of the
    OS can open neither the screen nor the mouse. Done at each login: a mouse plugged in later works after the
    next one."""
    for pattern in OWNER_DEVICES:
        for node in sorted(dev.glob(pattern)):
            try:
                if stat.S_ISCHR(os.lstat(node).st_mode):
                    os.chown(node, 0, gid, follow_symlinks=False)
                    os.chmod(node, 0o660)
            except OSError as e:
                print(f"kos-init: {node}: {e.strerror}")


# After login every line is a command (see kos/lang.py), not a program for /bin/sh.
DEFAULT_SHELL = "/opt/kos/bin/kos line"


def shell_argv() -> list[str]:
    argv = shlex.split(os.environ.get("KOS_SHELL", DEFAULT_SHELL))
    # only a POSIX shell wants -l; the line shell takes its own flags
    if os.path.basename(argv[0]) in ("sh", "ash", "bash", "dash"):
        argv.append("-l")
    return argv


def start_shell(console: str, as_root: bool = False, started=None) -> int:
    """`as_root` is the literal, deliberate reversal of "no root login
    exists": it's only ever True when the login a moment ago verified
    against the *admin* password specifically (see `login_loop` and
    `Grant.via_admin`), which itself only exists if someone with full
    owner access explicitly ran `kos adminslot setup`. The owner's own
    password can never land here as root."""
    user = "root" if as_root else "owner"
    env = {"HOME": "/root" if as_root else "/home/owner", "USER": user,
           "TERM": os.environ.get("TERM", "linux"),
           "PATH": "/opt/kos/bin:/usr/local/bin:/usr/bin:/bin", "KOS_ROOT": "/",
           "LANG": "C.UTF-8"}
    groups = _owner_groups()

    def child_setup() -> None:
        os.setsid()
        fd = os.open(console, os.O_RDWR)
        fcntl.ioctl(fd, termios.TIOCSCTTY, 0)
        for std in (0, 1, 2):
            os.dup2(fd, std)
        if os.getuid() == 0 and not as_root:
            os.setgroups(groups)
            os.setresgid(OWNER_UID, OWNER_UID, OWNER_UID)
            os.setresuid(OWNER_UID, OWNER_UID, OWNER_UID)
        # as_root: already uid 0 (kos-init is PID 1); nothing to drop.

    proc = subprocess.Popen(shell_argv(), env=env, cwd=env["HOME"] if os.path.isdir(env["HOME"])
                            else "/", preexec_fn=child_setup, close_fds=True)
    if started is not None:
        started(proc.pid)       # it called setsid, so its pid is the id of the terminal session
    # PID 1 must reap every orphan, not just the shell.
    while True:
        try:
            pid, status = os.wait()
        except ChildProcessError:
            return 0
        if pid == proc.pid:
            return os.waitstatus_to_exitcode(status)


def firmware_gate(paths: Paths, prompter, root: Path = Path("/")) -> firmware.Verdict:
    """Look for management processors, alert, cut the OS's side of them, and
    refuse to continue if any is still running (policy ``enforce``)."""
    verdict = firmware.enforce(root)
    audit = AuditLog(paths)
    for f in verdict.findings:
        audit.record("firmware.gate", f.where, f"{f.kind}:{f.state}")
    if verdict.findings or verdict.caveat:
        prompter.info("\nKOS firmware check:\n  " + "\n  ".join(verdict.lines()))
    if verdict.ok:
        return verdict
    audit.record("firmware.gate", "", "refused-to-boot")
    prompter.info("\nThe OS does not have complete control of this machine, so it will not boot.\n"
                  "A management processor is running below it and could not be switched off from\n"
                  "here. Disable it in the firmware (BIOS switch, me_cleaner/HAP, coreboot), or\n"
                  "build the image with kos.firmware=warn to boot anyway. Power the machine off.")
    if os.getpid() != 1:
        raise SystemExit(70)
    while True:           # PID 1 must not exit; there is no shell to fall back to
        time.sleep(3600)


def kernel_gate(paths: Paths, prompter, k=None) -> bool:
    """Claim the KOS kernel for the core (kos/kernel.py). Returns True if the core is claimed.

    On a boot that requires the KOS kernel (``kos.require_kernel=1`` on the signed command line)
    a stock kernel, or a refused claim, stops the boot: apps would run without the firewall."""
    from . import kernel
    k = k or kernel.default()
    audit = AuditLog(paths)
    problem = ""
    if not k.present():
        problem = "this is not the KOS kernel (no KOS security module)"
    else:
        try:
            k.claim_core()
            audit.record("kernel.core", "", "claimed")
            return True
        except kernel.KernelError as e:
            problem = str(e)
    audit.record("kernel.core", "", f"not-claimed: {problem}")
    if not k.required():
        prompter.info(f"\nKOS kernel: {problem}. Apps run in the sandbox only: no firewall, "
                      "no device gate. (Boot with kos.require_kernel=1 to refuse this.)")
        return False
    prompter.info(f"\nKOS kernel: {problem}.\nThis boot requires it, so KOS will not start. "
                  "Power the machine off.")
    if os.getpid() != 1:
        raise SystemExit(71)
    while True:
        time.sleep(3600)


def _admin_session(paths: Paths, prompter, key):
    """Logging in with the admin password is itself an admin session (kos/elevate.py): the password was typed a
    moment ago, so the shell's everyday commands do not ask for it again. Nothing for the owner's login."""
    if key is None:
        return {}

    def started(sid: int) -> None:
        with key:
            try:
                elevate.start(paths, bytes(key.raw), sid, elevate.MAX_MINUTES, via_admin=True)
            except (AuthError, OSError) as e:       # the shell still works, it only asks every time
                prompter.info(f"admin session not started: {e}")
    return {"started": started}


def login_loop(paths: Paths, console: str) -> None:
    paths.ensure()
    prompter = TTYPrompter(console)
    store = PasswordStore(paths)
    if not store.exists():
        prompter.info(BANNER + "\nFirst boot. Choose the password that protects everything.")
        from .cli import _new_password
        store.create(_new_password(prompter)).wipe()
    authority = Authority(paths, prompter)
    keyboard = AdminKeyboard(paths)
    while True:
        keyboard.shutdown()  # nothing elevated survives a lock (or a crash and restart)
        elevate.end(paths)
        prompter.info(BANNER)
        try:
            # The one password typed here asks to unlock. Unlocking *requires*
            # the elevated administrator keyboard, which requires the kernel
            # (kos/requires.py): the chain is satisfied, deepest first, with
            # this same password - no second prompt - or the computer stays locked.
            with authority.authorize("session.login") as grant:
                as_root = grant.via_admin
                admin_key = SecretBytes(grant.raw_master()) if as_root else None
                brought_up = requirements(
                    keyboard, grant, firmware=lambda: firmware.probe().reason()).ensure("session.unlock")
            if "admin.keyboard" in brought_up:
                prompter.info("Administrator keyboard booted.")
        except AuthorizationDenied:
            prompter.info("Locked.")
            time.sleep(2)
            continue
        except Unsatisfied as e:
            keyboard.shutdown()
            prompter.info(f"Locked - cannot unlock: {e}")
            time.sleep(5)
            continue
        except (AuthError, OSError) as e:
            prompter.info(f"auth error: {e}")
            time.sleep(5)
            continue
        owed = Ledger(paths).owed()
        if owed:
            prompter.info(f"{len(owed)} earlier write(s) still owe a scan/optimize: type 'settle'.")
        if as_root:
            prompter.info("Unlocked as ADMIN - root shell. Every line you type is a command "
                          "('help' lists them). Everyday commands do not ask for the password "
                          "again. 'exit' locks.\n")
        else:
            prompter.info("Unlocked. Every line you type is a command - say what you want "
                          "('help' lists them). 'admin on': one password, then none for a while. "
                          "'exit' locks.\n")
        give_devices()
        start_shell(console, as_root=as_root, **_admin_session(paths, prompter, admin_key))
        keyboard.shutdown()
        elevate.end(paths)
        prompter.info("\nSession ended - locked.")


def main() -> None:
    if os.getpid() == 1:
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGTSTP):
            signal.signal(sig, signal.SIG_IGN)
        mount_all()
        harden()
    console = os.environ.get("KOS_CONSOLE", "/dev/console")
    paths = Paths.from_env()
    paths.ensure()       # before the first audit line: root's files go where the owner's shell can use them
    firmware_gate(paths, TTYPrompter(console))
    kernel_gate(paths, TTYPrompter(console))
    while True:
        try:
            login_loop(paths, console)
        except Exception as e:  # PID 1 must never exit: that panics the kernel
            print(f"kos-init: {e!r}; restarting login", file=sys.stderr)
            time.sleep(2)


if __name__ == "__main__":
    main()
