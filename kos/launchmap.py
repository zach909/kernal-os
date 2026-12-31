"""Where does each OS command live now?

Three groups, and every command in ``kos help`` is in exactly one (tests/test_system_apps.py checks):

``APP_FOR_COMMAND``  the command is an app now. The command line only launches it
                     (kos/office/pack_system.py, and five titles in pack_os.py).
``BOOTSTRAP``        the command stays in the command line because a new machine needs it before
                     any app exists: you cannot install the package manager with the package
                     manager. An app with the same job is the front end once it is installed.
``STILL_THE_OS``     the OS's own, with the reason. These are the enforcement and the machinery
                     that starts, connects and seals apps.

Pure data: loaded by the command line and by sandboxed apps alike."""

APP_FOR_COMMAND = {
    "audit": "audit-log",
    "activity": "activity",
    "security": "security-check",
    "doctor": "system-info",
    "firmware": "system-info",
    "keyboard": "keyboard",
    "ls": "files",
    "cat": "files",
    "explore": "files",
    "view": "text-opener",
    "scan": "scanner",              # `scan file`; `scan watch` keeps running in the OS (it is a watcher)
    "optimize": "disk-care",
    "settle": "disk-care",
    "owed": "disk-care",
    "cell": "cells",
    "convert": "deb-converter",
    "skills": "skill-maker",        # the preview; `skills --out DIR` writes files and stays in the OS
    "grant": "permissions",
    "spaces": "permissions",
    "aiaudit": "ai-audit",
    "searchfolders": "search-folders",
    "autofill": "autofill",
    "connections": "connections",
    "programs": "running-programs",
    "disks": "disk-usage",
    "checksum": "checksum",
    "hex": "hex-viewer",
    "duplicates": "duplicate-finder",
}

BOOTSTRAP = {
    "install": "software-updates",
    "update": "software-updates",
    "remove": "software-updates",
    "permit": "software-updates",
    "list": "software-updates",
    "help": "kos-help",
    "line": "terminal",
    "shortcuts": "shortcuts",       # `kos setup --from-os` chooses a profile before any app exists
}

STILL_THE_OS = {
    "setup": "chooses the password before any app can run",
    "passwd": "re-seals every app under a new key",
    "pack": "builds an app file; needs no OS state",
    "run": "starts an app: it is the OS",
    "open": "starts an app: it is the OS",
    "go": "starts an app: it is the OS",
    "ps": "lists what the OS has started",
    "attach": "connects the terminal and devices to a running app",
    "close": "stops what the OS started",
    "boot": "starts the desktop",
    "desktop": "installs the desktop and the OS's own apps",
    "extend": "records a pinned grant in the permission store",
    "dirs": "shows where the OS keeps an app's folders",
    "admin": "the exclusive administrator keyboard",
    "adminslot": "adds or removes the second (admin) password: it re-wraps the master key",
    "autonomy": "issues and revokes scoped grants that stand in for the password",
    "mv": "a move is a guarded change to the owner's files, with its own optimize and scan",
    "write": "the guarded write needs the exclusive administrator keyboard",
    "usb": "writes a boot image to a disk",
    "model": "downloads, checks and starts the model the OS itself sends text to (kos ai); an app must never open that",
    "debian": "runs on Debian before KOS exists: installs KOS beside it and edits the firmware boot entries",
    "aios": "the AI OS engine layers",
    "do": "interprets one line and runs it",
    "exec": "runs code as a sandboxed one-shot app",
    "ai": "holds the AI endpoint and key, which an app must never see",
    "folders": "creates the standard data folders and their permissions in the permission store",
    "chip": "opens the security chip (TPM) device and re-keys the password: enforcement, not an app",
    "hardware": "maps the devices the kernel can see into the permission store",
    "overlay": "sets the load order of mod file layers, a password-guarded change to the OS's own state",
    "runtimes": "a language is a program the OS starts for you, so adding one is the OS's job",
    "prove": "the proof gate's own tools: checks claims inside the app's sandbox, quarantines after a breach",
    "snapshot": "reads and rewrites every system tree, which no sandboxed app can do; a restore is a write (administrator keyboard, owner's password)",
    "routine": "runs OS commands one after another, each through its own password; an app can not run commands",
    "backup": "a restore is a guarded write (administrator keyboard); the backup app covers list, add and remove",
    "movein": "reads a whole disk or phone from another system and writes into the owner's home, which no sandboxed app can do",
}


def app_for(command: str) -> str:
    """The app that holds (or fronts) this command, or '' if it is the OS's own."""
    return APP_FOR_COMMAND.get(command) or BOOTSTRAP.get(command, "")
