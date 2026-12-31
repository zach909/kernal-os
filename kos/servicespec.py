"""What an app may ask the OS to do with a ``service`` call, and the shape of each question.

An app has no files, no devices, no network and no view of the OS's own state. When one needs
any of that - the audit log, the security check, a directory listing, the firewall - it asks
the OS with ``{"cmd": "service", "id": N, "name": "audit.tail", "args": {...}}`` and the OS
answers with ``{"cmd": "service", "id": N, "ok": ..., "detail": ..., "data": {...}}``.

This file is only the schema: pure data and validators, with nothing imported from the rest
of KOS, so the protocol (which every app loads) can check a call without loading the
implementations. The implementations are in ``services.py``. Every call is hostile input:

* the name must be in ``SPECS`` - there is no way to name anything else;
* every argument must be present with exactly the type and range here, and no other
  argument is accepted;
* an app can only call services of a group its manifest asked for (``service:GROUP``) and the
  owner permitted; the password for each one is typed in the OS's own prompt, at the moment of
  use, by the implementation - never by the app.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

MAX_PATH = 1024
MAX_TEXT = 200_000
PLATFORMS = ("kos", "linux", "windows", "macos", "android", "ios")        # = linkdev.PLATFORMS (a test checks)
TARGETS = ("kos", "linux", "macos", "windows", "ios", "android")           # = migrate.TARGETS (a test checks)
FILL_KINDS = ("name", "given-name", "family-name", "nickname", "email", "phone", "address", "street", "city",
              "region", "postal-code", "country", "birthday", "date", "time", "organization", "job-title", "url",
              "username")                                                    # = autofill.KINDS (a test checks)
KEYBOARD_LAYOUTS = ("us", "us-intl", "uk", "german", "french", "spanish", "latin-american", "italian", "portuguese",
                    "swedish", "dvorak", "colemak")                      # = keylayout.LAYOUTS (a test checks)
KEYBOARD_REPEATS = ("off", "slow", "normal", "fast")                       # = keylayout.REPEATS
KEYBOARD_CAPS = ("lock", "ctrl", "escape", "off")                          # = keylayout.CAPS
SHORTCUT_PROFILES = ("kos", "windows", "debian", "macos", "chromeos", "android", "ios")   # = shortcuts.PROFILES (a test checks)
_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ‪-‮⁦-⁩]")


class SpecError(ValueError):
    pass


@dataclass(frozen=True)
class Arg:
    kind: str                       # path | name | int | bool | text | choice | words
    default: Any = None
    required: bool = False
    lo: int = 0
    hi: int = 0
    maxlen: int = 0
    choices: tuple = ()

    def check(self, key: str, v: Any) -> Any:
        k = self.kind
        if k == "path":
            if not isinstance(v, str) or not v or len(v) > MAX_PATH or _CONTROL.search(v):
                raise SpecError(f"{key}: expected a path (1-{MAX_PATH} characters, no control characters)")
            return v
        if k == "name":
            if not isinstance(v, str) or not _NAME_RE.fullmatch(v):
                raise SpecError(f"{key}: expected a plain lowercase name")
            return v
        if k == "int":
            if type(v) is not int or not self.lo <= v <= self.hi:
                raise SpecError(f"{key}: expected an integer from {self.lo} to {self.hi}")
            return v
        if k == "bool":
            if type(v) is not bool:
                raise SpecError(f"{key}: expected true or false")
            return v
        if k == "text":
            if not isinstance(v, str) or len(v) > (self.maxlen or MAX_TEXT) or "\x00" in v:
                raise SpecError(f"{key}: expected text of at most {self.maxlen or MAX_TEXT} characters")
            return v
        if k == "choice":
            if v not in self.choices or type(v) is not str:
                raise SpecError(f"{key}: expected one of {', '.join(self.choices)}")
            return v
        if k == "words":
            if (not isinstance(v, list) or len(v) > 16
                    or any(not isinstance(w, str) or not w or len(w) > 256 or _CONTROL.search(w) for w in v)):
                raise SpecError(f"{key}: expected at most 16 short words")
            return list(v)
        raise SpecError(f"{key}: unknown argument kind")        # a bug in this table, never the app's


def path(default=None, required=True) -> Arg: return Arg("path", default, required)
def name(default=None, required=True) -> Arg: return Arg("name", default, required)
def num(lo: int, hi: int, default=None, required=False) -> Arg: return Arg("int", default, required, lo=lo, hi=hi)
def flag(default: bool = False) -> Arg: return Arg("bool", default)
def text(maxlen: int = MAX_TEXT, required=True, default=None) -> Arg: return Arg("text", default, required, maxlen=maxlen)
def one_of(*choices: str, default=None, required=False) -> Arg: return Arg("choice", default, required, choices=choices)
def words(required=False, default=None) -> Arg: return Arg("words", default if default is not None else [], required)


@dataclass(frozen=True)
class Spec:
    name: str
    args: dict = field(default_factory=dict)
    doc: str = ""

    @property
    def group(self) -> str:
        return self.name.split(".")[0]

    def check(self, raw: Any) -> dict:
        """The arguments of one call, validated: exactly the keys this service takes."""
        if not isinstance(raw, dict):
            raise SpecError("args must be an object")
        extra = sorted(set(raw) - set(self.args))
        if extra:
            raise SpecError(f"unknown argument {extra[0]!r} for {self.name}")
        out = {}
        for key, arg in self.args.items():
            if key in raw and raw[key] is None and not arg.required:
                out[key] = arg.default          # null for an optional argument means "the default"; the host
                                                # checks a message the protocol already normalised, so this
                                                # makes checking twice give the same answer
            elif key in raw:
                out[key] = arg.check(key, raw[key])
            elif arg.required:
                raise SpecError(f"{self.name} needs {key!r}")
            else:
                out[key] = arg.default
        return out


def _specs(*items: Spec) -> dict[str, Spec]:
    return {s.name: s for s in items}


# The whole surface, in one place. A service is added here (and in services.py, with a test that
# its refusals work) or it does not exist.
SPECS: dict[str, Spec] = _specs(
    # the authorization log
    Spec("audit.tail", {"n": num(1, 500, 100)}, "the newest lines of the authorization log"),
    Spec("audit.verify", {}, "check the log's hash chain and the anchors to the password"),
    # what is happening
    Spec("activity.feed", {"n": num(1, 200, 30)}, "open apps and recent password decisions, newest first"),
    # the OS checking itself
    Spec("security.check", {}, "everything KOS can verify about itself; changes nothing"),
    Spec("system.facts", {"topic": one_of("memory", "load", "battery", "network", "settings", required=True)},
         "read-only facts about this computer for one fixed topic (kos/sysinfo.py); never a name, address, path or key"),
    Spec("system.report", {}, "kernel protections, the KOS kernel, firmware control, password set"),
    Spec("system.firmware", {"plan": flag(False)}, "management processors and the boot gate (plan: advice)"),
    # looking after the disk
    Spec("maintenance.owed", {}, "what earlier writes still owe"),
    Spec("maintenance.settle", {}, "do what is owed: security scan, then disk optimize"),
    Spec("maintenance.optimize", {}, "recompress apps, prune dead state, trim the audit log"),
    # files (browsing needs the password; so does reading)
    Spec("files.list", {"path": path()}, "a directory, or a zip as a directory (never extracted)"),
    Spec("files.read", {"path": path(), "limit": num(1, 262_144, 65_536)}, "the start of a file, as text"),
    Spec("files.text", {"path": path(), "at": num(-1, 1 << 60, 0), "back": flag(False), "codes": flag(False)},
         "one part of a text file of any size as lines, from byte at, or (back) the part that ends there; -1 is the end"),
    # pictures only (kos/picfile.py): what an app that works on a picture needs, and no way to read anything else
    Spec("files.hash", {"path": path()}, "the MD5, SHA-1, SHA-256 and SHA-512 checksums of one file"),
    Spec("files.bytes", {"path": path(), "at": num(0, 1 << 60, 0), "n": num(1, 131_072, 65_536)},
         "a part of any file as it is on the disk, in hex"),
    Spec("files.same", {"path": path()}, "which files below a folder hold the same bytes; changes nothing"),
    # disks and running programs (kos/diskuse.py, kos/programs.py)
    Spec("disks.list", {}, "every disk in use: where it is, how big, how full"),
    Spec("disks.usage", {"path": path(), "again": flag(False)},
         "what takes the space in a folder; its folders are answered from the same count, until again"),
    Spec("programs.list", {}, "every running program: name, user, memory, processor use; never its command line"),
    Spec("programs.stop", {"pid": num(1, 1 << 30, required=True), "started": num(0, 1 << 60, required=True),
                           "force": flag(False)}, "ask one running program to end, or (force) end it"),
    Spec("picture.list", {"path": path()}, "the folders and pictures in one folder, names only"),
    Spec("picture.open", {"path": path(), "at": num(0, 1 << 30, 0)},
         "one part of a picture file's bytes, as base64; the password is asked for the first part and covers that file"),
    Spec("scan.file", {"path": path()}, "scan a file or zip for known-bad patterns"),
    # the firewall
    Spec("firewall.list", {}, "the owner's rules, the kernel's state, the recent connection log"),
    Spec("firewall.allow", {"app": name(), "proto": one_of("tcp", "udp", required=True),
                            "direction": one_of("connect", "listen", required=True),
                            "host": text(45), "port": num(1, 65535, required=True)},
         "let one app make one kind of connection to one address and port"),
    Spec("firewall.remove", {"app": name(), "proto": one_of("tcp", "udp", required=True),
                             "direction": one_of("connect", "listen", required=True),
                             "host": text(45), "port": num(1, 65535, required=True)},
         "take one rule away"),
    # the Credential Manager: secrets sealed at rest (kos/credentials.py). list never returns a secret.
    Spec("credentials.list", {}, "the names, user names and addresses of the stored credentials, never a secret"),
    Spec("credentials.get", {"label": text(80)}, "one stored credential, secret included"),
    Spec("credentials.add", {"label": text(80), "username": text(160, required=False, default=""),
                             "secret": text(1024), "url": text(512, required=False, default=""),
                             "notes": text(1000, required=False, default="")}, "store one credential"),
    Spec("credentials.delete", {"label": text(80)}, "delete one stored credential"),
    # kernel cells
    Spec("cells.list", {}, "kernel cells and whether they are running"),
    Spec("cells.start", {"name": name(), "kernel": path(), "initrd": path(), "memory": num(64, 65536, 256),
                         "cpus": words(required=True)}, "start a cell: its own kernel on its own cores"),
    Spec("cells.stop", {"name": name()}, "stop a cell"),
    # compute devices: where a task should run (kos/compute.py)
    Spec("compute.list", {}, "every compute device the OS knows: processor, accelerators, cells, linked devices"),
    Spec("compute.choose", {"task": one_of("general", "parallel", "inference", required=True),
                            "memory": num(0, 1_048_576, 0), "private": flag(True), "isolate": flag(False)},
         "which device a task should run on, and why each of the others was refused (decides only; runs nothing)"),
    # apps and permissions
    Spec("packages.list", {}, "installed apps, versions, permits, add-ons"),
    Spec("packages.install", {"path": path()}, "install a .kapp: scan, password, seal"),
    Spec("packages.update", {"path": path()}, "update to a newer version: scan, password, re-seal"),
    Spec("packages.remove", {"name": name()}, "remove an app"),
    Spec("packages.permit", {"name": name(), "revoke": flag(False)}, "let an app run at all (or take that away)"),
    Spec("packages.convert", {"path": path(), "out": path(), "exe": text(200, required=False, default=None)},
         "convert a Debian package into an app (exe: which program, when there are several)"),
    Spec("permissions.list", {}, "who may use which shared folder"),
    Spec("permissions.grant", {"app": name(), "space": name(), "level": one_of("read", "write", default="read"),
                               "revoke": flag(False)}, "let an app into a shared folder (or take it away)"),
    # making skills
    Spec("skills.make", {}, "agent skills from the installed apps and the commands, as text to preview"),
    # linked devices, sync, migration and the local agent (kos/linkdev.py, syncer.py, migrate.py, agentrun.py)
    Spec("connections.list", {}, "networks, radios, Bluetooth, USB, linked devices, shared folders and how many connections "
         "are open; never an address, a serial number or a Wi-Fi name"),
    Spec("connections.radio", {"kind": one_of("wifi", "bluetooth", required=True), "on": flag(False)},
         "switch the Wi-Fi or Bluetooth radio on or off"),

    Spec("link.list", {}, "this device's identity and the devices linked to it"),
    Spec("link.identify", {"name": text(40), "platform": one_of(*PLATFORMS, required=True)},
         "give this device its identity (once): a name and what it runs"),
    Spec("link.pair", {"role": one_of("connect", "listen", required=True), "host": text(45),
                       "port": num(1, 65535, required=True)},
         "link another device: compare the code on both screens, password on both"),
    Spec("link.scope", {"device": text(32), "scope": one_of("all", "paused", required=True)},
         "pause a linked device (it can ask for nothing) or let it ask for everything again"),
    Spec("link.unlink", {"device": text(32)}, "unlink a device; works with the other one switched off"),
    Spec("sync.folders", {}, "the folders chosen for syncing"),
    Spec("sync.share", {"name": name(), "path": path()}, "choose a folder to sync, under a name"),
    Spec("sync.unshare", {"name": name()}, "stop syncing a folder (its files stay)"),
    Spec("sync.run", {"device": text(32), "folder": name(), "host": text(45), "port": num(1, 65535, required=True),
                      "dry": flag(False)}, "sync one folder with a linked device (dry: only say what would change)"),
    Spec("sync.serve", {"host": text(45), "port": num(1, 65535, required=True)},
         "wait for one linked device and let it sync the shared folders"),
    Spec("migrate.export", {"roots": words(required=True), "out": path(), "apps": flag(True)},
         "pack folders, apps and permissions into one encrypted bundle"),
    Spec("migrate.import", {"bundle": path(), "dest": path(), "target": one_of(*TARGETS, default="kos")},
         "unpack a bundle; verified completely first, never overwrites"),
    Spec("agent.run", {"task": text(4000), "workspace": path(), "steps": num(1, 40, 12)},
         "run a local AI agent in one folder with its tools (files, search, edit, code, web, plan, memory, system); "
         "every tool use asks your password"),
    # senses: what the OS reads for an app that maps the world (kos/camera.py, kos/sensors.py); one password per call
    Spec("camera.list", {}, "the cameras plugged in (names only)"),
    Spec("camera.capture", {"cams": words(required=True), "width": num(32, 320, 128), "height": num(24, 240, 96),
                            "count": num(1, 8, 1), "every_ms": num(0, 30000, 0)},
         "take greyscale pictures with one or more cameras (video0, video1...): at most 30 seconds, then they are closed"),
    Spec("sensor.list", {}, "the plain sensors plugged in (temperature, humidity, pressure, light, gas)"),
    Spec("sensor.read", {"index": num(0, 999, required=True)}, "read every channel of one sensor, as whole numbers"),
    Spec("sensor.sweep", {}, "read every channel of every plugged-in sensor in one call (one password), as whole numbers"),
    Spec("clock.now", {}, "the time, in whole seconds since 1970 (UTC): apps have no clock of their own"),
    # a whole folder tree in one go (kos/filewalk.py)
    Spec("files.walk", {"path": path(), "limit": num(1, 2000, 500), "depth": num(1, 8, 4), "heads": flag(False)},
         "list a folder tree in one call (never through symlinks); with heads, the start of small text files"),
    # a zip dropped in runs sandboxed with nothing (kos/ziprun.py)
    Spec("zip.run", {"path": path(), "seconds": num(1, 300, 30)},
         "scan, check and run a zip's program in the sandbox with no permissions; what it asked for is shown, not granted"),
    # no reboot (kos/norestart.py): out-of-date apps swapped without restarting the machine
    Spec("norestart.status", {}, "which apps are out of date, whether a reboot is really needed, and the watcher"),
    Spec("norestart.refresh", {"app": name(default=None, required=False)},
         "swap out-of-date apps for their new files now (one app, or every one that is safe to swap)"),
    Spec("norestart.auto", {"hours": num(1, 24, 8)},
         "let the OS do that by itself for some hours: the password is typed once, here"),
    Spec("norestart.stop", {}, "stop the automatic swapping and wipe its keys"),
    # code as a command
    # system-wide search and memory, on this computer only (kos/recall.py)
    Spec("search.query", {"text": text(200), "n": num(1, 50, 20)},
         "find files in the searched folders, the assistant's notes and what it did (local only)"),
    Spec("search.status", {}, "which folders are searched, how many files, when the index was built"),
    Spec("search.add", {"path": path()}, "search a folder from now on (and index it now)"),
    Spec("search.refresh", {}, "bring the index up to date with every searched folder"),
    Spec("search.forget", {"path": path()}, "stop searching a folder and drop it from the index"),
    # the AI journal: what the assistant did, why, what allowed it, and undo (kos/aijournal.py)
    Spec("aiaudit.list", {"n": num(1, 500, 100)}, "the assistant's recent actions, newest first"),
    Spec("aiaudit.show", {"id": num(1, 1 << 40, required=True)},
         "one action: what it did, which permission allowed it, its reason, and whether it can be undone"),
    Spec("aiaudit.undo", {"id": num(1, 1 << 40, required=True), "run": flag(False)},
         "put back what one action changed (run: every undoable action of its run, newest first)"),
    # autofill and suggestions for every app (kos/autofill.py): any app that declares service:autofill
    Spec("autofill.suggest", {"field": text(120, required=False, default=""), "kind": one_of(*FILL_KINDS),
                              "typed": text(200, required=False, default=""), "n": num(1, 10, 5)},
         "values from your card and from what apps showed you that fit one field (never a password or card number)"),
    Spec("autofill.remember", {"text": text(20_000), "field": text(120, required=False, default=""),
                               "kind": one_of(*FILL_KINDS)},
         "keep the emails, phones, dates, addresses and links in text the app shows, and suggest what to do with them"),
    # your autofill card itself: only the Autofill app asks for this group
    Spec("fillcard.list", {}, "everything autofill knows: your card, people on it, and what was found in apps"),
    Spec("fillcard.add", {"kind": one_of(*FILL_KINDS, required=True), "value": text(300),
                          "who": text(80, required=False, default="me")}, "put one value on your card"),
    Spec("fillcard.forget", {"kind": one_of(*FILL_KINDS, "found", required=True),
                             "value": text(300, required=False, default=""), "who": text(80, required=False, default="")},
         "take a value off your card (kind found, no value: forget everything found in apps)"),
    # the keyboard's layout, repeat speed and Caps Lock (kos/keylayout.py): only the Keyboard app asks for this
    Spec("keyboard.show", {}, "the layouts there are and the keyboard settings in force (nothing private: no password)"),
    Spec("keyboard.change", {"layout": one_of(*KEYBOARD_LAYOUTS, required=True),
                             "repeat": one_of(*KEYBOARD_REPEATS, required=True),
                             "caps": one_of(*KEYBOARD_CAPS, required=True)},
         "change the keyboard's layout, repeat speed and what Caps Lock does"),
    # keyboard shortcuts (kos/shortcuts.py): only the Shortcuts app asks for this group
    Spec("shortcuts.view", {}, "every shortcut profile, the owner's own keys, and which apps a key could open"),
    Spec("shortcuts.use", {"profile": one_of(*SHORTCUT_PROFILES, required=True)}, "choose the shortcut profile"),
    Spec("shortcuts.set", {"key": text(60), "does": text(80)},
         "make one key do one of the desktop's moves, open an app (open:APP), start a script (script:NAME), or nothing (off)"),
    # scripts are the routines of kos/routine.py: a saved list of commands
    Spec("shortcuts.save-script", {"name": text(60), "steps": text(6200), "replace": flag(False)},
         "save a script: one KOS command on each line"),
    Spec("shortcuts.remove-script", {"name": text(60)}, "delete a script"),
    Spec("shortcuts.run-script", {"name": text(60)},
         "leave the app and have the desktop start a script (the OS asks the password before the first step)"),
    Spec("shortcuts.clear", {"key": text(60, required=False, default="")},
         "put one key, or every key, back to what the profile says"),
    Spec("code.run", {"code": text(20_000), "lang": name(default="python", required=False)},
         "run one line of code as a sandboxed one-shot app"),
)

GROUPS = tuple(sorted({s.group for s in SPECS.values()}))
