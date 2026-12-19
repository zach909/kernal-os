"""Shortcut profiles: the keys you already know, from the system you came from.

Someone moving from Windows presses Win+E for files and Ctrl+Shift+Esc for the task manager; someone from a
Mac presses Cmd+Space and Cmd+Tab. ``kos shortcuts use windows`` (or ``kos setup --from-os windows``) tells
the desktop to answer those keys. One profile is in force at a time.

What a shortcut can do, and what it can never do
------------------------------------------------
* **Only the desktop acts on a shortcut, and only by moving you.** Every KOS action here is one of four
  moves the desktop could already make: go to an instance it opened (the search popup, the App Library),
  go home, go back to the app you were in before, or open an installed app (which still asks for the
  password in the OS's own prompt, like any open). A shortcut never runs code, never types for you,
  never grants anything.
* **The profiles are fixed data in this file.** There is no file of bindings an app or a download could
  write: ``shortcuts.json`` holds only the *name* of a profile, and a name that is not one of these is
  refused. Choosing one is a password action (``shortcuts.profile``).
* **Some keys are never a shortcut.** Ctrl-C is the OS's in every form (it leaves the app; on Windows it
  copies: say so to people), and while the OS's password prompt is up no key reaches anything but the
  prompt. A binding for a reserved key is a test failure, not a setting.
* **A key the OS takes never reaches the app.** That is the cost of a shortcut. A key whose action KOS
  does not have yet (lock, screenshot, clipboard history...) is not taken: it goes to the app as before,
  and ``kos shortcuts show`` says why the action is missing.
* The Windows/Command/Search key alone (pressed and let go with no other key) is the search popup in
  every profile, as before. With another key it is part of a chord (``super-e``), and only the real
  keyboard has it: a terminal cannot send it.

Chord names are the ones ``devices.EvdevTranslator`` sends: modifiers in the order ctrl, alt, shift,
super, then the key, joined with ``-`` (``ctrl-shift-escape``, ``alt-tab``, ``shift-super-s``).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Optional

from .auth import Authority
from .paths import Paths, atomic_write


class ShortcutError(Exception):
    pass


# ---- what KOS can do when a shortcut is pressed ---------------------------------------------------------

@dataclass(frozen=True)
class Action:
    id: str
    title: str
    move: tuple = ()        # ("search"|"library"|"home"|"back", "") or ("open", APP); () = not in KOS yet
    missing: str = ""        # why KOS does not have it yet (only when move is empty)


ACTIONS: dict = {a.id: a for a in (
    Action("search", "Search popup: find and open any app, command or file", ("search", "")),
    Action("app-library", "App Library: every installed app", ("library", "")),
    Action("home", "Go to the desktop (home screen)", ("home", "")),
    Action("switch", "Go back to the app you used before", ("back", "")),
    Action("files", "Open Files", ("open", "files")),
    Action("settings", "Open Device Settings", ("open", "device-settings")),
    Action("task-manager", "Open Activity (what KOS has open, recent password decisions)", ("open", "activity")),
    Action("terminal", "Open the Terminal", ("open", "terminal")),
    Action("help", "Open KOS Help", ("open", "kos-help")),
    Action("lock", "Lock the screen",
           missing="KOS has no lock screen yet: the password guards each action, not a session"),
    Action("screenshot", "Take a screenshot",
           missing="apps cannot read the screen by design, and the OS has no capture of its own yet"),
    Action("clipboard-history", "Clipboard history",
           missing="there is no clipboard shared between apps (apps never talk to each other directly)"),
    Action("power-menu", "Power menu", missing="not built yet: use the computer's power button"),
    Action("sign-out", "Sign out", missing="KOS has one owner and no sessions to sign out of"),
    Action("console-switch", "Switch text console",
           missing="KOS reads the keyboard itself, so the kernel's console switching never sees these keys"),
    Action("hidden-files", "Show hidden files", missing="the Files app's own setting, not a system shortcut"),
    Action("shelf-app", "Open the app pinned at that place in the taskbar", missing="not built yet"),
    Action("force-quit", "Force quit an app",
           missing="use Activity to see what is open and 'kos close ID' to stop it"),
)}

# Keys no profile may take. Ctrl-C (in every form) is the OS's interrupt; the translator never sends it as
# a key, but a binding naming it would read as if it worked.
RESERVED = frozenset({"ctrl-c", "ctrl-shift-c"})


# ---- writing a chord the way people write it ------------------------------------------------------------

_MODS = {"ctrl": "ctrl", "control": "ctrl", "alt": "alt", "option": "alt", "opt": "alt", "shift": "shift",
         "win": "super", "windows": "super", "super": "super", "cmd": "super", "command": "super",
         "search": "super", "launcher": "super", "meta": "super"}
_ORDER = ("ctrl", "alt", "shift", "super")
_NAMES = {"esc": "escape", "escape": "escape", "tab": "tab", "space": "space", "enter": "enter",
          "return": "enter", "delete": "delete", "del": "delete", "backspace": "backspace",
          "print": "print", "printscreen": "print", "prtsc": "print", "up": "up", "down": "down",
          "left": "left", "right": "right", "home": "home", "end": "end",
          ".": "period", "period": "period", ",": "comma", "/": "slash", "?": "slash", "-": "minus",
          "=": "equal", ";": "semicolon", "'": "quote", "`": "grave", "[": "lbracket", "]": "rbracket",
          "\\": "backslash"}
_KEYLIKE = re.compile(r"^(?:[a-z0-9]|f(?:[1-9]|1[0-2]))\Z")


def chord(text: str) -> str:
    """``"Win + Shift + S"`` -> ``"shift-super-s"``; ``"Ctrl + Alt + ?"`` -> ``"ctrl-alt-shift-slash"``."""
    parts = [p.strip().lower() for p in text.replace("+", " + ").split("+")]
    if not parts or any(not p for p in parts):
        raise ShortcutError(f"not a key chord: {text!r}")
    if len(parts) == 1 and parts[0] in _MODS:
        return _MODS[parts[0]]                     # a modifier on its own: "Win", "Search"
    *mods, key = parts
    held = set()
    for m in mods:
        if m not in _MODS:
            raise ShortcutError(f"{m!r} is not a modifier key")
        held.add(_MODS[m])
    if key == "?":
        held.add("shift")
    key = _NAMES.get(key, key)
    if not (_KEYLIKE.match(key) or key in _NAMES.values()):
        raise ShortcutError(f"{key!r} is not a key name")
    if not held:
        return key
    return "-".join([m for m in _ORDER if m in held] + [key])


# ---- the profiles ------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Profile:
    name: str
    title: str
    keys: tuple                      # ((as written, action id), ...)
    gestures: tuple = ()             # touch systems: ((gesture, action id), ...) shown with the KOS key
    notes: tuple = ()


_KOS_KEYS = (
    ("Win", "search"),               # tap: the translator sends it as the search event in every profile
    ("Alt + Tab", "switch"),
    ("Ctrl + Alt + T", "terminal"),
    ("Ctrl + Shift + Esc", "task-manager"),
)

PROFILES: dict = {p.name: p for p in (
    Profile("kos", "KOS default", _KOS_KEYS),
    Profile("windows", "Windows 10 / 11", (
        ("Win", "search"), ("Win + E", "files"), ("Win + I", "settings"), ("Win + R", "search"),
        ("Win + X", "app-library"), ("Win + D", "home"), ("Win + L", "lock"), ("Win + Shift + S", "screenshot"),
        ("Win + V", "clipboard-history"), ("Ctrl + Shift + Esc", "task-manager"), ("Alt + Tab", "switch"),
    ), notes=("Ctrl+C leaves the app in KOS (it is the OS's), it does not copy.",
              "Ctrl+Alt+Del is not a shortcut in KOS.")),
    Profile("debian", "Debian / Ubuntu (GNOME)", (
        ("Super", "search"), ("Ctrl + Alt + T", "terminal"), ("Ctrl + Alt + F1", "console-switch"),
        ("Super + D", "home"), ("Ctrl + Alt + D", "home"), ("Super + L", "lock"), ("Alt + F2", "search"),
        ("Print", "screenshot"), ("Alt + Tab", "switch"), ("Super + Tab", "switch"),
    ), notes=("Ctrl+C in a terminal app still stops the app: in KOS it leaves it.",
              "Ctrl+L to clear the screen is up to each app.")),
    Profile("macos", "macOS", (
        ("Cmd + Space", "search"), ("Cmd + Tab", "switch"), ("Cmd + Shift + 3", "screenshot"),
        ("Cmd + Shift + 4", "screenshot"), ("Cmd + Shift + 5", "screenshot"),
        ("Cmd + Option + Esc", "task-manager"), ("Cmd + Shift + .", "hidden-files"),
        ("Cmd + Ctrl + Q", "lock"), ("Cmd + Q", "force-quit"),
    ), notes=("Command is the key KOS calls super (the Windows key on a PC keyboard).",
              "Cmd+C / Cmd+V are up to each app; KOS has no shared clipboard.",
              "Cmd+W is left to the app (a browser closes a tab with it).")),
    Profile("chromeos", "ChromeOS", (
        ("Search", "search"), ("Ctrl + Alt + /", "help"), ("Ctrl + Alt + ?", "help"), ("Shift + Search + L", "lock"),
        ("Ctrl + Shift + F5", "screenshot"), ("Ctrl + Alt + T", "terminal"), ("Search + Esc", "task-manager"),
        ("Alt + 1", "shelf-app"), ("Ctrl + Shift + Q", "sign-out"), ("Alt + Tab", "switch"),
    ), notes=("The Search (launcher) key is the key KOS calls super.",
              "Crosh's place is taken by the Terminal, which opens apps by name.")),
    Profile("android", "Android (touch)", _KOS_KEYS + (("Super + D", "home"), ("Super + A", "app-library"), ("Super + I", "settings")),
            gestures=(("Swipe up from the bottom and hold", "switch"), ("Swipe up from the bottom (Home)", "home"),
                      ("Power + Volume Down", "screenshot"), ("Hold Power", "power-menu"),
                      ("Swipe down twice from the top", "settings"),
                      ("Long-press an app icon", "app-library")),
            notes=("KOS on a computer has no touch gestures yet: each one is listed with the key that does it.",
                   "Back (swipe in from the edge) is Esc inside most apps.")),
    Profile("ios", "iPhone (touch)", _KOS_KEYS + (("Super + D", "home"), ("Super + A", "app-library"), ("Super + I", "settings")),
            gestures=(("Swipe up from the bottom edge", "home"), ("Swipe up and pause", "switch"),
                      ("Swipe down from the top-right corner", "settings"),
                      ("Swipe down in the middle of Home", "search"),
                      ("Side button + Volume Up", "screenshot"), ("Hold Side button + Volume", "power-menu")),
            notes=("KOS on a computer has no touch gestures yet: each one is listed with the key that does it.",
                   "Back Tap and Shortcuts automations: see 'kos routine' for running steps in a row.")),
)}
ALIASES = {"ubuntu": "debian", "linux": "debian", "gnome": "debian", "mac": "macos", "osx": "macos",
           "chromebook": "chromeos", "iphone": "ios", "ipad": "ios", "win": "windows", "win10": "windows",
           "win11": "windows", "default": "kos"}


def profile(name: str) -> Profile:
    key = ALIASES.get(str(name).lower(), str(name).lower())
    if key not in PROFILES:
        raise ShortcutError(f"no shortcut profile {name!r}; choose one of: {', '.join(PROFILES)}")
    return PROFILES[key]


def bindings(p: Profile) -> dict:
    """chord -> action id, for the keys of ``p`` whose action KOS has. The bare super key is the search
    event the translator sends on its own, so it is not a chord here."""
    out: dict = {}
    for written, act in p.keys:
        c = chord(written)
        if c == "super" or not ACTIONS[act].move:
            continue
        if c in RESERVED:
            raise ShortcutError(f"{written} is the OS's and can not be a shortcut")
        out.setdefault(c, act)
    return out


# ---- the owner's choice -------------------------------------------------------------------------------

def _file(paths: Paths):
    return paths.state.joinpath("shortcuts.json")


def current(paths: Paths) -> Profile:
    """The profile in force. Missing file: the KOS default. Anything but a known name: refused, loudly."""
    try:
        raw = _file(paths).read_bytes()
    except FileNotFoundError:
        return PROFILES["kos"]
    except OSError:
        raise ShortcutError("shortcuts.json is unreadable") from None
    try:
        d = json.loads(raw)
    except ValueError:
        raise ShortcutError("shortcuts.json is malformed") from None
    if not isinstance(d, dict) or set(d) != {"profile"} or d["profile"] not in PROFILES:
        raise ShortcutError("shortcuts.json is malformed")
    return PROFILES[d["profile"]]


def choose(paths: Paths, authority: Authority, name: str) -> Profile:
    """``shortcuts.profile``: the password first, then the name (only a known profile is ever written)."""
    p = profile(name)
    with authority.authorize("shortcuts.profile", p.name):
        paths.state.mkdir(parents=True, exist_ok=True)
        atomic_write(_file(paths), json.dumps({"profile": p.name}).encode())
    return p


def desktop_moves(p: Profile) -> dict:
    """chord -> the desktop move it makes: what ``kos boot desktop`` hands to ``Desktop``."""
    return {c: ACTIONS[a].move for c, a in bindings(p).items()}


# ---- showing them -------------------------------------------------------------------------------------

def describe(p: Profile) -> list:
    lines = [f"{p.title} shortcuts in KOS ('{p.name}')", ""]
    w = max(len(k) for k, _ in p.keys + p.gestures) + 2
    for written, act in p.keys:
        a = ACTIONS[act]
        tail = a.title if a.move else f"not in KOS yet: {a.missing}"
        lines.append(f"  {written:<{w}}{tail}")
    if p.gestures:
        keys = {}
        for written, act in PROFILES[p.name].keys:
            keys.setdefault(act, written)
        lines += ["", "  Touch gestures, and the key that does the same here:"]
        for g, act in p.gestures:
            a = ACTIONS[act]
            tail = f"{keys[act]}  ({a.title})" if act in keys and a.move else (
                a.title if a.move else f"not in KOS yet: {a.missing}")
            lines.append(f"  {g:<{w}}{tail}")
    lines += ["", "  Always: Ctrl-C leaves the app; right mouse button opens the App Library;",
              "  the Windows/Command/Search key alone opens search."]
    lines += [f"  {n}" for n in p.notes]
    return lines


def add_parser(sub) -> None:
    s = sub.add_parser("shortcuts", help="keyboard shortcuts from the system you came from: "
                                         "list | show [OS] | use OS (password)")
    s.add_argument("shortcuts_cmd", nargs="?", choices=["list", "show", "use"], default="show")
    s.add_argument("os", nargs="?", default="", help="windows, debian, macos, chromeos, android, ios or kos")


def cmd_shortcuts(args, paths: Paths, authority_factory) -> int:
    action = args.shortcuts_cmd
    if action == "list":
        mine = current(paths).name
        for p in PROFILES.values():
            print(f"{'*' if p.name == mine else ' '} {p.name:9} {p.title}")
        print("\nkos shortcuts show OS   to see one; kos shortcuts use OS   to switch (password)")
        return 0
    if action == "use":
        if not args.os:
            raise ShortcutError("usage: kos shortcuts use OS")
        p = choose(paths, authority_factory(), args.os)
        print(f"Shortcut profile is now {p.title}. It takes effect the next time you run 'kos boot desktop'.")
        return 0
    p = profile(args.os) if args.os else current(paths)
    print("\n".join(describe(p)))
    return 0
