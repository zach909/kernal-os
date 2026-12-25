"""Shortcut profiles: the keys you already know, from the system you came from.

Someone moving from Windows presses Win+E for files and Ctrl+Shift+Esc for the task manager; someone from a
Mac presses Cmd+Space and Cmd+Tab. ``kos shortcuts use windows`` (or ``kos setup --from-os windows``) tells
the desktop to answer those keys. One profile is in force at a time, and the owner's own keys (the Shortcuts
app, or ``kos shortcuts set``) go on top of whichever it is.

What a shortcut can do, and what it can never do
------------------------------------------------
* **Only the desktop acts on a shortcut, and only by moving you.** Every KOS action in a profile is one of four
  moves the desktop could already make: go to an instance it opened (the search popup, the App Library),
  go home, go back to the app you were in before, or open an installed app (which still asks for the
  password in the OS's own prompt, like any open). A shortcut never types for you and never grants anything.
* **A key of your own may also start a script** (a saved list of commands, kos/routine.py). The key starts nothing
  by itself: the password is asked before the first step, and every step asks for its own as well.
* **The profiles are fixed data in this file.** ``shortcuts.json`` holds only the *name* of a profile, and a
  name that is not one of these is refused. Choosing one is a password action (``shortcuts.profile``).
* **Your own keys are sealed.** ``shortcuts-own.bin`` maps a chord to one of the moves above, to an app to
  open, or to nothing. It is written only after the password (``shortcuts.change``) and sealed under it
  (kos/crypto.py), so nothing else can add a key to it: a file that was edited, swapped or half written is
  refused whole, and the desktop then uses the profile alone and says so. It can name only what this file
  allows, checked again on every read.
* **Some keys are never a shortcut.** Ctrl-Q is the OS's (it leaves the app), and so are Ctrl-C and Ctrl-V
  (copy and paste, kos/clip.py: they never stop anything). While the OS's password prompt is up no key reaches anything but the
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

from . import crypto
from .auth import Authority, AuthError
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
           missing="the clipboard holds one text, the last one you copied"),
    Action("power-menu", "Power menu", missing="not built yet: use the computer's power button"),
    Action("sign-out", "Sign out", missing="KOS has one owner and no sessions to sign out of"),
    Action("console-switch", "Switch text console",
           missing="KOS reads the keyboard itself, so the kernel's console switching never sees these keys"),
    Action("hidden-files", "Show hidden files", missing="the Files app's own setting, not a system shortcut"),
    Action("shelf-app", "Open the app pinned at that place in the taskbar", missing="not built yet"),
    Action("force-quit", "Force quit an app",
           missing="use Activity to see what is open and 'kos close ID' to stop it"),
)}

# Keys no profile may take, nor the owner's own keys. Ctrl-Q is the OS's interrupt; the translator never sends it
# as a key, but a binding naming it would read as if it worked. The others copy and paste.
RESERVED = frozenset({"ctrl-q", "ctrl-c", "ctrl-shift-c", "ctrl-v", "ctrl-shift-v"})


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
    ), notes=("Ctrl+C copies and Ctrl+V pastes. Ctrl+Q leaves the app.",
              "Ctrl+Alt+Del is not a shortcut in KOS.")),
    Profile("debian", "Debian / Ubuntu (GNOME)", (
        ("Super", "search"), ("Ctrl + Alt + T", "terminal"), ("Ctrl + Alt + F1", "console-switch"),
        ("Super + D", "home"), ("Ctrl + Alt + D", "home"), ("Super + L", "lock"), ("Alt + F2", "search"),
        ("Print", "screenshot"), ("Alt + Tab", "switch"), ("Super + Tab", "switch"),
    ), notes=("Ctrl+C copies, it never stops a program: Ctrl+Q does that.",
              "Ctrl+L to clear the screen is up to each app.")),
    Profile("macos", "macOS", (
        ("Cmd + Space", "search"), ("Cmd + Tab", "switch"), ("Cmd + Shift + 3", "screenshot"),
        ("Cmd + Shift + 4", "screenshot"), ("Cmd + Shift + 5", "screenshot"),
        ("Cmd + Option + Esc", "task-manager"), ("Cmd + Shift + .", "hidden-files"),
        ("Cmd + Ctrl + Q", "lock"), ("Cmd + Q", "force-quit"),
    ), notes=("Command is the key KOS calls super (the Windows key on a PC keyboard).",
              "Cmd+C copies and Cmd+V pastes, like Ctrl+C and Ctrl+V.",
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
    return choose_and_load(paths, authority, name)[0]


def choose_and_load(paths: Paths, authority: Authority, name: str) -> tuple:
    """The same, and the owner's keys read under that one password: (profile, own keys, problem)."""
    p = profile(name)
    with authority.authorize("shortcuts.profile", p.name) as grant:
        paths.state.mkdir(parents=True, exist_ok=True)
        atomic_write(_file(paths), json.dumps({"profile": p.name}).encode())
        own, problem = load_or_say(paths, grant)
    _changed(p, own)
    return p, own, problem


def desktop_moves(p: Profile, own: Optional[dict] = None) -> dict:
    """chord -> the desktop move it makes: what ``kos boot desktop`` hands to ``Desktop``. ``own`` (the
    owner's keys, from ``load_own``) goes on top of the profile; "off" gives a key back to the app."""
    moves = {c: ACTIONS[a].move for c, a in bindings(p).items()}
    for c, does in (own or {}).items():
        if does == OFF:
            moves.pop(c, None)
        else:
            moves[_sent(c)] = _move(does)
    return moves


def _sent(c: str) -> str:
    """The name the keyboard sends for a chord: the same, except Ctrl alone with a sign, sent as "ctrl-/"."""
    mods, _, key = c.rpartition("-")
    return f"ctrl-{_PUNCTUATION[key]}" if mods == "ctrl" and key in _PUNCTUATION else c


# ---- the owner's own keys -------------------------------------------------------------------------------
# chord -> what it does: an action id KOS has, "open:APP", "script:NAME", or "off".

OFF = "off"
OPEN = "open:"
SCRIPT = "script:"
MAX_OWN = 100
MAX_CHORD = 24                       # the input guard (kos/guard.py) drops a longer name, or four held keys
PURPOSE = "shortcuts-own"
_FORMAT = 1
_APP = re.compile(r"^[a-z][a-z0-9-]{0,31}\Z")
# the names of the character keys (as devices._CHORD_NAME); every other long name is a key such as Tab or F5
_PUNCTUATION = {"space": " ", "period": ".", "comma": ",", "slash": "/", "minus": "-", "equal": "=", "semicolon": ";",
                "quote": "'", "grave": "`", "lbracket": "[", "rbracket": "]", "backslash": "\\"}
_ALONE = re.compile(r"^(?:f(?:[1-9]|1[0-2])|print)\Z")


def own_file(paths: Paths):
    return paths.state.joinpath("shortcuts-own.bin")


def own_chord(text: str) -> str:
    """The chord the owner means, written ("Win + B") or as the keyboard sends it ("super-b"), if it may be
    theirs: held with Ctrl, Alt or Win (or an F key), so that a shortcut can never swallow ordinary typing."""
    text = str(text).strip()
    c = chord(text if "+" in text else re.sub(r"(?<=[A-Za-z])-(?=.)", "+", text))
    if c == "super":
        raise ShortcutError("the Windows/Command/Search key alone always opens search")
    *mods, key = c.split("-")
    if c in _MODS.values():
        raise ShortcutError("a shortcut needs a key as well as Ctrl, Alt, Shift or Win")
    if key == "c" and "ctrl" in mods:
        raise ShortcutError("Ctrl+C is the OS's: it copies")
    if c in RESERVED:
        raise ShortcutError("Ctrl+Q is the OS's: it always leaves the app" if key == "q" else "Ctrl+V is the OS's: it pastes")
    if not set(mods) - {"shift"} and (mods or not _ALONE.match(key)):       # Shift + F1 is sent as F1
        raise ShortcutError("a shortcut needs Ctrl, Alt or Win held (or an F key), so that typing still works")
    if mods == ["ctrl"] and len(key) > 1 and key not in _PUNCTUATION:
        raise ShortcutError("the keyboard does not tell Ctrl with that key from the key alone: hold Alt, Shift or Win too")
    if len(c) > MAX_CHORD or len(mods) > 3:
        raise ShortcutError("too many keys at once")
    return c


def check_does(does: str) -> str:
    """What a key of the owner's may do: "off", an action KOS has, "open:APP" or "script:NAME"."""
    if isinstance(does, str):
        if does == OFF or (does in ACTIONS and ACTIONS[does].move):
            return does
        if does in ACTIONS:
            raise ShortcutError(f"not in KOS yet: {ACTIONS[does].missing}")
        if does.startswith(OPEN) and _APP.match(does[len(OPEN):]):
            return does
        if does.startswith(SCRIPT):
            from .routine import RoutineError, check_name
            name = does[len(SCRIPT):]
            try:
                if check_name(name) == name:
                    return does
            except RoutineError as e:
                raise ShortcutError(str(e)) from None
    raise ShortcutError("a shortcut can only make one of the desktop's moves, open an app, start a script, or be off")


def _move(does: str) -> tuple:
    if does.startswith(SCRIPT):
        return ("script", does[len(SCRIPT):])
    return ("open", does[len(OPEN):]) if does.startswith(OPEN) else ACTIONS[does].move


def title_of(does: str) -> str:
    if does == OFF:
        return "Off: the key goes to the app"
    if does.startswith(SCRIPT):
        return f"Run the script '{does[len(SCRIPT):]}'"
    return f"Open the app '{does[len(OPEN):]}'" if does.startswith(OPEN) else ACTIONS[does].title


def load_own(paths: Paths, grant) -> dict:
    """The owner's keys, inside a password-granted block. No file: none. Anything wrong with it: one error."""
    try:
        blob = own_file(paths).read_bytes()
    except FileNotFoundError:
        return {}
    except OSError:
        raise crypto.CryptoError() from None
    dek = crypto.dek_for(paths, grant)
    try:
        doc = json.loads(crypto.open_(dek, PURPOSE, blob))
        if not isinstance(doc, dict) or doc.get("format") != _FORMAT or len(doc["keys"]) > MAX_OWN:
            raise ValueError
        # a key chosen before the OS took it (Ctrl+Q, Ctrl+V) is the OS's now; the others still count
        keys = {c: does for c, does in doc["keys"].items() if c not in ("ctrl-q", "ctrl-v", "ctrl-shift-v")}
        for c, does in keys.items():
            if own_chord(c) != c or check_does(does) != does:
                raise ValueError
        return keys
    except (ValueError, KeyError, TypeError, AttributeError, ShortcutError):
        raise crypto.CryptoError() from None
    finally:
        crypto.wipe(dek)


def _save_own(paths: Paths, grant, own: dict) -> None:
    dek = crypto.dek_for(paths, grant, create=True)
    try:
        paths.state.mkdir(parents=True, exist_ok=True)
        atomic_write(own_file(paths), crypto.seal(dek, PURPOSE, json.dumps(
            {"format": _FORMAT, "keys": own}, sort_keys=True).encode()))
    finally:
        crypto.wipe(dek)


_desktop = None            # set by the desktop running in this process: called with the new moves on a change


def on_change(fn) -> None:
    global _desktop
    _desktop = fn


def desktop_running() -> bool:
    return _desktop is not None


def _changed(p: Profile, own: dict) -> None:
    if _desktop is not None:
        _desktop(desktop_moves(p, own))


def boot_moves(paths: Paths, grant) -> tuple:
    """(moves, warning) when the desktop starts. A broken choice never stops the desktop: it costs the keys."""
    from .autonomy import AutonomyError
    try:
        p = current(paths)
    except ShortcutError as e:
        return {}, f"{e}; using none"
    try:
        return desktop_moves(p, load_own(paths, grant)), ""
    except (crypto.CryptoError, AuthError, AutonomyError) as e:   # damaged, or opened with a token, which has no keys
        return desktop_moves(p), f"your own keys were not loaded ({e}); using the {p.title} keys"


def set_own(paths: Paths, authority: Authority, key: str, does: str, installed=None) -> tuple:
    """``shortcuts.change``: give a key something to do. A key or a job that is not allowed is refused before
    the password; the prompt names the key and what it will do. ``installed()`` gives the installed app names
    and is only asked after the password (an app must not learn them from a refusal). Returns (chord, own keys now)."""
    c, does = own_chord(key), check_does(does)
    p = current(paths)
    with authority.authorize("shortcuts.change", f"{pretty(c, p)}: {title_of(does)}") as grant:
        if installed is not None and does.startswith(OPEN) and does[len(OPEN):] not in installed():
            raise ShortcutError(f"no app called '{does[len(OPEN):]}' is installed")
        if does.startswith(SCRIPT):
            from .routine import catalog
            if does[len(SCRIPT):] not in {r.name for r in catalog(paths, grant)}:
                raise ShortcutError(f"there is no script called '{does[len(SCRIPT):]}'")
        own = load_own(paths, grant)
        if c not in own and len(own) >= MAX_OWN:
            raise ShortcutError(f"at most {MAX_OWN} keys of your own")
        own[c] = does
        _save_own(paths, grant, own)
    _changed(p, own)
    return c, own


def clear_own(paths: Paths, authority: Authority, key: str = "") -> dict:
    """``shortcuts.change``: put one key (or, with no key, every key) back to what the profile says. Putting
    every key back does not read the file, so it also gets rid of a damaged one."""
    c = own_chord(key) if key else ""
    p = current(paths)
    with authority.authorize("shortcuts.change", f"{pretty(c, p)}: as the profile has it" if c
                             else "all keys as the profile has them") as grant:
        own = load_own(paths, grant) if c else {}
        if c and own.pop(c, None) is None:
            raise ShortcutError(f"{pretty(c, p)} is not one of your own keys")
        if own:
            _save_own(paths, grant, own)
        else:
            own_file(paths).unlink(missing_ok=True)
    _changed(p, own)
    return own


_SUPER = {"macos": "Cmd", "chromeos": "Search", "debian": "Super"}
_SHOW = {"escape": "Esc", "slash": "/", "period": ".", "comma": ",", "minus": "-", "equal": "=", "semicolon": ";",
         "quote": "'", "grave": "`", "lbracket": "[", "rbracket": "]", "backslash": "\\"}


def pretty(c: str, p: Profile) -> str:
    """``"shift-super-s"`` -> ``"Shift + Win + S"``, with the name the super key has in this profile."""
    names = {**_SHOW, "super": _SUPER.get(p.name, "Win")}
    return " + ".join(names.get(k, k.upper() if len(k) == 1 else k.capitalize()) for k in c.split("-"))


def rows(p: Profile, own: dict) -> list:
    """Every shortcut of a profile with the owner's keys on top, one dict each: what the app and the command
    line show. ``state``: profile | own | off | missing (KOS cannot do it yet) | fixed (nobody can change it)."""
    out, seen = [], set()
    for written, act in p.keys:
        c, a = chord(written), ACTIONS[act]
        if c in seen:
            continue
        seen.add(c)
        row = {"key": c, "written": written, "does": act, "title": a.title,
               "state": "fixed" if c == "super" else ("profile" if a.move else "missing"), "why": a.missing}
        if c in own:
            row.update(does=own[c], title=title_of(own[c]), state="off" if own[c] == OFF else "own", why="")
        out.append(row)
    for c in sorted(set(own) - seen):
        out.append({"key": c, "written": pretty(c, p), "does": own[c], "title": title_of(own[c]),
                    "state": "off" if own[c] == OFF else "own", "why": ""})
    return out


def load_or_say(paths: Paths, grant) -> tuple:
    """(own keys, problem): damaged own keys are reported, not hidden, and never stop the rest."""
    try:
        return load_own(paths, grant), ""
    except crypto.CryptoError as e:
        return {}, f"your own keys can not be read ({e}); putting every key back starts them again"


def view(paths: Paths, own: dict, problem: str = "") -> dict:
    """Everything the Shortcuts app shows."""
    try:
        name = current(paths).name
    except ShortcutError as e:
        name, problem = "kos", f"{e}: choose a profile again"
    return {"profile": name, "problem": problem,
            "profiles": [{"name": p.name, "title": p.title, "rows": rows(p, own), "notes": list(p.notes),
                          "gestures": [[g, ACTIONS[a].title if ACTIONS[a].move else f"not in KOS yet: {ACTIONS[a].missing}"]
                                       for g, a in p.gestures]} for p in PROFILES.values()],
            "actions": [{"id": a.id, "title": a.title} for a in ACTIONS.values() if a.move]}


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
    lines += ["", "  Always: Ctrl-C copies, Ctrl-V pastes, Ctrl-Q leaves the app;",
              "  the right mouse button opens the App Library;",
              "  the Windows/Command/Search key alone opens search."]
    lines += [f"  {n}" for n in p.notes]
    return lines


def add_parser(sub) -> None:
    s = sub.add_parser("shortcuts", help="keyboard shortcuts from the system you came from: "
                                         "list | show [OS] | use OS | mine | set KEY DOES | clear [KEY]")
    s.add_argument("shortcuts_cmd", nargs="?", choices=["list", "show", "use", "mine", "set", "clear"], default="show")
    s.add_argument("os", nargs="?", default="", metavar="OS|KEY",
                   help="windows, debian, macos, chromeos, android, ios or kos; for set and clear, a key: Win+B")
    s.add_argument("does", nargs="?", default="", metavar="DOES",
                   help="for set: files, settings, home ... (one of the desktop's moves), open:APP, "
                        "'script:NAME' (a kos routine), or off")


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
    if action == "mine":
        with authority_factory().authorize("shortcuts.read") as grant:
            own = load_own(paths, grant)
        p = current(paths)
        for c in sorted(own):
            print(f"  {pretty(c, p):<24}{title_of(own[c])}")
        print("" if own else "No keys of your own: every key is as the profile has it. kos shortcuts set KEY DOES")
        return 0
    if action == "set":
        if not args.os or not args.does:
            raise ShortcutError("usage: kos shortcuts set KEY DOES   (DOES: "
                                + ", ".join(a.id for a in ACTIONS.values() if a.move) + ", open:APP, 'script:NAME' or off)")
        from .store import AppStore
        c, _ = set_own(paths, authority_factory(), args.os, args.does,
                       lambda: {a.name for a in AppStore(paths).installed()})
        print(f"{pretty(c, current(paths))}: {title_of(args.does)}. From the next 'kos boot desktop'.")
        return 0
    if action == "clear":
        clear_own(paths, authority_factory(), args.os)
        print("Back to what the profile says, from the next 'kos boot desktop'.")
        return 0
    p = profile(args.os) if args.os else current(paths)
    print("\n".join(describe(p)))
    return 0
