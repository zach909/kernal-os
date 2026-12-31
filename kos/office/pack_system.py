"""pack_system: the OS's own commands, as apps.

``kos audit``, ``kos security``, ``kos ls``, ``kos scan``, ``kos cell``, ``kos optimize`` ... used to be
built into the OS. Each is an app now: a sandboxed program that can read nothing and change nothing by
itself, and *asks* the OS for what it needs with ``host.call("audit.tail", ...)`` (kos/servicespec.py is the
list of what it may ask; kos/services.py answers). The password for each ask is typed in the OS's own
prompt, which the app cannot see or draw over. An app here holds no OS logic: it formats what it is told.

Five of these answer titles in docs/REQUESTED2.txt (Firewall Management, System Information and
Diagnostics, Storage and Disk Management, Process and Resource Monitor, Software Updates); pack_os.py
declares those and borrows the screens from here. The rest are in ENTRIES below.

Nothing here opens a socket, runs a program or touches a file: tests/test_system_apps.py holds this module
to the same syntax guard as every pack."""

from __future__ import annotations

import json
import re

from ..launchmap import STILL_THE_OS, app_for
from .packkit import app
from .ui import Confirm, Editor, ListNav, Message, Prompt, Screen, TextInput, TextView, wrap


class Refused(Exception):
    """The OS said no (wrong password, no such file, not allowed): the reason is the message."""


def ask(_host, _service, /, **args) -> dict:
    """Call a service. The parameters are positional-only because services have arguments of their own
    called 'host' and 'name'."""
    r = _host.call(_service, **args)
    if not r.get("ok"):
        raise Refused(r.get("detail") or "the OS did not say why")
    return r.get("data") or {}


def _s(v, n=200) -> str:
    return str(v)[:n]


def message(title, lines):
    return ("push", Message(title, [str(l) for l in lines]))


def ask_chain(title, questions, done, values=()):
    """Prompts one after another; ``done(values)`` runs after the last answer and returns an Action."""
    label, initial = questions[0]

    def got(text):
        vals = (*values, text.strip())
        return done(vals) if len(questions) == 1 else ask_chain(title, questions[1:], done, vals)
    return ("push", Prompt(title, label, initial, got))


def run_service(host, title, name, args, show):
    """Call a service now (the OS asks for the password first); show the outcome in a Message."""
    try:
        data = ask(host, name, **args)
    except Refused as e:
        return message(title, [f"Refused: {e}", "", "Nothing was changed."])
    return message(title, show(data))


# ---------------------------------------------------------------------------------------------------------
# Screens
# ---------------------------------------------------------------------------------------------------------
class Report(Screen):
    """A read-only report the OS fills in when you press r (and asks your password for, each time)."""

    def __init__(self, host, title, intro, fetch, keys=None, hint="", root=True):
        self.host, self.title, self.fetch, self.intro, self.root = host, title, fetch, list(intro), root
        self.lines, self.top, self.msg, self.extra = list(intro), 0, "", dict(keys or {})
        self.help = hint or "r read (asks your password)   up/down scroll   Esc back"

    def load(self):
        try:
            self.lines, self.msg = [str(l) for l in self.fetch(self.host)], ""
        except Refused as e:
            self.msg = "refused: " + _s(e, 160)
        self.top = 0

    def render(self, w, h):
        self.top = max(0, min(self.top, max(0, len(self.lines) - h)))
        return [("  " + l)[:w] for l in self.lines[self.top:self.top + h]]

    def status(self): return self.msg or self.help

    def key(self, k):
        if k == "r": self.load()
        elif k == "up": self.top -= 1
        elif k == "down": self.top += 1
        elif k == "pageup": self.top -= 15
        elif k == "pagedown": self.top += 15
        elif k == "home": self.top = 0
        elif k == "end": self.top = 10 ** 6
        elif k == "escape": return None if self.root else ("pop", None)
        elif k in self.extra: return self.extra[k](self)


class Manager(Screen):
    """A cursor list of things the OS holds (rules, apps, cells ...), with one-key actions on the selected one."""

    def __init__(self, host, title, intro, fetch, keys, hint, empty="(nothing - press r to read)"):
        self.host, self.title, self.intro, self.fetch, self.extra = host, title, list(intro), fetch, dict(keys)
        self.rows, self.items, self.nav, self.msg, self.empty = [], [], ListNav(0), "", empty
        self.help = hint

    def load(self):
        try:
            self.rows, self.items = self.fetch(self.host)
            self.msg = ""
        except Refused as e:
            self.msg = "refused: " + _s(e, 160)
        self.nav.resize(len(self.rows))

    def current(self):
        return self.items[self.nav.sel] if self.items and 0 <= self.nav.sel < len(self.items) else None

    def render(self, w, h):
        out = [("  " + l)[:w] for l in self.intro] + ([""] if self.intro else [])
        top, end = self.nav.window(max(1, h - len(out)))
        if not self.rows:
            return out + ["  " + self.empty]
        return out + [(("> " if i == self.nav.sel else "  ") + self.rows[i])[:w - 2] for i in range(top, end)]

    def status(self): return self.msg or self.help

    def key(self, k):
        if self.nav.key(k): return None
        if k == "r": self.load()
        elif k == "escape": return None
        elif k in self.extra: return self.extra[k](self)


# ---------------------------------------------------------------------------------------------------------
# The apps
# ---------------------------------------------------------------------------------------------------------
def make_audit(host, entry=None):
    def fetch(h):
        d = ask(h, "audit.tail", n=200)
        return ([f"{e['t']}  {e['outcome']:13} {e['action']:15} {e['target']}" for e in d["entries"]]
                or ["(the log is empty)"])

    def verify(screen):
        try:
            d = ask(screen.host, "audit.verify")
        except Refused as e:
            return message("Verify", [f"Refused: {e}"])
        lines = [f"{d['entries']} line(s): {d['chained']} chained, {d['anchored']} anchored to your password, "
                 f"{d['legacy']} older unprotected"]
        if d["trimmed"]:
            lines.append("note: older lines were trimmed by disk care; the chain is checked from the first one left")
        lines += ([f"TAMPERED at line {d['bad_line']}: {d['problem']}"] if not d["ok"] else
                  ["intact: no line was edited, deleted or reordered, and every anchor matches your password",
                   "(a log cut short at the very end cannot be detected - nothing else remembers its length)"])
        return message("Verify the log", lines)
    return Report(host, "Audit Log", ["", "Every password decision KOS has made, newest last.", "",
                                      "r  read the log   v  check it for tampering"],
                  fetch, {"v": verify}, "r read   v verify   up/down scroll   Esc quit")


def make_ai_audit(host, entry=None):
    """Everything the local assistant did (kos/aijournal.py): Enter shows why and what allowed it; u undoes one action,
    U its whole run. Each is an aiaudit.* service, so each asks the password in the OS's own prompt."""
    def row(e):
        head = {"run": "TASK", "end": "END", "undo": "UNDO"}.get(e.get("kind"), _s(e.get("tool"), 14))
        mark = "  [undone]" if e.get("undone") else ("  [can undo]" if e.get("reversible") else "")
        out = "" if e.get("outcome") in ("done", "started") or e.get("kind") == "end" else f" ({_s(e.get('outcome'), 10)})"
        return f"#{e.get('id', 0):<5} {head:<14} {_s(e.get('what'), 70)}{out}{mark}"

    def fetch(h):
        d = ask(h, "aiaudit.list", n=200)
        rows = [e for e in d.get("entries", []) if isinstance(e, dict)]
        return [row(e) for e in rows], rows

    def why(screen):
        e = screen.current()
        if not e:
            return None
        try:
            d = ask(screen.host, "aiaudit.show", id=e["id"])
        except Refused as err:
            return message("Why", [f"Refused: {err}"])
        perm = d.get("permission") or {}
        lines = [*map(str, d.get("explain") or []), ""]
        if perm:
            lines.append(f"Permission: {_s(perm.get('action'), 40)}, rule: {_s(perm.get('rule'), 10)}")
        lines += ["", "Back in the list: u undoes this action, U its whole run (each asks your password)."]
        return ("push", Message(f"Why: #{d.get('id', 0)}", lines))

    def undo(whole):
        def go(screen):
            e = screen.current()
            if not e:
                return None
            try:
                d = ask(screen.host, "aiaudit.undo", id=e["id"], run=whole)
            except Refused as err:
                return message("Undo", [f"Not undone: {err}", "", "Nothing was changed."])
            screen.load()
            return message("Undo", ["Put back: " + ", ".join(f"#{i}" for i in d.get("undone", [])),
                                    "", "The undo is in the journal too."])
        return go

    return Manager(host, "AI Audit", ["What the assistant did, newest first. Enter shows why and what allowed it.",
                                      "r read   Enter why   u undo   U undo the whole run"],
                   fetch, {"enter": why, "u": undo(False), "U": undo(True)},
                   "r read   Enter why   u undo   U undo run   Esc quit",
                   empty="(press r to read; nothing yet if the assistant has not run)")


def make_search_folders(host, entry=None):
    """Which folders the system search reads (kos/recall.py). Nothing is searched until a folder is added here."""
    def fetch(h):
        d = ask(h, "search.status")
        roots = [str(r) for r in d.get("roots", [])]
        return roots + [f"({d.get('files', 0)} files, {d.get('words', 0)} different words indexed)"], roots + [None]

    def counts(d):
        return [f"{d.get('added', 0)} new, {d.get('changed', 0)} changed, {d.get('removed', 0)} gone, "
                f"{d.get('skipped', 0)} skipped (over the limit)", f"{d.get('files', 0)} files indexed"]

    def add(screen):
        def done(vals):
            out = run_service(screen.host, "Add a folder", "search.add", {"path": vals[0]}, counts)
            screen.load()
            return out
        return ask_chain("Add a folder", [("full path of the folder: ", "")], done)

    def forget(screen):
        r = screen.current()
        if not r:
            return None
        out = run_service(screen.host, "Forget", "search.forget", {"path": r},
                          lambda d: [f"{d.get('removed', 0)} files left the index"])
        screen.load()
        return out

    def refresh(screen):
        out = run_service(screen.host, "Update the index", "search.refresh", {}, counts)
        screen.load()
        return out

    return Manager(host, "Search Folders", ["The folders the Search popup and the assistant may search, on this computer.",
                                            "Hidden folders, symlinks, secret-looking files and binary content are never read.",
                                            "r read   a add a folder   f forget it   i update the index"],
                   fetch, {"a": add, "f": forget, "i": refresh}, "r read   a add   f forget   i update   Esc quit",
                   empty="(press r to read; nothing is searched until you add a folder)")


FILL_KINDS = ("name", "given-name", "family-name", "nickname", "email", "phone", "address", "street", "city",
              "region", "postal-code", "country", "birthday", "date", "time", "organization", "job-title", "url",
              "username")


def make_autofill(host, entry=None):
    """Your autofill card (kos/autofill.py): what the OS may suggest when any app asks for a name, email, phone,
    address or date. Also shows what was found in apps, and lets you try a field the way an app would."""
    def fetch(h):
        rows = ask(h, "fillcard.list").get("entries", [])
        lines = []
        for r in rows:
            src = f"found in {_s(r.get('app'), 32)}" if r.get("source") == "found" else _s(r.get("who") or "me", 40)
            lines.append(f"{_s(r.get('kind'), 14):<14} {_s(r.get('value'), 60)}   ({src})")
        return lines, rows

    def shown(d):
        return [f"{len(d.get('entries', []))} entries on the card now"]

    def add(screen):
        def done(vals):
            kind, value, who = vals
            if kind not in FILL_KINDS:
                return message("Add", [f"Unknown kind {kind!r}.", "", "Kinds: " + ", ".join(FILL_KINDS)])
            out = run_service(screen.host, "Add", "fillcard.add", {"kind": kind, "value": value, "who": who or "me"},
                              shown)
            screen.load()
            return out
        return ask_chain("Add to your card", [("kind (email, phone, address, name ...): ", ""), ("value: ", ""),
                                              ("whose (Enter for you, or a person's name): ", "")], done)

    def forget(screen):
        r = screen.current()
        if not r:
            return None
        args = {"kind": "found", "value": r.get("value", "")} if r.get("source") == "found" else \
            {"kind": r.get("kind"), "value": r.get("value", ""), "who": r.get("who", "")}
        out = run_service(screen.host, "Forget", "fillcard.forget", args,
                          lambda d: [f"{d.get('forgotten', 0)} forgotten"])
        screen.load()
        return out

    def forget_found(screen):
        out = run_service(screen.host, "Forget found", "fillcard.forget", {"kind": "found"},
                          lambda d: [f"{d.get('forgotten', 0)} things found in apps forgotten"])
        screen.load()
        return out

    def try_field(screen):
        def done(vals):
            label, typed = vals
            def show(d):
                rows = d.get("suggestions", [])
                head = [f"An app asking for {label!r} (a {d.get('kind')} field) would be offered:", ""]
                return head + ([f"  {_s(r.get('value'), 80)}   ({_s(r.get('from'), 40)})" for r in rows]
                               or ["  nothing yet: add it with a"])
            return run_service(screen.host, "Try a field", "autofill.suggest",
                               {"field": label, "typed": typed, "kind": None, "n": 10}, show)
        return ask_chain("Try a field", [("the field's label, as an app shows it: ", "Email"),
                                         ("what was typed so far (may be empty): ", "")], done)

    return Manager(host, "Autofill", ["What any app may be offered when you fill in a field: your name, email, phone,",
                                      "address, dates, people you add, and what apps showed you. On this computer, sealed.",
                                      "Never passwords, PINs or card numbers. Every fill asks your password.",
                                      "r read   a add   f forget it   F forget all found   t try a field"],
                   fetch, {"a": add, "f": forget, "F": forget_found, "t": try_field},
                   "r read   a add   f forget   F forget found   t try   Esc quit",
                   empty="(press r to read; add your email, phone and address with a)")


PORT_NAMES = {22: "remote terminal (SSH)", 53: "name lookup (DNS)", 80: "web, not encrypted", 443: "web", 465: "mail", 587: "mail",
              631: "printing", 853: "name lookup (DNS)", 993: "mail", 995: "mail"}
RADIO_NAMES = {"wifi": "Wi-Fi", "bluetooth": "Bluetooth"}
NET_NAMES = {"wired": "Cable", "wifi": "Wi-Fi", "usb": "USB network", "virtual": "Made by software"}


def _port(n) -> str:
    return f"port {n}" + (f", {PORT_NAMES[n]}" if n in PORT_NAMES else "")


def connection_rows(d) -> tuple[list, list]:
    """The OS's answer as (lines, items), one item per line: None for a line that is only text."""
    rows, items = [], []

    def put(line, item=None):
        rows.append(line)
        items.append(item)

    def head(text):
        if rows:
            put("")
        put(text)
    for p in d.get("problems", []):
        put("PROBLEM: " + _s(p, 160))
    nets = d.get("networks", [])
    head("NETWORKS")
    for n in nets:
        more = [f"{n['mbit']} Mbit/s"] if n.get("mbit") else []
        more += [f"signal {n['dbm']} dBm"] if n.get("dbm") else []
        more += ["way to other networks"] if n.get("way_out") else []
        put(f"  {NET_NAMES.get(n.get('kind'), '?'):<17} {_s(n.get('name') or '-', 15):<15} "
            f"{'connected' if n.get('connected') else 'not connected':<14}{', '.join(more)}", ("network", n))
    if not nets:
        put("  No network card that KOS has a driver for.")
    elif not any(n.get("way_out") for n in nets):
        put("  No way out to other networks: this computer is not online.")
    head("RADIOS")
    radios = d.get("radios", [])
    for r in radios:
        state = "locked off by a switch on the computer" if r.get("locked") else "on" if r.get("on") else "off"
        put(f"  {RADIO_NAMES.get(r.get('kind'), '?'):<17} {state}", ("radio", r))
    if not radios:
        put("  No Wi-Fi or Bluetooth radio that KOS can switch.")
    blue = d.get("bluetooth") or {}
    if blue.get("adapters"):
        put(f"  Bluetooth devices connected: {blue.get('connected', 0)}")
    head("LINKED DEVICES")
    for p in d.get("peers", []):
        put(f"  {_s(p.get('name'), 40)}  ({_s(p.get('platform'), 10)})  "
            f"{'paused' if p.get('scope') == 'paused' else 'may ask'}  since {_s(p.get('since'), 10)}", ("peer", p))
    if not d.get("peers"):
        put("  None. Link one with the devices.pair app.")
    folders = d.get("folders", [])
    put("  Folders they can reach: " + (", ".join(_s(f, 40) for f in folders) if folders else "none"))
    head("PLUGGED IN BY USB")
    for u in d.get("usb", []):
        put(f"  {_s(u.get('name') or 'no name given', 60)}" + (f"  ({_s(u['use'], 60)})" if u.get("use") else ""))
    if not d.get("usb"):
        put("  Nothing.")
    head("OPEN RIGHT NOW")
    t = d.get("traffic") or {}
    for c in t.get("out", []):
        put(f"  {c['count']} to other computers  ({_port(c['port'])})")
    for c in t.get("in", []):
        put(f"  {c['count']} from other computers  ({_port(c['port'])})")
    if not t.get("out") and not t.get("in"):
        put("  No connection with another computer.")
    if t.get("waiting"):
        put("  Waiting for others to connect: port " + ", ".join(str(p) for p in t["waiting"]))
    if t.get("cut"):
        put("  The list was too long to read whole: there are more than shown.")
    return rows, items


def make_connections(host, entry=None):
    """What this computer is connected to (kos/connections.py), on one screen. w and b switch the radios; z pauses
    or resumes the linked device under the cursor, k unlinks it. The OS asks the password for each."""
    seen: dict = {}                                   # the OS's last answer; a change is put into it and drawn again

    def fetch(h):
        seen.clear()
        seen.update(ask(h, "connections.list"))
        return connection_rows(seen)

    def redraw(screen, said):
        screen.rows, screen.items = connection_rows(seen)
        screen.msg = said + " Press r to read everything again."

    def radio(kind):
        def go(screen):
            label = RADIO_NAMES[kind]
            row = next((r for r in seen.get("radios", []) if r.get("kind") == kind), None)
            if row is None:
                return message(label, [f"No {label} radio to switch." if seen else "Press r first."])
            try:
                row.update(ask(screen.host, "connections.radio", kind=kind, on=not row.get("on")))
            except Refused as e:
                return message(label, [f"Refused: {e}"])
            redraw(screen, f"{label} is {'on' if row.get('on') else 'off'}.")
            return None
        return go

    def peer(screen):
        item = screen.current()
        return item[1] if item and item[0] == "peer" else None

    def pause(screen):
        p = peer(screen)
        if p is None:
            return message("Pause", ["Move to a linked device first."])
        scope = "all" if p.get("scope") == "paused" else "paused"
        try:
            ask(screen.host, "link.scope", device=p["id"], scope=scope)
        except Refused as e:
            return message("Pause", [f"Refused: {e}", "", "Nothing was changed."])
        p["scope"] = scope
        redraw(screen, f"{_s(p.get('name'), 40)} {'is paused' if scope == 'paused' else 'may ask again'}.")
        return None

    def unlink(screen):
        p = peer(screen)
        if p is None:
            return message("Unlink", ["Move to a linked device first."])

        def yes():
            return run_service(screen.host, "Unlink", "link.unlink", {"device": p["id"]},
                               lambda d: [f"{_s(d.get('unlinked'), 40)} is unlinked.", "", "Press r to read the list again."])
        return ("push", Confirm(f"Unlink {_s(p.get('name'), 40)}? Linking it again needs both devices.", yes, "Unlink"))

    return Manager(host, "Connections", ["What this computer is connected to. KOS cannot join a Wi-Fi network or pair a Bluetooth",
                                         "device yet; it can switch those radios on and off.",
                                         "r read   w Wi-Fi   b Bluetooth   z pause a linked device   k unlink it"],
                   fetch, {"w": radio("wifi"), "b": radio("bluetooth"), "z": pause, "k": unlink},
                   "r read   w Wi-Fi on/off   b Bluetooth on/off   z pause device   k unlink   Esc quit",
                   empty="(press r to read; it asks your password once)")
class Pick(Screen):
    """Choose one of many: type to narrow the list, Enter takes the selected one. ``choices`` is [(text, value)]."""

    def __init__(self, title, choices, done):
        self.title, self.choices, self.done = title, list(choices), done
        self.inp, self.nav = TextInput(""), ListNav(len(self.choices))
        self.help = "type to find   up/down   Enter choose   Esc cancel"

    def shown(self):
        words = self.inp.value.lower().split()
        return [c for c in self.choices if all(w in c[0].lower() for w in words)]

    def render(self, w, h):
        rows = self.shown()
        self.nav.resize(len(rows))
        top, end = self.nav.window(max(1, h - 3))
        return ["", "  Find: " + self.inp.render(), ""] + ([
            (("> " if i == self.nav.sel else "  ") + rows[i][0])[:w - 2] for i in range(top, end)] or ["  (nothing like that)"])

    def key(self, k):
        if k == "escape":
            return ("pop", None)
        if k == "enter":
            rows = self.shown()
            self.nav.resize(len(rows))
            if not rows:
                return None
            value = rows[self.nav.sel][1]
            return ("pop", lambda: self.done(value))
        if k not in ("left", "right", "home", "end") and self.nav.key(k):
            return None
        if self.inp.key(k):
            self.nav.sel = 0
        return None


class PressKey(Screen):
    """Which key? Hold the keys, or type their names (a key the desktop already takes never gets here, and a
    terminal cannot send Win or Alt, so typing always works)."""
    title = "Which key"
    help = "Enter accept   Backspace erase   Esc cancel"

    def __init__(self, done):
        self.inp, self.done = TextInput(""), done

    def render(self, w, h):
        return ["", "  Hold the keys together, or type them:  Win + B   Ctrl + Alt + N   F5", "",
                "  > " + self.inp.render(), "",
                "  It needs Ctrl, Alt or Win (or an F key), and may already do something.",
                "  Never Ctrl+C (copy), Ctrl+V (paste) or Ctrl+Q (leave): those are the OS's."]

    def key(self, k):
        if k == "escape":
            return ("pop", None)
        if k == "enter":
            v = self.inp.value.strip()
            return ("pop", lambda: self.done(v)) if v else None
        if re.match(r"(ctrl|alt|shift|super)-.|f[0-9]|print", k):
            self.inp = TextInput(re.sub(r"(?<=[a-z])-(?=.)", " + ", k.replace("- ", "-space").replace("super", "win")))
        else:
            self.inp.key(k)
        return None


class ScriptEdit(Editor):
    """The steps of a script, one KOS command on each line. ``save(text)`` returns an Action, or None to go back."""

    def __init__(self, name, text, save):
        super().__init__(f"Script: {name}", text, hint="one command on each line, as after 'kos'")
        self.keep = save

    def key(self, k):
        if k == "ctrl-s":
            refused = self.keep(self.area.text)
            return refused or ("pop", None)              # refused: the text is still here to put right
        return super().key(k)


def make_scripts(host, state, change, give_key):
    """The scripts part of the Shortcuts app: saved lists of commands (kos/routine.py) you start with one key press."""
    def scripts():
        return state["data"].get("scripts", [])

    def fetch(h):
        rows = scripts()
        return [f"{_s(s['name'], 30):<32}{len(s['steps'])} step(s): {_s(' | '.join(s['steps']), 200)}" for s in rows], rows

    def save(name, replace):
        def go(text):
            refused = change("shortcuts.save-script", "Not saved", name=name, steps=text, replace=replace)
            screen.load()
            return refused
        return go

    def new(s):
        def named(text):
            name = text.strip()
            return ("push", ScriptEdit(name, "", save(name, False))) if name else None
        return ("push", Prompt("New script", "A name for it, for example: start my day", "", named))

    def on_script(fn):
        def go(s):
            r = s.current()
            return fn(r) if r else None
        return go

    def edit(r):
        return ("push", ScriptEdit(r["name"], "\n".join(r["steps"]), save(r["name"], True)))

    def delete(r):
        def yes():
            refused = change("shortcuts.remove-script", "Not deleted", name=r["name"])
            screen.load()
            return refused
        return ("push", Confirm(f"Delete the script '{r['name']}'?", yes))

    def start(r):
        # the OS answers and then takes you out of this app: the desktop asks the password and starts it
        return change("shortcuts.run-script", "Not started", name=r["name"])

    screen = Manager(host, "Scripts", ["A script is a list of KOS commands that run one after another, each on its own line:",
                                       "  open calculator", "  backup list",
                                       "Starting one asks your password, and so does every step that needs it."],
                     fetch, {"enter": on_script(start), "n": new, "e": on_script(edit), "x": on_script(delete),
                             "k": on_script(lambda r: give_key("script:" + r["name"], r["name"]))},
                     "Enter run   n new   e edit   k give it a key   x delete   Esc back",
                     empty="(no scripts yet: press n to write one)")
    back = screen.key
    screen.key = lambda k: ("pop", None) if k == "escape" else (None if k == "r" else back(k))
    screen.load()
    return screen


def make_shortcuts(host, entry=None):
    """Keyboard shortcuts (kos/shortcuts.py): see them, choose the system whose keys you know, and give any key
    something else to do. The OS keeps the list and takes the keys; this app only asks it to."""
    state = {"data": {}, "find": ""}
    mark = {"own": "yours", "off": "off", "missing": "not in KOS yet", "fixed": "always"}

    def profile_now():
        d = state["data"]
        return next((p for p in d.get("profiles", []) if p.get("name") == d.get("profile")), {})

    def fetch(h):
        if not state["fresh"]:
            state["data"] = ask(h, "shortcuts.view")
        state["fresh"] = False
        return table_rows()

    def table_rows():
        d, p = state["data"], profile_now()
        rows = [r for r in p.get("rows", []) if state["find"].lower() in f"{r['written']} {r['title']}".lower()]
        screen.intro = [f"Keys from: {p.get('title', '?')}" + (f"      showing only: {state['find']}" if state["find"] else ""),
                        *([f"PROBLEM: {_s(d['problem'])}"] if d.get("problem") else [])]
        return [f"{_s(r['written'], 22):<23}{mark.get(r['state'], ''):<16}{_s(r['title'], 80)}" for r in rows], rows

    def change(_service, _title="Not changed", /, **args):
        """One change: the OS asks for the password and answers with the whole list again."""
        try:
            state["data"].update(changed="")
            state["data"].update(ask(host, _service, **args))
        except Refused as e:
            return message(_title, [f"Refused: {e}", "", "Nothing was changed."])
        state["fresh"] = True
        screen.load()
        for i, r in enumerate(screen.items):
            if r["key"] == state["data"].get("changed"):
                screen.nav.sel = i
        return None

    def loaded(fn):
        def go(s):
            if not state["data"]:
                return message("Shortcuts", ["Press r first: the OS has to show this app your shortcuts."])
            return fn(s)
        return go

    def on_row(fn):
        def go(s):
            r = s.current()
            if not r:
                return None
            if r["state"] == "fixed":
                return message(r["written"], ["This key on its own always opens search. It can not be changed."])
            return fn(r)
        return loaded(go)

    def pick_job(key, shown):
        d = state["data"]
        jobs = [(a["title"], a["id"]) for a in d.get("actions", [])] + \
               [(f"Run the script '{s['name']}'", "script:" + s["name"]) for s in d.get("scripts", [])] + \
               [(f"Open the app {a}", "open:" + a) for a in d.get("apps", [])] + [("Nothing: leave the key to the app", "off")]
        return ("push", Pick(f"{shown} does", jobs, lambda job: change("shortcuts.set", key=key, does=job)))

    def give_key(job, name):
        return ("push", PressKey(lambda key: change("shortcuts.set", key=key, does=job) or message(
            name, ["It has a key now. The key works as soon as you leave this app, and starting the script asks your password."])))

    def off(r):
        if r["state"] in ("off", "missing"):
            return message(r["written"], ["This key already does nothing in KOS: the app you are in gets it."])
        return change("shortcuts.set", key=r["key"], does="off")

    def back(r):
        if r["state"] not in ("own", "off"):
            return message(r["written"], ["This key is already as the profile has it."])
        return change("shortcuts.clear", key=r["key"])

    def profiles(s):
        ps = state["data"].get("profiles", [])
        return ("push", Pick("Keys from which system", [(p["title"], p["name"]) for p in ps],
                             lambda n: change("shortcuts.use", profile=n)))

    def find(s):
        def got(text):
            state["find"], state["fresh"] = text.strip(), True
            screen.load()
        return ("push", Prompt("Find", "Show only keys or actions with (empty shows all):", state["find"], got))

    def notes(s):
        p = profile_now()
        lines = [*map(str, p.get("notes", []))]
        if p.get("gestures"):
            lines += ["", "Touch gestures there, and what does the same here:", *(f"{g}: {t}" for g, t in p["gestures"])]
        return message(f"About {p.get('title', '')}", lines or ["Nothing special about these keys."])

    def reset(s):
        return ("push", Confirm("Put every key back to what the profile says?", lambda: change("shortcuts.clear", key="")))

    state["fresh"] = False
    screen = Manager(host, "Shortcuts", ["The keys that work everywhere in the KOS desktop. A key listed here goes",
                                         "to the desktop, never to the app you are in. Every change asks for your",
                                         "password and works as soon as you leave this app. i: about these keys."],
                     fetch, {"enter": on_row(lambda r: pick_job(r["key"], r["written"])), "x": on_row(off), "u": on_row(back),
                             "n": loaded(lambda s: ("push", PressKey(lambda key: pick_job(key, key)))),
                             "p": loaded(profiles), "s": loaded(lambda s: ("push", make_scripts(host, state, change, give_key))), "/": loaded(find), "i": loaded(notes), "z": loaded(reset)},
                     "r read  Enter change  n new  x off  u undo  z all  p system  s scripts  / find",
                     empty="(press r to read; nothing is changed until you choose)")
    return screen


def make_activity(host, entry=None):
    def fetch(h):
        d = ask(h, "activity.feed", n=60)
        return [f"{('now' if i['live'] else i['t']):>10}  {i['text']}" for i in d["items"]] or ["nothing has happened yet"]
    return Report(host, "Activity", ["", "Open apps and recent password decisions, newest first.", "", "r  read"], fetch)


def make_security(host, entry=None):
    def fetch(h):
        d = ask(h, "security.check")
        tag = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}
        return [f"{tag.get(c['level'], '????')}  {c['name']:12} {c['detail']}" for c in d["checks"]] + [
            "", f"Result: {len(d['checks']) - d['failed'] - d['warned']} passed, {d['warned']} warning(s), "
                f"{d['failed']} failed"]
    return Report(host, "Security Check", ["", "Everything KOS can verify about itself. Read-only: nothing is changed.",
                                           "", "r  run the check"], fetch)


def make_system(host, entry=None):
    def report(h):
        d = ask(h, "system.report")
        k = d["kos_kernel"]
        yn = lambda b: "yes" if b else "NO"
        lines = [f"Landlock ABI          : {d['landlock_abi'] or 'NOT AVAILABLE (apps will refuse to run)'}",
                 f"seccomp filter (apps) : {yn(d['seccomp_filter'])}",
                 f"user namespaces       : {yn(d['user_namespaces'])}",
                 f"KVM (kernel cells)    : {yn(d['kvm'])}",
                 f"vhost-vsock (cells)   : {yn(d['vhost_vsock'])}",
                 f"framebuffer /dev/fb0  : {yn(d['framebuffer'])}",
                 f"evdev /dev/input      : {yn(d['evdev'])}",
                 f"firmware control      : " + ("yes" if d["firmware"]["ok"] and not d["firmware"]["blocking"] else
                                                "NO - " + ", ".join(d["firmware"]["blocking"] or [d["firmware"]["reason"]])),
                 f"password configured   : {yn(d['password_configured'])}", ""]
        if not k["present"]:
            lines += ["KOS kernel           : NOT PRESENT - this is a stock kernel.",
                      "                       Apps run in the sandbox only: no firewall, no device gate."]
        else:
            lines += ["KOS kernel           : present",
                      f"  this process       : {k['role']}",
                      f"  core               : {k.get('core', '?')}",
                      f"  firewall rules     : {k.get('rules', '?')} live",
                      f"  connections logged : {k.get('logged', '?')} (lost before read: {k.get('dropped', '?')})"]
        lines.append(f"  this boot requires it: {yn(k['required'])}")
        return lines

    def firmware(plan):
        def go(screen):
            def fetch(h):
                d = ask(h, "system.firmware", plan=plan)
                lines = [f"policy: kos.firmware={d['policy']}", *d["lines"],
                         "boot: " + ("allowed" if d["ok"] else "REFUSED - " + d["reason"]), ""]
                if plan:
                    lines += [d.get("platform", ""), ""]
                    for i in d.get("plan", []):
                        lines += [f"- {i['name']} [{i['state']}] open replacement: {i['open']}", f"    {i['advice']}"]
                    lines += ["", d.get("summary", ""), "", "This plan is read-only. KOS never writes to a chip."]
                else:
                    lines += ["what the chips we cannot remove can still see:"]
                    for p in d["protections"]:
                        lines += [f"  {p['name']:24} {p['status']}", f"      {p['note']}"]
                return lines
            rep = Report(screen.host, "Firmware", ["", "r  read"], fetch, root=False)
            rep.load()                                  # you asked for it by pressing the key: ask now
            return ("push", rep)
        return go
    return Report(host, "System Information and Diagnostics",
                  ["", "What this machine and this kernel can enforce.", "", "r  read   f  firmware   p  firmware plan"],
                  report, {"f": firmware(False), "p": firmware(True)}, "r read   f firmware   p plan   Esc quit")


def _facts(h, topic):
    return ask(h, "system.facts", topic=topic)["facts"]


def make_battery(host, entry=None):
    def report(h):
        f = _facts(h, "battery")
        rows = f.get("supplies") or []
        if not rows:
            return ["No battery or power supply is reported by the kernel.", "",
                    "(On a desktop or a virtual machine that is normal.)"]
        out = []
        for r in rows:
            line = f"{r.get('type', '?'):9}"
            if "percent" in r:
                line += f" {r['percent']:3}%"
            if "status" in r:
                line += f"  {r['status']}"
            if "online" in r:
                line += "  plugged in" if r["online"] else "  not plugged in"
            out.append(line)
        m = _facts(h, "load")
        if "uptime_s" in m:
            out += ["", f"Up for {m['uptime_s'] // 3600} h {m['uptime_s'] % 3600 // 60} min"]
        return out
    return Report(host, "Battery and Power",
                  ["", "Charge, charging state and power supplies, read by the OS.", "", "r  read"], report,
                  hint="r read (asks your password)   Esc quit")


def make_network(host, entry=None):
    def report(h):
        f = _facts(h, "network")
        apps = f.get("apps_with_network") or []
        state = {"ok": "", "empty": "", "tampered": " (THE RULE FILE FAILED ITS SEAL: its rules are ignored)"}.get(
            f.get("firewall_state"), "")
        return ["Apps run with no network unless their manifest asks for it AND a firewall rule lets one",
                "connection through. Everything else is blocked.", "",
                f"Apps that ask for the network : {', '.join(apps) if apps else '(none)'}",
                f"Firewall rules you typed      : {f.get('firewall_rules', 0)}{state}",
                f"Kernel enforcing them         : {'yes' if f.get('kernel_enforcing') else 'NO (stock kernel)'}",
                f"AI endpoint                   : {f.get('ai_endpoint') or '(none set up)'}", "",
                "Rules are changed in Firewall Management. Wi-Fi and network setup are not managed by KOS."]
    return Report(host, "Network and Wireless",
                  ["", "Who may connect, and through which rules.", "", "r  read"], report,
                  hint="r read (asks your password)   Esc quit")


def make_device_settings(host, entry=None):
    def report(h):
        f = _facts(h, "settings")
        yn = lambda b: "yes" if b else "no"
        out = [f"Apps permitted to run   : {f.get('permitted_apps', 0)}",
               f"Security chip (TPM)     : {'enrolled' if f.get('chip_enrolled') else 'not used'}",
               f"Administrator password  : {yn(f.get('admin_slot'))}",
               f"Credentials stored      : {yn(f.get('credentials_stored'))}", "", "Extensions and mods switched on:"]
        out += [f"  {e['name']} ({e['kind']} of {e['host_app']})" for e in f.get("extensions_on") or []] or ["  (none)"]
        out += ["", "Shared folders opened to other apps:"]
        out += [f"  {g['app']} -> {g['space']} ({g['level']})" for g in f.get("shared_folder_grants") or []] or ["  (none)"]
        m = _facts(h, "memory")
        if "total_mib" in m:
            out += ["", f"Memory: {m.get('available_mib', '?')} of {m['total_mib']} MiB free"]
        return out
    return Report(host, "Device Settings",
                  ["", "What is switched on, in one place. Changing it is done where it lives", "(kos passwd, kos chip, "
                   "kos grant, kos extend, the Firewall Management app).", "", "r  read"], report,
                  hint="r read (asks your password)   Esc quit")


def make_disk(host, entry=None):
    def fetch(h):
        owed = ask(h, "maintenance.owed")["owed"]
        return (["nothing is owed"] if not owed else
                [f"{e['target']}  ({e['trigger']}) still owes: {', '.join(e['pending'])}" for e in owed])

    def act(name, what):
        def go(screen):
            return ("push", Confirm(f"{what}? The OS asks for your password.",
                                    lambda: run_service(screen.host, what.capitalize(), name, {},
                                                        lambda d: d.get("lines") or [d.get("summary", "done")]),
                                    title=what.capitalize()))
        return go
    return Report(host, "Storage and Disk Management",
                  ["", "What earlier writes still owe (a security scan, a disk optimize).", "",
                   "r  see what is owed   s  settle it   o  optimize: recompress apps, prune dead state, trim the log"],
                  fetch, {"s": act("maintenance.settle", "settle what is owed"),
                          "o": act("maintenance.optimize", "optimize the disk")},
                  "r owed   s settle   o optimize   Esc quit")


def make_files(host, entry=None):
    state = {"path": "/"}

    def fetch(h):
        d = ask(h, "files.list", path=state["path"])
        state["path"] = d["path"]
        rows = [".." + "/"] + [e["name"] + ("/" if e["dir"] else (" (zip)" if e["zip"] else "")) for e in d["entries"]]
        return rows, [{"up": True}] + d["entries"]

    def title(): return f"Files  {state['path']}"

    def open_it(screen):
        it = screen.current()
        if it is None:
            return None
        if it.get("up"):
            state["path"] = state["path"].rsplit("/", 1)[0] or "/"
            screen.load(); screen.title = title()
            return None
        target = state["path"].rstrip("/") + "/" + it["name"]
        if it["dir"] or it["zip"]:
            state["path"] = target
            screen.load(); screen.title = title()
            return None
        try:
            d = ask(screen.host, "files.read", path=target)
        except Refused as e:
            return message("Open", [f"Refused: {e}"])
        head = [f"{it['name']}  ({d['size']} bytes" + (", binary" if d["binary"] else "") + (f", first {d['shown']} shown" if d["shown"] < d["size"] else "") + ")", ""]
        body = ["(binary data: not shown)"] if d["binary"] else d["lines"]
        return ("push", TextView(it["name"], head + body))

    def go_to(screen):
        def got(vals):
            state["path"] = vals[0] or "/"
            screen.load(); screen.title = title()
        return ask_chain("Go to", [("Directory, file or zip to list:", state["path"])], lambda v: (got(v), None)[1])

    def scan_it(screen):
        it = screen.current()
        if it is None or it.get("up"):
            return None
        target = state["path"].rstrip("/") + "/" + it["name"]
        return run_service(screen.host, "Scan", "scan.file", {"path": target}, _scan_lines)

    m = Manager(host, title(), ["Browse folders and zip files as one tree. A zip is never extracted."], fetch,
                {"enter": open_it, "g": go_to, "s": scan_it},
                "r list   Enter open   g go to a path   s scan this   Esc quit", "(press r to list; the OS asks your password)")
    return m


# ---- the Text Opener ----
_NAMES = {"fstab": "disks to mount at start", "passwd": "user accounts", "group": "user groups", "shadow": "password hashes",
          "hosts": "names of computers", "hostname": "this computer's name", "resolv.conf": "name servers",
          "sudoers": "who may be administrator", "crontab": "timed jobs", "makefile": "build steps (make)",
          "dockerfile": "container build steps", "readme": "read me first", "license": "licence", "copying": "licence",
          "motd": "message at login", "syslog": "system log", "os-release": "which system this is",
          "authorized_keys": "SSH keys that may log in", "known_hosts": "SSH computers seen before",
          ".bashrc": "Bash settings", ".profile": "login settings", ".zshrc": "Zsh settings", ".vimrc": "Vim settings",
          ".gitconfig": "Git settings", ".gitignore": "files Git leaves out"}
_ENDINGS = {"sh": "shell script", "bash": "Bash script", "py": "Python program", "pl": "Perl program", "rb": "Ruby program",
            "c": "C program", "h": "C header", "log": "log", "conf": "settings", "cfg": "settings", "ini": "settings",
            "cnf": "settings", "rc": "settings", "service": "systemd service", "timer": "systemd timer", "socket": "systemd socket",
            "md": "Markdown", "txt": "text", "csv": "table (CSV)", "tsv": "table (TSV)", "json": "JSON", "yaml": "YAML",
            "yml": "YAML", "toml": "TOML", "xml": "XML", "html": "web page", "patch": "patch", "diff": "patch", "sql": "SQL",
            "tex": "LaTeX", "desktop": "desktop launcher", "rules": "rules", "list": "list", "mk": "build steps (make)",
            "pem": "key or certificate", "pub": "public key", "s": "assembly"}
_PROGRAMS = {"sh": "shell script", "dash": "shell script", "bash": "Bash script", "zsh": "Zsh script", "ksh": "Korn shell script",
             "fish": "Fish script", "python": "Python program", "perl": "Perl program", "ruby": "Ruby program",
             "awk": "awk program", "gawk": "awk program", "sed": "sed script", "node": "JavaScript program", "lua": "Lua program",
             "make": "build steps (make)", "tclsh": "Tcl program", "php": "PHP program"}


def text_kind(path, first=""):
    """What a Unix text file is. The name often does not say, so the first line (#!/bin/sh) is asked first."""
    if first.startswith("#!"):
        words = [w for w in first[2:].split() if not w.startswith("-") and "=" not in w]
        program = words[0].rsplit("/", 1)[-1] if words else ""
        if program == "env" and len(words) > 1:
            program = words[1].rsplit("/", 1)[-1]
        return _PROGRAMS.get(program.rstrip("0123456789."), f"script for {program[:20]}" if program else "script")
    name = path.rsplit("/", 1)[-1].lower()
    if name in _NAMES:
        return _NAMES[name]
    parts = name.split(".")
    while len(parts) > 1 and (parts[-1].isdigit() or parts[-1] in ("old", "bak", "orig", "dist")):
        parts.pop()                                     # syslog.1, fstab.bak
    if parts[0] in _NAMES:
        return _NAMES[parts[0]]
    return _ENDINGS.get(parts[-1], "text") if len(parts) > 1 else "text"


class TextReader(Screen):
    """One text file, a part at a time. The keys are the ones ``less`` has."""

    KEYS = ["up, down               one line            Space, b, PgUp, PgDn    one page",
            "g, Home                start of the file   G                       end of the file",
            "] [                    next, last part (a big file comes in parts)",
            "/                      find                n N                     next, last match",
            ":                      go to a line        w                       wrap long lines",
            "left, right            move sideways when long lines are not wrapped",
            "#                      line numbers        i                       about this file",
            "c                      show or hide colour codes                   r read it again",
            "q, Esc                 back"]

    def __init__(self, host, path, data):
        self.host, self.path, self.codes = host, path, False
        self.wrap, self.numbers, self.left, self.find, self.msg = True, True, 0, "", ""
        self.page, self.cache, self.hit = 20, None, -1
        self.take(data, 1 if data["start"] == 0 else None)

    # -- parts ---------------------------------------------------------------------------------------------
    def take(self, data, first, bottom=False):
        """Show a part. ``first`` is the number of its first line in the whole file, None when nobody counted."""
        self.data, self.lines, self.first = data, data["lines"], first
        self.top, self.cache, self.hit = 0, None, -1
        self.bottom = bottom                                # start at the last page, once the height is known
        self.title = _s(data["path"].rsplit("/", 1)[-1], 40)

    def fetch(self, **where):
        try:
            d = ask(self.host, "files.text", path=self.path, codes=self.codes, **where)
        except Refused as e:
            self.msg = "refused: " + _s(e, 160)
            return None
        if d["binary"]:
            self.msg = "that part is not text"
            return None
        self.msg = ""
        return d

    def next_part(self):
        old = self.data
        if old["end"] >= old["size"]:
            self.msg = "this is the end of the file (r reads it again, to see what was added)"
            return
        d = self.fetch(at=old["end"])
        if d:
            known = self.first is not None
            self.take(d, self.first + len(self.lines) - (0 if old["ends_line"] else 1) if known else None)

    def last_part(self):
        old = self.data
        if not old["start"]:
            self.msg = "this is the start of the file"
            return
        d = self.fetch(at=old["start"], back=True)
        if d:
            known = self.first is not None
            first = self.first - len(d["lines"]) + (0 if d["ends_line"] else 1) if known else None
            self.take(d, 1 if not d["start"] else first, bottom=True)

    def go_start(self):
        if self.data["start"]:
            d = self.fetch(at=0)
            if d:
                self.take(d, 1)
        self.top, self.bottom = 0, False

    def go_end(self):
        if self.data["end"] < self.data["size"]:
            d = self.fetch(at=-1, back=True)
            if d:
                self.take(d, 1 if not d["start"] else None)
        self.bottom = True

    def again(self):
        """Read the same part again: a file being written to may have grown."""
        old, line = self.data, self.at_line()
        d = self.fetch(at=old["start"])
        if d:
            self.take(d, self.first)
            self.show_line(line)

    # -- rows ----------------------------------------------------------------------------------------------
    def margin(self):
        return len(str(self.first + len(self.lines))) + 2 if self.numbers and self.first is not None else 0

    def rows(self, w):
        """[(line, column where the row starts)]: one row a line, or several when long lines are wrapped."""
        room = max(8, w - self.margin())
        if self.cache is None or self.cache[0] != (room, self.wrap):
            rows = ([(i, c) for i, l in enumerate(self.lines) for c in range(0, max(1, len(l)), room)] if self.wrap
                    else [(i, 0) for i in range(len(self.lines))])
            line = self.at_line() if self.cache else None
            self.cache = ((room, self.wrap), rows)
            if line is not None:
                self.show_line(line)
        return self.cache[1], room

    def at_line(self):
        rows = self.cache[1] if self.cache else []
        return rows[min(self.top, len(rows) - 1)][0] if rows else 0

    def show_line(self, line, column=0):
        """Put a line at the top, by the row it (or the wrapped piece of it with ``column``) is on."""
        if self.cache is None:
            self.rows(self.host.width)
        rows = self.cache[1]
        self.top = max((r for r, (i, c) in enumerate(rows) if i < line or (i == line and c <= column)), default=0)
        self.bottom = False

    def render(self, w, h):
        d = self.data
        kind = text_kind(d["path"], self.lines[0] if self.lines and not d["start"] else "")
        head = f"  {d['path']}   {kind}, {d['size']:,} bytes"
        if d["hidden"]:
            head += "   (colour codes hidden: c shows them)"
        self.page = max(1, h - 2)
        rows, room = self.rows(w)
        last = max(0, len(rows) - self.page)
        self.top = last if self.bottom else max(0, min(self.top, last))
        self.bottom = False
        out, m = [head[:w], ""], self.margin()
        for i, c in rows[self.top:self.top + self.page]:
            number = str(self.first + i).rjust(m - 2) if m and not c else ""
            at = c if self.wrap else self.left
            row = number.ljust(m) + self.lines[i][at:at + room]
            out.append(row.rstrip() if i != self.hit or c else (">" + row[1:] if m and row[0] == " " else row))
        return out if self.lines else out + ["  (this file is empty)"]

    def status(self):
        if self.msg:
            return self.msg
        d = self.data
        done = 100 * d["end"] // d["size"] if d["size"] else 100
        part = "" if not d["start"] and d["end"] >= d["size"] else f"({done}% in)  ] [ parts   "
        i = self.at_line()
        where = f"line {self.first + i:,}" if self.first is not None else f"line {i + 1:,} of this part"
        return f"{where}  {part} / find  : line  G end  i about  h keys  q back"

    # -- finding -------------------------------------------------------------------------------------------
    def search(self, step, start=None):
        want = self.find
        if not want:
            self.msg = "nothing to find yet: press /"
            return
        exact = want != want.lower()                        # a capital letter means exactly that, as in less -i
        i = start if start is not None else (self.hit if self.hit >= 0 else self.at_line()) + step
        while 0 <= i < len(self.lines):
            c = (self.lines[i] if exact else self.lines[i].lower()).find(want)
            if c >= 0:
                self.hit, self.msg = i, ""
                self.show_line(i, c)
                if not self.wrap:
                    self.left = 0 if c < 60 else c - 20
                return
            i += step
        more = self.data["end"] < self.data["size"] if step > 0 else self.data["start"] > 0
        self.msg = f"no {'more ' if self.hit >= 0 else ''}'{_s(want, 40)}' " + (
            f"in this part: {']' if step > 0 else '['} reads the {'next' if step > 0 else 'last'} one" if more else
            "after this" if step > 0 else "before this")

    def ask_find(self):
        def got(text):
            if text:
                self.find, self.hit = text, -1
                self.search(1, self.at_line())
        return ("push", Prompt("Find", "Find (a capital letter makes capitals count):", self.find, got))

    def ask_line(self):
        def got(text):
            if not text.strip().isdigit():
                self.msg = "a line number is a whole number"
                return
            i = int(text) - (self.first or 1)
            if 0 <= i < len(self.lines):
                self.show_line(i)
            else:
                f = self.first or 1
                self.msg = f"this part has lines {f:,} to {f + max(0, len(self.lines) - 1):,}"
        return ("push", Prompt("Go to a line", "Line number:", "", got))

    def about(self):
        d = self.data
        lines = [d["path"], "", f"What it is      {text_kind(d['path'], self.lines[0] if self.lines and not d['start'] else '')}",
                 f"Size            {d['size']:,} bytes", f"Characters      {d['encoding']}", f"Line endings    {d['endings']}",
                 f"Permissions     {d['mode']}   owner {d['owner']}, group {d['group']}", f"Changed         {d['changed']}"]
        if d["hidden"]:
            lines.append(f"Left out        {d['hidden']:,} colour codes and typed-over letters (c shows them)")
        if d["path"] != self.path:
            lines.append(f"Opened as       {self.path}")
        return message("About this file", lines)

    def show_codes(self):
        self.codes = not self.codes
        old = self.data
        d = self.fetch(at=old["start"])
        if d:
            line, first = self.at_line(), self.first
            self.take(d, first)
            self.show_line(line)
        else:
            self.codes = not self.codes

    def key(self, k):
        self.msg = ""
        moves = {"up": -1, "down": 1, "enter": 1, "pageup": -self.page, "b": -self.page, "pagedown": self.page, " ": self.page}
        if k in moves:
            rows = len(self.cache[1]) if self.cache else 0
            if moves[k] > 0 and self.top >= rows - self.page and self.data["end"] < self.data["size"]:
                self.msg = "the end of this part: ] reads the next one"
            self.top += moves[k]
        elif k in ("q", "escape"): return ("pop", None)
        elif k in ("g", "home"): self.go_start()
        elif k in ("G", "end"): self.go_end()
        elif k == "]": self.next_part()
        elif k == "[": self.last_part()
        elif k == "left": self.left = max(0, self.left - 20)
        elif k == "right": self.left = 0 if self.wrap else self.left + 20
        elif k == "w": self.wrap, self.left = not self.wrap, 0
        elif k == "#": self.numbers = not self.numbers
        elif k == "/": return self.ask_find()
        elif k == ":": return self.ask_line()
        elif k == "n": self.search(1)
        elif k == "N": self.search(-1)
        elif k == "c": self.show_codes()
        elif k == "r": self.again()
        elif k == "i": return self.about()
        elif k in ("h", "?"): return message("Keys", self.KEYS)


RECENT_MAX = 20


def make_text_opener(host, entry=None):
    """Open any Unix text file: scripts, logs, settings, files with no ending. Reads only; the OS does the reading
    (kos/textfile.py) and asks for the password. The app keeps the paths of the last files, never what is in them."""
    def recent():
        try:
            kept = json.loads(host.get("recent") or "[]")
        except ValueError:
            kept = []
        return [p for p in kept if isinstance(p, str)][:RECENT_MAX] if isinstance(kept, list) else []

    def keep(paths):
        host.put("recent", json.dumps(paths[:RECENT_MAX]))
        home.items = home.rows = paths[:RECENT_MAX]
        home.nav.resize(len(home.items))

    def open_path(path):
        path = path.strip()
        if not path:
            return None
        try:
            d = ask(host, "files.text", path=path)
        except Refused as e:
            return message("Not opened", [path, "", f"Refused: {e}"])
        if d["binary"]:
            return message("Not a text file", [d["path"], "", f"This is {d['looks']}, {d['size']:,} bytes.",
                                               "There is no text to show, so nothing in it was sent to this app."])
        keep([path] + [p for p in recent() if p != path])
        home.nav.sel = 0
        return ("push", TextReader(host, path, d))

    def ask_path(screen):
        return ("push", Prompt("Open", "File to open (the whole path, or ~/ for your home folder):", "", open_path))

    def forget(screen):
        gone = screen.current()
        if gone is not None:
            keep([p for p in recent() if p != gone])

    def browse(screen):
        state = {"path": "/"}

        def fetch(h):
            d = ask(h, "files.list", path=state["path"])
            state["path"] = "/" + d["path"].strip("/")
            folder.title = _s(state["path"], 60)
            folder.nav.sel = 0
            return (["../"] + [e["name"] + ("/" if e["dir"] else "") for e in d["entries"]], [None] + d["entries"])

        def into(s):
            if not s.items:
                return None
            it, was = s.current(), state["path"]
            if it is not None and not it["dir"]:
                return open_path(was.rstrip("/") + "/" + it["name"])
            state["path"] = was.rstrip("/") + "/" + it["name"] if it else was.rstrip("/").rsplit("/", 1)[0] or "/"
            s.load()
            if s.msg:
                state["path"] = was                 # refused: still in the folder that is on the screen
            return None
        folder = Manager(host, "/", [], fetch, {"enter": into}, "Enter open   r list again   Esc back", "(press r to list)")
        folder.key = lambda k: ("pop", None) if k == "escape" else Manager.key(folder, k)
        folder.load()
        return ("push", folder)

    home = Manager(host, "Text Opener", ["Opens any Unix text file: scripts, logs, settings, files with no ending.",
                                         "It only reads. The OS asks for your password for each file."], None,
                   {"o": ask_path, "f": browse, "x": forget, "enter": lambda s: open_path(s.current() or "") if s.items else ask_path(s)},
                   "o open a path  f look in folders  Enter open again  x take off list  Esc quit",
                   "(no files opened yet: press o and type a path, such as /etc/fstab)")
    home.load = lambda: None                        # the list is this app's own: there is nothing to ask the OS
    home.items = home.rows = recent()
    home.nav.resize(len(home.items))
    return home


# ---- utilities: running programs, disk usage, checksums, raw bytes, duplicates ----
def size_text(n) -> str:
    """Bytes for a person to read, cut and never rounded up: 1,536 is '1.5 KB'."""
    for unit, name in ((1 << 40, "TB"), (1 << 30, "GB"), (1 << 20, "MB"), (1 << 10, "KB")):
        if n >= unit:
            return f"{n // unit}.{n % unit * 10 // unit} {name}"
    return f"{n} bytes"


def share_bar(part, whole, width=20) -> str:
    n = min(width, part * width // whole) if whole > 0 else 0
    return "#" * n + "." * (width - n)


def make_programs(host, entry=None):
    """The programs running now (kos/programs.py). The list is asked for once; sorting and finding need no password."""
    orders = {"m": ("memory", lambda p: (-p["memory"], p["pid"])), "c": ("processor", lambda p: (-p["cpu"], -p["memory"], p["pid"])),
              "n": ("name", lambda p: (p["name"].lower(), p["pid"]))}
    state = {"all": [], "by": "m", "find": "", "count": 0, "kernel": 0, "processors": 1}

    def show(screen):
        want = state["find"].lower()
        items = sorted((p for p in state["all"] if want in p["name"].lower() or want == p["user"].lower()), key=orders[state["by"]][1])
        screen.items = items
        screen.rows = [f"{_s(p['name'], 20):20} {_s(p['user'], 12):12} {size_text(p['memory']):>10} {p['cpu'] // 10:>6}.{p['cpu'] % 10}%"
                       for p in items]
        screen.nav.resize(len(items))
        screen.intro = [f"{state['count']} programs, by {orders[state['by']][0]}" + (f", only '{_s(state['find'], 30)}'" if want else ""),
                        "  " + f"{'NAME':20} {'USER':12} {'MEMORY':>10} {'PROCESSOR':>9}"]

    def load():
        try:
            d = ask(host, "programs.list")
        except Refused as e:
            home.msg = "refused: " + _s(e, 160)
            return
        state.update(all=d["programs"], count=d["count"], kernel=d["kernel"], processors=d["processors"])
        home.msg = ""
        show(home)

    def sort(by):
        def go(screen):
            if state["all"]:
                state["by"], screen.nav.sel = by, 0
                show(screen)
        return go

    def find(screen):
        def got(text):
            state["find"], screen.nav.sel = text.strip(), 0
            show(screen)
        return ("push", Prompt("Find", "Part of a program's name, or a user (empty: all):", state["find"], got))

    def about(screen):
        p = screen.current()
        if p is None:
            return None
        states = {"R": "running", "S": "waiting for something to do", "D": "waiting for a disk", "I": "idle", "T": "paused",
                  "t": "paused by a debugger", "Z": "ended, not cleared away yet"}
        return message(p["name"], [f"Number      {p['pid']}", f"User        {p['user']}", f"Doing       {states.get(p['state'], p['state'])}",
                                   f"Memory      {p['memory']:,} bytes", f"Processor   {p['cpu'] // 10}.{p['cpu'] % 10}% of one "
                                   f"processor in the second before the list (this computer has {state['processors']})", "",
                                   "Memory that programs share is counted in each of them.",
                                   "What a program was started with is never shown: passwords end up there."])

    def stop(force):
        def go(screen):
            p = screen.current()
            if p is None:
                return None

            def yes():
                try:
                    d = ask(screen.host, "programs.stop", pid=p["pid"], started=p["started"], force=force)
                except Refused as e:
                    return message("Stop", [f"Refused: {e}", "", "Nothing was stopped."])
                if not d["ended"]:
                    return message("Stop", [f"{p['name']} was asked to stop and is still running.",
                                            "It may be saving its work. K ends it without letting it save."])
                state["all"] = [q for q in state["all"] if q is not p]
                state["count"] -= 1
                show(screen)
                return message("Stop", [f"{p['name']} has stopped."])
            how = "End it now? What it has not saved is lost" if force else "Ask it to stop"
            return ("push", Confirm(f"{how}: {p['name']} ({p['pid']})?", yes, "Stop"))
        return go

    home = Manager(host, "Running Programs", ["Every program that is running, whoever started it."], None,
                   {"enter": about, "/": find, "s": stop(False), "K": stop(True), **{k: sort(k) for k in orders}},
                   "r read  m memory  c processor  n name  / find  Enter about  s stop  K end now",
                   "(press r to look: it takes a second, to see who is busy)")
    home.load = load
    return home


class FolderSizes(Screen):
    """What is in one folder, the largest first. Going into a folder needs no new password: the whole tree was counted."""

    def __init__(self, host, data):
        self.host, self.nav, self.msg = host, ListNav(0), ""
        self.take(data)

    def take(self, data):
        self.data, self.title = data, "Disk Usage"
        self.nav.sel = self.nav.top = 0
        self.nav.resize(len(data["rows"]))

    def go(self, path, again=False, back_to=""):
        try:
            self.take(ask(self.host, "disks.usage", path=path, again=again))
            self.msg = ""
        except Refused as e:
            self.msg = "refused: " + _s(e, 160)
        for i, r in enumerate(self.data["rows"]):
            if back_to and r["folder"] and r["name"] == back_to:
                self.nav.sel = i

    def render(self, w, h):
        d = self.data
        head = [f"  {d['path']}", f"  {size_text(d['size'])} in {d['count']:,} things"]
        if d["cut"]:
            head.append("  NOT ALL COUNTED: this folder is too large to count in one go. Look at a folder inside it.")
        if d["closed"]:
            head.append(f"  {d['closed']:,} folders could not be opened, so the sizes may be too small.")
        head.append("")
        if not d["rows"]:
            return head + ["  (nothing in here)"]
        top, end = self.nav.window(max(1, h - len(head)))
        return [l[:w] for l in head] + [
            ((">" if i == self.nav.sel else " ") + f" {size_text(r['size']) if r['counted'] else 'not counted':>11}  "
             f"{share_bar(r['size'], d['size'])}  {r['name']}" + ("/" if r["folder"] else ""))[:w]
            for i, r in ((i, d["rows"][i]) for i in range(top, end))]

    def status(self):
        left = self.data["count"] - len(self.data["rows"])
        return self.msg or (f"({left:,} smaller ones not shown)  " if left else "") + "Enter open  left go up  r count again  Esc back"

    def key(self, k):
        if self.nav.key(k):
            return None
        d = self.data
        if k == "escape": return ("pop", None)
        if k == "r": self.go(d["path"], again=True)
        elif k in ("left", "backspace"):
            if d["path"] == d["top"]:
                return ("pop", None)
            up, _, name = d["path"].rpartition("/")
            self.go(up or "/", back_to=name)
        elif k in ("enter", "right") and d["rows"]:
            r = d["rows"][self.nav.sel]
            if not r["folder"]: self.msg = f"{_s(r['name'], 60)} is a file: {r['size']:,} bytes on the disk"
            elif not r["counted"]: self.msg = "that folder was not counted: g on the first screen counts it alone"
            else: self.go(d["path"].rstrip("/") + "/" + r["name"])


def make_disk_usage(host, entry=None):
    """How full the disks are, and what fills them (kos/diskuse.py). Looks only: it deletes nothing."""
    def fetch(h):
        disks = ask(h, "disks.list")["disks"]
        return [f"{_s(d['at'], 24):24} {share_bar(d['used'], d['size'])} "
                + (f"read only, {size_text(d['size'])}" if d["read_only"] else f"{size_text(d['free'])} free of {size_text(d['size'])}")
                for d in disks], disks

    def count(path):
        path = path.strip()
        if not path:
            return None
        try:
            return ("push", FolderSizes(host, ask(host, "disks.usage", path=path, again=True)))
        except Refused as e:
            return message("Not counted", [path, "", f"Refused: {e}"])

    def ask_folder(screen):
        return ("push", Prompt("Count a folder", "Folder (the whole path, or ~/ for your home folder):", "~/", count))
    return Manager(host, "Disk Usage", ["How full each disk is, and which folders fill it. Deletes nothing."], fetch,
                   {"enter": lambda s: count(s.current()["at"]) if s.current() else None, "g": ask_folder},
                   "r read the disks   Enter count this disk   g count a folder   Esc quit",
                   "(press r to see the disks, or g to count one folder)")


SUM_NAMES = (("sha256", "SHA-256"), ("sha512", "SHA-512"), ("sha1", "SHA-1"), ("md5", "MD5"))


def compare_sum(sums, given) -> list:
    """Is the checksum someone gave you the one of this file? ``given`` may be the whole line of a checksum file."""
    words = [w.strip("*:=()").lower() for w in given.split()]
    found = [w for w in words if len(w) in (32, 40, 64, 128) and all(c in "0123456789abcdef" for c in w)]
    if len(found) != 1:
        return ["That is not one whole checksum." if not found else "That is more than one checksum: paste only the one of this file.",
                "", "A checksum is 32, 40, 64 or 128 of the characters 0 to 9 and a to f."]
    kind, name = next((k, n) for k, n in SUM_NAMES if len(sums[k]) == len(found[0]))
    if sums[kind] != found[0]:
        return [f"NOT THE SAME ({name})", "", f"You were given   {found[0]}", f"This file has    {sums[kind]}", "",
                "The file is damaged, or it is another file. Do not use it."]
    return [f"THE SAME ({name})", "", "This is exactly the file that checksum was made from."] + ([
        "", f"But {name} is old: someone who wants to can make a different file with the same one.",
        "It shows a download is not damaged. Ask for a SHA-256 to know it is the right file."] if kind in ("md5", "sha1") else [])


def make_checksum(host, entry=None):
    """The checksum of a file, and whether it is the one you were given (kos/filebytes.py)."""
    state = {"file": None}

    def got(path):
        path = path.strip()
        if not path:
            return None
        try:
            d = state["file"] = ask(host, "files.hash", path=path)
        except Refused as e:
            return message("No checksum", [path, "", f"Refused: {e}"])
        home.lines, home.top, home.msg = [d["path"], f"{d['size']:,} bytes", ""], 0, "c compare with the checksum you were given   o another file   Esc quit"
        for kind, name in SUM_NAMES:
            s = d["sums"][kind]
            home.lines += [name + ("  (old: shows damage, not who made it)" if kind in ("md5", "sha1") else "")]
            home.lines += ["  " + s[i:i + 64] for i in range(0, len(s), 64)]

    def ask_path(screen):
        return ("push", Prompt("Checksum", "File (the whole path, or ~/ for your home folder):", "", got))

    def compare(screen):
        if state["file"] is None:
            return ask_path(screen)
        return ("push", Prompt("Compare", "Paste the checksum you were given:", "",
                               lambda t: message("Compare", compare_sum(state["file"]["sums"], t)) if t.strip() else None))
    home = Report(host, "Checksum", ["A checksum is a short number made from every byte of a file. If yours is the one on the",
                                     "download page, the file arrived whole.", "", "Press o and type the path of a file."],
                  None, {"o": ask_path, "c": compare, "enter": ask_path}, "o choose a file   c compare   Esc quit")
    home.load = lambda: None                        # every reading is of a file you name: r alone reads nothing
    return home


class HexView(Screen):
    """One file as bytes, 16 to a row, a part at a time."""

    PART = 65_536

    def __init__(self, host, path, data):
        self.host, self.path, self.find, self.page, self.msg = host, path, b"", 20, ""
        self.take(data, data["at"])

    def take(self, d, at):
        self.data, self.bytes = d, bytes.fromhex(d["hex"])
        self.title = _s(d["path"].rsplit("/", 1)[-1], 40)
        self.show(at)

    def show(self, at):
        self.at = at
        self.top = (at - self.data["at"]) // 16

    def fetch(self, start, at=None):
        start = max(0, start - start % 16)
        try:
            d = ask(self.host, "files.bytes", path=self.path, at=start, n=self.PART)
        except Refused as e:
            self.msg = "refused: " + _s(e, 160)
            return
        self.take(d, start if at is None else at)

    def end(self): return self.data["at"] + len(self.bytes)

    def render(self, w, h):
        d = self.data
        self.page = max(1, h - 2)
        self.top = max(0, min(self.top, (len(self.bytes) + 15) // 16 - self.page))
        out = [f"  {d['path']}   {d['size']:,} bytes" + (f", {d['looks']}" if d["looks"] else ""), ""]
        for i in range(self.top * 16, min(len(self.bytes), (self.top + self.page) * 16), 16):
            row, at = self.bytes[i:i + 16], d["at"] + i
            mark = ">" if self.find and at <= self.at < at + 16 else " "
            text = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
            out.append(f"{mark}{at:08x}  {row[:8].hex(' '):23}  {row[8:].hex(' '):23}  {text}")
        return [l[:w] for l in out] if self.bytes else out[:1] + ["", "  (nothing here: this is past the end)" if d["size"] else "  (this file is empty)"]

    def status(self):
        more = "" if not self.data["at"] and self.end() >= self.data["size"] else "] [ parts  "
        return self.msg or f"byte {self.data['at'] + self.top * 16:,}  {more}g go to a byte  / find  n next  Esc back"

    def search(self, start):
        i = self.bytes.find(self.find, max(0, start - self.data["at"]))
        if i >= 0:
            self.show(self.data["at"] + i)
        else:
            self.msg = "not found in this part" + (": ] reads the next one" if self.end() < self.data["size"] else "")

    def ask_find(self):
        def got(text):
            if not text:
                return
            want = text.encode("utf-8")
            if text.lower().startswith("0x"):
                try:
                    want = bytes.fromhex(text[2:])
                except ValueError:
                    self.msg = "after 0x type pairs of 0 to 9 and a to f, such as 0x7f 45 4c 46"
                    return
            if want:
                self.find = want
                self.search(self.data["at"] + self.top * 16)
        return ("push", Prompt("Find", "Text, or bytes after 0x (0x7f 45):", "", got))

    def ask_byte(self):
        def got(text):
            try:
                at = int(text.strip().replace(",", ""), 16 if text.strip().lower().startswith("0x") else 10)
            except ValueError:
                at = -1
            if not 0 <= at < max(1, self.data["size"]):
                self.msg = f"type a byte from 0 to {max(0, self.data['size'] - 1):,}, or 0x and hex"
            elif self.data["at"] <= at < self.end():
                self.show(at)
            else:
                self.fetch(at, at)
        return ("push", Prompt("Go to", "Byte (a number, or 0x and hex):", "", got))

    def key(self, k):
        self.msg = ""
        moves = {"up": -1, "down": 1, "enter": 1, "pageup": -self.page, "pagedown": self.page, " ": self.page}
        if k in moves: self.top += moves[k]
        elif k == "home": self.top = 0
        elif k == "end": self.top = len(self.bytes)
        elif k in ("escape", "q"): return ("pop", None)
        elif k == "g": return self.ask_byte()
        elif k == "/": return self.ask_find()
        elif k == "n":
            if self.find: self.search(self.at + 1)
            else: self.msg = "nothing to find yet: press /"
        elif k == "]":
            if self.end() < self.data["size"]: self.fetch(self.end())
            else: self.msg = "this is the end of the file"
        elif k == "[":
            if self.data["at"]: self.fetch(self.data["at"] - self.PART)
            else: self.msg = "this is the start of the file"


def make_hex_viewer(host, entry=None):
    """Any file as raw bytes (kos/filebytes.py). Reads only."""
    def got(path):
        path = path.strip()
        if not path:
            return None
        try:
            return ("push", HexView(host, path, ask(host, "files.bytes", path=path)))
        except Refused as e:
            return message("Not opened", [path, "", f"Refused: {e}"])

    def ask_path(screen):
        return ("push", Prompt("Open", "File (the whole path, or ~/ for your home folder):", "", got))
    home = Report(host, "Hex Viewer", ["Shows any file as the bytes it is made of: programs, pictures, damaged files.", "It reads only.", "",
                                       "Press o and type the path of a file."], None, {"o": ask_path, "enter": ask_path},
                  "o open a file   Esc quit")
    home.load = lambda: None
    return home


def make_duplicates(host, entry=None):
    """Files that are the same, byte for byte (kos/filebytes.py). Shows them; deletes nothing."""
    state = {"path": ""}

    def fetch(h):
        if not state["path"]:
            raise Refused("press g and choose a folder first")
        d = ask(h, "files.same", path=state["path"])
        home.intro = [d["path"], f"{d['found']:,} files are there more than once, among {d['files']:,}. The copies take {size_text(d['wasted'])}."]
        if d["cut"]:
            home.intro.append("NOT ALL COMPARED: this folder is too large for one go. Look at a folder inside it.")
        if d["closed"] or d["unread"]:
            home.intro.append(f"Not looked at, because they could not be opened: {d['closed']:,} folders, {d['unread']:,} files.")
        home.empty = "(no two files here are the same)"
        return [f"{size_text(g['size']):>11}  x {g['count']:<4} {_s(g['paths'][0].rsplit('/', 1)[-1], 80)}" for g in d["groups"]], d["groups"]

    def choose(screen):
        def got(text):
            if text.strip():
                old, state["path"] = state["path"], text.strip()
                screen.nav.sel = 0
                screen.load()
                if screen.msg:
                    state["path"] = old             # refused: the list on the screen is still the last folder's
        return ("push", Prompt("Look in", "Folder (the whole path, or ~/ for your home folder):", state["path"] or "~/", got))

    def where(screen):
        g = screen.current()
        if g is None:
            return None
        left = g["count"] - len(g["paths"])
        return ("push", TextView("The same file", [f"{g['count']} files with the same {g['size']:,} bytes:", ""] + g["paths"]
                                 + ([f"(and {left} more)"] if left else [])))
    home = Manager(host, "Duplicate Finder", ["Finds files that are the same, byte for byte, whatever they are called. Deletes nothing."], fetch,
                   {"g": choose, "enter": where}, "g choose a folder   Enter where they are   r look again   Esc quit",
                   "(press g and choose a folder)")
    return home


def _scan_lines(d):
    out = [d["summary"], f"sha256 {d['sha256']}", ""]
    out += [f"[{f['severity']}] {f['rule']} in {f['path']}: {f['note']}" for f in d["findings"]]
    return out


def make_scanner(host, entry=None):
    def ask_path(screen):
        return ask_chain("Scan", [("File or zip to scan:", "")],
                         lambda v: run_service(screen.host, "Scan result", "scan.file", {"path": v[0]}, _scan_lines)
                         if v[0] else None)
    return Report(host, "Scanner", ["", "Check a file or a zip for known-bad patterns, without extracting it.", "",
                                    "p  scan a path   (the OS asks your password to read it)", "",
                                    "Watching a folder for new files is still `kos scan watch`."],
                  lambda h: [], {"p": ask_path, "enter": ask_path}, "p scan a path   Esc quit")


def make_firewall(host, entry=None):
    def fetch(h):
        d = ask(h, "firewall.list")
        k = d["kernel"]
        state = {"ok": "", "empty": "", "tampered": "THE RULE FILE FAILED ITS SEAL: its rules are ignored. "}[d["state"]]
        mgr.intro[:] = ["Everything is blocked unless a rule below allows it. One app, one protocol, one address, one port.",
                         state + ("KOS kernel: enforcing (%s live rule(s))" % k.get("rules", "?") if k["present"] else
                                  "KOS kernel: NOT PRESENT - rules are kept but nothing enforces them yet."), ""]
        rows = [f"{r['app']:16} {r['proto']} {r['direction']:7} {r['host']}:{r['port']}" for r in d["rules"]]
        log = [f"{e['t']}  {e['outcome']:8} {e['target']}" for e in d["log"]]
        mgr.log = log
        return rows, d["rules"]

    def add(screen):
        def done(v):
            if not v[4].isdigit():
                return message("Add a rule", ["The port must be a number from 1 to 65535."])
            return run_service(screen.host, "Add a rule", "firewall.allow",
                               {"app": v[0], "proto": v[1], "direction": v[2], "host": v[3], "port": int(v[4])},
                               lambda d: [("Rule added." if d["added"] else "That rule already exists."), d["note"]])
        return ask_chain("Add a rule", [("App name:", ""), ("Protocol (tcp or udp):", "tcp"),
                                        ("Direction (connect or listen):", "connect"),
                                        ("IP address, typed out (no names, no ranges):", ""), ("Port:", "")], done)

    def remove(screen):
        r = screen.current()
        if r is None:
            return None
        return ("push", Confirm(f"Remove {r['app']} {r['proto']} {r['direction']} {r['host']}:{r['port']}?",
                                lambda: run_service(screen.host, "Remove a rule", "firewall.remove", dict(r),
                                                    lambda d: ["Rule removed." if d["removed"] else "No such rule.", d["note"]])))

    def show_log(screen):
        return ("push", TextView("Connection log", mgr.log or ["(nothing logged yet - press r first)"]))
    mgr = Manager(host, "Firewall Management", [], fetch, {"a": add, "d": remove, "l": show_log},
                   "r read   a add   d remove   l connection log   Esc quit", "(no rules: everything is blocked)")
    mgr.log = []
    return mgr


def make_credentials(host, entry=None):
    """The Credential Manager. The secrets live in the OS, sealed at rest (kos/credentials.py); this app holds none
    of them between screens. The list shows names, user names and addresses only. Showing, adding or deleting one
    asks the password in the OS's own prompt, which names the credential, every time."""
    def fetch(h):
        rows = ask(h, "credentials.list")["entries"]
        return [f"{_s(r['label'], 30):30} {_s(r['username'], 24):24} {_s(r['url'], 40)}" for r in rows], rows

    def reveal(screen):
        r = screen.current()
        if r is None:
            return None
        try:
            e = ask(screen.host, "credentials.get", label=r["label"])["entry"]
        except Refused as err:
            return message("Show a credential", [f"Refused: {err}"])
        return message(e["label"], [f"User name: {e['username']}", f"Address:   {e['url']}", f"Secret:    {e['secret']}",
                                    "", *(wrap(f"Notes: {e['notes']}", 70) if e["notes"] else []),
                                    "", "Esc hides it again. Nothing on this screen is kept."])

    def add(screen):
        def got_secret(label, username, url):
            def done(secret):
                return run_service(screen.host, "Store a credential", "credentials.add",
                                   {"label": label, "username": username, "secret": secret, "url": url, "notes": ""},
                                   lambda d: ["Stored, sealed on disk. It is shown again only after your password."])
            return ("push", Prompt("Store a credential", "Secret (hidden while you type):", "", done, secret=True))

        def first(vals):
            if not vals[0]:
                return message("Store a credential", ["A credential needs a name."])
            return got_secret(*vals)
        return ask_chain("Store a credential", [("Name (shown in the list):", ""), ("User name (optional):", ""),
                                                ("Address (optional):", "")], first)

    def remove(screen):
        r = screen.current()
        if r is None:
            return None
        return ("push", Confirm(f"Delete the credential {_s(r['label'], 60)}?",
                                lambda: run_service(screen.host, "Delete a credential", "credentials.delete",
                                                    {"label": r["label"]}, lambda d: ["Deleted."])))
    return Manager(host, "Credential Manager",
                   ["Secrets are sealed on disk under a key from your password. The list never shows one.",
                    "Showing, storing or deleting a credential asks your password every time.", ""],
                   fetch, {"enter": reveal, "s": reveal, "a": add, "d": remove},
                   "r read   Enter show   a add   d delete   Esc quit", "(nothing stored - press r to read, a to add)")


def make_cells(host, entry=None):
    def fetch(h):
        cells = ask(h, "cells.list")["cells"]
        return [f"{c['name']:16} cid={c['cid']:<4} cpus={c['cpus']} {c['memory_mb']}M {'running' if c['running'] else 'dead'}"
                for c in cells], cells

    def new(screen):
        def done(v):
            if not v[3].isdigit():
                return message("Start a cell", ["Memory must be a number of MiB."])
            return run_service(screen.host, "Start a cell", "cells.start",
                               {"name": v[0], "kernel": v[1], "initrd": v[2], "memory": int(v[3]),
                                "cpus": [c.strip() for c in v[4].split(",") if c.strip()]},
                               lambda d: [f"cell {d['name']} started: its own kernel on cores {d['cpus']}, vsock cid {d['cid']}"])
        return ask_chain("Start a cell", [("Name:", ""), ("Kernel image path:", ""), ("Initrd path:", ""),
                                         ("Memory (MiB):", "256"), ("Cores, e.g. 2,3:", "2")], done)

    def stop(screen):
        c = screen.current()
        return None if c is None else ("push", Confirm(f"Stop cell {c['name']}?", lambda: run_service(
            screen.host, "Stop a cell", "cells.stop", {"name": c["name"]}, lambda d: [f"cell {d['stopped']} stopped"])))
    return Manager(host, "Kernel Cells", ["A cell is a separate Linux kernel on its own cores, reached only by vsock."],
                   fetch, {"n": new, "x": stop}, "r read   n new cell   x stop   Esc quit", "(no cells - press r, or n to start one)")


def make_packages(host, entry=None):
    def fetch(h):
        apps = ask(h, "packages.list")["apps"]
        return ([f"{a['name']:20} {a['version']:8} {'permitted' if a['permitted'] else 'NOT permitted':14} {a['kind']}" for a in apps],
                apps)

    def path_action(title, name, what):
        def go(screen):
            return ask_chain(title, [(f"Path of the .kapp to {what}:", "")], lambda v: run_service(
                screen.host, title, name, {"path": v[0]}, lambda d: [f"{d['name']} {d.get('version', d.get('to', ''))}: done"])
                if v[0] else None)
        return go

    def permit(screen):
        a = screen.current()
        if a is None:
            return None
        rev = bool(a["permitted"])
        return run_service(screen.host, "Permit", "packages.permit", {"name": a["name"], "revoke": rev},
                           lambda d: [f"{d['name']} may {'now' if d['permitted'] else 'no longer'} run",
                                      "It still asks for your password every time."])

    def remove(screen):
        a = screen.current()
        return None if a is None else ("push", Confirm(f"Remove {a['name']}?", lambda: run_service(
            screen.host, "Remove", "packages.remove", {"name": a["name"]}, lambda d: [f"removed {d['removed']}"])))
    return Manager(host, "Software Updates", ["Installed apps. Install and update scan the file first, then ask your password."],
                   fetch, {"i": path_action("Install", "packages.install", "install"),
                           "u": path_action("Update", "packages.update", "update to (must be newer)"),
                           "p": permit, "d": remove},
                   "r read   i install   u update   p permit/revoke   d remove   Esc quit", "(press r)")


def make_permissions(host, entry=None):
    def fetch(h):
        g = ask(h, "permissions.list")["grants"]
        return [f"{x['space']:20} {x['app']:20} {x['level']}" for x in g], g

    def grant(screen):
        return ask_chain("Grant", [("App:", ""), ("Shared folder:", ""), ("Level (read or write):", "read")], lambda v: run_service(
            screen.host, "Grant", "permissions.grant", {"app": v[0], "space": v[1], "level": v[2]},
            lambda d: [f"{d['app']} may now {d['level']} {d['space']}"]))

    def revoke(screen):
        g = screen.current()
        return None if g is None or g["level"] == "own" else ("push", Confirm(
            f"Take {g['app']} out of {g['space']}?", lambda: run_service(
                screen.host, "Revoke", "permissions.grant", {"app": g["app"], "space": g["space"], "revoke": True},
                lambda d: ["revoked" if d["revoked"] else "nothing to revoke"])))
    return Manager(host, "Shared Folders", ["Who may use which shared folder. Only the app that creates a folder owns it."],
                   fetch, {"g": grant, "x": revoke}, "r read   g grant   x revoke   Esc quit", "(none yet - press r)")


def make_converter(host, entry=None):
    def go(screen):
        return ask_chain(
            "Convert", [("Debian package (.deb):", ""), ("Write the app to (a new file):", ""),
                        ("Which program inside, if there are several (else leave empty):", "")],
            lambda v: run_service(
                screen.host, "Convert", "packages.convert",
                {"path": v[0], "out": v[1], **({"exe": v[2]} if v[2] else {})},
                lambda d: [d["summary"], "", f"wrote {d['wrote']}",
                           "Next: install it with Software Updates (it is scanned again)."])
            if v[0] and v[1] else None)
    return Report(host, "Package Converter", ["", "Turn a .deb into an app. Only statically linked programs convert.", "",
                                             "Maintainer scripts are never run. The result gets no permissions.", "",
                                             "c  convert a package"], lambda h: [], {"c": go, "enter": go}, "c convert   Esc quit")


def make_skills(host, entry=None):
    def fetch(h):
        d = ask(h, "skills.make")
        lines = []
        for rel, txt in d["files"].items():
            lines += [f"=== {rel}", *txt.splitlines(), ""]
        return lines + [f"(left out: {s})" for s in d["skipped"]] or ["(nothing to show)"]
    return Report(host, "Skill Maker", ["", "Agent skills made from the installed apps and the commands, shown here.", "",
                                        "r  make them (one password verifies every app's seal)", "",
                                        "Writing them to disk is still `kos skills --out DIR`: it needs the administrator keyboard."],
                  fetch)


class Terminal(Screen):
    """The line shell as an app: you type a line in your language; it is one command, never a shell string."""
    title = "Terminal"
    help = "Enter run   Esc quit   (help lists the commands)"

    def __init__(self, host):
        self.host, self.inp, self.out = host, TextInput(""), ["Every line is a command, in your own language. Type 'help'."]

    def render(self, w, h):
        lines = [l for o in self.out[-200:] for l in wrap(o, max(20, w - 4))]
        return ["  " + l for l in lines[-(h - 2):]] + ["", "  kos> " + self.inp.render()]

    def key(self, k):
        if k == "escape":
            return None
        if k != "enter":
            self.inp.key(k)
            return None
        line, self.inp = self.inp.value.strip(), TextInput("")
        if line:
            self.out.append("kos> " + line)
            self.run_line(line)
        return None

    def run_line(self, line):
        from ..lang import HELP, interpret
        try:
            parsed = interpret(line)
        except Exception as e:                      # the interpreter must never end the session
            self.out.append(f"error: {type(e).__name__}")
            return
        if parsed.kind == "help":
            self.out += HELP.splitlines()
        elif parsed.kind == "unknown":
            self.out.append("I don't know that command." + (f" Did you mean '{parsed.hint}'?" if parsed.hint else ""))
        elif parsed.kind == "code":
            r = self.host.call("code.run", code=line[:20_000])
            self.out += (r["data"].get("output") or ["(no output)"]) if r["ok"] else [f"refused: {r['detail']}"]
        elif parsed.kind == "command":
            self.dispatch(list(parsed.argv))

    def dispatch(self, argv):
        name = argv[0] if argv else ""
        if name in ("run", "open") and len(argv) >= 2 and argv[-1]:
            target = argv[-1]
        elif name == "go" and len(argv) == 2:
            self.host.open_address(argv[1])
            self.out.append(f"asked the OS to open {argv[1]} (it asks for your password)")
            return
        else:
            target = app_for(name)
        if not target:
            why = STILL_THE_OS.get(name)
            self.out.append(f"'{name}' is the OS's own command: type `kos {name}` in the console. ({why})" if why
                            else f"no app for '{name}'")
            return
        self.host.open_app(target)
        self.out.append(f"asked the OS to open the app '{target}' (it asks for your password)")


def make_terminal(host, entry=None):
    return Terminal(host)


# ---------------------------------------------------------------------------------------------------------
# Agent Bridge: an outside AI agent proposes, you approve every step
# ---------------------------------------------------------------------------------------------------------
# What an agent's plan may ask for: read-only services only, each asking your password again when it runs.
PLAN_STEPS = {"system.report": {}, "security.check": {}, "packages.list": {}, "audit.verify": {},
              "norestart.status": {}, "activity.feed": {"n": (1, 200)}}
PLAN_MAX_STEPS = 8
PLAN_MAX_BYTES = 20_000
_PLAN_TEXT = re.compile(r"^[^\x00-\x1f\x7f\u200e\u200f\u202a-\u202e\u2066-\u2069]{1,80}$")


class PlanRefused(Exception):
    pass


def _no_decimal(text):
    raise PlanRefused("a plan holds whole numbers only")


def check_plan(raw: str) -> dict:
    """An outside agent's plan, checked: {"agent", "title", "steps": [{"service", "args"}]}. Raises PlanRefused."""
    if not isinstance(raw, str) or len(raw.encode("utf-8", "replace")) > PLAN_MAX_BYTES:
        raise PlanRefused(f"a plan is text of at most {PLAN_MAX_BYTES} bytes")
    try:
        doc = json.loads(raw, parse_float=_no_decimal, parse_constant=_no_decimal)
    except PlanRefused:
        raise
    except ValueError:
        raise PlanRefused("not valid JSON") from None
    if not isinstance(doc, dict) or set(doc) - {"agent", "title", "steps"}:
        raise PlanRefused("a plan is an object with agent, title and steps only")
    title, agent = doc.get("title"), doc.get("agent", "an agent")
    if not isinstance(title, str) or not _PLAN_TEXT.match(title):
        raise PlanRefused("title: 1 to 80 plain characters")
    if not isinstance(agent, str) or not _PLAN_TEXT.match(agent):
        raise PlanRefused("agent: 1 to 80 plain characters")
    steps = doc.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= PLAN_MAX_STEPS:
        raise PlanRefused(f"steps: 1 to {PLAN_MAX_STEPS}")
    out = []
    for i, st in enumerate(steps, 1):
        if not isinstance(st, dict) or set(st) - {"service", "args"}:
            raise PlanRefused(f"step {i}: an object with service and args only")
        name, args = st.get("service"), st.get("args", {})
        if name not in PLAN_STEPS:
            raise PlanRefused(f"step {i}: {str(name)[:40]!r} is not a read-only service a plan may use")
        if not isinstance(args, dict) or set(args) - set(PLAN_STEPS[name]):
            raise PlanRefused(f"step {i}: arguments not allowed for {name}")
        for k, v in args.items():
            lo, hi = PLAN_STEPS[name][k]
            if type(v) is not int or not lo <= v <= hi:
                raise PlanRefused(f"step {i}: {k} must be a whole number from {lo} to {hi}")
        out.append({"service": name, "args": dict(args)})
    return {"agent": agent, "title": title, "steps": out}


def _flat(v, prefix="", out=None, limit=60):
    """Any answer as short "key: value" lines, at most ``limit`` of them."""
    out = [] if out is None else out
    if len(out) >= limit:
        return out
    if isinstance(v, dict):
        for k, x in v.items():
            _flat(x, f"{prefix}{k}.", out, limit)
    elif isinstance(v, list):
        if not v:
            out.append(f"{prefix.rstrip('.')}: (none)")
        for i, x in enumerate(v[:20]):
            _flat(x, f"{prefix}{i}.", out, limit)
    else:
        out.append(f"{prefix.rstrip('.')}: {_s(v, 120)}")
    return out[:limit]


def _step_line(st) -> str:
    return st["service"] + "".join(f" {k}={v}" for k, v in st["args"].items())


class PlanView(Screen):
    """One checked plan: nothing has run. Enter runs it step by step; each step asks your password in the OS's prompt."""

    def __init__(self, host, plan, source):
        self.host, self.plan, self.source = host, plan, source
        self.title = "Agent Bridge  plan"
        self.help = "Enter run it, step by step (password each step)   Esc discard"

    def render(self, w, h):
        p = self.plan
        lines = [f"From  : {p['agent']} (what it calls itself; KOS cannot check that)", f"Plan  : {p['title']}",
                 f"File  : {self.source}", "", "Steps (read-only; nothing has run yet):"]
        lines += [f"  {i}. {_step_line(st)}" for i, st in enumerate(p["steps"], 1)]
        lines += ["", "Each step asks for your password in the OS's own prompt. Say no to any step and the rest",
                  "does not run. The agent gets nothing back from KOS: the answers are shown here, to you."]
        return lines[:h]

    def key(self, k):
        if k == "escape":
            return ("pop", None)
        if k == "enter":
            return ("push", TextView("Agent Bridge  results", self.run()))
        return None

    def run(self):
        """The answers, with the outcome on the first line so it is seen before any scrolling."""
        body, n = [], len(self.plan["steps"])
        for i, st in enumerate(self.plan["steps"], 1):
            body.append(f"{i}. {_step_line(st)}")
            try:
                data = ask(self.host, st["service"], **st["args"])
            except Refused as e:
                return [f"Stopped: steps {i + 1} to {n} did not run." if i < n else "Stopped at the last step.",
                        f"{self.plan['agent']}: {self.plan['title']}", ""] + body + [f"   refused: {e}"]
            body += ["   " + l for l in _flat(data, limit=24)] + [""]
        return ["Done: every step ran with your password.", f"{self.plan['agent']}: {self.plan['title']}", ""] + body


def make_agent_bridge(host, entry=None):
    def opened(path):
        path = path.strip()
        if not path:
            return None
        try:
            d = ask(host, "files.read", path=path, limit=PLAN_MAX_BYTES)
        except Refused as e:
            return message("Agent Bridge", [f"Could not read the plan: {e}"])
        if d.get("binary") or d.get("shown", 0) < d.get("size", 0):
            return message("Agent Bridge", ["Refused: a plan is a text file of at most 20,000 bytes.", "Nothing ran."])
        try:
            plan = check_plan("\n".join(d.get("lines", [])))
        except PlanRefused as e:
            return message("Agent Bridge", [f"Refused: {e}", "", "Nothing ran. The plan was not kept."])
        return ("push", PlanView(host, plan, path))

    intro = ["", "An AI agent outside KOS (a program you run, such as a coding agent) cannot act in KOS. It can",
             "only write a plan: a JSON file of at most eight read-only steps, for example",
             '  {"agent": "my-agent", "title": "Check the machine",',
             '   "steps": [{"service": "security.check"}, {"service": "activity.feed", "args": {"n": 10}}]}',
             "", "Allowed steps: " + ", ".join(sorted(PLAN_STEPS)) + ".", "",
             "o  open a plan file (reading it asks your password)"]

    class Bridge(Screen):
        title = "Agent Bridge"
        help = "o open a plan file   Esc quit"

        def render(self, w, h):
            out = []
            for l in intro:
                out += wrap(l, w - 2) if l else [""]
            return out[:h]

        def key(self, k):
            if k == "o":
                return ("push", Prompt("Agent Bridge", "Plan file:", "", opened))
            if k == "escape":
                return ("quit", None)
            return None
    return Bridge()


# ---------------------------------------------------------------------------------------------------------
# Catalogue
# ---------------------------------------------------------------------------------------------------------
ENTRIES: list = [
    app("Audit Log", make_audit, "full",
        "Reads the authorization log and checks its hash chain for tampering. Replaces `kos audit`.",
        name="audit-log", services=["audit"]),
    app("AI Audit", make_ai_audit, "full",
        "Everything the assistant did, why, and which permission allowed it; u undoes an action, U a whole run. "
        "Replaces nothing: new with `kos aiaudit`.", name="ai-audit", services=["aiaudit"]),
    app("Search Folders", make_search_folders, "full",
        "Choose which folders system search reads; the index stays on this computer, sealed. `kos searchfolders`.",
        name="search-folders", services=["search"]),
    app("Autofill", make_autofill, "full",
        "Your autofill card: names, emails, phones, addresses and dates any app may be offered for a field, plus "
        "what apps showed you. Sealed, local. `kos autofill`.", name="autofill", services=["fillcard", "autofill"]),
    app("Connections", make_connections, "partial",
        "Networks, radios, USB, linked devices and open connections. Switches Wi-Fi and Bluetooth on or off, pauses or "
        "unlinks a device. Cannot join Wi-Fi or pair Bluetooth. `kos connections`.",
        name="connections", services=["connections", "link"]),
    app("Shortcuts", make_shortcuts, "partial",
        "See, find and change the keyboard shortcuts of the desktop, or use the keys of Windows, macOS, Debian or "
        "ChromeOS. A key moves the desktop, opens an app or runs a script.",
        name="shortcuts", services=["shortcuts"]),
    app("Security Check", make_security, "full",
        "Everything KOS can verify about itself; changes nothing. Replaces `kos security`.",
        name="security-check", services=["security"]),
    app("Files", make_files, "partial",
        "Browse folders and zip files (never extracted), read text, scan what is selected. Replaces `kos ls`, `cat`, "
        "`explore`. Writing a file stays `kos write`: it needs the exclusive administrator keyboard.",
        name="files", services=["files", "scan"]),
    app("Text Opener", make_text_opener, "full",
        "Opens any Unix text file by its path: scripts, logs, settings, files with no ending, any size. Line numbers, "
        "find, wrap, end of file. Reads only. Replaces `kos view`.",
        name="text-opener", services=["files"]),
    app("Running Programs", make_programs, "partial",
        "Every running program with its user, memory and processor use; sort, find, and stop one after your password. No "
        "history and no disk or network use per program. `kos programs`.",
        name="running-programs", services=["programs"]),
    app("Disk Usage", make_disk_usage, "full",
        "How full each disk is and which folders fill it, largest first; one password counts a whole folder tree. Deletes "
        "nothing. `kos disks`.", name="disk-usage", services=["disks"]),
    app("Checksum", make_checksum, "full",
        "The SHA-256, SHA-512, SHA-1 and MD5 of a file, and whether it is the checksum you were given. `kos checksum`.",
        name="checksum", services=["files"]),
    app("Hex Viewer", make_hex_viewer, "partial",
        "Any file of any size as raw bytes, in hex and as text: go to a byte, find text or bytes. Reads only: it cannot "
        "change a file. `kos hex`.", name="hex-viewer", services=["files"]),
    app("Duplicate Finder", make_duplicates, "partial",
        "Files in a folder tree that are the same byte for byte, and the space the copies take. It shows where they are and "
        "deletes nothing: no KOS app may delete your files. `kos duplicates`.", name="duplicate-finder", services=["files"]),
    app("Scanner", make_scanner, "partial",
        "Scans one file or zip for known-bad patterns. Replaces `kos scan file`. Watching a folder is still `kos scan watch`.",
        name="scanner", services=["scan"]),
    app("Kernel Cells", make_cells, "full",
        "List, start and stop cells: separate Linux kernels on their own cores. Needs KVM. Replaces `kos cell`.",
        name="cells", services=["cells"]),
    app("Shared Folders", make_permissions, "partial",
        "Who may use which shared folder; grant and revoke. Replaces `kos grant` and `kos spaces`. Run permits are in Software Updates.",
        name="permissions", services=["permissions"]),
    app("Package Converter", make_converter, "partial",
        "Turns a .deb into an app (static programs only, no scripts run, no permissions). Replaces `kos convert`. The package "
        "is still read and parsed by the OS, not inside this app.",
        name="deb-converter", services=["packages"]),
    app("Skill Maker", make_skills, "partial",
        "Shows agent skills made from the installed apps and the commands. Replaces `kos skills` without `--out`; writing "
        "them to disk is still `kos skills --out` (it needs the administrator keyboard).",
        name="skill-maker", services=["skills"]),
    app("Terminal", make_terminal, "partial",
        "The line shell as an app: a line in your language becomes one command, run by opening the app that now holds it. "
        "Replaces `kos line`. Output of other apps is not shown here; they open in their own screen.",
        name="terminal", services=["code"], system=True),
    app("Agent Bridge", make_agent_bridge, "partial",
        "An outside AI agent hands over a plan of at most eight read-only steps as a JSON file; you open it here, see "
        "every step, and each one runs only after your password in the OS's own prompt. It cannot change anything, open "
        "apps, or send the answers back to the agent: they are shown only to you.",
        name="agent-bridge", services=["activity", "audit", "files", "norestart", "packages", "security", "system"]),
]
