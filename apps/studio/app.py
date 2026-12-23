"""Studio: watches how you work, finds the steps you keep repeating, and does them for you.

One screen, one job: turn what you do over and over into a routine you start with one key.

* Watch (w). Studio asks the OS for the newest lines of the authorization log (``audit.tail``), the one
  record of what you did: every app you opened, every install, every file you wrote. Your password is
  typed in the OS's own prompt, which this program cannot see or draw over. Studio never watches in
  the background: it only looks when you press w.
* Spot. It keeps the steps that went through (granted), drops the log's own bookkeeping, and finds the
  runs of two to six steps you did more than once in the same order. The ones that would save you the
  most steps come first.
* Save (s). A pattern becomes a routine, kept in Studio's own encrypted storage (``storage``).
* Run (enter). Studio does the steps it can do itself - opening an app is a ``request open`` to the OS,
  and the OS still asks your password for each one - and holds the rest as a checklist: "now do: install
  app 'x'", then n when you have done it. It never does a step the OS would not let you do by hand, and
  it has no way around a password.
* Next. When the last thing you did is the start of a routine, Studio says what you usually do next.

It talks to no other app. Whole numbers only. Esc leaves."""

import json

from kos.sdk import App

TITLE = "Studio"
STATUS = "w watch  up/down pick  s save  enter run  n next  x stop  d delete  Esc leaves"
ASKING = "waiting for you at the OS prompt"

LOG_LINES = 500                 # how much of the log one look reads (audit.tail allows 1..500)
MIN_LEN, MAX_LEN = 2, 6         # a pattern is two to six steps long
MIN_SEEN = 2                    # ... and was done at least twice
MAX_PATTERNS = 8
MAX_ROUTINES = 30
MAX_STEPS = 12
PREFIX = "routine."             # vault keys: routine.1, routine.2 ...

GRANTED = ("granted", "granted-admin", "granted-once", "granted-once-admin", "granted-session", "granted-yes")
# Lines that are the log talking about itself, or about Studio reading it: never part of your work.
NOISE = ("audit.read", "audit.verify", "activity.read", "session.login", "auth.change")
# What Studio can do for you: open an app. Everything else stays a step you do yourself.
OPENS = {"app.open": "tui", "app.run": "tui", "app.graphical": "graphical"}
WORDS = {
    "app.open": "open", "app.run": "run", "app.graphical": "open (graphical)", "app.close": "close",
    "app.install": "install app", "app.update": "update app", "app.remove": "remove app",
    "file.view": "view file", "file.write": "write file", "fs.move": "move file", "code.run": "run code",
    "backup.add": "back up", "backup.restore": "restore backup", "disk.optimize": "optimize the disk",
    "space.grant": "share a folder with", "app.permit": "let run",
}
NAME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"


# ---- reading the log ------------------------------------------------------------------------------

def clean(text, limit=60):
    """Log text is data: printable characters only, cut to a length."""
    out = "".join(ch if " " <= ch <= "~" else "?" for ch in str(text))
    return out[:limit]


def app_name(text):
    """An app name Studio may ask the OS to open, or None. Same shape the OS uses for app names."""
    if not isinstance(text, str) or not 1 <= len(text) <= 32 or text[0] == "-":
        return None
    return text if all(ch in NAME_CHARS for ch in text) else None


def steps_from_log(entries):
    """The log's lines -> the steps you did, oldest first: [[action, target], ...]. Refusals, cancels,
    the layers' own checks and Studio's own reading are left out; the same step twice in a row (a
    retry) counts once."""
    out = []
    for e in entries if isinstance(entries, list) else []:
        if not isinstance(e, dict) or e.get("outcome") not in GRANTED:
            continue
        action, target = e.get("action"), e.get("target", "")
        if not isinstance(action, str) or not isinstance(target, str):
            continue
        if action.startswith("layer.") or action in NOISE or (action in OPENS and target == "studio"):
            continue
        step = [clean(action, 40), clean(target, 60)]
        if not out or out[-1] != step:
            out.append(step)
    return out


# ---- spotting repeats -----------------------------------------------------------------------------

def find_repeats(steps, limit=MAX_PATTERNS):
    """Runs of MIN_LEN..MAX_LEN steps done at least MIN_SEEN times, best first.

    A run is counted where it does not overlap its own last sighting (a,a,a is 'a,a' once, not twice).
    A run that only ever appears inside a longer run seen as often is dropped: the longer one says more.
    Best = the most steps it would have saved you: (times seen - 1) * length."""
    keys = [tuple(s) for s in steps]
    seen = {}
    for size in range(MIN_LEN, MAX_LEN + 1):
        last = {}
        for i in range(len(keys) - size + 1):
            run = tuple(keys[i:i + size])
            if len(set(run)) < 2:
                continue                                    # one step repeated is a habit, not a routine
            if run in last and i < last[run] + size:
                continue
            last[run] = i
            seen[run] = seen.get(run, 0) + 1
    found = {run: n for run, n in seen.items() if n >= MIN_SEEN}

    def inside(short, n):
        return any(len(big) > len(short) and m >= n and contains(big, short) for big, m in found.items())

    kept = [(run, n) for run, n in found.items() if not inside(run, n)]
    kept.sort(key=lambda rn: (-(rn[1] - 1) * len(rn[0]), -len(rn[0]), rn[0]))
    return [{"steps": [list(s) for s in run], "seen": n} for run, n in kept[:limit]]


def contains(big, small):
    return any(big[i:i + len(small)] == small for i in range(len(big) - len(small) + 1))


def predict(steps, routines):
    """When the last steps you did are the start of a routine, the routine and how far along you are."""
    best = None
    for r in routines:
        rs = r["steps"]
        for done in range(min(len(rs) - 1, len(steps)), 0, -1):
            if [list(s) for s in steps[len(steps) - done:]] == rs[:done]:
                if best is None or done > best[1]:
                    best = (r, done)
                break
    return best


# ---- words ----------------------------------------------------------------------------------------

def can_do(step):
    return step[0] in OPENS and app_name(step[1]) is not None


def say(step):
    verb = WORDS.get(step[0], step[0])
    return (verb + " " + step[1]).strip() if step[1] else verb


def say_steps(steps):
    return " -> ".join(say(s) for s in steps)


def wrap(text, width):
    out, line = [], str(text)
    width = max(10, width)
    while len(line) > width:
        cut = line.rfind(" ", 0, width)
        cut = cut if cut > 0 else width
        out.append(line[:cut])
        line = line[cut:].lstrip()
    return out + [line]


# ---- routines in storage --------------------------------------------------------------------------

def parse_routine(key, text):
    """A stored routine, checked again on the way in (storage is ours, but a bad write must not become a
    step). None when it is not one."""
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
        return None
    steps = data["steps"]
    if not MIN_LEN <= len(steps) <= MAX_STEPS:
        return None
    for s in steps:
        if not (isinstance(s, list) and len(s) == 2 and all(isinstance(x, str) for x in s)):
            return None
        if clean(s[0], 40) != s[0] or clean(s[1], 60) != s[1]:
            return None
    runs = data.get("runs", 0)
    runs = runs if isinstance(runs, int) and not isinstance(runs, bool) and 0 <= runs < 10 ** 9 else 0
    return {"key": key, "steps": steps, "runs": runs}


def load_routines(app):
    out = []
    for key in sorted(app.vault_keys(), key=lambda k: (len(k), k)):
        if key.startswith(PREFIX):
            r = parse_routine(key, app.vault_get(key))
            if r is not None:
                out.append(r)
    return out[:MAX_ROUTINES]


def save_routine(app, routines, steps, runs=0, key=None):
    """Store a routine; returns the message to show."""
    if not MIN_LEN <= len(steps) <= MAX_STEPS:
        return "not saved: a routine is " + str(MIN_LEN) + " to " + str(MAX_STEPS) + " steps"
    if key is None:
        if any(r["steps"] == steps for r in routines):
            return "already a routine"
        if len(routines) >= MAX_ROUTINES:
            return "not saved: " + str(MAX_ROUTINES) + " routines is the most (d deletes one)"
        used = {r["key"] for r in routines}
        n = 1
        while PREFIX + str(n) in used:
            n += 1
        key = PREFIX + str(n)
    if not app.vault_put(key, json.dumps({"steps": steps, "runs": runs})):
        return "not saved: " + (getattr(app, "vault_error", "") or "the OS refused")
    return "saved as " + key[len(PREFIX):]


# ---- running a routine ----------------------------------------------------------------------------

class Runner:
    """Walks a routine one step at a time. An open is asked of the OS and the next step waits for its
    answer; a step Studio cannot do waits for you to press n. Nothing runs in parallel, nothing retries."""

    def __init__(self, routine):
        self.routine, self.at, self.waiting, self.done, self.log = routine, 0, "", False, []

    def step(self):
        return self.routine["steps"][self.at] if self.at < len(self.routine["steps"]) else None

    def go(self, app):
        """Do steps until one has to wait (for the OS's answer or for you)."""
        while not self.waiting and not self.done:
            s = self.step()
            if s is None:
                self.done = True
                self.log.append("routine finished")
                return
            if can_do(s):
                self.waiting = "os"
                self.log.append("asking the OS to " + say(s) + " - type your password in its prompt")
                app.request_open(s[1], OPENS[s[0]])
            else:
                self.waiting = "you"
                self.log.append("now do: " + say(s) + "   (press n when done)")

    def answer(self, app, ok, detail):
        """The OS's answer to the open we asked for."""
        if self.waiting != "os":
            return
        s = self.step()
        if not ok:
            self.log.append("stopped: the OS did not " + say(s) + ": " + clean(detail, 120))
            self.done, self.waiting = True, ""
            return
        self.log.append("done: " + say(s))
        self.at, self.waiting = self.at + 1, ""
        self.go(app)

    def next(self, app):
        """You did the step Studio could not."""
        if self.waiting != "you":
            return
        self.log.append("you did: " + say(self.step()))
        self.at, self.waiting = self.at + 1, ""
        self.go(app)


# ---- the screen -----------------------------------------------------------------------------------

def rows(st):
    """What up/down moves over: patterns found, then saved routines."""
    return [("pattern", p) for p in st["patterns"]] + [("routine", r) for r in st["routines"]]


def draw(app, st):
    width = max(20, app.width - 6)
    out = [""]
    items = rows(st)
    sel = min(st["sel"], len(items) - 1) if items else -1
    hint = predict(st["steps"], st["routines"]) if st["steps"] else None
    if hint:
        r, done = hint
        out += wrap("Next: you usually " + say_steps(r["steps"][done:]) + "  (routine " + r["key"][len(PREFIX):]
                    + ", enter on it runs the rest)", width) + [""]
    out.append("Repeated steps (" + str(len(st["steps"])) + " steps read):" if st["looked"]
               else "Press w to look at what you have been doing.")
    if st["looked"] and not st["patterns"]:
        out.append("  nothing repeated yet")
    n = 0
    for kind, item in items:
        mark = "> " if n == sel else "  "
        if kind == "routine" and (n == 0 or items[n - 1][0] != "routine"):
            out += ["", "Routines:"]
        if kind == "pattern":
            auto = sum(1 for s in item["steps"] if can_do(s))
            head = mark + str(item["seen"]) + "x  "
            tail = "  [" + str(auto) + "/" + str(len(item["steps"])) + " automatic]"
        else:
            head = mark + item["key"][len(PREFIX):] + ".  "
            tail = "  [run " + str(item["runs"]) + "x]"
        lines = wrap(head + say_steps(item["steps"]) + tail, width)
        out += [lines[0]] + ["      " + l for l in lines[1:]]
        n += 1
    if not st["routines"]:
        out += ["", "No routines yet: pick a repeated pattern and press s."]
    if st["runner"]:
        out += ["", "Running " + st["runner"].routine["key"][len(PREFIX):] + ":"]
        for line in st["runner"].log[-6:]:
            out += ["  " + l for l in wrap(line, width - 2)]
    if st["note"]:
        out += [""] + wrap(st["note"], width)
    waiting = st["runner"] and st["runner"].waiting == "os"
    app.screen(TITLE, ["  " + l for l in out], status=ASKING if waiting else STATUS)


def watch(app, st):
    st["note"] = ""
    app.screen(TITLE, ["", "  Asking the OS for your recent activity: type your password in its prompt."], status=ASKING)
    reply = app.service("audit.tail", n=LOG_LINES)
    if not reply.get("ok"):
        st["note"] = "Not read: " + clean(reply.get("detail", "the OS did not say why"), 120)
        return
    data = reply.get("data") or {}
    st["steps"] = steps_from_log(data.get("entries"))
    st["patterns"] = find_repeats(st["steps"])
    st["looked"], st["sel"] = True, 0


def start(app, st, item, kind):
    if st["runner"] and not st["runner"].done:
        st["note"] = "a routine is already running (x stops it)"
        return
    if kind == "pattern":
        routine = {"key": PREFIX + "unsaved", "steps": item["steps"], "runs": 0}
    else:
        routine = item
        hint = predict(st["steps"], [item]) if st["steps"] else None
        if hint:                                    # you already did the start: run the rest
            routine = dict(item, steps=item["steps"][hint[1]:])
    st["runner"], st["note"] = Runner(routine), ""
    if kind == "routine":
        save_routine(app, st["routines"], item["steps"], item["runs"] + 1, key=item["key"])
        item["runs"] += 1
    st["runner"].go(app)


def handle(app, st, ev):
    """One event. Returns False when Studio should leave."""
    cmd = ev.get("cmd")
    if cmd == "hello":
        st["routines"] = load_routines(app)
    elif cmd == "result" and ev.get("action") == "open":
        if st["runner"]:
            st["runner"].answer(app, bool(ev.get("ok")), ev.get("detail", ""))
    elif cmd == "key":
        k, items = ev.get("key"), rows(st)
        cur = items[min(st["sel"], len(items) - 1)] if items else None
        if k == "escape":
            return False
        if k == "w":
            watch(app, st)
        elif k == "up" and items:
            st["sel"] = (min(st["sel"], len(items) - 1) - 1) % len(items)
        elif k == "down" and items:
            st["sel"] = (min(st["sel"], len(items) - 1) + 1) % len(items)
        elif k == "s" and cur:
            if cur[0] == "pattern":
                st["note"] = save_routine(app, st["routines"], cur[1]["steps"])
                st["routines"] = load_routines(app)
            else:
                st["note"] = "that is already a routine"
        elif k == "enter" and cur:
            start(app, st, cur[1], cur[0])
        elif k == "n" and st["runner"]:
            st["runner"].next(app)
        elif k == "x" and st["runner"] and not st["runner"].done:
            st["runner"].done, st["runner"].waiting = True, ""
            st["runner"].log.append("stopped by you")
        elif k == "d" and cur and cur[0] == "routine":
            ok = app.vault_delete(cur[1]["key"])
            st["note"] = ("deleted " if ok else "not deleted: ") + cur[1]["key"][len(PREFIX):]
            st["routines"] = load_routines(app)
    return True


def new_state():
    return {"steps": [], "patterns": [], "routines": [], "sel": 0, "looked": False, "runner": None, "note": ""}


def main():
    app = App(pages=True)
    st = new_state()
    for ev in app.events():
        if not handle(app, st, ev):
            app.exit(0)
            return
        draw(app, st)
