#!/usr/bin/env python3
"""Play a real KOS app and write down every screen and key.

    python3 suite/record.py APP OUT.jsonl [--sessions 60] [--keys 40] [--seed 1]

The recordings are lessons for turning an app into an AI (zach909/my-ai, training/kos-apps): the app's own code runs
here, once; the network that learns from the recording draws the screens by itself and never sees that code. Each line of OUT is one session:

    {"start": FRAME, "steps": [[KEY, FRAME or 0], ...]}        0: the key left the app (or it closed)

FRAME is the screen as text rows: the title, the body rows, then the status line. A session starts with an empty vault,
so no user file is ever in a lesson. Keys are picked by a player that prefers the ones the screen itself mentions.
The clock is held still and the random numbers are seeded, so the same keys always give the same screens.

The app gets the fake OS below, which has no files, no network and no other apps to offer: a service call is refused, as
KOS does for an app without the permission. Standard library only.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import random
import re
import signal
import sys
import tempfile
import time

WIDTH, HEIGHT = 80, 22
ROWS = HEIGHT + 1                      # title + (HEIGHT - 1) body rows + status
NOW = 1_767_000_000                    # the moment every session happens at
MOVES = ["down", "up", "enter", "escape", "left", "right", "tab", "backspace"]
WORDS = ["12", "7", "3+4", "abc", "test", "2*5", "hello"]


class Closed(Exception):
    pass


class FakeApp:
    """What kos.sdk.App gives an app, with a player on the other end."""
    width, height, vault_error, mode = WIDTH, HEIGHT, "", "tui"

    def __init__(self, player, keys):
        self.player, self.left, self.store = player, keys, {}
        self.frame, self.start, self.steps, self.key, self.hint = None, None, [], None, ""

    def events(self):
        yield {"cmd": "hello"}
        while self.left > 0:
            self.note()
            self.left -= 1
            self.key = self.player(self.hint)
            yield {"cmd": "key", "key": self.key}
        self.note()

    def note(self):
        """The screen is settled: write down what the last key led to."""
        if self.key is None:
            self.start = self.frame
        else:
            self.steps.append([self.key, self.frame])
        self.key = None

    def screen(self, title, lines, status=""):
        self.hint = str(status)          # all of it, also what does not fit on the screen
        rows = [str(title)] + [str(x) for x in list(lines)[:HEIGHT - 1]]
        rows += [""] * (ROWS - 1 - len(rows)) + [str(status)]
        self.frame = ["".join(c if c.isprintable() else " " for c in r)[:WIDTH].rstrip() for r in rows]

    def exit(self, code=0):
        if self.key is not None:
            self.steps.append([self.key, 0])
            self.key = None
        raise Closed

    def present(self, canvas): pass
    def vault_get(self, key, space=None): return self.store.get((space, key))
    def vault_put(self, key, value, space=None): self.store[(space, key)] = value; return True
    def vault_keys(self, space=None): return sorted(k for s, k in self.store if s == space)
    def vault_delete(self, key, space=None): return self.store.pop((space, key), None) is not None
    def vault_spaces(self): return []
    def service(self, name, /, **a): return {"ok": False, "detail": "no OS here", "data": {}}

    def __getattr__(self, name):        # request_*, copy, log, notice ...: accepted, nothing happens
        if name.startswith("__"):
            raise AttributeError(name)
        return lambda *a, **k: []


def player(rnd):
    """A person trying the app out: mostly the moves and the letters the screen offers, sometimes typing a word."""
    queue = []

    def pick(hint):
        if queue:
            return queue.pop(0)
        hints = re.findall(r"(?:^|[\s(\[/,|])([a-zA-Z0-9?+/])(?=[\s)\]:=/,|])", hint)
        ctrl = [f"ctrl-{c.lower()}" for c in re.findall(r"[Cc]trl-([a-zA-Z])", hint) if c.lower() != "q"]
        x = rnd.randrange(100)
        if x < 55:
            return rnd.choices(MOVES, [6, 3, 6, 2, 1, 1, 2, 1])[0]
        if x < 78 and hints + ctrl:
            return rnd.choice(hints + ctrl)
        if x < 92:
            queue.extend(rnd.choice(WORDS))
            return queue.pop(0)
        return rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789 +-*/=.")
    return pick


def hold_the_clock():
    import datetime as dt
    real = dt.datetime

    class Still(real):
        @classmethod
        def now(cls, tz=None): return real.fromtimestamp(NOW, tz)
        @classmethod
        def utcnow(cls): return real.fromtimestamp(NOW, dt.timezone.utc).replace(tzinfo=None)
        @classmethod
        def today(cls): return real.fromtimestamp(NOW)

    class StillDate(dt.date):
        @classmethod
        def today(cls): return dt.date.fromtimestamp(NOW)

    dt.datetime, dt.date = Still, StillDate
    time.time = lambda: NOW
    time.time_ns = lambda: NOW * 1_000_000_000
    time.monotonic = time.perf_counter = lambda: 1000
    time.sleep = lambda s: None
    r_local, r_gm, r_str = time.localtime, time.gmtime, time.strftime
    time.localtime = lambda s=None: r_local(NOW if s is None else s)
    time.gmtime = lambda s=None: r_gm(NOW if s is None else s)
    time.strftime = lambda f, t=None: r_str(f, t or r_local(NOW))


def play(folder, pick, keys):
    """One session with a fresh copy of the app."""
    import kos.sdk
    app = FakeApp(pick, keys)
    kos.sdk.App = lambda *a, **k: app
    for m in [m for m, v in list(sys.modules.items()) if (getattr(v, "__file__", "") or "").startswith(folder)]:
        del sys.modules[m]
    try:
        importlib.import_module("app").main()
    except (Closed, SystemExit):
        pass
    return app


def too_long(*_):
    raise TimeoutError("the app took too long")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("app"), ap.add_argument("out")
    ap.add_argument("--sessions", type=int, default=60)
    ap.add_argument("--keys", type=int, default=40)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    kos = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    folder = os.path.join(kos, "apps", a.app)
    if os.path.dirname(folder) != os.path.join(kos, "apps") or not os.path.isfile(os.path.join(folder, "app.py")):
        sys.exit(f"there is no KOS app called {a.app!r} in apps/")
    out = os.path.realpath(a.out)
    sys.path[:0] = [folder, kos]
    sys.dont_write_bytecode = True
    home = tempfile.TemporaryDirectory(prefix="kos-record-")   # an empty home: nothing of the person's is in reach by name
    os.environ.clear()
    os.environ.update(HOME=home.name, KOS_ROOT=home.name, TZ="UTC", PATH="/usr/bin:/bin", LANG="C.UTF-8")
    time.tzset()
    os.chdir(home.name)
    hold_the_clock()
    signal.signal(signal.SIGALRM, too_long)
    sessions, broken = [], 0
    for i in range(a.sessions):
        random.seed(7)                                          # the app's own dice: the same every session
        signal.alarm(20)
        try:
            app = play(folder, player(random.Random(a.seed * 1000 + i)), a.keys)
        except Exception as e:                                  # the app fell over: say so, keep going
            broken += 1
            why = f"{type(e).__name__}: {e}"
            if broken >= 5 and not sessions:
                sys.exit(f"{a.app} does not run on its own: {why}")
            continue
        finally:
            signal.alarm(0)
        if app.start and app.steps:
            sessions.append({"start": app.start, "steps": app.steps})
    if not sessions:
        sys.exit(f"{a.app} drew no text screen (it may only draw pictures)")
    with open(out, "w", encoding="utf-8") as f:
        for s in sessions:
            f.write(json.dumps(s, ensure_ascii=False) + "\n")
    print(json.dumps({"app": a.app, "sessions": len(sessions), "steps": sum(len(s["steps"]) for s in sessions), "broken": broken}))


if __name__ == "__main__":
    main()
