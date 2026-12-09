#!/usr/bin/env python3
"""Run each generated apps/NAME next to the shared kos/office version with the same scripted keys.

    python3 suite/verify.py [NAME ...]     one line per app: same, different (first difference) or error

The harness is a fake ``App`` (what ``kos.sdk.App`` gives an app) that feeds keys and records every screen.
An app that shows "Internal error" (the loop catches an exception and shows it) counts as an error.
"Different" is usually a number shown as ``3`` instead of ``3.0``; the report prints the first line that
differs so it can be judged. Used by ``tests/test_split_apps.py`` too."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

GRAPHICAL = [[], ["down", "enter"], [{"cmd": "pointer", "x": 120, "y": 60, "buttons": 0}, {"cmd": "button", "x": 120, "y": 60, "button": "left", "down": True},
                                     {"cmd": "pointer", "x": 200, "y": 90, "buttons": 1}, {"cmd": "button", "x": 200, "y": 90, "button": "left", "down": False}],
             ["t", "enter", "p", "r"]]
SCRIPTS = [
    [],
    ["down", "enter"],
    ["enter", "enter"],
    ["n"],
    ["n", "a", "b", "c", "enter", "down", "enter"],
    ["a", "b", "c", "enter", "escape", "down", "enter", "escape"],
    ["t"],
    ["1", "2", "+", "3", "enter", "enter"],
]


class FakeApp:
    """The parts of kos.sdk.App the suite's AppHost uses."""
    width, height, vault_error = 80, 22, ""

    def __init__(self, keys, mode="tui"):
        self.keys, self.frames, self.exited, self.store, self.mode = list(keys), [], None, {}, mode

    def events(self):
        yield {"cmd": "hello"}
        for k in self.keys:
            if isinstance(k, dict):
                yield k
                continue
            for c in ([k] if len(k) == 1 or k in ("enter", "escape", "down", "up", "left", "right", "tab", "backspace") or k.startswith("ctrl-") else list(k)):
                yield {"cmd": "key", "key": c}

    def screen(self, title, lines, status=""): self.frames.append([title, list(lines), status])
    def present(self, canvas): self.frames.append(["canvas", json.dumps(canvas.ops)[:4000], ""])
    def vault_get(self, key, space=None): return self.store.get((space, key))
    def vault_put(self, key, value, space=None): self.store[(space, key)] = value; return True
    def vault_keys(self, space=None): return sorted(k for s, k in self.store if s == space)
    def vault_delete(self, key, space=None): return self.store.pop((space, key), None) is not None
    def vault_spaces(self): return []
    def service(self, name, /, **a): return {"ok": False, "detail": "no OS here", "data": {}}
    def request_open(self, *a): pass
    def request_address(self, *a): pass
    def exit(self, code=0): self.exited = code


def run_old(entry, keys, pack="", mode="tui"):
    from kos.office import ui
    from kos.office.launch import entry as launch
    app = FakeApp(keys, mode)
    real = ui.AppHost
    import kos.sdk
    orig = kos.sdk.App
    kos.sdk.App = lambda **kw: app
    try:
        launch(entry.name, pack)
    finally:
        kos.sdk.App = orig
    return app.frames


def run_new(name, keys, mode="tui"):
    folder = ROOT / "apps" / name
    for m in [m for m in list(sys.modules) if (getattr(sys.modules[m], "__file__", "") or "").startswith(str(folder))]:
        del sys.modules[m]
    sys.path.insert(0, str(folder))
    try:
        import kos.sdk
        app = FakeApp(keys, mode)
        orig = kos.sdk.App
        kos.sdk.App = lambda **kw: app
        try:
            for stale in ("app", "ui", "qnum"):
                sys.modules.pop(stale, None)
            mod = importlib.import_module("app")
            mod.main()
        finally:
            kos.sdk.App = orig
        return app.frames
    finally:
        sys.path.remove(str(folder))
        for stale in [m for m in list(sys.modules) if (getattr(sys.modules[m], "__file__", "") or "").startswith(str(folder))] + ["app"]:
            sys.modules.pop(stale, None)


def errors(frames) -> list:
    return [f[1][0] for f in frames if f[0] == "Internal error" or (f[1] and isinstance(f[1], list) and f[0].endswith("Internal error"))]


def compare(entry, name, pack="", mode="tui"):
    """-> (verdict, detail)."""
    worst = ("same", "")
    for keys in (SCRIPTS if mode == "tui" else GRAPHICAL):
        try:
            old = run_old(entry, keys, pack, mode)
        except Exception as e:
            old = [["ERR", [f"{type(e).__name__}: {e}"], ""]]
        try:
            new = run_new(name, keys, mode)
        except Exception as e:
            return "crash", f"{keys}: {type(e).__name__}: {e}"
        if errors(new) and not errors(old):
            return "error", f"{keys}: {errors(new)[0]}"
        if old != new:
            for a, b in zip(old, new):
                if a != b:
                    la = a[1] if isinstance(a[1], list) else [a[1]]
                    lb = b[1] if isinstance(b[1], list) else [b[1]]
                    d = next(((x, y) for x, y in zip(la, lb) if x != y), (len(la), len(lb)))
                    worst = ("different", f"{keys}: {d[0]!r} -> {d[1]!r}"[:240])
                    break
            else:
                worst = ("different", f"{keys}: {len(old)} frames became {len(new)}")
    return worst


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "suite"))
    import split
    want = set(sys.argv[1:])
    tally = {}
    for e, home, i, n in split.all_entries():
        if want and e.name not in want or not (ROOT / "apps" / e.name).is_dir():
            continue
        for mode in ("tui", "graphical") if e.graphical else ("tui",):
            verdict, detail = compare(e, e.name, "" if home == "catalog" else home, mode)
            tally[verdict] = tally.get(verdict, 0) + 1
            print(f"{verdict:9} {e.name} [{mode}]  {detail}")
    print(tally)
