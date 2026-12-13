"""Search Folders: choose which folders the system search reads. Nothing is searched until you add a folder here.

The list shows the folders searched now, how many files the index holds and when it was last brought up to date.
Press a and type a full path to add a folder (it is indexed at once), f to forget the chosen one (its files leave the
index), i to bring every folder up to date. Each of those is an OS service (``search.add``, ``search.forget``,
``search.refresh``, ``search.status``) that asks your password in the OS's own prompt, which this program cannot see.

The index stays on this computer, sealed under your password (kos/recall.py). Hidden folders, symlinks, files that
look like secrets (keys, .env, passwords) and binary content are never read. Whole numbers only."""

from kos.sdk import App

TITLE = "Search Folders"
STATUS = "Up/Down choose   a add a folder   f forget it   i update the index   Esc leaves"
TYPING = "type the full path   Enter add   Esc cancel"
MAX_PATH = 1024


def plain(text, limit=200):
    s = "".join(ch if ch.isprintable() else " " for ch in str(text))
    return " ".join(s.split())[:limit]


def lines(st, width):
    out = [""]
    if st["roots"]:
        for i, r in enumerate(st["roots"]):
            out.append(("> " if i == st["sel"] else "  ") + plain(r, max(20, width - 2)))
    else:
        out.append("  No folder is searched yet: press a to add one.")
    out += ["", f"  {st['files']} files indexed, {st['words']} different words"]
    if st["typing"] is not None:
        out += ["", "  folder: " + st["typing"][-max(10, width - 12):] + "_"]
    if st["note"]:
        out += ["", "  " + plain(st["note"], max(20, width - 2))]
    return out


def take(st, r, done=""):
    if not r.get("ok"):
        st["note"] = "Not done: " + plain(r.get("detail", "the OS did not say why"), 150)
        return False
    d = r.get("data") or {}
    if isinstance(d.get("roots"), list):
        st["roots"] = [plain(x, MAX_PATH) for x in d["roots"] if isinstance(x, str)]
    for k in ("files", "words"):
        if type(d.get(k)) is int:
            st[k] = d[k]
    if done:
        st["note"] = done + (f": {d['added']} new, {d.get('changed', 0)} changed, {d.get('removed', 0)} gone"
                             if type(d.get("added")) is int else "")
    st["sel"] = min(st["sel"], max(0, len(st["roots"]) - 1))
    return True


def refresh_status(app, st):
    take(st, app.service("search.status"))


def main():
    app = App(pages=True)
    st = {"roots": [], "files": 0, "words": 0, "sel": 0, "typing": None, "note": ""}
    started = False
    for ev in app.events():
        if ev["cmd"] == "hello" and not started:
            started = True
            refresh_status(app, st)
        elif ev["cmd"] == "key":
            k = ev["key"]
            if st["typing"] is not None:
                if k == "escape":
                    st["typing"] = None
                elif k == "enter":
                    path, st["typing"] = st["typing"].strip(), None
                    if path:
                        if take(st, app.service("search.add", path=path), "Added"):
                            refresh_status(app, st)
                elif k == "backspace":
                    st["typing"] = st["typing"][:-1]
                elif len(k) == 1 and k.isprintable() and len(st["typing"]) < MAX_PATH:
                    st["typing"] += k
            elif k == "escape":
                app.exit(0)
                return
            elif k == "a":
                st["typing"], st["note"] = "", ""
            elif k == "f" and st["roots"]:
                if take(st, app.service("search.forget", path=st["roots"][st["sel"]]), "Forgotten"):
                    refresh_status(app, st)
            elif k == "i":
                if take(st, app.service("search.refresh"), "Up to date"):
                    refresh_status(app, st)
            elif k == "up" and st["roots"]:
                st["sel"] = (st["sel"] - 1) % len(st["roots"])
            elif k == "down" and st["roots"]:
                st["sel"] = (st["sel"] + 1) % len(st["roots"])
        width = app.width - 4 if type(app.width) is int else 76
        app.screen(TITLE, lines(st, width), status=TYPING if st["typing"] is not None else STATUS)
