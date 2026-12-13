"""AI Audit: everything the assistant did, why, which permission let it, and one key to take it back.

One screen with two views of the same list. The list: the assistant's runs and actions, newest first, each marked
"undo" when it can still be put back. Enter on a row opens the why panel: what the OS saw it do, in plain words, the
permission that allowed it (the OS action and the rule: every call, once per run, the OS's own prompt), the files it
created, changed or deleted, and the assistant's own reason - labelled as the assistant's words, which nothing
checks. Press u to undo that action, or U to undo its whole run, newest first.

Everything comes from the OS's ``aiaudit.*`` services (kos/aijournal.py). Each one asks your password in the OS's
own prompt, which this program cannot see or draw over; an undo is refused, with the reason, if the file has
changed since the assistant touched it, so an undo never throws away later work. This app reads and undoes; it
cannot make the assistant do anything. Whole numbers only."""

from kos.sdk import App

TITLE = "AI Audit"
LIST_STATUS = "Up/Down choose   Enter why   u undo   U undo the run   r reload   Esc leaves"
WHY_STATUS = "u undo this   U undo the whole run   Esc back to the list"
ROWS = 14


def plain(text, limit=200):
    """One line of inert text: anything the model or a file name brought in loses its control characters."""
    s = "".join(ch if ch.isprintable() else " " for ch in str(text))
    return " ".join(s.split())[:limit]


def wrap(text, width):
    out, line = [], plain(text, 2000)
    width = max(20, width)
    while len(line) > width:
        cut = line.rfind(" ", 0, width)
        cut = cut if cut > 0 else width
        out.append(line[:cut])
        line = line[cut:].lstrip()
    return out + [line]


def clock(t):
    """Seconds since 1970 (UTC) -> 'YYYY-MM-DD HH:MM', with whole numbers only (days to a civil date)."""
    if type(t) is not int or t < 0:
        return "????-??-?? ??:??"
    days, rest = divmod(t, 86400)
    z = days + 719468
    era, doe = divmod(z, 146097)
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + 3 if mp < 10 else mp - 9
    y = yoe + era * 400 + (1 if m <= 2 else 0)
    return f"{y:04d}-{m:02d}-{d:02d} {rest // 3600:02d}:{rest % 3600 // 60:02d}"


def row_text(r):
    kind = r.get("kind")
    if kind == "run":
        head = "TASK"
    elif kind == "end":
        head = "END "
    elif kind == "undo":
        head = "UNDO"
    else:
        head = plain(r.get("tool", ""), 12)
    mark = "  [undone]" if r.get("undone") else ("  [undo]" if r.get("reversible") else "")
    out = r.get("outcome", "")
    out = "" if out in ("done", "started") or kind == "end" else f" ({plain(out, 10)})"
    return f"#{r.get('id', 0):<5} {clock(r.get('t'))}  {head:<12} {plain(r.get('what', ''), 60)}{out}{mark}"


def list_lines(st, width):
    rows = st["rows"]
    if not rows:
        return ["", "  " + (st["note"] or "The assistant has not done anything yet."), ""]
    top = max(0, min(st["sel"] - ROWS + 1, len(rows) - ROWS)) if st["sel"] >= ROWS else 0
    out = [""]
    for i, r in enumerate(rows[top:top + ROWS]):
        out.append(("> " if i + top == st["sel"] else "  ") + row_text(r)[:max(20, width - 2)])
    out += ["", f"  {len(rows)} shown of {st['total']}"]
    if st["note"]:
        out += [""] + ["  " + l for l in wrap(st["note"], width - 2)]
    return out


def why_lines(st, width):
    d = st["why"] or {}
    out = ["", f"  #{d.get('id', 0)}  {clock(d.get('t'))}", ""]
    for line in d.get("explain") or []:
        out += ["  " + l for l in wrap(line, width - 2)]
    perm = d.get("permission") or {}
    if perm:
        out += ["", f"  Permission: {plain(perm.get('action', ''), 40)} ({plain(perm.get('rule', ''), 10)})"]
    if st["note"]:
        out += [""] + ["  " + l for l in wrap(st["note"], width - 2)]
    return out


def load(app, st):
    st["note"] = "asking the OS: type your password in its prompt"
    r = app.service("aiaudit.list", n=200)
    if not r.get("ok"):
        st["rows"], st["note"] = [], "Not shown: " + plain(r.get("detail", "the OS did not say why"), 120)
        return
    data = r.get("data") or {}
    st["rows"] = [x for x in (data.get("entries") or []) if isinstance(x, dict)]
    st["total"] = data.get("total", len(st["rows"])) if type(data.get("total")) is int else len(st["rows"])
    st["sel"] = min(st["sel"], max(0, len(st["rows"]) - 1))
    st["note"] = ""


def open_why(app, st):
    if not st["rows"]:
        return
    ident = st["rows"][st["sel"]].get("id")
    if type(ident) is not int or ident < 1:
        return
    r = app.service("aiaudit.show", id=ident)
    if r.get("ok"):
        st["why"], st["view"], st["note"] = r.get("data") or {}, "why", ""
    else:
        st["note"] = "Not shown: " + plain(r.get("detail", ""), 120)


def undo(app, st, whole_run):
    target = st["why"] if st["view"] == "why" else (st["rows"][st["sel"]] if st["rows"] else None)
    ident = (target or {}).get("id")
    if type(ident) is not int or ident < 1:
        return
    r = app.service("aiaudit.undo", id=ident, run=whole_run)
    if r.get("ok"):
        done = (r.get("data") or {}).get("undone") or []
        st["note"] = "Put back: " + ", ".join(f"#{i}" for i in done if type(i) is int)
    else:
        st["note"] = "Not undone: " + plain(r.get("detail", "the OS did not say why"), 200)
    keep = st["note"]
    view = st["view"]
    load(app, st)
    st["note"], st["view"] = keep, "list" if view == "list" else "why"
    if view == "why":
        r = app.service("aiaudit.show", id=ident)
        if r.get("ok"):
            st["why"] = r.get("data") or {}


def main():
    app = App(pages=True)          # a system app: its text pages are drawn graphically too
    st = {"rows": [], "total": 0, "sel": 0, "view": "list", "why": None, "note": ""}
    loaded = False
    for ev in app.events():
        cmd = ev["cmd"]
        if cmd == "hello" and not loaded:
            loaded = True
            load(app, st)
        elif cmd == "key":
            k = ev["key"]
            if k == "escape":
                if st["view"] == "why":
                    st["view"], st["note"] = "list", ""
                else:
                    app.exit(0)
                    return
            elif k in ("u", "U"):
                undo(app, st, k == "U")
            elif st["view"] == "list":
                n = len(st["rows"])
                if k == "up" and n:
                    st["sel"] = (st["sel"] - 1) % n
                elif k == "down" and n:
                    st["sel"] = (st["sel"] + 1) % n
                elif k == "enter":
                    open_why(app, st)
                elif k == "r":
                    load(app, st)
        width = app.width - 4 if type(app.width) is int else 76
        if st["view"] == "why":
            app.screen(f"{TITLE}: why", why_lines(st, width), status=WHY_STATUS)
        else:
            app.screen(TITLE, list_lines(st, width), status=LIST_STATUS)
