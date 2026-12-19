"""The desktop: the wallpaper, a menu bar along the top (status icons and the clock), an icon for every
installed app, and a bar along the bottom (Start, then what is open). It draws one screen and asks the OS for everything else (``request apps``, ``open``,
``focus``); it never opens a device and never reaches the search popup itself: the Windows key is the
OS's, and Start asks the OS to switch to it like any other running app.

Keys: arrows choose an icon, enter opens it, s Start (search), l App Library, r refresh.
Click an icon to choose it, click it again to open it. Click Start or a chip on the bar to switch.
Click an icon on the top bar to open the app it stands for (or switch to it when it is already open).

The top bar's icons are launchers, not live readings: the desktop never opens a device, so it cannot know the
signal or the charge. Wi-Fi and battery are drawn in a neutral colour; the speaker is drawn muted because KOS gives
apps no audio device. The clock is the one live thing on it, read from the time the OS gives every app."""

import time

from kos.sdk import App, Canvas

SYSTEM = ("desktop", "taskbar", "app-library", "search")
LIBRARY, SEARCH, HOME = "app-library", "search", "desktop"
CELL_W, CELL_H, MARGIN, ICON = 88, 90, 16, 48
HEADER = 34                      # the top bar plus a gap: the icon grid starts here
TOP_H, SLOT_W, GLYPH = 24, 26, 14
# The top bar, right to left from the clock: (key, app it opens, what the tooltip says). "search" is the
# desktop's own popup (switched to, never opened); the rest are ordinary installed apps.
TRAY = (("battery", "battery-and-power", "BATTERY AND POWER"),
        ("wifi", "network-and-wireless", "NETWORK AND WI-FI"),
        ("sound", "voice-and-speech", "SOUND (NO AUDIO DEVICE YET)"),
        ("bell", "reminders", "REMINDERS"),
        ("settings", "device-settings", "SETTINGS"),
        ("assistant", "ai-assistant", "AI ASSISTANT"),
        ("search", "search", "SEARCH"))
CLOCK_APP = "clock"
MUTED = "#e0707a"                # the cross on the speaker: no audio device
# Unit circle in thousandths, every 22.5 degrees from pointing right, going clockwise on screen (y grows down).
RING = ((1000, 0), (924, 383), (707, 707), (383, 924), (0, 1000), (-383, 924), (-707, 707), (-924, 383),
        (-1000, 0), (-924, -383), (-707, -707), (-383, -924), (0, -1000), (383, -924), (707, -707), (924, -383))
DAYS = ("MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN")
MONTHS = ("JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC")
BAR_H, START_W, CHIP_W, CHIP_H, PAD, TRAY_W = 34, 80, 104, 24, 8, 84
BAR_PAD = (BAR_H - CHIP_H) // 2
BACKGROUND, BAR, ACCENT = "#101820", "#12233a", "#2f6db5"
PALETTE = ["#c04040", "#40a060", "#4070c0", "#c09030", "#8050b0", "#30a0a0", "#b05080", "#708030"]
# How much of each corner a rounded rectangle cuts away, row by row from its edge (whole pixels, no curves).
ICON_OPS = 4000     # stop adding icons past this many draw ops: the protocol allows 5000 a frame, and the bar needs room
CORNERS = {2: [2, 1], 3: [3, 1, 1], 4: [4, 2, 1, 1], 6: [6, 4, 3, 2, 1, 1]}


def rgb(color):
    return int(color[1:3], 16), int(color[3:5], 16), int(color[5:7], 16)


def hexed(r, g, b):
    return "#" + "".join(f"{max(0, min(255, v)):02x}" for v in (r, g, b))


def shade(color, amount):
    """The colour lightened (amount > 0) or darkened (amount < 0) by that many steps of 255."""
    r, g, b = rgb(color)
    return hexed(r + amount, g + amount, b + amount)


def mix(a, b, part, whole=100):
    """`part` out of `whole` of colour b blended into colour a, in whole numbers."""
    (ar, ag, ab), (br, bg, bb) = rgb(a), rgb(b)
    keep = whole - part
    return hexed((ar * keep + br * part) // whole, (ag * keep + bg * part) // whole, (ab * keep + bb * part) // whole)


def rrect(c, x, y, w, h, r, color):
    """A filled rectangle with rounded corners, drawn as the middle plus one thin strip per corner row."""
    cuts = CORNERS.get(r, [])
    if not cuts or w < 2 * r or h < 2 * r:
        c.rect(x, y, w, h, color)
        return
    c.rect(x, y + len(cuts), w, h - 2 * len(cuts), color)
    for i, cut in enumerate(cuts):
        c.rect(x + cut, y + i, w - 2 * cut, 1, color)
        c.rect(x + cut, y + h - 1 - i, w - 2 * cut, 1, color)


def label_text(c, x, y, s, color, shadow):
    """Text with a one pixel drop shadow so it stays readable on any wallpaper."""
    c.text(x + 1, y + 1, s, shadow)
    c.text(x, y, s, color)


def valid_color(text):
    """A colour the wallpaper app stored, only if it is exactly #rrggbb: another app's data is never trusted."""
    ok = isinstance(text, str) and len(text) == 7 and text[0] == "#"
    return text.lower() if ok and all(ch in "0123456789abcdefABCDEF" for ch in text[1:]) else None


def short(name):
    """The part of an app's name people read: store.notes shows as NOTES."""
    return name.rsplit(".", 1)[-1] or name


def icon_color(name):
    return PALETTE[sum(ord(ch) for ch in short(name)) % len(PALETTE)]


def icons(installed):
    """What sits on the desktop: the App Library first, then every installed app that is not part of the desktop."""
    rest = sorted((a for a in installed if a["name"] not in SYSTEM), key=lambda a: a["name"])
    return [{"name": LIBRARY, "label": "LIBRARY", "modes": ["tui", "graphical"]}] + rest


def running(open_list):
    return [i for i in open_list if i["name"] not in SYSTEM and i["status"] == "running"]


def find(open_list, name):
    return next((i for i in open_list if i["name"] == name and i["status"] == "running"), None)


def columns(width):
    return max(1, (width - MARGIN) // CELL_W)


def rows_shown(height):
    return max(1, (height - BAR_H - HEADER) // CELL_H)


def scroll_to(top, sel, width, height):
    """The first visible row, moved just far enough that the selected icon's row is on screen."""
    row, shown = sel // columns(width), rows_shown(height)
    return row if row < top else (row - shown + 1 if row >= top + shown else top)


def cell_xy(n, width):
    per = columns(width)
    return MARGIN + (n % per) * CELL_W, HEADER + (n // per) * CELL_H


def icon_at(x, y, width, count, top=0):
    """Index of the icon under (x, y), or None. `top` is the first visible row."""
    col, row = (x - MARGIN) // CELL_W, (y - HEADER) // CELL_H + top
    if x < MARGIN or y < HEADER or col >= columns(width):
        return None
    n = row * columns(width) + col
    return n if 0 <= n < count else None


def chips(width, open_list):
    """(x, y, w, h, label, id) for every running app on the bar, to the right of Start."""
    out, x = [], PAD + START_W + 10
    for inst in running(open_list):
        if x + CHIP_W > width - TRAY_W - PAD:
            break
        out.append((x, 0, CHIP_W, CHIP_H, short(inst["name"])[:12].upper(), inst["id"]))
        x += CHIP_W + 6
    return out


def label_of(entry):
    return entry.get("label") or short(entry["name"]).upper()


def mode_for(entry, graphical):
    modes = entry.get("modes", ["tui"])
    return "graphical" if graphical and "graphical" in modes else ("tui" if "tui" in modes else modes[0])


def wallpaper(c, w, h, base):
    """A soft vertical gradient: a little darker at the top, a little lighter toward the taskbar."""
    top, low, band = shade(base, -8), shade(base, 22), max(6, h // 80)
    rows = max(1, h // band)
    for i in range(rows + 1):
        c.rect(0, i * band, w, band, mix(top, low, i, rows))


def draw_icon(c, entry, x, y, selected, base):
    tile = icon_color(entry["name"])
    ix, iy = x + (CELL_W - 4 - ICON) // 2, y + 8
    if selected:
        rrect(c, x, y, CELL_W - 4, CELL_H - 4, 6, ACCENT)
        rrect(c, x + 1, y + 1, CELL_W - 6, CELL_H - 6, 6, mix(base, "#ffffff", 14))
    rrect(c, ix + 2, iy + 4, ICON, ICON, 6, mix(base, "#000000", 45))          # shadow
    rrect(c, ix, iy, ICON, ICON, 6, shade(tile, -34))                           # rim
    rrect(c, ix + 1, iy + 1, ICON - 2, ICON - 2, 6, tile)                       # body
    rrect(c, ix + 1, iy + 1, ICON - 2, (ICON - 2) // 2, 6, shade(tile, 16))     # gloss on the upper half
    c.rect(ix + 7, iy + 2, ICON - 14, 1, shade(tile, 70))                       # highlight line
    letter = label_of(entry)[0]
    gx, gy = ix + (ICON - 15) // 2, iy + (ICON - 21) // 2
    c.text(gx + 1, gy + 2, letter, shade(tile, -60), 3)
    c.text(gx, gy + 1, letter, "#ffffff", 3)
    name = label_of(entry)[:11]
    label_text(c, x + (CELL_W - 4 - 6 * len(name)) // 2, iy + ICON + 10, name,
               "#ffffff" if selected else "#d5e0f0", mix(base, "#000000", 70))


def draw_bar(c, w, h, st):
    by = h - BAR_H
    c.rect(0, by, w, BAR_H, BAR)
    c.rect(0, by, w, 1, mix(BAR, ACCENT, 60))                                   # lit top edge
    sx, sy = PAD, by + BAR_PAD
    rrect(c, sx, sy, START_W, CHIP_H, 4, shade(ACCENT, -30))
    rrect(c, sx + 1, sy + 1, START_W - 2, CHIP_H - 2, 4, ACCENT)
    rrect(c, sx + 1, sy + 1, START_W - 2, (CHIP_H - 2) // 2, 4, shade(ACCENT, 14))
    for i, tint in enumerate(("#ff7a6b", "#6bd48a", "#6bb3ff", "#ffd36b")):    # four panes: the Start mark
        c.rect(sx + 8 + (i % 2) * 6, sy + 6 + (i // 2) * 6, 5, 5, tint)
    c.text(sx + 24, sy + 9, "START", "#ffffff")
    for x, _, cw, ch, label, _id in chips(w, st["open"]):
        rrect(c, x, by + BAR_PAD, cw, ch, 4, "#2c4d7c")
        rrect(c, x + 1, by + BAR_PAD + 1, cw - 2, ch - 2, 4, "#1e3a62")
        c.rect(x + 10, by + BAR_PAD + ch - 3, cw - 20, 2, "#6bb3ff")            # open marker
        c.rect(x + 8, by + BAR_PAD + 9, 5, 5, "#6bd48a")                        # status dot
        c.text(x + 18, by + BAR_PAD + 8, label, "#eaf2ff")
    run = len(running(st["open"]))
    tx = w - TRAY_W - PAD
    rrect(c, tx, by + BAR_PAD, TRAY_W, CHIP_H, 4, "#0b1626")
    tray = "KOS" if not run else f"{run} OPEN"
    c.text(tx + (TRAY_W - 6 * len(tray)) // 2, by + BAR_PAD + 8, tray, "#8fb4e8")


# --- the top bar -------------------------------------------------------------------------------------

def now_parts(seconds=None):
    """(clock text, date text, minute stamp) for the local time: whole seconds, so no decimal is ever made."""
    t = time.localtime(time.time_ns() // 1000000000 if seconds is None else seconds)
    return (f"{t.tm_hour:02d}:{t.tm_min:02d}", f"{DAYS[t.tm_wday]} {t.tm_mday} {MONTHS[t.tm_mon - 1]}",
            (t.tm_yday, t.tm_hour, t.tm_min))


def clock_text(parts):
    return f"{parts[1]}  {parts[0]}"


def tray_slots(width, parts):
    """(x, y, w, h, key, app, tooltip) for everything clickable on the top bar: the clock at the far right, then
    the icons leftward in TRAY order. Nothing is placed left of the middle, so a narrow screen just shows fewer."""
    text = clock_text(parts)
    cw = 6 * len(text) + 16
    x = width - PAD - cw
    out = [(x, 0, cw, TOP_H, "clock", CLOCK_APP, "CLOCK AND ALARMS")]
    for key, target, tip in TRAY:
        x -= SLOT_W
        if x < width // 2:
            break
        out.append((x, 0, SLOT_W, TOP_H, key, target, tip))
    return out


def slot_at(x, y, width, parts):
    """The top bar slot under (x, y), or None."""
    return next((s for s in tray_slots(width, parts) if s[0] <= x < s[0] + s[2] and s[1] <= y < s[1] + s[3]), None)


def on_ring(cx, cy, r, i):
    dx, dy = RING[i % 16]
    def scaled(v):
        return (v * r + 500) // 1000 if v >= 0 else -((-v * r + 500) // 1000)
    return cx + scaled(dx), cy + scaled(dy)


def arc(c, cx, cy, r, first, last, color):
    """An arc of radius r through RING points first..last (inclusive), as straight segments."""
    for i in range(first, last):
        (x0, y0), (x1, y1) = on_ring(cx, cy, r, i), on_ring(cx, cy, r, i + 1)
        c.line(x0, y0, x1, y1, color)


def glyph(c, key, x, y, color, dim):
    """One original 14x14 top bar icon with its top left corner at (x, y), drawn from rects and lines only."""
    if key == "search":                                         # a lens and its handle
        arc(c, x + 5, y + 5, 4, 0, 16, color)
        arc(c, x + 5, y + 5, 5, 0, 16, color)
        c.line(x + 9, y + 9, x + 13, y + 13, color)
        c.line(x + 9, y + 10, x + 12, y + 13, color)
        c.line(x + 10, y + 9, x + 13, y + 12, color)
    elif key == "assistant":                                    # a four-point spark and a small one
        c.rect(x + 6, y + 1, 2, 12, color)
        c.rect(x + 1, y + 6, 12, 2, color)
        c.rect(x + 5, y + 4, 4, 6, color)
        c.rect(x + 4, y + 5, 6, 4, color)
        c.rect(x + 12, y, 1, 3, color)
        c.rect(x + 11, y + 1, 3, 1, color)
    elif key == "settings":                                     # a gear: eight teeth round a ring
        for i in range(0, 16, 2):
            tx, ty = on_ring(x + 7, y + 7, 6, i)
            c.rect(tx - 1, ty - 1, 2, 2, color)
        arc(c, x + 7, y + 7, 4, 0, 16, color)
        arc(c, x + 7, y + 7, 5, 0, 16, color)
        c.rect(x + 6, y + 6, 2, 2, color)
    elif key == "bell":                                         # a bell: dome, flared rim, clapper
        c.rect(x + 6, y, 2, 2, color)
        c.rect(x + 4, y + 2, 6, 2, color)
        c.rect(x + 3, y + 4, 8, 4, color)
        c.rect(x + 2, y + 8, 10, 2, color)
        c.rect(x + 1, y + 10, 12, 1, color)
        c.rect(x + 6, y + 12, 2, 2, color)
    elif key == "sound":                                        # a speaker, crossed out: KOS has no audio for apps
        c.rect(x, y + 5, 3, 4, color)
        for i in range(4):
            c.rect(x + 3 + i, y + 4 - i, 1, 6 + 2 * i, color)
        c.line(x + 9, y + 4, x + 13, y + 9, MUTED)
        c.line(x + 9, y + 9, x + 13, y + 4, MUTED)
    elif key == "wifi":                                         # three arcs over a dot
        for r in (4, 8, 12):
            arc(c, x + 7, y + 13, r, 10, 14, color)
            arc(c, x + 7, y + 12, r, 10, 14, color)
        c.rect(x + 6, y + 11, 3, 3, color)
    elif key == "battery":                                      # an outline, its cap, a neutral fill (no reading)
        c.rect(x, y + 3, 12, 8, color)
        c.rect(x + 1, y + 4, 10, 6, dim)
        c.rect(x + 2, y + 5, 8, 4, color)
        c.rect(x + 12, y + 5, 2, 4, color)


def draw_top_bar(c, w, st, base):
    parts = st.get("now") or now_parts()
    top = mix(base, "#000000", 55)
    c.rect(0, 0, w, TOP_H, top)
    c.rect(0, TOP_H, w, 1, mix(top, "#ffffff", 12))
    for i, tint in enumerate(("#ff7a6b", "#6bd48a", "#6bb3ff", "#ffd36b")):    # the Start mark, small
        c.rect(MARGIN + (i % 2) * 5, 7 + (i // 2) * 5, 4, 4, tint)
    label_text(c, MARGIN + 16, 9, "KOS", "#ffffff", mix(top, "#000000", 60))
    c.text(MARGIN + 40, 9, "DESKTOP", mix(top, "#ffffff", 55))
    count = f"{len(icons(st['installed'])) - 1} APPS"
    c.text(MARGIN + 92, 9, count, mix(top, "#ffffff", 35))
    color, dim = "#e6eefa", top
    hover = st.get("hover")
    for x, y, sw, sh, key, _target, tip in tray_slots(w, parts):
        if key == hover:
            rrect(c, x + 1, y + 3, sw - 2, sh - 6, 3, mix(top, "#ffffff", 22))
        if key == "clock":
            c.text(x + 8, y + 9, clock_text(parts), color)
        else:
            glyph(c, key, x + (sw - GLYPH) // 2, y + (sh - GLYPH) // 2, color, mix(top, "#ffffff", 22) if key == hover else dim)
            if key == hover:
                tw = 6 * len(tip) + 14
                tx = max(PAD, min(x + sw // 2 - tw // 2, w - PAD - tw))
                rrect(c, tx, TOP_H + 4, tw, 18, 3, mix(top, "#ffffff", 30))
                rrect(c, tx + 1, TOP_H + 5, tw - 2, 16, 3, top)
                c.text(tx + 7, TOP_H + 10, tip, color)


def draw_graphical(app, st):
    w, h = app.width, app.height
    base = st["background"]
    c = Canvas().clear(base)
    wallpaper(c, w, h, base)
    items = icons(st["installed"])
    per, top = columns(w), st.get("top", 0)
    for i, entry in enumerate(items[top * per:]):
        x, y = cell_xy(i, w)
        if y + CELL_H > h - BAR_H or len(c.ops) > ICON_OPS:
            break
        draw_icon(c, entry, x, y, top * per + i == st["sel"], base)
    total = (len(items) + per - 1) // per
    if total > rows_shown(h):                                                   # a scroll bar on the right edge
        track = h - BAR_H - HEADER - 8
        thumb = max(12, track * rows_shown(h) // total)
        c.rect(w - 6, HEADER, 3, track, mix(base, "#ffffff", 10))
        c.rect(w - 6, HEADER + (track - thumb) * top // max(1, total - rows_shown(h)), 3, thumb, mix(base, "#ffffff", 45))
    draw_bar(c, w, h, st)
    draw_top_bar(c, w, st, base)
    if st["note"]:
        note = st["note"][:60].upper()
        nw = 6 * len(note) + 20
        nx, ny = (w - nw) // 2, h - BAR_H - 30
        rrect(c, nx, ny, nw, 22, 4, "#ffcc00")
        rrect(c, nx + 1, ny + 1, nw - 2, 20, 4, "#1b1b2f")
        c.text(nx + 10, ny + 7, note, "#ffcc00")
    app.present(c)


def tui_lines(st):
    lines = ["", "  Desktop" + " " * 20 + clock_text(st.get("now") or now_parts()), ""]
    for n, entry in enumerate(icons(st["installed"])):
        lines.append(f"  {'>' if n == st['sel'] else ' '} {label_of(entry):<16} {entry.get('version', '')}")
    run = running(st["open"])
    lines += ["", "  Open: " + (", ".join(i["name"] for i in run) or "nothing"), "",
              "  arrows choose  enter open  s search (Start)  l library  r refresh"]
    if st["note"]:
        lines += ["", "  " + st["note"]]
    return lines


def main():
    app = App()
    st = {"installed": [], "open": [], "sel": 0, "top": 0, "note": "", "background": BACKGROUND,
          "hover": None, "now": now_parts()}

    def focus(name):
        inst = find(st["open"], name)
        if inst:
            app.request_focus(inst["id"])
        else:
            st["note"] = f"{name} is not open"

    def open_tray(target, tip):
        """A top bar icon: the search popup is switched to; another app is switched to when open, else opened."""
        if target == SEARCH:
            focus(SEARCH)
            return
        inst = find(st["open"], target)
        entry = next((a for a in st["installed"] if a["name"] == target), None)
        if inst:
            app.request_focus(inst["id"])
        elif entry:
            st["note"] = "opening - type your password in the OS prompt"
            app.request_open(target, mode_for(entry, app.mode == "graphical"))
        else:
            st["note"] = f"{tip.split(' (')[0].lower()} needs the {target} app: install it first"

    def open_entry(n):
        items = icons(st["installed"])
        if not 0 <= n < len(items):
            return
        entry = items[n]
        if entry["name"] == LIBRARY:
            focus(LIBRARY)
        else:
            st["note"] = "opening - type your password in the OS prompt"
            app.request_open(entry["name"], mode_for(entry, app.mode == "graphical"))

    for ev in app.events():
        cmd = ev["cmd"]
        before = st["now"]
        st["now"] = now_parts()
        count = len(icons(st["installed"]))
        if cmd == "hello":
            st["background"] = valid_color(app.vault_get("color", space="wallpaper")) or BACKGROUND
            app.request_apps()
        elif cmd == "apps":
            st["installed"], st["open"] = ev["installed"], ev["open"]
            st["sel"] = min(st["sel"], max(0, len(icons(st["installed"])) - 1))
            if app.mode == "graphical":
                st["top"] = scroll_to(min(st["top"], st["sel"] // columns(app.width)), st["sel"], app.width, app.height)
        elif cmd == "result":
            if ev["action"] == "open" and ev.get("ok"):
                st["note"] = ""
                app.request_focus(ev["id"])
            elif not ev.get("ok"):
                st["note"] = "not done: " + ev.get("detail", "")
            if ev["action"] == "open":
                app.request_apps()
        elif cmd == "key":
            k = ev["key"]
            per = columns(app.width) if app.mode == "graphical" else 1
            if k == "left" and count:
                st["sel"] = (st["sel"] - 1) % count
            elif k == "right" and count:
                st["sel"] = (st["sel"] + 1) % count
            elif k == "up" and count:
                st["sel"] = (st["sel"] - per) % count
            elif k == "down" and count:
                st["sel"] = (st["sel"] + per) % count
            elif k == "enter":
                open_entry(st["sel"])
            elif k == "s":
                focus(SEARCH)
            elif k == "l":
                focus(LIBRARY)
            elif k == "r":
                app.request_apps()
            if app.mode == "graphical":
                st["top"] = scroll_to(st["top"], st["sel"], app.width, app.height)
        elif cmd == "button" and ev["pressed"] and ev["button"] == "left" and app.mode == "graphical":
            x, y = ev["x"], ev["y"]
            by = app.height - BAR_H
            slot = slot_at(x, y, app.width, st["now"]) if y < TOP_H else None
            if slot:
                open_tray(slot[5], slot[6])
            elif y >= by:
                if PAD <= x < PAD + START_W:
                    focus(SEARCH)
                for cx, _, cw, ch, _label, ident in chips(app.width, st["open"]):
                    if cx <= x < cx + cw and by + BAR_PAD <= y < by + BAR_PAD + ch:
                        app.request_focus(ident)
            else:
                n = icon_at(x, y, app.width, count, st["top"])
                if n is not None:
                    if n == st["sel"]:
                        open_entry(n)
                    st["sel"] = n
        if cmd == "pointer":
            # Pointer moves redraw only when they change what the top bar shows: the hovered icon, or the minute.
            slot = slot_at(ev["x"], ev["y"], app.width, st["now"]) if app.mode == "graphical" else None
            hover = slot[4] if slot else None
            if hover == st["hover"] and before[2] == st["now"][2]:
                continue
            st["hover"] = hover
        if app.mode == "graphical":
            draw_graphical(app, st)
        else:
            app.screen("Desktop", tui_lines(st), status="enter: open | s: search | l: library")
