"""The desktop, in the Mac's look: the wallpaper, a menu bar along the top (status icons and the clock), an icon for
every installed app, and the Dock at the bottom (the App Library, search, the apps used most, then what else is open).
It draws one screen and asks the OS for everything else (``request apps``, ``open``, ``focus``); it never opens a
device and never reaches the search popup itself: the Windows key is the OS's, and the Dock's lens asks the OS to
switch to it like any other running app.

Keys: arrows choose an icon, enter opens it, s search, l App Library, r refresh.
Click an icon to choose it, click it again to open it. Click an icon on the Dock to open its app, or to
switch to it when it is open: a dot under it says that it is.
Click an icon on the top bar to open the app it stands for (or switch to it when it is already open).

The top bar's icons are launchers, not live readings: the desktop never opens a device, so it cannot know the
signal or the charge. Wi-Fi and battery are drawn in a neutral colour; the speaker is drawn muted because KOS gives
apps no audio device. The clock is the one live thing on it, read from the time the OS gives every app."""

import time

from kos.sdk import App, Canvas, look

mix = look.mix
SYSTEM = ("desktop", "taskbar", "app-library", "search")
LIBRARY, SEARCH, HOME = "app-library", "search", "desktop"
CELL_W, CELL_H, MARGIN, ICON = 88, 90, 16, 48
HEADER = 34                      # the top bar plus a gap: the icon grid starts here
TOP_H, SLOT_W, GLYPH = 24, 26, 14
# The top bar, right to left from the clock: (key, app it opens, what the tooltip says). "search" is the
# desktop's own popup (switched to, never opened); the rest are ordinary installed apps.
TRAY = (("battery", "battery-and-power", "Battery and power"),
        ("wifi", "network-and-wireless", "Network and Wi-Fi"),
        ("sound", "voice-and-speech", "Sound (no audio device yet)"),
        ("bell", "reminders", "Reminders"),
        ("settings", "device-settings", "Settings"),
        ("assistant", "ai-assistant", "AI assistant"),
        ("search", "search", "Search"))
CLOCK_APP = "clock"
MUTED = "#e0707a"                # the cross on the speaker: no audio device
# Unit circle in thousandths, every 22.5 degrees from pointing right, going clockwise on screen (y grows down).
RING = ((1000, 0), (924, 383), (707, 707), (383, 924), (0, 1000), (-383, 924), (-707, 707), (-924, 383),
        (-1000, 0), (-924, -383), (-707, -707), (-383, -924), (0, -1000), (383, -924), (707, -707), (924, -383))
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
PAD = 8
# The Dock: a panel DOCK_H high, DOCK_GAP above the bottom edge, with one slot for each icon. BAR_H is all it takes.
DOCK_ICON, DOCK_BIG, DOCK_SLOT, DOCK_H, DOCK_GAP, DOCK_RULE = 32, 40, 40, 44, 4, 9
BAR_H = DOCK_H + DOCK_GAP + 4
DOCK_MOST = 24                   # icons on the Dock: the frame has to hold the desktop as well
PINNED = ("files", "web-browser", "email-client", "calendar-manager", "journal", "calculator", "terminal", "device-settings")
# The wallpaper until the owner picks a colour: (how far down in percent, colour). Dark enough for white words all the way.
DUSK = ((0, "#16225c"), (40, "#46358c"), (72, "#8f3d86"), (100, "#b9565c"))
ACCENT = look.ACCENT
PALETTE = ["#e0443e", "#2fa84f", "#2f7be0", "#e08a1e", "#8e4ec6", "#1f9fae", "#d8437c", "#6a7a2c"]
ICON_OPS = 4000     # stop adding icons past this many draw ops: the protocol allows 5000 a frame, and the Dock needs room
LETTERS = ("ai", "api", "crm", "erp", "ocr", "pdf", "sql", "tv", "vr")      # words said letter by letter
SMOOTH_ICONS = 16   # up to this many icons get smooth edges; more would not fit in a frame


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
    return PICTURES.get(short(name), (None, None))[1] or PALETTE[sum(ord(ch) for ch in short(name)) % len(PALETTE)]


def nice(name):
    """An app's name as people write it: device-settings is Device settings."""
    text = " ".join(w.upper() if w in LETTERS else w for w in short(name).replace("_", "-").split("-"))
    return text[:1].upper() + text[1:]


def icons(installed):
    """What sits on the desktop: the App Library first, then every installed app that is not part of the desktop."""
    rest = sorted((a for a in installed if a["name"] not in SYSTEM), key=lambda a: a["name"])
    return [{"name": LIBRARY, "label": "App Library", "modes": ["tui", "graphical"]}] + rest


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


def dock(width, installed, open_list):
    """What is on the Dock, left to right: [(x of the slot, app, its instance when it is open)], and the x of the line
    between the apps that are always there and those that are only open (None without the latter)."""
    have = {a["name"] for a in installed}
    fixed = [LIBRARY, SEARCH] + [n for n in PINNED if n in have]
    more = []
    for inst in running(open_list):
        if inst["name"] not in fixed and inst["name"] not in more:
            more.append(inst["name"])
    room = max(2, min(DOCK_MOST, (width - 2 * PAD - DOCK_RULE - 8) // DOCK_SLOT))
    more = more[:max(0, room - 2)]                              # what is open comes first when there is little room
    fixed = fixed[:room - len(more)]
    x = (width - dock_width(len(fixed), len(more))) // 2 + 4
    out = [(x + i * DOCK_SLOT, n, find(open_list, n)) for i, n in enumerate(fixed)]
    line = x + len(fixed) * DOCK_SLOT + DOCK_RULE // 2 if more else None
    x += len(fixed) * DOCK_SLOT + DOCK_RULE
    return out + [(x + i * DOCK_SLOT, n, find(open_list, n)) for i, n in enumerate(more)], line


def dock_width(fixed, more):
    return (fixed + more) * DOCK_SLOT + 8 + (DOCK_RULE if more else 0)


def dock_at(x, y, width, height, installed, open_list):
    """The app whose Dock icon is under (x, y), or None."""
    if not height - DOCK_GAP - DOCK_H <= y < height - DOCK_GAP:
        return None
    return next((n for sx, n, _ in dock(width, installed, open_list)[0] if sx <= x < sx + DOCK_SLOT), None)


def label_of(entry):
    return entry.get("label") or nice(entry["name"])


def mode_for(entry, graphical):
    modes = entry.get("modes", ["tui"])
    return "graphical" if graphical and "graphical" in modes else ("tui" if "tui" in modes else modes[0])


def wall(y, h, base):
    """The wallpaper's colour at row y: the evening sky, or the owner's own colour, a little lighter further down."""
    stops = DUSK if base is None else ((0, mix(base, "#000000", 12)), (100, mix(base, "#ffffff", 14)))
    at = max(0, min(100 * h, 100 * y))
    for (a, one), (b, two) in zip(stops, stops[1:]):
        if at <= b * h:
            return mix(one, two, at - a * h, max(1, (b - a) * h))
    return stops[-1][1]


def wallpaper(c, w, h, base):
    band = max(3, h // 160)
    for y in range(0, h, band):
        c.rect(0, y, w, band, wall(y, h, base))


# What is drawn on an icon, in 24ths of its size, from the back to the front: (x, y, w, h, colour), or
# (x, y, w, h, colour, corner). Apps without one of these get their first letter.
W, G, K = "#ffffff", "#c8ccd4", "#2a2a2e"
PICTURES = {
    LIBRARY: ([(5 + 5 * i, 5 + 5 * j, 4, 4, ("#ff6b5f", "#ffc63d", "#4cd964", "#4aa8ff", "#c07bff", "#ff8fc0", "#5fe0d8", "#ff9f45",
                                             "#9fd356")[i + 3 * j], 1) for j in range(3) for i in range(3)], "#565a66"),
    SEARCH: ([(5, 5, 11, 11, W, 5), (7, 7, 7, 7, "#2f7be0", 3), (14, 14, 3, 3, W), (16, 16, 3, 3, W)], "#2f7be0"),
    "files": ([(4, 6, 7, 3, "#bfe0ff", 1), (4, 8, 16, 11, "#eaf5ff", 1), (4, 11, 16, 8, W, 1)], "#2b8fe8"),
    "calculator": ([(6, 4, 12, 4, "#d8dade", 1)] + [(6 + 4 * i, 10 + 3 * j, 3, 2, "#ff9f0a" if i == 2 else W)
                                                   for j in range(3) for i in range(3)], "#48484c"),
    "terminal": ([(5, 7, 2, 2, W), (7, 9, 2, 2, W), (5, 11, 2, 2, W), (10, 13, 6, 2, W)], "#26262a"),
    "journal": ([(5, 4, 14, 16, W, 1), (5, 4, 14, 4, "#ffcf3f", 1), (7, 10, 10, 1, G), (7, 13, 10, 1, G), (7, 16, 7, 1, G)], "#e0a020"),
    "note-taking-tool": ([(5, 4, 14, 16, W, 1), (5, 4, 14, 4, "#ffcf3f", 1), (7, 10, 10, 1, G), (7, 13, 10, 1, G)], "#e0a020"),
    "calendar-manager": ([(4, 4, 16, 16, W, 2), (4, 4, 16, 5, "#ff4b42", 2)] + [(6 + 4 * i, 11 + 3 * j, 2, 2, "#7a7e88")
                                                                              for j in range(3) for i in range(3)], "#b9bdc6"),
    "email-client": ([(4, 7, 16, 11, W, 1)] + [(4 + i, 7 + i, 2, 1, "#6f9fd8") for i in range(7)]
                     + [(18 - i, 7 + i, 2, 1, "#6f9fd8") for i in range(7)], "#2f8cf0"),
    "device-settings": ([(10, 3, 4, 18, W), (3, 10, 18, 4, W), (5, 5, 14, 14, W, 5), (8, 8, 8, 8, "#74777f", 4),
                         (10, 10, 4, 4, W, 2)], "#74777f"),
    "clock": ([(4, 4, 16, 16, W, 8), (11, 6, 2, 7, K), (11, 11, 6, 2, K)], "#3a3a40"),
    "weather": ([(5, 4, 8, 8, "#ffd23f", 4), (6, 12, 13, 6, W, 3), (9, 9, 7, 7, W, 3)], "#3d9be6"),
    "web-browser": ([(4, 4, 16, 16, W, 8), (5, 5, 14, 14, "#3fa0f0", 7), (15, 7, 2, 2, "#ff4b42"), (13, 8, 3, 2, "#ff4b42"),
                     (11, 10, 4, 2, "#ff4b42"), (9, 12, 4, 2, W), (8, 14, 3, 2, W), (7, 15, 2, 2, W)], "#cfd5de"),
}


def tile(c, entry_name, letter, x, y, size, on=None):
    """An app's icon: a round square, lighter at the top, and its picture or its letter. ``on``: the colour behind it,
    for smooth edges."""
    color = icon_color(entry_name)
    r = size * 9 // 40
    look.box(c, x, y, size, size, r, color, on)
    band, light, dark = max(4, size // 7), mix(color, W, 24), mix(color, "#000000", 20)
    cuts = look.strips(r, on is not None)                       # the light: rows of the same width, lighter to darker
    rows = cuts + [(top, min(band, size - r - top), 0) for top in range(r, size - r, band)]
    for top, tall, cut in rows + [(size - j - n, n, cut) for j, n, cut in cuts]:
        c.rect(x + cut, y + top, size - 2 * cut, tall, mix(light, dark, top + tall // 2, size))
    drawn = PICTURES.get(short(entry_name))
    if drawn is None:
        big = max(1, size // 15)
        gx, gy = x + (size - 5 * big) // 2, y + (size - 7 * big) // 2
        c.text(gx, gy + 1, letter, mix(color, "#000000", 45), big)
        c.text(gx, gy, letter, W, big)
        return
    for px, py, pw, ph, tone, *round_ in drawn[0]:
        x0, y0, x1, y1 = (v * size // 24 for v in (px, py, px + pw, py + ph))
        look.box(c, x + x0, y + y0, max(1, x1 - x0), max(1, y1 - y0), (round_[0] * size + 12) // 24 if round_ else 0, tone)


def draw_icon(c, entry, x, y, selected, behind, smooth):
    ix, iy = x + (CELL_W - 4 - ICON) // 2, y + 8
    if selected:
        look.box(c, ix - 5, iy - 5, ICON + 10, ICON + 10, 8, mix(behind, W, 22), behind if smooth else None)
    tile(c, entry["name"], label_of(entry)[0], ix, iy, ICON, (mix(behind, W, 22) if selected else behind) if smooth else None)
    room = (CELL_W - 4) // 6
    name = label_of(entry)
    name = name if len(name) <= room else name[:room - 2] + ".."
    tx, ty = x + (CELL_W - 4 - 6 * len(name)) // 2, iy + ICON + 10
    if selected:
        look.box(c, tx - 4, ty - 3, 6 * len(name) + 7, 13, 4, ACCENT)
        c.text(tx, ty, name, W)
    else:
        label_text(c, tx, ty, name, W, mix(behind, "#000000", 65))


def draw_dock(c, w, h, st, base):
    slots, line = dock(w, st["installed"], st["open"])
    x0 = slots[0][0] - 4
    wide, y0 = w - 2 * x0, h - DOCK_GAP - DOCK_H
    behind = wall(y0 + DOCK_H // 2, h, base)
    glass = mix(behind, W, 26)
    look.box(c, x0, y0, wide, DOCK_H, 12, mix(behind, W, 48), behind)                        # its lit rim
    look.box(c, x0 + 1, y0 + 1, wide - 2, DOCK_H - 2, 11, glass)
    if line is not None:
        c.rect(line, y0 + 8, 1, DOCK_H - 16, mix(behind, W, 55))
    hover = st.get("hover")
    for x, name, inst in slots:
        over = hover == "dock:" + name
        size = DOCK_BIG if over else DOCK_ICON
        ix, iy = x + (DOCK_SLOT - size) // 2, y0 + 5 + DOCK_ICON - size          # it grows upwards
        tile(c, name, nice(name)[0], ix, iy, size, glass)
        if inst and name not in (LIBRARY, SEARCH):
            c.rect(x + DOCK_SLOT // 2 - 1, y0 + DOCK_H - 5, 3, 3, W)
        if over:
            tip = {LIBRARY: "App Library", SEARCH: "Search"}.get(name) or nice(name)
            bubble(c, x + DOCK_SLOT // 2, y0 - 25, tip, w)


def bubble(c, middle, y, tip, w):
    """What the thing under the mouse is called."""
    tw = 6 * len(tip) + 14
    x = max(PAD, min(middle - tw // 2, w - PAD - tw))
    look.box(c, x, y, tw, 18, 5, "#6a6a70")
    look.box(c, x + 1, y + 1, tw - 2, 16, 4, "#2c2c30")
    c.text(x + 7, y + 6, tip, W)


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
    out = [(x, 0, cw, TOP_H, "clock", CLOCK_APP, "Clock and alarms")]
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
    top = mix(wall(0, 1, base), "#000000", 45)                                  # the wallpaper, seen through dark glass
    c.rect(0, 0, w, TOP_H, top)
    look.box(c, MARGIN, 6, 12, 12, 3, W, top)                                   # the KOS mark
    c.text(MARGIN + 4, 9, "K", top)
    for x in (MARGIN + 22, MARGIN + 23):                                        # twice, one pixel apart: bold
        c.text(x, 9, "KOS", W)
    c.text(MARGIN + 52, 9, "Desktop", W)
    c.text(MARGIN + 106, 9, f"{len(icons(st['installed'])) - 1} apps", mix(top, W, 65))
    hover = st.get("hover")
    lit = mix(top, W, 24)
    for x, y, sw, sh, key, _target, tip in tray_slots(w, parts):
        if key == hover:
            look.box(c, x + 1, y + 3, sw - 2, sh - 6, 4, lit)
        if key == "clock":
            c.text(x + 8, y + 9, clock_text(parts), W)
        else:
            glyph(c, key, x + (sw - GLYPH) // 2, y + (sh - GLYPH) // 2, W, lit if key == hover else top)
            if key == hover:
                bubble(c, x + sw // 2, TOP_H + 4, tip, w)


def draw_graphical(app, st):
    w, h = app.width, app.height
    base = st["background"]
    c = Canvas().clear(wall(h // 2, h, base))
    wallpaper(c, w, h, base)
    items = icons(st["installed"])
    per, top = columns(w), st.get("top", 0)
    # an icon on the Dock takes up to 75 commands with its picture, and there is one more large one under the mouse
    dock_ops = 75 * (len(dock(w, st["installed"], st["open"])[0]) + 1) - 300
    shown = min(len(items) - top * per, per * rows_shown(h))
    for i, entry in enumerate(items[top * per:]):
        x, y = cell_xy(i, w)
        if y + CELL_H > h - BAR_H or len(c.ops) > ICON_OPS - dock_ops:
            break
        draw_icon(c, entry, x, y, top * per + i == st["sel"], wall(y + 8 + ICON // 2, h, base), shown <= SMOOTH_ICONS)
    total = (len(items) + per - 1) // per
    if total > rows_shown(h):                                                   # a scroll bar on the right edge
        track = h - BAR_H - HEADER - 8
        thumb = max(12, track * rows_shown(h) // total)
        look.box(c, w - 7, HEADER + (track - thumb) * top // max(1, total - rows_shown(h)), 4, thumb, 2, "#c8c8cc")
    draw_dock(c, w, h, st, base)
    draw_top_bar(c, w, st, base)
    if st["note"]:                                                              # a notice, top right
        note = st["note"][:min(60, (w - 40) // 6)]
        nw = 6 * len(note) + 20
        nx, ny = w - nw - PAD, TOP_H + 6
        look.box(c, nx, ny, nw, 24, 7, "#6a6a70", wall(ny, h, base))
        look.box(c, nx + 1, ny + 1, nw - 2, 22, 6, "#2c2c30")
        c.text(nx + 10, ny + 9, note, W)
    app.present(c)


def tui_lines(st):
    lines = ["", "  Desktop" + " " * 20 + clock_text(st.get("now") or now_parts()), ""]
    for n, entry in enumerate(icons(st["installed"])):
        lines.append(f"  {'>' if n == st['sel'] else ' '} {label_of(entry):<16} {entry.get('version', '')}")
    run = running(st["open"])
    lines += ["", "  Open: " + (", ".join(i["name"] for i in run) or "nothing"), "",
              "  arrows choose  enter open  s search  l library  r refresh"]
    if st["note"]:
        lines += ["", "  " + st["note"]]
    return lines


def main():
    app = App()
    st = {"installed": [], "open": [], "sel": 0, "top": 0, "note": "", "background": None,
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
            st["background"] = valid_color(app.vault_get("color", space="wallpaper"))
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
            slot = slot_at(x, y, app.width, st["now"]) if y < TOP_H else None
            name = dock_at(x, y, app.width, app.height, st["installed"], st["open"])
            if slot:
                open_tray(slot[5], slot[6])
            elif name in (LIBRARY, SEARCH):
                focus(name)
            elif name:
                open_tray(name, nice(name))
            elif y >= app.height - BAR_H:
                pass                                            # beside the Dock: nothing is there
            else:
                n = icon_at(x, y, app.width, count, st["top"])
                if n is not None:
                    if n == st["sel"]:
                        open_entry(n)
                    st["sel"] = n
        if cmd == "pointer":
            # Pointer moves redraw only when they change what is shown: the icon under the mouse, or the minute.
            slot = slot_at(ev["x"], ev["y"], app.width, st["now"]) if app.mode == "graphical" else None
            hover = slot[4] if slot else None
            if app.mode == "graphical" and not slot:
                name = dock_at(ev["x"], ev["y"], app.width, app.height, st["installed"], st["open"])
                hover = "dock:" + name if name else None
            if hover == st["hover"] and before[2] == st["now"][2]:
                continue
            st["hover"] = hover
        if app.mode == "graphical":
            draw_graphical(app, st)
        else:
            app.screen("Desktop", tui_lines(st), status="enter: open | s: search | l: library")
