"""The hit list: which KOS app takes over from each Debian program when a machine is upgraded.

``kos debian check`` reads the programs Debian shows in its menus (``/usr/share/applications``) and
looks each one up here, so the owner sees before upgrading what they lose and what replaces it.

A program is matched by its desktop-file id (``org.gnome.Calculator``) or the program it starts
(``gnome-calculator``), lower-cased. The app ids and how much of the job each app does come from
the two app lists in this repository, the catalogue (``docs/CATALOG_APP_LIST.md``) and the Store
(``suite/store_data.py``); ``tests/test_debapps.py`` fails if an id here is not in one of them or
its scope here is not the one written there, so this table cannot quietly drift.

Scope: ``full`` does the whole job, ``partial`` does a real part of it, ``screen`` is a screen that
says what the app is for and which missing part of KOS it needs. A program with no entry has no
KOS app at all yet.
"""

from __future__ import annotations

import re

# app id -> (title, scope)
APPS = {
    "browser": ("Browser", "screen"),
    "email-client": ("Email Client", "partial"),
    "document-editor": ("Document Editor", "full"),
    "spreadsheet-editor": ("Spreadsheet Editor", "full"),
    "presentation-editor": ("Presentation Editor", "full"),
    "diagram-editor": ("Diagram Editor", "full"),
    "database-manager": ("Database Manager", "full"),
    "equation-editor": ("Equation Editor", "partial"),
    "text-editor": ("Text Editor", "partial"),
    "script-editor": ("Script Editor", "full"),
    "calculator": ("Calculator", "full"),
    "calendar-manager": ("Calendar Manager", "full"),
    "contact-manager": ("Contact Manager", "full"),
    "clock": ("Clock", "partial"),
    "weather": ("Weather", "screen"),
    "files": ("Files", "full"),
    "terminal": ("Terminal", "full"),
    "image-editor": ("Image Editor", "partial"),
    "graphic-design-tool": ("Graphic Design Tool", "partial"),
    "photo-manager": ("Photo Manager", "partial"),
    "document-viewer": ("Document Viewer", "screen"),
    "book-reader": ("Book Reader", "partial"),
    "video-player": ("Video Player", "screen"),
    "music-library": ("Music Library", "partial"),
    "audio-editor": ("Audio Editor", "partial"),
    "video-editor": ("Video Editor", "partial"),
    "model-editor-3d": ("3D Model Editor", "screen"),
    "archive-manager": ("Archive Manager", "screen"),
    "activity": ("Activity", "full"),
    "disk-care": ("Disk Care", "full"),
    "software-updates": ("Software Updates", "full"),
    "settings": ("Settings", "screen"),
    "screenshot": ("Screenshot", "screen"),
    "passwords": ("Passwords", "partial"),
    "characters": ("Characters", "partial"),
    "font-catalogue": ("Font Catalogue", "partial"),
    "map-tools": ("Map Tools", "partial"),
    "bittorrent": ("BitTorrent", "screen"),
    "version-control": ("Version Control", "partial"),
    "minesweeper-puzzles": ("Minesweeper Puzzles", "full"),
    "sudoku-puzzles": ("Sudoku Puzzles", "full"),
    "digital-card-games": ("Digital Card Games", "partial"),
    "mahjong-solitaire": ("Mahjong Solitaire", "partial"),
    "chess": ("Chess", "full"),
    "document-scanner": ("Document Scanner", "screen"),
    "camera": ("Camera", "partial"),
    "log-viewer": ("Log Viewer", "partial"),
    "backup-system": ("Backup System", "partial"),
    "messaging-platform": ("Messaging Platform", "partial"),
    "video-conferencing-tool": ("Video Conferencing Tool", "partial"),
    "remote-desktop": ("Remote Desktop", "screen"),
    "game-library": ("Game Library", "partial"),
    "task-manager": ("Task Manager", "full"),
    "note-taking-tool": ("Note-Taking Tool", "full"),
    "accounting": ("Accounting", "partial"),
    "budget-tracker": ("Budget Tracker", "full"),
    "kos-help": ("KOS Help", "full"),
}

# Debian program (desktop-file id or the program it runs, lower case) -> app id
PROGRAMS = {
    **dict.fromkeys(("firefox", "firefox-esr", "chromium", "google-chrome", "epiphany", "org.gnome.epiphany",
                     "brave-browser", "falkon", "org.kde.falkon"), "browser"),
    **dict.fromkeys(("thunderbird", "org.mozilla.thunderbird", "evolution", "org.gnome.evolution", "geary",
                     "org.gnome.geary", "kmail", "org.kde.kmail2", "claws-mail"), "email-client"),
    **dict.fromkeys(("libreoffice-writer", "libreoffice-startcenter", "abiword"), "document-editor"),
    **dict.fromkeys(("libreoffice-calc", "gnumeric", "org.gnome.gnumeric"), "spreadsheet-editor"),
    "libreoffice-impress": "presentation-editor",
    **dict.fromkeys(("libreoffice-draw", "dia", "org.gnome.dia"), "diagram-editor"),
    "libreoffice-base": "database-manager",
    "libreoffice-math": "equation-editor",
    **dict.fromkeys(("gedit", "org.gnome.gedit", "gnome-text-editor", "org.gnome.texteditor", "mousepad",
                     "org.xfce.mousepad", "kate", "org.kde.kate", "kwrite", "org.kde.kwrite", "pluma", "xed",
                     "featherpad", "leafpad", "gvim", "vim", "emacs", "nano"), "text-editor"),
    **dict.fromkeys(("code", "codium", "geany", "org.geany.geany", "gnome-builder", "org.gnome.builder"),
                    "script-editor"),
    **dict.fromkeys(("gnome-calculator", "org.gnome.calculator", "galculator", "kcalc", "org.kde.kcalc",
                     "mate-calc", "qalculate-gtk", "io.github.qalculate"), "calculator"),
    **dict.fromkeys(("gnome-calendar", "org.gnome.calendar", "korganizer", "org.kde.korganizer"), "calendar-manager"),
    **dict.fromkeys(("gnome-contacts", "org.gnome.contacts", "kaddressbook", "org.kde.kaddressbook"), "contact-manager"),
    **dict.fromkeys(("gnome-clocks", "org.gnome.clocks"), "clock"),
    **dict.fromkeys(("gnome-weather", "org.gnome.weather"), "weather"),
    **dict.fromkeys(("nautilus", "org.gnome.nautilus", "thunar", "org.xfce.thunar", "dolphin", "org.kde.dolphin",
                     "nemo", "caja", "pcmanfm", "pcmanfm-qt"), "files"),
    **dict.fromkeys(("gnome-terminal", "org.gnome.terminal", "gnome-console", "org.gnome.console", "kgx",
                     "xfce4-terminal", "konsole", "org.kde.konsole", "xterm", "uxterm", "debian-xterm",
                     "debian-uxterm", "lxterminal", "mate-terminal", "tilix", "com.gexperts.tilix",
                     "terminator", "qterminal"), "terminal"),
    **dict.fromkeys(("gimp", "krita", "org.kde.krita", "pinta", "com.github.pinta_project.pinta"), "image-editor"),
    **dict.fromkeys(("inkscape", "org.inkscape.inkscape", "scribus"), "graphic-design-tool"),
    **dict.fromkeys(("shotwell", "org.gnome.shotwell", "eog", "org.gnome.eog", "loupe", "org.gnome.loupe",
                     "ristretto", "org.xfce.ristretto", "gthumb", "org.gnome.gthumb", "gwenview",
                     "org.kde.gwenview", "digikam", "org.kde.digikam"), "photo-manager"),
    **dict.fromkeys(("evince", "org.gnome.evince", "okular", "org.kde.okular", "atril", "qpdfview",
                     "papers", "org.gnome.papers", "xreader"), "document-viewer"),
    **dict.fromkeys(("calibre", "calibre-gui", "foliate", "com.github.johnfactotum.foliate"), "book-reader"),
    **dict.fromkeys(("vlc", "totem", "org.gnome.totem", "mpv", "celluloid", "io.github.celluloid_player.celluloid",
                     "parole", "org.xfce.parole", "smplayer", "dragon", "org.kde.dragonplayer"), "video-player"),
    **dict.fromkeys(("rhythmbox", "org.gnome.rhythmbox3", "audacious", "clementine", "strawberry",
                     "org.strawberrymusicplayer.strawberry", "lollypop", "org.gnome.lollypop", "elisa",
                     "org.kde.elisa", "quodlibet"), "music-library"),
    **dict.fromkeys(("audacity", "org.audacityteam.audacity"), "audio-editor"),
    **dict.fromkeys(("kdenlive", "org.kde.kdenlive", "openshot", "openshot-qt", "org.openshot.openshot",
                     "pitivi", "org.pitivi.pitivi", "shotcut", "org.shotcut.shotcut"), "video-editor"),
    **dict.fromkeys(("blender", "freecad", "org.freecadweb.freecad"), "model-editor-3d"),
    **dict.fromkeys(("file-roller", "org.gnome.fileroller", "engrampa", "ark", "org.kde.ark", "xarchiver"),
                    "archive-manager"),
    **dict.fromkeys(("gnome-system-monitor", "org.gnome.systemmonitor", "xfce4-taskmanager", "ksysguard",
                     "org.kde.plasma-systemmonitor", "htop", "mate-system-monitor"), "activity"),
    **dict.fromkeys(("gnome-disks", "org.gnome.diskutility", "gparted", "baobab", "org.gnome.baobab",
                     "filelight", "org.kde.filelight"), "disk-care"),
    **dict.fromkeys(("gnome-software", "org.gnome.software", "synaptic", "update-manager", "plasma-discover",
                     "org.kde.discover", "software-properties-gtk"), "software-updates"),
    **dict.fromkeys(("gnome-control-center", "org.gnome.settings", "xfce4-settings-manager", "systemsettings",
                     "mate-control-center"), "settings"),
    **dict.fromkeys(("gnome-screenshot", "org.gnome.screenshot", "flameshot", "org.flameshot.flameshot",
                     "spectacle", "org.kde.spectacle", "xfce4-screenshooter"), "screenshot"),
    **dict.fromkeys(("seahorse", "org.gnome.seahorse.application", "keepassxc", "org.keepassxc.keepassxc",
                     "kwalletmanager5"), "passwords"),
    **dict.fromkeys(("gnome-characters", "org.gnome.characters", "gucharmap", "kcharselect"), "characters"),
    **dict.fromkeys(("gnome-font-viewer", "org.gnome.font-viewer"), "font-catalogue"),
    **dict.fromkeys(("gnome-maps", "org.gnome.maps", "marble", "org.kde.marble"), "map-tools"),
    **dict.fromkeys(("transmission-gtk", "transmission-qt", "com.transmissionbt.transmission", "qbittorrent",
                     "org.qbittorrent.qbittorrent", "deluge", "ktorrent"), "bittorrent"),
    **dict.fromkeys(("git-cola", "gitg", "org.gnome.gitg", "gitk"), "version-control"),
    **dict.fromkeys(("gnome-mines", "org.gnome.mines", "kmines", "org.kde.kmines"), "minesweeper-puzzles"),
    **dict.fromkeys(("gnome-sudoku", "org.gnome.sudoku", "ksudoku"), "sudoku-puzzles"),
    **dict.fromkeys(("sol", "aisleriot", "kpat", "org.kde.kpat"), "digital-card-games"),
    **dict.fromkeys(("gnome-mahjongg", "org.gnome.mahjongg", "kmahjongg"), "mahjong-solitaire"),
    **dict.fromkeys(("gnome-chess", "org.gnome.chess", "knights", "xboard"), "chess"),
    **dict.fromkeys(("simple-scan", "org.gnome.simplescan", "skanlite", "xsane"), "document-scanner"),
    **dict.fromkeys(("cheese", "org.gnome.cheese", "snapshot", "org.gnome.snapshot", "kamoso"), "camera"),
    **dict.fromkeys(("gnome-logs", "org.gnome.logs", "ksystemlog"), "log-viewer"),
    **dict.fromkeys(("deja-dup", "org.gnome.dejadup", "timeshift", "timeshift-gtk", "backintime"), "backup-system"),
    **dict.fromkeys(("signal-desktop", "telegram-desktop", "org.telegram.desktop", "element-desktop", "pidgin",
                     "hexchat", "io.github.hexchat"), "messaging-platform"),
    **dict.fromkeys(("zoom", "jitsi-meet"), "video-conferencing-tool"),
    **dict.fromkeys(("remmina", "org.remmina.remmina", "krdc", "vinagre", "gnome-connections",
                     "org.gnome.connections"), "remote-desktop"),
    **dict.fromkeys(("steam", "lutris", "net.lutris.lutris"), "game-library"),
    **dict.fromkeys(("gnome-todo", "org.gnome.todo", "endeavour", "org.gnome.endeavour"), "task-manager"),
    **dict.fromkeys(("gnote", "org.gnome.gnote", "tomboy", "bijiben", "org.gnome.notes", "xournalpp",
                     "com.github.xournalpp.xournalpp", "joplin", "cherrytree"), "note-taking-tool"),
    **dict.fromkeys(("gnucash", "kmymoney", "org.kde.kmymoney"), "accounting"),
    **dict.fromkeys(("homebank",), "budget-tracker"),
    **dict.fromkeys(("yelp", "org.gnome.yelp", "khelpcenter", "org.kde.khelpcenter"), "kos-help"),
}

SCOPE_TEXT = {"full": "works", "partial": "does part of the job", "screen": "screen only, cannot do it yet"}


def lookup(desktop_id: str, exe: str = "") -> str | None:
    """The app id for a Debian program, or None. ``desktop_id`` without '.desktop'."""
    exe = exe.lower()
    for key in (desktop_id.lower(), exe, re.sub(r"[-_]?[0-9][0-9.]*$", "", exe)):   # gimp-2.10 -> gimp
        if key and key in PROGRAMS:
            return PROGRAMS[key]
    return None


def read_desktop(text: str) -> dict | None:
    """Name, Exec and whether Debian shows it in menus, from a .desktop file's [Desktop Entry]."""
    entry, in_main = {}, False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            in_main = line == "[Desktop Entry]"
            continue
        if in_main and "=" in line:
            k, v = line.split("=", 1)
            entry.setdefault(k.strip(), v.strip())
    if entry.get("Type", "Application") != "Application":
        return None
    if entry.get("NoDisplay", "").lower() == "true" or entry.get("Hidden", "").lower() == "true":
        return None
    name = entry.get("Name", "").strip()
    if not name:
        return None
    exe = ""
    for word in entry.get("Exec", "").split():
        if word in ("env",) or "=" in word:
            continue
        exe = word.rsplit("/", 1)[-1]
        break
    return {"name": name[:80], "exe": exe}
