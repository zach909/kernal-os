"""The desktop: not a program, a way of moving between apps.

KOS has no window manager. ``kos boot desktop`` opens two ordinary apps - the
**taskbar** (home) and the **App Library** - as background instances, then
attaches your terminal to one of them at a time:

* start on the taskbar;
* the taskbar (or the App Library) asks the OS to ``focus`` an app -> attach there;
* the Windows key, anywhere, -> the search popup (also the OS's; no app sees it);
* the right mouse button, anywhere, -> the App Library (the OS handles it; no
  app ever sees it);
* Ctrl-Q detaches from an app and returns to the taskbar; Ctrl-Q on the
  taskbar leaves the desktop. Nothing is closed by leaving. Ctrl-C copies and
  Ctrl-V pastes, from one app to another too (kos/clip.py).
* the shortcut profile the owner chose (kos/shortcuts.py: Win+E, Alt+Tab, Cmd+Space...) -> one of the same
  moves: an instance above, home, the app you were in before, or open an installed app (password, as any
  open). A chord the profile takes never reaches the app.
* a key of the owner's, or the Shortcuts app, that starts a script -> its steps run here, between two apps, each
  as if typed; then on to the last app it opened, or back to where you were.

The devices (mouse, keyboard) are booted once, with your password, in the
first session; they carry over as you move, so switching apps is free. Opening
a new app still costs a password, in the OS's own prompt.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from .auth import AuthError
from .kapp import KAppError
from .registry import RegistryError

SYSTEM_APPS = ("desktop", "taskbar", "app-library", "search")
# One more app per function of the OS that has a screen of its own (rule 5: everything is separate). They
# are ordinary apps in ``store/apps/``; ``kos desktop install`` installs them with the two above, and you reach
# them from the App Library. The desktop itself only ever opens SYSTEM_APPS.
FUNCTION_APPS = ("mouse", "keyboard", "display", "wallpaper", "app-builder")


class DesktopError(Exception):
    pass


@dataclass
class Desktop:
    home: str      # instance id of the taskbar
    library: str   # instance id of the App Library
    attach: Callable[[str, dict], dict]
    search: Optional[str] = None   # instance id of the search popup (the Windows key opens it)
    # chord -> move, from shortcuts.desktop_moves: ("search"|"library"|"home"|"back", "") or ("open", APP)
    shortcuts: dict = field(default_factory=dict)
    open_app: Optional[Callable[[str], str]] = None   # APP -> instance id (opens it, password, if not running)
    # NAME of a script (kos/routine.py) -> where to go after it (None: stay). Asks the password itself, before it starts.
    run_script: Optional[Callable[[str], Optional[str]]] = None
    """attach(instance_id, ctx) runs one attached session and returns its
    outcome: {"switch": ("instance", id) | ("home"|"back"|"open", ...) | None, "booted": [...], "exit_code": n}"""

    def _moves_for(self, target: str) -> dict:
        """The shortcuts as the session takes them: each a switch the desktop below understands. A move to the
        instance you are already in, or to a popup that is not running, is left out (the key goes to the app)."""
        out = {}
        for key, (kind, arg) in self.shortcuts.items():
            if kind in ("search", "library"):
                inst = self.search if kind == "search" else self.library
                if inst and inst != target:
                    out[key] = ("instance", inst)
            elif kind == "home" and target != self.home:
                out[key] = ("home", "")
            elif kind == "back" or (kind == "open" and self.open_app is not None) \
                    or (kind == "script" and self.run_script is not None):
                out[key] = (kind, arg)
        return out

    def run(self) -> int:
        target, booted = self.home, ()
        before: Optional[str] = None       # the instance you were in before this one (Alt+Tab goes there)
        while True:
            ctx = {"preboot": booted,
                   "right_click_to": None if target == self.library else self.library,
                   "search_to": None if target == self.search else self.search,
                   "shortcuts": self._moves_for(target)}
            try:
                out = self.attach(target, ctx)
            except (KAppError, RegistryError, OSError) as e:
                if target == self.home:
                    raise DesktopError(f"the taskbar is gone: {e}") from None
                target = self.home        # the app we were heading to has vanished
                continue
            booted = tuple(out.get("booted") or booted)
            switch = out.get("switch")
            if switch:
                nxt = self._resolve(switch, target, before)
                if nxt is not None:
                    if nxt != target:
                        before, target = target, nxt
                    continue
            if target == self.home:
                return int(out.get("exit_code", 0))
            before, target = target, self.home

    def _resolve(self, switch: tuple, target: str, before: Optional[str]) -> Optional[str]:
        """Where a switch goes: an instance id; the same ``target`` to stay; ``None`` for a switch this desktop
        does not know (treated like leaving the app, as before)."""
        kind, arg = switch[0], (switch[1] if len(switch) > 1 else "")
        if kind == "instance":
            return arg
        if kind == "home":
            return self.home
        if kind == "back":
            return before or target
        if kind == "script" and self.run_script is not None:
            return self.run_script(arg) or target
        if kind == "open" and self.open_app is not None:
            try:
                return self.open_app(arg)
            except (KAppError, RegistryError, AuthError, OSError):
                return target          # not installed, or the password was not given: stay where you are
        return None
