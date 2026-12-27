"""The app side of the KOS command protocol. Standard library only.

A minimal app::

    from kos.sdk import App, Canvas

    def main():
        app = App()
        for event in app.events():
            if app.mode == "tui":
                app.screen("Hello", [f"last event: {event}"])
            else:
                c = Canvas()
                c.clear("#101820")
                c.text(10, 10, "Hello", "#ffffff", 2)
                app.present(c)

The first event is always ``{"cmd": "hello"}`` so the app can draw its first
screen before any input arrives.
"""

from __future__ import annotations

import json
import os
import socket
import select
from collections import deque
from typing import Iterator, Optional

from . import clip, look
from .ui import Frame, div, img, render, text      # GPUI-style elements: div() / text() -> Canvas.paint


def _whole(value, where: str = "message") -> None:
    """Apps may work in decimals; the command protocol carries whole numbers only, and the OS ends a session
    that sends anything else. Say which value it was, here, while the app can still see it."""
    if type(value).__name__ == "float":        # by name: OS code may not use the type (kos/coreproof.py)
        raise TypeError(f"{where} is {value!r}: numbers sent to the OS are whole. Use int() or round() on it, "
                        "or send it as text")
    if isinstance(value, dict):
        for k, v in value.items():
            _whole(v, f"{where}.{k}")
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            _whole(v, f"{where}[{i}]")


class Canvas:
    """Collects draw ops for one graphical frame."""

    def __init__(self) -> None:
        self.ops: list[list] = []
        self.closes: Optional[tuple] = None     # where the red button is, once window() has drawn it

    def clear(self, color: str) -> "Canvas":
        self.ops.append(["clear", color])
        return self

    def window(self, width: int, title: str, note: str = "", height: int = look.TITLE_H) -> "Canvas":
        """The title bar every KOS window has (kos/look.py). A click on its red button ends ``App.events``, as when
        the OS closes the app."""
        self.closes = look.title_bar(self, width, title, note, height)
        return self

    def rect(self, x: int, y: int, w: int, h: int, color: str) -> "Canvas":
        self.ops.append(["rect", int(x), int(y), int(w), int(h), color])
        return self

    def line(self, x0: int, y0: int, x1: int, y1: int, color: str) -> "Canvas":
        self.ops.append(["line", int(x0), int(y0), int(x1), int(y1), color])
        return self

    def text(self, x: int, y: int, s: str, color: str, scale: int = 1) -> "Canvas":
        self.ops.append(["text", int(x), int(y), s, color, int(scale)])
        return self

    def image(self, pixels, x: int = 0, y: int = 0, scale: int = 1, max_ops: Optional[int] = None):
        """Draw a picture. KOS has no image command, so the pixels (rows of
        '#rrggbb' or (r, g, b)) are turned into rects and lines first; see
        ``kos.vectorize``. Fits in what is left of the frame's op budget, and
        degrades (fewer colours, then blockier) rather than overflow. Returns
        the ``Vectorized`` result: check ``.lossless``. Raises ValueError."""
        from .vectorize import DEFAULT_BUDGET, MAX_OPS, vectorize
        room = MAX_OPS - len(self.ops)
        v = vectorize(pixels, x, y, scale, min(max_ops or DEFAULT_BUDGET, room) if room >= 1 else 0)
        self.ops.extend(v.ops)
        return v

    def paint(self, root, width: int, height: int) -> Frame:
        """Lay out and paint a ``div()``/``text()`` tree (see ``kos.ui``) into this frame. Returns the
        ``Frame``: ``frame.hit(x, y)`` names the element id under a click. ValueError if it won't fit
        in what is left of the op budget."""
        from .vectorize import MAX_OPS
        frame = render(root, width, height, room=MAX_OPS - len(self.ops))
        self.ops.extend(frame.ops)
        return frame


def _pause(ms: int) -> None:
    """Wait ``ms`` whole milliseconds (poll takes milliseconds as an integer, so no fractions of a second)."""
    select.poll().poll(ms)


def _canvas_with(base: Canvas, ops: list) -> Canvas:
    """A new canvas holding ``base``'s ops followed by ``ops``."""
    c = Canvas()
    c.ops, c.closes = list(base.ops) + list(ops), base.closes
    return c


# A text-page app shown graphically (``App(pages=True)``). The app keeps speaking ``screen``; in ``graphical``
# mode (and so in ``chars``, which the app is told is graphical) the SDK draws each page as a frame with one
# row of buttons under it, and turns a click back into what the app understands: a click on a button is that
# button's key, any other click is the character cell it landed on, as a tui app would be told. Cell-aligned
# (CELL_W x CELL_H, kos/font.py), so in ``chars`` mode what is drawn as a button is exactly what a click hits.
PAGE_BUTTONS = (("Back", "escape"), ("Up", "up"), ("Down", "down"), ("OK", "enter"))
CELL_W, CELL_H = 6, 12


def page_canvas(cols: int, rows: int, title: str, lines: list, status: str) -> tuple:
    """A text page of ``cols`` x ``rows`` cells as draw ops: title bar (row 0), the lines (rows 1 ..
    rows - 3), the status (rows - 2) and the button row (the last). Returns (canvas, buttons), buttons being
    [(x, y, w, h, key)] in pixels. Line i starts at cell (0, 1 + i), so a click maps back to (col, i)."""
    cw, ch = CELL_W, CELL_H
    cols, rows = max(12, cols), max(5, rows)
    c = Canvas().clear(look.BODY)
    name = str(title)[:cols - 8]                # the three buttons are one cell each, in cells 1, 3 and 5
    c.rect(0, 0, (cols + 1) * cw, ch, look.BAR)     # the screen may be part of a cell wider
    look.lights(c, cw, 3, cw, 2 * cw)
    c.text(max(7, (cols - len(name)) // 2) * cw, 2, name, look.INK)
    c.closes = (0, 0, 5 * cw // 2, ch)
    for i, line in enumerate(list(lines)[:rows - 3]):
        c.text(0, (1 + i) * ch + 2, str(line)[:cols], "#e0e0e0")
    c.text(0, (rows - 2) * ch + 2, str(status)[:cols], look.DIM)
    buttons, x, y = [], cw, (rows - 1) * ch
    for label, key in PAGE_BUTTONS:
        text = f"[ {label} ]"
        bw = len(text) * cw
        color = look.PAGE_ACCENT if key == "enter" else look.PAGE_BUTTON
        look.box(c, x, y, bw, ch, 4, color)
        # the brackets are the button's own colour: on a screen it is a round button, in chars mode they show
        c.text(x, y + 2, f"[{' ' * (len(text) - 2)}]", color).text(x + 2 * cw, y + 2, label, "#ffffff")
        buttons.append((x, y, bw, ch, key))
        x += bw + cw
    return c, buttons


def page_event(ev: dict, buttons: list) -> Optional[dict]:
    """A pointer/button/scroll event in pixels on a drawn page -> the event a tui app expects: a left click on
    a page button becomes that key (its release is dropped: None); any other position becomes the cell
    (col, line) it is in."""
    x, y = ev.get("x"), ev.get("y")
    if type(x) is not int or type(y) is not int:
        return ev
    if ev.get("cmd") == "button" and ev.get("button") == "left":
        for bx, by, bw, bh, key in buttons:
            if bx <= x < bx + bw and by <= y < by + bh:
                return {"cmd": "key", "key": key} if ev.get("pressed") is True else None
    return {**ev, "x": x // CELL_W, "y": y // CELL_H - 1}


class App:
    def __init__(self, sock: Optional[socket.socket] = None, pages: bool = False):
        if sock is None:
            sock = socket.socket(fileno=int(os.environ["KOS_CHANNEL_FD"]))
        self._sock = sock
        self._rfile = sock.makefile("rb")
        self.mode = os.environ.get("KOS_MODE", "tui")
        self.width = 80
        self.height = 24
        self.devices: set[str] = set()
        # The path+query of the kos:// address this app was opened with, e.g. "/news?n=3" ("" if none).
        self.address = os.environ.get("KOS_ADDRESS", "")
        # What extensions (or, for a system app, mods) the owner switched on for this app:
        # [{name, version, kind, entries: [{label, address}], colors: {..}}]. Set by the
        # {"cmd": "extensions"} event that follows hello; empty when there are none.
        self.extensions: list = []
        self._queue: deque = deque()     # events that arrived while waiting for a vault reply
        self._seq = 0
        self.ai_error = ""              # why the last ask was refused
        self.vault_error = ""           # why the last vault call was refused, for the app to show
        # pages=True: a text-page app that may be opened graphically. When the OS says graphical, the app is
        # still told tui (mode, and width/height in character cells) and its screens are drawn as pages.
        self.pages = bool(pages)
        self._drawn_pages = False       # the OS asked for graphical and this app draws pages
        self._page_buttons: list = []
        self._closes: Optional[tuple] = None    # where the red button of the window on screen is, in pixels
        self._page_size = (80, 24)      # the drawing area in cells
        self.pasted = ""                # the last text the owner pasted here (Ctrl-V)
        self._typing: deque = deque()   # pasted characters still to be typed into the field on the page
        self._page: Optional[dict] = None   # the last page drawn, and one held back while pasting
        self._held: Optional[dict] = None
        self._field: Optional[tuple] = None     # (kind, page title) of the field being pasted into

    def send(self, obj: dict) -> None:
        """Send one message to the OS. TypeError if a number in it is not whole."""
        _whole(obj, str(obj.get("cmd", "message")))
        if obj.get("cmd") in ("screen", "frame"):
            if not self._drawn_pages:   # else screen() has kept the page as text
                self._page = obj
            self._held = None
            if self._typing:            # a page for every pasted letter would only flicker: the last one counts
                self._held = obj
                return
        self._sock.sendall(json.dumps(obj, separators=(",", ":")).encode() + b"\n")

    def _read_event(self) -> Optional[dict]:
        """Next decoded message from the OS, or None when the channel closes."""
        for line in self._rfile:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if isinstance(ev, dict):
                return ev
        return None

    def more(self) -> bool:
        """Is another event already here? An app that takes long to draw can skip to the last mouse position."""
        if self._queue or self._typing:
            return True
        self._sock.setblocking(False)
        try:
            return bool(self._rfile.peek(1))
        finally:
            self._sock.setblocking(True)

    def _type_next(self) -> Optional[dict]:
        """The next pasted character as a key, or None when the field it went into is gone (a page without one
        takes letters as commands). A line break in a field of one line is a space: it must not send it off."""
        page = self._page or {}
        rows = clip.page_rows(page)
        into = clip.field(rows)
        if into:
            self._field = (into, page.get("title"))
        elif self._field and self._field[1] == page.get("title") and max(map(len, rows), default=0) >= self.width - 4:
            into = self._field[0]       # the same page, and the line ran off its edge with the cursor
        if not into:
            self._typing.clear()
            return None
        ch = self._typing.popleft()
        return {"cmd": "key", "key": ch if ch != "\n" else ("enter" if into == "area" else " ")}

    def events(self) -> Iterator[dict]:
        while True:
            if self._typing:
                ev = self._type_next()
                if ev is not None:
                    yield ev
                continue
            if self._held:
                self.send(self._held)
            ev = self._queue.popleft() if self._queue else self._read_event()
            if ev is None:
                return
            cmd = ev.get("cmd")
            if cmd == "hello":
                self.mode = ev.get("mode", self.mode)
                self.width = ev.get("width", self.width)
                self.height = ev.get("height", self.height)
                if self.pages and self.mode == "graphical" and type(self.width) is int and type(self.height) is int:
                    self._drawn_pages = True
                    self._page_size = (max(12, self.width // CELL_W), max(5, self.height // CELL_H))
                    # the app is a text-page app: it sees what a tui session would tell it
                    self.mode, self.width, self.height = "tui", self._page_size[0], self._page_size[1] - 3
                    ev = {**ev, "mode": "tui", "width": self.width, "height": self.height}
            elif self._closed_by(ev):
                return
            elif self._drawn_pages and cmd in ("pointer", "button", "scroll"):
                ev = page_event(ev, self._page_buttons)
                if ev is None:
                    continue                    # the release of a page button: nothing for the app
                cmd = ev.get("cmd")
            elif cmd == "device" and ev.get("state") == "attached":
                self.devices.add(ev.get("device", ""))
            elif cmd == "extensions":
                self.extensions = list(ev.get("items", []))
            elif cmd == "paste":
                self.pasted = str(ev.get("text", ""))
                if clip.field(clip.page_rows(self._page)):
                    self._typing.extend(self.pasted)
                    self._field = None
                    continue
                ev = {"cmd": "key", "key": "ctrl-v"}        # no field here: the app may know what to do with it
            elif cmd == "quit":
                return
            yield ev

    def _closed_by(self, ev: dict) -> bool:
        """Is this a click on the red button of the window the app drew?"""
        x, y = ev.get("x"), ev.get("y")
        if not self._closes or ev.get("cmd") != "button" or ev.get("button") != "left" or ev.get("pressed") is not True \
                or type(x) is not int or type(y) is not int:
            return False
        bx, by, bw, bh = self._closes
        return bx <= x < bx + bw and by <= y < by + bh

    # --- durable storage (needs the 'storage' permission) -----------------
    # Blocking round trips: the OS answers a vault command straight away and
    # never prompts. Any other event that arrives meanwhile is kept for events().
    # An app that ships permissions.json (kos/capability.py) says which of its commands is running, and
    # the OS lets each storage request do only what that command lists:  with app.command("save"): ...
    command_name: Optional[str] = None

    def command(self, name: str):
        app = self

        class _In:
            def __enter__(self):
                self.before, app.command_name = app.command_name, name
                return app

            def __exit__(self, *exc):
                app.command_name = self.before
        return _In()

    def _vault(self, op: str, key: str = "", value: Optional[str] = None, space: Optional[str] = None,
               store: Optional[str] = None) -> dict:
        self._seq += 1
        msg = {"cmd": "vault", "op": op, "id": self._seq}
        if op not in ("list", "spaces"):
            msg["key"] = key
        if value is not None:
            msg["value"] = value
        if space is not None:
            msg["space"] = space
        if store is not None:
            msg["store"] = store
        if self.command_name is not None:
            msg["command"] = self.command_name
        self.send(msg)
        while True:
            ev = self._read_event()
            if ev is None:
                return {"ok": False, "detail": "channel closed"}
            if ev.get("cmd") == "vault" and ev.get("id") == self._seq:
                self.vault_error = "" if ev.get("ok") or ev.get("detail") == "no such key" else ev.get("detail", "")
                return ev
            if ev.get("cmd") == "quit":
                self._queue.append(ev)
                return {"ok": False, "detail": "quit"}
            self._queue.append(ev)

    # ``space`` names a shared folder (manifest 'owns:NAME' to create it, 'uses:NAME' to look for it
    # once the device owner granted access). Without it you get your own private data.
    def vault_put(self, key: str, value: str, space: Optional[str] = None) -> bool:
        return bool(self._vault("put", key, value, space).get("ok"))

    def vault_get(self, key: str, space: Optional[str] = None) -> Optional[str]:
        r = self._vault("get", key, space=space)
        return r.get("value") if r.get("ok") else None

    def vault_keys(self, space: Optional[str] = None) -> list:
        r = self._vault("list", space=space)
        return list(r.get("keys", [])) if r.get("ok") else []

    def vault_delete(self, key: str, space: Optional[str] = None) -> bool:
        return bool(self._vault("delete", key, space=space).get("ok"))

    # Cookies and saved passwords: separate stores behind the 'cookies' and 'passwords' manifest permissions.
    # Without the permission the OS refuses (and logs it). ``store`` is "cookies" or "passwords".
    def secret_put(self, store: str, key: str, value: str) -> bool:
        return bool(self._vault("put", key, value, store=store).get("ok"))

    def secret_get(self, store: str, key: str) -> Optional[str]:
        r = self._vault("get", key, store=store)
        return r.get("value") if r.get("ok") else None

    def secret_keys(self, store: str) -> list:
        r = self._vault("list", store=store)
        return list(r.get("keys", [])) if r.get("ok") else []

    def secret_delete(self, store: str, key: str) -> bool:
        return bool(self._vault("delete", key, store=store).get("ok"))

    def vault_spaces(self) -> list:
        """Shared spaces this app can open right now: [{space, access, owner}]."""
        r = self._vault("spaces")
        return list(r.get("spaces", [])) if r.get("ok") else []

    # --- the OS's own functions (needs a 'service:GROUP' permission) ------
    # A blocking round trip like the vault: the OS checks the call against servicespec.py, asks the
    # owner for the password in its own prompt where the service needs one, and answers
    # {"ok": bool, "detail": str, "data": {..}}. Events that arrive meanwhile are kept for events().
    def service(self, name: str, /, **args) -> dict:       # positional-only: services have arguments called 'name'
        self._seq += 1
        self.send({"cmd": "service", "id": self._seq, "name": name, "args": args})
        while True:
            ev = self._read_event()
            if ev is None:
                return {"ok": False, "detail": "channel closed", "data": {}}
            if ev.get("cmd") == "service" and ev.get("id") == self._seq:
                return ev
            if ev.get("cmd") == "quit":
                self._queue.append(ev)
                return {"ok": False, "detail": "quit", "data": {}}
            self._queue.append(ev)

    # --- autofill (needs 'service:autofill' in the manifest; kos/autofill.py) ---------------------------
    # Any app gets the OS's suggestions for its fields, the way a phone offers your email when you tap an
    # email field. The OS asks the owner for the password in its own prompt; the app only sees the values.
    def autofill(self, field: str = "", typed: str = "", kind: str = "", n: int = 5) -> list:
        """Values that fit one field: [{"value", "kind", "from"}], best first; [] if refused (see
        ``self.autofill_error``). ``field`` is the field's label ("Email", "Ship to"); ``kind`` names it
        exactly when you know it (email, phone, address, given-name ... see servicespec.FILL_KINDS).
        A password, PIN or card-number field is always refused."""
        r = self.service("autofill.suggest", field=field[:120], typed=typed[:200], kind=kind or None, n=n)
        self.autofill_error = "" if r.get("ok") else r.get("detail", "refused")
        return list((r.get("data") or {}).get("suggestions", [])) if r.get("ok") else []

    def notice(self, text: str, field: str = "", kind: str = "") -> list:
        """Hand the OS text you are showing (a message, a page) or a value the owner just typed into ``field``:
        the OS keeps its emails, phones, dates, addresses and links for other apps' suggestions and returns
        suggested actions [{"verb", "kind", "value", "app"}] (open ``app`` with ``request_open`` if chosen)."""
        r = self.service("autofill.remember", text=text[:20_000], field=field[:120], kind=kind or None)
        self.autofill_error = "" if r.get("ok") else r.get("detail", "refused")
        return list((r.get("data") or {}).get("actions", [])) if r.get("ok") else []

    # --- the load effect (needs 'uses:load-effect' and the owner's grant) ----
    def load_effect(self) -> dict:
        """What the owner chose in the load-effect app: {"on", "three_d", "light", "ms"}. Off if the
        app has no access to the ``load-effect`` space or nothing was saved. See ``kos.reveal``."""
        from .reveal import SETTING_KEY, SETTING_SPACE, parse_setting
        return parse_setting(self.vault_get(SETTING_KEY, space=SETTING_SPACE))

    def scene(self, pixels, x: int = 0, y: int = 0, scale: int = 1, **options):
        """Find the things in a picture for the load effect. Same arguments as ``Canvas.image`` plus the
        options of ``kos.reveal.Scene`` (``ui_color``, ``layer_height``, ``light``). Raises ValueError."""
        from .reveal import Scene
        return Scene(pixels, x, y, scale, **options)

    def show_scene(self, canvas: Canvas, scene, vp=None, effect: Optional[dict] = None, max_ops: Optional[int] = None):
        """Put a ``kos.reveal.Scene`` on the screen the way the owner asked. ``canvas`` holds the app's
        own background and interface (start it with a ``clear``). With the effect on, the picture arrives
        (a point, out to the biggest box, in to the outline, unblur; the measuring band is not drawn),
        pausing ``ms`` between frames; with 3D on every layer arrives at its own distance in perspective
        from ``vp`` (the mouse). On a pointer event call it again with the new ``vp`` and
        ``effect={**fx, "on": False}`` (``fx`` from ``load_effect()``) so the arrival does not replay.
        Returns the ``reveal.Rendered`` when it drew 3D (check ``.note``), else None."""
        from .reveal import DEFAULT_SETTING
        from .vectorize import DEFAULT_BUDGET
        fx = effect if effect is not None else self.load_effect()
        fx = {**DEFAULT_SETTING, **fx}
        room = max(1, min(max_ops or DEFAULT_BUDGET, 5000 - len(canvas.ops)))
        scene.set_light(tuple(fx["light"]))
        ms = fx["ms"]

        def show(ops):
            self.present(_canvas_with(canvas, ops))
        if fx["on"]:
            # one arrival: with 3D on, every layer arrives at its own distance and the last frame is the
            # standing picture, so there is no separate rise
            for ops in scene.frames(max_ops=room, vp=vp, three_d=fx["three_d"]):
                show(ops)
                _pause(ms)
            return scene.render(vp, max_ops=room) if fx["three_d"] else None
        if fx["three_d"]:
            standing = scene.render(vp, max_ops=room)
            show(standing.ops)
            return standing
        if not fx["on"]:
            show(scene.flat(room).ops)
        return None

    # --- commands the app can issue -------------------------------------
    def screen(self, title: str, lines: list[str], status: str = "") -> None:
        if self._drawn_pages:
            self._page = {"cmd": "screen", "title": title, "lines": lines}
            canvas, self._page_buttons = page_canvas(*self._page_size, title, lines, status)
            self.present(canvas)
            return
        self.send({"cmd": "screen", "title": title, "lines": lines, "status": status})

    def present(self, canvas: Canvas) -> None:
        if any(op[0] == "clear" for op in canvas.ops):      # a new page; else a change to the one that is there
            self._closes = canvas.closes
        self.send({"cmd": "frame", "ops": canvas.ops})

    def log(self, msg: str) -> None:
        self.send({"cmd": "log", "msg": msg})

    def exit(self, code: int = 0) -> None:
        try:
            self.send({"cmd": "exit", "code": code})
        except OSError:
            pass

    # --- asking the OS for things (needs the 'system' permission) --------
    # Each of these only *asks*. The answer arrives later as an event:
    # {"cmd": "apps", ...} or {"cmd": "result", "ok": bool, "detail": str}.
    def request_apps(self) -> None:
        self.send({"cmd": "request", "action": "apps"})

    def request_open(self, app: str, mode: str = "tui", command: str = "", admin: bool = False) -> None:
        """Ask the OS to open ``app``. ``command``: the ``kos`` command this runs (the palette); the OS checks it.
        ``admin``: ask to run it as administrator; the OS always asks the owner for the password."""
        msg = {"cmd": "request", "action": "open", "app": app, "mode": mode}
        if command:
            msg["command"] = command
        if admin:
            msg["admin"] = True
        self.send(msg)

    def request_address(self, address: str, mode: str = "tui") -> None:
        """Ask the OS to open ``kos://NAME[/path][?query]`` (like clicking a link)."""
        self.send({"cmd": "request", "action": "open", "address": address, "mode": mode})

    def request_focus(self, instance_id: str) -> None:
        self.send({"cmd": "request", "action": "focus", "id": instance_id})

    def request_close(self, instance_id: str) -> None:
        self.send({"cmd": "request", "action": "close", "id": instance_id})

    # Backups (needs the 'system' permission). The OS asks for the password in
    # its own prompt for every one of these; the app only ever sees the answer:
    # {"cmd": "backup", "stats": {...}, "items": [...]} or a "result" event.
    def ask(self, text: str, context: str = "", source: str = "") -> list:
        """Ask the AI (needs the 'ai' permission). The OS asks the owner for the password and says
        what leaves the computer; this blocks until it answers. Returns lines of text, or [] and
        ``self.ai_error`` says why. ``context`` is untrusted text you hand over (a page, a file)."""
        self.send({"cmd": "request", "action": "ask", "text": text, "context": context, "source": source})
        self.ai_error = ""
        while True:
            ev = self._read_event()
            if ev is None:
                self.ai_error = "channel closed"
                return []
            if ev.get("cmd") == "answer":
                if not ev.get("ok"):
                    self.ai_error = ev.get("detail", "refused")
                return list(ev.get("lines", [])) if ev.get("ok") else []
            if ev.get("cmd") == "quit":
                self._queue.append(ev)
                self.ai_error = "quit"
                return []
            self._queue.append(ev)

    def copy(self, text: str) -> None:
        """Say what the owner's Ctrl-C copies here (call it on the key "ctrl-c"; refused at any other time).
        Without it the OS copies the line with the cursor, the picked row or the page."""
        self.send({"cmd": "request", "action": "copy", "text": text[:clip.MAX_TEXT]})

    def request_status(self, topic: str) -> None:
        """Ask how 'mouse', 'keyboard' or 'display' stands (needs 'ask:status'). The answer is an event:
        {"cmd": "status", "topic": T, "ok": true, "fields": [[name, value], ...]} or a "result" refusal."""
        self.send({"cmd": "request", "action": "status", "topic": topic})

    def request_backup(self) -> None:
        self.send({"cmd": "request", "action": "backup"})

    def request_backup_add(self, path: str) -> None:
        self.send({"cmd": "request", "action": "backup_add", "path": path})

    def request_backup_remove(self, item_id: str) -> None:
        self.send({"cmd": "request", "action": "backup_remove", "id": item_id})

    def request_kernel(self) -> None:
        """Ask what the Linux kernel protects (needs ``ask:kernel``). Answered by one ``kernel`` event."""
        self.send({"cmd": "request", "action": "kernel"})

    def request_admin(self) -> None:
        """Ask whether the administrator keyboard is on (needs ``admin``). Answered by a ``result`` event."""
        self.send({"cmd": "request", "action": "admin"})

    def request_write(self, path: str, text: str) -> None:
        """Ask the OS to write a file as the administrator (needs ``admin``). The OS asks the owner for the
        password, scans and optimizes; the answer is one ``result`` event that says ok or not."""
        self.send({"cmd": "request", "action": "write", "path": path, "text": text})

    def cache_dir(self) -> Optional[str]:
        """This run's private scratch directory, or None if this launch
        didn't provide one. It is wiped the moment this app's process ends -
        never use it for anything you need to keep."""
        return os.environ.get("KOS_CACHE_DIR")

    def resource(self, name: str) -> bytes:
        """Read a file from this app's own zip (still never extracted)."""
        import zipfile
        with zipfile.ZipFile(f"/proc/self/fd/{os.environ['KOS_KAPP_FD']}") as z:
            return z.read(name)
