"""``chars`` mode: a graphical app's draw commands drawn with characters (kos/textdraw.py), and the rule that a
system app ships both a text and a graphical way to be shown.

What is proved by a test that tries to break it (not by Z3): what is drawn is what a click hits; an app's text can
never put an escape sequence on the terminal; one frame can only do a bounded amount of work; the protocol and the
manifest refuse what they should; every system app really draws graphically; a click reaches the app as a
command at the centre of the cell."""

from __future__ import annotations

import io
import json
import random
import re
import socket
import sys
import time
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import font  # noqa: E402
from kos.address import parse as parse_address  # noqa: E402
from kos.display import Modal, render_text_modal  # noqa: E402
from kos.kapp import (MODES, RESERVED_NAMES, SYSTEM_MODES, KAppError, Manifest, is_system_app,  # noqa: E402
                      supports_mode, wire_mode)
from kos.protocol import Channel, ProtocolError, validate_app_message  # noqa: E402
from kos.sdk import PAGE_BUTTONS, App, page_canvas, page_event  # noqa: E402
from kos.session import Session  # noqa: E402
from kos.textdraw import (CELL_H, CELL_W, MAX_COLS, MAX_ROWS, WORK_BUDGET, TextDrawSurface,  # noqa: E402
                          luminance, safe_char)

WHITE, BLACK = "#ffffff", "#000000"
CSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def surface(cols=40, rows=12, ascii_only=True):
    return TextDrawSurface(-1, cols, rows, "hello", ascii_only=ascii_only)


def frame(ops):
    return {"cmd": "frame", "ops": ops}


def manifest(**kw):
    d = {"name": "x", "version": "1", "runtime": "python", "entry": "app:main"}
    d.update(kw)
    return Manifest.parse(json.dumps(d).encode())


class TestDrawing(unittest.TestCase):
    def test_a_frame_is_drawn_with_text(self):
        s = surface()
        s.present(frame([["clear", BLACK],
                         ["rect", 12, 12, 36, 36, WHITE],
                         ["text", 18, 26, "HI", BLACK, 1],
                         ["line", 0, 108, 119, 108, WHITE],
                         ["line", 60, 0, 60, 119, WHITE]]))
        rows = s.rows_text()
        self.assertEqual(len(rows), 10)
        self.assertTrue(all(len(r) == 40 for r in rows))
        self.assertEqual(rows[1][:10], "  +----+  ")                    # a big rectangle gets a box ...
        self.assertEqual(rows[2][:10], "  |HI##|  ")                    # ... shaded inside, with its text on it
        self.assertEqual(rows[3][:10], "  +----+  ")
        self.assertEqual(rows[9][:20], "----------+---------")          # a horizontal rule, crossed by ...
        self.assertEqual([r[10] for r in rows[:9]], ["|"] * 9)           # ... a vertical one: + where they meet
        self.assertIn("\x1b[7mHI", s.compose())                          # dark text on a bright fill is reversed

    def test_the_unicode_alphabet_is_used_unless_ascii_is_asked_for(self):
        s = surface(ascii_only=False)
        s.present(frame([["clear", BLACK], ["rect", 12, 12, 36, 36, WHITE], ["line", 0, 108, 119, 108, WHITE]]))
        rows = s.rows_text()
        self.assertEqual(rows[1][2:8], "┌────┐")
        self.assertEqual(rows[2][2:8], "│████│")
        self.assertEqual(rows[9][:3], "───")

    def test_a_frame_changes_the_last_one_and_clear_starts_blank(self):
        s = surface()
        s.present(frame([["text", 0, 0, "ONE", WHITE, 1]]))
        s.present(frame([["text", 0, 12, "TWO", WHITE, 1]]))
        self.assertEqual([r[:3] for r in s.rows_text()[:2]], ["ONE", "TWO"])
        s.present(frame([["clear", BLACK]]))
        self.assertEqual(set("".join(s.rows_text())), {" "})

    def test_a_space_is_transparent_like_the_graphical_font(self):
        s = surface()
        s.present(frame([["rect", 0, 0, 60, 12, WHITE], ["text", 0, 0, "a b", BLACK, 1]]))
        self.assertEqual(s.rows_text()[0][:5], "a#b##")

    def test_thin_rectangles_are_rules_and_tiny_ones_still_show(self):
        s = surface()
        s.present(frame([["rect", 0, 24, 120, 1, WHITE],        # a 1-pixel-high divider: ----
                         ["rect", 30, 36, 1, 60, WHITE],        # a 1-pixel-wide divider: |||
                         ["rect", 90, 108, 2, 2, WHITE],        # a dot
                         ["rect", 100, 10, 6, 8, WHITE]]))      # too small to hold a cell centre: still seen
        rows = s.rows_text()
        self.assertEqual(rows[2][:20], "-" * 20)
        self.assertEqual([rows[r][5] for r in (3, 4, 5, 6)], ["|"] * 4)
        self.assertEqual(rows[9][15], ".")
        self.assertEqual(rows[1][17], "#")                               # in the one cell around its middle

    def test_what_is_drawn_is_what_a_click_hits(self):
        """The button clicker's whole promise in chars mode: a click is reported at the centre of its cell, and a
        rectangle fills a cell exactly when that centre is inside it."""
        rng = random.Random(20260713)
        for n in range(300):
            x, y = rng.randint(-30, 250), rng.randint(-30, 130)
            w, h = rng.randint(CELL_W, 200), rng.randint(CELL_H, 100)
            s = surface(40, 12)
            s.present(frame([["rect", x, y, w, h, WHITE]]))
            for r in range(s.body):
                for c in range(s.cols):
                    px, py = s.to_app_coords(c, r + 1)
                    inside = x <= px < x + w and y <= py < y + h
                    self.assertEqual(s.grid[r][c][1] == 255, inside, (n, (x, y, w, h), (c, r)))

    def test_a_rectangle_off_any_edge_never_damages_the_grid(self):
        for rect in ((-500, 0, 100, 50), (-500, -500, 100, 100), (500, 0, 50, 50), (0, -500, 50, 100),
                     (0, 500, 50, 50), (-10 ** 6, -10 ** 6, 10, 10), (10 ** 6, 10 ** 6, 10, 10)):
            s = surface(40, 12)
            s.present(frame([["clear", BLACK], ["rect", *rect, WHITE]]))
            self.assertEqual({len(r) for r in s.grid}, {40}, rect)
            self.assertEqual(len(s.grid), 10, rect)
            self.assertEqual(set("".join(s.rows_text())), {" "}, rect)       # and nothing is drawn

    def test_cell_centres_map_both_ways(self):
        s = surface(40, 12)
        self.assertEqual(s.hello_size(), (40 * CELL_W, 10 * CELL_H))
        for c, r in ((0, 0), (5, 3), (39, 9)):
            px, py = s.to_app_coords(c, r + 1)                   # terminal row 0 is the OS's title bar
            self.assertEqual((px // CELL_W, py // CELL_H), (c, r))
            self.assertEqual((px % CELL_W, py % CELL_H), (CELL_W // 2, CELL_H // 2))

    def test_a_letter_is_one_cell_wide_so_text_lines_up_with_the_pixels_apps_use(self):
        self.assertEqual((CELL_W, CELL_H), (font.ADVANCE, 12))
        s = surface()
        s.present(frame([["text", 6 * 7, 12 * 3, "ABC", WHITE, 1], ["text", 0, 0, "AB", WHITE, 3]]))
        self.assertEqual(s.rows_text()[3][7:10], "ABC")
        self.assertEqual(s.rows_text()[0][:6], "A  B  ")                 # scale 3 spaces letters 3 cells apart


class TestTheOsStaysInControl(unittest.TestCase):
    def test_the_bars_the_pointer_and_the_password_overlay_are_the_oss(self):
        s = surface()
        s.set_status(" hello [chars] mouse | Ctrl-C quits")
        s.set_pointer(5, 3)
        s.present(frame([["text", 0, 12 * 40, "FAKE STATUS", WHITE, 1], ["text", 0, -12, "FAKE TITLE", WHITE, 1]]))
        out = s.compose()
        self.assertIn(" KOS > hello [chars]", out)                       # the title bar names the app, always
        self.assertIn("mouse | Ctrl-C quits", out)             # the status bar says which devices it has
        self.assertNotIn("FAKE", out)                                   # text outside the drawing area goes nowhere
        self.assertIn("\x1b[4;6H\x1b[7m", out)                          # the pointer: row 3 -> terminal row 4
        modal = Modal("Password for hello", ["type it"], secret_len=3)
        s.set_modal(modal)
        shown = s.compose()
        self.assertTrue(shown.endswith(render_text_modal(modal, s.cols, s.rows)))      # drawn last, over everything
        s.present(frame([["clear", WHITE], ["rect", 0, 0, 999, 999, WHITE], ["text", 0, 0, "PASSWORD", BLACK, 1]]))
        self.assertTrue(s.compose().endswith(render_text_modal(modal, s.cols, s.rows)))  # an app cannot cover it

    def test_hostile_text_can_never_put_an_escape_sequence_on_the_terminal(self):
        evil = ("\x1b[2J\x1b]0;pwned\x07\x1bc \x9b31m ‮reversed⁦ é 漢字 "
                "\x00\x08\x7f  ﻿ ퟿ \U0010ffff \U0001f600")
        for ascii_only in (True, False):
            s = surface(ascii_only=ascii_only)
            s.present(frame([["text", 0, 0, evil, WHITE, 1], ["text", 0, 12, "x" + evil, BLACK, 2]]))
            out = s.compose()
            rest = CSI.sub("", out)                                     # take away the OS's own sequences ...
            self.assertNotIn("\x1b", rest)                              # ... and no other one is left
            for bad in ("\x07", "\x9b", "\x00", "\x08", "\x7f", "‮", "⁦", " ", "﻿", "́",
                        "漢"):
                self.assertNotIn(bad, rest)
            if ascii_only:
                self.assertTrue(rest.isascii())                         # the serial-console alphabet is ASCII only

    def test_safe_char(self):
        self.assertEqual([safe_char(c) for c in "a\x1b\x00\x7f\x9b‮́漢\ud800 "],
                         ["a", "?", "?", "?", "?", "?", "?", "?", "?", " "])
        self.assertEqual(safe_char("é"), "é")
        self.assertEqual(safe_char("é", ascii_only=True), "?")
        self.assertEqual(safe_char("ab"), "?")                           # exactly one character or nothing
        self.assertEqual(safe_char(""), "?")

    def test_the_app_name_in_the_title_bar_is_vetted_too(self):
        s = TextDrawSurface(-1, 40, 12, "a\x1b[31mb", ascii_only=True)
        self.assertNotIn("\x1b[31m", s.compose())

    def test_a_frame_can_only_do_a_bounded_amount_of_work(self):
        s = TextDrawSurface(-1, MAX_COLS, MAX_ROWS, "hello", ascii_only=True)
        per_clear = s.cols * s.body
        started = time.monotonic()
        s.present(frame([["clear", WHITE]] * 5000))
        took = time.monotonic() - started
        done = WORK_BUDGET // per_clear
        self.assertEqual(s.last_dropped, 5000 - done)                    # the rest are dropped, and counted
        self.assertLess(took, 5.0)
        self.assertIn("draw op(s) dropped", s.compose())                 # and the OS says so on its status bar
        s2 = TextDrawSurface(-1, MAX_COLS, MAX_ROWS, "hello", ascii_only=True)
        started = time.monotonic()
        s2.present(frame([["line", -16384, -16384, 16384, 16384, WHITE]] * 5000))
        self.assertLess(time.monotonic() - started, 10.0)

    def test_the_grid_is_bounded_whatever_the_terminal_says(self):
        s = TextDrawSurface(-1, 10 ** 6, 10 ** 6, "hello")
        self.assertEqual((s.cols, s.rows), (MAX_COLS, MAX_ROWS))
        tiny = TextDrawSurface(-1, 0, 0, "hello")
        self.assertGreaterEqual(tiny.cols, 8)
        self.assertGreaterEqual(tiny.body, 2)

    def test_malformed_ops_and_extreme_coordinates_are_dropped_not_fatal(self):
        s = surface()
        bad = [[], ["bogus"], ["rect", "a", 1, 2, 3, WHITE], ["rect", 1, 2], ["line", None, 0, 0, 0, WHITE],
               ["text", 0, 0, 5, WHITE, 1], ["text", 0, 0, "ok", 12345, 1], ["text", 0, 0, "ok", WHITE, -4],
               "rect", 7, None]
        good = [["rect", -10 ** 9, -10 ** 9, 2 * 10 ** 9, 2 * 10 ** 9, WHITE], ["rect", 0, 0, -5, 10, WHITE],
                ["text", -10 ** 9, 0, "off", WHITE, 1], ["text", 10 ** 9, 0, "off", WHITE, 1]]
        s.present(frame(bad + good))
        self.assertGreaterEqual(s.dropped, 8)
        self.assertEqual(len(s.rows_text()), 10)
        self.assertEqual(luminance("not a colour"), 0)
        self.assertEqual(luminance("#fff"), 0)
        self.assertEqual(luminance(WHITE), 255)


class TestProtocol(unittest.TestCase):
    def test_a_chars_session_takes_frames_and_not_text_pages(self):
        ok = {"cmd": "frame", "ops": [["clear", "#101820"], ["rect", 0, 0, 10, 10, WHITE],
                                      ["line", 0, 0, 5, 5, WHITE], ["text", 1, 1, "hi", WHITE, 2]]}
        self.assertEqual(validate_app_message(ok, "chars")["ops"][3], ["text", 1, 1, "hi", WHITE, 2])
        self.assertEqual(validate_app_message(ok, "graphical")["cmd"], "frame")
        with self.assertRaises(ProtocolError):
            validate_app_message({"cmd": "screen", "title": "t", "lines": [], "status": ""}, "chars")
        for mode in ("tui", "text", "cmd"):
            with self.subTest(mode=mode), self.assertRaises(ProtocolError):
                validate_app_message(ok, mode)

    def test_frames_in_chars_mode_are_as_hostile_proof_as_in_graphical_mode(self):
        for ops in ([["rect", 0, 0, 1.5, 1, WHITE]], [["rect", 0, 0, 1, 1, "red"]], [["rect", 10 ** 6, 0, 1, 1, WHITE]],
                    [["rect", True, 0, 1, 1, WHITE]], [["teleport"]], [["clear"]], [["text", 0, 0, "x", WHITE, 99]],
                    [["clear", WHITE]] * 5001, "ops", None):
            with self.subTest(ops=str(ops)[:40]), self.assertRaises(ProtocolError):
                validate_app_message({"cmd": "frame", "ops": ops}, "chars")
        cleaned = validate_app_message({"cmd": "frame", "ops": [["text", 0, 0, "a\x1b[2Jb\u202e", WHITE]]}, "chars")
        self.assertEqual(cleaned["ops"][0][3], "a[2Jb")                  # the protocol strips controls first

    def test_open_accepts_the_chars_mode_and_nothing_made_up(self):
        for mode in ("tui", "text", "graphical", "chars", "cmd"):
            msg = validate_app_message({"cmd": "request", "action": "open", "app": "hello", "mode": mode}, "tui")
            self.assertEqual(msg["mode"], mode)
        for mode in ("char", "CHARS", "", None, 3, ["chars"]):
            with self.subTest(mode=mode), self.assertRaises(ProtocolError):
                validate_app_message({"cmd": "request", "action": "open", "app": "hello", "mode": mode}, "tui")
        self.assertEqual(parse_address("kos://hello?mode=chars").mode, "chars")


class TestCharsIsAWayToShowAGraphicalApp(unittest.TestCase):
    def test_a_manifest_cannot_declare_it_and_no_app_can_be_called_it(self):
        self.assertNotIn("chars", MODES)
        with self.assertRaises(KAppError):
            manifest(modes=["chars"])
        self.assertIn("chars", RESERVED_NAMES)
        with self.assertRaises(KAppError):
            manifest(name="chars")

    def test_any_graphical_app_runs_in_chars_and_is_told_graphical(self):
        self.assertTrue(supports_mode(("graphical",), "chars"))
        self.assertFalse(supports_mode(("tui",), "chars"))
        self.assertFalse(supports_mode(("cmd",), "chars"))
        self.assertEqual(wire_mode("chars"), "graphical")
        self.assertEqual(wire_mode("text"), "tui")                        # the text layer is unchanged
        self.assertEqual(wire_mode("graphical"), "graphical")


class TestSystemAppsShipTextAndGraphical(unittest.TestCase):
    def test_an_ordinary_app_may_ship_any_modes(self):
        for modes in (["tui"], ["graphical"], ["cmd"]):
            self.assertEqual(manifest(modes=modes).modes, tuple(modes))
        manifest(permissions=["network", "storage"])
        manifest(name="backup.add", permissions=["ask:backup_add", "storage"], modes=["tui"])   # a program, not a system app

    def test_a_system_app_without_both_is_refused_when_its_manifest_is_read(self):
        cases = [dict(name="taskbar"), dict(permissions=["system"]), dict(permissions=["service:audit"]),
                 dict(permissions=["storage", "service:files", "uses:notes"])]
        for extra in cases:
            for modes in (["tui"], ["graphical"], ["cmd"], ["tui", "cmd"], ["graphical", "cmd"]):
                with self.subTest(extra=extra, modes=modes):
                    with self.assertRaises(KAppError) as cm:
                        manifest(modes=modes, **extra)
                    self.assertIn("tui and graphical", str(cm.exception))
            self.assertEqual(manifest(modes=["tui", "graphical"], **extra).modes, ("tui", "graphical"))
            self.assertEqual(manifest(modes=["graphical", "cmd", "tui"], **extra).modes, ("graphical", "cmd", "tui"))

    def test_the_default_modes_do_not_slip_a_system_app_through(self):
        with self.assertRaises(KAppError):
            manifest(permissions=["system"])                              # no "modes" key: the default is tui only

    def test_which_apps_are_system_apps(self):
        self.assertTrue(is_system_app("taskbar", []))
        self.assertTrue(is_system_app("anything", ["system"]))
        self.assertTrue(is_system_app("anything", ["service:audit"]))
        self.assertFalse(is_system_app("notes", ["storage", "network", "ai", "owns:x", "ask:apps"]))
        self.assertEqual(SYSTEM_MODES, ("tui", "graphical"))

    def test_every_shipped_system_app_says_so_in_its_manifest(self):
        """Every manifest in the repo that a system app ships with parses, and so says tui and graphical."""
        found = 0
        for path in sorted(ROOT.glob("apps/**/manifest.json")) + sorted(ROOT.glob("store/**/manifest.json")) \
                + sorted(ROOT.glob("examples/**/manifest.json")):
            d = json.loads(path.read_text())
            if is_system_app(d.get("name", ""), d.get("permissions", [])):
                found += 1
                with self.subTest(path=str(path.relative_to(ROOT))):
                    m = Manifest.parse(path.read_bytes())
                    self.assertTrue(set(SYSTEM_MODES) <= set(m.modes))
        self.assertGreater(found, 20)
        from kos import sysapps
        for e in sysapps.entries():
            m = Manifest.parse(json.dumps(sysapps.manifest(e)).encode())
            self.assertTrue(set(SYSTEM_MODES) <= set(m.modes), e.name)

    def test_a_text_page_system_app_asks_the_sdk_to_draw_its_pages(self):
        """A system app that has no graphical screens of its own must say App(pages=True), or it would send a
        text page into a graphical session and the OS would refuse it."""
        for path in sorted(ROOT.glob("apps/**/manifest.json")) + sorted(ROOT.glob("store/**/manifest.json")):
            d = json.loads(path.read_text())
            if not is_system_app(d.get("name", ""), d.get("permissions", [])):
                continue
            code = "".join(p.read_text() for p in path.parent.glob("*.py"))
            if "App(" not in code or "present(" in code or "Canvas" in code:
                continue                                    # draws its own frames (or is not an SDK app)
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertIn("App(pages=True)", code)


class FakeSock:
    """Enough of a socket for kos.sdk.App: what the OS sent in, what the app sent out."""

    def __init__(self, events):
        self.inbox = b"".join(json.dumps(e).encode() + b"\n" for e in events)
        self.out = []

    def makefile(self, mode):
        return io.BytesIO(self.inbox)

    def sendall(self, data):
        self.out.extend(json.loads(line) for line in data.decode().splitlines())


class TestPagesDrawnGraphically(unittest.TestCase):
    """App(pages=True): a text-page app opened graphically (or in chars) is drawn as a page with buttons."""
    COLS, ROWS = 80, 16
    W, H = COLS * CELL_W, ROWS * CELL_H

    def hello(self, mode="graphical"):
        return {"cmd": "hello", "mode": mode, "width": self.W, "height": self.H}

    def buttons(self):
        return page_canvas(self.COLS, self.ROWS, "Pager", ["a"], "")[1]

    def click(self, x, y, pressed=True):
        return {"cmd": "button", "button": "left", "pressed": pressed, "x": x, "y": y}

    def centre(self, key):
        bx, by, bw, bh, _ = next(b for b in self.buttons() if b[4] == key)
        return bx + bw // 2, by + bh // 2

    def run_app(self, events, pages=True):
        sock = FakeSock(events)
        app = App(sock, pages=pages)
        seen = []
        for ev in app.events():
            seen.append(ev)
            if ev["cmd"] == "hello":
                app.screen("Pager", ["line one", "line two"], "ok")
        return app, seen, sock.out

    def test_the_app_is_told_tui_in_cells_and_its_page_goes_out_as_a_frame(self):
        app, seen, out = self.run_app([self.hello()])
        self.assertEqual(seen[0], {"cmd": "hello", "mode": "tui", "width": self.COLS, "height": self.ROWS - 3})
        self.assertEqual((app.mode, app.width, app.height), ("tui", self.COLS, self.ROWS - 3))
        self.assertEqual([m["cmd"] for m in out], ["frame"])
        msg = validate_app_message(out[0], "graphical")                  # what the OS accepts, as sent
        self.assertEqual(msg, validate_app_message(out[0], "chars"))
        self.assertIn(["text", 0, CELL_H + 2, "line one", "#e0e0e0", 1], msg["ops"])

    def test_in_a_tui_session_nothing_changes(self):
        app, seen, out = self.run_app([self.hello("tui")])
        self.assertEqual([m["cmd"] for m in out], ["screen"])
        self.assertEqual(app.mode, "tui")

    def test_without_pages_a_graphical_hello_is_left_alone(self):
        app, seen, out = self.run_app([self.hello()], pages=False)
        self.assertEqual(seen[0]["mode"], "graphical")
        self.assertEqual([m["cmd"] for m in out], ["screen"])        # and the OS would refuse it: say pages=True

    def test_clicking_a_button_is_pressing_its_key_and_its_release_is_dropped(self):
        evs = [self.hello()]
        for k in ("down", "down", "up", "enter", "escape"):
            evs += [self.click(*self.centre(k)), self.click(*self.centre(k), pressed=False)]
        _, seen, _ = self.run_app(evs)
        self.assertEqual([e for e in seen[1:]], [{"cmd": "key", "key": k} for k in ("down", "down", "up", "enter", "escape")])

    def test_any_other_click_is_the_cell_a_tui_app_would_be_told(self):
        _, seen, _ = self.run_app([self.hello(), self.click(3 * CELL_W + 1, 2 * CELL_H + 5),
                                   {"cmd": "pointer", "x": 0, "y": 0}, {"cmd": "scroll", "dy": 1, "x": 13, "y": 30},
                                   {**self.click(*self.centre("down")), "button": "right"}])
        bx, by = self.centre("down")
        self.assertEqual(seen[1:], [self.click(3, 1), {"cmd": "pointer", "x": 0, "y": -1},
                                    {"cmd": "scroll", "dy": 1, "x": 2, "y": 1},
                                    {**self.click(bx // CELL_W, by // CELL_H - 1), "button": "right"}])

    def test_hostile_coordinates_pass_through_for_the_app_to_ignore(self):
        for ev in ({"cmd": "button", "button": "left", "pressed": True, "x": "7", "y": None},
                   {"cmd": "button", "button": "left", "pressed": True, "x": True, "y": 1.5}):
            self.assertEqual(page_event(ev, self.buttons()), ev)

    def test_what_is_drawn_as_a_button_in_chars_mode_is_exactly_what_a_click_on_it_hits(self):
        _, _, out = self.run_app([self.hello("graphical")])
        s = TextDrawSurface(-1, self.COLS, self.ROWS + 2, "pager", ascii_only=True)
        self.assertEqual(s.hello_size(), (self.W, self.H))
        s.present(frame(out[0]["ops"]))
        rows = s.rows_text()
        bar = next(r for r, line in enumerate(rows) if "[ Back ]" in line)
        buttons = self.buttons()
        for label, key in PAGE_BUTTONS:
            col = rows[bar].index(f"[ {label} ]")
            for c in range(col, col + len(label) + 4):                   # every cell of "[ Label ]", brackets too
                px, py = s.to_app_coords(c, bar + 1)
                self.assertEqual(page_event(self.click(px, py), buttons), {"cmd": "key", "key": key}, (label, c))
            for c in (col - 1, col + len(label) + 4):                    # the cell either side is not part of it
                px, py = s.to_app_coords(c, bar + 1)
                self.assertEqual(page_event(self.click(px, py), buttons)["cmd"], "button", (label, c))
        self.assertEqual(rows[1][:8], "line one")

    def test_the_page_is_drawn_from_the_lines_within_what_validates(self):
        cv, buttons = page_canvas(self.COLS, self.ROWS, "T" * 500, ["x" * 900] * 400, "s" * 900)
        msg = validate_app_message({"cmd": "frame", "ops": cv.ops}, "chars")
        self.assertEqual(len(msg["ops"]), len(cv.ops))
        self.assertEqual(len(buttons), 4)
        self.assertTrue(all(bx % CELL_W == 0 and by % CELL_H == 0 and bw % CELL_W == 0 for bx, by, bw, _, _ in buttons))


class TestInASession(unittest.TestCase):
    """The OS side: a click becomes a command at the centre of the cell, and the app's frame lands on the grid."""

    def setUp(self):
        self.a, self.b = socket.socketpair()
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)
        self.surface = TextDrawSurface(-1, 40, 12, "hello", ascii_only=True)
        self.session = Session(name="hello", mode="chars", channel=Channel(self.a), proc=None, surface=self.surface,
                               devices=None, authority=types.SimpleNamespace(prompter=None))
        self.session.booted = {"mouse", "keyboard"}

    def sent(self):
        self.b.settimeout(1)
        return [json.loads(line) for line in self.b.recv(65536).decode().splitlines()]

    def test_the_app_is_told_graphical_and_the_size_of_the_drawing_area(self):
        self.session._send({"cmd": "hello", "mode": wire_mode(self.session.mode),
                            "width": self.surface.hello_size()[0], "height": self.surface.hello_size()[1]})
        self.assertEqual(self.sent(), [{"cmd": "hello", "mode": "graphical", "width": 240, "height": 120}])

    def test_a_click_reaches_the_app_at_the_centre_of_its_cell(self):
        self.session.route({"type": "button", "button": "left", "pressed": True, "x": 5, "y": 4})
        self.session.route({"type": "pointer", "x": 0, "y": 1})
        self.session.route({"type": "scroll", "dy": 1, "x": 39, "y": 10})
        self.assertEqual(self.sent(), [
            {"cmd": "button", "button": "left", "pressed": True, "x": 5 * 6 + 3, "y": 3 * 12 + 6},
            {"cmd": "pointer", "x": 3, "y": 6},
            {"cmd": "scroll", "dy": 1, "x": 39 * 6 + 3, "y": 9 * 12 + 6}])

    def test_the_app_sends_a_frame_and_the_os_draws_it(self):
        self.b.sendall((json.dumps({"cmd": "frame", "ops": [["clear", BLACK], ["text", 6, 12, "OK", WHITE, 1]]})
                        + "\n").encode())
        time.sleep(0.05)
        self.session.handle_app()
        self.assertTrue(self.surface.has_content)
        self.assertEqual(self.surface.rows_text()[1][:4], " OK ")
        self.b.sendall((json.dumps({"cmd": "screen", "title": "t", "lines": [], "status": ""}) + "\n").encode())
        time.sleep(0.05)
        with self.assertRaises(ProtocolError):                           # a text page is not a thing in chars mode
            self.session.handle_app()

    def test_an_app_in_a_chars_session_opens_others_drawn_with_characters(self):
        asked = []
        self.session.bridge = types.SimpleNamespace(handle=lambda msg, reply, auth: asked.append(msg))
        for mode in ("graphical", "tui", "cmd", "chars"):
            self.session._on_request({"cmd": "request", "action": "open", "app": "hello", "mode": mode, "address": ""})
        self.assertEqual([m["mode"] for m in asked], ["chars", "tui", "cmd", "chars"])

    def test_no_mouse_booted_means_no_click_reaches_the_app(self):
        self.session.booted = {"keyboard"}
        self.session.route({"type": "button", "button": "left", "pressed": True, "x": 5, "y": 4})
        self.b.setblocking(False)
        with self.assertRaises(BlockingIOError):
            self.b.recv(100)


class TestTheCommandLine(unittest.TestCase):
    def test_run_and_open_take_chars(self):
        from kos import cli
        self.assertEqual(cli._parse_run_target(["chars", "hello"]), ("chars", "hello"))
        self.assertEqual(cli._parse_run_target(["hello"]), ("tui", "hello"))
        with self.assertRaises(KAppError):
            cli._parse_run_target(["char", "hello"])
        args = cli.build_parser().parse_args(["open", "chars", "hello"])
        self.assertEqual((args.mode, args.name), ("chars", "hello"))
        self.assertTrue(cli.build_parser().parse_args(["boot", "desktop", "--chars"]).chars)

    def test_the_surface_for_chars_mode_is_the_character_drawing_one_with_terminal_input(self):
        from kos import cli
        term = types.SimpleNamespace(size=lambda: (100, 30), read_keys=lambda: None)
        surf, devices = cli._build_surface("chars", "hello", term)
        self.assertIsInstance(surf, TextDrawSurface)
        self.assertEqual((surf.cols, surf.rows), (100, 30))
        self.assertFalse(devices.cell_to_pixels)             # clicks arrive as cells; the surface maps them to pixels


if __name__ == "__main__":
    unittest.main()
