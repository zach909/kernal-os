"""The Mac's look: kos/look.py, the red button in the SDK, and the desktop's Dock. Run: python3 -m unittest tests.test_look"""

import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import look, protocol, windows3d  # noqa: E402
from kos.display import Framebuffer  # noqa: E402
from kos.sdk import App, Canvas, page_canvas  # noqa: E402
from kos.textdraw import TextDrawSurface  # noqa: E402

spec = importlib.util.spec_from_file_location("look_desktop", ROOT / "apps" / "desktop" / "app.py")
desk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desk)


def paint(canvas, width, height):
    ops = protocol.validate_app_message({"cmd": "frame", "ops": canvas.ops}, "graphical")["ops"]
    f = Framebuffer(width, height)
    f.apply(ops)
    return f


def contrast(a, b):
    def light(c):
        v = [int(c[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        v = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in v]
        return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]
    x, y = sorted((light(a), light(b)))
    return (y + 0.05) / (x + 0.05)


class Sock:
    def __init__(self, events):
        self.inbox, self.out = b"".join(json.dumps(e).encode() + b"\n" for e in events), []

    def makefile(self, mode):
        return io.BytesIO(self.inbox)

    def sendall(self, data):
        self.out.extend(json.loads(line) for line in data.decode().splitlines())


def click(x, y, pressed=True, button="left"):
    return {"cmd": "button", "button": button, "pressed": pressed, "x": x, "y": y}


class TestLook(unittest.TestCase):
    def test_a_box_is_the_same_from_all_four_corners_and_stays_inside(self):
        for w, h, r in ((40, 30, 9), (13, 13, 6), (50, 12, 4), (3, 3, 9), (20, 1, 4)):
            for on in (None, "#000000"):
                f = paint((lambda c: (look.box(c, 5, 5, w, h, r, "#ffffff", on), c)[1])(Canvas().clear("#000000")), w + 10, h + 10)
                rows = [[f.pixel(x, y)[0] for x in range(w + 10)] for y in range(h + 10)]
                self.assertEqual(rows, rows[::-1], (w, h, r))
                self.assertEqual(rows, [row[::-1] for row in rows])
                self.assertEqual(sum(rows[4]) + sum(row[4] for row in rows), 0)
                self.assertEqual(rows[5 + h // 2][5 + w // 2], 255)

    def test_the_bar_shows_three_buttons_and_the_name_in_the_middle(self):
        c = Canvas().clear(look.BODY).window(400, "Clock")
        f = paint(c, 400, 100)
        seen = {"#%02x%02x%02x" % f.pixel(x, look.TITLE_H // 2) for x in range(60)}
        self.assertLessEqual({look.RED, look.YELLOW, look.GREEN}, seen)
        x = next(op[1] for op in c.ops if op[0] == "text")
        self.assertLessEqual(abs(x * 2 + 5 * 6 - 400), 2)

    def test_long_names_and_small_windows_never_run_over_the_buttons(self):
        for width in (12, 60, 90, 200, 640):
            c = Canvas().clear(look.BODY).window(width, "N" * 300, "/a/long/path" * 30)
            for op in c.ops:
                if op[0] == "text":
                    self.assertGreaterEqual(op[1], 40)
                    self.assertLessEqual(op[1] + 6 * len(op[3]), max(width, op[1]))

    def test_words_can_be_read(self):
        for ink, ground in ((look.INK, look.BAR), (look.INK, look.BODY), (look.DIM, look.BODY), (look.DIM, look.BAR),
                            ("#ffffff", look.BUTTON), ("#ffffff", look.ACCENT), ("#e0e0e0", look.BODY)):
            self.assertGreaterEqual(contrast(ink, ground), 4.5, (ink, ground))
        for y in range(0, 401, 10):
            self.assertGreaterEqual(contrast("#ffffff", desk.wall(y, 400, None)), 4.5, y)

    def test_a_page_in_chars_mode_shows_the_three_marks_the_name_and_the_buttons(self):
        c, _ = page_canvas(60, 12, "Pager", ["one"], "ok")
        s = TextDrawSurface(-1, 60, 14, "pager", ascii_only=True)
        s.present({"ops": c.ops})
        rows = s.rows_text()
        self.assertIn("Pager", rows[0])
        self.assertEqual([x for x, ch in enumerate(rows[0]) if ch == "-"], [1, 3, 5])
        self.assertIn("[ Back ]", rows[-1])


class TestRedButton(unittest.TestCase):
    def run_app(self, events, pages):
        app = App(Sock([{"cmd": "hello", "mode": "graphical", "width": 480, "height": 240}, *events]), pages=pages)
        seen = []
        for ev in app.events():
            seen.append(ev)
            if ev["cmd"] == "hello":
                app.screen("Pager", ["one"], "") if pages else app.present(Canvas().clear("#000000").window(480, "W"))
            elif ev.get("key") == "x":
                app.present(Canvas().clear("#000000"))
            elif ev.get("key") == "y":
                app.present(Canvas().rect(1, 100, 5, 5, "#ffffff"))
        return seen

    def test_it_ends_the_app_as_the_os_would(self):
        for pages in (False, True):
            seen = self.run_app([click(9, 6), {"cmd": "key", "key": "a"}], pages)
            self.assertEqual([e["cmd"] for e in seen], ["hello"], pages)

    def test_nothing_else_does(self):
        others = [click(9, 6, pressed=False), click(9, 6, button="right"), click(34, 6), click(9, 40), {"cmd": "pointer", "x": 9, "y": 6},
                  click("9", None), click(True, 6)]
        for pages in (False, True):
            self.assertEqual(len(self.run_app([*others, {"cmd": "key", "key": "a"}], pages)), len(others) + 2)

    def test_a_page_without_a_bar_has_no_red_button_and_a_change_to_the_page_keeps_it(self):
        self.assertEqual(len(self.run_app([{"cmd": "key", "key": "x"}, click(9, 6)], False)), 3)
        self.assertEqual(len(self.run_app([{"cmd": "key", "key": "y"}, click(9, 6)], False)), 2)


class Screen:
    mode = "graphical"

    def __init__(self, width, height):
        self.width, self.height = width, height

    def present(self, c):
        self.ops = protocol.validate_app_message({"cmd": "frame", "ops": c.ops}, "graphical")["ops"]


def state(names, opened=(), **more):
    return {"installed": [{"name": n, "modes": ["tui"]} for n in names], "sel": 0, "top": 0, "note": "", "background": None, "hover": None,
            "open": [{"name": n, "id": n + "-1", "status": "running"} for n in opened], "now": desk.now_parts(0), **more}


class TestDock(unittest.TestCase):
    NAMES = ["files", "terminal", "chess", "weather", "calculator"]

    def test_it_holds_the_favourites_that_are_installed_then_what_else_is_open(self):
        st = state(self.NAMES, ["chess", "terminal", "desktop"])
        slots, line = desk.dock(640, st["installed"], st["open"])
        self.assertEqual([n for _, n, _ in slots], ["app-library", "search", "files", "calculator", "terminal", "chess"])
        self.assertEqual([n for _, n, i in slots if i], ["terminal", "chess"])
        self.assertTrue(slots[4][0] < line < slots[5][0])
        self.assertIsNone(desk.dock(640, st["installed"], [])[1])

    def test_a_click_on_an_icon_finds_its_app_and_beside_it_nothing(self):
        for width, height in ((640, 400), (1280, 800), (320, 200)):
            st = state(self.NAMES, ["chess"])
            slots, _ = desk.dock(width, st["installed"], st["open"])
            self.assertTrue(all(0 <= x and x + desk.DOCK_SLOT <= width for x, _, _ in slots))
            y = height - desk.DOCK_GAP - desk.DOCK_H // 2
            for x, name, _ in slots:
                self.assertEqual(desk.dock_at(x + 20, y, width, height, st["installed"], st["open"]), name)
            self.assertIsNone(desk.dock_at(slots[0][0] - 1, y, width, height, st["installed"], st["open"]))
            self.assertIsNone(desk.dock_at(slots[0][0] + 20, 60, width, height, st["installed"], st["open"]))

    def test_every_size_and_number_of_apps_is_a_valid_frame_also_in_3d(self):
        many = [f"app-{i}" for i in range(400)] + self.NAMES
        for size in ((320, 200), (640, 400), (1280, 800), (1920, 1080)):
            for names in ([], self.NAMES, many):
                for more in ({}, {"hover": "dock:files", "note": "x" * 200}, {"hover": "clock", "background": "#ffffff"}):
                    a = Screen(*size)
                    desk.draw_graphical(a, state(names, names[:30], **more))
                    windows3d.stand(a.ops, (9, 9), (-1, -1), *size)

    def test_all_icons_of_a_row_stand_up_and_none_takes_its_neighbour_for_the_ground(self):
        a = Screen(640, 400)
        desk.draw_graphical(a, state(self.NAMES, ["chess"]))
        found = windows3d.parts(a.ops, 640, 400)
        tiles = [p for p in found if (p.x1 - p.x0, p.y1 - p.y0) == (desk.ICON, desk.ICON)]
        self.assertEqual(len(tiles), len(self.NAMES) + 1)
        docked = [p for p in found if (p.x1 - p.x0, p.y1 - p.y0) == (desk.DOCK_ICON, desk.DOCK_ICON)]
        self.assertEqual((len(docked), len({p.ground for p in docked})), (6, 1))

    def test_names_are_written_as_people_write_them(self):
        self.assertEqual([desk.nice(n) for n in ("device-settings", "ai-audit", "store.notes", "chess")],
                         ["Device settings", "AI audit", "Notes", "Chess"])


if __name__ == "__main__":
    unittest.main()
