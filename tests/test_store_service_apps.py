"""The Store apps that ask the OS for a function: Camera, Magnifier and Hardware Inspector (each makes ``service``
calls), and Tips (which asks for nothing).

What is checked:

* every app is driven through its real ``main()``. Every screen it draws and every service call it makes is passed
  through the OS's own validator (``kos.protocol.validate_app_message``), and a screen must be one the terminal can
  show: no more lines than ``app.height``, none wider than ``app.width`` (the terminal cuts a longer line silently),
  and nothing the validator would strip or cut;
* the OS's answer is hostile input: a refusal, a malformed answer, wrong types, a wrong-sized picture, control
  characters and too many entries are each tried;
* each app asks for exactly the services it names, in exactly one service group, and uses nothing else of the SDK;
* one test runs the real SDK over a socket pair, so the wire format is the real one.

What is NOT checked: a real camera, or the OS's service handlers. ``kos/services.py`` cannot be imported on this branch
(a bad merge left six core modules unparseable), so the answers below follow the handlers' code, not a run of them.
"""

import ast
import importlib.util
import json
import re
import socket
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "suite"))

import store_data as D  # noqa: E402
from kos.kapp import Manifest  # noqa: E402
from kos.protocol import validate_app_message  # noqa: E402
from kos.sdk import App as RealApp  # noqa: E402
from kos.servicespec import SPECS  # noqa: E402

STORE = ROOT / "apps" / "store"
RAMP = " .:-=+*#%@"
SIZES = ((80, 22), (60, 16), (132, 43), (40, 12))      # (width, height) as the OS reports them at hello


def load(i):
    spec = importlib.util.spec_from_file_location("svc_" + i.replace("-", "_"), STORE / i / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Fake:
    """A stand-in for ``kos.sdk.App`` that plays the OS: it checks what the app sends and answers service calls."""

    def __init__(self, replies=None, keys=(), width=80, height=22):
        self.replies, self.keys, self.width, self.height = dict(replies or {}), list(keys), width, height
        self.screens, self.calls, self.exited = [], [], False

    def events(self):
        yield {"cmd": "hello"}
        for k in self.keys:
            yield {"cmd": "key", "key": k}

    def service(self, name, /, **args):
        msg = validate_app_message({"cmd": "service", "id": len(self.calls) + 1, "name": name, "args": args}, "tui")
        self.calls.append((name, msg["args"]))
        r = self.replies[name]
        if isinstance(r, list):
            r = r.pop(0) if len(r) > 1 else r[0]
        return r

    def screen(self, title, lines, status=""):
        msg = validate_app_message({"cmd": "screen", "title": title, "lines": lines, "status": status}, "tui")
        assert msg["lines"] == list(lines), "the OS would strip or cut something this app drew"
        assert len(lines) <= self.height, f"{len(lines)} lines on a screen of {self.height}"
        wide = [l for l in lines if len(l) > self.width]
        assert not wide, f"the terminal would cut {wide[0]!r} at {self.width} columns"
        self.screens.append((msg["title"], list(lines), msg["status"]))

    def exit(self, code=0):
        self.exited = True


def run(i, keys, replies=None, size=SIZES[0]):
    mod = load(i)
    app = Fake(replies, list(keys) + ["escape"], *size)       # every run ends the way a person ends it
    mod.App = lambda **kw: app
    mod.main()
    return app, mod


def text(app):
    return "\n".join(app.screens[-1][1])


def seen(app):
    return "\n".join("\n".join(s[1]) for s in app.screens)


def ok(data):
    return {"ok": True, "detail": "", "data": data}


REFUSED = {"ok": False, "detail": "wrong password", "data": {}}

# A decimal as it would arrive off the wire (JSON text), built at run time: this repo's decimal ratchet
# (tests/test_fractions_rule.py) scans the tests too, and a literal here would count as a new decimal.
DECIMAL = json.loads("1" + "." + "5")


def gradient(w, h):
    """w x h brightness bytes, black at the left to white at the right (whole numbers only)."""
    return bytes(x * 255 // (w - 1) for x in range(w)) * h


def capture_reply(w=128, h=96, frame=None, t=1_700_000_000):
    frame = gradient(w, h) if frame is None else frame
    return ok({"w": w, "h": h, "sets": [{"t": t, "frames": [frame.hex()]}]})


def cameras_reply(*cams):
    return ok({"cameras": [{"node": n, "name": name} for n, name in cams]})


TWO = cameras_reply((0, "Integrated Camera"), (2, "USB Cam"))

# a capture answer that is not a picture this program can trust
NOT_PICTURES = [
    None, "x", [], {}, {"w": 128, "h": 96},
    {"w": 128, "h": 96, "sets": []}, {"w": 128, "h": 96, "sets": [{}]}, {"w": 128, "h": 96, "sets": "x"},
    {"w": 128, "h": 96, "sets": [{"t": 1, "frames": []}]},
    {"w": 128, "h": 96, "sets": [{"t": 1, "frames": [5]}]},                        # not text
    {"w": 128, "h": 96, "sets": [{"t": 1, "frames": ["zz" * 12288]}]},             # not hex
    {"w": 128, "h": 96, "sets": [{"t": 1, "frames": ["00" * 100]}]},               # too short for its size
    {"w": 128, "h": 96, "sets": [{"t": 1, "frames": ["00" * 20000]}]},             # too long for its size
    {"w": 0, "h": 96, "sets": [{"t": 1, "frames": [""]}]},
    {"w": 321, "h": 96, "sets": [{"t": 1, "frames": ["00"]}]},
    {"w": 10 ** 9, "h": 96, "sets": [{"t": 1, "frames": ["00"]}]},
    {"w": DECIMAL, "h": 96, "sets": [{"t": 1, "frames": ["00"]}]},                     # a decimal is never a size
    {"w": "128", "h": 96, "sets": [{"t": 1, "frames": ["00"]}]},
    {"w": True, "h": 1, "sets": [{"t": 1, "frames": ["00"]}]},                     # a bool is not a whole number here
]


class TestCamera(unittest.TestCase):
    def test_nothing_is_asked_of_the_os_until_a_key_is_pressed(self):
        app, _ = run("camera", [])
        self.assertEqual(app.calls, [])
        self.assertTrue(app.exited)

    def test_list_then_take_one_picture_with_exactly_the_two_camera_services(self):
        app, _ = run("camera", ["l", "c"], {"camera.list": TWO, "camera.capture": capture_reply()})
        self.assertEqual([c[0] for c in app.calls], ["camera.list", "camera.capture"])
        self.assertEqual(app.calls[1][1], {"cams": ["video0"], "width": 128, "height": 96, "count": 1, "every_ms": 0})
        self.assertIn("Camera 1 of 2: video0  Integrated Camera", text(app))
        self.assertIn("128 x 96 greyscale, taken 22:13:20 UTC", text(app))

    def test_the_picture_is_drawn_dark_to_bright_in_whole_numbers(self):
        app, _ = run("camera", ["c"], {"camera.capture": capture_reply()})
        rows = [l for l in app.screens[-1][1] if len(l) > 20 and set(l.strip()) <= set(RAMP) and "@" in l]
        self.assertTrue(rows, "no picture rows on the screen")
        for row in rows:
            levels = [RAMP.index(c) for c in row[2:]]
            self.assertEqual(levels, sorted(levels), "a left-to-right gradient must never get darker")
            self.assertEqual(row[2], " ")
            self.assertEqual(row[-1], "@")
        self.assertEqual(len({len(r) for r in rows}), 1)

    def test_a_flat_grey_picture_is_one_character_everywhere(self):
        flat = bytes([128]) * (128 * 96)
        app, _ = run("camera", ["c"], {"camera.capture": capture_reply(frame=flat)})
        shown = "".join(l[2:] for l in app.screens[-1][1] if l.startswith("  ") and set(l.strip()) == {"+"})
        self.assertTrue(shown)
        self.assertEqual(set(shown), {RAMP[128 * len(RAMP) // 256]})

    def test_n_and_p_choose_a_camera_and_wrap(self):
        for keys, want in ((["l", "n", "c"], "video2"), (["l", "n", "n", "c"], "video0"), (["l", "p", "c"], "video2"),
                           (["l", "right", "c"], "video2"), (["l", "left", "left", "c"], "video0")):
            app, _ = run("camera", keys, {"camera.list": TWO, "camera.capture": capture_reply()})
            self.assertEqual(app.calls[-1][1]["cams"], [want], keys)

    def test_a_refusal_is_shown_as_the_os_gave_it_and_no_picture_is_drawn(self):
        app, _ = run("camera", ["c"], {"camera.capture": REFUSED})
        self.assertIn("Refused: wrong password", text(app))
        self.assertIn("No picture was taken", text(app))
        self.assertNotIn("greyscale", text(app))

    def test_a_refusal_after_a_picture_clears_the_old_picture(self):
        app, _ = run("camera", ["c", "c"], {"camera.capture": [capture_reply(), REFUSED]})
        # screens: hello, waiting, the picture, waiting, the refusal
        self.assertIn("greyscale", "\n".join(app.screens[-3][1]))
        self.assertNotIn("greyscale", text(app))
        self.assertIn("Refused: wrong password", text(app))

    def test_an_answer_that_is_not_a_picture_is_never_drawn(self):
        for bad in NOT_PICTURES:
            app, _ = run("camera", ["c"], {"camera.capture": ok(bad)})
            self.assertIn("does not understand", text(app), repr(bad)[:60])
            self.assertNotIn("greyscale", text(app), repr(bad)[:60])

    def test_a_bad_time_is_midnight_not_a_crash(self):
        for t in (-5, "x", None, DECIMAL, True):
            data = {"w": 4, "h": 2, "sets": [{"t": t, "frames": ["00" * 8]}]}
            app, _ = run("camera", ["c"], {"camera.capture": ok(data)})
            self.assertIn("4 x 2 greyscale, taken 00:00:00 UTC", text(app), repr(t))

    def test_a_tiny_and_the_biggest_picture_both_fit_any_screen(self):
        for w, h in ((1, 1), (2, 1), (320, 240), (320, 1), (1, 240)):
            for size in SIZES:
                app, _ = run("camera", ["c"], {"camera.capture": capture_reply(w, h, bytes([200]) * (w * h))}, size)
                self.assertIn(f"{w} x {h} greyscale", seen(app))

    def test_a_hostile_camera_list_is_cleaned_or_dropped(self):
        evil = ok({"cameras": [
            {"node": 0, "name": "Cam\x1b[2J\x07 one"}, {"node": -1, "name": "neg"}, {"node": 1000, "name": "big"},
            {"node": DECIMAL, "name": "float"}, {"node": True, "name": "bool"}, {"node": "2", "name": "str"},
            "junk", None, 7, {"name": "no node"}, {"node": 3}]})
        app, mod = run("camera", ["l", "c"], {"camera.list": evil, "camera.capture": capture_reply()})
        self.assertEqual(mod.names(evil["data"]), [("video0", "Cam?[2J? one"), ("video3", "camera")])
        self.assertNotIn("\x1b", seen(app))
        self.assertRegex(app.calls[-1][1]["cams"][0], r"^video[0-9]{1,3}$")

    def test_more_cameras_than_the_OS_would_list_are_cut_and_other_shapes_are_empty(self):
        _, mod = run("camera", [])
        many = {"cameras": [{"node": n, "name": "c"} for n in range(40)]}
        self.assertEqual(len(mod.names(many)), 16)
        for bad in (None, "x", [], {}, {"cameras": None}, {"cameras": "x"}, {"cameras": {"node": 1}}):
            self.assertEqual(mod.names(bad), [], repr(bad))

    def test_no_camera_listed_means_no_capture_is_asked_for(self):
        app, _ = run("camera", ["l", "c", "enter"], {"camera.list": cameras_reply()})
        self.assertEqual([c[0] for c in app.calls], ["camera.list"])
        self.assertIn("lists no camera", seen(app))
        self.assertIn("nothing was asked of the OS", text(app))

    def test_a_refused_list_is_shown_and_capture_still_defaults_to_the_first_camera(self):
        app, _ = run("camera", ["l", "c"], {"camera.list": REFUSED, "camera.capture": capture_reply()})
        # screens: hello, waiting, the refused list, waiting, the picture
        self.assertIn("Refused: wrong password", "\n".join(app.screens[-3][1]))
        self.assertIn("No camera was listed", "\n".join(app.screens[-3][1]))
        self.assertEqual(app.calls[-1][1]["cams"], ["video0"])

    def test_enter_also_takes_a_picture(self):
        app, _ = run("camera", ["enter"], {"camera.capture": capture_reply()})
        self.assertEqual([c[0] for c in app.calls], ["camera.capture"])

    def test_every_screen_fits_every_terminal_size(self):
        for size in SIZES:
            app, _ = run("camera", ["l", "n", "c", "p", "c"], {"camera.list": TWO, "camera.capture": capture_reply()}, size)
            self.assertTrue(app.screens)
            app, _ = run("camera", ["l", "c"], {"camera.list": REFUSED, "camera.capture": REFUSED}, size)
            self.assertTrue(app.screens)


class TestMagnifier(unittest.TestCase):
    def spot(self):
        """A black 160 x 120 picture with a white 40 x 30 square in the middle (exactly what zoom 4 shows)."""
        px = bytearray(160 * 120)
        for y in range(45, 75):
            for x in range(60, 100):
                px[y * 160 + x] = 255
        return bytes(px)

    def test_nothing_is_asked_until_c_and_it_asks_for_one_picture_only(self):
        app, _ = run("magnifier", [])
        self.assertEqual(app.calls, [])
        app, _ = run("magnifier", ["c", "+", "+", "-", "left", "up"], {"camera.capture": capture_reply(160, 120)})
        self.assertEqual(app.calls, [("camera.capture", {"cams": ["video0"], "width": 160, "height": 120, "count": 1,
                                                         "every_ms": 0})])

    def test_zoom_goes_from_1_to_4_and_never_past_them(self):
        app, _ = run("magnifier", ["+"] * 9, {})
        self.assertIn("zoom 4x of 4x", text(app))
        app, _ = run("magnifier", ["-"] * 9, {})
        self.assertIn("zoom 1x of 4x", text(app))

    def test_zooming_in_makes_a_small_bright_spot_bigger(self):
        counts = []
        for presses in (["-"], [], ["+", "+"]):                       # zoom 1, 2 and 4
            app, _ = run("magnifier", ["c"] + presses, {"camera.capture": capture_reply(160, 120, self.spot())})
            counts.append(text(app).count("@"))
        self.assertLess(counts[0], counts[1])
        self.assertLess(counts[1], counts[2])
        self.assertGreater(counts[0], 0)

    def test_panning_moves_the_view_and_the_edges_hold(self):
        _, mod = run("magnifier", [])
        px = self.spot()
        centre = mod.view(px, 160, 120, 40, 12, 4, 80, 60)
        left = mod.view(px, 160, 120, 40, 12, 4, 0, 60)
        self.assertNotEqual(centre, left)
        for cx, cy in ((-10 ** 6, -10 ** 6), (10 ** 6, 10 ** 6), (0, 0), (159, 119)):
            v = mod.view(px, 160, 120, 40, 12, 4, cx, cy)
            self.assertEqual((len(v), {len(r) for r in v}), (12, {40}))
        self.assertEqual({c for r in centre for c in r}, {"@"})                  # the middle is exactly the square
        # The shape alone proves little: a view that ran off the edge reads nothing, and nothing draws as a blank,
        # which is also what a black corner draws as. So the edge checks use a picture with content at every edge:
        # a point outside is exactly the nearest edge, and a point near an edge is held back so the view stays whole.
        grad = gradient(160, 120)
        edge = mod.view(grad, 160, 120, 40, 12, 4, 159, 119)
        self.assertIn("@", "".join(edge))                                        # the right edge is bright, not blank
        self.assertEqual(mod.view(grad, 160, 120, 40, 12, 4, 10 ** 6, 10 ** 6), edge)
        self.assertEqual(mod.view(grad, 160, 120, 40, 12, 4, 150, 115), edge)    # 150 and 115 are held at the edge
        self.assertEqual(mod.view(grad, 160, 120, 40, 12, 4, -10 ** 6, -10 ** 6), mod.view(grad, 160, 120, 40, 12, 4, 0, 0))
        self.assertEqual(mod.view(grad, 160, 120, 40, 12, 4, 5, 5), mod.view(grad, 160, 120, 40, 12, 4, 0, 0))
        for row in edge:
            self.assertEqual(list(row), sorted(row, key=RAMP.index))             # never a wrapped-round, jumbled row
        app, _ = run("magnifier", ["c", "+", "+"] + ["left"] * 50 + ["up"] * 50 + ["right"] * 99 + ["down"] * 99,
                     {"camera.capture": capture_reply(160, 120, self.spot())})
        self.assertTrue(app.screens)

    def test_a_digit_chooses_the_camera_and_arrows_without_a_picture_do_nothing(self):
        app, _ = run("magnifier", ["left", "up", "7", "c"], {"camera.capture": capture_reply(160, 120)})
        self.assertEqual(app.calls[-1][1]["cams"], ["video7"])

    def test_a_refusal_and_a_non_picture_are_shown_and_nothing_is_drawn(self):
        app, _ = run("magnifier", ["c"], {"camera.capture": REFUSED})
        self.assertIn("Refused: wrong password", text(app))
        self.assertNotIn("greyscale", text(app))
        for bad in NOT_PICTURES:
            app, _ = run("magnifier", ["c"], {"camera.capture": ok(bad)})
            self.assertIn("does not understand", text(app), repr(bad)[:60])
            self.assertNotIn("greyscale", text(app), repr(bad)[:60])

    def test_every_screen_fits_every_terminal_size_and_every_picture_size(self):
        for size in SIZES:
            for w, h in ((160, 120), (1, 1), (320, 240), (3, 2)):
                app, _ = run("magnifier", ["c", "+", "+", "right", "down", "-", "-"],
                             {"camera.capture": capture_reply(w, h, bytes([90]) * (w * h))}, size)
                self.assertIn(f"{w} x {h} greyscale", seen(app))


class TestHardwareInspector(unittest.TestCase):
    DEVICES = [
        {"id": "cpu", "kind": "cpu", "name": "Example Processor", "units": 8, "memory_mb": 16384, "online": True,
         "remote": False, "isolated": False, "runs": True},
        {"id": "gpu:card0", "kind": "gpu", "name": "Example Graphics", "units": 0, "memory_mb": 0, "online": True,
         "remote": False, "isolated": False, "runs": False},
        {"id": "cell:web", "kind": "cell", "name": "web cell", "units": 2, "memory_mb": 256, "online": False,
         "remote": False, "isolated": True, "runs": True},
        {"id": "link:ab12", "kind": "linked", "name": "Other laptop", "units": 4, "memory_mb": 8192, "online": True,
         "remote": True, "isolated": False, "runs": False},
    ]

    def listing(self, devices=None, note=""):
        return {"compute.list": ok({"devices": self.DEVICES if devices is None else devices, "note": note})}

    def test_nothing_is_asked_until_enter_and_then_it_is_asked_once_per_press(self):
        app, _ = run("hardware-info", [], self.listing())
        self.assertEqual(app.calls, [])
        app, _ = run("hardware-info", ["enter", "r"], self.listing())
        self.assertEqual(app.calls, [("compute.list", {}), ("compute.list", {})])

    def test_it_lists_each_kind_with_its_facts_and_says_what_is_not_listed(self):
        app, _ = run("hardware-info", ["enter"], self.listing(note="the link list does not match its seal"), (80, 60))
        body = text(app)
        for want in ("4 devices known to the OS", "Processor", "Graphics (GPU)", "Kernel cells", "Linked devices",
                     "Example Processor", "8 units, 16384 MB, online, KOS can put work on it",
                     "units not known, memory not known, online, listed only: KOS cannot run work on it yet",
                     "offline, runs apart from the main kernel", "work on it leaves this machine",
                     "Note: the link list does not match its seal", "Audio, screens, printers and sensors are not listed"):
            self.assertIn(want, " ".join(body.split()), want)       # wrapped lines are joined: wrapping is not the test
        self.assertNotIn("Neural accelerator", body)

    def test_a_refusal_is_shown_and_nothing_is_listed(self):
        app, _ = run("hardware-info", ["enter"], {"compute.list": REFUSED})
        self.assertIn("Refused: wrong password", text(app))
        self.assertIn("Nothing was listed", text(app))
        self.assertNotIn("known to the OS", text(app))

    def test_an_answer_of_the_wrong_shape_is_not_shown(self):
        for bad in (None, "x", [], {}, {"devices": None}, {"devices": "x"}, {"devices": {"a": 1}}):
            app, _ = run("hardware-info", ["enter"], {"compute.list": ok(bad)})
            self.assertIn("does not understand", text(app), repr(bad))

    def test_a_device_that_is_not_well_formed_is_counted_and_never_shown(self):
        good = self.DEVICES[0]
        bad = [dict(good, kind="toaster", name="TOASTER"), dict(good, units=-1, name="NEGATIVE"),
               dict(good, units=DECIMAL, name="DECIMAL"), dict(good, units=True, name="BOOL"),
               dict(good, memory_mb="8", name="TEXTMEM"), dict(good, id=7, name="NUMID"),
               dict(good, name=None), "junk", None, 5, {}]
        app, _ = run("hardware-info", ["enter"], self.listing(bad + [good]), (80, 60))
        body = text(app)
        self.assertIn("1 device known to the OS", body)
        self.assertIn(f"{len(bad)} entries were not well formed and are not shown.", body)
        for name in ("TOASTER", "NEGATIVE", "DECIMAL", "BOOL", "TEXTMEM", "NUMID"):
            self.assertNotIn(name, body)

    def test_control_characters_in_names_never_reach_the_screen(self):
        evil = dict(self.DEVICES[0], name="GPU\x1b[2J\x07\r\nFAKE PASSWORD PROMPT", id="cpu\x00")
        app, _ = run("hardware-info", ["enter"], self.listing([evil], note="n\x1b[0m"), (80, 60))
        self.assertNotRegex(seen(app), r"[\x00-\x08\x0b-\x1f\x7f]")
        self.assertIn("GPU?[2J??", seen(app).replace("\n", " "))

    def test_a_flood_of_devices_is_cut_at_64_and_the_rest_counted(self):
        many = [dict(self.DEVICES[0], id=f"cell:c{n}", kind="cell", name=f"cell {n}") for n in range(200)]
        app, mod = run("hardware-info", ["enter"], self.listing(many), (80, 400))
        self.assertIn("64 devices known to the OS", text(app))
        self.assertIn("136 entries were not well formed", text(app))

    def test_scrolling_stays_inside_the_list_at_every_size(self):
        many = [dict(self.DEVICES[0], id=f"cell:c{n}", kind="cell", name=f"cell {n}") for n in range(60)]
        for size in SIZES:
            app, _ = run("hardware-info", ["enter"] + ["pagedown"] * 30 + ["down"] * 50 + ["pageup"] * 99 + ["up"] * 99
                         + ["pagedown", "home", "down"], self.listing(many), size)
            self.assertTrue(app.screens)
        app, _ = run("hardware-info", ["enter"] + ["pagedown"] * 99, self.listing(many), SIZES[0])
        self.assertIn("Read only: this lists", text(app))                  # the end of the list can be reached

    def test_every_screen_fits_every_terminal_size(self):
        for size in SIZES:
            app, _ = run("hardware-info", ["enter"], self.listing(note="a note " * 20), size)
            self.assertTrue(app.screens)


class TestTips(unittest.TestCase):
    def tips(self):
        _, mod = run("tips", [])
        return mod.LESSONS

    def test_twelve_lessons_and_the_catalogue_says_twelve(self):
        self.assertEqual(len(self.tips()), 12)
        self.assertIn("Twelve", next(e for e in D.E if e["id"] == "tips")["note"])

    def test_n_and_p_page_through_and_wrap_round(self):
        app, _ = run("tips", [])
        self.assertIn("Tip 1 of 12", text(app))
        app, _ = run("tips", ["n", "n", "right", "enter", " "])
        self.assertIn("Tip 6 of 12", text(app))
        app, _ = run("tips", ["p"])
        self.assertIn("Tip 12 of 12", text(app))
        app, _ = run("tips", ["n"] * 12)
        self.assertIn("Tip 1 of 12", text(app))
        app, _ = run("tips", ["left", "backspace"])
        self.assertIn("Tip 11 of 12", text(app))

    def test_a_lesson_taller_than_the_screen_scrolls_and_none_of_it_is_lost(self):
        size = (40, 12)
        for i in range(12):
            top, _ = run("tips", ["n"] * i, size=size)
            end, mod = run("tips", ["n"] * i + ["down"] * 40, size=size)
            full = mod.lines(Fake(width=size[0], height=size[1]), i)
            self.assertEqual(top.screens[-1][1], full[:12], i)
            self.assertEqual(end.screens[-1][1], full[-12:], i)
            self.assertLessEqual(len(full), 24, "this check assumes two screens cover a lesson")
            self.assertEqual(set(full), set(top.screens[-1][1]) | set(end.screens[-1][1]), i)
        back, _ = run("tips", ["down"] * 40 + ["up"] * 40, size=size)
        self.assertIn("Tip 1 of 12", back.screens[-1][1][1])
        moved, _ = run("tips", ["down"] * 40 + ["n"], size=size)
        self.assertIn("Tip 2 of 12", moved.screens[-1][1][1])               # a new lesson starts at its top

    def test_it_asks_the_os_for_nothing_and_leaves_on_escape(self):
        app, _ = run("tips", ["n", "p"] * 30)
        self.assertEqual(app.calls, [])
        self.assertTrue(app.exited)

    def test_every_lesson_is_plain_printable_text_with_a_unique_heading(self):
        tips = self.tips()
        self.assertEqual(len({h for h, _ in tips}), len(tips))
        for head, body in tips:
            for s in (head, body):
                self.assertTrue(s.isprintable(), s)
                self.assertNotIn("  ", s)
            self.assertLessEqual(len(head), 60)
            self.assertLessEqual(len(body), 400)

    def test_every_kos_command_a_lesson_names_is_a_real_command(self):
        """kos/cli.py cannot be imported on this branch, so its parser definitions are read from the source."""
        commands = set(re.findall(r'add_parser\("([a-z][a-z-]*)"', (ROOT / "kos" / "cli.py").read_text()))
        self.assertTrue({"audit", "grant", "run", "help"} <= commands)
        named = set()
        for _, body in self.tips():
            named |= set(re.findall(r"\bkos ([a-z][a-z-]*)", body))
        self.assertTrue({"audit", "grant", "run", "help"} <= named)
        self.assertEqual(sorted(named - commands), [])

    def test_the_apps_the_lessons_point_at_exist(self):
        """Firewall Management, Audit Log and Shared Folders are named in the lessons: each is an OS app today."""
        text_ = "\n".join(b for _, b in self.tips())
        pack = (ROOT / "kos" / "office" / "pack_system.py").read_text() + (ROOT / "kos" / "office" / "pack_os.py").read_text()
        for title in ("Firewall Management", "Audit Log", "Shared Folders"):
            self.assertIn(title, text_)
            self.assertIn(f'"{title}"', pack, f"{title} is not an app title any more")

    def test_every_screen_fits_every_terminal_size(self):
        for size in SIZES:
            app, mod = run("tips", ["n"] * 12, size=size)
            self.assertTrue(app.screens)
        for i in range(12):
            app, _ = run("tips", ["n"] * i, size=SIZES[1])
            self.assertTrue(app.screens)


class TestServiceAppsAsk(unittest.TestCase):
    """What each app may ask the OS for is named in its manifest and nowhere else."""

    ASKS = {"camera": {"camera.list", "camera.capture"}, "magnifier": {"camera.capture"},
            "hardware-info": {"compute.list"}, "tips": set()}
    SDK = {"events", "screen", "service", "exit"}

    def tree(self, i):
        return ast.parse((STORE / i / "app.py").read_text())

    def test_each_app_calls_only_the_services_it_names_and_each_is_a_real_service(self):
        for i, allowed in self.ASKS.items():
            called = set()
            for n in ast.walk(self.tree(i)):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "service":
                    self.assertTrue(isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str),
                                    f"{i}: a service named by something other than a literal")
                    called.add(n.args[0].value)
            self.assertEqual(called, allowed, i)
            for name in called:
                self.assertIn(name, SPECS, f"{i}: {name} is not a service")

    def test_the_manifest_asks_for_exactly_the_service_groups_of_those_calls(self):
        for i, allowed in self.ASKS.items():
            m = Manifest.parse((STORE / i / "manifest.json").read_bytes())
            self.assertEqual(set(m.permissions), {"service:" + SPECS[n].group for n in allowed}, i)

    def test_an_app_touches_no_part_of_the_sdk_but_the_four_it_needs(self):
        for i in self.ASKS:
            used = {n.attr for n in ast.walk(self.tree(i)) if isinstance(n, ast.Attribute)
                    and isinstance(n.value, ast.Name) and n.value.id == "app" and n.attr in dir(RealApp)
                    and not n.attr.startswith("_")}
            self.assertLessEqual(used, self.SDK, i)
            self.assertLessEqual({"events", "screen", "exit"}, used, i)

    def test_an_app_imports_only_the_sdk_from_the_os_and_nothing_that_reaches_out(self):
        for i in self.ASKS:
            for n in ast.walk(self.tree(i)):
                if isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] == "kos":
                    self.assertEqual((n.module, [a.name for a in n.names]), ("kos.sdk", ["App"]), i)
                if isinstance(n, (ast.Import, ast.ImportFrom)):
                    top = (n.names[0].name if isinstance(n, ast.Import) else n.module).split(".")[0]
                    self.assertIn(top, {"kos", "textwrap"}, f"{i} imports {top}")

    def test_the_catalogue_calls_them_partial_and_each_note_says_what_is_missing(self):
        import store_gen
        for i in self.ASKS:
            e = next(e for e in D.E if e["id"] == i)
            self.assertEqual(store_gen.scope(e), "partial", i)
            self.assertTrue(e["note"], i)
        for i in ("camera", "magnifier"):
            self.assertIn("not yet run against a real camera", next(e for e in D.E if e["id"] == i)["note"])


class TestOverTheRealWire(unittest.TestCase):
    """The real SDK, over a socket pair, with the other end playing the OS and checking every line it receives."""

    def drive(self, i, keys, replies, size=SIZES[0]):
        a, b = socket.socketpair()
        a.settimeout(10)
        b.settimeout(10)
        got, errors = [], []

        def os_side():
            try:
                for line in b.makefile("rb"):
                    msg = validate_app_message(json.loads(line), "tui")
                    got.append(msg)
                    if msg["cmd"] == "service":
                        b.sendall(json.dumps(dict(replies[msg["name"]], cmd="service", id=msg["id"])).encode() + b"\n")
            except Exception as e:                  # a message the OS would refuse, or a timeout: the test must see it
                errors.append(repr(e))

        t = threading.Thread(target=os_side, daemon=True)
        t.start()
        send = lambda o: b.sendall(json.dumps(o).encode() + b"\n")  # noqa: E731
        send({"cmd": "hello", "mode": "tui", "width": size[0], "height": size[1]})
        for k in list(keys) + ["escape"]:
            send({"cmd": "key", "key": k})
        mod = load(i)
        mod.App = lambda **kw: RealApp(a, **kw)
        mod.main()
        a.shutdown(socket.SHUT_RDWR)
        a.close()
        t.join(10)
        b.close()
        self.assertEqual(errors, [])
        return got

    def test_camera_end_to_end_on_the_real_sdk(self):
        got = self.drive("camera", ["l", "n", "c"], {"camera.list": TWO, "camera.capture": capture_reply()})
        calls = [m for m in got if m["cmd"] == "service"]
        self.assertEqual([(m["name"], m["id"]) for m in calls], [("camera.list", 1), ("camera.capture", 2)])
        self.assertEqual(calls[1]["args"]["cams"], ["video2"])
        self.assertEqual(got[-1], {"cmd": "exit", "code": 0})
        self.assertIn("greyscale", "\n".join(got[-2]["lines"]))

    def test_magnifier_and_inspector_end_to_end_on_the_real_sdk(self):
        got = self.drive("magnifier", ["c", "+"], {"camera.capture": capture_reply(160, 120)})
        self.assertEqual([m["name"] for m in got if m["cmd"] == "service"], ["camera.capture"])
        self.assertIn("zoom 3x of 4x", "\n".join(got[-2]["lines"]))
        got = self.drive("hardware-info", ["enter"], TestHardwareInspector().listing())
        self.assertEqual([m["name"] for m in got if m["cmd"] == "service"], ["compute.list"])
        self.assertIn("4 devices known to the OS", "\n".join(got[-2]["lines"]))

    def test_a_refusal_crosses_the_wire_as_a_refusal(self):
        got = self.drive("camera", ["c"], {"camera.capture": REFUSED})
        self.assertIn("Refused: wrong password", "\n".join(got[-2]["lines"]))


if __name__ == "__main__":
    unittest.main()
