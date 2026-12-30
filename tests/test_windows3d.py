"""Every window in 3D (kos/windows3d.py). Run with: python3 -m unittest tests.test_windows3d

The promise under test: the app's own drawing is all there, in order and in place; what is added only ever shows
beside a part, never on top of anything."""

import os
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kos import cli, protocol, windows3d as W  # noqa: E402
from kos.display import Framebuffer, HeadlessBackend, Modal  # noqa: E402
from kos.paths import Paths  # noqa: E402
from kos.reveal import SETTING_KEY, SETTING_SPACE  # noqa: E402
from kos.vault import Vault  # noqa: E402

SIZE = (320, 200)
LIGHT = (-1, -1)
PAGE = [
    ["clear", "#203040"],
    ["rect", 0, 0, 320, 16, "#101820"],             # a bar
    ["text", 4, 4, "TITLE", "#ffffff", 1],
    ["rect", 40, 40, 160, 100, "#405060"],          # a panel
    ["rect", 60, 60, 60, 24, "#c04040"],            # a button on it
    ["text", 66, 68, "PRESS", "#ffffff", 1],
    ["rect", 240, 150, 50, 30, "#40a060"],          # a tile further out
    ["line", 45, 130, 190, 130, "#ffff00"],
]


def stand(ops, eye=(160, 100), light=LIGHT):
    return W.stand(ops, eye, light, *SIZE)


def paint(ops, size=SIZE):
    f = Framebuffer(*size)
    for op in ops:
        f.apply_op(op)
    return bytes(f.buf)


def pixel(buf, x, y, width=SIZE[0]):
    return buf[(y * width + x) * 4:(y * width + x) * 4 + 3]


class TestStanding(unittest.TestCase):
    def test_the_apps_own_commands_are_all_there_in_order(self):
        out = stand(PAGE)
        self.assertGreater(len(out), len(PAGE))
        rest = iter(out)
        for op in PAGE:                             # each one is found after the one before it, and is the same object
            self.assertTrue(any(o is op for o in rest), op)

    def test_what_is_added_is_a_valid_frame_of_whole_numbers(self):
        for eye in ((0, 0), (319, 199), (160, 100), (0, 199)):
            out = stand(PAGE, eye)
            protocol.validate_app_message({"cmd": "frame", "ops": out}, "graphical")
            for op in out:
                self.assertTrue(all(type(v) is int for v in op[1:5]) or op[0] != "rect", op)

    def test_faces_words_and_lines_are_never_covered_or_moved(self):
        flat = paint(PAGE)
        boxes = [op for op in PAGE if op[0] == "rect"]
        for eye in ((0, 0), (319, 0), (160, 100), (319, 199), (5, 190)):
            for light in ((-1, -1), (1, 1), (1, 0), (0, -1)):
                deep = paint(stand(PAGE, eye, light))
                for _, x, y, w, h, _ in (boxes[0], boxes[2], boxes[3]):     # nothing lies on these but their own words
                    for yy in range(y, y + h):
                        a, b = (yy * SIZE[0] + x) * 4, (yy * SIZE[0] + x + w) * 4
                        self.assertEqual(flat[a:b], deep[a:b], (eye, light, x, yy))

    def test_a_part_shows_the_side_that_faces_the_mouse(self):
        page = [["clear", "#808080"], ["rect", 120, 80, 80, 40, "#c00000"]]
        side = lambda eye: paint(stand(page, eye))       # noqa: E731
        back = pixel(paint(page), 10, 10)
        left, right = side((0, 100)), side((319, 100))
        for b, g, r in (pixel(left, 119, 100), pixel(right, 200, 100)):
            self.assertGreater(r, 2 * max(b, g))     # red, like the face
        self.assertEqual(pixel(right, 118, 100), back)

    def test_only_the_side_towards_the_light_is_lighter(self):
        page = [["clear", "#808080"], ["rect", 120, 80, 80, 40, "#a00000"]]
        self.assertGreater(pixel(paint(stand(page, (0, 100))), 119, 100)[2], 0xa0)
        self.assertLess(pixel(paint(stand(page, (319, 100))), 200, 100)[2], 0xa0)

    def test_a_rounded_box_is_one_part(self):
        box = [["rect", 50 + abs(k), 60 + k, 100 - 2 * abs(k), 1, "#c0c0c0"] for k in range(-4, 0)]
        box += [["rect", 50, 60, 100, 40, "#c0c0c0"]]
        box += [["rect", 50 + k, 99 + k, 100 - 2 * k, 1, "#c0c0c0"] for k in range(1, 5)]
        found = W.parts([["clear", "#000000"]] + box, *SIZE)
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].x0, found[0].y0, found[0].x1, found[0].y1), (50, 56, 150, 104))

    def test_a_picture_made_of_tiles_is_left_flat(self):
        r = random.Random(3)
        tiles = [["rect", x, y, 20, 20, "#%06x" % r.randrange(1 << 24)] for y in range(0, 200, 20) for x in range(0, 320, 20)]
        self.assertEqual(stand([["clear", "#000000"]] + tiles), [["clear", "#000000"]] + tiles)

    def test_a_background_that_fades_in_stripes_is_left_flat(self):
        page = [["clear", "#000000"], ["rect", 0, 0, 320, 20, "#101010"]]
        page += [["rect", 0, 20 + 16 * k, 320, 16, "#%02x3040" % (20 + 5 * k)] for k in range(10)]
        page += [["rect", 0, 180, 320, 20, "#101010"]]
        self.assertEqual({(p.y0, p.y1) for p in W.parts(page, *SIZE)}, {(0, 20), (180, 200)})     # the two bars

    def test_a_frame_that_only_changes_the_page_is_left_alone(self):
        change = PAGE[3:]
        self.assertIs(stand(change), change)

    def test_empty_and_odd_frames(self):
        for ops in ([], [["clear", "#000000"]], [["clear", "#000000"], ["rect", 5, 5, 0, 0, "#ffffff"]],
                    [["clear", "#000000"], ["rect", -4000, -4000, 30, 30, "#ffffff"]],
                    [["rect", 1, 1, 50, 50, "#ffffff"], ["clear", "#000000"]]):
            paint(stand(ops))
            W.arrive(ops, *SIZE)

    def test_random_pages_keep_their_commands_and_stay_within_bounds(self):
        r = random.Random(8)
        for _ in range(60):
            page = [["clear", "#%06x" % r.randrange(1 << 24)]]
            for _ in range(r.randrange(200)):
                page.append(["rect", r.randrange(-50, 320), r.randrange(-50, 200), r.randrange(0, 200), r.randrange(0, 120),
                             "#%06x" % r.randrange(1 << 24)])
            out = stand(page, (r.randrange(320), r.randrange(200)), (r.randrange(-1, 2), r.randrange(-1, 2)))
            self.assertLessEqual(len(out), len(page) + W.MAX_ADDED)
            rest = iter(out)
            self.assertTrue(all(any(o is op for o in rest) for op in page))


class TestBend(unittest.TestCase):
    PART = [["clear", "#808080"], ["rect", 140, 80, 40, 30, "#c00000"]]

    def pull(self, mouse):
        return W.pull(W.parts(self.PART, *SIZE)[0], mouse, *SIZE)

    def test_the_foot_goes_towards_the_mouse_from_every_side(self):
        self.assertGreater(self.pull((220, 95))[0], 3)
        self.assertLess(self.pull((100, 95))[0], -3)
        self.assertGreater(self.pull((160, 150))[1], 3)
        self.assertLess(self.pull((160, 40))[1], -3)
        self.assertEqual(self.pull((160, 95)), (0, 0))
        self.assertEqual(self.pull((300, 95)), (0, 0))       # too far away
        self.assertEqual(self.pull(None), (0, 0))

    def test_it_comes_and_goes_without_a_jump(self):
        last = 0
        for x in range(319, 159, -1):
            now = self.pull((x, 95))[0]
            self.assertLessEqual(abs(now - last), 1)
            self.assertLessEqual(now, x - 160)               # never past the mouse
            last = now

    def test_faces_and_words_stay_where_they_are(self):
        flat = paint(PAGE)
        for mouse in ((90, 95), (130, 72), (230, 160), (0, 0), (319, 199)):
            out = W.stand(PAGE, (160, 100), LIGHT, *SIZE, mouse)
            protocol.validate_app_message({"cmd": "frame", "ops": out}, "graphical")
            rest = iter(out)
            self.assertTrue(all(any(o is op for o in rest) for op in PAGE))
            deep = paint(out)
            for x, y, w, h in ((0, 0, 320, 16), (60, 60, 60, 24), (240, 150, 50, 30)):
                for yy in range(y, y + h):
                    a, b = (yy * SIZE[0] + x) * 4, (yy * SIZE[0] + x + w) * 4
                    self.assertEqual(flat[a:b], deep[a:b])


class TestArriving(unittest.TestCase):
    def test_every_part_starts_small_overshoots_and_ends_at_its_size(self):
        frames = W.arrive(PAGE, *SIZE)
        widths = [max((op[3] for op in f if op[0] == "rect" and op[5] == "#405060"), default=0) for f in frames]
        grown = [w for w in widths if w]
        self.assertLess(grown[0], 160 // 4)
        self.assertGreater(max(grown), 160)          # the rubber band goes a little too far
        self.assertEqual(widths[-1], 160)
        for f in frames:
            protocol.validate_app_message({"cmd": "frame", "ops": f}, "graphical")

    def test_the_large_ones_come_before_the_small(self):
        first = W.arrive(PAGE, *SIZE)[0]
        colors = [op[5] for op in first if op[0] == "rect"]
        self.assertIn("#405060", colors)             # the panel
        self.assertNotIn("#c04040", colors)          # the button on it


class Backend(HeadlessBackend):
    pass


class TestSurface(unittest.TestCase):
    def surface(self, **look):
        s = W.StandingSurface(Backend(*SIZE), look={**W.DEFAULTS, **look})
        s.budget = 10_000                            # a slow machine must not drop drawing here
        return s

    def show(self, s, ops):
        s.present({"cmd": "frame", "ops": ops})

    def pixels(self, s):
        return s.scene.output(s.scale, "", None, None)

    def settle(self, s):
        n = 0
        while s.coming or not n:
            s.render()
            n += 1
            self.assertLess(n, 40)
        return n

    def reference(self, ops, eye=None):
        s = self.surface(on=False, three_d=False)
        self.show(s, ops if eye is None else stand(ops, eye))
        s.render()
        return bytes(self.pixels(s))

    def test_it_arrives_in_steps_and_ends_with_the_whole_page_standing(self):
        s = self.surface()
        self.show(s, PAGE)
        self.assertTrue(s.has_content)
        self.assertGreater(self.settle(s), 5)
        self.assertEqual(bytes(self.pixels(s)), self.reference(PAGE, (160, 100)))
        self.show(s, PAGE)                           # only the first page arrives
        self.assertEqual(s.coming, [])

    def test_it_asks_to_be_drawn_again_until_it_has_arrived(self):
        s = self.surface(ms=40)
        self.show(s, PAGE)
        s.render()
        self.assertTrue(s.deferred)
        self.assertEqual(s.REDRAW_MS, 40)
        self.settle(s)
        self.assertFalse(s.deferred)
        self.assertNotEqual(s.REDRAW_MS, 40)

    def test_a_frame_during_the_arrival_is_not_lost(self):
        s = self.surface()
        self.show(s, PAGE)
        s.render()
        more = ["rect", 5, 180, 10, 10, "#ff00ff"]
        self.show(s, [more])
        self.settle(s)
        t = self.surface(on=False)
        self.show(t, PAGE)
        self.show(t, [more])
        t.render()
        self.assertEqual(bytes(self.pixels(s)), bytes(self.pixels(t)))

    def test_nothing_moves_behind_a_password_box(self):
        s = self.surface()
        self.show(s, PAGE)
        s.render()
        s.set_modal(Modal("PASSWORD", ["for a test"], ""))
        self.assertEqual(s.coming, [])
        s.render()
        self.assertEqual(bytes(self.pixels(s)), self.reference(PAGE, (160, 100)))

    def test_the_mouse_turns_the_page_and_small_moves_do_not_draw(self):
        s = self.surface(on=False)
        self.show(s, PAGE)
        s.render()
        s.set_pointer(5, 5)
        s.render()
        t = self.surface(on=False, three_d=False)
        self.show(t, W.stand(PAGE, s.eye, LIGHT, *SIZE, s.mouse))
        t.render()
        self.assertEqual(bytes(self.pixels(s)), bytes(self.pixels(t)))
        s.set_pointer(6, 6)
        self.assertFalse(s.queue)

    def test_both_halves_can_be_switched_off(self):
        s = self.surface(on=False, three_d=False)
        self.show(s, PAGE)
        s.set_pointer(5, 5)
        self.assertEqual(len(s.queue), 1)
        self.assertEqual(s.queue[0], PAGE)

    def test_the_page_kept_for_the_mouse_is_bounded(self):
        s = self.surface(on=False)
        self.show(s, PAGE)
        for _ in range(8):
            self.show(s, [["rect", 1, 1, 2, 2, "#ffffff"]] * 4000)
            self.assertLessEqual(len(s.page), W.MAX_KEPT)


class TestSettings(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        self.paths = Paths(Path(self.home.name))
        self.paths.ensure()

    def save(self, value):
        Vault(self.paths, directory=self.paths.state / "spaces" / SETTING_SPACE).put(SETTING_KEY, value)

    def test_never_used_is_on(self):
        self.assertEqual(W.settings(self.paths), W.DEFAULTS)

    def test_what_the_owner_chose_is_used(self):
        self.save("0 0 1 0 40")
        got = W.settings(self.paths)
        self.assertEqual((got["on"], got["three_d"], got["light"]), (False, False, (1, 0)))
        self.save("1 0 1 0 40")
        self.assertTrue(W.settings(self.paths)["on"])

    def test_a_corrupt_value_is_off(self):
        for bad in ("", "nonsense", "9 9 9 9 9", "1 1 1"):
            self.save(bad)
            got = W.settings(self.paths)
            self.assertFalse(got["on"] or got["three_d"], bad)

    def test_the_graphical_screen_is_the_one_that_stands(self):
        class Term:
            def size(self):
                return 80, 24

            def read_keys(self):
                pass
        with mock.patch.dict(os.environ, {"KOS_ROOT": self.home.name}), mock.patch.object(cli.os.path, "exists", return_value=False):
            surface, _ = cli._build_surface("graphical", "x", Term())
        self.assertIsInstance(surface, W.StandingSurface)


if __name__ == "__main__":
    unittest.main()
