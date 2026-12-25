"""The OS's mouse pointer (kos/pointer.py): its mark, its colour, its arrow and the bend around it."""

import os
import socket
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kos import coredraw, font, pointer  # noqa: E402
from kos.display import (Framebuffer, GraphicalSurface, HeadlessBackend, Modal, Scene, modal_lines,  # noqa: E402
                         parse_color)
from kos.pointer import Motion, NORMAL, SMALL  # noqa: E402
from tests.test_corelaunch import Native  # noqa: E402

BLACK, WHITE = (0, 0, 0), (255, 255, 255)


class Clock:
    def __init__(self):
        self.now = 1000

    def __call__(self):
        return self.now


def surface(w=640, h=400, **kw):
    clock, be = Clock(), HeadlessBackend(w, h)
    return GraphicalSurface(be, clock=clock, **kw), be, clock


def sweep(s, clock, steps, dx, dy, x=200, y=200, ms=10):
    for n in range(steps + 1):
        s.set_pointer(x + n * dx, y + n * dy)
        clock.now += ms


class TestMark(unittest.TestCase):
    def shot(self, color, w=640, h=400):
        s, be, _ = surface(w, h)
        s.scene.clear(parse_color(color))
        s.set_pointer(w // 2, h // 2)
        s.render()
        return be.frames[-1], w // 2, h // 2

    def test_plus_in_diamond_in_circle(self):
        for (w, h), shape in (((640, 400), NORMAL), ((80, 46), SMALL)):
            fb, x, y = self.shot("#000000", w, h)
            row = [d for d in range(shape.circle + 1) if fb.pixel(x + d, y) == WHITE]
            self.assertEqual(row, [*range(shape.arm + 1), shape.diamond, shape.circle])

    def test_white_on_black_black_on_white_and_visible_on_grey(self):
        for under, ink in (("#000000", WHITE), ("#ffffff", BLACK), ("#7f7f7f", WHITE), ("#808080", BLACK),
                           ("#0000ff", WHITE), ("#ffff00", BLACK)):
            fb, x, y = self.shot(under)
            self.assertEqual(fb.pixel(x, y), ink, under)
            self.assertEqual(fb.pixel(x + NORMAL.circle, y), ink, under)

    def test_each_pixel_follows_what_is_under_it(self):
        s, be, _ = surface()
        s.scene.draw([["rect", 100, 0, 540, 400, "#ffffff"]])
        s.set_pointer(100, 100)
        s.render()
        self.assertEqual(be.frames[-1].pixel(100 - NORMAL.circle, 100), WHITE)
        self.assertEqual(be.frames[-1].pixel(100 + NORMAL.circle, 100), BLACK)

    def test_no_pixel_is_inked_twice_and_no_arrow_is_cut_off(self):
        # inking a pixel twice would flip it back: the second look sees the first one's ink
        for shape in (NORMAL, SMALL):
            for scale in (1, 2, 3):
                for heading in range(pointer.HEADINGS):
                    tip = pointer.arrow(shape, scale, heading)
                    spots = [p[:2] for p in pointer.body(shape, scale) + tip]
                    self.assertEqual(len(spots), len(set(spots)), (shape, scale, heading))
                    vx, vy = pointer.VECTORS[heading]
                    far = max(dx * vx + dy * vy for dx, dy, _ in tip)
                    self.assertGreaterEqual(far, (shape.tip - 1) * scale * 1000)

    def test_every_heading_and_screen_corner_is_safe(self):
        for w, h in ((40, 20), (640, 400), (1920, 1080)):
            s, be, clock = surface(w, h)
            for heading in range(pointer.HEADINGS):
                s.motion.heading = heading
                for x, y in ((0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1)):
                    fb = Framebuffer(w, h) if w < 1920 else be.frames[-1] if be.frames else Framebuffer(w, h)
                    pointer.draw_mark(fb, x, y, pointer.shape_for(w, h), s.scale, heading)
                    self.assertEqual(len(fb.buf), w * h * 4)


class TestArrow(unittest.TestCase):
    def test_it_points_where_the_mouse_goes(self):
        for dx, dy in ((9, 0), (-9, 0), (0, 9), (0, -9), (7, 7), (-7, 7), (7, -7), (-7, -7)):
            s, be, clock = surface()
            sweep(s, clock, 4, dx, dy, 300, 200)
            clock.now += 10_000                 # at rest the arrow stays
            s.render()
            x, y = s.pointer
            lit = [(px - x, py - y) for px in range(x - 20, x + 21) for py in range(y - 20, y + 21)
                   if be.frames[-1].pixel(px, py) == WHITE
                   and (px - x) ** 2 + (py - y) ** 2 > (NORMAL.circle + 1) ** 2]
            self.assertTrue(lit)
            sx, sy = sum(p[0] for p in lit), sum(p[1] for p in lit)
            sign = lambda v: 0 if abs(v) < len(lit) else (1 if v > 0 else -1)
            self.assertEqual((sign(sx), sign(sy)), (sign(dx * 99), sign(dy * 99)), (dx, dy))

    def test_slow_movement_turns_it_and_a_tremble_does_not(self):
        m = Motion(640)
        for n in range(6):
            m.move(100 + n, 100, 1000 + n * 500)        # one pixel every half second
        self.assertEqual(m.heading, 0)
        for n in range(20):
            m.move(105 + n % 2, 100 + n % 2, 9000 + n)
        self.assertEqual(m.heading, 0)


class TestBend(unittest.TestCase):
    def test_faster_bends_more_and_it_settles(self):
        levels = []
        for step in (0, 2, 5, 9, 40):
            s, _, clock = surface()
            sweep(s, clock, 10, step, 0)
            s.render()
            levels.append(s.motion.level)
        self.assertEqual(levels, sorted(set(levels)))       # strictly more each time
        self.assertEqual((levels[0], levels[-1]), (0, Motion.LEVELS))
        seen = []
        while s.deferred and len(seen) < 100:
            clock.now += s.REDRAW_MS
            s.render()
            seen.append(s.motion.level)
        self.assertEqual(seen, sorted(seen, reverse=True))
        self.assertEqual(seen[-1], 0)
        self.assertLess(len(seen) * s.REDRAW_MS, 500)

    def test_appearing_far_away_is_not_speed(self):
        s, _, _ = surface()
        s.set_pointer(600, 300)
        s.render()
        self.assertFalse(s.deferred)

    def test_picture_bends_only_near_and_the_scene_is_untouched(self):
        s, be, clock = surface()
        for x in range(0, 640, 10):
            s.scene.draw([["rect", x, 0, 1, 400, "#00ff00"]])
        scene = lambda: bytes(s.scene.output(1, "", None, None))
        before, lens = scene(), pointer.lens_radius(640, 400, 1)
        sweep(s, clock, 10, 20, 0)
        s.render()
        fb, (x, y) = be.frames[-1], s.pointer
        self.assertEqual(scene(), before)
        flat = Framebuffer.over(640, 400, before)
        changed = [(px, py) for py in range(400) for px in range(640) if fb.pixel(px, py) != flat.pixel(px, py)]
        self.assertTrue(any((px - x) ** 2 + (py - y) ** 2 > 20 ** 2 for px, py in changed))    # beyond the mark
        self.assertTrue(all((px - x) ** 2 + (py - y) ** 2 < lens ** 2 for px, py in changed))

    def test_hot_spot_is_true_and_order_is_kept_at_every_strength(self):
        for radius in (8, 18, 40, 120):
            for level in range(Motion.LEVELS + 1):
                line = [pointer.bend(d, d * d, radius, level) for d in range(radius + 3)]
                self.assertEqual(line[0], 0)
                self.assertEqual(line[-3:], [radius, radius + 1, radius + 2])
                self.assertEqual(line, sorted(line))
                self.assertTrue(all(0 <= v <= d for d, v in enumerate(line)))

    def test_at_the_edges_of_the_screen(self):
        for w, h in ((40, 20), (160, 100)):
            for x, y in ((0, 0), (w - 1, h - 1), (0, h - 1), (w // 2, 0)):
                fb = Framebuffer(w, h)
                fb.clear(parse_color("#123456"))
                want = bytes(fb.buf)
                pointer.draw_lens(fb, x, y, pointer.lens_radius(w, h, 1), Motion.LEVELS)
                self.assertEqual(bytes(fb.buf), want)       # one flat colour stays one flat colour

    def test_neither_bend_nor_mark_touches_the_password_overlay(self):
        s, be, clock = surface()
        s.scene.draw([["rect", 0, 0, 320, 400, "#ffffff"]])
        s.set_modal(Modal("Password", ["type it"], secret_len=0))
        s.render()
        want = bytes(be.frames[-1].buf)
        sweep(s, clock, 10, 20, 0)
        s.render()
        self.assertEqual(bytes(be.frames[-1].buf), want)
        self.assertFalse(s.deferred)

    def test_app_pixels_are_not_bent_over_the_status_bar(self):
        s, be, clock = surface(status_in_frame=True)
        s.scene.clear(parse_color("#ff0000"))
        s.set_status("KOS")
        sweep(s, clock, 10, 20, 0, y=385)
        s.render()
        self.assertTrue(s.deferred)
        bar = font.LINE_HEIGHT + 2
        self.assertNotIn((255, 0, 0), {be.frames[-1].pixel(x, y) for x in range(640) for y in range(400 - bar, 400)})
        s.motion.level, s.pointer = 0, None                 # the same bar with no pointer anywhere
        s.render()
        near = lambda x, y: (x - 400) ** 2 + (y - 385) ** 2 <= (NORMAL.tip + 2) ** 2       # the mark itself
        moved, still = be.frames
        for y in range(400 - bar, 400):
            for x in range(640):
                if not near(x, y):
                    self.assertEqual(moved.pixel(x, y), still.pixel(x, y))
        above = {moved.pixel(x, 400 - bar - 1) for x in range(640) if not near(x, 400 - bar - 1)}
        self.assertEqual(above, {(255, 0, 0)})              # and the bar is not smeared upward either


class TestWithTheCompiledCore(Native):
    """kos-core draws the pointer and the bend too; the finished picture must be the same as without it."""

    def test_same_picture_and_the_password_box_has_no_pointer_or_bend(self):
        shots = []
        for native in (True, False):
            with mock.patch.object(coredraw, "available", lambda native=native: native):
                s, be, clock = surface(320, 200, status_in_frame=True, budget=10 ** 6)
            self.addCleanup(s.close)
            self.assertIs(type(s.scene), coredraw.Painter if native else Scene)
            s.present({"ops": [["clear", "#203040"], ["text", 5, 90, "BEND ME " * 6, "#ffffff", 1],
                               ["rect", 160, 0, 90, 200, "#f0f0f0"]]})
            s.set_status("KOS")
            sweep(s, clock, 9, 20, 10, 0, 90)
            s.render()
            self.assertTrue(s.deferred)
            s.set_modal(Modal("Password", ["type it"], secret_len=0))
            s.render()
            self.assertEqual(bytes(be.frames[-1].buf),
                             bytes(s.scene.output(1, "KOS", None, modal_lines(s.modal))))
            shots.append([bytes(f.buf) for f in be.frames])
        self.assertEqual(*shots)


class TestSessionLoop(unittest.TestCase):
    def test_the_session_keeps_drawing_until_it_settles_then_rests(self):
        from kos.devices import ScriptedDevices
        from kos.protocol import Channel
        from kos.session import Session

        class Auth:
            prompter = audit = None

        class Loose:                            # only the event path matters here
            def input_event(self, ev, *a, **k): return ev
            def attest(self, force=False): pass
            def message(self): pass

        a, b = socket.socketpair()
        be, devices = HeadlessBackend(320, 200), ScriptedDevices()
        s = Session(name="x", mode="graphical", channel=Channel(a), proc=None, surface=GraphicalSurface(be),
                    devices=devices, authority=Auth(), boot_devices=(), guard=Loose())
        s.booted.add("mouse")
        t = threading.Thread(target=s.run)
        t.start()
        try:
            for n in range(12):
                devices.push({"type": "pointer", "x": 20 + 20 * n, "y": 100})
                time.sleep(1 / 128)
            time.sleep(1)
            settled = len(be.frames)
            self.assertGreater(settled, 12)
            self.assertFalse(s.surface.deferred)
            time.sleep(1)
            self.assertEqual(len(be.frames), settled)      # at rest nothing is redrawn
        finally:
            devices.push({"type": "interrupt"})
            t.join(5)
            b.close()
            os.close(devices.r), os.close(devices.w)
        self.assertFalse(t.is_alive())


if __name__ == "__main__":
    unittest.main()
